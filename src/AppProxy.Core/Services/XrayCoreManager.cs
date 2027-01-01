using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record XrayDownloadProgress(
    string Stage,
    long BytesReceived,
    long? TotalBytes);

public sealed record XrayDownloadResult(
    string ExePath,
    string VersionTag,
    string DetectedVersion,
    bool ReplacedWhileInUse = false);

/// <summary>
/// Resolves, validates, and optionally downloads the managed Xray-core binary (xray.exe).
/// </summary>
public static class XrayCoreManager
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
    private const long MaxZipDownloadBytes = 128L * 1024 * 1024;
    private const long MaxExtractedExeBytes = 256L * 1024 * 1024;
    private const int MaxZipEntries = 512;
    private static readonly ConcurrentDictionary<string, (DateTime LastWriteUtc, long Length, string Version)> VersionCache =
        new(StringComparer.OrdinalIgnoreCase);

    public static string? ResolveXrayPath(string? configuredPath, string? baseDir = null) =>
        AppPaths.ResolveXrayExePath(configuredPath, baseDir);

    public static async Task<string?> DetectVersionCachedAsync(string? xrayExePath, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(xrayExePath) || !File.Exists(xrayExePath))
        {
            return null;
        }

        string fullPath = Path.GetFullPath(xrayExePath);
        FileInfo fi;
        try
        {
            fi = new FileInfo(fullPath);
            if (VersionCache.TryGetValue(fullPath, out var cached) &&
                cached.LastWriteUtc == fi.LastWriteTimeUtc &&
                cached.Length == fi.Length)
            {
                return cached.Version;
            }
        }
        catch
        {
            return await DetectVersionAsync(fullPath, ct);
        }

        string? detected = await DetectVersionAsync(fullPath, ct);
        if (!string.IsNullOrWhiteSpace(detected))
        {
            if (VersionCache.Count > 32)
            {
                VersionCache.Clear();
            }
            VersionCache[fullPath] = (fi.LastWriteTimeUtc, fi.Length, detected);
        }
        return detected;
    }

    internal static bool TryParseXrayVersion(string? versionLine, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(versionLine))
        {
            return false;
        }

        foreach (string rawToken in versionLine.Trim().Split([' ', '\t', '(', ')', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            string token = rawToken.TrimStart('v', 'V');
            int dashIdx = token.IndexOf('-');
            if (dashIdx > 0)
            {
                token = token[..dashIdx];
            }

            if (token.Length >= 3 && char.IsDigit(token[0]) && token.Contains('.') &&
                Version.TryParse(token, out Version? parsed) && parsed is not null)
            {
                version = new Version(parsed.Major, parsed.Minor, Math.Max(0, parsed.Build));
                return true;
            }
        }

        return false;
    }

    internal static XrayConfigSchemaMode ResolveSchemaMode(string? detectedVersionLine)
    {
        if (!TryParseXrayVersion(detectedVersionLine, out Version ver))
        {
            return XrayConfigSchemaMode.ModernFlat;
        }

        if (ver < new Version(25, 9, 15))
        {
            return XrayConfigSchemaMode.LegacyNested;
        }

        if (ver < new Version(26, 12, 0))
        {
            return XrayConfigSchemaMode.FlatLegacyMux;
        }

        return XrayConfigSchemaMode.ModernFlat;
    }

    public static async Task<string?> DetectVersionAsync(string? xrayExePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(xrayExePath) || !File.Exists(xrayExePath))
        {
            return null;
        }

        Process? proc = null;
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));

            var psi = new ProcessStartInfo
            {
                FileName = xrayExePath,
                Arguments = "version",
                WorkingDirectory = Path.GetDirectoryName(xrayExePath) ?? AppPaths.ResolveBaseDirectory(),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            proc = Process.Start(psi);
            if (proc is null) return null;

            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);
            await Task.WhenAll(stdoutTask, stderrTask, proc.WaitForExitAsync(timeoutCts.Token));

            if (proc.ExitCode != 0) return null;

            string stdout = await stdoutTask;
            foreach (string rawLine in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim();
                if (line.StartsWith("Xray", StringComparison.OrdinalIgnoreCase))
                {
                    return line;
                }
            }

            return null;
        }
        catch
        {
            try
            {
                if (proc is not null && !proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }
            return null;
        }
        finally
        {
            proc?.Dispose();
        }
    }

    public static async Task<XrayDownloadResult> ImportLocalAsync(
        string sourcePath,
        string? baseDir = null,
        CancellationToken ct = default,
        Func<string, CancellationToken, Task<string?>>? versionDetector = null)
    {
        if (string.IsNullOrWhiteSpace(sourcePath))
        {
            throw new FileNotFoundException(
                AppLocalization.T("找不到所选的 Xray-core 文件。", "Selected Xray-core file not found."),
                sourcePath);
        }
        if (sourcePath.IndexOf(':', 2) >= 0)
        {
            throw new InvalidDataException(
                AppLocalization.T("拒绝导入包含备用数据流 (ADS) 的文件路径。", "Refusing to import path containing an alternate data stream (ADS)."));
        }
        if (!File.Exists(sourcePath))
        {
            throw new FileNotFoundException(
                AppLocalization.T("找不到所选的 Xray-core 文件。", "Selected Xray-core file not found."),
                sourcePath);
        }

        string coresDir = AppPaths.GetCoresDirectory(baseDir);
        Directory.CreateDirectory(coresDir);
        string fullSource = Path.GetFullPath(sourcePath);
        string fullTarget = Path.GetFullPath(AppPaths.GetDefaultXrayExePath(baseDir));
        Func<string, CancellationToken, Task<string?>> detect = versionDetector ?? DetectVersionAsync;

        if (string.Equals(fullSource, fullTarget, StringComparison.OrdinalIgnoreCase))
        {
            if (versionDetector is null && !PeArchitectureDetector.IsValidPeExecutable(fullTarget))
            {
                throw new InvalidOperationException(AppLocalization.T(
                    "所选文件不是有效的 Windows PE 可执行文件 (xray.exe)。",
                    "Selected file is not a valid Windows PE executable (xray.exe)."));
            }
            string? sameVer = await detect(fullTarget, ct);
            if (string.IsNullOrWhiteSpace(sameVer))
            {
                throw new InvalidOperationException(AppLocalization.T(
                    "所选的 xray.exe 无法正常执行版本检查。",
                    "Selected xray.exe failed version check."));
            }
            return new XrayDownloadResult(fullTarget, string.Empty, sameVer, ReplacedWhileInUse: false);
        }

        string tempExePath = Path.Combine(coresDir, $"xray-import-{Guid.NewGuid():N}.exe");
        try
        {
            if (fullSource.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                long zipSize = new FileInfo(fullSource).Length;
                if (zipSize > MaxZipDownloadBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"Xray-core 压缩包大小异常 ({zipSize} bytes)，超出安全上限。",
                        $"Xray-core archive size ({zipSize} bytes) exceeds safety limit."));
                }

                using ZipArchive archive = ZipFile.OpenRead(fullSource);
                if (archive.Entries.Count > MaxZipEntries)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"压缩包内条目数量 ({archive.Entries.Count}) 超出安全上限。",
                        $"Archive entry count ({archive.Entries.Count}) exceeds safety limit."));
                }
                ZipArchiveEntry? exeEntry = archive.Entries.FirstOrDefault(e =>
                    !string.IsNullOrEmpty(e.Name) &&
                    string.Equals(e.Name, AppPaths.XrayExecutableName, StringComparison.OrdinalIgnoreCase));
                if (exeEntry is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        $"压缩包 {Path.GetFileName(fullSource)} 中未包含 xray.exe。",
                        $"Archive {Path.GetFileName(fullSource)} does not contain xray.exe."));
                }

                if (exeEntry.Length > MaxExtractedExeBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"xray.exe 解压大小异常 ({exeEntry.Length} bytes)，超出安全上限。",
                        $"Extracted xray.exe size ({exeEntry.Length} bytes) exceeds safety limit."));
                }

                await ExtractEntryBoundedAsync(exeEntry, tempExePath, MaxExtractedExeBytes, ct);
            }
            else
            {
                long exeSize = new FileInfo(fullSource).Length;
                if (exeSize <= 0 || exeSize > MaxExtractedExeBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"xray.exe 文件大小异常 ({exeSize} bytes)，超出安全上限。",
                        $"Selected xray.exe size ({exeSize} bytes) exceeds safety limit."));
                }

                await using var input = new FileStream(fullSource, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
                await CopyStreamBoundedAsync(input, tempExePath, MaxExtractedExeBytes, ct);
            }

            if (versionDetector is null && !PeArchitectureDetector.IsValidPeExecutable(tempExePath))
            {
                throw new InvalidOperationException(AppLocalization.T(
                    "所选文件不是有效的 Windows PE 可执行文件 (xray.exe)，已保留原有内核文件。",
                    "Selected file is not a valid Windows PE executable (xray.exe); kept the existing binary."));
            }

            string? detected = await detect(tempExePath, ct);
            if (string.IsNullOrWhiteSpace(detected))
            {
                throw new InvalidOperationException(AppLocalization.T(
                    "所选文件不是有效的 xray.exe 或无法执行版本检查，已保留原有内核文件。",
                    "Selected file is not a valid xray.exe or failed version check; kept the existing binary."));
            }

            CleanupStaleBinaries(baseDir);
            bool replacedWhileInUse = ReplaceBinarySafely(tempExePath, fullTarget);
            return new XrayDownloadResult(fullTarget, string.Empty, detected, replacedWhileInUse);
        }
        finally
        {
            try { if (File.Exists(tempExePath)) File.Delete(tempExePath); } catch { }
        }
    }

    public static Task<XrayDownloadResult> DownloadLatestAsync(
        string? baseDir = null,
        IProgress<XrayDownloadProgress>? progress = null,
        CancellationToken ct = default,
        ProxyProfile? downloadProxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null) =>
        DownloadFromReleaseApiAsync(LatestReleaseApiUrl, baseDir, progress, ct,
            downloadProxy, bypassGlobalTun, preferredOutboundInterface, existingXrayCorePath);

    internal static async Task<XrayDownloadResult> DownloadFromReleaseApiAsync(
        string releaseApiUrl,
        string? baseDir = null,
        IProgress<XrayDownloadProgress>? progress = null,
        CancellationToken ct = default,
        ProxyProfile? downloadProxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null,
        Func<string, CancellationToken, Task<string?>>? versionDetector = null)
    {
        string coresDir = AppPaths.GetCoresDirectory(baseDir);
        Directory.CreateDirectory(coresDir);

        string assetName = Environment.Is64BitOperatingSystem
            ? "Xray-windows-64.zip"
            : "Xray-windows-32.zip";

        string tempPathPrefix = Path.Combine(coresDir, $"xray-download-{Guid.NewGuid():N}");
        string tempZipPath = tempPathPrefix + ".zip";
        string targetExePath = AppPaths.GetDefaultXrayExePath(baseDir);
        string tempExePath = tempPathPrefix + ".exe";
        bool isLoopbackApi = IsLoopbackUrl(releaseApiUrl);
        string viaProxyZh = downloadProxy is null ? string.Empty : $"通过代理「{downloadProxy.Name}」";
        string viaProxyEn = downloadProxy is null ? string.Empty : $" via \"{downloadProxy.Name}\"";
        XraySidecarSession? sidecar = null;
        HttpClient? http = null;

        try
        {
            ProxyProfile? transportProxy = downloadProxy;
            bool effectiveBypassTun = bypassGlobalTun;
            if (downloadProxy?.RequiresXrayCore == true)
            {
                string? existingXray = ResolveXrayPath(existingXrayCorePath, baseDir);
                if (existingXray is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选代理节点依赖 Xray-core（VLESS / Trojan / VMess / Shadowsocks），需先存在可用的 xray.exe 才能使用该节点更新；首次下载请选择 SOCKS5 / HTTP / HTTPS 节点或直连。",
                        "The selected proxy requires Xray-core; pick a SOCKS5 / HTTP / HTTPS node or Direct for the initial download."));
                }

                sidecar = await XraySidecarSession.StartSingleAsync(existingXray, downloadProxy,
                    bypassGlobalTun, preferredOutboundInterface, ct);
                transportProxy = sidecar.PrimaryLocalSocksProfile;
                effectiveBypassTun = false;
            }

            http = transportProxy is not null
                ? CreateProxyHttpClient(transportProxy, effectiveBypassTun, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
                : (!isLoopbackApi && bypassGlobalTun
                    ? CreateDirectHttpClient(bypassGlobalTun, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
                    : new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }));
            http.Timeout = TimeSpan.FromMinutes(5);
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AppProxy", "1.0"));
            http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            progress?.Report(new XrayDownloadProgress(
                AppLocalization.T($"正在{viaProxyZh}获取 Xray-core 最新版本信息...", $"Fetching latest Xray-core release{viaProxyEn}..."),
                0,
                null));
            string releaseJson = await ReadBoundedStringAsync(http, releaseApiUrl, MaxReleaseJsonBytes, isLoopbackApi, allowApiHost: true, ct);
            (string versionTag, string downloadUrl, string? dgstUrl, string? assetDigest) = ParseReleaseAsset(releaseJson, assetName);
            ValidateDownloadUrl(downloadUrl, isLoopbackApi);
            if (!string.IsNullOrWhiteSpace(dgstUrl))
            {
                ValidateDownloadUrl(dgstUrl, isLoopbackApi);
            }

            string downloadStage = AppLocalization.T(
                $"正在{viaProxyZh}下载 {assetName} ({versionTag})...",
                $"Downloading {assetName} ({versionTag}){viaProxyEn}...");

            using (HttpResponseMessage resp = await GetWithValidatedRedirectsAsync(http, downloadUrl, isLoopbackApi, allowApiHost: false, ct))
            {
                resp.EnsureSuccessStatusCode();

                long? totalBytes = resp.Content.Headers.ContentLength;
                if (totalBytes.HasValue && totalBytes.Value > MaxZipDownloadBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"Xray-core 压缩包大小异常 ({totalBytes.Value} bytes)，超出安全上限。",
                        $"Xray-core archive size ({totalBytes.Value} bytes) exceeds safety limit."));
                }

                await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct);
                await using var fileStream = new FileStream(tempZipPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

                byte[] buffer = new byte[81920];
                long received = 0;
                progress?.Report(new XrayDownloadProgress(downloadStage, 0, totalBytes));

                while (true)
                {
                    int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                    if (read <= 0) break;
                    received += read;
                    if (received > MaxZipDownloadBytes)
                    {
                        throw new InvalidDataException(AppLocalization.T(
                            "Xray-core 下载体积超出安全上限，已中止。",
                            "Xray-core download exceeded safety size limit and was aborted."));
                    }
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct);
                    progress?.Report(new XrayDownloadProgress(downloadStage, received, totalBytes));
                }
            }

            if (!string.IsNullOrWhiteSpace(dgstUrl))
            {
                progress?.Report(new XrayDownloadProgress(
                    AppLocalization.T("正在校验 Xray-core 压缩包 SHA-256...", "Verifying Xray-core archive SHA-256..."),
                    0,
                    null));
                string dgstText = await ReadBoundedStringAsync(http, dgstUrl, MaxDgstDownloadBytes, isLoopbackApi, allowApiHost: false, ct);
                string? expectedSha256 = ParseSha256FromDgst(dgstText);
                if (string.IsNullOrEmpty(expectedSha256))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        "Xray-core .dgst 校验文件缺少有效的 SHA-256 摘要，已中止安装。",
                        "Xray-core .dgst file is missing a valid SHA-256 digest; installation aborted."));
                }

                string actualSha256 = await ComputeFileSha256Async(tempZipPath, ct);
                if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"Xray-core 压缩包 SHA-256 校验失败（期望 {expectedSha256}，实际 {actualSha256}）。",
                        $"Xray-core SHA-256 verification failed (expected {expectedSha256}, actual {actualSha256})."));
                }
            }
            else if (!string.IsNullOrEmpty(assetDigest))
            {
                progress?.Report(new XrayDownloadProgress(
                    AppLocalization.T("正在校验 Xray-core 压缩包 SHA-256...", "Verifying Xray-core archive SHA-256..."),
                    0,
                    null));
                string actualSha256 = await ComputeFileSha256Async(tempZipPath, ct);
                if (!string.Equals(actualSha256, assetDigest, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"Xray-core 压缩包 SHA-256 校验失败（期望 {assetDigest}，实际 {actualSha256}）。",
                        $"Xray-core SHA-256 verification failed (expected {assetDigest}, actual {actualSha256})."));
                }
            }
            else if (!isLoopbackApi)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "GitHub Release 缺少 .dgst SHA-256 校验文件，已拒绝安装未校验的 xray.exe。",
                    "GitHub Release is missing the .dgst SHA-256 checksum file; refusing to install unverified xray.exe."));
            }

            // A VLESS sidecar may be running the same xray.exe that we are about to replace.
            http.Dispose();
            http = null;
            sidecar?.Dispose();
            sidecar = null;

            progress?.Report(new XrayDownloadProgress(
                AppLocalization.T("正在解压 xray.exe...", "Extracting xray.exe..."),
                0,
                null));

            using (ZipArchive archive = ZipFile.OpenRead(tempZipPath))
            {
                ZipArchiveEntry? exeEntry = archive.Entries.FirstOrDefault(e =>
                    string.Equals(Path.GetFileName(e.FullName), AppPaths.XrayExecutableName, StringComparison.OrdinalIgnoreCase));
                if (exeEntry is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        $"压缩包 {assetName} 中未包含 xray.exe。",
                        $"Archive {assetName} does not contain xray.exe."));
                }

                if (exeEntry.Length > MaxExtractedExeBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"xray.exe 解压大小异常 ({exeEntry.Length} bytes)，超出安全上限。",
                        $"Extracted xray.exe size ({exeEntry.Length} bytes) exceeds safety limit."));
                }

                await ExtractEntryBoundedAsync(exeEntry, tempExePath, MaxExtractedExeBytes, ct);
            }

            // Validate the extracted temp binary BEFORE overwriting any existing working xray.exe.
            progress?.Report(new XrayDownloadProgress(
                AppLocalization.T("正在校验 xray.exe 版本...", "Verifying xray.exe version..."),
                0,
                null));
            string? detected = await (versionDetector ?? DetectVersionAsync)(tempExePath, ct);
            if (string.IsNullOrWhiteSpace(detected))
            {
                throw new InvalidOperationException(AppLocalization.T(
                    "下载的 xray.exe 无法正常执行版本检查，已保留原有内核文件。",
                    "Downloaded xray.exe failed version check; kept the existing binary."));
            }

            CleanupStaleBinaries(baseDir);
            bool replacedWhileInUse = ReplaceBinarySafely(tempExePath, targetExePath);
            return new XrayDownloadResult(targetExePath, versionTag, detected, replacedWhileInUse);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
            try { if (File.Exists(tempZipPath)) File.Delete(tempZipPath); } catch { }
            try { if (File.Exists(tempExePath)) File.Delete(tempExePath); } catch { }
        }
    }

    public static void CleanupStaleBinaries(string? baseDir = null)
    {
        string coresDir = AppPaths.GetCoresDirectory(baseDir);
        if (!Directory.Exists(coresDir))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(coresDir, "*" + AppUpdateService.OldFileSuffix, SearchOption.TopDirectoryOnly))
            {
                try { File.Delete(file); } catch { }
            }

            DateTime cutoffUtc = DateTime.UtcNow.AddMinutes(-10);
            foreach (string pattern in new[] { "xray-download-*", "xray-import-*" })
            {
                foreach (string file in Directory.EnumerateFiles(coresDir, pattern, SearchOption.TopDirectoryOnly))
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) <= cutoffUtc)
                        {
                            File.Delete(file);
                        }
                    }
                    catch { }
                }
            }
        }
        catch
        {
        }
    }

    internal static bool ReplaceBinarySafely(
        string sourceExePath,
        string targetExePath,
        Action<string, string>? finalMove = null)
    {
        if (string.IsNullOrWhiteSpace(sourceExePath) || !File.Exists(sourceExePath))
        {
            throw new FileNotFoundException(
                AppLocalization.T("找不到待替换的 xray.exe 临时文件。", "Staged xray.exe binary not found."),
                sourceExePath);
        }

        if (finalMove is null)
        {
            try
            {
                File.Move(sourceExePath, targetExePath, overwrite: true);
                return false;
            }
            catch (Exception ex) when (
                (ex is UnauthorizedAccessException ||
                 (ex is IOException && ex is not FileNotFoundException && ex is not DirectoryNotFoundException)) &&
                File.Exists(targetExePath))
            {
                // Target xray.exe is likely locked by a running process; fall through to same-volume rename.
            }
        }
        else if (!File.Exists(targetExePath))
        {
            finalMove(sourceExePath, targetExePath);
            return false;
        }

        string oldPath = $"{targetExePath}.{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid().ToString("N")[..6]}{AppUpdateService.OldFileSuffix}";
        File.Move(targetExePath, oldPath, overwrite: false);
        try
        {
            if (finalMove is not null)
            {
                finalMove(sourceExePath, targetExePath);
            }
            else
            {
                File.Move(sourceExePath, targetExePath, overwrite: false);
            }
        }
        catch
        {
            try
            {
                if (!File.Exists(targetExePath) && File.Exists(oldPath))
                {
                    File.Move(oldPath, targetExePath, overwrite: false);
                }
            }
            catch
            {
            }
            throw;
        }

        try
        {
            File.Delete(oldPath);
        }
        catch
        {
        }

        return File.Exists(oldPath);
    }

    private static bool IsLoopbackUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) &&
        (uri.IsLoopback ||
         (IPAddress.TryParse(uri.Host, out IPAddress? ip) && IPAddress.IsLoopback(ip)));

    private static void ValidateDownloadUrl(string url, bool allowLoopbackHttp, bool allowApiHost = false)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            throw new InvalidDataException(AppLocalization.T($"无效的下载 URL: {url}", $"Invalid download URL: {url}"));
        }

        if (allowLoopbackHttp && (uri.IsLoopback || (IPAddress.TryParse(uri.Host, out IPAddress? ip) && IPAddress.IsLoopback(ip))))
        {
            if (uri.Scheme is not ("http" or "https"))
            {
                throw new InvalidDataException(AppLocalization.T($"不支持的下载协议: {uri.Scheme}", $"Unsupported download scheme: {uri.Scheme}"));
            }
            return;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(AppLocalization.T($"拒绝非 HTTPS 下载地址: {url}", $"Refusing non-HTTPS download URL: {url}"));
        }

        string host = uri.Host;
        bool trustedHost =
            string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
            (allowApiHost && string.Equals(host, "api.github.com", StringComparison.OrdinalIgnoreCase));
        if (!trustedHost)
        {
            throw new InvalidDataException(AppLocalization.T($"拒绝来自非信任域名的下载资源: {host}", $"Refusing download from untrusted host: {host}"));
        }
    }

    internal static string? ParseSha256FromDgst(string dgstText)
    {
        if (string.IsNullOrWhiteSpace(dgstText))
        {
            return null;
        }

        foreach (string rawLine in dgstText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            int delimIdx = line.IndexOf('=');
            if (delimIdx < 0)
            {
                delimIdx = line.IndexOf(':');
            }
            if (delimIdx <= 0)
            {
                continue;
            }

            string algo = line[..delimIdx].Trim();
            int parenIdx = algo.IndexOf('(');
            if (parenIdx > 0 && algo.EndsWith(')'))
            {
                algo = algo[..parenIdx].Trim();
            }

            bool isSha256 =
                string.Equals(algo, "SHA2-256", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(algo, "SHA256", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(algo, "SHA-256", StringComparison.OrdinalIgnoreCase);
            if (!isSha256)
            {
                continue;
            }

            string hex = line[(delimIdx + 1)..].Trim();
            if (hex.Length == 64 && hex.All(Uri.IsHexDigit))
            {
                return hex.ToLowerInvariant();
            }
        }

        return null;
    }

    private static async Task<string> ComputeFileSha256Async(string filePath, CancellationToken ct)
    {
        await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        byte[] hash = await SHA256.HashDataAsync(fs, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static async Task ExtractEntryBoundedAsync(
        ZipArchiveEntry entry,
        string destinationPath,
        long maxBytes,
        CancellationToken ct)
    {
        await using Stream input = entry.Open();
        await CopyStreamBoundedAsync(input, destinationPath, maxBytes, ct);
    }

    private static async Task CopyStreamBoundedAsync(
        Stream input,
        string destinationPath,
        long maxBytes,
        CancellationToken ct)
    {
        await using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        byte[] buffer = new byte[81920];
        long total = 0;
        while (true)
        {
            int read = await input.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
            if (read <= 0) break;
            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "xray.exe 文件体积超出安全上限，已中止。",
                    "xray.exe size exceeded safety limit and was aborted."));
            }
            await output.WriteAsync(buffer.AsMemory(0, read), ct);
        }
    }

    private static (string VersionTag, string DownloadUrl, string? DgstUrl, string? AssetDigest) ParseReleaseAsset(string releaseJson, string assetName)
    {
        using JsonDocument doc = JsonDocument.Parse(releaseJson);
        JsonElement root = doc.RootElement;
        string versionTag = root.TryGetProperty("tag_name", out JsonElement tag) && tag.ValueKind == JsonValueKind.String
            ? tag.GetString() ?? string.Empty
            : string.Empty;

        string? downloadUrl = null;
        string? dgstUrl = null;
        string? assetDigest = null;
        string dgstName = assetName + ".dgst";

        if (root.TryGetProperty("assets", out JsonElement assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement asset in assets.EnumerateArray())
            {
                string? name = asset.TryGetProperty("name", out JsonElement n) ? n.GetString() : null;
                string? url = asset.TryGetProperty("browser_download_url", out JsonElement u) ? u.GetString() : null;
                if (string.IsNullOrWhiteSpace(url)) continue;

                if (string.Equals(name, assetName, StringComparison.OrdinalIgnoreCase))
                {
                    downloadUrl = url;
                    if (asset.TryGetProperty("digest", out JsonElement d) && d.ValueKind == JsonValueKind.String)
                    {
                        assetDigest = ParseSha256FromDgst(d.GetString() ?? string.Empty);
                    }
                }
                else if (string.Equals(name, dgstName, StringComparison.OrdinalIgnoreCase))
                {
                    dgstUrl = url;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(downloadUrl))
        {
            return (versionTag, downloadUrl, dgstUrl, assetDigest);
        }

        throw new InvalidOperationException(AppLocalization.T(
            $"未在 GitHub Release 中找到 {assetName} 下载资源。",
            $"Could not find {assetName} in the GitHub Release assets."));
    }

    private const long MaxReleaseJsonBytes = 2 * 1024 * 1024;
    private const long MaxDgstDownloadBytes = 64 * 1024;
    private const int MaxDownloadRedirects = 5;

    private static async Task<HttpResponseMessage> GetWithValidatedRedirectsAsync(
        HttpClient http,
        string initialUrl,
        bool isLoopbackApi,
        bool allowApiHost,
        CancellationToken ct)
    {
        ValidateDownloadUrl(initialUrl, isLoopbackApi, allowApiHost);
        var currentUri = new Uri(initialUrl, UriKind.Absolute);

        for (int hop = 0; hop <= MaxDownloadRedirects; hop++)
        {
            HttpResponseMessage resp = await http.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, ct);
            int status = (int)resp.StatusCode;
            if (status is not (301 or 302 or 303 or 307 or 308))
            {
                return resp;
            }

            Uri? location = resp.Headers.Location;
            resp.Dispose();
            if (location is null)
            {
                throw new InvalidDataException(AppLocalization.T("下载重定向响应缺少 Location 头。", "Download redirect is missing Location header."));
            }

            if (hop == MaxDownloadRedirects)
            {
                throw new InvalidDataException(AppLocalization.T("下载重定向次数超过上限。", "Download exceeded maximum redirect count."));
            }

            Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
            if (string.Equals(currentUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(nextUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(AppLocalization.T("拒绝将 HTTPS 下载降级重定向到 HTTP。", "Refusing HTTPS-to-HTTP downgrade redirect during download."));
            }

            ValidateDownloadUrl(nextUri.AbsoluteUri, isLoopbackApi, allowApiHost);
            currentUri = nextUri;
        }

        throw new InvalidDataException(AppLocalization.T("下载重定向次数超过上限。", "Download exceeded maximum redirect count."));
    }

    private static async Task<string> ReadBoundedStringAsync(
        HttpClient http,
        string url,
        long maxBytes,
        bool isLoopbackApi,
        bool allowApiHost,
        CancellationToken ct)
    {
        using HttpResponseMessage resp = await GetWithValidatedRedirectsAsync(http, url, isLoopbackApi, allowApiHost, ct);
        resp.EnsureSuccessStatusCode();

        if (resp.Content.Headers.ContentLength is long cl && cl > maxBytes)
        {
            throw new InvalidDataException(AppLocalization.T("响应体积超出安全上限。", "Response exceeds safety size limit."));
        }

        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        byte[] buf = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct);
            if (read <= 0) break;
            if (ms.Length + read > maxBytes)
            {
                throw new InvalidDataException(AppLocalization.T("响应体积超出安全上限。", "Response exceeds safety size limit."));
            }
            ms.Write(buf, 0, read);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    internal static HttpClient CreateDirectHttpClient(
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        bool allowAutoRedirect = true,
        bool useCookies = true,
        Func<IPAddress, bool>? ipValidator = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = allowAutoRedirect,
            UseCookies = useCookies,
            ConnectCallback = async (context, token) =>
            {
                string host = context.DnsEndPoint.Host;
                int port = context.DnsEndPoint.Port;
                IPAddress? vettedIp = null;

                if (ipValidator is not null)
                {
                    if (IPAddress.TryParse(host, out IPAddress? literal))
                    {
                        if (!ipValidator(literal))
                        {
                            throw new InvalidDataException(AppLocalization.T($"拒绝连接到内网或本地地址: {host}", $"Refusing connection to local/private host: {host}"));
                        }
                        vettedIp = literal;
                    }
                    else
                    {
                        IPAddress[] resolved;
                        OutboundInterfaceInfo? outbound = bypassGlobalTun
                            ? PhysicalNetworkSelector.ResolveBestOutboundInterface(preferredOutboundInterface)
                            : null;
                        resolved = outbound is not null
                            ? await PhysicalDnsResolver.ResolveAsync(host, outbound, token)
                            : await Dns.GetHostAddressesAsync(host, token);
                        if (resolved.Length == 0)
                        {
                            throw new SocketException((int)SocketError.HostNotFound);
                        }
                        foreach (IPAddress candidateIp in resolved)
                        {
                            if (!ipValidator(candidateIp))
                            {
                                throw new InvalidDataException(AppLocalization.T($"域名 {host} 解析到受限地址 {candidateIp}，已拒绝连接。", $"Host {host} resolved to disallowed address {candidateIp}; connection refused."));
                            }
                        }
                        vettedIp = resolved[0];
                    }
                }

                TcpClient client = await OutboundSocketConnector.ConnectAsync(
                    host,
                    port,
                    vettedIp,
                    bypassGlobalTun,
                    preferredOutboundInterface,
                    token);
                try
                {
                    return new OwnedTunnelStream(client.GetStream(), client);
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true);
    }

    internal static HttpClient CreateProxyHttpClient(
        ProxyProfile transportProxy,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        bool allowAutoRedirect = true,
        bool useCookies = true)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = allowAutoRedirect,
            UseCookies = useCookies,
            ConnectCallback = async (context, token) =>
            {
                TcpClient client = await OutboundSocketConnector.ConnectAsync(transportProxy.Host,
                    transportProxy.Port, null, bypassGlobalTun, preferredOutboundInterface, token);
                try
                {
                    Stream stream = client.GetStream();
                    string host = context.DnsEndPoint.Host;
                    int port = context.DnsEndPoint.Port;
                    if (transportProxy.Protocol == ProxyProtocol.Socks5)
                    {
                        await Socks5TunnelClient.ConnectAsync(stream, transportProxy, host, port, null, token);
                    }
                    else
                    {
                        stream = await HttpConnectTunnelClient.ConnectAsync(stream, transportProxy, host, port, token);
                    }

                    return new OwnedTunnelStream(stream, client);
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true);
    }

    private sealed class OwnedTunnelStream(Stream tunnel, TcpClient client) : Stream
    {
        private int _disposed;

        public override bool CanRead => tunnel.CanRead;
        public override bool CanWrite => tunnel.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() => tunnel.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => tunnel.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => tunnel.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => tunnel.Read(buffer);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            tunnel.ReadAsync(buffer, offset, count, cancellationToken);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            tunnel.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => tunnel.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => tunnel.Write(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            tunnel.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            tunnel.WriteAsync(buffer, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { tunnel.Dispose(); }
                finally { client.Dispose(); }
            }
            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { await tunnel.DisposeAsync().ConfigureAwait(false); }
                finally { client.Dispose(); }
            }
            GC.SuppressFinalize(this);
        }
    }
}
