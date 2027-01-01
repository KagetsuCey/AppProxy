using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record AppUpdateCheckResult(
    string CurrentVersion,
    string LatestVersion,
    bool IsUpdateAvailable,
    string ReleaseUrl,
    string ReleaseNotes,
    DateTimeOffset? PublishedAt,
    string? PortableZipUrl,
    string? PortableZipName,
    string? SetupExeUrl,
    string? SetupExeName,
    string? ChecksumsUrl,
    bool IsPortableInstall,
    int RunningBridgeCount,
    string? LatestXrayTag,
    string? LocalXrayVersion,
    bool IsXrayUpdateAvailable);

public sealed record AppUpdateDownloadResult(
    string FilePath,
    string ExpectedSha256,
    string ActualSha256,
    bool Verified);

public sealed record PortableUpdateStagingResult(
    string StagingDir,
    IReadOnlyList<string> RelativeFiles);

public sealed record PortableUpdaterLaunchInfo(
    string ScriptPath,
    string ConfigPath,
    string StagingDir,
    string RollbackDir,
    string ErrorLogPath);

/// <summary>
/// Checks GitHub Releases for AppProxy and optional Xray-core updates, warns about running
/// AppProxy.Bridge.exe instances for portable upgrades, and downloads assets with mandatory SHA-256 verification.
/// </summary>
public static class AppUpdateService
{
    public const string AppReleaseApiUrl = "https://api.github.com/repos/KagetsuCey/AppProxy/releases/latest";
    public const string XrayReleaseApiUrl = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
    public const string UpdatesFolderName = "updates";
    public const string OldFileSuffix = ".appproxy-old";
    public const string LastUpdateErrorFileName = "last-update-error.txt";
    private const long MaxReleaseJsonBytes = 2L * 1024 * 1024;
    private const long MaxChecksumsBytes = 256L * 1024;
    private const long MaxAssetBytes = 256L * 1024 * 1024;
    private const long MaxExtractedTotalBytes = 512L * 1024 * 1024;
    private const int MaxExtractedEntries = 2000;

    public static bool DetectIsPortableInstall(string? baseDir = null)
    {
        string root = AppPaths.ResolveBaseDirectory(baseDir);
        return !File.Exists(Path.Combine(root, "unins000.exe"));
    }

    public static int CountRunningBridgeProcesses(string? baseDir = null)
    {
        string root = AppPaths.ResolveBaseDirectory(baseDir);
        int count = 0;
        try
        {
            foreach (Process proc in Process.GetProcessesByName("AppProxy.Bridge"))
            {
                using (proc)
                {
                    try
                    {
                        if (proc.HasExited) continue;
                        string? exePath = proc.MainModule?.FileName;
                        if (string.IsNullOrWhiteSpace(exePath)) continue;
                        if (Path.GetFullPath(exePath).StartsWith(root, StringComparison.OrdinalIgnoreCase))
                        {
                            count++;
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }
        return count;
    }

    public static int CompareSemanticVersions(string? a, string? b)
    {
        var (aNums, aPre) = ParseVersionParts(a);
        var (bNums, bPre) = ParseVersionParts(b);
        int len = Math.Max(aNums.Length, bNums.Length);
        for (int i = 0; i < len; i++)
        {
            int av = i < aNums.Length ? aNums[i] : 0;
            int bv = i < bNums.Length ? bNums[i] : 0;
            if (av != bv) return av.CompareTo(bv);
        }

        if (string.IsNullOrEmpty(aPre) && string.IsNullOrEmpty(bPre)) return 0;
        if (string.IsNullOrEmpty(aPre)) return 1;
        if (string.IsNullOrEmpty(bPre)) return -1;
        return string.Compare(aPre, bPre, StringComparison.OrdinalIgnoreCase);
    }

    private static (int[] Numbers, string PreRelease) ParseVersionParts(string? raw)
    {
        string v = (raw ?? string.Empty).Trim();
        if (v.StartsWith('v') || v.StartsWith('V')) v = v[1..];
        int plus = v.IndexOf('+');
        if (plus >= 0) v = v[..plus];
        string pre = string.Empty;
        int dash = v.IndexOf('-');
        if (dash >= 0)
        {
            pre = v[(dash + 1)..];
            v = v[..dash];
        }
        // Handle strings like "Xray 25.1.30 ..." by taking first numeric token.
        if (v.Contains(' '))
        {
            foreach (string token in v.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (token.Length > 0 && char.IsDigit(token[0]))
                {
                    v = token;
                    break;
                }
            }
        }
        string[] segs = v.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var nums = new List<int>(segs.Length);
        foreach (string s in segs)
        {
            nums.Add(int.TryParse(s, out int n) ? n : 0);
        }
        return ([.. nums], pre);
    }

    public static bool TryParseSha256ForFile(string checksumsText, string fileName, out string sha256Hex)
    {
        sha256Hex = string.Empty;
        if (string.IsNullOrWhiteSpace(checksumsText) || string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        foreach (string rawLine in checksumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length < 65) continue;
            string[] parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            string hash = parts[0].Trim();
            string name = parts[^1].Trim().TrimStart('*');
            if (hash.Length == 64 && hash.All(Uri.IsHexDigit) &&
                string.Equals(Path.GetFileName(name), Path.GetFileName(fileName), StringComparison.OrdinalIgnoreCase))
            {
                sha256Hex = hash.ToLowerInvariant();
                return true;
            }
        }
        return false;
    }

    public static Task<AppUpdateCheckResult> CheckForUpdatesAsync(
        string currentVersion,
        string? baseDir = null,
        ProxyProfile? proxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null,
        CancellationToken ct = default) =>
        CheckForUpdatesFromApiAsync(
            currentVersion,
            AppReleaseApiUrl,
            XrayReleaseApiUrl,
            baseDir,
            proxy,
            bypassGlobalTun,
            preferredOutboundInterface,
            existingXrayCorePath,
            ct);

    internal static async Task<AppUpdateCheckResult> CheckForUpdatesFromApiAsync(
        string currentVersion,
        string appReleaseApiUrl,
        string? xrayReleaseApiUrl,
        string? baseDir = null,
        ProxyProfile? proxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null,
        CancellationToken ct = default)
    {
        bool isLoopback = IsLoopbackUrl(appReleaseApiUrl);
        XraySidecarSession? sidecar = null;
        HttpClient? http = null;
        try
        {
            (http, sidecar) = await CreateHttpClientAsync(
                proxy, isLoopback, bypassGlobalTun, preferredOutboundInterface, existingXrayCorePath, baseDir, ct);
            http.Timeout = TimeSpan.FromSeconds(30);

            string appJson = await ReadBoundedStringAsync(http, appReleaseApiUrl, MaxReleaseJsonBytes, isLoopback, allowApiHost: true, ct);
            using JsonDocument doc = JsonDocument.Parse(appJson);
            JsonElement root = doc.RootElement;

            string tag = root.TryGetProperty("tag_name", out JsonElement tagEl) ? (tagEl.GetString() ?? string.Empty) : string.Empty;
            string htmlUrl = root.TryGetProperty("html_url", out JsonElement urlEl) ? (urlEl.GetString() ?? string.Empty) : string.Empty;
            string body = root.TryGetProperty("body", out JsonElement bodyEl) ? (bodyEl.GetString() ?? string.Empty) : string.Empty;
            DateTimeOffset? publishedAt = null;
            if (root.TryGetProperty("published_at", out JsonElement pubEl) &&
                DateTimeOffset.TryParse(pubEl.GetString(), out DateTimeOffset dt))
            {
                publishedAt = dt;
            }

            string? zipUrl = null, zipName = null, setupUrl = null, setupName = null, checksumsUrl = null;
            if (root.TryGetProperty("assets", out JsonElement assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement asset in assetsEl.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out JsonElement nameEl) ? (nameEl.GetString() ?? string.Empty) : string.Empty;
                    string dl = asset.TryGetProperty("browser_download_url", out JsonElement dlEl) ? (dlEl.GetString() ?? string.Empty) : string.Empty;
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(dl)) continue;

                    if (name.EndsWith("portable.zip", StringComparison.OrdinalIgnoreCase) ||
                        (zipUrl is null && name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)))
                    {
                        zipUrl = dl;
                        zipName = name;
                    }
                    else if (name.EndsWith("setup.exe", StringComparison.OrdinalIgnoreCase) ||
                             (setupUrl is null && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
                    {
                        setupUrl = dl;
                        setupName = name;
                    }
                    else if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = dl;
                    }
                }
            }

            string? latestXrayTag = null;
            string? localXrayVer = null;
            bool xrayUpdateAvailable = false;
            string? resolvedXray = XrayCoreManager.ResolveXrayPath(existingXrayCorePath, baseDir);
            if (!string.IsNullOrWhiteSpace(resolvedXray) && !string.IsNullOrWhiteSpace(xrayReleaseApiUrl))
            {
                localXrayVer = await XrayCoreManager.DetectVersionAsync(resolvedXray, ct);
                try
                {
                    bool isXrayLoopback = IsLoopbackUrl(xrayReleaseApiUrl);
                    string xrayJson = await ReadBoundedStringAsync(http, xrayReleaseApiUrl, MaxReleaseJsonBytes, isXrayLoopback, allowApiHost: true, ct);
                    using JsonDocument xDoc = JsonDocument.Parse(xrayJson);
                    if (xDoc.RootElement.TryGetProperty("tag_name", out JsonElement xTagEl))
                    {
                        latestXrayTag = xTagEl.GetString();
                        if (!string.IsNullOrWhiteSpace(latestXrayTag) && !string.IsNullOrWhiteSpace(localXrayVer))
                        {
                            xrayUpdateAvailable = CompareSemanticVersions(latestXrayTag, localXrayVer) > 0;
                        }
                    }
                }
                catch
                {
                }
            }

            bool isUpdateAvailable = !string.IsNullOrWhiteSpace(tag) && CompareSemanticVersions(tag, currentVersion) > 0;
            bool isPortable = DetectIsPortableInstall(baseDir);
            int runningBridges = CountRunningBridgeProcesses(baseDir);
            string safeReleaseUrl = SanitizeReleaseUrl(htmlUrl);

            return new AppUpdateCheckResult(
                CurrentVersion: currentVersion,
                LatestVersion: string.IsNullOrWhiteSpace(tag) ? currentVersion : tag,
                IsUpdateAvailable: isUpdateAvailable,
                ReleaseUrl: safeReleaseUrl,
                ReleaseNotes: body,
                PublishedAt: publishedAt,
                PortableZipUrl: zipUrl,
                PortableZipName: zipName,
                SetupExeUrl: setupUrl,
                SetupExeName: setupName,
                ChecksumsUrl: checksumsUrl,
                IsPortableInstall: isPortable,
                RunningBridgeCount: runningBridges,
                LatestXrayTag: latestXrayTag,
                LocalXrayVersion: localXrayVer,
                IsXrayUpdateAvailable: xrayUpdateAvailable);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
        }
    }

    public static async Task<AppUpdateDownloadResult> DownloadAndVerifyAssetAsync(
        string assetUrl,
        string assetFileName,
        string checksumsUrl,
        string? baseDir = null,
        ProxyProfile? proxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null,
        IProgress<XrayDownloadProgress>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(assetUrl) || string.IsNullOrWhiteSpace(assetFileName))
        {
            throw new InvalidOperationException("Update asset URL or filename is missing.");
        }
        if (string.IsNullOrWhiteSpace(checksumsUrl))
        {
            throw new InvalidDataException(AppLocalization.T(
                "Release 缺少 SHA256SUMS.txt 校验文件，已拒绝下载未校验的安装包。",
                "Release is missing SHA256SUMS.txt; refusing to download unverified package."));
        }

        string safeName = Path.GetFileName(assetFileName);
        string updatesDir = Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName);
        Directory.CreateDirectory(updatesDir);
        string targetPath = Path.Combine(updatesDir, safeName);
        string tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";

        bool isLoopback = IsLoopbackUrl(assetUrl) && IsLoopbackUrl(checksumsUrl);
        ValidateUrl(assetUrl, isLoopback, allowApiHost: false);
        ValidateUrl(checksumsUrl, isLoopback, allowApiHost: false);

        XraySidecarSession? sidecar = null;
        HttpClient? http = null;
        try
        {
            (http, sidecar) = await CreateHttpClientAsync(
                proxy, isLoopback, bypassGlobalTun, preferredOutboundInterface, existingXrayCorePath, baseDir, ct);
            http.Timeout = TimeSpan.FromMinutes(10);

            progress?.Report(new XrayDownloadProgress(
                AppLocalization.T($"正在下载 {safeName}...", $"Downloading {safeName}..."),
                0, null));

            using (HttpResponseMessage resp = await GetWithValidatedRedirectsAsync(http, assetUrl, isLoopback, allowApiHost: false, ct))
            {
                resp.EnsureSuccessStatusCode();
                long? totalBytes = resp.Content.Headers.ContentLength;
                if (totalBytes.HasValue && totalBytes.Value > MaxAssetBytes)
                {
                    throw new InvalidDataException(AppLocalization.T("更新包体积超出安全上限。", "Update package exceeds safety size limit."));
                }

                await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct);
                await using var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                byte[] buffer = new byte[81920];
                long received = 0;
                while (true)
                {
                    int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                    if (read <= 0) break;
                    received += read;
                    if (received > MaxAssetBytes)
                    {
                        throw new InvalidDataException(AppLocalization.T("更新包体积超出安全上限，已中止。", "Update download exceeded safety limit."));
                    }
                    await fs.WriteAsync(buffer.AsMemory(0, read), ct);
                    progress?.Report(new XrayDownloadProgress(
                        AppLocalization.T($"正在下载 {safeName}...", $"Downloading {safeName}..."),
                        received, totalBytes));
                }
            }

            progress?.Report(new XrayDownloadProgress(
                AppLocalization.T("正在校验 SHA-256...", "Verifying SHA-256..."),
                0, null));
            string checksums = await ReadBoundedStringAsync(http, checksumsUrl, MaxChecksumsBytes, isLoopback, allowApiHost: false, ct);
            if (!TryParseSha256ForFile(checksums, safeName, out string expectedSha))
            {
                throw new InvalidDataException(AppLocalization.T(
                    $"SHA256SUMS.txt 中未找到 {safeName} 的有效校验值。",
                    $"SHA256SUMS.txt is missing a valid digest for {safeName}."));
            }

            string actualSha;
            await using (var fs = new FileStream(tempPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true))
            {
                byte[] hash = await SHA256.HashDataAsync(fs, ct);
                actualSha = Convert.ToHexString(hash).ToLowerInvariant();
            }

            if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(AppLocalization.T(
                    $"SHA-256 校验失败（期望 {expectedSha}，实际 {actualSha}），已删除损坏文件。",
                    $"SHA-256 verification failed (expected {expectedSha}, actual {actualSha}); deleted file."));
            }

            File.Move(tempPath, targetPath, overwrite: true);
            return new AppUpdateDownloadResult(targetPath, expectedSha, actualSha, Verified: true);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
        }
    }

    private static async Task<(HttpClient Client, XraySidecarSession? Sidecar)> CreateHttpClientAsync(
        ProxyProfile? proxy,
        bool isLoopback,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        string? existingXrayCorePath,
        string? baseDir,
        CancellationToken ct)
    {
        ProxyProfile? transportProxy = proxy;
        bool effectiveBypass = bypassGlobalTun;
        XraySidecarSession? sidecar = null;
        if (proxy?.RequiresXrayCore == true)
        {
            string? xrayExe = XrayCoreManager.ResolveXrayPath(existingXrayCorePath, baseDir)
                ?? throw new InvalidOperationException(AppLocalization.T(
                    "所选节点依赖 Xray-core，请先配置或下载 xray.exe。",
                    "Selected proxy requires Xray-core; configure or download xray.exe first."));
            sidecar = await XraySidecarSession.StartSingleAsync(xrayExe, proxy, bypassGlobalTun, preferredOutboundInterface, ct);
            transportProxy = sidecar.PrimaryLocalSocksProfile;
            effectiveBypass = false;
        }

        HttpClient client = transportProxy is not null
            ? XrayCoreManager.CreateProxyHttpClient(transportProxy, effectiveBypass, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
            : (!isLoopback && bypassGlobalTun
                ? XrayCoreManager.CreateDirectHttpClient(bypassGlobalTun, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
                : new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }));
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AppProxy", "1.0"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return (client, sidecar);
    }

    private static bool IsLoopbackUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) &&
        (uri.IsLoopback ||
         string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase));

    public const string OfficialReleasesPageUrl = "https://github.com/KagetsuCey/AppProxy/releases/latest";

    public static string SanitizeReleaseUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return OfficialReleasesPageUrl;
        }
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase) ||
            !uri.AbsolutePath.StartsWith("/KagetsuCey/AppProxy/", StringComparison.OrdinalIgnoreCase))
        {
            return OfficialReleasesPageUrl;
        }
        return uri.AbsoluteUri;
    }

    internal static void ValidateUrl(string url, bool allowLoopback, bool allowApiHost = false)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            throw new InvalidDataException(AppLocalization.T($"无效的更新地址: {url}", $"Invalid update URL: {url}"));
        }
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidDataException(AppLocalization.T($"拒绝包含凭据的更新地址: {url}", $"Refusing update URL with user info: {url}"));
        }
        if (allowLoopback && IsLoopbackUrl(url))
        {
            if (uri.Scheme is not ("http" or "https"))
            {
                throw new InvalidDataException(AppLocalization.T($"不支持的更新协议: {uri.Scheme}", $"Unsupported update scheme: {uri.Scheme}"));
            }
            return;
        }
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(AppLocalization.T($"拒绝非 HTTPS 更新地址: {url}", $"Refusing non-HTTPS update URL: {url}"));
        }
        string host = uri.Host;
        bool trustedHost =
            string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
            (allowApiHost && string.Equals(host, "api.github.com", StringComparison.OrdinalIgnoreCase));
        if (!trustedHost)
        {
            throw new InvalidDataException(AppLocalization.T(
                $"拒绝来自非信任域名的更新资源: {host}",
                $"Refusing update resource from untrusted host: {host}"));
        }
    }

    private static async Task<HttpResponseMessage> GetWithValidatedRedirectsAsync(
        HttpClient http,
        string url,
        bool allowLoopback,
        bool allowApiHost,
        CancellationToken ct)
    {
        string current = url;
        for (int hops = 0; hops < 6; hops++)
        {
            ValidateUrl(current, allowLoopback, allowApiHost);
            var currentUri = new Uri(current, UriKind.Absolute);
            HttpResponseMessage resp = await http.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, ct);
            int code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308 && resp.Headers.Location is { } loc)
            {
                Uri next = loc.IsAbsoluteUri ? loc : new Uri(currentUri, loc);
                resp.Dispose();
                if (string.Equals(currentUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(next.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        "拒绝从 HTTPS 降级重定向至 HTTP。",
                        "Refusing HTTPS to HTTP downgrade redirect."));
                }
                current = next.AbsoluteUri;
                continue;
            }
            return resp;
        }
        throw new InvalidDataException("Too many redirects while fetching update.");
    }

    private static async Task<string> ReadBoundedStringAsync(
        HttpClient http,
        string url,
        long maxBytes,
        bool allowLoopback,
        bool allowApiHost,
        CancellationToken ct)
    {
        using HttpResponseMessage resp = await GetWithValidatedRedirectsAsync(http, url, allowLoopback, allowApiHost, ct);
        resp.EnsureSuccessStatusCode();
        await using Stream stream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        byte[] buf = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct);
            if (read <= 0) break;
            if (ms.Length + read > maxBytes)
            {
                throw new InvalidDataException("Update response exceeded safety size limit.");
            }
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public static bool CanWriteToDirectory(string? baseDir = null)
    {
        string root = AppPaths.ResolveBaseDirectory(baseDir);
        string probe = Path.Combine(root, $".appproxy-write-test.{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(root);
            using (File.Create(probe, 1, FileOptions.DeleteOnClose))
            {
            }
            return true;
        }
        catch
        {
            try { if (File.Exists(probe)) File.Delete(probe); } catch { }
            return false;
        }
    }

    public static void CleanupStaleUpdateArtifacts(string? baseDir = null)
    {
        string root = AppPaths.ResolveBaseDirectory(baseDir);
        foreach (var (dir, option) in new[]
                 {
                     (root, SearchOption.TopDirectoryOnly),
                     (Path.Combine(root, AppPaths.NativeFolderName), SearchOption.AllDirectories),
                     (Path.Combine(root, AppPaths.ExtensionFolderName), SearchOption.AllDirectories)
                 })
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*" + OldFileSuffix, option))
                {
                    try { File.Delete(file); } catch { }
                }
            }
            catch
            {
            }
        }

        XrayCoreManager.CleanupStaleBinaries(baseDir);

        string updatesDir = Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName);
        if (!Directory.Exists(updatesDir)) return;
        DateTime cutoffUtc = DateTime.UtcNow.AddMinutes(-10);
        try
        {
            foreach (string subDir in Directory.EnumerateDirectories(updatesDir))
            {
                string name = Path.GetFileName(subDir);
                if (!name.StartsWith("staging-", StringComparison.OrdinalIgnoreCase) &&
                    !name.StartsWith("rollback-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                try
                {
                    if (Directory.GetLastWriteTimeUtc(subDir) <= cutoffUtc)
                    {
                        Directory.Delete(subDir, recursive: true);
                    }
                }
                catch
                {
                }
            }

            foreach (string file in Directory.EnumerateFiles(updatesDir, "apply-update-*"))
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(file) <= cutoffUtc)
                    {
                        File.Delete(file);
                    }
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
    }

    public static string? ReadAndClearLastUpdateError(string? baseDir = null)
    {
        string path = Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName, LastUpdateErrorFileName);
        try
        {
            if (!File.Exists(path)) return null;
            string text = File.ReadAllText(path, Encoding.UTF8).Trim();
            File.Delete(path);
            return string.IsNullOrWhiteSpace(text) ? null : text;
        }
        catch
        {
            return null;
        }
    }

    public static async Task<bool> VerifyFileSha256Async(string filePath, string expectedSha256, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath) ||
            string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Trim().Length != 64)
        {
            return false;
        }

        await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        byte[] hash = await SHA256.HashDataAsync(fs, ct);
        string actual = Convert.ToHexString(hash);
        return string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    public static PortableUpdateStagingResult StagePortableUpdateFromZip(string zipPath, string? baseDir = null)
    {
        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
        {
            throw new FileNotFoundException(AppLocalization.T("找不到便携版更新包。", "Portable update archive not found."), zipPath);
        }

        string updatesDir = Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName);
        Directory.CreateDirectory(updatesDir);
        string stamp = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..23];
        string stagingDir = Path.GetFullPath(Path.Combine(updatesDir, $"staging-{stamp}"));
        Directory.CreateDirectory(stagingDir);
        string stagingPrefix = stagingDir.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

        try
        {
            using ZipArchive archive = ZipFile.OpenRead(zipPath);
            if (archive.Entries.Count > MaxExtractedEntries)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "更新包内文件数量超出安全上限。",
                    "Update archive contains too many entries."));
            }

            var fileEntries = new List<(ZipArchiveEntry Entry, string NormalizedPath)>();
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string raw = entry.FullName.Replace('\\', '/');
                if (string.IsNullOrEmpty(raw) || raw.EndsWith('/')) continue;
                if (raw.StartsWith('/') || raw.Contains(':') || raw.Split('/').Any(seg => seg == ".."))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"更新包包含不安全的路径: {entry.FullName}",
                        $"Update archive contains unsafe path: {entry.FullName}"));
                }
                fileEntries.Add((entry, raw));
            }

            if (fileEntries.Count == 0)
            {
                throw new InvalidDataException(AppLocalization.T("更新包为空。", "Update archive is empty."));
            }

            // Strip a single shared top-level directory (e.g. "AppProxy/") produced by package.ps1.
            string? commonTop = null;
            bool allShareTop = true;
            foreach (var (_, norm) in fileEntries)
            {
                int slash = norm.IndexOf('/');
                if (slash <= 0)
                {
                    allShareTop = false;
                    break;
                }
                string top = norm[..slash];
                if (commonTop is null) commonTop = top;
                else if (!string.Equals(commonTop, top, StringComparison.OrdinalIgnoreCase))
                {
                    allShareTop = false;
                    break;
                }
            }
            string stripPrefix = allShareTop && commonTop is not null ? commonTop + "/" : string.Empty;

            var relativeFiles = new List<string>(fileEntries.Count);
            long totalExtracted = 0;
            byte[] buf = new byte[81920];

            foreach (var (entry, norm) in fileEntries)
            {
                string rel = !string.IsNullOrEmpty(stripPrefix) && norm.StartsWith(stripPrefix, StringComparison.OrdinalIgnoreCase)
                    ? norm[stripPrefix.Length..]
                    : norm;
                rel = rel.TrimStart('/');
                if (string.IsNullOrEmpty(rel)) continue;

                // Never overwrite user data or configuration inside portable updates.
                if (rel.StartsWith("data/", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(rel, "data", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(rel, "config.json", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string winRel = rel.Replace('/', Path.DirectorySeparatorChar);
                string destPath = Path.GetFullPath(Path.Combine(stagingDir, winRel));
                if (!destPath.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(AppLocalization.T(
                        $"更新包路径越界: {entry.FullName}",
                        $"Update archive path escapes staging directory: {entry.FullName}"));
                }

                string? destParent = Path.GetDirectoryName(destPath);
                if (!string.IsNullOrEmpty(destParent))
                {
                    Directory.CreateDirectory(destParent);
                }

                using Stream src = entry.Open();
                using var dst = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920);
                while (true)
                {
                    int n = src.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    totalExtracted += n;
                    if (totalExtracted > MaxExtractedTotalBytes)
                    {
                        throw new InvalidDataException(AppLocalization.T(
                            "更新包解压总体积超出安全上限，已中止。",
                            "Extracted update size exceeded safety limit."));
                    }
                    dst.Write(buf, 0, n);
                }

                relativeFiles.Add(winRel);
            }

            if (!File.Exists(Path.Combine(stagingDir, "AppProxy.UI.exe")) ||
                !File.Exists(Path.Combine(stagingDir, AppPaths.BridgeExecutableName)))
            {
                throw new InvalidDataException(AppLocalization.T(
                    "便携版更新包缺少 AppProxy.UI.exe 或 AppProxy.Bridge.exe。",
                    "Portable update archive is missing AppProxy.UI.exe or AppProxy.Bridge.exe."));
            }

            return new PortableUpdateStagingResult(stagingDir, relativeFiles);
        }
        catch
        {
            try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, recursive: true); } catch { }
            throw;
        }
    }

    public static PortableUpdaterLaunchInfo PreparePortableUpdaterScript(
        PortableUpdateStagingResult staging,
        int parentPid,
        string? baseDir = null,
        bool launchNewExe = true,
        bool startMinimized = false)
    {
        ArgumentNullException.ThrowIfNull(staging);

        string targetDir = AppPaths.ResolveBaseDirectory(baseDir);
        string updatesDir = Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName);
        Directory.CreateDirectory(updatesDir);

        string runId = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..23];
        string rollbackDir = Path.GetFullPath(Path.Combine(updatesDir, $"rollback-{runId}"));
        string configPath = Path.GetFullPath(Path.Combine(updatesDir, $"apply-update-{runId}.json"));
        string scriptPath = Path.GetFullPath(Path.Combine(updatesDir, $"apply-update-{runId}.ps1"));
        string errorLogPath = Path.GetFullPath(Path.Combine(updatesDir, LastUpdateErrorFileName));
        string launchExePath = Path.GetFullPath(Path.Combine(targetDir, "AppProxy.UI.exe"));

        var configPayload = new
        {
            parentPid,
            targetDir,
            stagingDir = Path.GetFullPath(staging.StagingDir),
            rollbackDir,
            errorLogPath,
            launchExePath,
            launchNewExe,
            startMinimized,
            oldSuffix = OldFileSuffix,
            files = staging.RelativeFiles
        };

        string configJson = JsonSerializer.Serialize(configPayload, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(configPath, configJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        ConfigService.TryRestrictFileToCurrentUser(configPath);

        const string scriptText = """
param([Parameter(Mandatory=$true)][string]$ConfigPath)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json

if ($cfg.parentPid -gt 0) {
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process -Id $cfg.parentPid -ErrorAction SilentlyContinue
        if ($null -eq $proc) { break }
        Start-Sleep -Milliseconds 200
    }
}

$targetRoot = [System.IO.Path]::GetFullPath($cfg.targetDir).TrimEnd('\') + '\'
$stagingRoot = [System.IO.Path]::GetFullPath($cfg.stagingDir).TrimEnd('\') + '\'
$rollbackRoot = [System.IO.Path]::GetFullPath($cfg.rollbackDir)
New-Item -ItemType Directory -Path $rollbackRoot -Force | Out-Null

$stamp = Get-Date -Format 'yyyyMMddHHmmssfff'
$applied = New-Object System.Collections.Generic.List[object]
$exitCode = 0

try {
    foreach ($rel in $cfg.files) {
        if ([string]::IsNullOrWhiteSpace($rel)) { continue }
        $relWin = $rel.Replace('/', '\').TrimStart('\')
        if ($relWin.StartsWith('data\', [System.StringComparison]::OrdinalIgnoreCase) -or $relWin -ieq 'data' -or $relWin -ieq 'config.json') {
            continue
        }
        $src = [System.IO.Path]::GetFullPath((Join-Path $stagingRoot $relWin))
        $dest = [System.IO.Path]::GetFullPath((Join-Path $targetRoot $relWin))
        if (-not $src.StartsWith($stagingRoot, [System.StringComparison]::OrdinalIgnoreCase) -or
            -not $dest.StartsWith($targetRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Unsafe update path: $relWin"
        }

        $destParent = Split-Path -Path $dest -Parent
        if (-not (Test-Path -LiteralPath $destParent)) {
            New-Item -ItemType Directory -Path $destParent -Force | Out-Null
        }

        $backupFile = $null
        $entry = [pscustomobject]@{
            Dest = $dest
            Backup = $null
            RenamedOld = $null
            Touched = $false
        }
        $applied.Add($entry)

        if (Test-Path -LiteralPath $dest) {
            $backupFile = Join-Path $rollbackRoot $relWin
            $backupParent = Split-Path -Path $backupFile -Parent
            if (-not (Test-Path -LiteralPath $backupParent)) {
                New-Item -ItemType Directory -Path $backupParent -Force | Out-Null
            }
            Copy-Item -LiteralPath $dest -Destination $backupFile -Force
            $entry.Backup = $backupFile
            try {
                Remove-Item -LiteralPath $dest -Force
                $entry.Touched = $true
            } catch {
                $renamedOld = "$dest.$stamp$($cfg.oldSuffix)"
                Move-Item -LiteralPath $dest -Destination $renamedOld -Force
                $entry.RenamedOld = $renamedOld
                $entry.Touched = $true
            }
        } else {
            $entry.Touched = $true
        }

        Move-Item -LiteralPath $src -Destination $dest -Force
    }

    if (Test-Path -LiteralPath $cfg.stagingDir) {
        Remove-Item -LiteralPath $cfg.stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $rollbackRoot) {
        Remove-Item -LiteralPath $rollbackRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
}
catch {
    $errMsg = $_.Exception.Message
    for ($i = $applied.Count - 1; $i -ge 0; $i--) {
        $entry = $applied[$i]
        if (-not $entry.Touched) { continue }
        try {
            if (Test-Path -LiteralPath $entry.Dest) {
                Remove-Item -LiteralPath $entry.Dest -Force -ErrorAction SilentlyContinue
            }
            if ($entry.RenamedOld -and (Test-Path -LiteralPath $entry.RenamedOld)) {
                Move-Item -LiteralPath $entry.RenamedOld -Destination $entry.Dest -Force -ErrorAction SilentlyContinue
            } elseif ($entry.Backup -and (Test-Path -LiteralPath $entry.Backup)) {
                Copy-Item -LiteralPath $entry.Backup -Destination $entry.Dest -Force -ErrorAction SilentlyContinue
            }
        } catch { }
    }
    try {
        $errParent = Split-Path -Path $cfg.errorLogPath -Parent
        if ($errParent -and -not (Test-Path -LiteralPath $errParent)) {
            New-Item -ItemType Directory -Path $errParent -Force | Out-Null
        }
        Set-Content -LiteralPath $cfg.errorLogPath -Value $errMsg -Encoding UTF8
    } catch { }
    if (Test-Path -LiteralPath $cfg.stagingDir) {
        Remove-Item -LiteralPath $cfg.stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $rollbackRoot) {
        Remove-Item -LiteralPath $rollbackRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
    $exitCode = 1
}
finally {
    if ($cfg.launchNewExe -and (Test-Path -LiteralPath $cfg.launchExePath)) {
        try {
            $argsList = @()
            if ($cfg.startMinimized) { $argsList += '--minimized' }
            if ($argsList.Count -gt 0) {
                Start-Process -FilePath $cfg.launchExePath -ArgumentList $argsList -WorkingDirectory $cfg.targetDir | Out-Null
            } else {
                Start-Process -FilePath $cfg.launchExePath -WorkingDirectory $cfg.targetDir | Out-Null
            }
        } catch { }
    }
    try { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue } catch { }
}
exit $exitCode
""";

        File.WriteAllText(scriptPath, scriptText, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        ConfigService.TryRestrictFileToCurrentUser(scriptPath);

        return new PortableUpdaterLaunchInfo(scriptPath, configPath, staging.StagingDir, rollbackDir, errorLogPath);
    }

    public static void LaunchPreparedPortableUpdater(PortableUpdaterLaunchInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(info.ScriptPath) ?? AppContext.BaseDirectory
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-WindowStyle");
        psi.ArgumentList.Add("Hidden");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(info.ScriptPath);
        psi.ArgumentList.Add("-ConfigPath");
        psi.ArgumentList.Add(info.ConfigPath);

        if (Process.Start(psi) is null)
        {
            throw new InvalidOperationException(AppLocalization.T(
                "无法启动便携版更新器进程。",
                "Failed to start portable updater process."));
        }
    }

    public static void LaunchInstallerUpdate(string setupExePath, string? baseDir = null, bool silent = false)
    {
        if (string.IsNullOrWhiteSpace(setupExePath) || !File.Exists(setupExePath))
        {
            throw new FileNotFoundException(AppLocalization.T("找不到安装包文件。", "Installer executable not found."), setupExePath);
        }

        string fullSetup = Path.GetFullPath(setupExePath);
        string updatesDir = Path.GetFullPath(Path.Combine(AppPaths.GetDataDirectory(baseDir), UpdatesFolderName))
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (setupExePath.IndexOf(':', 2) >= 0 ||
            !fullSetup.StartsWith(updatesDir, StringComparison.OrdinalIgnoreCase) ||
            !fullSetup.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(AppLocalization.T(
                "拒绝运行位于 data\\updates 目录之外的安装程序。",
                "Refusing to launch installer outside data\\updates directory."));
        }

        var psi = new ProcessStartInfo
        {
            FileName = fullSetup,
            Arguments = silent ? "/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS" : "/CLOSEAPPLICATIONS /RESTARTAPPLICATIONS",
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(fullSetup) ?? updatesDir
        };
        Process.Start(psi);
    }
}
