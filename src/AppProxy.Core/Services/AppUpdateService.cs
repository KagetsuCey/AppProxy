using System.Diagnostics;
using System.IO;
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

/// <summary>
/// Checks GitHub Releases for AppProxy and optional Xray-core updates, warns about running
/// AppProxy.Bridge.exe instances for portable upgrades, and downloads assets with mandatory SHA-256 verification.
/// </summary>
public static class AppUpdateService
{
    public const string AppReleaseApiUrl = "https://api.github.com/repos/KagetsuCey/AppProxy/releases/latest";
    public const string XrayReleaseApiUrl = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
    public const string UpdatesFolderName = "updates";
    private const long MaxReleaseJsonBytes = 2L * 1024 * 1024;
    private const long MaxChecksumsBytes = 256L * 1024;
    private const long MaxAssetBytes = 256L * 1024 * 1024;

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
}
