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
    string DetectedVersion);

/// <summary>
/// Resolves, validates, and optionally downloads the managed Xray-core binary (xray.exe).
/// </summary>
public static class XrayCoreManager
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
    private const long MaxZipDownloadBytes = 128L * 1024 * 1024;
    private const long MaxExtractedExeBytes = 256L * 1024 * 1024;

    public static string? ResolveXrayPath(string? configuredPath, string? baseDir = null) =>
        AppPaths.ResolveXrayExePath(configuredPath, baseDir);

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
                        "所选代理节点为 VLESS 协议，需先存在可用的 xray.exe 才能使用该节点更新；首次下载请选择 SOCKS5 / HTTP / HTTPS 节点或直连。",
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
            (string versionTag, string downloadUrl, string? dgstUrl) = ParseReleaseAsset(releaseJson, assetName);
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

            File.Move(tempExePath, targetExePath, overwrite: true);
            return new XrayDownloadResult(targetExePath, versionTag, detected);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
            try { if (File.Exists(tempZipPath)) File.Delete(tempZipPath); } catch { }
            try { if (File.Exists(tempExePath)) File.Delete(tempExePath); } catch { }
        }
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
        foreach (string rawLine in dgstText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (!line.StartsWith("SHA256=", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string hex = line["SHA256=".Length..].Trim();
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
                    "xray.exe 解压体积超出安全上限，已中止。",
                    "Extracted xray.exe exceeded safety size limit and was aborted."));
            }
            await output.WriteAsync(buffer.AsMemory(0, read), ct);
        }
    }

    private static (string VersionTag, string DownloadUrl, string? DgstUrl) ParseReleaseAsset(string releaseJson, string assetName)
    {
        using JsonDocument doc = JsonDocument.Parse(releaseJson);
        JsonElement root = doc.RootElement;
        string versionTag = root.TryGetProperty("tag_name", out JsonElement tag) && tag.ValueKind == JsonValueKind.String
            ? tag.GetString() ?? string.Empty
            : string.Empty;

        string? downloadUrl = null;
        string? dgstUrl = null;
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
                }
                else if (string.Equals(name, dgstName, StringComparison.OrdinalIgnoreCase))
                {
                    dgstUrl = url;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(downloadUrl))
        {
            return (versionTag, downloadUrl, dgstUrl);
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
