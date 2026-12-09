using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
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

    public static string? ResolveXrayPath(string? configuredPath, string? baseDir = null) =>
        AppPaths.ResolveXrayExePath(configuredPath, baseDir);

    public static async Task<string?> DetectVersionAsync(string? xrayExePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(xrayExePath) || !File.Exists(xrayExePath))
        {
            return null;
        }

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

            using var proc = Process.Start(psi);
            if (proc is null) return null;

            string stdout = await proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            await proc.WaitForExitAsync(timeoutCts.Token);

            if (proc.ExitCode != 0) return null;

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
            return null;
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
        string tempExePath = tempPathPrefix + ".tmp";
        string viaProxy = downloadProxy is null ? string.Empty : $"通过代理「{downloadProxy.Name}」";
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
                    throw new InvalidOperationException("所选代理节点为 VLESS 协议，需先存在可用的 xray.exe 才能使用该节点更新；首次下载请选择 SOCKS5 / HTTP / HTTPS 节点或直连。");
                }

                sidecar = await XraySidecarSession.StartSingleAsync(existingXray, downloadProxy,
                    bypassGlobalTun, preferredOutboundInterface, ct);
                transportProxy = sidecar.PrimaryLocalSocksProfile;
                effectiveBypassTun = false;
            }

            http = transportProxy is null
                ? new HttpClient()
                : CreateProxyHttpClient(transportProxy, effectiveBypassTun, preferredOutboundInterface);
            http.Timeout = TimeSpan.FromMinutes(5);
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AppProxy", "1.0"));
            http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            progress?.Report(new XrayDownloadProgress($"正在{viaProxy}获取 Xray-core 最新版本信息...", 0, null));
            string releaseJson = await http.GetStringAsync(releaseApiUrl, ct);
            (string versionTag, string downloadUrl) = ParseReleaseAsset(releaseJson, assetName);
            string downloadStage = $"正在{viaProxy}下载 {assetName} ({versionTag})...";

            using (HttpResponseMessage resp = await http.GetAsync(downloadUrl, HttpCompletionOption.ResponseHeadersRead, ct))
            {
                resp.EnsureSuccessStatusCode();
                long? totalBytes = resp.Content.Headers.ContentLength;

                await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct);
                await using var fileStream = new FileStream(tempZipPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

                byte[] buffer = new byte[81920];
                long received = 0;
                progress?.Report(new XrayDownloadProgress(downloadStage, 0, totalBytes));

                while (true)
                {
                    int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                    if (read <= 0) break;
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct);
                    received += read;
                    progress?.Report(new XrayDownloadProgress(downloadStage, received, totalBytes));
                }
            }

            // A VLESS sidecar may be running the same xray.exe that we are about to replace.
            http.Dispose();
            http = null;
            sidecar?.Dispose();
            sidecar = null;

            progress?.Report(new XrayDownloadProgress("正在解压 xray.exe...", 0, null));

            using (ZipArchive archive = ZipFile.OpenRead(tempZipPath))
            {
                ZipArchiveEntry? exeEntry = archive.Entries.FirstOrDefault(e =>
                    string.Equals(Path.GetFileName(e.FullName), AppPaths.XrayExecutableName, StringComparison.OrdinalIgnoreCase));
                if (exeEntry is null)
                {
                    throw new InvalidOperationException($"压缩包 {assetName} 中未包含 xray.exe。");
                }

                exeEntry.ExtractToFile(tempExePath, overwrite: true);
            }

            File.Move(tempExePath, targetExePath, overwrite: true);

            progress?.Report(new XrayDownloadProgress("正在校验 xray.exe 版本...", 0, null));
            string? detected = await (versionDetector ?? DetectVersionAsync)(targetExePath, ct);
            if (string.IsNullOrWhiteSpace(detected))
            {
                throw new InvalidOperationException("下载的 xray.exe 无法正常执行版本检查。");
            }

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

    private static (string VersionTag, string DownloadUrl) ParseReleaseAsset(string releaseJson, string assetName)
    {
        using JsonDocument doc = JsonDocument.Parse(releaseJson);
        JsonElement root = doc.RootElement;
        string versionTag = root.TryGetProperty("tag_name", out JsonElement tag) && tag.ValueKind == JsonValueKind.String
            ? tag.GetString() ?? string.Empty
            : string.Empty;

        if (root.TryGetProperty("assets", out JsonElement assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement asset in assets.EnumerateArray())
            {
                string? name = asset.TryGetProperty("name", out JsonElement n) ? n.GetString() : null;
                if (!string.Equals(name, assetName, StringComparison.OrdinalIgnoreCase)) continue;

                string? downloadUrl = asset.TryGetProperty("browser_download_url", out JsonElement url)
                    ? url.GetString()
                    : null;
                if (!string.IsNullOrWhiteSpace(downloadUrl)) return (versionTag, downloadUrl);
                break;
            }
        }

        throw new InvalidOperationException($"未在 GitHub Release 中找到 {assetName} 下载资源。");
    }

    private static HttpClient CreateProxyHttpClient(
        ProxyProfile transportProxy, bool bypassGlobalTun, string? preferredOutboundInterface)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = true,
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
