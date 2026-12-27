using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record SubscriptionMetadata(
    string? Title,
    long? UploadBytes,
    long? DownloadBytes,
    long? TotalBytes,
    long? ExpireUnixSeconds,
    int? UpdateIntervalHours);

public sealed record SubscriptionFetchResult(
    IReadOnlyList<ProxyProfile> Proxies,
    IReadOnlyList<ProxyBatchParseError> Errors,
    IReadOnlyDictionary<string, int> UnsupportedProtocols,
    SubscriptionMetadata Metadata);

public sealed record SubscriptionMergeStats(int Added, int Updated, int Removed);

/// <summary>
/// Fetches and parses proxy subscription URLs (Base64 URI lists, Shadowrocket/GHelper Base64-body URIs,
/// plain URI lists, or JSON) while honoring AppProxy's global TUN bypass and optional proxy routing.
/// </summary>
public static class ProxySubscriptionService
{
    private const long MaxSubscriptionBytes = 10 * 1024 * 1024;
    private static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(30);

    private static readonly HashSet<string> KnownAppProxySchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "socks", "socks5", "socks5h", "http", "https", "vless", "trojan", "vmess", "ss"
    };

    public static async Task<SubscriptionFetchResult> FetchAsync(
        string url,
        bool allowXrayProtocols,
        ProxyProfile? fetchProxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? xrayCorePath = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            throw new ArgumentException(AppLocalization.T("请输入订阅链接。", "Please enter a subscription URL."), nameof(url));
        }

        string trimmedUrl = url.Trim();
        if (!Uri.TryCreate(trimmedUrl, UriKind.Absolute, out Uri? uri) ||
            uri.Scheme is not ("http" or "https"))
        {
            throw new ArgumentException(AppLocalization.T("订阅链接必须以 http:// 或 https:// 开头。", "Subscription URL must start with http:// or https://."), nameof(url));
        }

        bool isLoopback = uri.IsLoopback ||
            (IPAddress.TryParse(uri.Host, out IPAddress? ip) && IPAddress.IsLoopback(ip));

        XraySidecarSession? sidecar = null;
        HttpClient? http = null;
        try
        {
            ProxyProfile? transportProxy = fetchProxy;
            bool effectiveBypass = bypassGlobalTun;

            if (fetchProxy?.RequiresXrayCore == true)
            {
                string? xrayExe = XrayCoreManager.ResolveXrayPath(xrayCorePath);
                if (xrayExe is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        $"所选拉取代理为 {fetchProxy.ProtocolDisplay} 协议，但尚未配置 Xray-core 内核。",
                        $"Selected fetch proxy uses {fetchProxy.ProtocolDisplay}, but Xray-core is not configured."));
                }

                sidecar = await XraySidecarSession.StartSingleAsync(
                    xrayExe, fetchProxy, bypassGlobalTun, preferredOutboundInterface, ct);
                transportProxy = sidecar.PrimaryLocalSocksProfile;
                effectiveBypass = false;
            }

            http = transportProxy is not null
                ? XrayCoreManager.CreateProxyHttpClient(transportProxy, effectiveBypass, preferredOutboundInterface)
                : (!isLoopback && bypassGlobalTun
                    ? XrayCoreManager.CreateDirectHttpClient(bypassGlobalTun, preferredOutboundInterface)
                    : new HttpClient());
            http.Timeout = FetchTimeout;
            http.DefaultRequestHeaders.UserAgent.Clear();
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("v2rayN", "7.0"));

            using HttpResponseMessage response = await http.GetAsync(
                uri, HttpCompletionOption.ResponseHeadersRead, ct);
            response.EnsureSuccessStatusCode();

            long? contentLength = response.Content.Headers.ContentLength;
            if (contentLength.HasValue && contentLength.Value > MaxSubscriptionBytes)
            {
                throw new InvalidDataException(AppLocalization.T(
                    $"订阅响应过大 ({contentLength.Value} bytes)，超出安全上限。",
                    $"Subscription response too large ({contentLength.Value} bytes), exceeding safety limit."));
            }

            await using Stream netStream = await response.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[16384];
            while (true)
            {
                int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                if (read <= 0) break;
                if (ms.Length + read > MaxSubscriptionBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        "订阅响应体积超出安全上限，已中止。",
                        "Subscription response exceeded safety size limit and was aborted."));
                }
                ms.Write(buffer, 0, read);
            }

            string bodyText = Encoding.UTF8.GetString(ms.ToArray());
            SubscriptionMetadata metadata = ParseHeaders(response);

            ProxyBatchParseResult parsed = ProxyBatchParser.Parse(
                bodyText, ProxyProtocol.Socks5, allowXrayProtocols);

            var unsupported = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (ProxyBatchParseError err in parsed.Errors)
            {
                string? scheme = ProxyBatchParser.TryExtractScheme(err.RawLine);
                if (!string.IsNullOrEmpty(scheme) && !KnownAppProxySchemes.Contains(scheme))
                {
                    unsupported[scheme] = unsupported.GetValueOrDefault(scheme) + 1;
                }
            }

            return new SubscriptionFetchResult(parsed.Proxies, parsed.Errors, unsupported, metadata);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
        }
    }

    internal static SubscriptionMetadata ParseHeaders(HttpResponseMessage response)
    {
        long? upload = null;
        long? download = null;
        long? total = null;
        long? expire = null;
        int? intervalHours = null;
        string? title = null;

        if (TryGetHeaderValue(response, "Subscription-Userinfo", out string? userInfo) &&
            !string.IsNullOrWhiteSpace(userInfo))
        {
            foreach (string part in userInfo.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int eq = part.IndexOf('=');
                if (eq <= 0) continue;
                string key = part[..eq].Trim().ToLowerInvariant();
                string rawVal = part[(eq + 1)..].Trim();
                if (!long.TryParse(rawVal, out long num) || num < 0) continue;

                switch (key)
                {
                    case "upload": upload = num; break;
                    case "download": download = num; break;
                    case "total": total = num; break;
                    case "expire": expire = num; break;
                }
            }
        }

        if (TryGetHeaderValue(response, "Profile-Update-Interval", out string? intervalRaw) &&
            int.TryParse(intervalRaw?.Trim(), out int parsedHours) && parsedHours > 0)
        {
            intervalHours = parsedHours;
        }

        if (TryGetHeaderValue(response, "Profile-Title", out string? rawTitle) &&
            !string.IsNullOrWhiteSpace(rawTitle))
        {
            string t = rawTitle.Trim();
            if (t.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    byte[] bytes = Convert.FromBase64String(t[7..].Trim());
                    string decoded = Encoding.UTF8.GetString(bytes).Trim();
                    if (!string.IsNullOrEmpty(decoded)) title = decoded;
                }
                catch { }
            }
            else
            {
                title = t;
            }
        }

        if (string.IsNullOrWhiteSpace(title) &&
            response.Content.Headers.ContentDisposition is { } cd)
        {
            string? fileName = !string.IsNullOrWhiteSpace(cd.FileNameStar)
                ? cd.FileNameStar
                : cd.FileName;
            if (!string.IsNullOrWhiteSpace(fileName))
            {
                fileName = fileName.Trim().Trim('"');
                try { fileName = Uri.UnescapeDataString(fileName); } catch { }
                string stripped = Path.GetFileNameWithoutExtension(fileName).Trim();
                if (!string.IsNullOrEmpty(stripped)) title = stripped;
            }
        }

        return new SubscriptionMetadata(title, upload, download, total, expire, intervalHours);
    }

    public static string FormatUnsupportedSummary(IReadOnlyDictionary<string, int> unsupported)
    {
        if (unsupported.Count == 0) return string.Empty;
        return string.Join(", ", unsupported
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => $"{kv.Key} ×{kv.Value}"));
    }

    public static string InferDefaultName(string url, string? headerTitle)
    {
        if (!string.IsNullOrWhiteSpace(headerTitle)) return headerTitle.Trim();
        if (Uri.TryCreate(url?.Trim(), UriKind.Absolute, out Uri? uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host;
        }
        return AppLocalization.T("订阅源", "Subscription");
    }

    private static bool TryGetHeaderValue(HttpResponseMessage response, string headerName, out string? value)
    {
        if (response.Headers.TryGetValues(headerName, out IEnumerable<string>? values))
        {
            value = values.FirstOrDefault();
            return true;
        }
        if (response.Content.Headers.TryGetValues(headerName, out IEnumerable<string>? contentValues))
        {
            value = contentValues.FirstOrDefault();
            return true;
        }
        value = null;
        return false;
    }
}
