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
    private const int MaxRedirects = 5;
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
        CancellationToken ct = default,
        bool allowInsecureTls = false)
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

        bool isLoopback = IsLoopbackOrPrivateHost(uri.Host);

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
                ? XrayCoreManager.CreateProxyHttpClient(transportProxy, effectiveBypass, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
                : isLoopback
                    ? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
                    : XrayCoreManager.CreateDirectHttpClient(
                        bypassGlobalTun,
                        preferredOutboundInterface,
                        allowAutoRedirect: false,
                        useCookies: false,
                        ipValidator: ip => !IsPrivateOrLoopbackAddress(ip));
            http.Timeout = FetchTimeout;
            http.DefaultRequestHeaders.UserAgent.Clear();
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("v2rayN", "7.0"));

            using HttpResponseMessage response = await GetWithValidatedRedirectsAsync(http, uri, initialIsPrivate: isLoopback, ct);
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

            if (!allowInsecureTls)
            {
                foreach (ProxyProfile node in parsed.Proxies)
                {
                    if (node.Vless is not null) node.Vless.AllowInsecure = false;
                    if (node.Trojan is not null) node.Trojan.AllowInsecure = false;
                    if (node.Vmess is not null) node.Vmess.AllowInsecure = false;
                }
            }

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

    private static async Task<HttpResponseMessage> GetWithValidatedRedirectsAsync(
        HttpClient http,
        Uri initialUri,
        bool initialIsPrivate,
        CancellationToken ct)
    {
        Uri currentUri = initialUri;
        for (int hop = 0; hop <= MaxRedirects; hop++)
        {
            HttpResponseMessage response = await http.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, ct);
            int status = (int)response.StatusCode;
            if (status is not (301 or 302 or 303 or 307 or 308))
            {
                return response;
            }

            Uri? location = response.Headers.Location;
            response.Dispose();
            if (location is null)
            {
                throw new InvalidDataException(AppLocalization.T("订阅重定向响应缺少 Location 头。", "Subscription redirect is missing Location header."));
            }

            if (hop == MaxRedirects)
            {
                throw new InvalidDataException(AppLocalization.T("订阅重定向次数超过上限。", "Subscription exceeded maximum redirect count."));
            }

            Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
            if (nextUri.Scheme is not ("http" or "https"))
            {
                throw new InvalidDataException(AppLocalization.T($"拒绝重定向到不支持的协议: {nextUri.Scheme}", $"Refusing redirect to unsupported scheme: {nextUri.Scheme}"));
            }

            if (string.Equals(currentUri.Scheme, "https", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(nextUri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(AppLocalization.T("拒绝将 HTTPS 订阅降级重定向到 HTTP。", "Refusing HTTPS-to-HTTP downgrade redirect for subscription."));
            }

            bool nextIsPrivate = IsLoopbackOrPrivateHost(nextUri.Host);
            if (nextIsPrivate)
            {
                bool sameInitialHost = initialIsPrivate &&
                    string.Equals(nextUri.Host.Trim().TrimEnd('.').Trim('[', ']'),
                                  initialUri.Host.Trim().TrimEnd('.').Trim('[', ']'),
                                  StringComparison.OrdinalIgnoreCase);
                if (!sameInitialHost)
                {
                    throw new InvalidDataException(AppLocalization.T($"拒绝将订阅重定向到内网或本地地址: {nextUri.Host}", $"Refusing subscription redirect to local/private host: {nextUri.Host}"));
                }
            }

            currentUri = nextUri;
        }

        throw new InvalidDataException(AppLocalization.T("订阅重定向次数超过上限。", "Subscription exceeded maximum redirect count."));
    }

    internal static bool IsPrivateOrLoopbackAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip))
        {
            return true;
        }

        byte[] b = ip.GetAddressBytes();
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return b[0] == 0 ||
                   b[0] == 10 ||
                   b[0] == 127 ||
                   (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) ||
                   (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                   b[0] >= 224;
        }

        // Reject IPv4-compatible IPv6 (::a.b.c.d), link-local, site-local, multicast, and ULA (fc00::/7)
        bool isIpv4Compatible = b.Length == 16 &&
            b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
            b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
            b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 &&
            (b[12] | b[13] | b[14] | b[15]) != 0;

        return ip.IsIPv6LinkLocal ||
               ip.IsIPv6SiteLocal ||
               ip.IsIPv6Multicast ||
               (b[0] & 0xFE) == 0xFC ||
               isIpv4Compatible;
    }

    internal static bool IsLoopbackOrPrivateHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string normalized = host.Trim().TrimEnd('.').Trim('[', ']');
        if (string.Equals(normalized, "localhost", StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(normalized, out IPAddress? ip) && IsPrivateOrLoopbackAddress(ip);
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

    public static SubscriptionMergeStats MergeIntoProxyList(
        IList<ProxyProfile> proxies,
        ProxySubscription subscription,
        SubscriptionFetchResult fetchResult)
    {
        ArgumentNullException.ThrowIfNull(proxies);
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentNullException.ThrowIfNull(fetchResult);

        SubscriptionMetadata meta = fetchResult.Metadata;
        if (string.IsNullOrWhiteSpace(subscription.Name))
        {
            subscription.Name = InferDefaultName(subscription.Url, meta.Title);
        }
        subscription.UploadBytes = meta.UploadBytes;
        subscription.DownloadBytes = meta.DownloadBytes;
        subscription.TotalBytes = meta.TotalBytes;
        subscription.ExpireUnixSeconds = meta.ExpireUnixSeconds;
        subscription.UpdateIntervalHours = meta.UpdateIntervalHours;
        subscription.LastUpdatedUtc = DateTime.UtcNow;
        subscription.LastNodeCount = fetchResult.Proxies.Count;
        subscription.LastUnsupportedCount = fetchResult.UnsupportedProtocols.Values.Sum();
        subscription.LastError = string.Empty;

        string targetGroup = ProxyAutoGrouper.NormalizeGroupName(subscription.GroupName);
        int added = 0;
        int updated = 0;
        int removed = 0;

        List<ProxyProfile> existingSubNodes = proxies.Where(p => p.SubscriptionId == subscription.Id).ToList();
        var otherNames = new HashSet<string>(
            proxies.Where(p => p.SubscriptionId != subscription.Id)
                .Select(p => p.Name)
                .Where(n => !string.IsNullOrWhiteSpace(n)),
            StringComparer.OrdinalIgnoreCase);

        var matchedByIncomingIndex = new Dictionary<int, ProxyProfile>();
        var keptIds = new HashSet<Guid>();
        var incomingList = fetchResult.Proxies;

        // Pass 1: exact dedupe key (preserves identity when node is unchanged or only renamed).
        MatchPass(
            incomingList,
            existingSubNodes,
            matchedByIncomingIndex,
            keptIds,
            p => ProxyBatchParser.BuildDedupeKey(p));

        // Pass 2: same (protocol, normalized name) — preserves identity when host/port/token/UUID/password rotate.
        MatchPass(
            incomingList,
            existingSubNodes,
            matchedByIncomingIndex,
            keptIds,
            p =>
            {
                string norm = NormalizeNodeName(p.Name);
                return norm.Length == 0 ? null : $"{p.Protocol}|{norm}";
            });
        MatchPass(
            incomingList,
            existingSubNodes,
            matchedByIncomingIndex,
            keptIds,
            p =>
            {
                string norm = StripDuplicateSuffix(NormalizeNodeName(p.Name));
                return norm.Length == 0 ? null : $"{p.Protocol}|{norm}";
            });

        // Pass 3: same normalized name across protocol changes (e.g., HTTP -> HTTPS or Trojan -> VLESS).
        MatchPass(
            incomingList,
            existingSubNodes,
            matchedByIncomingIndex,
            keptIds,
            p =>
            {
                string norm = NormalizeNodeName(p.Name);
                return norm.Length == 0 ? null : norm;
            });

        // Pass 4: same (protocol, host, port) — preserves identity when both name and credentials rotate.
        MatchPass(
            incomingList,
            existingSubNodes,
            matchedByIncomingIndex,
            keptIds,
            p =>
            {
                string host = (p.Host ?? string.Empty).Trim().ToLowerInvariant();
                return host.Length == 0 || p.Port <= 0 ? null : $"{p.Protocol}|{host}|{p.Port}";
            });

        var usedNames = new HashSet<string>(otherNames, StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < incomingList.Count; i++)
        {
            ProxyProfile incoming = incomingList[i];
            string groupName = targetGroup.Length > 0
                ? targetGroup
                : subscription.AutoGroupNodes
                    ? ProxyAutoGrouper.NormalizeGroupName(ProxyAutoGrouper.InferGroupName(incoming, ProxyAutoGroupStrategy.Smart))
                    : string.Empty;

            if (matchedByIncomingIndex.TryGetValue(i, out ProxyProfile? existing))
            {
                string desiredName = string.IsNullOrWhiteSpace(incoming.Name)
                    ? $"{incoming.ProtocolDisplay} {incoming.Host}:{incoming.Port}"
                    : incoming.Name.Trim();
                if (!usedNames.Add(desiredName))
                {
                    desiredName = ProxyProfile.BuildDuplicateName(desiredName, usedNames);
                    usedNames.Add(desiredName);
                }

                ApplyIncomingNodeUpdate(
                    existing,
                    incoming,
                    desiredName,
                    groupName,
                    updateGroup: targetGroup.Length > 0 || subscription.AutoGroupNodes);
                updated++;
            }
            else
            {
                var toAdd = incoming.Clone();
                toAdd.Id = Guid.NewGuid();
                toAdd.SubscriptionId = subscription.Id;
                toAdd.GroupName = groupName;

                string desiredName = string.IsNullOrWhiteSpace(incoming.Name)
                    ? $"{toAdd.ProtocolDisplay} {toAdd.Host}:{toAdd.Port}"
                    : incoming.Name.Trim();
                if (!usedNames.Add(desiredName))
                {
                    desiredName = ProxyProfile.BuildDuplicateName(desiredName, usedNames);
                    usedNames.Add(desiredName);
                }
                toAdd.Name = desiredName;

                proxies.Add(toAdd);
                keptIds.Add(toAdd.Id);
                added++;
            }
        }

        for (int i = proxies.Count - 1; i >= 0; i--)
        {
            ProxyProfile p = proxies[i];
            if (p.SubscriptionId == subscription.Id && !keptIds.Contains(p.Id))
            {
                proxies.RemoveAt(i);
                removed++;
            }
        }

        return new SubscriptionMergeStats(added, updated, removed);
    }

    private static void MatchPass(
        IReadOnlyList<ProxyProfile> incomingList,
        IReadOnlyList<ProxyProfile> existingNodes,
        Dictionary<int, ProxyProfile> matchedByIncomingIndex,
        HashSet<Guid> keptIds,
        Func<ProxyProfile, string?> keySelector)
    {
        var buckets = new Dictionary<string, Queue<ProxyProfile>>(StringComparer.Ordinal);
        foreach (ProxyProfile existing in existingNodes)
        {
            if (keptIds.Contains(existing.Id)) continue;
            string? key = keySelector(existing);
            if (string.IsNullOrEmpty(key)) continue;
            if (!buckets.TryGetValue(key, out Queue<ProxyProfile>? queue))
            {
                queue = new Queue<ProxyProfile>();
                buckets[key] = queue;
            }
            queue.Enqueue(existing);
        }

        if (buckets.Count == 0) return;

        for (int i = 0; i < incomingList.Count; i++)
        {
            if (matchedByIncomingIndex.ContainsKey(i)) continue;
            string? key = keySelector(incomingList[i]);
            if (string.IsNullOrEmpty(key)) continue;
            if (buckets.TryGetValue(key, out Queue<ProxyProfile>? queue) && queue.Count > 0)
            {
                ProxyProfile existing = queue.Dequeue();
                matchedByIncomingIndex[i] = existing;
                keptIds.Add(existing.Id);
            }
        }
    }

    private static void ApplyIncomingNodeUpdate(
        ProxyProfile existing,
        ProxyProfile incoming,
        string desiredName,
        string groupName,
        bool updateGroup)
    {
        bool endpointChanged =
            existing.Protocol != incoming.Protocol ||
            !string.Equals(existing.Host?.Trim(), incoming.Host?.Trim(), StringComparison.OrdinalIgnoreCase) ||
            existing.Port != incoming.Port;

        existing.Name = desiredName;
        if (updateGroup)
        {
            existing.GroupName = groupName;
        }

        existing.Protocol = incoming.Protocol;
        existing.Host = incoming.Host ?? string.Empty;
        existing.Port = incoming.Port;
        existing.Username = incoming.Username;
        existing.Password = incoming.Password;
        existing.Vless = incoming.Vless?.Clone();
        existing.Trojan = incoming.Trojan?.Clone();
        existing.Vmess = incoming.Vmess?.Clone();
        existing.Shadowsocks = incoming.Shadowsocks?.Clone();

        if (endpointChanged)
        {
            existing.LastLatencyMs = null;
            existing.LastTestStatus = "Untested";
            existing.ExitIp = string.Empty;
            existing.ExitCountryCode = string.Empty;
            existing.ExitLocation = string.Empty;
            existing.ExitIsp = string.Empty;
            existing.ExitDetectError = string.Empty;
        }
    }

    private static string NormalizeNodeName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return string.Empty;
        return string.Join(' ', name.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .ToLowerInvariant();
    }

    private static string StripDuplicateSuffix(string normalizedName)
    {
        if (normalizedName.Length < 4 || !normalizedName.EndsWith(')')) return normalizedName;
        int openIdx = normalizedName.LastIndexOf(" (", StringComparison.Ordinal);
        if (openIdx <= 0) return normalizedName;
        string digits = normalizedName[(openIdx + 2)..^1];
        if (digits.Length == 0 || digits.Any(c => c is < '0' or > '9')) return normalizedName;
        return normalizedName[..openIdx];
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
