using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record ProxyBatchParseError(int LineNumber, string RawLine, string Reason);

public sealed record ProxyBatchParseResult(
    IReadOnlyList<ProxyProfile> Proxies,
    IReadOnlyList<ProxyBatchParseError> Errors);

/// <summary>
/// Parses batch proxy definitions from URIs, residential host:port:user:pass lines,
/// user:pass@host:port lines, IPv6 endpoints, or AppProxy JSON configs, and exports URIs.
/// </summary>
public static class ProxyBatchParser
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed record ExportProxyDto(
        string Name,
        ProxyProtocol Protocol,
        string Host,
        int Port,
        string Username,
        string Password,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        VlessSettings? Vless = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        TrojanSettings? Trojan = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        VmessSettings? Vmess = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        ShadowsocksSettings? Shadowsocks = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        string? GroupName = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        Guid? UpstreamProxyId = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        Guid? FailoverProxyId = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        int? FailoverTimeoutSeconds = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        Guid? Id = null);

    public static ProxyBatchParseResult Parse(
        string? input,
        ProxyProtocol defaultProtocol = ProxyProtocol.Socks5,
        bool allowXrayProtocols = true)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return new ProxyBatchParseResult([], []);
        }

        string trimmedWhole = input.Trim();
        if ((trimmedWhole.StartsWith('[') || trimmedWhole.StartsWith('{')) &&
            TryParseJson(trimmedWhole, allowXrayProtocols, out ProxyBatchParseResult? jsonResult))
        {
            return jsonResult!;
        }

        string effectiveInput = TryDecodeSubscriptionPayload(trimmedWhole, out string decodedSub)
            ? decodedSub
            : input;

        var proxies = new List<ProxyProfile>();
        var errors = new List<ProxyBatchParseError>();
        string[] lines = effectiveInput.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);

        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string line = lines[i].Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#') || line.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                if (TryParseSingleLine(line, defaultProtocol, allowXrayProtocols, out ProxyProfile? proxy, out string error))
                {
                    proxies.Add(proxy!);
                }
                else
                {
                    string preview = line.Length > 80 ? line[..80] + "..." : line;
                    errors.Add(new ProxyBatchParseError(lineNo, preview, error));
                }
            }
            catch (UriFormatException ex)
            {
                string preview = line.Length > 80 ? line[..80] + "..." : line;
                errors.Add(new ProxyBatchParseError(lineNo, preview, ex.Message));
            }
        }

        return new ProxyBatchParseResult(proxies, errors);
    }

    public static bool TryDecodeSubscriptionPayload(string? raw, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        string trimmed = raw.Trim();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('[') || trimmed.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }

        var compact = new StringBuilder(trimmed.Length);
        foreach (char c in trimmed)
        {
            if (c is not ('\r' or '\n' or ' ' or '\t'))
            {
                compact.Append(c);
            }
        }

        if (compact.Length < 12) return false;
        if (!TryDecodeBase64Utf8(compact.ToString(), out string text))
        {
            return false;
        }

        if (!text.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }

        decoded = text;
        return true;
    }

    public static string? TryExtractScheme(string? rawLine)
    {
        if (string.IsNullOrWhiteSpace(rawLine)) return null;
        string trimmed = rawLine.Trim();
        int idx = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (idx <= 0 || idx > 16) return null;

        string prefix = trimmed[..idx];
        if (!char.IsLetter(prefix[0])) return null;
        for (int i = 1; i < prefix.Length; i++)
        {
            char c = prefix[i];
            if (!char.IsLetterOrDigit(c) && c is not ('+' or '.' or '-')) return null;
        }
        return prefix.ToLowerInvariant();
    }

    public static bool TryParseSingle(
        string? input,
        ProxyProtocol defaultProtocol,
        bool allowXrayProtocols,
        out ProxyProfile? proxy,
        out string error,
        out int totalParsedCount)
    {
        ProxyBatchParseResult result = Parse(input, defaultProtocol, allowXrayProtocols);
        totalParsedCount = result.Proxies.Count;
        if (result.Proxies.Count > 0)
        {
            proxy = result.Proxies[0];
            error = string.Empty;
            return true;
        }

        proxy = null;
        error = result.Errors.FirstOrDefault()?.Reason ?? AppLocalization.T("未能解析出有效的代理链接，请检查格式。", "Could not parse a valid proxy link. Check the format.");
        return false;
    }

    public static string ExportSingleUri(ProxyProfile proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        return ExportToUriLines([proxy]);
    }

    public static string BuildDedupeKey(ProxyProfile proxy)
    {
        string host = (proxy.Host ?? string.Empty).Trim().ToLowerInvariant();
        if (proxy.Protocol == ProxyProtocol.Vless && proxy.Vless is { } v)
        {
            return string.Join(
                '|',
                proxy.Protocol,
                host,
                proxy.Port,
                v.Uuid.Trim().ToLowerInvariant(),
                v.NormalizedSecurity,
                v.Sni.Trim().ToLowerInvariant(),
                v.PublicKey.Trim(),
                v.ShortId.Trim(),
                v.NormalizedNetwork,
                v.Flow.Trim(),
                v.Path.Trim(),
                v.HostHeader.Trim().ToLowerInvariant(),
                v.ServiceName.Trim(),
                v.Mode.Trim(),
                v.HeaderType.Trim().ToLowerInvariant());
        }

        if (proxy.Protocol == ProxyProtocol.Trojan && proxy.Trojan is { } t)
        {
            return string.Join(
                '|',
                proxy.Protocol,
                host,
                proxy.Port,
                t.Password,
                t.NormalizedSecurity,
                t.Sni.Trim().ToLowerInvariant(),
                t.PublicKey.Trim(),
                t.ShortId.Trim(),
                t.NormalizedNetwork,
                t.Flow.Trim(),
                t.Path.Trim(),
                t.HostHeader.Trim().ToLowerInvariant(),
                t.ServiceName.Trim(),
                t.Mode.Trim(),
                t.HeaderType.Trim().ToLowerInvariant());
        }

        if (proxy.Protocol == ProxyProtocol.Vmess && proxy.Vmess is { } vm)
        {
            return string.Join(
                '|',
                proxy.Protocol,
                host,
                proxy.Port,
                vm.Uuid.Trim().ToLowerInvariant(),
                vm.AlterId,
                vm.NormalizedCipher,
                vm.NormalizedSecurity,
                vm.Sni.Trim().ToLowerInvariant(),
                vm.NormalizedNetwork,
                vm.Path.Trim(),
                vm.ServiceName.Trim());
        }

        if (proxy.Protocol == ProxyProtocol.Shadowsocks && proxy.Shadowsocks is { } s)
        {
            return string.Join(
                '|',
                proxy.Protocol,
                host,
                proxy.Port,
                s.NormalizedMethod,
                s.Password,
                s.Uot ? "uot" : string.Empty,
                s.Plugin.Trim());
        }

        string user = (proxy.Username ?? string.Empty).Trim();
        return $"{proxy.Protocol}|{host}|{proxy.Port}|{user}";
    }

    public static string ExportToUriLines(IEnumerable<ProxyProfile> proxies)
    {
        var lines = new List<string>();
        foreach (ProxyProfile proxy in proxies)
        {
            string host = (proxy.Host ?? string.Empty).Trim();
            string formattedHost = IPAddress.TryParse(host, out var ip) &&
                                   ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{host}]"
                : host;

            var sb = new StringBuilder();
            if (proxy.Protocol == ProxyProtocol.Vless && proxy.Vless is not null)
            {
                AppendVlessUri(sb, proxy, formattedHost);
            }
            else if (proxy.Protocol == ProxyProtocol.Trojan && proxy.Trojan is not null)
            {
                AppendTrojanUri(sb, proxy, formattedHost);
            }
            else if (proxy.Protocol == ProxyProtocol.Vmess && proxy.Vmess is not null)
            {
                AppendVmessUri(sb, proxy);
            }
            else if (proxy.Protocol == ProxyProtocol.Shadowsocks && proxy.Shadowsocks is not null)
            {
                AppendShadowsocksUri(sb, proxy, formattedHost);
            }
            else
            {
                string scheme = proxy.Protocol switch
                {
                    ProxyProtocol.Socks5 => "socks5",
                    ProxyProtocol.Http => "http",
                    ProxyProtocol.Https => "https",
                    _ => "socks5"
                };

                sb.Append(scheme).Append("://");
                if (!string.IsNullOrEmpty(proxy.Username))
                {
                    sb.Append(Uri.EscapeDataString(proxy.Username));
                    if (!string.IsNullOrEmpty(proxy.Password))
                    {
                        sb.Append(':').Append(Uri.EscapeDataString(proxy.Password));
                    }
                    sb.Append('@');
                }
                sb.Append(formattedHost).Append(':').Append(proxy.Port);

                if (!string.IsNullOrWhiteSpace(proxy.Name))
                {
                    sb.Append('#').Append(Uri.EscapeDataString(proxy.Name.Trim()));
                }
            }

            lines.Add(sb.ToString());
        }

        return string.Join(Environment.NewLine, lines);
    }

    private static void AppendVlessUri(StringBuilder sb, ProxyProfile proxy, string formattedHost)
    {
        VlessSettings v = proxy.Vless!;
        sb.Append("vless://");
        if (!string.IsNullOrEmpty(v.Uuid))
        {
            sb.Append(Uri.EscapeDataString(v.Uuid.Trim())).Append('@');
        }
        sb.Append(formattedHost).Append(':').Append(proxy.Port);

        var queryPairs = new List<(string Key, string Value)>
        {
            ("encryption", string.IsNullOrWhiteSpace(v.Encryption) ? "none" : v.Encryption.Trim()),
            ("security", v.NormalizedSecurity)
        };

        void AddIfNonEmpty(string key, string? val)
        {
            if (!string.IsNullOrWhiteSpace(val))
            {
                queryPairs.Add((key, val.Trim()));
            }
        }

        AddIfNonEmpty("sni", v.Sni);
        AddIfNonEmpty("fp", v.Fingerprint);
        AddIfNonEmpty("pbk", v.PublicKey);
        AddIfNonEmpty("sid", v.ShortId);
        AddIfNonEmpty("spx", v.SpiderX);
        AddIfNonEmpty("flow", v.Flow);
        queryPairs.Add(("type", v.NormalizedNetwork));
        AddIfNonEmpty("headerType", v.HeaderType);
        AddIfNonEmpty("path", v.Path);
        AddIfNonEmpty("host", v.HostHeader);
        AddIfNonEmpty("serviceName", v.ServiceName);
        AddIfNonEmpty("mode", v.Mode);
        AddIfNonEmpty("alpn", v.Alpn);
        if (v.AllowInsecure)
        {
            queryPairs.Add(("allowInsecure", "1"));
        }

        sb.Append('?');
        for (int i = 0; i < queryPairs.Count; i++)
        {
            if (i > 0) sb.Append('&');
            sb.Append(Uri.EscapeDataString(queryPairs[i].Key))
              .Append('=')
              .Append(Uri.EscapeDataString(queryPairs[i].Value));
        }

        if (!string.IsNullOrWhiteSpace(proxy.Name))
        {
            sb.Append('#').Append(Uri.EscapeDataString(proxy.Name.Trim()));
        }
    }

    private static void AppendTrojanUri(StringBuilder sb, ProxyProfile proxy, string formattedHost)
    {
        TrojanSettings t = proxy.Trojan!;
        sb.Append("trojan://");
        if (!string.IsNullOrEmpty(t.Password))
        {
            sb.Append(Uri.EscapeDataString(t.Password)).Append('@');
        }
        sb.Append(formattedHost).Append(':').Append(proxy.Port);

        var queryPairs = new List<(string Key, string Value)>
        {
            ("security", t.NormalizedSecurity),
            ("type", t.NormalizedNetwork)
        };

        void AddIfNonEmpty(string key, string? val)
        {
            if (!string.IsNullOrWhiteSpace(val))
            {
                queryPairs.Add((key, val.Trim()));
            }
        }

        AddIfNonEmpty("sni", t.Sni);
        AddIfNonEmpty("fp", t.Fingerprint);
        AddIfNonEmpty("pbk", t.PublicKey);
        AddIfNonEmpty("sid", t.ShortId);
        AddIfNonEmpty("spx", t.SpiderX);
        AddIfNonEmpty("flow", t.Flow);
        AddIfNonEmpty("headerType", t.HeaderType);
        AddIfNonEmpty("path", t.Path);
        AddIfNonEmpty("host", t.HostHeader);
        AddIfNonEmpty("serviceName", t.ServiceName);
        AddIfNonEmpty("mode", t.Mode);
        AddIfNonEmpty("alpn", t.Alpn);
        if (t.AllowInsecure)
        {
            queryPairs.Add(("allowInsecure", "1"));
        }

        sb.Append('?');
        for (int i = 0; i < queryPairs.Count; i++)
        {
            if (i > 0) sb.Append('&');
            sb.Append(Uri.EscapeDataString(queryPairs[i].Key))
              .Append('=')
              .Append(Uri.EscapeDataString(queryPairs[i].Value));
        }

        if (!string.IsNullOrWhiteSpace(proxy.Name))
        {
            sb.Append('#').Append(Uri.EscapeDataString(proxy.Name.Trim()));
        }
    }

    private static void AppendVmessUri(StringBuilder sb, ProxyProfile proxy)
    {
        VmessSettings vm = proxy.Vmess!;
        string network = vm.NormalizedNetwork;
        var payload = new Dictionary<string, object?>
        {
            ["v"] = "2",
            ["ps"] = proxy.Name?.Trim() ?? string.Empty,
            ["add"] = (proxy.Host ?? string.Empty).Trim(),
            ["port"] = proxy.Port.ToString(),
            ["id"] = vm.Uuid.Trim(),
            ["aid"] = vm.AlterId.ToString(),
            ["scy"] = vm.NormalizedCipher,
            ["net"] = network,
            ["type"] = string.IsNullOrWhiteSpace(vm.HeaderType) ? "none" : vm.HeaderType.Trim(),
            ["host"] = vm.HostHeader?.Trim() ?? string.Empty,
            ["path"] = network == "grpc" && !string.IsNullOrWhiteSpace(vm.ServiceName)
                ? vm.ServiceName.Trim()
                : vm.Path?.Trim() ?? string.Empty,
            ["tls"] = vm.NormalizedSecurity == "tls" ? "tls" : string.Empty,
            ["sni"] = vm.Sni?.Trim() ?? string.Empty,
            ["alpn"] = vm.Alpn?.Trim() ?? string.Empty,
            ["fp"] = vm.Fingerprint?.Trim() ?? string.Empty
        };
        if (network == "grpc" && !string.IsNullOrWhiteSpace(vm.Mode))
        {
            payload["type"] = vm.Mode.Trim();
        }
        else if ((network is "xhttp" or "splithttp") && !string.IsNullOrWhiteSpace(vm.Mode))
        {
            payload["mode"] = vm.Mode.Trim();
        }
        if (vm.AllowInsecure)
        {
            payload["allowInsecure"] = 1;
        }

        string json = JsonSerializer.Serialize(payload);
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        sb.Append("vmess://").Append(encoded);
    }

    private static void AppendShadowsocksUri(StringBuilder sb, ProxyProfile proxy, string formattedHost)
    {
        ShadowsocksSettings s = proxy.Shadowsocks!;
        string rawUserInfo = $"{s.NormalizedMethod}:{s.Password}";
        string encodedUserInfo = EncodeBase64UrlNoPad(rawUserInfo);
        sb.Append("ss://").Append(encodedUserInfo).Append('@').Append(formattedHost).Append(':').Append(proxy.Port);

        var queryPairs = new List<(string Key, string Value)>();
        if (s.Uot)
        {
            queryPairs.Add(("uot", "1"));
        }
        if (!string.IsNullOrWhiteSpace(s.Plugin))
        {
            queryPairs.Add(("plugin", s.Plugin.Trim()));
        }

        if (queryPairs.Count > 0)
        {
            sb.Append('?');
            for (int i = 0; i < queryPairs.Count; i++)
            {
                if (i > 0) sb.Append('&');
                sb.Append(Uri.EscapeDataString(queryPairs[i].Key))
                  .Append('=')
                  .Append(Uri.EscapeDataString(queryPairs[i].Value));
            }
        }

        if (!string.IsNullOrWhiteSpace(proxy.Name))
        {
            sb.Append('#').Append(Uri.EscapeDataString(proxy.Name.Trim()));
        }
    }

    public static string ExportToJson(IEnumerable<ProxyProfile> proxies, bool encryptCredentials = false)
    {
        ArgumentNullException.ThrowIfNull(proxies);
        var items = proxies
            .Select(p =>
            {
                ProxyProfile source = encryptCredentials ? p.Clone() : p;
                if (encryptCredentials)
                {
                    CredentialProtector.ProtectProxyInPlace(source);
                }

                return new ExportProxyDto(
                    source.Name ?? string.Empty,
                    source.Protocol,
                    (source.Host ?? string.Empty).Trim(),
                    source.Port,
                    source.Username ?? string.Empty,
                    source.Password ?? string.Empty,
                    source.Protocol == ProxyProtocol.Vless ? source.Vless?.Clone() : null,
                    source.Protocol == ProxyProtocol.Trojan ? source.Trojan?.Clone() : null,
                    source.Protocol == ProxyProtocol.Vmess ? source.Vmess?.Clone() : null,
                    source.Protocol == ProxyProtocol.Shadowsocks ? source.Shadowsocks?.Clone() : null,
                    string.IsNullOrWhiteSpace(source.GroupName) ? null : source.GroupName.Trim(),
                    source.UpstreamProxyId,
                    source.FailoverProxyId,
                    source.FailoverProxyId.HasValue ? source.FailoverTimeoutSeconds : null,
                    source.Id);
            })
            .ToList();
        return JsonSerializer.Serialize(items, IndentedJsonOptions);
    }

    private static bool TryParseJson(string json, bool allowXrayProtocols, out ProxyBatchParseResult? result)
    {
        result = null;
        try
        {
            List<ProxyProfile>? rawList = null;
            if (json.StartsWith('['))
            {
                rawList = JsonSerializer.Deserialize<List<ProxyProfile>>(json, JsonOptions);
            }
            else if (json.StartsWith('{'))
            {
                AppConfig? cfg = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (cfg?.Proxies is { Count: > 0 })
                {
                    rawList = cfg.Proxies;
                }
                else
                {
                    ProxyProfile? single = JsonSerializer.Deserialize<ProxyProfile>(json, JsonOptions);
                    if (single is not null && !string.IsNullOrWhiteSpace(single.Host))
                    {
                        rawList = [single];
                    }
                }
            }

            if (rawList is null)
            {
                return false;
            }

            var valid = new List<ProxyProfile>();
            var errors = new List<ProxyBatchParseError>();
            var idRemap = new Dictionary<Guid, Guid>();
            for (int i = 0; i < rawList.Count; i++)
            {
                ProxyProfile item = rawList[i];
                int decryptFailures = CredentialProtector.UnprotectProxyInPlace(item);
                if (decryptFailures > 0)
                {
                    errors.Add(new ProxyBatchParseError(i + 1, $"{item.Host}:{item.Port}",
                        AppLocalization.T("DPAPI 凭据解密失败（可能来自其他 Windows 用户或设备）", "Failed to decrypt DPAPI credentials (may originate from another Windows user or machine)")));
                    continue;
                }

                string host = NormalizeHost(item.Host);
                if (string.IsNullOrWhiteSpace(host) || item.Port is < 1 or > 65535)
                {
                    errors.Add(new ProxyBatchParseError(i + 1, $"{item.Host}:{item.Port}", AppLocalization.T("JSON 节点地址或端口无效", "Invalid JSON node host or port")));
                    continue;
                }

                if (item.RequiresXrayCore)
                {
                    if (!allowXrayProtocols)
                    {
                        errors.Add(new ProxyBatchParseError(i + 1, $"{host}:{item.Port}", AppLocalization.T(
                        $"检测到 {item.ProtocolDisplay} 节点，请先在「系统设置 → Xray-core 托管内核」中配置路径或一键下载 xray.exe",
                        $"Detected {item.ProtocolDisplay} node. Configure or download xray.exe in Settings → Xray-core first.")));
                        continue;
                    }
                    if (!item.ValidateXraySettings(out string xrayErr))
                    {
                        errors.Add(new ProxyBatchParseError(i + 1, $"{host}:{item.Port}", xrayErr));
                        continue;
                    }
                }

                Guid newId = Guid.NewGuid();
                if (item.Id != Guid.Empty)
                {
                    idRemap[item.Id] = newId;
                }

                var fresh = new ProxyProfile
                {
                    Id = newId,
                    Protocol = item.Protocol,
                    GroupName = ProxyAutoGrouper.NormalizeGroupName(item.GroupName),
                    Host = host,
                    Port = item.Port,
                    Username = item.RequiresXrayCore ? string.Empty : (item.Username?.Trim() ?? string.Empty),
                    Password = item.RequiresXrayCore ? string.Empty : (item.Password ?? string.Empty),
                    Vless = item.Protocol == ProxyProtocol.Vless ? item.Vless!.Clone() : null,
                    Trojan = item.Protocol == ProxyProtocol.Trojan ? item.Trojan!.Clone() : null,
                    Vmess = item.Protocol == ProxyProtocol.Vmess ? item.Vmess!.Clone() : null,
                    Shadowsocks = item.Protocol == ProxyProtocol.Shadowsocks ? item.Shadowsocks!.Clone() : null,
                    UpstreamProxyId = item.UpstreamProxyId,
                    FailoverProxyId = item.FailoverProxyId,
                    FailoverTimeoutSeconds = item.FailoverTimeoutSeconds
                };
                fresh.Name = string.IsNullOrWhiteSpace(item.Name)
                    ? $"{fresh.ProtocolDisplay} {fresh.Host}:{fresh.Port}"
                    : item.Name.Trim();
                valid.Add(fresh);
            }

            // Remap chain/failover GUID references to the freshly generated IDs in this batch.
            foreach (ProxyProfile p in valid)
            {
                if (p.UpstreamProxyId is Guid upId)
                {
                    p.UpstreamProxyId = idRemap.TryGetValue(upId, out Guid mappedUp) ? mappedUp : null;
                }
                if (p.FailoverProxyId is Guid foId)
                {
                    p.FailoverProxyId = idRemap.TryGetValue(foId, out Guid mappedFo) ? mappedFo : null;
                }
            }

            if (valid.Count > 0 || errors.Count > 0)
            {
                result = new ProxyBatchParseResult(valid, errors);
                return true;
            }
        }
        catch
        {
            // Fall back to line parser if JSON failed
        }

        return false;
    }

    private static bool TryParseSingleLine(
        string line,
        ProxyProtocol defaultProtocol,
        bool allowXrayProtocols,
        out ProxyProfile? proxy,
        out string error)
    {
        proxy = null;
        error = string.Empty;

        if (line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseVmessLine(line, allowXrayProtocols, out proxy, out error);
        }

        if (line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseShadowsocksLine(line, allowXrayProtocols, out proxy, out error);
        }

        int schemeIdx = line.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx > 0 && schemeIdx <= 10)
        {
            string prefix = line[..schemeIdx];
            if (prefix.All(char.IsLetterOrDigit))
            {
                if (TryParseBase64BodyProxyUri(line, prefix.ToLowerInvariant(), out ProxyProfile? b64Proxy))
                {
                    proxy = b64Proxy;
                    return true;
                }
                return TryParseUriLine(line, allowXrayProtocols, out proxy, out error);
            }
        }

        return TryParsePlainLine(line, defaultProtocol, out proxy, out error);
    }

    private static bool TryParseBase64BodyProxyUri(string line, string scheme, out ProxyProfile? proxy)
    {
        proxy = null;
        ProxyProtocol protocol;
        switch (scheme)
        {
            case "socks":
            case "socks5":
            case "socks5h":
                protocol = ProxyProtocol.Socks5;
                break;
            case "http":
                protocol = ProxyProtocol.Http;
                break;
            case "https":
                protocol = ProxyProtocol.Https;
                break;
            default:
                return false;
        }

        string rest = line[(scheme.Length + 3)..].Trim();
        string outerRemark = string.Empty;
        int outerHash = rest.IndexOf('#');
        if (outerHash >= 0)
        {
            outerRemark = Uri.UnescapeDataString(rest[(outerHash + 1)..]).Trim();
            rest = rest[..outerHash];
        }

        if (rest.Length == 0 || rest.Contains('@') || rest.Contains(':'))
        {
            return false;
        }

        if (!TryDecodeBase64Utf8(rest.TrimEnd('/'), out string decoded))
        {
            return false;
        }

        string innerRemark = string.Empty;
        int innerHash = decoded.IndexOf('#');
        if (innerHash >= 0)
        {
            innerRemark = decoded[(innerHash + 1)..].Trim();
            try { innerRemark = Uri.UnescapeDataString(innerRemark).Trim(); } catch { }
            decoded = decoded[..innerHash];
        }

        int queryIdx = decoded.IndexOf('?');
        if (queryIdx >= 0)
        {
            decoded = decoded[..queryIdx];
        }

        decoded = decoded.Trim().TrimEnd('/');
        if (decoded.Length == 0) return false;

        string username = string.Empty;
        string password = string.Empty;
        string endpointPart = decoded;

        int atIdx = decoded.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string authPart = decoded[..atIdx];
            endpointPart = decoded[(atIdx + 1)..].Trim().TrimEnd('/');
            int colon = authPart.IndexOf(':');
            if (colon >= 0)
            {
                username = authPart[..colon].Trim();
                password = authPart[(colon + 1)..];
            }
            else
            {
                username = authPart.Trim();
            }
        }

        if (!TryParseHostAndPort(endpointPart, out string host, out int port, out _))
        {
            return false;
        }

        string remark = !string.IsNullOrEmpty(outerRemark) ? outerRemark : innerRemark;
        proxy = CreatePlainProxy(protocol, host, port, username, password, remark);
        return true;
    }

    private static bool TryParseUriLine(string line, bool allowXrayProtocols, out ProxyProfile? proxy, out string error)
    {
        proxy = null;
        error = string.Empty;

        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            error = AppLocalization.T("无效的代理 URI 格式", "Invalid proxy URI format");
            return false;
        }

        ProxyProtocol protocol;
        switch (uri.Scheme.ToLowerInvariant())
        {
            case "socks":
            case "socks5":
            case "socks5h":
                protocol = ProxyProtocol.Socks5;
                break;
            case "http":
                protocol = ProxyProtocol.Http;
                break;
            case "https":
                protocol = ProxyProtocol.Https;
                break;
            case "vless":
                if (!allowXrayProtocols)
                {
                    error = AppLocalization.T(
                    "检测到 VLESS 节点，请先在「系统设置 → Xray-core 托管内核」中配置路径或一键下载 xray.exe",
                    "Detected VLESS node. Configure or download xray.exe in Settings → Xray-core first.");
                    return false;
                }
                protocol = ProxyProtocol.Vless;
                break;
            case "trojan":
                if (!allowXrayProtocols)
                {
                    error = AppLocalization.T(
                    "检测到 Trojan 节点，请先在「系统设置 → Xray-core 托管内核」中配置路径或一键下载 xray.exe",
                    "Detected Trojan node. Configure or download xray.exe in Settings → Xray-core first.");
                    return false;
                }
                protocol = ProxyProtocol.Trojan;
                break;
            default:
                error = allowXrayProtocols
                    ? AppLocalization.T(
                        $"不支持的代理协议 '{uri.Scheme}'（当前支持 socks5/http/https/vless/trojan/vmess/ss）",
                        $"Unsupported proxy scheme '{uri.Scheme}' (supported: socks5/http/https/vless/trojan/vmess/ss)")
                    : AppLocalization.T(
                        $"不支持的代理协议 '{uri.Scheme}'（仅支持 socks5/http/https）",
                        $"Unsupported proxy scheme '{uri.Scheme}' (supported: socks5/http/https)");
                return false;
        }

        string host = NormalizeHost(uri.Host);
        if (string.IsNullOrWhiteSpace(host))
        {
            error = AppLocalization.T("缺少代理服务器地址", "Missing proxy server host");
            return false;
        }

        int port = uri.Port;
        if (port is < 1 or > 65535)
        {
            error = AppLocalization.T("URI 缺少有效端口号 (1-65535)", "URI is missing a valid port (1-65535)");
            return false;
        }

        string remark = string.Empty;
        if (!string.IsNullOrEmpty(uri.Fragment) && uri.Fragment.Length > 1)
        {
            remark = Uri.UnescapeDataString(uri.Fragment[1..]).Trim();
        }

        if (protocol == ProxyProtocol.Trojan)
        {
            string trojanPassword = Uri.UnescapeDataString(uri.UserInfo ?? string.Empty);
            Dictionary<string, string> query = ParseQueryString(uri.Query);

            string GetQuery(string key, string fallback = "") =>
                query.TryGetValue(key, out string? val) ? val : fallback;

            string allowInsecRaw = GetQuery("allowInsecure");
            if (string.IsNullOrEmpty(allowInsecRaw)) allowInsecRaw = GetQuery("insecure");
            bool allowInsecure = allowInsecRaw == "1" || string.Equals(allowInsecRaw, "true", StringComparison.OrdinalIgnoreCase);

            string sni = GetQuery("sni");
            if (string.IsNullOrWhiteSpace(sni)) sni = GetQuery("peer");

            var trojan = new TrojanSettings
            {
                Password = trojanPassword,
                Flow = GetQuery("flow"),
                Network = string.IsNullOrWhiteSpace(GetQuery("type")) ? "tcp" : GetQuery("type"),
                HeaderType = string.IsNullOrWhiteSpace(GetQuery("headerType")) ? "none" : GetQuery("headerType"),
                Security = string.IsNullOrWhiteSpace(GetQuery("security")) ? "tls" : GetQuery("security"),
                Sni = sni,
                Fingerprint = GetQuery("fp"),
                PublicKey = GetQuery("pbk"),
                ShortId = GetQuery("sid"),
                SpiderX = GetQuery("spx"),
                Alpn = GetQuery("alpn"),
                AllowInsecure = allowInsecure,
                Path = GetQuery("path"),
                HostHeader = GetQuery("host"),
                ServiceName = GetQuery("serviceName"),
                Mode = GetQuery("mode")
            };

            if (!trojan.Validate(out error))
            {
                return false;
            }

            var trojanProfile = new ProxyProfile
            {
                Id = Guid.NewGuid(),
                Protocol = ProxyProtocol.Trojan,
                Host = host,
                Port = port,
                Trojan = trojan
            };
            trojanProfile.Name = string.IsNullOrEmpty(remark)
                ? $"{trojanProfile.ProtocolDisplay} {trojanProfile.Host}:{trojanProfile.Port}"
                : remark;

            proxy = trojanProfile;
            return true;
        }

        if (protocol == ProxyProtocol.Vless)
        {
            string uuid = Uri.UnescapeDataString(uri.UserInfo ?? string.Empty).Trim();
            Dictionary<string, string> query = ParseQueryString(uri.Query);

            string GetQuery(string key, string fallback = "") =>
                query.TryGetValue(key, out string? val) ? val : fallback;

            string allowInsecRaw = GetQuery("allowInsecure");
            if (string.IsNullOrEmpty(allowInsecRaw)) allowInsecRaw = GetQuery("insecure");
            bool allowInsecure = allowInsecRaw == "1" || string.Equals(allowInsecRaw, "true", StringComparison.OrdinalIgnoreCase);

            var vless = new VlessSettings
            {
                Uuid = uuid,
                Encryption = string.IsNullOrWhiteSpace(GetQuery("encryption")) ? "none" : GetQuery("encryption"),
                Flow = GetQuery("flow"),
                Network = string.IsNullOrWhiteSpace(GetQuery("type")) ? "tcp" : GetQuery("type"),
                HeaderType = string.IsNullOrWhiteSpace(GetQuery("headerType")) ? "none" : GetQuery("headerType"),
                Security = string.IsNullOrWhiteSpace(GetQuery("security")) ? "none" : GetQuery("security"),
                Sni = GetQuery("sni"),
                Fingerprint = GetQuery("fp"),
                PublicKey = GetQuery("pbk"),
                ShortId = GetQuery("sid"),
                SpiderX = GetQuery("spx"),
                Alpn = GetQuery("alpn"),
                AllowInsecure = allowInsecure,
                Path = GetQuery("path"),
                HostHeader = GetQuery("host"),
                ServiceName = GetQuery("serviceName"),
                Mode = GetQuery("mode")
            };

            if (!vless.Validate(out error))
            {
                return false;
            }

            var vlessProfile = new ProxyProfile
            {
                Id = Guid.NewGuid(),
                Protocol = ProxyProtocol.Vless,
                Host = host,
                Port = port,
                Vless = vless
            };
            vlessProfile.Name = string.IsNullOrEmpty(remark)
                ? $"{vlessProfile.ProtocolDisplay} {vlessProfile.Host}:{vlessProfile.Port}"
                : remark;

            proxy = vlessProfile;
            return true;
        }

        string username = string.Empty;
        string password = string.Empty;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            int colon = uri.UserInfo.IndexOf(':');
            if (colon >= 0)
            {
                username = Uri.UnescapeDataString(uri.UserInfo[..colon]);
                password = Uri.UnescapeDataString(uri.UserInfo[(colon + 1)..]);
            }
            else if (TryDecodeBase64UserPass(Uri.UnescapeDataString(uri.UserInfo), out string decUser, out string decPass))
            {
                username = decUser;
                password = decPass;
            }
            else
            {
                username = Uri.UnescapeDataString(uri.UserInfo);
            }
        }

        var result = new ProxyProfile
        {
            Id = Guid.NewGuid(),
            Protocol = protocol,
            Host = host,
            Port = port,
            Username = username.Trim(),
            Password = password
        };
        result.Name = string.IsNullOrEmpty(remark)
            ? $"{result.ProtocolDisplay} {result.Host}:{result.Port}"
            : remark;

        proxy = result;
        return true;
    }

    private static Dictionary<string, string> ParseQueryString(string rawQuery)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(rawQuery)) return map;

        string trimmed = rawQuery.StartsWith('?') ? rawQuery[1..] : rawQuery;
        foreach (string part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq < 0)
            {
                string keyOnly = Uri.UnescapeDataString(part.Replace('+', ' ')).Trim();
                if (!string.IsNullOrEmpty(keyOnly))
                {
                    map[keyOnly] = string.Empty;
                }
                continue;
            }

            string key = Uri.UnescapeDataString(part[..eq].Replace('+', ' ')).Trim();
            string val = Uri.UnescapeDataString(part[(eq + 1)..].Replace('+', ' '));
            if (!string.IsNullOrEmpty(key))
            {
                map[key] = val;
            }
        }

        return map;
    }

    private static bool TryParsePlainLine(
        string line,
        ProxyProtocol defaultProtocol,
        out ProxyProfile? proxy,
        out string error)
    {
        proxy = null;
        error = string.Empty;

        string working = line.Trim();
        string remark = string.Empty;

        // Extract whitespace-prefixed #remark safely without breaking '#' inside passwords
        int wsHashIdx = FindWhitespaceHashIndex(working);
        if (wsHashIdx >= 0)
        {
            remark = working[(wsHashIdx + 1)..].Trim();
            working = working[..wsHashIdx].Trim();
        }

        string username = string.Empty;
        string password = string.Empty;
        string endpointPart = working;

        int atIdx = working.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string authPart = working[..atIdx];
            endpointPart = working[(atIdx + 1)..].Trim();
            if (string.IsNullOrEmpty(endpointPart))
            {
                error = AppLocalization.T("缺少服务器地址与端口", "Missing server host and port");
                return false;
            }

            int colon = authPart.IndexOf(':');
            if (colon >= 0)
            {
                username = authPart[..colon].Trim();
                password = authPart[(colon + 1)..];
            }
            else
            {
                username = authPart.Trim();
            }

            // For user:pass@host:port#remark without space before '#'
            if (string.IsNullOrEmpty(remark))
            {
                int hashIdx = endpointPart.IndexOf('#');
                if (hashIdx >= 0)
                {
                    remark = endpointPart[(hashIdx + 1)..].Trim();
                    endpointPart = endpointPart[..hashIdx].Trim();
                }
            }

            if (!TryParseHostAndPort(endpointPart, out string parsedHost, out int parsedPort, out error))
            {
                return false;
            }

            proxy = CreatePlainProxy(defaultProtocol, parsedHost, parsedPort, username, password, remark);
            return true;
        }

        // Support [ipv6]:port[:user:pass]
        if (endpointPart.StartsWith('['))
        {
            int closeBracket = endpointPart.IndexOf(']');
            if (closeBracket <= 1)
            {
                error = AppLocalization.T("IPv6 地址括号格式无效", "Invalid IPv6 bracket format");
                return false;
            }

            string ipv6Host = endpointPart[1..closeBracket].Trim();
            if (!IPAddress.TryParse(ipv6Host, out _))
            {
                error = AppLocalization.T($"无效的 IPv6 地址 '{ipv6Host}'", $"Invalid IPv6 address '{ipv6Host}'");
                return false;
            }

            string rest = endpointPart[(closeBracket + 1)..];
            if (!rest.StartsWith(':'))
            {
                error = AppLocalization.T("IPv6 地址后缺少端口 (:port)", "Missing port (:port) after IPv6 address");
                return false;
            }

            string afterColon = rest[1..];
            if (!TryParsePortAndOptionalAuth(afterColon, ref remark, out int portV6, out username, out password, out error))
            {
                return false;
            }

            proxy = CreatePlainProxy(defaultProtocol, ipv6Host, portV6, username, password, remark);
            return true;
        }

        // Standard host:port or host:port:user:pass
        int firstColon = endpointPart.IndexOf(':');
        if (firstColon <= 0)
        {
            error = AppLocalization.T("缺少端口号 (期望 host:port 或 URI)", "Missing port (expected host:port or URI)");
            return false;
        }

        string host = NormalizeHost(endpointPart[..firstColon]);
        string remainder = endpointPart[(firstColon + 1)..];
        if (!TryParsePortAndOptionalAuth(remainder, ref remark, out int port, out username, out password, out error))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            error = AppLocalization.T("代理服务器地址不能为空", "Proxy server host cannot be empty");
            return false;
        }

        proxy = CreatePlainProxy(defaultProtocol, host, port, username, password, remark);
        return true;
    }

    private static bool TryParsePortAndOptionalAuth(
        string afterFirstColon,
        ref string remark,
        out int port,
        out string username,
        out string password,
        out string error)
    {
        port = 0;
        username = string.Empty;
        password = string.Empty;
        error = string.Empty;

        int secondColon = afterFirstColon.IndexOf(':');
        if (secondColon < 0)
        {
            // No auth part -> safe to treat trailing #remark as comment
            string portPart = afterFirstColon;
            if (string.IsNullOrEmpty(remark))
            {
                int hashIdx = portPart.IndexOf('#');
                if (hashIdx >= 0)
                {
                    remark = portPart[(hashIdx + 1)..].Trim();
                    portPart = portPart[..hashIdx].Trim();
                }
            }

            if (!int.TryParse(portPart.Trim(), out port) || port is < 1 or > 65535)
            {
                error = AppLocalization.T($"无效端口号 '{portPart}'", $"Invalid port '{portPart}'");
                return false;
            }
            return true;
        }

        string rawPort = afterFirstColon[..secondColon].Trim();
        if (!int.TryParse(rawPort, out port) || port is < 1 or > 65535)
        {
            error = AppLocalization.T($"无效端口号 '{rawPort}'", $"Invalid port '{rawPort}'");
            return false;
        }

        string authTail = afterFirstColon[(secondColon + 1)..];
        int thirdColon = authTail.IndexOf(':');
        if (thirdColon < 0)
        {
            error = AppLocalization.T("格式不完整，认证格式应为 host:port:user:pass", "Incomplete format; expected host:port:user:pass");
            return false;
        }

        username = authTail[..thirdColon].Trim();
        password = authTail[(thirdColon + 1)..];
        return true;
    }

    private static bool TryParseHostAndPort(string hostPort, out string host, out int port, out string error)
    {
        host = string.Empty;
        port = 0;
        error = string.Empty;

        if (hostPort.StartsWith('['))
        {
            int close = hostPort.IndexOf(']');
            if (close <= 1 || close + 1 >= hostPort.Length || hostPort[close + 1] != ':')
            {
                error = AppLocalization.T("IPv6 主机与端口格式应为 [ipv6]:port", "IPv6 endpoint must use [ipv6]:port format");
                return false;
            }

            host = hostPort[1..close].Trim();
            string portStr = hostPort[(close + 2)..].Trim();
            if (!IPAddress.TryParse(host, out _))
            {
                error = AppLocalization.T($"无效的 IPv6 地址 '{host}'", $"Invalid IPv6 address '{host}'");
                return false;
            }
            if (!int.TryParse(portStr, out port) || port is < 1 or > 65535)
            {
                error = AppLocalization.T($"无效端口号 '{portStr}'", $"Invalid port '{portStr}'");
                return false;
            }
            return true;
        }

        int colon = hostPort.LastIndexOf(':');
        if (colon <= 0)
        {
            error = AppLocalization.T("缺少端口号 (期望 host:port)", "Missing port (expected host:port)");
            return false;
        }

        host = NormalizeHost(hostPort[..colon]);
        string portText = hostPort[(colon + 1)..].Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            error = AppLocalization.T("代理服务器地址不能为空", "Proxy server host cannot be empty");
            return false;
        }
        if (!int.TryParse(portText, out port) || port is < 1 or > 65535)
        {
            error = AppLocalization.T($"无效端口号 '{portText}'", $"Invalid port '{portText}'");
            return false;
        }
        return true;
    }

    private static ProxyProfile CreatePlainProxy(
        ProxyProtocol protocol,
        string host,
        int port,
        string username,
        string password,
        string remark)
    {
        var profile = new ProxyProfile
        {
            Id = Guid.NewGuid(),
            Protocol = protocol,
            Host = host,
            Port = port,
            Username = username,
            Password = password
        };
        profile.Name = string.IsNullOrWhiteSpace(remark)
            ? $"{profile.ProtocolDisplay} {profile.Host}:{profile.Port}"
            : remark.Trim();
        return profile;
    }

    private static int FindWhitespaceHashIndex(string text)
    {
        for (int i = 1; i < text.Length; i++)
        {
            if (text[i] == '#' && char.IsWhiteSpace(text[i - 1]))
            {
                return i;
            }
        }
        return -1;
    }

    private static bool TryParseVmessLine(string line, bool allowXrayProtocols, out ProxyProfile? proxy, out string error)
    {
        proxy = null;
        error = string.Empty;

        if (!allowXrayProtocols)
        {
            error = AppLocalization.T(
                "检测到 VMess 节点，请先在「系统设置 → Xray-core 托管内核」中配置路径或一键下载 xray.exe",
                "Detected VMess node. Configure or download xray.exe in Settings → Xray-core first.");
            return false;
        }

        string rest = line["vmess://".Length..].Trim();
        if (string.IsNullOrEmpty(rest))
        {
            error = AppLocalization.T("VMess 链接内容为空", "VMess link payload is empty");
            return false;
        }

        // Standard V2RayN Base64 JSON format
        if (TryDecodeBase64Utf8(rest, out string decodedJson) && decodedJson.TrimStart().StartsWith('{'))
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(decodedJson);
                JsonElement root = doc.RootElement;

                string GetStr(params string[] keys)
                {
                    foreach (string key in keys)
                    {
                        if (root.TryGetProperty(key, out JsonElement el))
                        {
                            return el.ValueKind switch
                            {
                                JsonValueKind.String => el.GetString()?.Trim() ?? string.Empty,
                                JsonValueKind.Number => el.GetRawText(),
                                JsonValueKind.True => "true",
                                JsonValueKind.False => "false",
                                _ => string.Empty
                            };
                        }
                    }
                    return string.Empty;
                }

                string host = NormalizeHost(GetStr("add", "address"));
                if (string.IsNullOrWhiteSpace(host))
                {
                    error = AppLocalization.T("VMess 链接缺少服务器地址 (add)", "VMess link is missing server address (add)");
                    return false;
                }

                string portRaw = GetStr("port");
                if (!int.TryParse(portRaw, out int port) || port is < 1 or > 65535)
                {
                    error = AppLocalization.T($"VMess 链接端口号无效 '{portRaw}'", $"Invalid port in VMess link '{portRaw}'");
                    return false;
                }

                int aid = 0;
                string aidRaw = GetStr("aid", "alterId");
                if (!string.IsNullOrEmpty(aidRaw) && !int.TryParse(aidRaw, out aid))
                {
                    aid = 0;
                }

                string network = GetStr("net", "network");
                if (string.IsNullOrWhiteSpace(network)) network = "tcp";
                network = network.ToLowerInvariant();

                string headerType = GetStr("type");
                if (string.IsNullOrWhiteSpace(headerType)) headerType = "none";

                string tlsRaw = GetStr("tls", "security").ToLowerInvariant();
                string security = tlsRaw is "tls" ? "tls" : "none";

                string pathVal = GetStr("path");
                string serviceName = GetStr("serviceName");
                string mode = GetStr("mode");
                if (network == "grpc")
                {
                    if (string.IsNullOrWhiteSpace(serviceName))
                    {
                        serviceName = pathVal;
                        pathVal = string.Empty;
                    }
                    if (string.IsNullOrWhiteSpace(mode) &&
                        !string.Equals(headerType, "none", StringComparison.OrdinalIgnoreCase))
                    {
                        mode = headerType;
                    }
                }

                string allowInsecRaw = GetStr("allowInsecure", "insecure", "skip-cert-verify");
                bool allowInsecure = allowInsecRaw == "1" || string.Equals(allowInsecRaw, "true", StringComparison.OrdinalIgnoreCase);

                var vmess = new VmessSettings
                {
                    Uuid = GetStr("id", "uuid"),
                    AlterId = Math.Max(0, aid),
                    Cipher = string.IsNullOrWhiteSpace(GetStr("scy", "cipher")) ? "auto" : GetStr("scy", "cipher"),
                    Network = network,
                    HeaderType = headerType,
                    Security = security,
                    Sni = GetStr("sni"),
                    Fingerprint = GetStr("fp", "fingerprint"),
                    Alpn = GetStr("alpn"),
                    AllowInsecure = allowInsecure,
                    Path = pathVal,
                    HostHeader = GetStr("host"),
                    ServiceName = serviceName,
                    Mode = mode
                };

                if (!vmess.Validate(out error))
                {
                    return false;
                }

                string remark = GetStr("ps", "name", "remark");
                var profile = new ProxyProfile
                {
                    Id = Guid.NewGuid(),
                    Protocol = ProxyProtocol.Vmess,
                    Host = host,
                    Port = port,
                    Vmess = vmess
                };
                profile.Name = string.IsNullOrEmpty(remark)
                    ? $"{profile.ProtocolDisplay} {profile.Host}:{profile.Port}"
                    : remark;
                proxy = profile;
                return true;
            }
            catch (JsonException)
            {
                error = AppLocalization.T("VMess Base64 JSON 解析失败", "Failed to parse VMess Base64 JSON");
                return false;
            }
        }

        // URI-style fallback: vmess://uuid@host:port?security=tls&type=ws...#remark
        if (rest.Contains('@') && Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            string host = NormalizeHost(uri.Host);
            int port = uri.Port;
            if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535)
            {
                error = AppLocalization.T("VMess URI 缺少有效地址或端口", "VMess URI is missing a valid host or port");
                return false;
            }

            Dictionary<string, string> query = ParseQueryString(uri.Query);
            string GetQuery(string key, string fallback = "") =>
                query.TryGetValue(key, out string? val) ? val : fallback;

            int aid = int.TryParse(GetQuery("aid", "0"), out int parsedAid) ? Math.Max(0, parsedAid) : 0;
            string allowInsecRaw = GetQuery("allowInsecure");
            if (string.IsNullOrEmpty(allowInsecRaw)) allowInsecRaw = GetQuery("insecure");
            bool allowInsecure = allowInsecRaw == "1" || string.Equals(allowInsecRaw, "true", StringComparison.OrdinalIgnoreCase);

            var vmess = new VmessSettings
            {
                Uuid = Uri.UnescapeDataString(uri.UserInfo ?? string.Empty).Trim(),
                AlterId = aid,
                Cipher = string.IsNullOrWhiteSpace(GetQuery("encryption")) ? (string.IsNullOrWhiteSpace(GetQuery("scy")) ? "auto" : GetQuery("scy")) : GetQuery("encryption"),
                Network = string.IsNullOrWhiteSpace(GetQuery("type")) ? "tcp" : GetQuery("type"),
                HeaderType = string.IsNullOrWhiteSpace(GetQuery("headerType")) ? "none" : GetQuery("headerType"),
                Security = string.IsNullOrWhiteSpace(GetQuery("security")) ? "none" : GetQuery("security"),
                Sni = GetQuery("sni"),
                Fingerprint = GetQuery("fp"),
                Alpn = GetQuery("alpn"),
                AllowInsecure = allowInsecure,
                Path = GetQuery("path"),
                HostHeader = GetQuery("host"),
                ServiceName = GetQuery("serviceName"),
                Mode = GetQuery("mode")
            };

            if (!vmess.Validate(out error))
            {
                return false;
            }

            string remark = !string.IsNullOrEmpty(uri.Fragment) && uri.Fragment.Length > 1
                ? Uri.UnescapeDataString(uri.Fragment[1..]).Trim()
                : string.Empty;

            var profile = new ProxyProfile
            {
                Id = Guid.NewGuid(),
                Protocol = ProxyProtocol.Vmess,
                Host = host,
                Port = port,
                Vmess = vmess
            };
            profile.Name = string.IsNullOrEmpty(remark)
                ? $"{profile.ProtocolDisplay} {profile.Host}:{profile.Port}"
                : remark;
            proxy = profile;
            return true;
        }

        error = AppLocalization.T("无效的 VMess 链接格式（期望 vmess://<Base64 JSON>）", "Invalid VMess link format (expected vmess://<Base64 JSON>)");
        return false;
    }

    private static bool TryParseShadowsocksLine(string line, bool allowXrayProtocols, out ProxyProfile? proxy, out string error)
    {
        proxy = null;
        error = string.Empty;

        if (!allowXrayProtocols)
        {
            error = AppLocalization.T(
                "检测到 Shadowsocks 节点，请先在「系统设置 → Xray-core 托管内核」中配置路径或一键下载 xray.exe",
                "Detected Shadowsocks node. Configure or download xray.exe in Settings → Xray-core first.");
            return false;
        }

        string rest = line["ss://".Length..].Trim();
        string remark = string.Empty;
        int hashIdx = rest.IndexOf('#');
        if (hashIdx >= 0)
        {
            remark = Uri.UnescapeDataString(rest[(hashIdx + 1)..]).Trim();
            rest = rest[..hashIdx];
        }

        string queryStr = string.Empty;
        int queryIdx = rest.IndexOf('?');
        if (queryIdx >= 0)
        {
            queryStr = rest[queryIdx..];
            rest = rest[..queryIdx];
        }

        // SIP002: ss://userinfo@host:port[/?query][#remark]
        int atIdx = rest.LastIndexOf('@');
        string userInfoPart;
        string endpointPart;

        if (atIdx >= 0)
        {
            userInfoPart = rest[..atIdx];
            endpointPart = rest[(atIdx + 1)..].TrimEnd('/');
            if (TryDecodeBase64Utf8(Uri.UnescapeDataString(userInfoPart), out string decodedUserInfo) &&
                decodedUserInfo.Contains(':'))
            {
                userInfoPart = decodedUserInfo;
            }
            else
            {
                userInfoPart = Uri.UnescapeDataString(userInfoPart);
            }
        }
        else
        {
            // Legacy Base64: ss://base64(method:password@host:port)[#remark]
            string trimmedLegacy = rest.TrimEnd('/');
            if (!TryDecodeBase64Utf8(trimmedLegacy, out string decodedLegacy))
            {
                error = AppLocalization.T("无效的 Shadowsocks (ss://) 链接格式", "Invalid Shadowsocks (ss://) link format");
                return false;
            }

            int legacyAt = decodedLegacy.LastIndexOf('@');
            if (legacyAt < 0)
            {
                error = AppLocalization.T("无效的 Shadowsocks (ss://) 链接：缺少 '@'", "Invalid Shadowsocks (ss://) link: missing '@'");
                return false;
            }

            userInfoPart = decodedLegacy[..legacyAt];
            endpointPart = decodedLegacy[(legacyAt + 1)..].Trim();
        }

        int firstColon = userInfoPart.IndexOf(':');
        if (firstColon <= 0)
        {
            error = AppLocalization.T("Shadowsocks 链接缺少加密方式或密码 (method:password)", "Shadowsocks link is missing cipher or password (method:password)");
            return false;
        }

        string method = userInfoPart[..firstColon].Trim().ToLowerInvariant();
        string password = userInfoPart[(firstColon + 1)..];

        if (!TryParseHostAndPort(endpointPart, out string host, out int port, out error))
        {
            return false;
        }

        Dictionary<string, string> query = ParseQueryString(queryStr);
        string uotRaw = query.TryGetValue("uot", out string? uVal) ? uVal : string.Empty;
        bool uot = uotRaw == "1" || string.Equals(uotRaw, "true", StringComparison.OrdinalIgnoreCase);
        string plugin = query.TryGetValue("plugin", out string? pVal) ? pVal.Trim() : string.Empty;

        var ss = new ShadowsocksSettings
        {
            Method = method,
            Password = password,
            Uot = uot,
            UotVersion = 2,
            Plugin = plugin
        };

        if (!ss.Validate(out error))
        {
            return false;
        }

        var profile = new ProxyProfile
        {
            Id = Guid.NewGuid(),
            Protocol = ProxyProtocol.Shadowsocks,
            Host = host,
            Port = port,
            Shadowsocks = ss
        };
        profile.Name = string.IsNullOrEmpty(remark)
            ? $"{profile.ProtocolDisplay} {profile.Host}:{profile.Port}"
            : remark;
        proxy = profile;
        return true;
    }

    private static bool TryDecodeBase64Utf8(string raw, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        try
        {
            string normalized = raw.Trim().Replace('-', '+').Replace('_', '/');
            int mod = normalized.Length % 4;
            if (mod == 1) return false;
            if (mod > 0) normalized = normalized.PadRight(normalized.Length + (4 - mod), '=');

            byte[] bytes = Convert.FromBase64String(normalized);
            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string EncodeBase64UrlNoPad(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static bool TryDecodeBase64UserPass(string raw, out string user, out string pass)
    {
        user = string.Empty;
        pass = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        try
        {
            string padded = raw.Replace('-', '+').Replace('_', '/');
            int mod = padded.Length % 4;
            if (mod > 0) padded = padded.PadRight(padded.Length + (4 - mod), '=');

            byte[] bytes = Convert.FromBase64String(padded);
            string decoded = Encoding.UTF8.GetString(bytes);
            int colon = decoded.IndexOf(':');
            if (colon > 0)
            {
                user = decoded[..colon];
                pass = decoded[(colon + 1)..];
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    private static string NormalizeHost(string? raw) =>
        (raw ?? string.Empty).Trim().Trim('[', ']');
}
