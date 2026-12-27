using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public enum ProxyAutoGroupStrategy
{
    Smart,
    Region,
    Protocol,
    Domain,
    Latency,
    Udp
}

public sealed record ProxyAutoGroupResult(
    int UpdatedCount,
    int UnchangedCount,
    int SkippedCustomCount,
    IReadOnlyList<string> GroupNames);

public static class ProxyAutoGrouper
{
    private const string LocalGroup = "本地 / 内网";

    private sealed class Region(string code, string name, string chineseAliases, string asciiAliases)
    {
        public string Code { get; } = code;
        public string GroupName { get; } = $"{name} ({code})";
        public string Flag { get; } = string.Concat(code.Select(c => char.ConvertFromUtf32(0x1F1E6 + c - 'A')));
        private readonly string[] _chineseNames = chineseAliases.Split('|');
        private readonly Regex _asciiPattern = new(
            $"(?<![A-Za-z])(?:{code}|{asciiAliases})(?![A-Za-z])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public bool Matches(string text) =>
            _chineseNames.Any(alias => text.Contains(alias, StringComparison.Ordinal)) ||
            _asciiPattern.IsMatch(text);
    }

    private static readonly Region[] Regions =
    [
        new("HK", "香港", "香港", "Hong[ -]?Kong|HKG"),
        new("TW", "台湾", "台湾|台北|臺灣|臺北", "Taiwan|Taipei|TPE"),
        new("JP", "日本", "日本|东京|大阪", "Japan|Tokyo|Osaka|NRT|HND|KIX"),
        new("SG", "新加坡", "新加坡|狮城", "Singapore|SIN"),
        new("US", "美国", "美国|洛杉矶|圣何塞|硅谷|纽约|西雅图|芝加哥|达拉斯", "United[ -]States|USA|Los[ -]Angeles|San[ -]Jose|Silicon[ -]Valley|New[ -]York|Seattle|Chicago|Dallas|LAX|SJC|SFO|JFK|NYC|SEA|ORD|DFW"),
        new("GB", "英国", "英国|伦敦", "UK|United[ -]Kingdom|England|London|LHR|LGW|LON"),
        new("DE", "德国", "德国|法兰克福", "Germany|Frankfurt|FRA"),
        new("KR", "韩国", "韩国|首尔", "(?:South[ -])?Korea|Seoul|ICN"),
        new("CA", "加拿大", "加拿大|多伦多|温哥华", "Canada|Toronto|Vancouver|YYZ|YVR"),
        new("FR", "法国", "法国|巴黎", "France|Paris|CDG"),
        new("NL", "荷兰", "荷兰|阿姆斯特丹", "Netherlands|Amsterdam|AMS"),
        new("AU", "澳大利亚", "澳大利亚|澳洲|悉尼|墨尔本", "Australia|Sydney|Melbourne|SYD|MEL"),
        new("RU", "俄罗斯", "俄罗斯", "Russia|Moscow|SVO"),
        new("ID", "印度尼西亚", "印度尼西亚|印尼", "Indonesia|Jakarta|CGK"),
        new("IN", "印度", "印度", "India|Mumbai|Delhi|BOM|DEL"),
        new("TR", "土耳其", "土耳其", "Turkey|Türkiye|Istanbul|IST"),
        new("MY", "马来西亚", "马来西亚", "Malaysia|Kuala[ -]Lumpur|KUL"),
        new("TH", "泰国", "泰国", "Thailand|Bangkok|BKK"),
        new("VN", "越南", "越南", "Vietnam|Hanoi|Ho[ -]Chi[ -]Minh|HAN|SGN"),
        new("PH", "菲律宾", "菲律宾", "Philippines|Manila|MNL"),
        new("BR", "巴西", "巴西", "Brazil|S[aã]o[ -]Paulo|GRU"),
        new("AR", "阿根廷", "阿根廷", "Argentina|Buenos[ -]Aires|EZE"),
        new("IT", "意大利", "意大利", "Italy|Rome|Milan|FCO|MXP"),
        new("ES", "西班牙", "西班牙", "Spain|Madrid|Barcelona|MAD|BCN"),
        new("CH", "瑞士", "瑞士", "Switzerland|Z[uü]rich|Geneva|ZRH|GVA"),
        new("SE", "瑞典", "瑞典", "Sweden|Stockholm|ARN"),
        new("PL", "波兰", "波兰", "Poland|Warsaw|WAW"),
        new("FI", "芬兰", "芬兰", "Finland|Helsinki|HEL"),
        new("IE", "爱尔兰", "爱尔兰", "Ireland|Dublin|DUB"),
        new("AE", "阿联酋", "阿联酋|迪拜", "UAE|United[ -]Arab[ -]Emirates|Dubai|DXB"),
        new("CN", "中国大陆", "中国|回国", "China|Beijing|Shanghai|Guangzhou|Shenzhen|PEK|PVG|CAN|SZX")
    ];

    private static readonly Dictionary<string, Region> RegionsByCode =
        Regions.ToDictionary(region => region.Code, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> TwoLevelSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "co.uk", "org.uk", "ac.uk", "net.uk", "com.cn", "net.cn", "org.cn", "com.hk", "net.hk",
        "org.hk", "co.jp", "ne.jp", "or.jp", "com.sg", "net.sg", "org.sg", "com.tw", "net.tw",
        "org.tw", "com.au", "net.au", "org.au", "edu.au", "co.nz", "org.nz", "co.kr", "co.in",
        "com.br", "com.ar", "com.my", "co.th", "com.vn", "com.ph", "co.id", "com.tr", "co.za"
    };

    public static string NormalizeGroupName(string? groupName)
    {
        string trimmed = groupName?.Trim() ?? string.Empty;
        return trimmed == ProxyProfile.UngroupedDisplayName ? string.Empty : trimmed;
    }

    public static ProxyAutoGroupStrategy ParseStrategy(string? strategyName) =>
        Enum.TryParse(strategyName, ignoreCase: true, out ProxyAutoGroupStrategy strategy) &&
        string.Equals(strategy.ToString(), strategyName?.Trim(), StringComparison.OrdinalIgnoreCase)
            ? strategy
            : ProxyAutoGroupStrategy.Smart;

    public static string GetStrategyDisplayName(ProxyAutoGroupStrategy strategy) => strategy switch
    {
        ProxyAutoGroupStrategy.Region => "地区 / 出口",
        ProxyAutoGroupStrategy.Protocol => "协议类型",
        ProxyAutoGroupStrategy.Domain => "域名 / 网段",
        ProxyAutoGroupStrategy.Latency => "延迟等级",
        ProxyAutoGroupStrategy.Udp => "UDP 能力",
        _ => "智能分组"
    };

    public static string InferGroupName(ProxyProfile proxy, ProxyAutoGroupStrategy strategy = ProxyAutoGroupStrategy.Smart) =>
        strategy switch
        {
            ProxyAutoGroupStrategy.Region => InferRegion(proxy) ?? string.Empty,
            ProxyAutoGroupStrategy.Protocol => GetProtocolLabel(proxy),
            ProxyAutoGroupStrategy.Domain => InferDomain(proxy.Host),
            ProxyAutoGroupStrategy.Latency => proxy.LastLatencyMs switch
            {
                <= 120 => "低延迟 (≤120ms)",
                <= 350 => "中延迟 (121-350ms)",
                > 350 => "高延迟 (>350ms)",
                _ => proxy.IsTesting || string.IsNullOrWhiteSpace(proxy.LastTestStatus) ||
                     string.Equals(proxy.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase)
                    ? "未测速"
                    : "不可用 / 超时"
            },
            ProxyAutoGroupStrategy.Udp => proxy.IsUdpAvailable ? "支持 UDP / XUDP" : proxy.UdpTestState switch
            {
                "Unsupported" => "仅支持 TCP",
                "Error" => "UDP 检测失败",
                _ => "UDP 未检测"
            },
            _ => InferRegion(proxy) ?? GetProtocolLabel(proxy)
        };

    public static ProxyAutoGroupResult ApplyAutoGrouping(
        IEnumerable<ProxyProfile> proxies,
        ProxyAutoGroupStrategy strategy = ProxyAutoGroupStrategy.Smart,
        bool onlyUngrouped = false)
    {
        int updated = 0, unchanged = 0, skipped = 0;
        var groupNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ProxyProfile proxy in proxies)
        {
            if (onlyUngrouped && proxy.HasGroupName)
            {
                skipped++;
            }
            else
            {
                string inferred = NormalizeGroupName(InferGroupName(proxy, strategy));
                if (!string.Equals(proxy.GroupName, inferred, StringComparison.Ordinal))
                {
                    proxy.GroupName = inferred;
                    updated++;
                }
                else
                {
                    unchanged++;
                }
            }

            string groupName = NormalizeGroupName(proxy.GroupName);
            if (groupName.Length > 0) groupNames.Add(groupName);
        }

        return new(updated, unchanged, skipped, groupNames.OrderBy(g => g, StringComparer.CurrentCultureIgnoreCase).ToArray());
    }

    private static string GetProtocolLabel(ProxyProfile proxy) =>
        proxy.HasSecurityBadge ? $"{proxy.ProtocolDisplay} ({proxy.SecurityBadgeText})" : proxy.ProtocolDisplay;

    private static string? InferRegion(ProxyProfile proxy)
    {
        if (IsLocalHost(NormalizeHost(proxy.Host))) return LocalGroup;

        string code = proxy.ExitCountryCode?.Trim().ToUpperInvariant() ?? string.Empty;
        string exitCountry = proxy.ExitLocation?.Split('·', 2)[0].Trim() ?? string.Empty;
        if (code == "UK") code = "GB";
        if (code.Length == 2 && code.All(c => c is >= 'A' and <= 'Z'))
        {
            if (RegionsByCode.TryGetValue(code, out Region? region)) return region.GroupName;
            return exitCountry.Length == 0 || string.Equals(exitCountry, code, StringComparison.OrdinalIgnoreCase)
                ? code
                : $"{exitCountry} ({code})";
        }

        return MatchRegion(exitCountry) ?? MatchRegion(proxy.Name) ??
               MatchRegion(proxy.Host) ?? MatchRegion(proxy.GetSniForRegionInference());
    }

    private static string? MatchRegion(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        return Regions.FirstOrDefault(region => text.Contains(region.Flag, StringComparison.Ordinal))?.GroupName
            ?? Regions.FirstOrDefault(region => region.Matches(text))?.GroupName;
    }

    private static string NormalizeHost(string? host) =>
        (host ?? string.Empty).Trim().TrimEnd('.').Trim('[', ']');

    private static bool IsLocalHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host, out IPAddress? address) && IsLocalAddress(address);
    }

    private static bool IsLocalAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal;
        }

        byte[] bytes = address.GetAddressBytes();
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168) ||
               (bytes[0] == 169 && bytes[1] == 254);
    }

    private static string InferDomain(string? server)
    {
        string host = NormalizeHost(server);
        if (IsLocalHost(host)) return LocalGroup;
        if (IPAddress.TryParse(host, out IPAddress? address))
        {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            byte[] bytes = address.GetAddressBytes();
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                return $"IP 段 {bytes[0]}.{bytes[1]}.{bytes[2]}.x";
            }

            return $"IPv6 {(bytes[0] << 8 | bytes[1]):x}:{(bytes[2] << 8 | bytes[3]):x}:{(bytes[4] << 8 | bytes[5]):x}::/48";
        }

        string[] labels = host.ToLowerInvariant().Split('.', StringSplitOptions.RemoveEmptyEntries);
        string suffix = string.Join('.', labels.TakeLast(2));
        return TwoLevelSuffixes.Contains(suffix) ? string.Join('.', labels.TakeLast(3)) : suffix;
    }
}
