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
    private static string LocalGroup => AppLocalization.T("本地 / 内网", "Local / LAN");

    private sealed class Region(string code, string zhName, string enName, string chineseAliases, string asciiAliases)
    {
        public string Code { get; } = code;
        public string GroupName => $"{AppLocalization.T(zhName, enName)} ({Code})";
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
        new("HK", "香港", "Hong Kong", "香港", "Hong[ -]?Kong|HKG"),
        new("TW", "台湾", "Taiwan", "台湾|台北|臺灣|臺北", "Taiwan|Taipei|TPE"),
        new("JP", "日本", "Japan", "日本|东京|大阪", "Japan|Tokyo|Osaka|NRT|HND|KIX"),
        new("SG", "新加坡", "Singapore", "新加坡|狮城", "Singapore|SIN"),
        new("US", "美国", "United States", "美国|洛杉矶|圣何塞|硅谷|纽约|西雅图|芝加哥|达拉斯", "United[ -]States|USA|Los[ -]Angeles|San[ -]Jose|Silicon[ -]Valley|New[ -]York|Seattle|Chicago|Dallas|LAX|SJC|SFO|JFK|NYC|SEA|ORD|DFW"),
        new("GB", "英国", "United Kingdom", "英国|伦敦", "UK|United[ -]Kingdom|England|London|LHR|LGW|LON"),
        new("DE", "德国", "Germany", "德国|法兰克福", "Germany|Frankfurt|FRA"),
        new("KR", "韩国", "South Korea", "韩国|首尔", "(?:South[ -])?Korea|Seoul|ICN"),
        new("CA", "加拿大", "Canada", "加拿大|多伦多|温哥华", "Canada|Toronto|Vancouver|YYZ|YVR"),
        new("FR", "法国", "France", "法国|巴黎", "France|Paris|CDG"),
        new("NL", "荷兰", "Netherlands", "荷兰|阿姆斯特丹", "Netherlands|Amsterdam|AMS"),
        new("AU", "澳大利亚", "Australia", "澳大利亚|澳洲|悉尼|墨尔本", "Australia|Sydney|Melbourne|SYD|MEL"),
        new("RU", "俄罗斯", "Russia", "俄罗斯", "Russia|Moscow|SVO"),
        new("ID", "印度尼西亚", "Indonesia", "印度尼西亚|印尼", "Indonesia|Jakarta|CGK"),
        new("IN", "印度", "India", "印度", "India|Mumbai|Delhi|BOM|DEL"),
        new("TR", "土耳其", "Turkey", "土耳其", "Turkey|Türkiye|Istanbul|IST"),
        new("MY", "马来西亚", "Malaysia", "马来西亚", "Malaysia|Kuala[ -]Lumpur|KUL"),
        new("TH", "泰国", "Thailand", "泰国", "Thailand|Bangkok|BKK"),
        new("VN", "越南", "Vietnam", "越南", "Vietnam|Hanoi|Ho[ -]Chi[ -]Minh|HAN|SGN"),
        new("PH", "菲律宾", "Philippines", "菲律宾", "Philippines|Manila|MNL"),
        new("BR", "巴西", "Brazil", "巴西", "Brazil|S[aã]o[ -]Paulo|GRU"),
        new("AR", "阿根廷", "Argentina", "阿根廷", "Argentina|Buenos[ -]Aires|EZE"),
        new("IT", "意大利", "Italy", "意大利", "Italy|Rome|Milan|FCO|MXP"),
        new("ES", "西班牙", "Spain", "西班牙", "Spain|Madrid|Barcelona|MAD|BCN"),
        new("CH", "瑞士", "Switzerland", "瑞士", "Switzerland|Z[uü]rich|Geneva|ZRH|GVA"),
        new("SE", "瑞典", "Sweden", "瑞典", "Sweden|Stockholm|ARN"),
        new("PL", "波兰", "Poland", "波兰", "Poland|Warsaw|WAW"),
        new("FI", "芬兰", "Finland", "芬兰", "Finland|Helsinki|HEL"),
        new("IE", "爱尔兰", "Ireland", "爱尔兰", "Ireland|Dublin|DUB"),
        new("AE", "阿联酋", "UAE", "阿联酋|迪拜", "UAE|United[ -]Arab[ -]Emirates|Dubai|DXB"),
        new("CN", "中国大陆", "China", "中国|回国", "China|Beijing|Shanghai|Guangzhou|Shenzhen|PEK|PVG|CAN|SZX")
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
        return string.Equals(trimmed, ProxyProfile.UngroupedDisplayName, StringComparison.Ordinal) ? string.Empty : trimmed;
    }

    public static ProxyAutoGroupStrategy ParseStrategy(string? strategyName) =>
        Enum.TryParse(strategyName, ignoreCase: true, out ProxyAutoGroupStrategy strategy) &&
        string.Equals(strategy.ToString(), strategyName?.Trim(), StringComparison.OrdinalIgnoreCase)
            ? strategy
            : ProxyAutoGroupStrategy.Smart;

    public static string GetStrategyDisplayName(ProxyAutoGroupStrategy strategy) => strategy switch
    {
        ProxyAutoGroupStrategy.Region => AppLocalization.T("地区 / 出口", "Region / Exit"),
        ProxyAutoGroupStrategy.Protocol => AppLocalization.T("协议类型", "Protocol"),
        ProxyAutoGroupStrategy.Domain => AppLocalization.T("域名 / 网段", "Domain / Subnet"),
        ProxyAutoGroupStrategy.Latency => AppLocalization.T("延迟等级", "Latency"),
        ProxyAutoGroupStrategy.Udp => AppLocalization.T("UDP 能力", "UDP Capability"),
        _ => AppLocalization.T("智能分组", "Smart Group")
    };

    public static string InferGroupName(ProxyProfile proxy, ProxyAutoGroupStrategy strategy = ProxyAutoGroupStrategy.Smart) =>
        strategy switch
        {
            ProxyAutoGroupStrategy.Region => InferRegion(proxy) ?? string.Empty,
            ProxyAutoGroupStrategy.Protocol => GetProtocolLabel(proxy),
            ProxyAutoGroupStrategy.Domain => InferDomain(proxy.Host),
            ProxyAutoGroupStrategy.Latency => proxy.LastLatencyMs switch
            {
                <= 120 => AppLocalization.T("低延迟 (≤120ms)", "Low Latency (≤120ms)"),
                <= 350 => AppLocalization.T("中延迟 (121-350ms)", "Medium Latency (121-350ms)"),
                > 350 => AppLocalization.T("高延迟 (>350ms)", "High Latency (>350ms)"),
                _ => proxy.IsTesting || string.IsNullOrWhiteSpace(proxy.LastTestStatus) ||
                     string.Equals(proxy.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase)
                    ? AppLocalization.T("未测速", "Untested")
                    : AppLocalization.T("不可用 / 超时", "Unavailable / Timeout")
            },
            ProxyAutoGroupStrategy.Udp => proxy.IsUdpAvailable ? AppLocalization.T("支持 UDP / XUDP", "UDP / XUDP Supported") : proxy.UdpTestState switch
            {
                "Unsupported" => AppLocalization.T("仅支持 TCP", "TCP Only"),
                "Error" => AppLocalization.T("UDP 检测失败", "UDP Failed"),
                _ => AppLocalization.T("UDP 未检测", "UDP Untested")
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
                return AppLocalization.T(
                    $"IP 段 {bytes[0]}.{bytes[1]}.{bytes[2]}.x",
                    $"IP Subnet {bytes[0]}.{bytes[1]}.{bytes[2]}.x");
            }

            return $"IPv6 {(bytes[0] << 8 | bytes[1]):x}:{(bytes[2] << 8 | bytes[3]):x}:{(bytes[4] << 8 | bytes[5]):x}::/48";
        }

        string[] labels = host.ToLowerInvariant().Split('.', StringSplitOptions.RemoveEmptyEntries);
        string suffix = string.Join('.', labels.TakeLast(2));
        return TwoLevelSuffixes.Contains(suffix) ? string.Join('.', labels.TakeLast(3)) : suffix;
    }
}
