using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record RouteDecision(RoutingAction Action, string Reason, Guid? TargetProxyId = null)
{
    public string FormatTcpLabel(string? fallbackProxyName = null) => Action switch
    {
        RoutingAction.Reject => "Reject",
        RoutingAction.Direct => Reason switch
        {
            "CN" => "Direct (CN)",
            "Rule" => "Direct (Rule)",
            _ => "Direct"
        },
        _ => fallbackProxyName ?? "Proxy"
    };

    public string FormatUdpLabel(string? proxyProtocolOverride = null) => Action switch
    {
        RoutingAction.Reject => "Reject/UDP",
        RoutingAction.Direct => Reason switch
        {
            "CN" => "Direct (CN)/UDP",
            "Rule" => "Direct (Rule)/UDP",
            _ => "Direct/UDP"
        },
        _ => string.IsNullOrWhiteSpace(proxyProtocolOverride)
            ? "SOCKS5/UDP"
            : $"{proxyProtocolOverride}/UDP"
    };
}

/// <summary>
/// Thread-safe, lock-free traffic router evaluating LAN bypass, custom Direct/Proxy/Reject rules,
/// and Bypass CN (domain suffix/exact + merged sorted CIDR binary search) without leaking unknown
/// domains to local DNS.
/// </summary>
public sealed class TrafficRouter
{
    private readonly record struct Ipv4Range(uint Start, uint End);
    private readonly record struct Ipv6Range(UInt128 Start, UInt128 End);

    private sealed record CompiledRule(
        RoutingRuleType Type,
        string Pattern,
        RoutingAction Action,
        Guid? TargetProxyId,
        Ipv4Range? V4Range,
        Ipv6Range? V6Range);

    private sealed record CompiledCnTables(
        HashSet<string> SuffixDomains,
        HashSet<string> ExactDomains,
        Ipv4Range[] Ipv4Ranges,
        Ipv6Range[] Ipv6Ranges);

    private static readonly ConditionalWeakTable<CnRuleSetData, CompiledCnTables> CompiledCnCache = new();
    private static readonly CompiledCnTables EmptyCnTables = new(
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        [],
        []);

    private readonly bool _bypassLan;
    private readonly bool _bypassCn;
    private readonly CompiledRule[] _customRules;
    private readonly HashSet<string> _cnSuffixDomains;
    private readonly HashSet<string> _cnExactDomains;
    private readonly Ipv4Range[] _cnIpv4Ranges;
    private readonly Ipv6Range[] _cnIpv6Ranges;

    public bool BypassLan => _bypassLan;
    public bool BypassCn => _bypassCn;
    public int CustomRuleCount => _customRules.Length;

    private TrafficRouter(
        bool bypassLan,
        bool bypassCn,
        CompiledRule[] customRules,
        HashSet<string> cnSuffixDomains,
        HashSet<string> cnExactDomains,
        Ipv4Range[] cnIpv4Ranges,
        Ipv6Range[] cnIpv6Ranges)
    {
        _bypassLan = bypassLan;
        _bypassCn = bypassCn;
        _customRules = customRules;
        _cnSuffixDomains = cnSuffixDomains;
        _cnExactDomains = cnExactDomains;
        _cnIpv4Ranges = cnIpv4Ranges;
        _cnIpv6Ranges = cnIpv6Ranges;
    }

    public static TrafficRouter Create(
        bool bypassLan,
        bool bypassCn,
        IEnumerable<RoutingRule>? customRules,
        string? baseDir = null)
    {
        CnRuleSetData? cnData = bypassCn ? CnRulesManager.LoadEffectiveRules(baseDir) : null;
        return CreateFromData(bypassLan, bypassCn, customRules, cnData);
    }

    public static TrafficRouter CreateFromData(
        bool bypassLan,
        bool bypassCn,
        IEnumerable<RoutingRule>? customRules,
        CnRuleSetData? cnData)
    {
        var compiled = new List<CompiledRule>();
        if (customRules is not null)
        {
            foreach (RoutingRule rule in customRules)
            {
                if (rule is null || !rule.Enabled) continue;
                if (!RoutingRule.ValidatePattern(rule.Type, rule.Pattern, out string normalized, out _))
                {
                    continue;
                }

                Ipv4Range? v4 = null;
                Ipv6Range? v6 = null;
                if (rule.Type == RoutingRuleType.IpCidr)
                {
                    if (TryParseIpv4Range(normalized, out Ipv4Range r4))
                    {
                        v4 = r4;
                    }
                    else if (TryParseIpv6Range(normalized, out Ipv6Range r6))
                    {
                        v6 = r6;
                    }
                    else
                    {
                        continue;
                    }
                }

                Guid? targetProxyId = rule.Action == RoutingAction.Proxy ? rule.TargetProxyId : null;
                compiled.Add(new CompiledRule(rule.Type, normalized, rule.Action, targetProxyId, v4, v6));
            }
        }

        CompiledCnTables cnTables = bypassCn && cnData is not null
            ? CompiledCnCache.GetValue(cnData, CompileCnTables)
            : EmptyCnTables;

        return new TrafficRouter(
            bypassLan,
            bypassCn,
            [.. compiled],
            cnTables.SuffixDomains,
            cnTables.ExactDomains,
            cnTables.Ipv4Ranges,
            cnTables.Ipv6Ranges);
    }

    private static CompiledCnTables CompileCnTables(CnRuleSetData cnData)
    {
        var suffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var exacts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string d in cnData.SuffixDomains)
        {
            if (!string.IsNullOrWhiteSpace(d)) suffixes.Add(d.Trim().TrimEnd('.').ToLowerInvariant());
        }
        foreach (string d in cnData.ExactDomains)
        {
            if (!string.IsNullOrWhiteSpace(d)) exacts.Add(d.Trim().TrimEnd('.').ToLowerInvariant());
        }

        var parsedV4 = new List<Ipv4Range>(cnData.Ipv4Cidrs.Count);
        foreach (string cidr in cnData.Ipv4Cidrs)
        {
            if (TryParseIpv4Range(cidr, out Ipv4Range r)) parsedV4.Add(r);
        }
        Ipv4Range[] v4Ranges = MergeIpv4Ranges(parsedV4);

        var parsedV6 = new List<Ipv6Range>(cnData.Ipv6Cidrs.Count);
        foreach (string cidr in cnData.Ipv6Cidrs)
        {
            if (TryParseIpv6Range(cidr, out Ipv6Range r)) parsedV6.Add(r);
        }
        Ipv6Range[] v6Ranges = MergeIpv6Ranges(parsedV6);

        return new CompiledCnTables(suffixes, exacts, v4Ranges, v6Ranges);
    }

    public RouteDecision Evaluate(
        string? targetHost,
        IPAddress? targetIp,
        bool isFakeIpDomain,
        bool hasProxy,
        Func<Guid, bool>? hasRuleTargetProxy = null)
    {
        string normalizedHost = (targetHost ?? string.Empty).Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        IPAddress? effectiveIp = null;
        bool isIpLiteral = false;

        if (!isFakeIpDomain && targetIp is not null)
        {
            effectiveIp = NormalizeIp(targetIp);
            isIpLiteral = true;
        }
        else if (!isFakeIpDomain && IPAddress.TryParse(normalizedHost, out IPAddress? parsedHostIp))
        {
            effectiveIp = NormalizeIp(parsedHostIp);
            isIpLiteral = true;
        }
        else if (isFakeIpDomain && IPAddress.TryParse(normalizedHost, out IPAddress? fakeLiteralIp))
        {
            // Fake-IP entry whose domain fell back to an IP literal
            effectiveIp = NormalizeIp(fakeLiteralIp);
            isIpLiteral = true;
        }

        string? domain = !isIpLiteral && !string.IsNullOrEmpty(normalizedHost) ? normalizedHost : null;

        // 1. LAN / Loopback bypass (never treats Fake-IP as LAN)
        if (_bypassLan && effectiveIp is not null && LocalProxyBridge.IsLanOrLoopback(effectiveIp))
        {
            return new RouteDecision(RoutingAction.Direct, "LAN");
        }

        // 2. Custom rules (first match wins, higher priority than Bypass CN)
        for (int i = 0; i < _customRules.Length; i++)
        {
            CompiledRule rule = _customRules[i];
            bool matched = rule.Type switch
            {
                RoutingRuleType.DomainExact => domain is not null && string.Equals(domain, rule.Pattern, StringComparison.OrdinalIgnoreCase),
                RoutingRuleType.DomainSuffix => domain is not null && MatchesDomainSuffix(domain, rule.Pattern),
                RoutingRuleType.DomainKeyword => domain is not null && domain.Contains(rule.Pattern, StringComparison.OrdinalIgnoreCase),
                RoutingRuleType.IpCidr => effectiveIp is not null && MatchesCidr(effectiveIp, rule.V4Range, rule.V6Range),
                _ => false
            };

            if (matched)
            {
                if (rule.Action == RoutingAction.Proxy)
                {
                    if (rule.TargetProxyId is Guid targetId)
                    {
                        if (hasRuleTargetProxy is null || hasRuleTargetProxy(targetId))
                        {
                            return new RouteDecision(RoutingAction.Proxy, "Rule", targetId);
                        }
                        return hasProxy
                            ? new RouteDecision(RoutingAction.Proxy, "Rule")
                            : new RouteDecision(RoutingAction.Direct, "Direct");
                    }
                    if (!hasProxy)
                    {
                        return new RouteDecision(RoutingAction.Direct, "Direct");
                    }
                    return new RouteDecision(RoutingAction.Proxy, "Rule");
                }
                return new RouteDecision(rule.Action, "Rule");
            }
        }

        // 3. No upstream proxy configured -> Direct
        if (!hasProxy)
        {
            return new RouteDecision(RoutingAction.Direct, "Direct");
        }

        // 4. Bypass CN (DNS-leak-safe: unknown domains never trigger local DNS lookup)
        if (_bypassCn)
        {
            if (domain is not null)
            {
                if (MatchesCnDomain(domain))
                {
                    return new RouteDecision(RoutingAction.Direct, "CN");
                }
                return new RouteDecision(RoutingAction.Proxy, "Proxy");
            }

            if (effectiveIp is not null && MatchesCnIp(effectiveIp))
            {
                return new RouteDecision(RoutingAction.Direct, "CN");
            }
        }

        // 5. Default -> Proxy
        return new RouteDecision(RoutingAction.Proxy, "Proxy");
    }

    private bool MatchesCnDomain(string domain)
    {
        if (_cnExactDomains.Contains(domain))
        {
            return true;
        }

        int idx = 0;
        while (idx < domain.Length)
        {
            if (_cnSuffixDomains.Contains(domain[idx..]))
            {
                return true;
            }
            int dot = domain.IndexOf('.', idx);
            if (dot < 0) break;
            idx = dot + 1;
        }
        return false;
    }

    private bool MatchesCnIp(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork && _cnIpv4Ranges.Length > 0)
        {
            uint val = ToUInt32(ip);
            int lo = 0, hi = _cnIpv4Ranges.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                Ipv4Range r = _cnIpv4Ranges[mid];
                if (val < r.Start) hi = mid - 1;
                else if (val > r.End) lo = mid + 1;
                else return true;
            }
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && _cnIpv6Ranges.Length > 0)
        {
            UInt128 val = ToUInt128(ip);
            int lo = 0, hi = _cnIpv6Ranges.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                Ipv6Range r = _cnIpv6Ranges[mid];
                if (val < r.Start) hi = mid - 1;
                else if (val > r.End) lo = mid + 1;
                else return true;
            }
            return false;
        }

        return false;
    }

    private static bool MatchesDomainSuffix(string domain, string suffix) =>
        string.Equals(domain, suffix, StringComparison.OrdinalIgnoreCase) ||
        (domain.Length > suffix.Length &&
         domain[domain.Length - suffix.Length - 1] == '.' &&
         domain.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

    private static bool MatchesCidr(IPAddress ip, Ipv4Range? v4, Ipv6Range? v6)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork && v4.HasValue)
        {
            uint val = ToUInt32(ip);
            return val >= v4.Value.Start && val <= v4.Value.End;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && v6.HasValue)
        {
            UInt128 val = ToUInt128(ip);
            return val >= v6.Value.Start && val <= v6.Value.End;
        }
        return false;
    }

    private static IPAddress NormalizeIp(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static uint ToUInt32(IPAddress ip)
    {
        Span<byte> bytes = stackalloc byte[4];
        ip.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private static UInt128 ToUInt128(IPAddress ip)
    {
        Span<byte> bytes = stackalloc byte[16];
        ip.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    private static bool TryParseIpv4Range(string cidr, out Ipv4Range range)
    {
        range = default;
        int slash = cidr.IndexOf('/');
        if (slash <= 0) return false;
        if (!IPAddress.TryParse(cidr[..slash], out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(cidr[(slash + 1)..], out int prefix) ||
            prefix < 0 || prefix > 32)
        {
            return false;
        }

        uint addr = ToUInt32(ip);
        uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        uint start = addr & mask;
        uint end = start | ~mask;
        range = new Ipv4Range(start, end);
        return true;
    }

    private static bool TryParseIpv6Range(string cidr, out Ipv6Range range)
    {
        range = default;
        int slash = cidr.IndexOf('/');
        if (slash <= 0) return false;
        if (!IPAddress.TryParse(cidr[..slash], out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetworkV6 ||
            !int.TryParse(cidr[(slash + 1)..], out int prefix) ||
            prefix < 0 || prefix > 128)
        {
            return false;
        }

        UInt128 addr = ToUInt128(ip);
        UInt128 mask = prefix == 0 ? UInt128.Zero : UInt128.MaxValue << (128 - prefix);
        UInt128 start = addr & mask;
        UInt128 end = start | ~mask;
        range = new Ipv6Range(start, end);
        return true;
    }

    private static Ipv4Range[] MergeIpv4Ranges(List<Ipv4Range> ranges)
    {
        if (ranges.Count <= 1) return [.. ranges];
        ranges.Sort((a, b) => a.Start != b.Start ? a.Start.CompareTo(b.Start) : a.End.CompareTo(b.End));
        var merged = new List<Ipv4Range>(ranges.Count) { ranges[0] };
        for (int i = 1; i < ranges.Count; i++)
        {
            Ipv4Range prev = merged[^1];
            Ipv4Range cur = ranges[i];
            if (cur.Start <= prev.End || (prev.End < uint.MaxValue && cur.Start == prev.End + 1))
            {
                if (cur.End > prev.End) merged[^1] = new Ipv4Range(prev.Start, cur.End);
            }
            else
            {
                merged.Add(cur);
            }
        }
        return [.. merged];
    }

    private static Ipv6Range[] MergeIpv6Ranges(List<Ipv6Range> ranges)
    {
        if (ranges.Count <= 1) return [.. ranges];
        ranges.Sort((a, b) => a.Start != b.Start ? a.Start.CompareTo(b.Start) : a.End.CompareTo(b.End));
        var merged = new List<Ipv6Range>(ranges.Count) { ranges[0] };
        for (int i = 1; i < ranges.Count; i++)
        {
            Ipv6Range prev = merged[^1];
            Ipv6Range cur = ranges[i];
            if (cur.Start <= prev.End || (prev.End < UInt128.MaxValue && cur.Start == prev.End + 1))
            {
                if (cur.End > prev.End) merged[^1] = new Ipv6Range(prev.Start, cur.End);
            }
            else
            {
                merged.Add(cur);
            }
        }
        return [.. merged];
    }
}
