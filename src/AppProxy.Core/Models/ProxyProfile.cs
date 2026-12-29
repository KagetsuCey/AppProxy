using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

public enum ProxyProtocol
{
    Socks5,
    Http,
    Https,
    Vless,
    Trojan,
    Vmess,
    Shadowsocks
}

public partial class ProxyProfile : ObservableObject
{
    public const string UngroupedDisplayNameZh = "未分组";
    public const string UngroupedDisplayNameEn = "Ungrouped";
    public static string UngroupedDisplayName => AppLocalization.T(UngroupedDisplayNameZh, UngroupedDisplayNameEn);
    public static bool IsUngroupedName(string? name) =>
        string.Equals(name, UngroupedDisplayNameZh, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, UngroupedDisplayNameEn, StringComparison.OrdinalIgnoreCase);

    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _name = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasGroupName))]
    [NotifyPropertyChangedFor(nameof(EffectiveGroupName))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _groupName = string.Empty;

    [JsonIgnore]
    public bool HasGroupName => !string.IsNullOrWhiteSpace(GroupName);

    [JsonIgnore]
    public string EffectiveGroupName => HasGroupName ? GroupName.Trim() : UngroupedDisplayName;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(SecurityBadgeText))]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    [NotifyPropertyChangedFor(nameof(ProtocolSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasProtocolSummary))]
    [NotifyPropertyChangedFor(nameof(VlessSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasVlessSummary))]
    [NotifyPropertyChangedFor(nameof(SupportsUdpProxy))]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(RequiresXrayCore))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private ProxyProtocol _protocol = ProxyProtocol.Socks5;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EndpointDisplay))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _host = "127.0.0.1";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EndpointDisplay))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private int _port = 1080;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _username = string.Empty;

    [ObservableProperty]
    private string _password = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(SecurityBadgeText))]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    [NotifyPropertyChangedFor(nameof(ProtocolSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasProtocolSummary))]
    [NotifyPropertyChangedFor(nameof(VlessSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasVlessSummary))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private VlessSettings? _vless;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(SecurityBadgeText))]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    [NotifyPropertyChangedFor(nameof(ProtocolSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasProtocolSummary))]
    [NotifyPropertyChangedFor(nameof(VlessSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasVlessSummary))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private TrojanSettings? _trojan;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(SecurityBadgeText))]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    [NotifyPropertyChangedFor(nameof(ProtocolSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasProtocolSummary))]
    [NotifyPropertyChangedFor(nameof(VlessSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasVlessSummary))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private VmessSettings? _vmess;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasAuth))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    [NotifyPropertyChangedFor(nameof(SecurityBadgeText))]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    [NotifyPropertyChangedFor(nameof(ProtocolSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasProtocolSummary))]
    [NotifyPropertyChangedFor(nameof(VlessSummaryText))]
    [NotifyPropertyChangedFor(nameof(HasVlessSummary))]
    [NotifyPropertyChangedFor(nameof(SupportsUdpProxy))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private ShadowsocksSettings? _shadowsocks;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private Guid? _subscriptionId;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasUpstreamProxy))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private Guid? _upstreamProxyId;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasFailoverProxy))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private Guid? _failoverProxyId;

    private int _failoverTimeoutSeconds = 5;

    public int FailoverTimeoutSeconds
    {
        get => _failoverTimeoutSeconds is >= 1 and <= 60 ? _failoverTimeoutSeconds : 5;
        set
        {
            int clamped = Math.Clamp(value, 1, 60);
            SetProperty(ref _failoverTimeoutSeconds, clamped);
        }
    }

    [JsonIgnore]
    public bool HasUpstreamProxy => UpstreamProxyId.HasValue && UpstreamProxyId.Value != Guid.Empty;

    [JsonIgnore]
    public bool HasFailoverProxy => FailoverProxyId.HasValue && FailoverProxyId.Value != Guid.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private bool _isSelected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExitInfo))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeState))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _exitIp = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExitInfo))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _exitCountryCode = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExitInfo))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeState))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _exitLocation = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _exitIsp = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(LatencyDisplay))]
    [NotifyPropertyChangedFor(nameof(LatencyLevel))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private int? _lastLatencyMs;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(LatencyDisplay))]
    [NotifyPropertyChangedFor(nameof(LatencyLevel))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _lastTestStatus = "Untested";

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(LatencyDisplay))]
    [NotifyPropertyChangedFor(nameof(LatencyLevel))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private bool _isTesting;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(HasUdpTestInfo))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private bool _isTestingUdp;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(HasUdpTestInfo))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _udpTestState = "Untested";

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _udpBadgeText = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private string _udpTooltipText = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private bool _isUdpAvailable;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(HasExitInfo))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeState))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private bool _isDetectingExitIp;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(HasExitInfo))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitTooltipText))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeState))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private string _exitDetectError = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(ExitBadgeText))]
    [NotifyPropertyChangedFor(nameof(ExitBadgeState))]
    [NotifyPropertyChangedFor(nameof(CompactDetailsTooltip))]
    private bool _isExitIpCopied;

    [JsonIgnore]
    public string ProtocolDisplay => Protocol switch
    {
        ProxyProtocol.Socks5 => "SOCKS5",
        ProxyProtocol.Http => "HTTP",
        ProxyProtocol.Https => "HTTPS",
        ProxyProtocol.Vless => "VLESS",
        ProxyProtocol.Trojan => "TROJAN",
        ProxyProtocol.Vmess => "VMESS",
        ProxyProtocol.Shadowsocks => "SS",
        _ => "UNKNOWN"
    };

    [JsonIgnore]
    public bool RequiresXrayCore =>
        Protocol is ProxyProtocol.Vless or ProxyProtocol.Trojan or ProxyProtocol.Vmess or ProxyProtocol.Shadowsocks;

    [JsonIgnore]
    public bool SupportsUdpProxy =>
        Protocol is ProxyProtocol.Socks5 or ProxyProtocol.Vless or ProxyProtocol.Trojan or ProxyProtocol.Vmess or ProxyProtocol.Shadowsocks;

    [JsonIgnore]
    public bool HasUdpTestInfo =>
        IsTestingUdp || !string.Equals(UdpTestState, "Untested", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public string SecurityBadgeText => Protocol switch
    {
        ProxyProtocol.Vless => Vless?.NormalizedSecurity switch
        {
            "reality" => "REALITY",
            "tls" => "TLS",
            _ => string.Empty
        },
        ProxyProtocol.Trojan => Trojan?.NormalizedSecurity switch
        {
            "reality" => "REALITY",
            "tls" => "TLS",
            _ => string.Empty
        },
        ProxyProtocol.Vmess => Vmess?.NormalizedSecurity == "tls" ? "TLS" : string.Empty,
        ProxyProtocol.Shadowsocks => Shadowsocks is null || Shadowsocks.IsPlainMethod
            ? string.Empty
            : Shadowsocks.IsSs2022 ? "SS-2022" : "AEAD",
        _ => string.Empty
    };

    [JsonIgnore]
    public bool HasSecurityBadge => !string.IsNullOrEmpty(SecurityBadgeText);

    [JsonIgnore]
    public string ProtocolSummaryText
    {
        get
        {
            switch (Protocol)
            {
                case ProxyProtocol.Vless when Vless is not null:
                    return BuildTransportSummary(Vless.NormalizedNetwork, Vless.Sni, Vless.HostHeader, Vless.Path, Vless.ServiceName);
                case ProxyProtocol.Trojan when Trojan is not null:
                    return BuildTransportSummary(Trojan.NormalizedNetwork, Trojan.Sni, Trojan.HostHeader, Trojan.Path, Trojan.ServiceName);
                case ProxyProtocol.Vmess when Vmess is not null:
                {
                    string summary = BuildTransportSummary(Vmess.NormalizedNetwork, Vmess.Sni, Vmess.HostHeader, Vmess.Path, Vmess.ServiceName);
                    string cipher = Vmess.NormalizedCipher;
                    bool hasDetail = !string.IsNullOrWhiteSpace(Vmess.Sni) ||
                                     !string.IsNullOrWhiteSpace(Vmess.HostHeader) ||
                                     !string.IsNullOrWhiteSpace(Vmess.Path) ||
                                     !string.IsNullOrWhiteSpace(Vmess.ServiceName);
                    if (!hasDetail && !string.Equals(cipher, "auto", StringComparison.OrdinalIgnoreCase))
                    {
                        return $"{summary} · {cipher}";
                    }
                    return summary;
                }
                case ProxyProtocol.Shadowsocks when Shadowsocks is not null:
                    return Shadowsocks.Uot
                        ? $"{Shadowsocks.NormalizedMethod} · UoT"
                        : Shadowsocks.NormalizedMethod;
                default:
                    return string.Empty;
            }
        }
    }

    [JsonIgnore]
    public bool HasProtocolSummary => !string.IsNullOrEmpty(ProtocolSummaryText);

    [JsonIgnore]
    public string VlessSummaryText => ProtocolSummaryText;

    [JsonIgnore]
    public bool HasVlessSummary => HasProtocolSummary;

    private static string BuildTransportSummary(string normalizedNetwork, string sni, string hostHeader, string path, string serviceName)
    {
        var parts = new List<string>(3)
        {
            normalizedNetwork.ToUpperInvariant()
        };

        string sniOrHost = !string.IsNullOrWhiteSpace(sni)
            ? sni.Trim()
            : hostHeader.Trim();
        if (!string.IsNullOrEmpty(sniOrHost))
        {
            parts.Add(sniOrHost);
        }

        string pathOrService = !string.IsNullOrWhiteSpace(path)
            ? path.Trim()
            : serviceName.Trim();
        if (!string.IsNullOrEmpty(pathOrService))
        {
            parts.Add(pathOrService);
        }

        return string.Join(" · ", parts);
    }

    public string? GetSniForRegionInference() => Protocol switch
    {
        ProxyProtocol.Vless => Vless?.Sni,
        ProxyProtocol.Trojan => Trojan?.Sni,
        ProxyProtocol.Vmess => Vmess?.Sni,
        _ => null
    };

    public bool ValidateXraySettings(out string error)
    {
        switch (Protocol)
        {
            case ProxyProtocol.Vless:
                if (Vless is null)
                {
                    error = AppLocalization.T("VLESS 节点缺少 vless 参数对象", "VLESS node is missing its vless settings object");
                    return false;
                }
                return Vless.Validate(out error);
            case ProxyProtocol.Trojan:
                if (Trojan is null)
                {
                    error = AppLocalization.T("Trojan 节点缺少 trojan 参数对象", "Trojan node is missing its trojan settings object");
                    return false;
                }
                return Trojan.Validate(out error);
            case ProxyProtocol.Vmess:
                if (Vmess is null)
                {
                    error = AppLocalization.T("VMess 节点缺少 vmess 参数对象", "VMess node is missing its vmess settings object");
                    return false;
                }
                return Vmess.Validate(out error);
            case ProxyProtocol.Shadowsocks:
                if (Shadowsocks is null)
                {
                    error = AppLocalization.T("Shadowsocks 节点缺少 shadowsocks 参数对象", "Shadowsocks node is missing its shadowsocks settings object");
                    return false;
                }
                return Shadowsocks.Validate(out error);
            default:
                error = string.Empty;
                return true;
        }
    }

    [JsonIgnore]
    public string EndpointDisplay => $"{Host}:{Port}";

    [JsonIgnore]
    public bool HasAuth => !RequiresXrayCore && !string.IsNullOrWhiteSpace(Username);

    [JsonIgnore]
    public string LatencyDisplay => IsTesting
        ? "Testing..."
        : LastLatencyMs.HasValue
            ? $"{LastLatencyMs.Value} ms"
            : LastTestStatus;

    [JsonIgnore]
    public string LatencyLevel
    {
        get
        {
            if (IsTesting) return "Testing";
            if (LastLatencyMs.HasValue)
            {
                return LastLatencyMs.Value switch
                {
                    <= 120 => "Good",
                    <= 350 => "Medium",
                    _ => "Bad"
                };
            }

            return string.Equals(LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(LastTestStatus, "Canceled", StringComparison.OrdinalIgnoreCase)
                ? "Untested"
                : "Bad";
        }
    }

    [JsonIgnore]
    public bool HasExitInfo =>
        IsDetectingExitIp ||
        !string.IsNullOrWhiteSpace(ExitIp) ||
        !string.IsNullOrWhiteSpace(ExitLocation) ||
        !string.IsNullOrWhiteSpace(ExitDetectError);

    [JsonIgnore]
    public string ExitBadgeState
    {
        get
        {
            if (IsDetectingExitIp) return "Detecting";
            if (IsExitIpCopied && !string.IsNullOrWhiteSpace(ExitIp)) return "Copied";
            if (!string.IsNullOrWhiteSpace(ExitIp) || !string.IsNullOrWhiteSpace(ExitLocation)) return "Ok";
            if (!string.IsNullOrWhiteSpace(ExitDetectError)) return "Error";
            return "None";
        }
    }

    [JsonIgnore]
    public string ExitBadgeText
    {
        get
        {
            if (IsDetectingExitIp) return AppLocalization.T("检测出口中...", "Detecting...");
            if (IsExitIpCopied && !string.IsNullOrWhiteSpace(ExitIp))
                return AppLocalization.T($"✓ 已复制 {ExitIp.Trim()}", $"✓ Copied {ExitIp.Trim()}");
            if (!string.IsNullOrWhiteSpace(ExitIp) || !string.IsNullOrWhiteSpace(ExitLocation))
            {
                var parts = new List<string>(3);
                string cc = ExitCountryCode.Trim();
                string loc = ExitLocation.Trim();
                string ip = ExitIp.Trim();

                if (!string.IsNullOrEmpty(cc))
                {
                    parts.Add(cc);
                }
                if (!string.IsNullOrEmpty(loc) &&
                    !string.Equals(loc, cc, StringComparison.OrdinalIgnoreCase))
                {
                    parts.Add(loc);
                }
                if (!string.IsNullOrEmpty(ip))
                {
                    parts.Add(ip);
                }
                return string.Join(" · ", parts);
            }

            return ExitDetectError.Trim();
        }
    }

    [JsonIgnore]
    public string ExitTooltipText
    {
        get
        {
            if (IsDetectingExitIp) return AppLocalization.T("正在经由代理节点探测落地出口 IP 与地区...", "Probing exit IP and region through proxy...");
            if (!string.IsNullOrWhiteSpace(ExitIp) || !string.IsNullOrWhiteSpace(ExitLocation))
            {
                var lines = new List<string>(4);
                if (!string.IsNullOrWhiteSpace(ExitIp)) lines.Add(AppLocalization.T($"出口 IP: {ExitIp}", $"Exit IP: {ExitIp}"));
                if (!string.IsNullOrWhiteSpace(ExitLocation))
                {
                    string region = string.IsNullOrWhiteSpace(ExitCountryCode)
                        ? ExitLocation
                        : $"{ExitLocation} ({ExitCountryCode})";
                    lines.Add(AppLocalization.T($"归属地: {region}", $"Location: {region}"));
                }
                if (!string.IsNullOrWhiteSpace(ExitIsp)) lines.Add(AppLocalization.T($"运营商: {ExitIsp}", $"ISP: {ExitIsp}"));
                if (!string.IsNullOrWhiteSpace(ExitIp)) lines.Add(AppLocalization.T("点击可复制出口 IP", "Click to copy exit IP"));
                return string.Join(Environment.NewLine, lines);
            }

            return !string.IsNullOrWhiteSpace(ExitDetectError)
                ? AppLocalization.T($"上次检测失败: {ExitDetectError}", $"Last check failed: {ExitDetectError}")
                : string.Empty;
        }
    }

    [JsonIgnore]
    public string CompactDetailsTooltip
    {
        get
        {
            string security = HasSecurityBadge ? $" {SecurityBadgeText}" : string.Empty;
            string group = HasGroupName ? AppLocalization.T($" · 分组: {EffectiveGroupName}", $" · Group: {EffectiveGroupName}") : string.Empty;
            string auth = HasAuth ? AppLocalization.T(" · 认证", " · Auth") : string.Empty;
            string vless = HasVlessSummary ? $" · {VlessSummaryText}" : string.Empty;
            var lines = new List<string>(5)
            {
                $"{Name} ({ProtocolDisplay}{security}){group}",
                $"{EndpointDisplay}{auth}{vless}",
                AppLocalization.T($"延迟: {LatencyDisplay}", $"Latency: {LatencyDisplay}")
            };

            if (HasExitInfo)
            {
                string isp = string.IsNullOrWhiteSpace(ExitIsp) ? string.Empty : $" · {ExitIsp}";
                lines.Add(AppLocalization.T($"出口: {ExitBadgeText}{isp}", $"Exit: {ExitBadgeText}{isp}"));
            }

            if (HasUdpTestInfo) lines.Add($"UDP: {UdpBadgeText}");
            return string.Join(Environment.NewLine, lines);
        }
    }

    public void NotifyLocalizationChanged()
    {
        OnPropertyChanged(nameof(EffectiveGroupName));
        OnPropertyChanged(nameof(ExitBadgeText));
        OnPropertyChanged(nameof(ExitTooltipText));
        OnPropertyChanged(nameof(CompactDetailsTooltip));
    }

    private static readonly Regex CopySuffixRegex = new(@"\s*\((?:副本|Copy)(?:\s+\d+)?\)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static string BuildDuplicateName(string? sourceName, IEnumerable<string>? existingNames = null)
    {
        string raw = string.IsNullOrWhiteSpace(sourceName) ? "Proxy" : sourceName.Trim();
        string baseName = CopySuffixRegex.Replace(raw, string.Empty).Trim();
        if (string.IsNullOrEmpty(baseName))
        {
            baseName = "Proxy";
        }

        var used = existingNames is not null
            ? new HashSet<string>(existingNames.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        string firstCandidate = AppLocalization.T($"{baseName} (副本)", $"{baseName} (Copy)");
        if (used is null || !used.Contains(firstCandidate))
        {
            return firstCandidate;
        }

        for (int i = 2; ; i++)
        {
            string candidate = AppLocalization.T($"{baseName} (副本 {i})", $"{baseName} (Copy {i})");
            if (!used.Contains(candidate))
            {
                return candidate;
            }
        }
    }

    public ProxyProfile CreateDuplicate(IEnumerable<string>? existingNames = null, string? customName = null) => new()
    {
        Id = Guid.NewGuid(),
        Name = string.IsNullOrWhiteSpace(customName)
            ? BuildDuplicateName(Name, existingNames)
            : customName.Trim(),
        GroupName = GroupName,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        Password = Password,
        Vless = Vless?.Clone(),
        Trojan = Trojan?.Clone(),
        Vmess = Vmess?.Clone(),
        Shadowsocks = Shadowsocks?.Clone(),
        UpstreamProxyId = UpstreamProxyId,
        FailoverProxyId = FailoverProxyId,
        FailoverTimeoutSeconds = FailoverTimeoutSeconds,
        ExitIp = string.Empty,
        ExitCountryCode = string.Empty,
        ExitLocation = string.Empty,
        ExitIsp = string.Empty,
        LastLatencyMs = null,
        LastTestStatus = "Untested",
        IsTesting = false,
        IsTestingUdp = false,
        UdpTestState = "Untested",
        UdpBadgeText = string.Empty,
        UdpTooltipText = string.Empty,
        IsUdpAvailable = false,
        IsDetectingExitIp = false,
        ExitDetectError = string.Empty,
        IsExitIpCopied = false,
        IsSelected = false
    };

    public ProxyProfile Clone() => new()
    {
        Id = Id,
        SubscriptionId = SubscriptionId,
        Name = Name,
        GroupName = GroupName,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        Password = Password,
        Vless = Vless?.Clone(),
        Trojan = Trojan?.Clone(),
        Vmess = Vmess?.Clone(),
        Shadowsocks = Shadowsocks?.Clone(),
        UpstreamProxyId = UpstreamProxyId,
        FailoverProxyId = FailoverProxyId,
        FailoverTimeoutSeconds = FailoverTimeoutSeconds,
        ExitIp = ExitIp,
        ExitCountryCode = ExitCountryCode,
        ExitLocation = ExitLocation,
        ExitIsp = ExitIsp,
        LastLatencyMs = LastLatencyMs,
        LastTestStatus = LastTestStatus,
        IsTestingUdp = false,
        UdpTestState = "Untested",
        UdpBadgeText = string.Empty,
        UdpTooltipText = string.Empty,
        IsUdpAvailable = false
    };
}
