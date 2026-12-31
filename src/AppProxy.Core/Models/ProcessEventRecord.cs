using AppProxy.Core.Services;

namespace AppProxy.Core.Models;

public sealed class ProcessEventRecord
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public uint BridgePid { get; init; }
    public uint SessionId { get; init; }
    public uint Pid { get; init; }
    public uint ParentPid { get; init; }
    public string Arch { get; init; } = string.Empty;
    public string ProcessName { get; init; } = string.Empty;
    public string EventType { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;

    public string FormattedTime => Timestamp.ToString("HH:mm:ss.fff");
}

public sealed class AppConfig
{
    public List<ProxyProfile> Proxies { get; set; } = new();
    public List<ProxySubscription> Subscriptions { get; set; } = new();
    public List<ProxyStrategyGroup> StrategyGroups { get; set; } = new();
    public bool IsProxiesGroupedView { get; set; }
    public string ProxyAutoGroupRule { get; set; } = "Smart";
    public List<string> CollapsedProxyGroups { get; set; } = new();
    public List<AppProfile> Apps { get; set; } = new();
    public string AppsViewMode { get; set; } = "Card";
    public string ProxiesViewMode { get; set; } = "Card";
    public string AppsSortMode { get; set; } = "Default";
    public bool IsAppsOverviewCollapsed { get; set; }
    public bool IsProxiesOverviewCollapsed { get; set; }
    public double? WindowWidth { get; set; }
    public double? WindowHeight { get; set; }
    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public bool IsWindowMaximized { get; set; }
    public bool IsDarkTheme { get; set; } = true;
    public string Language { get; set; } = AppLocalization.LanguageAuto;
    public string TestProbeHost { get; set; } = "www.gstatic.com";
    public int TestProbePort { get; set; } = 80;
    public bool BypassGlobalTun { get; set; } = true;
    public string? PreferredOutboundInterface { get; set; }
    public string? XrayCorePath { get; set; }
    public Guid? XrayDownloadProxyId { get; set; }
    public List<RoutingRule> RoutingRules { get; set; } = new();
    public Guid? RulesDownloadProxyId { get; set; }
    public Guid? UpdateCheckProxyId { get; set; }
    public DateTime? CnRulesLastUpdatedUtc { get; set; }
    public bool SharedProxyAutoStart { get; set; }
    public int SharedProxyPort { get; set; } = 10808;
    public Guid? SharedProxyNodeId { get; set; }
    public bool SharedProxyBypassCn { get; set; }
    public bool SharedProxyAllowLan { get; set; }
    public bool SharedProxyRequireAuth { get; set; }
    public string SharedProxyUsername { get; set; } = string.Empty;
    public string SharedProxyPassword { get; set; } = string.Empty;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool EncryptCredentialsWithDpapi { get; set; }
}
