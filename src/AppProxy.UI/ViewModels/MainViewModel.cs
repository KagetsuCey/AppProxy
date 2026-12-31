using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Wpf.Ui.Appearance;

namespace AppProxy.UI.ViewModels;

public sealed record OutboundInterfaceChoice(string Id, string DisplayName);

public sealed record LanguageChoice(string Code, string DisplayName);

public sealed partial class ProxyChoiceItem : ObservableObject
{
    public Guid Id { get; }
    public Guid? NullableId => Id == Guid.Empty ? null : Id;
    public bool IsDirect => Id == Guid.Empty;
    public ProxyProfile? Proxy { get; private set; }

    [ObservableProperty]
    private string _displayName = string.Empty;

    [ObservableProperty]
    private string _nodeName = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasGroupName))]
    private string _groupName = string.Empty;

    public bool HasGroupName => !string.IsNullOrEmpty(GroupName);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProtocol))]
    private string _protocolDisplay = string.Empty;

    public bool HasProtocol => !string.IsNullOrEmpty(ProtocolDisplay);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSecurityBadge))]
    private string _securityBadgeText = string.Empty;

    public bool HasSecurityBadge => !string.IsNullOrEmpty(SecurityBadgeText);

    [ObservableProperty]
    private string _subtitleText = string.Empty;

    [ObservableProperty]
    private int? _lastLatencyMs;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLatencyBadge))]
    private string _latencyDisplay = string.Empty;

    public bool HasLatencyBadge => !string.IsNullOrEmpty(LatencyDisplay);

    [ObservableProperty]
    private string _latencyLevel = "Untested";

    public string SearchText { get; private set; } = string.Empty;

    public ProxyChoiceItem(Guid id, string displayName, ProxyProfile? proxy = null)
    {
        Id = id;
        _displayName = displayName;
        Proxy = proxy;
        RefreshFromProxy();
    }

    public static ProxyChoiceItem CreateDirect(string displayName) =>
        new(Guid.Empty, displayName, proxy: null);

    public static ProxyChoiceItem CreateForProxy(ProxyProfile proxy, string? customDisplayName = null)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        string fallback = string.IsNullOrWhiteSpace(proxy.Name) ? proxy.EndpointDisplay : proxy.Name;
        return new ProxyChoiceItem(proxy.Id, customDisplayName ?? fallback, proxy);
    }

    public void UpdateFrom(string displayName, ProxyProfile? proxy)
    {
        DisplayName = displayName;
        Proxy = proxy;
        RefreshFromProxy();
    }

    public void RefreshFromProxy()
    {
        if (IsDirect || Proxy is null)
        {
            NodeName = DisplayName;
            GroupName = string.Empty;
            ProtocolDisplay = string.Empty;
            SecurityBadgeText = string.Empty;
            SubtitleText = IsDirect
                ? AppLocalization.T("不经过代理，直接连接目标", "Connect directly without a proxy")
                : string.Empty;
            LastLatencyMs = null;
            LatencyDisplay = string.Empty;
            LatencyLevel = "Untested";
            SearchText = IsDirect
                ? $"{DisplayName} direct 直连"
                : DisplayName;
            return;
        }

        ProxyProfile p = Proxy;
        string name = string.IsNullOrWhiteSpace(p.Name) ? p.EndpointDisplay : p.Name.Trim();
        string group = p.GroupName?.Trim() ?? string.Empty;
        string proto = p.ProtocolDisplay ?? string.Empty;
        string sec = p.SecurityBadgeText ?? string.Empty;
        string endpoint = p.EndpointDisplay ?? string.Empty;

        var subtitleParts = new List<string>(3);
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            subtitleParts.Add(endpoint);
        }

        string cc = p.ExitCountryCode?.Trim() ?? string.Empty;
        string loc = p.ExitLocation?.Trim() ?? string.Empty;
        if (!string.IsNullOrEmpty(cc))
        {
            subtitleParts.Add(cc);
        }
        if (!string.IsNullOrEmpty(loc) && !string.Equals(loc, cc, StringComparison.OrdinalIgnoreCase))
        {
            subtitleParts.Add(loc);
        }

        string latencyLevel = p.LatencyLevel ?? "Untested";
        string latencyDisplay = p.IsTesting
            ? "Testing..."
            : p.LastLatencyMs.HasValue
                ? $"{p.LastLatencyMs.Value} ms"
                : (!string.Equals(p.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase) &&
                   !string.Equals(p.LastTestStatus, "Canceled", StringComparison.OrdinalIgnoreCase) &&
                   !string.IsNullOrWhiteSpace(p.LastTestStatus))
                    ? p.LastTestStatus
                    : string.Empty;

        NodeName = name;
        GroupName = group;
        ProtocolDisplay = proto;
        SecurityBadgeText = sec;
        SubtitleText = string.Join(" · ", subtitleParts);
        LastLatencyMs = p.LastLatencyMs;
        LatencyLevel = latencyLevel;
        LatencyDisplay = latencyDisplay;

        SearchText = string.Join(
            ' ',
            new[]
            {
                DisplayName,
                name,
                group,
                proto,
                sec,
                endpoint,
                cc,
                loc,
                p.ExitIp?.Trim() ?? string.Empty
            }.Where(s => !string.IsNullOrWhiteSpace(s)));
    }

    public override string ToString() => DisplayName;
}

public sealed partial class ProxyGroupFilterItem(string key, string displayName) : ObservableObject
{
    public string Key { get; } = key;

    [ObservableProperty]
    private string _displayName = displayName;
}

public partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly ConfigService _configService;
    private readonly AppLauncherService _launcher;
    private readonly DispatcherTimer _uiFlushTimer;
    private readonly CancellationTokenSource _disposeCts = new();
    private FileSystemWatcher? _configWatcher;
    private DispatcherTimer? _configReloadDebounceTimer;
    private DispatcherTimer? _schedulerTimer;
    private DispatcherTimer? _startupSchedulerTimer;
    private int _scheduledWorkRunning;
    private string? _lastKnownConfigHash;
    private bool _pendingConfigReloadAfterBatch;
    private AppConfig _config;
    private bool _isInitializing = true;

    public ObservableCollection<ProxyProfile> Proxies { get; } = new();
    public ObservableCollection<ProxySubscription> Subscriptions { get; } = new();
    public ObservableCollection<ProxyStrategyGroup> StrategyGroups { get; } = new();
    public ObservableCollection<ProxyChoiceItem> ProxyChoices { get; } = new();
    public ObservableCollection<ProxyGroupFilterItem> ProxyGroupFilterChoices { get; } = new();
    public ObservableCollection<ProxyChoiceItem> XrayDownloadProxyChoices { get; } = new();
    public ObservableCollection<RoutingRule> RoutingRules { get; } = new();
    public ObservableCollection<AppProfile> Apps { get; } = new();
    public ObservableCollection<ConnectionRecord> Connections { get; } = new();
    public ObservableCollection<ProcessEventRecord> ProcessEvents { get; } = new();
    public ObservableCollection<OutboundInterfaceChoice> OutboundInterfaceChoices { get; } = new();
    public ObservableCollection<LanguageChoice> LanguageChoices { get; } = new();

    public ICollectionView FilteredApps { get; }
    public ICollectionView FilteredProxies { get; }
    public ICollectionView FilteredConnections { get; }
    public ICollectionView FilteredProcessEvents { get; }

    public string ConfigFilePath => _configService.ConfigPath;
    public string DataDirectoryPath => AppPaths.GetDataDirectory();
    public string AppVersionDisplay { get; } = ResolveAppVersionDisplay();

    public event Action? ExitApplicationRequested;

    [ObservableProperty]
    private int _selectedNavIndex;

    [ObservableProperty]
    private string _statusMessage = "Ready";

    [ObservableProperty]
    private string _statusSeverity = "Info";

    partial void OnStatusMessageChanged(string value) =>
        StatusSeverity = InferStatusSeverity(value);

    internal static string InferStatusSeverity(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return "Info";
        if (message.Contains("失败", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("错误", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("异常", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("failed", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("error", StringComparison.OrdinalIgnoreCase))
        {
            return "Error";
        }
        if (message.Contains("取消", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("警告", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("提示", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("跳过", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("cancel", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("warning", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("skipped", StringComparison.OrdinalIgnoreCase))
        {
            return "Warning";
        }
        if (message.Contains("成功", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("完成", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("已复制", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("已保存", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("已导出", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("已批量导入", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("copied", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("saved", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("complete", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("updated", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("exported", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("imported", StringComparison.OrdinalIgnoreCase))
        {
            return "Success";
        }
        return "Info";
    }

    [ObservableProperty]
    private bool _isDarkTheme = true;

    [ObservableProperty]
    private string _appLanguage = AppLocalization.LanguageAuto;

    [ObservableProperty]
    private string _testProbeHost = "www.gstatic.com";

    partial void OnTestProbeHostChanged(string value)
    {
        OnPropertyChanged(nameof(TestProbeHostDisplayText));
        if (!_isInitializing && !string.IsNullOrWhiteSpace(value))
        {
            SaveConfiguration();
        }
    }

    [ObservableProperty]
    private int _testProbePort = 80;

    partial void OnTestProbePortChanged(int value)
    {
        if (!_isInitializing && value is > 0 and <= 65535)
        {
            SaveConfiguration();
        }
    }

    public MainViewModel() : this(new ConfigService(), startBridgeDiscovery: true)
    {
    }

    internal static bool ShouldAutoSyncNativeMessagingRegistration(string? entryAssemblyName = null) =>
        string.Equals(
            entryAssemblyName ?? Assembly.GetEntryAssembly()?.GetName().Name,
            "AppProxy.UI",
            StringComparison.OrdinalIgnoreCase);

    internal MainViewModel(ConfigService configService, bool startBridgeDiscovery = false)
    {
        _configService = configService;
        _config = _configService.Load();
        BrowserAccountMigrationResult migration = BrowserAccountMigrationService.MigrateIfNeeded(_config);
        if (migration.ConfigModified)
        {
            _configService.Save(_config);
        }

        _launcher = new AppLauncherService(startBridgeDiscovery);
        _launcher.ConnectionUpserted += EnqueueConnectionUpsert;
        _launcher.ProcessEventReceived += ev => _pendingEvents.Enqueue(ev);
        _launcher.BridgeStatusUpdated += _ => Volatile.Write(ref _bridgeSummaryDirty, 1);
        _launcher.BridgeDisconnected += EnqueueBridgeDisconnect;

        IsDarkTheme = _config.IsDarkTheme;
        AppLanguage = AppLocalization.NormalizeLanguageSetting(_config.Language);
        UiLocalizationManager.ApplyLanguage(AppLanguage);
        RefreshLanguageChoices();
        TestProbeHost = string.IsNullOrWhiteSpace(_config.TestProbeHost) ? "www.gstatic.com" : _config.TestProbeHost;
        TestProbePort = _config.TestProbePort is > 0 and <= 65535 ? _config.TestProbePort : 80;
        BypassGlobalTun = _config.BypassGlobalTun;
        PreferredOutboundInterface = _config.PreferredOutboundInterface ?? string.Empty;
        XrayCorePath = _config.XrayCorePath ?? string.Empty;
        AppViewMode = NormalizeAppViewMode(_config.AppsViewMode);
        ProxyViewMode = NormalizeProxyViewMode(_config.ProxiesViewMode);
        AppSortMode = NormalizeAppSortMode(_config.AppsSortMode);
        IsAppsOverviewCollapsed = _config.IsAppsOverviewCollapsed;
        IsProxiesOverviewCollapsed = _config.IsProxiesOverviewCollapsed;
        IsProxiesGroupedView = _config.IsProxiesGroupedView;
        ProxyAutoGroupRule = ProxyAutoGrouper.ParseStrategy(_config.ProxyAutoGroupRule).ToString();
        _collapsedProxyGroups.UnionWith((_config.CollapsedProxyGroups ?? [])
            .Select(g => g?.Trim()).OfType<string>().Where(g => g.Length > 0));
        RefreshOutboundInterfacesCore();
        PhysicalNetworkSelector.NetworkChanged += OnPhysicalNetworkChanged;
        _ = Task.Run(() => ProcessInstanceCounter.CleanupLegacyLockFiles());

        foreach (var proxy in _config.Proxies)
        {
            ObserveProxy(proxy);
            Proxies.Add(proxy);
        }
        foreach (var sub in _config.Subscriptions ?? [])
        {
            Subscriptions.Add(sub);
        }
        foreach (var sg in _config.StrategyGroups ?? [])
        {
            StrategyGroups.Add(sg);
        }
        ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
        XrayDownloadProxyId = _config.XrayDownloadProxyId ?? Guid.Empty;
        RulesDownloadProxyId = _config.RulesDownloadProxyId ?? Guid.Empty;
        UpdateCheckProxyId = _config.UpdateCheckProxyId ?? Guid.Empty;
        SharedProxyAutoStart = _config.SharedProxyAutoStart;
        SharedProxyPort = _config.SharedProxyPort is >= 1024 and <= 65535 ? _config.SharedProxyPort : 10808;
        SharedProxyNodeId = _config.SharedProxyNodeId ?? Guid.Empty;
        SharedProxyBypassCn = _config.SharedProxyBypassCn;
        SharedProxyAllowLan = _config.SharedProxyAllowLan;
        SharedProxyRequireAuth = _config.SharedProxyRequireAuth;
        SharedProxyUsername = _config.SharedProxyUsername ?? string.Empty;
        SharedProxyPassword = _config.SharedProxyPassword ?? string.Empty;
        MinimizeToTrayOnClose = _config.MinimizeToTrayOnClose;
        EncryptCredentialsWithDpapi = _config.EncryptCredentialsWithDpapi;
        foreach (RoutingRule rule in _config.RoutingRules ?? [])
        {
            RoutingRules.Add(rule);
        }
        RefreshProxyChoices();

        foreach (var app in _config.Apps)
        {
            HydrateAppMetadata(app);
            Apps.Add(app);
        }
        InitializeBrowserAccountsExpansionState();

        FilteredApps = CollectionViewSource.GetDefaultView(Apps);
        FilteredApps.Filter = FilterAppPredicate;
        Apps.CollectionChanged += (_, _) => ApplyAppFilterAndSort();
        ApplyAppFilterAndSort();

        FilteredProxies = CollectionViewSource.GetDefaultView(Proxies);
        Proxies.CollectionChanged += OnProxiesCollectionChanged;
        FilteredProxies.Filter = FilterProxyPredicate;
        RefreshProxyGroupFilterChoices();
        ApplyProxyFilterAndSort();

        FilteredConnections = CollectionViewSource.GetDefaultView(Connections);
        FilteredConnections.Filter = FilterConnectionPredicate;

        FilteredProcessEvents = CollectionViewSource.GetDefaultView(ProcessEvents);
        FilteredProcessEvents.Filter = FilterProcessEventPredicate;

        UpdateProxyPageSubtitle();
        RefreshBridgeSummary();

        _uiFlushTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(100)
        };
        _uiFlushTimer.Tick += OnFlushTimerTick;
        _uiFlushTimer.Start();
        RefreshLocalizedStrings(refreshXrayAsync: false);
        RefreshCnRulesStatus();
        if (startBridgeDiscovery && ShouldAutoSyncNativeMessagingRegistration())
        {
            try
            {
                NativeMessagingRegistryService.SyncRegistrationIfMoved();
            }
            catch
            {
            }
            try
            {
                AutoStartService.SyncPathIfMoved();
            }
            catch
            {
            }
            try
            {
                AppUpdateService.CleanupStaleUpdateArtifacts();
                _lastUpdateRollbackError = AppUpdateService.ReadAndClearLastUpdateError() ?? string.Empty;
            }
            catch
            {
            }
        }
        RefreshAutoStartStatus();
        RefreshNativeHostStatus();
        RefreshUpdateDisplayText();
        RefreshSharedProxyDisplayText();
        _lastKnownConfigHash = _configService.TryComputeFileHash();
        if (startBridgeDiscovery)
        {
            StartConfigWatcher();
        }
        _isInitializing = false;
        if (startBridgeDiscovery && SharedProxyAutoStart)
        {
            StartSharedProxyCore(showErrorInStatus: false);
        }
        if (startBridgeDiscovery && ShouldAutoSyncNativeMessagingRegistration())
        {
            StartBackgroundScheduler();
        }
        _ = RefreshXrayCoreStatusAsync();

        if (_configService.LastLoadDecryptionFailures > 0)
        {
            StatusMessage = BuildDpapiDecryptionWarning(_configService.LastLoadDecryptionFailures);
        }
        else if (migration.MigratedAppsCount > 0)
        {
            string summary = AppLocalization.T(
                $"已将 {migration.MigratedAppsCount} 个已有浏览器配置迁移至独立账户 {BrowserAccountMigrationService.DefaultMigratedAccountName}",
                $"Migrated {migration.MigratedAppsCount} existing browser profile(s) to isolated account {BrowserAccountMigrationService.DefaultMigratedAccountName}");
            if (migration.Warnings.Count > 0)
            {
                summary += AppLocalization.T(
                    $"（{migration.Warnings.Count} 个文件/目录因占用暂未移动，关闭对应浏览器后重开可自动完成）",
                    $" ({migration.Warnings.Count} item(s) were in use and will finish migrating after closing the browser)");
            }
            StatusMessage = summary;
        }
    }

    private static string BuildDpapiDecryptionWarning(int count) =>
        AppLocalization.T(
            $"警告：有 {count} 项加密凭据无法在当前系统/用户下解密，请检查并重新输入相关密码。",
            $"Warning: {count} encrypted credential(s) could not be decrypted on this machine/user; please re-enter affected passwords.");

    partial void OnIsDarkThemeChanged(bool value)
    {
        if (Application.Current is not null)
        {
            var theme = value ? ApplicationTheme.Dark : ApplicationTheme.Light;
            try
            {
                ApplicationThemeManager.Apply(theme, Wpf.Ui.Controls.WindowBackdropType.Mica, updateAccent: false);
            }
            catch
            {
                try
                {
                    ApplicationThemeManager.Apply(theme, Wpf.Ui.Controls.WindowBackdropType.None, updateAccent: false);
                }
                catch
                {
                }
            }
            ThemeTokenHelper.ApplySemanticTokens(value);
        }
        if (!_isInitializing)
        {
            SaveConfiguration();
        }
    }

    partial void OnAppLanguageChanged(string value)
    {
        string normalized = AppLocalization.NormalizeLanguageSetting(value);
        if (!string.Equals(value, normalized, StringComparison.Ordinal))
        {
            AppLanguage = normalized;
            return;
        }

        UiLocalizationManager.ApplyLanguage(normalized);
        if (!_isInitializing)
        {
            RefreshLocalizedStrings();
            SaveConfiguration();
        }
    }

    private void RefreshLanguageChoices()
    {
        string current = AppLanguage;
        bool wasInit = _isInitializing;
        _isInitializing = true;
        try
        {
            LanguageChoices.Clear();
            LanguageChoices.Add(new LanguageChoice(
                AppLocalization.LanguageAuto,
                AppLocalization.T("跟随系统 (Auto)", "Follow System (Auto)")));
            LanguageChoices.Add(new LanguageChoice(AppLocalization.LanguageZhCn, "简体中文"));
            LanguageChoices.Add(new LanguageChoice(AppLocalization.LanguageEnUs, "English"));
            AppLanguage = current;
        }
        finally
        {
            _isInitializing = wasInit;
        }
    }

    public void RefreshLocalizedStrings(bool refreshXrayAsync = true)
    {
        RefreshLanguageChoices();
        RefreshOutboundInterfacesCore();
        RefreshProxyChoices();
        RefreshProxyGroupFilterChoices();
        UpdateProxyPageSubtitle();
        foreach (AppProfile app in Apps)
        {
            SyncAppBoundProxyName(app);
            app.NotifyLocalizationChanged();
        }
        foreach (ProxyProfile proxy in Proxies)
        {
            ReTranslateStaticProxyTokens(proxy);
            proxy.NotifyLocalizationChanged();
        }
        foreach (RoutingRule rule in RoutingRules)
        {
            rule.NotifyLocalizationChanged();
        }
        foreach (ProxyStrategyGroup sg in StrategyGroups)
        {
            sg.NotifyLocalizationChanged();
        }
        RefreshCnRulesStatus();
        RefreshNativeHostStatus();
        RefreshUpdateDisplayText();
        RefreshSharedProxyDisplayText();
        RefreshAppStats();
        RefreshProxyStatsAndSelection();
        RefreshBridgeSummary();
        RefreshMonitorLocalizedTexts();
        FilteredApps?.Refresh();
        FilteredProxies?.Refresh();
        if (refreshXrayAsync)
        {
            _ = RefreshXrayCoreStatusAsync();
        }
        OnPropertyChanged(nameof(TestProbeHostDisplayText));
    }

    private static void ReTranslateStaticProxyTokens(ProxyProfile proxy)
    {
        proxy.UdpBadgeText = proxy.UdpBadgeText switch
        {
            "仅 TCP" or "TCP Only" => AppLocalization.T("仅 TCP", "TCP Only"),
            "缺少 Xray" or "No Xray" => AppLocalization.T("缺少 Xray", "No Xray"),
            "UDP 不可用" or "UDP Failed" => AppLocalization.T("UDP 不可用", "UDP Failed"),
            "UDP 已取消" or "UDP Canceled" => AppLocalization.T("UDP 已取消", "UDP Canceled"),
            _ => proxy.UdpBadgeText
        };
        proxy.UdpTooltipText = proxy.UdpTooltipText switch
        {
            "HTTP / HTTPS 协议仅代理 TCP，不支持 UDP 转发" or "HTTP / HTTPS only proxy TCP and do not support UDP forwarding"
                => AppLocalization.T("HTTP / HTTPS 协议仅代理 TCP，不支持 UDP 转发", "HTTP / HTTPS only proxy TCP and do not support UDP forwarding"),
            "UDP/XUDP 检测已取消" or "UDP/XUDP test canceled"
                => AppLocalization.T("UDP/XUDP 检测已取消", "UDP/XUDP test canceled"),
            _ => proxy.UdpTooltipText
        };
        proxy.ExitDetectError = proxy.ExitDetectError switch
        {
            "未配置 Xray-core" or "Xray-core not configured" => AppLocalization.T("未配置 Xray-core", "Xray-core not configured"),
            "请求超时" or "Request timed out" => AppLocalization.T("请求超时", "Request timed out"),
            "出口检测失败" or "Exit check failed" => AppLocalization.T("出口检测失败", "Exit check failed"),
            _ => proxy.ExitDetectError
        };
        proxy.LastTestStatus = proxy.LastTestStatus switch
        {
            "Error: 未配置 Xray-core 内核" or "Error: Xray-core not configured"
                => AppLocalization.T("Error: 未配置 Xray-core 内核", "Error: Xray-core not configured"),
            _ => proxy.LastTestStatus
        };
    }

    [RelayCommand]
    private void OpenProxiesPage()
    {
        SelectedNavIndex = 1;
    }

    [RelayCommand]
    private void OpenMonitorPage()
    {
        SelectedNavIndex = 2;
    }

    [RelayCommand]
    private void OpenSettingsPage()
    {
        SelectedNavIndex = 3;
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
    }

    [RelayCommand]
    private void ToggleLanguage()
    {
        AppLanguage = AppLocalization.IsEnglish
            ? AppLocalization.LanguageZhCn
            : AppLocalization.LanguageEnUs;
    }

    public (double? Width, double? Height, double? Left, double? Top, bool IsMaximized) GetSavedWindowBounds() =>
        (_config.WindowWidth, _config.WindowHeight, _config.WindowLeft, _config.WindowTop, _config.IsWindowMaximized);

    public void SaveWindowBounds(double width, double height, double left, double top, bool isMaximized)
    {
        _config.WindowWidth = double.IsFinite(width) && width > 0 ? Math.Round(width) : _config.WindowWidth;
        _config.WindowHeight = double.IsFinite(height) && height > 0 ? Math.Round(height) : _config.WindowHeight;
        _config.WindowLeft = double.IsFinite(left) ? Math.Round(left) : _config.WindowLeft;
        _config.WindowTop = double.IsFinite(top) ? Math.Round(top) : _config.WindowTop;
        _config.IsWindowMaximized = isMaximized;
        SaveConfiguration();
    }

    [RelayCommand]
    public void SaveConfiguration()
    {
        if ((IsProxyBatchRunning || _pendingConfigReloadAfterBatch) &&
            !string.IsNullOrEmpty(_lastKnownConfigHash))
        {
            string? diskHash = _configService.TryComputeFileHash();
            if (!string.IsNullOrEmpty(diskHash) &&
                !string.Equals(diskHash, _lastKnownConfigHash, StringComparison.Ordinal))
            {
                try
                {
                    AppConfig fresh = _configService.Load();
                    bool prevInit = _isInitializing;
                    _isInitializing = true;
                    try
                    {
                        RoutingRules.Clear();
                        foreach (RoutingRule rule in fresh.RoutingRules ?? [])
                        {
                            RoutingRules.Add(rule);
                        }

                        var existingSubIds = Subscriptions.Select(s => s.Id).ToHashSet();
                        foreach (ProxySubscription sub in fresh.Subscriptions ?? [])
                        {
                            if (existingSubIds.Add(sub.Id))
                            {
                                Subscriptions.Add(sub);
                            }
                        }

                        var existingGroupIds = StrategyGroups.Select(g => g.Id).ToHashSet();
                        foreach (ProxyStrategyGroup sg in fresh.StrategyGroups ?? [])
                        {
                            if (existingGroupIds.Add(sg.Id))
                            {
                                StrategyGroups.Add(sg);
                            }
                        }

                        _config.CnRulesLastUpdatedUtc = fresh.CnRulesLastUpdatedUtc;
                    }
                    finally
                    {
                        _isInitializing = prevInit;
                    }
                }
                catch
                {
                }
            }
        }

        _config.Proxies = Proxies.ToList();
        _config.Subscriptions = Subscriptions.ToList();
        _config.StrategyGroups = StrategyGroups.ToList();
        _config.IsProxiesGroupedView = IsProxiesGroupedView;
        _config.ProxyAutoGroupRule = ProxyAutoGroupRule;
        _config.CollapsedProxyGroups = _collapsedProxyGroups.OrderBy(g => g, StringComparer.CurrentCultureIgnoreCase).ToList();
        _config.Apps = Apps.ToList();
        _config.AppsViewMode = AppViewMode;
        _config.ProxiesViewMode = ProxyViewMode;
        _config.AppsSortMode = AppSortMode;
        _config.IsAppsOverviewCollapsed = IsAppsOverviewCollapsed;
        _config.IsProxiesOverviewCollapsed = IsProxiesOverviewCollapsed;
        _config.IsDarkTheme = IsDarkTheme;
        _config.Language = AppLanguage;
        _config.TestProbeHost = TestProbeHost;
        _config.TestProbePort = TestProbePort;
        _config.BypassGlobalTun = BypassGlobalTun;
        _config.PreferredOutboundInterface = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        _config.XrayCorePath = string.IsNullOrWhiteSpace(XrayCorePath)
            ? null
            : XrayCorePath.Trim();
        _config.XrayDownloadProxyId = XrayDownloadProxyId == Guid.Empty ? null : XrayDownloadProxyId;
        _config.RulesDownloadProxyId = RulesDownloadProxyId == Guid.Empty ? null : RulesDownloadProxyId;
        _config.UpdateCheckProxyId = UpdateCheckProxyId == Guid.Empty ? null : UpdateCheckProxyId;
        _config.RoutingRules = RoutingRules.ToList();
        _config.SharedProxyAutoStart = SharedProxyAutoStart;
        _config.SharedProxyPort = SharedProxyPort;
        _config.SharedProxyNodeId = SharedProxyNodeId == Guid.Empty ? null : SharedProxyNodeId;
        _config.SharedProxyBypassCn = SharedProxyBypassCn;
        _config.SharedProxyAllowLan = SharedProxyAllowLan;
        _config.SharedProxyRequireAuth = SharedProxyRequireAuth;
        _config.SharedProxyUsername = SharedProxyUsername ?? string.Empty;
        _config.SharedProxyPassword = SharedProxyPassword ?? string.Empty;
        _config.MinimizeToTrayOnClose = MinimizeToTrayOnClose;
        _config.EncryptCredentialsWithDpapi = EncryptCredentialsWithDpapi;
        _configService.Save(_config);
        _lastKnownConfigHash = _configService.TryComputeFileHash();
    }

    internal void StartConfigWatcher()
    {
        if (_configWatcher is not null) return;
        string? dir = Path.GetDirectoryName(Path.GetFullPath(_configService.ConfigPath));
        string fileName = Path.GetFileName(_configService.ConfigPath);
        if (string.IsNullOrWhiteSpace(dir) || string.IsNullOrWhiteSpace(fileName)) return;

        try
        {
            Directory.CreateDirectory(dir);
            _configReloadDebounceTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(250)
            };
            _configReloadDebounceTimer.Tick += (_, _) =>
            {
                _configReloadDebounceTimer.Stop();
                ReloadExternalConfigChanges();
            };

            var watcher = new FileSystemWatcher(dir)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                IncludeSubdirectories = false,
                EnableRaisingEvents = false
            };

            void ScheduleDebouncedReload()
            {
                Dispatcher? dispatcher = Application.Current?.Dispatcher ?? _configReloadDebounceTimer?.Dispatcher;
                if (dispatcher is null || dispatcher.HasShutdownStarted) return;
                dispatcher.BeginInvoke(() =>
                {
                    if (_configReloadDebounceTimer is null) return;
                    _configReloadDebounceTimer.Stop();
                    _configReloadDebounceTimer.Start();
                });
            }

            void ScheduleIfMatch(string? fullPath)
            {
                if (string.IsNullOrWhiteSpace(fullPath)) return;
                if (!string.Equals(Path.GetFileName(fullPath), fileName, StringComparison.OrdinalIgnoreCase)) return;
                ScheduleDebouncedReload();
            }

            watcher.Changed += (_, e) => ScheduleIfMatch(e.FullPath);
            watcher.Created += (_, e) => ScheduleIfMatch(e.FullPath);
            watcher.Renamed += (_, e) => ScheduleIfMatch(e.FullPath);
            watcher.Error += (_, _) =>
            {
                ScheduleDebouncedReload();
                try
                {
                    if (!watcher.EnableRaisingEvents)
                    {
                        watcher.EnableRaisingEvents = true;
                    }
                }
                catch
                {
                }
            };
            watcher.EnableRaisingEvents = true;
            _configWatcher = watcher;
        }
        catch
        {
            _configWatcher?.Dispose();
            _configWatcher = null;
        }
    }

    internal bool ReloadExternalConfigChanges()
    {
        string? currentHash = _configService.TryComputeFileHash();
        if (string.IsNullOrEmpty(currentHash) ||
            string.Equals(currentHash, _lastKnownConfigHash, StringComparison.Ordinal))
        {
            return false;
        }

        if (IsProxyBatchRunning)
        {
            _pendingConfigReloadAfterBatch = true;
            return false;
        }

        AppConfig fresh;
        try
        {
            fresh = _configService.Load();
        }
        catch
        {
            return false;
        }

        _lastKnownConfigHash = currentHash;
        bool prevInit = _isInitializing;
        _isInitializing = true;
        _suppressProxyCollectionRefresh = true;
        try
        {
            var rawFreshProxies = fresh.Proxies ?? [];
            var freshById = new Dictionary<Guid, ProxyProfile>();
            foreach (ProxyProfile p in rawFreshProxies)
            {
                freshById.TryAdd(p.Id, p);
            }

            for (int i = Proxies.Count - 1; i >= 0; i--)
            {
                if (!freshById.ContainsKey(Proxies[i].Id))
                {
                    Proxies.RemoveAt(i);
                }
            }

            var existingById = new Dictionary<Guid, ProxyProfile>();
            foreach (ProxyProfile p in Proxies)
            {
                if (!existingById.TryAdd(p.Id, p))
                {
                    continue;
                }
            }

            foreach (ProxyProfile incoming in freshById.Values)
            {
                if (existingById.TryGetValue(incoming.Id, out ProxyProfile? existing))
                {
                    existing.Name = incoming.Name;
                    existing.GroupName = incoming.GroupName;
                    existing.Protocol = incoming.Protocol;
                    existing.Host = incoming.Host;
                    existing.Port = incoming.Port;
                    existing.Username = incoming.Username;
                    existing.Password = incoming.Password;
                    existing.Vless = incoming.Vless?.Clone();
                    existing.Trojan = incoming.Trojan?.Clone();
                    existing.Vmess = incoming.Vmess?.Clone();
                    existing.Shadowsocks = incoming.Shadowsocks?.Clone();
                    existing.SubscriptionId = incoming.SubscriptionId;
                    existing.UpstreamProxyId = incoming.UpstreamProxyId;
                    existing.FailoverProxyId = incoming.FailoverProxyId;
                    existing.FailoverTimeoutSeconds = incoming.FailoverTimeoutSeconds;
                }
                else
                {
                    Proxies.Add(incoming);
                    existingById[incoming.Id] = incoming;
                }
            }

            Subscriptions.Clear();
            foreach (ProxySubscription sub in fresh.Subscriptions ?? [])
            {
                Subscriptions.Add(sub);
            }

            RoutingRules.Clear();
            foreach (RoutingRule rule in fresh.RoutingRules ?? [])
            {
                RoutingRules.Add(rule);
            }

            EncryptCredentialsWithDpapi = fresh.EncryptCredentialsWithDpapi;
            _config.Proxies = Proxies.ToList();
            _config.Subscriptions = fresh.Subscriptions ?? [];
            StrategyGroups.Clear();
            foreach (ProxyStrategyGroup sg in fresh.StrategyGroups ?? [])
            {
                StrategyGroups.Add(sg);
            }
            ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
            _config.StrategyGroups = StrategyGroups.ToList();
            _config.RoutingRules = fresh.RoutingRules ?? [];
            _config.CnRulesLastUpdatedUtc = fresh.CnRulesLastUpdatedUtc;
            _config.EncryptCredentialsWithDpapi = fresh.EncryptCredentialsWithDpapi;
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
            _isInitializing = prevInit;
        }

        foreach (AppProfile app in Apps)
        {
            SyncAppBoundProxyName(app);
        }
        RefreshProxyChoices();
        SyncRoutingRuleProxyNames();
        RefreshProxyViewAfterCollectionChange();
        RefreshCnRulesStatus();
        SyncSharedProxyRoutingIfRunning();
        StatusMessage = _configService.LastLoadDecryptionFailures > 0
            ? BuildDpapiDecryptionWarning(_configService.LastLoadDecryptionFailures)
            : AppLocalization.T(
                "已自动同步外部配置变更（节点 / 订阅 / 分流规则）",
                "Auto-synced external config changes (nodes / subscriptions / rules)");
        return true;
    }

    internal static string ResolveAppVersionDisplay()
    {
        Assembly asm = typeof(MainViewModel).Assembly;
        string? infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            int plusIdx = infoVer.IndexOf('+');
            string core = (plusIdx >= 0 ? infoVer[..plusIdx] : infoVer).Trim();
            if (!string.IsNullOrEmpty(core))
            {
                return core.StartsWith('v') ? core : $"v{core}";
            }
        }

        Version? ver = asm.GetName().Version;
        if (ver is not null)
        {
            return $"v{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}";
        }

        return "v1.0.0";
    }

    public void Dispose()
    {
        try { _disposeCts.Cancel(); } catch { }
        CancelProxyBatch();
        CancelDownloadXrayCore();
        CancelDownloadCnRules();
        PhysicalNetworkSelector.NetworkChanged -= OnPhysicalNetworkChanged;
        Proxies.CollectionChanged -= OnProxiesCollectionChanged;
        foreach (ProxyProfile proxy in _observedProxies) proxy.PropertyChanged -= OnProxyItemPropertyChanged;
        _observedProxies.Clear();
        _uiFlushTimer.Stop();
        _schedulerTimer?.Stop();
        _schedulerTimer = null;
        _startupSchedulerTimer?.Stop();
        _startupSchedulerTimer = null;
        _configReloadDebounceTimer?.Stop();
        _configReloadDebounceTimer = null;
        if (_configWatcher is not null)
        {
            _configWatcher.EnableRaisingEvents = false;
            _configWatcher.Dispose();
            _configWatcher = null;
        }
        _sharedProxyService.Dispose();
        _launcher.Dispose();
        _disposeCts.Dispose();
    }
}
