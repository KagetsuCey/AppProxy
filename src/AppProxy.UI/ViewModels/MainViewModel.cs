using System.Collections.ObjectModel;
using System.ComponentModel;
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

public sealed partial class ProxyChoiceItem : ObservableObject
{
    public Guid Id { get; }

    [ObservableProperty]
    private string _displayName = string.Empty;

    public ProxyChoiceItem(Guid id, string displayName)
    {
        Id = id;
        _displayName = displayName;
    }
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
    private AppConfig _config;
    private bool _isInitializing = true;

    public ObservableCollection<ProxyProfile> Proxies { get; } = new();
    public ObservableCollection<ProxySubscription> Subscriptions { get; } = new();
    public ObservableCollection<ProxyChoiceItem> ProxyChoices { get; } = new();
    public ObservableCollection<ProxyGroupFilterItem> ProxyGroupFilterChoices { get; } = new();
    public ObservableCollection<ProxyChoiceItem> XrayDownloadProxyChoices { get; } = new();
    public ObservableCollection<AppProfile> Apps { get; } = new();
    public ObservableCollection<ConnectionRecord> Connections { get; } = new();
    public ObservableCollection<ProcessEventRecord> ProcessEvents { get; } = new();
    public ObservableCollection<OutboundInterfaceChoice> OutboundInterfaceChoices { get; } = new();

    public ICollectionView FilteredApps { get; }
    public ICollectionView FilteredProxies { get; }
    public ICollectionView FilteredConnections { get; }
    public ICollectionView FilteredProcessEvents { get; }

    public string ConfigFilePath => _configService.ConfigPath;
    public string DataDirectoryPath => AppPaths.GetDataDirectory();
    public string AppVersionDisplay { get; } = ResolveAppVersionDisplay();

    [ObservableProperty]
    private int _selectedNavIndex;

    [ObservableProperty]
    private string _statusMessage = "Ready";

    [ObservableProperty]
    private bool _isDarkTheme = true;

    [ObservableProperty]
    private string _testProbeHost = "www.gstatic.com";

    [ObservableProperty]
    private int _testProbePort = 80;

    public MainViewModel() : this(new ConfigService(), startBridgeDiscovery: true)
    {
    }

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
        TestProbeHost = string.IsNullOrWhiteSpace(_config.TestProbeHost) ? "www.gstatic.com" : _config.TestProbeHost;
        TestProbePort = _config.TestProbePort is > 0 and <= 65535 ? _config.TestProbePort : 80;
        BypassGlobalTun = _config.BypassGlobalTun;
        PreferredOutboundInterface = _config.PreferredOutboundInterface ?? string.Empty;
        XrayCorePath = _config.XrayCorePath ?? string.Empty;
        AppViewMode = NormalizeAppViewMode(_config.AppsViewMode);
        ProxyViewMode = NormalizeProxyViewMode(_config.ProxiesViewMode);
        AppSortMode = NormalizeAppSortMode(_config.AppsSortMode);
        IsAppsOverviewCollapsed = _config.IsAppsOverviewCollapsed;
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
        XrayDownloadProxyId = _config.XrayDownloadProxyId ?? Guid.Empty;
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
        _isInitializing = false;
        _ = RefreshXrayCoreStatusAsync();

        if (migration.MigratedAppsCount > 0)
        {
            string summary =
                $"已将 {migration.MigratedAppsCount} 个已有浏览器配置迁移至独立账户 {BrowserAccountMigrationService.DefaultMigratedAccountName}";
            if (migration.Warnings.Count > 0)
            {
                summary += $"（{migration.Warnings.Count} 个文件/目录因占用暂未移动，关闭对应浏览器后重开可自动完成）";
            }
            StatusMessage = summary;
        }
    }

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
    public void SaveConfiguration()
    {
        _config.Proxies = Proxies.ToList();
        _config.Subscriptions = Subscriptions.ToList();
        _config.IsProxiesGroupedView = IsProxiesGroupedView;
        _config.ProxyAutoGroupRule = ProxyAutoGroupRule;
        _config.CollapsedProxyGroups = _collapsedProxyGroups.OrderBy(g => g, StringComparer.CurrentCultureIgnoreCase).ToList();
        _config.Apps = Apps.ToList();
        _config.AppsViewMode = AppViewMode;
        _config.ProxiesViewMode = ProxyViewMode;
        _config.AppsSortMode = AppSortMode;
        _config.IsAppsOverviewCollapsed = IsAppsOverviewCollapsed;
        _config.IsDarkTheme = IsDarkTheme;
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
        _configService.Save(_config);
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
        PhysicalNetworkSelector.NetworkChanged -= OnPhysicalNetworkChanged;
        Proxies.CollectionChanged -= OnProxiesCollectionChanged;
        foreach (ProxyProfile proxy in _observedProxies) proxy.PropertyChanged -= OnProxyItemPropertyChanged;
        _observedProxies.Clear();
        _uiFlushTimer.Stop();
        _launcher.Dispose();
    }
}
