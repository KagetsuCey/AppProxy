using System.Collections;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Data;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppProxy.UI.ViewModels;

public partial class MainViewModel
{
    [ObservableProperty]
    private string _appSearchText = string.Empty;

    [ObservableProperty]
    private string _appBindingFilter = "All";

    [ObservableProperty]
    private string _appArchFilter = "All";

    [ObservableProperty]
    private string _appViewMode = "Card";

    [ObservableProperty]
    private bool _isCompactAppsView;

    [ObservableProperty]
    private bool _isCardAppsView = true;

    [ObservableProperty]
    private string _appSortMode = "Default";

    [ObservableProperty]
    private bool _isAppsOverviewCollapsed;

    [ObservableProperty]
    private bool _showAppsOverviewStrip;

    [ObservableProperty]
    private int _pinnedAppsCount;

    [ObservableProperty]
    private bool _hasAnyBrowserWithAccounts;

    [ObservableProperty]
    private bool _areAllBrowserAccountsExpanded;

    [ObservableProperty]
    private string _appCountDisplayText = AppLocalization.T("共 0 个", "0 total");

    [ObservableProperty]
    private int _filteredAppCount;

    [ObservableProperty]
    private bool _hasActiveAppFilter;

    [ObservableProperty]
    private bool _showAppFilterEmptyState;

    [ObservableProperty]
    private int _boundProxyAppsCount;

    [ObservableProperty]
    private int _directAppsCount;

    [ObservableProperty]
    private int _isolatedAppsCount;

    [ObservableProperty]
    private int _fakeIpAppsCount;

    [ObservableProperty]
    private int _totalBrowserAccountsCount;

    [ObservableProperty]
    private string _appArchBreakdownText = AppLocalization.T("暂无应用", "No apps");

    [ObservableProperty]
    private string _appsCountDisplayText = AppLocalization.T("0 个应用", "0 apps");

    [ObservableProperty]
    private string _filteredAppsCountDisplayText = AppLocalization.T("当前筛选显示 0 个", "Showing 0");

    [ObservableProperty]
    private string _boundProxyAppsDisplayText = AppLocalization.T("0 个已绑定", "0 proxied");

    [ObservableProperty]
    private string _appBindingSummaryText = AppLocalization.T("0 已绑定 · 0 直连", "0 proxied · 0 direct");

    [ObservableProperty]
    private string _appPolicySummaryText = AppLocalization.T("0 Fake-IP · 0 独立目录", "0 Fake-IP · 0 isolated");

    partial void OnAppSearchTextChanged(string value) => ApplyAppFilterAndSort();
    partial void OnAppBindingFilterChanged(string value) => ApplyAppFilterAndSort();
    partial void OnAppArchFilterChanged(string value) => ApplyAppFilterAndSort();

    private static string NormalizeAppViewMode(string? mode) =>
        string.Equals(mode, "Compact", StringComparison.OrdinalIgnoreCase) ? "Compact" : "Card";

    private static string NormalizeAppSortMode(string? mode) => mode?.ToUpperInvariant() switch
    {
        "NAME" => "Name",
        "TYPE" => "Type",
        _ => "Default"
    };

    partial void OnAppViewModeChanged(string value)
    {
        string normalized = NormalizeAppViewMode(value);
        if (value != normalized)
        {
            AppViewMode = normalized;
            return;
        }

        IsCompactAppsView = normalized == "Compact";
        IsCardAppsView = !IsCompactAppsView;
        if (!_isInitializing) SaveConfiguration();
    }

    partial void OnAppSortModeChanged(string value)
    {
        string normalized = NormalizeAppSortMode(value);
        if (value != normalized)
        {
            AppSortMode = normalized;
            return;
        }

        if (!_isInitializing)
        {
            ApplyAppFilterAndSort();
            SaveConfiguration();
        }
    }

    partial void OnIsAppsOverviewCollapsedChanged(bool value)
    {
        ShowAppsOverviewStrip = Apps.Count > 0 && !value;
        if (!_isInitializing) SaveConfiguration();
    }

    private static bool HasBoundProxy(AppProfile app) =>
        (!app.RequiresBrowserAccount && app.ProxyProfileId is not null) ||
        app.BrowserAccounts.Any(account => account.ProxyProfileId is not null);

    private bool FilterAppPredicate(object obj)
    {
        if (obj is not AppProfile app) return false;

        if (string.Equals(AppBindingFilter, "Pinned", StringComparison.OrdinalIgnoreCase) && !app.IsPinned) return false;
        if (string.Equals(AppBindingFilter, "Browser", StringComparison.OrdinalIgnoreCase) &&
            !app.IsBrowserApp && !app.HasBrowserAccounts) return false;
        if (string.Equals(AppBindingFilter, "Proxied", StringComparison.OrdinalIgnoreCase) && !HasBoundProxy(app)) return false;
        if (string.Equals(AppBindingFilter, "Direct", StringComparison.OrdinalIgnoreCase) && HasBoundProxy(app)) return false;

        if (!string.Equals(AppArchFilter, "All", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(app.DetectedArch, AppArchFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(AppSearchText)) return true;
        return app.Name.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase) ||
               app.ExePath.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase) ||
               (!app.RequiresBrowserAccount && app.BoundProxyName.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase)) ||
               app.DetectedArch.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase) ||
               app.BrowserAccounts.Any(acc =>
                   acc.Name.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase) ||
                   acc.Notes.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase) ||
                   acc.BoundProxyName.Contains(AppSearchText, StringComparison.OrdinalIgnoreCase));
    }

    private void ApplyAppFilterAndSort()
    {
        if (FilteredApps is ListCollectionView lcv)
        {
            if (string.Equals(AppSortMode, "Default", StringComparison.OrdinalIgnoreCase) && !Apps.Any(app => app.IsPinned))
            {
                if (lcv.CustomSort is null) lcv.Refresh();
                else lcv.CustomSort = null;
            }
            else
            {
                var orderIndex = new Dictionary<AppProfile, int>(Apps.Count);
                for (int i = 0; i < Apps.Count; i++)
                {
                    orderIndex.TryAdd(Apps[i], i);
                }

                // Changing CustomSort refreshes the view, including its filter.
                lcv.CustomSort = new AppProfileComparer(AppSortMode, orderIndex);
            }
        }
        else
        {
            FilteredApps.Refresh();
        }

        RefreshAppStats();
    }

    private void RefreshAppStats()
    {
        var all = Apps;
        int total = all.Count;
        int visibleCount = FilteredApps is CollectionView view ? view.Count : FilteredApps.Cast<object>().Count();

        bool activeFilter = !string.IsNullOrWhiteSpace(AppSearchText) ||
                            !string.Equals(AppBindingFilter, "All", StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(AppArchFilter, "All", StringComparison.OrdinalIgnoreCase);

        FilteredAppCount = visibleCount;
        HasActiveAppFilter = activeFilter;
        ShowAppFilterEmptyState = total > 0 && visibleCount == 0;
        ShowAppsOverviewStrip = total > 0 && !IsAppsOverviewCollapsed;
        PinnedAppsCount = all.Count(app => app.IsPinned);
        HasAnyBrowserWithAccounts = all.Any(app => app.HasBrowserAccounts);
        AreAllBrowserAccountsExpanded = HasAnyBrowserWithAccounts && all.All(app => !app.HasBrowserAccounts || app.IsBrowserAccountsExpanded);
        AppCountDisplayText = activeFilter
            ? $"{visibleCount} / {total}"
            : AppLocalization.T($"共 {total} 个", $"{total} total");
        AppsCountDisplayText = AppLocalization.T($"{total} 个应用", $"{total} apps");
        FilteredAppsCountDisplayText = AppLocalization.T($"当前筛选显示 {visibleCount} 个", $"Showing {visibleCount} filtered");

        int bound = all.Count(HasBoundProxy);
        int direct = total - bound;
        int isolated = all.Count(a => a.EffectiveIsolateProfileDir);
        int fakeIp = all.Count(a => a.RemoteDns);
        int browserAccounts = all.Sum(a => a.BrowserAccountCount);
        int x64Count = all.Count(a => string.Equals(a.DetectedArch, "x64", StringComparison.OrdinalIgnoreCase));
        int x86Count = all.Count(a => string.Equals(a.DetectedArch, "x86", StringComparison.OrdinalIgnoreCase));

        BoundProxyAppsCount = bound;
        BoundProxyAppsDisplayText = AppLocalization.T($"{bound} 个已绑定", $"{bound} bound");
        DirectAppsCount = direct;
        IsolatedAppsCount = isolated;
        FakeIpAppsCount = fakeIp;
        TotalBrowserAccountsCount = browserAccounts;
        AppBindingSummaryText = AppLocalization.T($"{bound} 已绑定 · {direct} 直连", $"{bound} bound · {direct} direct");
        AppPolicySummaryText = browserAccounts > 0
            ? AppLocalization.T($"{fakeIp} Fake-IP · {isolated} 独立目录 · {browserAccounts} 浏览器账户", $"{fakeIp} Fake-IP · {isolated} isolated · {browserAccounts} browser accts")
            : AppLocalization.T($"{fakeIp} Fake-IP · {isolated} 独立目录", $"{fakeIp} Fake-IP · {isolated} isolated");

        if (total == 0)
        {
            AppArchBreakdownText = AppLocalization.T("暂无应用", "No apps");
        }
        else
        {
            var archParts = new List<string>(2);
            if (x64Count > 0) archParts.Add($"x64 {x64Count}");
            if (x86Count > 0) archParts.Add($"x86 {x86Count}");
            AppArchBreakdownText = archParts.Count > 0
                ? string.Join(" · ", archParts)
                : AppLocalization.T($"{total} 个应用", $"{total} apps");
        }
    }

    private void InitializeBrowserAccountsExpansionState()
    {
        foreach (AppProfile app in Apps)
        {
            app.IsBrowserAccountsExpanded = !app.HasBrowserAccounts || (app.BrowserAccountCount <= 2 && Apps.Count < 8);
        }
    }

    [RelayCommand]
    private void SetAppsViewMode(string? mode) => AppViewMode = NormalizeAppViewMode(mode);

    [RelayCommand]
    private void ToggleAppsOverview() => IsAppsOverviewCollapsed = !IsAppsOverviewCollapsed;

    [RelayCommand]
    private void TogglePinApp(AppProfile? app)
    {
        if (app is null) return;

        app.IsPinned = !app.IsPinned;
        ApplyAppFilterAndSort();
        SaveConfiguration();
        StatusMessage = app.IsPinned
            ? AppLocalization.T($"已置顶应用 {app.Name}", $"Pinned {app.Name}")
            : AppLocalization.T($"已取消置顶应用 {app.Name}", $"Unpinned {app.Name}");
    }

    [RelayCommand]
    private void ToggleBrowserAccountsExpanded(AppProfile? app)
    {
        if (app?.CanToggleBrowserAccounts != true) return;

        app.IsBrowserAccountsExpanded = !app.IsBrowserAccountsExpanded;
        RefreshAppStats();
    }

    [RelayCommand]
    private void ToggleAllBrowserAccounts()
    {
        bool expand = !AreAllBrowserAccountsExpanded;
        foreach (AppProfile app in Apps.Where(app => app.HasBrowserAccounts))
        {
            app.IsBrowserAccountsExpanded = expand;
        }
        RefreshAppStats();
    }

    [RelayCommand]
    private void ResetAppFilters()
    {
        AppSearchText = string.Empty;
        AppBindingFilter = "All";
        AppArchFilter = "All";
    }

    public void HydrateAppMetadata(AppProfile app)
    {
        if (File.Exists(app.ExePath))
        {
            app.DetectedArch = PeInspector.DetectArchitecture(app.ExePath);
            app.Icon = PeInspector.ExtractIcon(app.ExePath);
        }
        SyncAppBoundProxyName(app);
    }

    public void SyncAppBoundProxyName(AppProfile app)
    {
        if (app.RequiresBrowserAccount)
        {
            app.BoundProxyName = app.BrowserAccounts.Count > 0
                ? AppLocalization.T($"{app.BrowserAccounts.Count} 个账户", app.BrowserAccounts.Count == 1 ? "1 account" : $"{app.BrowserAccounts.Count} accounts")
                : AppLocalization.T("未添加账户", "No accounts");
        }
        else if (app.ProxyProfileId is null)
        {
            app.BoundProxyName = "Direct";
        }
        else
        {
            var found = Proxies.FirstOrDefault(p => p.Id == app.ProxyProfileId);
            if (found is not null)
            {
                app.BoundProxyName = found.Name;
            }
            else
            {
                var foundGroup = StrategyGroups.FirstOrDefault(g => g.Id == app.ProxyProfileId);
                app.BoundProxyName = foundGroup is not null ? $"⚡ {foundGroup.Name}" : "Direct";
            }
        }

        foreach (BrowserAccountProfile account in app.BrowserAccounts)
        {
            if (account.ProxyProfileId is null)
            {
                account.BoundProxyName = "Direct";
            }
            else
            {
                var foundAcc = Proxies.FirstOrDefault(p => p.Id == account.ProxyProfileId);
                if (foundAcc is not null)
                {
                    account.BoundProxyName = foundAcc.Name;
                }
                else
                {
                    var foundGroup = StrategyGroups.FirstOrDefault(g => g.Id == account.ProxyProfileId);
                    account.BoundProxyName = foundGroup is not null ? $"⚡ {foundGroup.Name}" : "Direct";
                }
            }
        }

        if (!_isInitializing)
        {
            if (HasActiveAppFilter) FilteredApps.Refresh();
            RefreshAppStats();
        }
    }

    public void OnAppQuickProxyChanged(AppProfile app)
    {
        ArgumentNullException.ThrowIfNull(app);
        ProxyProfile? selectedProxy = app.ProxyProfileId is not null
            ? ProxyStrategyGroupService.ResolveEffectiveProxy(app.ProxyProfileId.Value, Proxies.ToList(), StrategyGroups.ToList(), out _)
            : null;
        ProxySecurityPolicyPreset preset = ProxySecurityPolicyAdvisor.ApplyTo(app, selectedProxy);
        SyncAppBoundProxyName(app);
        SaveConfiguration();
        StatusMessage = AppLocalization.T(
            $"已将「{app.Name}」切换至 {app.BoundProxyName}，并自动应用安全策略：{preset.ShortSummary}",
            $"Switched \"{app.Name}\" to {app.BoundProxyName} and applied policy: {preset.ShortSummary}");
    }

    public void AddOrUpdateApp(AppProfile edited)
    {
        HydrateAppMetadata(edited);
        var existing = Apps.FirstOrDefault(a => a.Id == edited.Id);
        if (existing is not null)
        {
            int idx = Apps.IndexOf(existing);
            Apps[idx] = edited;
        }
        else
        {
            Apps.Add(edited);
        }
        SaveConfiguration();
        StatusMessage = $"Saved application: {edited.Name}";
    }

    public void AddQuickAppFromPath(string filePath)
    {
        var resolved = ShortcutResolver.ResolveInputPath(filePath);
        if (!resolved.Ok)
        {
            StatusMessage = resolved.Error ?? "Please drop a valid .exe executable or .lnk shortcut.";
            return;
        }

        bool isBrowser = AppProfile.IsSupportedBrowserExe(resolved.TargetExePath);
        var defaultProxy = isBrowser ? null : Proxies.FirstOrDefault();
        var app = new AppProfile
        {
            Name = resolved.DisplayName,
            ExePath = resolved.TargetExePath,
            Arguments = resolved.Arguments,
            WorkingDirectory = resolved.WorkingDirectory,
            ProxyProfileId = defaultProxy?.Id,
            RemoteDns = true,
            BypassLan = true,
            InjectChildren = true,
            IgnoreSystemProxy = true,
            MaxInstances = 1,
            IsolateProfileDir = isBrowser,
            LegacyProfileMigrated = isBrowser
        };
        if (isBrowser)
        {
            ProxySecurityPolicyAdvisor.ApplyBrowserDefaults(app);
            app.EnsureProfileRootFolderName();
        }
        else
        {
            ProxySecurityPolicyAdvisor.ApplyTo(app, defaultProxy);
        }
        AddOrUpdateApp(app);
        TargetCompatibilityResult compat = TargetCompatibilityInspector.Inspect(resolved.TargetExePath);
        if (compat.Severity != TargetCompatibilitySeverity.Ok)
        {
            StatusMessage = AppLocalization.T($"已添加 {app.Name}（兼容性提示: {compat.Summary}）", $"Added {app.Name} (Compatibility: {compat.Summary})");
        }
        else if (isBrowser)
        {
            StatusMessage = AppLocalization.T(
                $"已添加浏览器 {app.Name}，请点击「添加账户」创建独立账户并绑定代理节点后启动。",
                $"Added browser {app.Name}. Click \"Add Account\" to create an isolated account and bind a proxy node.");
        }
    }

    [RelayCommand]
    private void DeleteApp(AppProfile? app)
    {
        if (app is null) return;
        Apps.Remove(app);
        SaveConfiguration();
        StatusMessage = $"Removed application: {app.Name}";
    }

    [RelayCommand]
    private async Task LaunchAppAsync(AppProfile? app)
    {
        if (app is null) return;
        if (app.RequiresBrowserAccount)
        {
            string msgRequire = AppLocalization.T(
                $"浏览器应用「{app.Name}」不支持直接启动，请在应用卡片中添加或选择独立账户后启动。",
                $"Browser app \"{app.Name}\" cannot be launched directly. Add or select an isolated account on its card.");
            StatusMessage = msgRequire;
            System.Windows.MessageBox.Show(msgRequire, AppLocalization.T("AppProxy 启动提示", "AppProxy Launch Notice"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SaveConfiguration();
        ProxyProfile? proxy = app.ProxyProfileId is not null
            ? ProxyStrategyGroupService.ResolveEffectiveProxy(app.ProxyProfileId.Value, Proxies.ToList(), StrategyGroups.ToList(), out _)
            : null;

        StatusMessage = $"Launching standalone bridge and injecting {app.Name}...";
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        var (ok, _, msg) = await _launcher.LaunchAppAsync(
            app,
            proxy,
            BypassGlobalTun,
            preferredNic,
            XrayCorePath,
            routingRules: RoutingRules,
            allProxies: Proxies,
            strategyGroups: StrategyGroups);
        RefreshBridgeSummary();
        StatusMessage = msg;
        if (!ok)
        {
            System.Windows.MessageBox.Show(msg, AppLocalization.T("AppProxy 启动提示", "AppProxy Launch Notice"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    [RelayCommand]
    private void CreateDesktopShortcut(AppProfile? app)
    {
        if (app is null) return;
        if (app.RequiresBrowserAccount)
        {
            string msgShortcut = AppLocalization.T(
                $"浏览器应用「{app.Name}」请为具体账户创建桌面快捷方式。",
                $"Create desktop shortcuts per account for browser app \"{app.Name}\".");
            StatusMessage = msgShortcut;
            System.Windows.MessageBox.Show(msgShortcut, "AppProxy", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try
        {
            SaveConfiguration();
            string shortcutPath = ShortcutResolver.CreateAppDesktopShortcut(app);
            StatusMessage = AppLocalization.T($"已在桌面创建快捷方式: {Path.GetFileName(shortcutPath)}", $"Created desktop shortcut: {Path.GetFileName(shortcutPath)}");
        }
        catch (Exception ex)
        {
            string err = AppLocalization.T($"创建桌面快捷方式失败: {ex.Message}", $"Failed to create desktop shortcut: {ex.Message}");
            StatusMessage = err;
            System.Windows.MessageBox.Show(err, "AppProxy", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public void AddOrUpdateBrowserAccount(AppProfile app, BrowserAccountProfile edited)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(edited);

        app.EnsureProfileRootFolderName();
        if (string.IsNullOrWhiteSpace(edited.ProfileFolderName))
        {
            edited.ProfileFolderName = app.GenerateUniqueAccountFolderName(edited.Name, edited.Id);
        }

        var existing = app.BrowserAccounts.FirstOrDefault(a => a.Id == edited.Id);
        if (existing is not null)
        {
            edited.IsRunning = existing.IsRunning;
            int idx = app.BrowserAccounts.IndexOf(existing);
            app.BrowserAccounts[idx] = edited;
        }
        else
        {
            app.BrowserAccounts.Add(edited);
        }

        app.IsBrowserAccountsExpanded = true;
        SyncAppBoundProxyName(app);
        ApplyAppFilterAndSort();
        SaveConfiguration();
        StatusMessage = AppLocalization.T($"已保存 {app.Name} 浏览器账户: {edited.Name}", $"Saved browser account for {app.Name}: {edited.Name}");
    }

    public void DeleteBrowserAccount(AppProfile app, BrowserAccountProfile account, bool deleteProfileData)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        string profileDir = AppPaths.GetBrowserAccountProfileDirectory(app, account);
        app.BrowserAccounts.Remove(account);
        SyncAppBoundProxyName(app);
        ApplyAppFilterAndSort();
        SaveConfiguration();

        if (deleteProfileData && Directory.Exists(profileDir))
        {
            try
            {
                Directory.Delete(profileDir, recursive: true);
                StatusMessage = AppLocalization.T($"已移除账户 {account.Name} 并清理数据目录", $"Removed account {account.Name} and deleted its profile folder");
            }
            catch (Exception ex)
            {
                StatusMessage = AppLocalization.T(
                    $"已移除账户 {account.Name}，但数据目录删除失败（可能仍有浏览器进程占用）: {ex.Message}",
                    $"Removed account {account.Name}, but failed to delete its folder (may be in use): {ex.Message}");
            }
        }
        else
        {
            StatusMessage = AppLocalization.T($"已移除账户: {account.Name}", $"Removed account: {account.Name}");
        }
    }

    public async Task LaunchBrowserAccountAsync(AppProfile app, BrowserAccountProfile account)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        app.EnsureProfileRootFolderName();
        SaveConfiguration();

        ProxyProfile? proxy = account.ProxyProfileId is not null
            ? ProxyStrategyGroupService.ResolveEffectiveProxy(account.ProxyProfileId.Value, Proxies.ToList(), StrategyGroups.ToList(), out _)
            : null;

        StatusMessage = AppLocalization.T($"正在通过独立桥接启动 {app.Name} ({account.Name})...", $"Launching {app.Name} ({account.Name}) via bridge...");
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        var (ok, _, msg) = await _launcher.LaunchAppAsync(
            app,
            proxy,
            BypassGlobalTun,
            preferredNic,
            XrayCorePath,
            account,
            RoutingRules,
            Proxies,
            StrategyGroups);
        RefreshBridgeSummary();
        StatusMessage = msg;
        if (!ok)
        {
            System.Windows.MessageBox.Show(msg, AppLocalization.T("AppProxy 启动提示", "AppProxy Launch Notice"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public void CreateBrowserAccountDesktopShortcut(AppProfile app, BrowserAccountProfile account)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        try
        {
            app.EnsureProfileRootFolderName();
            SaveConfiguration();
            string shortcutPath = ShortcutResolver.CreateBrowserAccountDesktopShortcut(app, account);
            StatusMessage = AppLocalization.T($"已在桌面创建账户快捷方式: {Path.GetFileName(shortcutPath)}", $"Created account shortcut: {Path.GetFileName(shortcutPath)}");
        }
        catch (Exception ex)
        {
            string err = AppLocalization.T($"创建账户快捷方式失败: {ex.Message}", $"Failed to create account shortcut: {ex.Message}");
            StatusMessage = err;
            System.Windows.MessageBox.Show(err, "AppProxy", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public void OpenBrowserAccountProfileDir(AppProfile app, BrowserAccountProfile account)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        try
        {
            app.EnsureProfileRootFolderName();
            SaveConfiguration();
            string dir = AppPaths.GetBrowserAccountProfileDirectory(app, account);
            Directory.CreateDirectory(dir);
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = false
            };
            psi.ArgumentList.Add(dir);
            Process.Start(psi);
            StatusMessage = AppLocalization.T($"已打开账户数据目录: {dir}", $"Opened account folder: {dir}");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"打开账户数据目录失败: {ex.Message}", $"Failed to open account folder: {ex.Message}");
        }
    }

    public void OnBrowserAccountProxySelectionChanged(AppProfile app, BrowserAccountProfile account)
    {
        SyncAppBoundProxyName(app);
        SaveConfiguration();
        ProxyProfile? selectedProxy = account.ProxyProfileId is not null
            ? Proxies.FirstOrDefault(p => p.Id == account.ProxyProfileId)
            : null;
        if (selectedProxy is not null &&
            ProxySecurityPolicyAdvisor.Recommend(selectedProxy).BlockPublicUdp &&
            !app.BlockPublicUdp)
        {
            StatusMessage = AppLocalization.T(
                $"已切换 {account.Name} 的代理节点: {account.BoundProxyName}（安全提示：该节点建议在「{app.Name}」设置中开启「严格阻断公网 UDP」）",
                $"Switched {account.Name} to {account.BoundProxyName} (tip: enable \"Strictly Block Public UDP\" in \"{app.Name}\")");
        }
        else
        {
            StatusMessage = AppLocalization.T($"已切换 {account.Name} 的代理节点: {account.BoundProxyName}", $"Switched {account.Name} to {account.BoundProxyName}");
        }
    }
}

internal sealed class AppProfileComparer(string sortMode, IReadOnlyDictionary<AppProfile, int> orderIndex) : IComparer
{
    public int Compare(object? x, object? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is not AppProfile left) return -1;
        if (y is not AppProfile right) return 1;

        int pinOrder = right.IsPinned.CompareTo(left.IsPinned);
        if (pinOrder != 0) return pinOrder;

        if (string.Equals(sortMode, "Default", StringComparison.OrdinalIgnoreCase))
        {
            int leftIndex = orderIndex.GetValueOrDefault(left, int.MaxValue);
            int rightIndex = orderIndex.GetValueOrDefault(right, int.MaxValue);
            int indexOrder = leftIndex.CompareTo(rightIndex);
            if (indexOrder != 0) return indexOrder;
        }
        else if (string.Equals(sortMode, "Type", StringComparison.OrdinalIgnoreCase))
        {
            bool leftIsBrowser = left.IsBrowserApp || left.HasBrowserAccounts;
            bool rightIsBrowser = right.IsBrowserApp || right.HasBrowserAccounts;
            int typeOrder = rightIsBrowser.CompareTo(leftIsBrowser);
            if (typeOrder != 0) return typeOrder;
        }

        int nameOrder = StringComparer.CurrentCultureIgnoreCase.Compare(left.Name, right.Name);
        return nameOrder != 0 ? nameOrder : StringComparer.CurrentCultureIgnoreCase.Compare(left.ExePath, right.ExePath);
    }
}
