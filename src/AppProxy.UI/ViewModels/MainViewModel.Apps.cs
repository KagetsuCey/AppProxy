using System.Diagnostics;
using System.IO;
using System.Windows;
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
    private string _appArchBreakdownText = "暂无应用";

    [ObservableProperty]
    private string _appBindingSummaryText = "0 已绑定 · 0 直连";

    [ObservableProperty]
    private string _appPolicySummaryText = "0 Fake-IP · 0 独立目录";

    partial void OnAppSearchTextChanged(string value) => ApplyAppFilter();
    partial void OnAppBindingFilterChanged(string value) => ApplyAppFilter();
    partial void OnAppArchFilterChanged(string value) => ApplyAppFilter();

    private bool FilterAppPredicate(object obj)
    {
        if (obj is not AppProfile app) return false;

        bool hasBoundProxy = app.RequiresBrowserAccount
            ? app.BrowserAccounts.Any(a => a.ProxyProfileId is not null)
            : (app.ProxyProfileId is not null || app.BrowserAccounts.Any(a => a.ProxyProfileId is not null));

        if (string.Equals(AppBindingFilter, "Proxied", StringComparison.OrdinalIgnoreCase) && !hasBoundProxy)
        {
            return false;
        }
        if (string.Equals(AppBindingFilter, "Direct", StringComparison.OrdinalIgnoreCase) && hasBoundProxy)
        {
            return false;
        }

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

    private void ApplyAppFilter()
    {
        FilteredApps.Refresh();
        RefreshAppStats();
    }

    private void RefreshAppStats()
    {
        var all = Apps.ToList();
        int total = all.Count;
        int visibleCount = FilteredApps.Cast<object>().Count();

        bool activeFilter = !string.IsNullOrWhiteSpace(AppSearchText) ||
                            !string.Equals(AppBindingFilter, "All", StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(AppArchFilter, "All", StringComparison.OrdinalIgnoreCase);

        FilteredAppCount = visibleCount;
        HasActiveAppFilter = activeFilter;
        ShowAppFilterEmptyState = total > 0 && visibleCount == 0;

        int bound = all.Count(a => a.RequiresBrowserAccount
            ? a.BrowserAccounts.Any(acc => acc.ProxyProfileId is not null)
            : (a.ProxyProfileId is not null || a.BrowserAccounts.Any(acc => acc.ProxyProfileId is not null)));
        int direct = total - bound;
        int isolated = all.Count(a => a.EffectiveIsolateProfileDir);
        int fakeIp = all.Count(a => a.RemoteDns);
        int browserAccounts = all.Sum(a => a.BrowserAccountCount);
        int x64Count = all.Count(a => string.Equals(a.DetectedArch, "x64", StringComparison.OrdinalIgnoreCase));
        int x86Count = all.Count(a => string.Equals(a.DetectedArch, "x86", StringComparison.OrdinalIgnoreCase));

        BoundProxyAppsCount = bound;
        DirectAppsCount = direct;
        IsolatedAppsCount = isolated;
        FakeIpAppsCount = fakeIp;
        TotalBrowserAccountsCount = browserAccounts;
        AppBindingSummaryText = $"{bound} 已绑定 · {direct} 直连";
        AppPolicySummaryText = browserAccounts > 0
            ? $"{fakeIp} Fake-IP · {isolated} 独立目录 · {browserAccounts} 浏览器账户"
            : $"{fakeIp} Fake-IP · {isolated} 独立目录";

        if (total == 0)
        {
            AppArchBreakdownText = "暂无应用";
        }
        else
        {
            var archParts = new List<string>(2);
            if (x64Count > 0) archParts.Add($"x64 {x64Count}");
            if (x86Count > 0) archParts.Add($"x86 {x86Count}");
            AppArchBreakdownText = archParts.Count > 0 ? string.Join(" · ", archParts) : $"{total} 个应用";
        }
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
                ? $"{app.BrowserAccounts.Count} 个账户"
                : "未添加账户";
        }
        else if (app.ProxyProfileId is null)
        {
            app.BoundProxyName = "Direct";
        }
        else
        {
            var found = Proxies.FirstOrDefault(p => p.Id == app.ProxyProfileId);
            app.BoundProxyName = found?.Name ?? "Direct";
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
                account.BoundProxyName = foundAcc?.Name ?? "Direct";
            }
        }

        if (!_isInitializing)
        {
            RefreshAppStats();
        }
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
        RefreshAppStats();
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
            app.EnsureProfileRootFolderName();
        }
        AddOrUpdateApp(app);
        TargetCompatibilityResult compat = TargetCompatibilityInspector.Inspect(resolved.TargetExePath);
        if (compat.Severity != TargetCompatibilitySeverity.Ok)
        {
            StatusMessage = $"已添加 {app.Name}（兼容性提示: {compat.Summary}）";
        }
        else if (isBrowser)
        {
            StatusMessage = $"已添加浏览器 {app.Name}，请点击「添加账户」创建独立账户并绑定代理节点后启动。";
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
            string msgRequire = $"浏览器应用「{app.Name}」不支持直接启动，请在应用卡片中添加或选择独立账户后启动。";
            StatusMessage = msgRequire;
            System.Windows.MessageBox.Show(msgRequire, "AppProxy 启动提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SaveConfiguration();
        ProxyProfile? proxy = app.ProxyProfileId is not null
            ? Proxies.FirstOrDefault(p => p.Id == app.ProxyProfileId)
            : null;

        StatusMessage = $"Launching standalone bridge and injecting {app.Name}...";
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        var (ok, _, msg) = await _launcher.LaunchAppAsync(app, proxy, BypassGlobalTun, preferredNic, XrayCorePath);
        RefreshBridgeSummary();
        StatusMessage = msg;
        if (!ok)
        {
            System.Windows.MessageBox.Show(msg, "AppProxy 启动提示", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    [RelayCommand]
    private void CreateDesktopShortcut(AppProfile? app)
    {
        if (app is null) return;
        if (app.RequiresBrowserAccount)
        {
            string msgShortcut = $"浏览器应用「{app.Name}」请为具体账户创建桌面快捷方式。";
            StatusMessage = msgShortcut;
            System.Windows.MessageBox.Show(msgShortcut, "AppProxy", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try
        {
            SaveConfiguration();
            string shortcutPath = ShortcutResolver.CreateAppDesktopShortcut(app);
            StatusMessage = $"已在桌面创建快捷方式: {Path.GetFileName(shortcutPath)}";
        }
        catch (Exception ex)
        {
            string err = $"创建桌面快捷方式失败: {ex.Message}";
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

        SyncAppBoundProxyName(app);
        SaveConfiguration();
        RefreshAppStats();
        StatusMessage = $"已保存 {app.Name} 浏览器账户: {edited.Name}";
    }

    public void DeleteBrowserAccount(AppProfile app, BrowserAccountProfile account, bool deleteProfileData)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        string profileDir = AppPaths.GetBrowserAccountProfileDirectory(app, account);
        app.BrowserAccounts.Remove(account);
        SaveConfiguration();
        RefreshAppStats();

        if (deleteProfileData && Directory.Exists(profileDir))
        {
            try
            {
                Directory.Delete(profileDir, recursive: true);
                StatusMessage = $"已移除账户 {account.Name} 并清理数据目录";
            }
            catch (Exception ex)
            {
                StatusMessage = $"已移除账户 {account.Name}，但数据目录删除失败（可能仍有浏览器进程占用）: {ex.Message}";
            }
        }
        else
        {
            StatusMessage = $"已移除账户: {account.Name}";
        }
    }

    public async Task LaunchBrowserAccountAsync(AppProfile app, BrowserAccountProfile account)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);

        app.EnsureProfileRootFolderName();
        SaveConfiguration();

        ProxyProfile? proxy = account.ProxyProfileId is not null
            ? Proxies.FirstOrDefault(p => p.Id == account.ProxyProfileId)
            : null;

        StatusMessage = $"正在通过独立桥接启动 {app.Name} ({account.Name})...";
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        var (ok, _, msg) = await _launcher.LaunchAppAsync(
            app,
            proxy,
            BypassGlobalTun,
            preferredNic,
            XrayCorePath,
            account);
        RefreshBridgeSummary();
        StatusMessage = msg;
        if (!ok)
        {
            System.Windows.MessageBox.Show(msg, "AppProxy 启动提示", MessageBoxButton.OK, MessageBoxImage.Warning);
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
            StatusMessage = $"已在桌面创建账户快捷方式: {Path.GetFileName(shortcutPath)}";
        }
        catch (Exception ex)
        {
            string err = $"创建账户快捷方式失败: {ex.Message}";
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
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{dir}\"",
                UseShellExecute = true
            });
            StatusMessage = $"已打开账户数据目录: {dir}";
        }
        catch (Exception ex)
        {
            StatusMessage = $"打开账户数据目录失败: {ex.Message}";
        }
    }

    public void OnBrowserAccountProxySelectionChanged(AppProfile app, BrowserAccountProfile account)
    {
        SyncAppBoundProxyName(app);
        SaveConfiguration();
        StatusMessage = $"已切换 {account.Name} 的代理节点: {account.BoundProxyName}";
    }
}
