using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using SymbolRegular = Wpf.Ui.Controls.SymbolRegular;

namespace AppProxy.UI.Views.Pages;

public partial class AppsPageView : UserControl
{
    public AppsPageView()
    {
        InitializeComponent();
    }

    internal void FocusSearchBox()
    {
        AppSearchBox?.Focus();
        AppSearchBox?.SelectAll();
    }

    private void OnAppItemMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount != 2 || ViewModel is not { } vm) return;
        if (sender is not FrameworkElement { DataContext: AppProfile app }) return;
        if (IsInteractiveChild(e.OriginalSource as DependencyObject)) return;
        e.Handled = true;
        OpenEditAppDialog(vm, app);
    }

    private static bool IsInteractiveChild(DependencyObject? source)
    {
        while (source is not null)
        {
            if (source is System.Windows.Controls.Primitives.ButtonBase or ComboBox or ComboBoxItem or TextBox or PasswordBox)
            {
                return true;
            }
            source = source is FrameworkElement or System.Windows.Media.Visual
                ? VisualTreeHelper.GetParent(source)
                : LogicalTreeHelper.GetParent(source);
        }
        return false;
    }

    private Window? OwnerWindow => Window.GetWindow(this);

    private MainViewModel? ViewModel => DataContext as MainViewModel ?? (Application.Current is App ? App.ViewModel : null);

    private static AppProfile? FindOwnerApp(MainViewModel vm, BrowserAccountProfile account) =>
        vm.Apps.FirstOrDefault(a => a.BrowserAccounts.Contains(account));

    internal void PopulateAppActionsMenu(ContextMenu menu, MainViewModel vm, AppProfile app)
    {
        menu.Items.Clear();

        if (!app.RequiresBrowserAccount)
        {
            ActionMenuHelper.AddCommand(menu, AppLocalization.T("启动代理", "Launch"), SymbolRegular.Play24, vm.LaunchAppCommand, app);
        }

        if (app.SupportsBrowserAccounts)
        {
            ActionMenuHelper.AddAction(menu, AppLocalization.T("添加账户", "Add Account"), SymbolRegular.Add24, () => OpenAddBrowserAccountDialog(vm, app));
        }

        if (app.CanToggleBrowserAccounts)
        {
            ActionMenuHelper.AddCommand(
                menu,
                app.IsBrowserAccountsExpanded
                    ? AppLocalization.T("收起账户列表", "Collapse Accounts")
                    : AppLocalization.T("展开账户列表", "Expand Accounts"),
                app.IsBrowserAccountsExpanded ? SymbolRegular.ChevronUp20 : SymbolRegular.ChevronDown20,
                vm.ToggleBrowserAccountsExpandedCommand,
                app);
        }

        if (menu.Items.Count > 0)
        {
            menu.Items.Add(new Separator());
        }

        if (!app.RequiresBrowserAccount)
        {
            ActionMenuHelper.AddCommand(menu, AppLocalization.T("创建桌面快捷方式", "Create Desktop Shortcut"), SymbolRegular.Desktop24, vm.CreateDesktopShortcutCommand, app);
        }

        ActionMenuHelper.AddCommand(
            menu,
            app.IsPinned ? AppLocalization.T("取消置顶", "Unpin") : AppLocalization.T("置顶到列表顶部", "Pin to Top"),
            app.IsPinned ? SymbolRegular.PinOff20 : SymbolRegular.Pin20,
            vm.TogglePinAppCommand,
            app);
        ActionMenuHelper.AddAction(menu, AppLocalization.T("编辑应用配置", "Edit App"), SymbolRegular.Edit24, () => OpenEditAppDialog(vm, app));

        menu.Items.Add(new Separator());
        ActionMenuHelper.AddCommand(menu, AppLocalization.T("删除应用", "Delete App"), SymbolRegular.Delete24, vm.DeleteAppCommand, app, isDanger: true);
    }

    internal void PopulateBrowserAccountActionsMenu(ContextMenu menu, MainViewModel vm, BrowserAccountProfile account)
    {
        menu.Items.Clear();

        ActionMenuHelper.AddAction(menu, AppLocalization.T("启动该账户", "Launch Account"), SymbolRegular.Play24, () => _ = LaunchBrowserAccountFromMenuAsync(vm, account));
        menu.Items.Add(new Separator());
        ActionMenuHelper.AddAction(menu, AppLocalization.T("创建桌面快捷方式", "Create Desktop Shortcut"), SymbolRegular.Desktop24, () => CreateBrowserAccountShortcut(vm, account));
        ActionMenuHelper.AddAction(menu, AppLocalization.T("打开数据目录", "Open Data Folder"), SymbolRegular.FolderOpen24, () => OpenBrowserAccountDir(vm, account));
        ActionMenuHelper.AddAction(menu, AppLocalization.T("编辑账户", "Edit Account"), SymbolRegular.Edit24, () => OpenEditBrowserAccountDialog(vm, account));
        menu.Items.Add(new Separator());
        ActionMenuHelper.AddAction(menu, AppLocalization.T("删除账户", "Delete Account"), SymbolRegular.Delete24, () => ConfirmAndDeleteBrowserAccount(vm, account), isDanger: true);
    }

    private void OnAppActionsMenuButtonClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || sender is not FrameworkElement button || button.DataContext is not AppProfile app) return;
        var menu = new ContextMenu();
        PopulateAppActionsMenu(menu, vm, app);
        ActionMenuHelper.OpenDropDownMenu(button, menu);
    }

    private void OnAppItemContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (sender is not FrameworkElement element) return;
        if (!ActionMenuHelper.IsNearestContextMenuOwner(element, e.OriginalSource)) return;
        if (ViewModel is not { } vm || element.DataContext is not AppProfile app)
        {
            e.Handled = true;
            return;
        }
        ContextMenu menu = element.ContextMenu ??= new ContextMenu();
        PopulateAppActionsMenu(menu, vm, app);
    }

    private void OnBrowserAccountActionsMenuButtonClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || sender is not FrameworkElement button || button.DataContext is not BrowserAccountProfile account) return;
        var menu = new ContextMenu();
        PopulateBrowserAccountActionsMenu(menu, vm, account);
        ActionMenuHelper.OpenDropDownMenu(button, menu);
    }

    private void OnBrowserAccountContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (sender is not FrameworkElement element) return;
        if (!ActionMenuHelper.IsNearestContextMenuOwner(element, e.OriginalSource)) return;
        if (ViewModel is not { } vm || element.DataContext is not BrowserAccountProfile account)
        {
            e.Handled = true;
            return;
        }
        ContextMenu menu = element.ContextMenu ??= new ContextMenu();
        PopulateBrowserAccountActionsMenu(menu, vm, account);
    }

    private void OpenEditAppDialog(MainViewModel vm, AppProfile app)
    {
        var dlg = new AppEditDialog(app, vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateApp(dlg.ResultApp);
        }
    }

    private void OpenAddBrowserAccountDialog(MainViewModel vm, AppProfile app)
    {
        var dlg = new BrowserAccountEditDialog(app, null, vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateBrowserAccount(app, dlg.ResultAccount);
        }
    }

    private void OpenEditBrowserAccountDialog(MainViewModel vm, BrowserAccountProfile account)
    {
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        var dlg = new BrowserAccountEditDialog(owner, account, vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateBrowserAccount(owner, dlg.ResultAccount);
        }
    }

    private void ConfirmAndDeleteBrowserAccount(MainViewModel vm, BrowserAccountProfile account)
    {
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        Window? ownerWin = OwnerWindow;
        MessageBoxResult confirm = ownerWin is not null
            ? System.Windows.MessageBox.Show(
                ownerWin,
                AppLocalization.T($"确定要移除「{owner.Name}」下的浏览器账户「{account.Name}」吗？", $"Remove browser account \"{account.Name}\" from \"{owner.Name}\"?"),
                AppLocalization.T("删除浏览器账户", "Delete Browser Account"),
                MessageBoxButton.YesNo,
                MessageBoxImage.Question)
            : System.Windows.MessageBox.Show(
                AppLocalization.T($"确定要移除「{owner.Name}」下的浏览器账户「{account.Name}」吗？", $"Remove browser account \"{account.Name}\" from \"{owner.Name}\"?"),
                AppLocalization.T("删除浏览器账户", "Delete Browser Account"),
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        string profileDir = AppPaths.GetBrowserAccountProfileDirectory(owner, account);
        bool deleteProfileData = false;
        if (Directory.Exists(profileDir))
        {
            string purgeMsg = AppLocalization.T(
                $"是否同时删除该账户保存在磁盘上的独立数据目录（包含缓存、Cookie 与登录状态）？\n\n{profileDir}",
                $"Also delete this account's isolated data folder on disk (cache, cookies, and logins)?\n\n{profileDir}");
            string purgeTitle = AppLocalization.T("清理账户数据目录", "Delete Account Data Folder");
            System.Windows.MessageBoxResult purgeConfirm = ownerWin is not null
                ? System.Windows.MessageBox.Show(
                    ownerWin,
                    purgeMsg,
                    purgeTitle,
                    System.Windows.MessageBoxButton.YesNo,
                    System.Windows.MessageBoxImage.Warning,
                    System.Windows.MessageBoxResult.No)
                : System.Windows.MessageBox.Show(
                    purgeMsg,
                    purgeTitle,
                    System.Windows.MessageBoxButton.YesNo,
                    System.Windows.MessageBoxImage.Warning,
                    System.Windows.MessageBoxResult.No);
            deleteProfileData = purgeConfirm == System.Windows.MessageBoxResult.Yes;
        }

        vm.DeleteBrowserAccount(owner, account, deleteProfileData);
    }

    private async Task LaunchBrowserAccountFromMenuAsync(MainViewModel vm, BrowserAccountProfile account)
    {
        try
        {
            await LaunchBrowserAccountAsync(vm, account);
        }
        catch (Exception ex)
        {
            vm.StatusMessage = AppLocalization.T($"启动浏览器账户失败：{ex.Message}", $"Failed to launch browser account: {ex.Message}");
        }
    }

    private async Task LaunchBrowserAccountAsync(MainViewModel vm, BrowserAccountProfile account)
    {
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        await vm.LaunchBrowserAccountAsync(owner, account);
    }

    private void CreateBrowserAccountShortcut(MainViewModel vm, BrowserAccountProfile account)
    {
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        vm.CreateBrowserAccountDesktopShortcut(owner, account);
    }

    private void OpenBrowserAccountDir(MainViewModel vm, BrowserAccountProfile account)
    {
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        vm.OpenBrowserAccountProfileDir(owner, account);
    }

    private void OnAddAppClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        var dlg = new AppEditDialog(null, vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateApp(dlg.ResultApp);
        }
    }

    private void OnQuickProxyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || ViewModel is not { } vm || vm.IsRefreshingProxyChoices) return;
        if (sender is not ComboBox combo || !combo.IsLoaded) return;
        if (e.RemovedItems.Count == 0 && !combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin) return;
        if (combo.DataContext is AppProfile app)
        {
            vm.OnAppQuickProxyChanged(app);
        }
    }

    private void OnAddBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || (sender as FrameworkElement)?.DataContext is not AppProfile app) return;
        OpenAddBrowserAccountDialog(vm, app);
    }

    private async void OnLaunchBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || (sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        await LaunchBrowserAccountFromMenuAsync(vm, account);
    }

    private void OnBrowserAccountProxyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || ViewModel is not { } vm || vm.IsRefreshingProxyChoices) return;
        if (sender is not ComboBox combo || !combo.IsLoaded) return;
        if (e.RemovedItems.Count == 0 && !combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin) return;
        if (combo.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(vm, account);
        if (owner is null) return;

        vm.OnBrowserAccountProxySelectionChanged(owner, account);
    }

    private void OnAppsDragOver(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            e.Handled = true;
            AppsDropOverlay.Visibility = Visibility.Visible;
        }
    }

    private void OnAppsDragLeave(object sender, DragEventArgs e)
    {
        Point pos = e.GetPosition(AppsPageRoot);
        if (pos.X <= 0 || pos.Y <= 0 || pos.X >= AppsPageRoot.ActualWidth || pos.Y >= AppsPageRoot.ActualHeight)
        {
            AppsDropOverlay.Visibility = Visibility.Collapsed;
        }
    }

    private void OnAppsDrop(object sender, DragEventArgs e)
    {
        AppsDropOverlay.Visibility = Visibility.Collapsed;
        if (ViewModel is { } vm && e.Data.GetData(DataFormats.FileDrop) is string[] files)
        {
            foreach (string file in files)
            {
                vm.AddQuickAppFromPath(file);
            }
        }
    }
}
