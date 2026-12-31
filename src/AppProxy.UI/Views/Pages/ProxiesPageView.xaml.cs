using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using SymbolRegular = Wpf.Ui.Controls.SymbolRegular;

namespace AppProxy.UI.Views.Pages;

public partial class ProxiesPageView : UserControl
{
    private MainViewModel? _subscribedViewModel;
    private bool _isSyncingGroupExpansion;

    public ProxiesPageView()
    {
        InitializeComponent();
        Loaded += (_, _) => SubscribeToGroupExpansion(ViewModel);
        Unloaded += (_, _) => SubscribeToGroupExpansion(null);
        DataContextChanged += (_, _) =>
        {
            if (IsLoaded) SubscribeToGroupExpansion(ViewModel);
        };
    }

    internal void FocusSearchBox()
    {
        ProxySearchBox?.Focus();
        ProxySearchBox?.SelectAll();
    }

    private void OnProxyItemMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount != 2 || ViewModel is not { } vm) return;
        if (sender is not FrameworkElement { DataContext: ProxyProfile proxy }) return;
        if (IsInteractiveChild(e.OriginalSource as DependencyObject)) return;
        e.Handled = true;
        EditProxy(vm, proxy);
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

    private void SubscribeToGroupExpansion(MainViewModel? viewModel)
    {
        if (_subscribedViewModel == viewModel) return;
        if (_subscribedViewModel is not null)
        {
            _subscribedViewModel.ProxyGroupExpansionChanged -= OnProxyGroupExpansionChanged;
        }
        _subscribedViewModel = viewModel;
        if (viewModel is not null)
        {
            viewModel.ProxyGroupExpansionChanged += OnProxyGroupExpansionChanged;
            SyncRealizedGroupExpanders(ProxiesListControl);
        }
    }

    private void OnProxyGroupExpansionChanged(object? sender, EventArgs e) =>
        SyncRealizedGroupExpanders(ProxiesListControl);

    private void SyncRealizedGroupExpanders(DependencyObject root)
    {
        if (root is Expander { DataContext: CollectionViewGroup } expander)
        {
            SyncProxyGroupExpander(expander);
            return;
        }

        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            SyncRealizedGroupExpanders(VisualTreeHelper.GetChild(root, i));
        }
    }

    private void OnProxyGroupExpanderLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is Expander expander) SyncProxyGroupExpander(expander);
    }

    private void OnProxyGroupExpanderDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (sender is Expander { IsLoaded: true } expander) SyncProxyGroupExpander(expander);
    }

    private void SyncProxyGroupExpander(Expander expander)
    {
        if (ViewModel is not { } vm || GetGroupName(expander) is not { } groupName) return;
        bool shouldExpand = !vm.IsProxyGroupCollapsed(groupName);
        if (expander.IsExpanded == shouldExpand) return;

        _isSyncingGroupExpansion = true;
        try
        {
            expander.SetCurrentValue(Expander.IsExpandedProperty, shouldExpand);
        }
        finally
        {
            _isSyncingGroupExpansion = false;
        }
    }

    private void OnProxyGroupExpanded(object sender, RoutedEventArgs e) => UpdateGroupExpansion(sender, e, false);

    private void OnProxyGroupCollapsed(object sender, RoutedEventArgs e) => UpdateGroupExpansion(sender, e, true);

    private void UpdateGroupExpansion(object sender, RoutedEventArgs e, bool isCollapsed)
    {
        if (!_isSyncingGroupExpansion && ReferenceEquals(sender, e.OriginalSource) &&
            sender is Expander { IsLoaded: true } && GetGroupName(sender) is { } groupName)
        {
            ViewModel?.SetProxyGroupCollapsed(groupName, isCollapsed);
        }
    }

    private static string? GetGroupName(object sender) =>
        (sender as FrameworkElement)?.DataContext is CollectionViewGroup group ? group.Name as string : null;

    private void OnAutoGroupProxiesClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || sender is not FrameworkElement button) return;
        var menu = new ContextMenu();
        void AddStrategy(ProxyAutoGroupStrategy strategy, SymbolRegular icon) =>
            AddMenuAction(menu, ProxyAutoGrouper.GetStrategyDisplayName(strategy), icon, () => vm.AutoGroupProxies(strategy));

        AddStrategy(ProxyAutoGroupStrategy.Smart, SymbolRegular.Wand24);
        AddMenuAction(menu, AppLocalization.T("仅对未分组节点智能分组", "Smart-Group Ungrouped Only"), SymbolRegular.Wand24,
            () => vm.AutoGroupProxies(ProxyAutoGroupStrategy.Smart, onlyUngrouped: true));
        AddStrategy(ProxyAutoGroupStrategy.Region, SymbolRegular.Globe24);
        AddStrategy(ProxyAutoGroupStrategy.Protocol, SymbolRegular.List20);
        AddStrategy(ProxyAutoGroupStrategy.Domain, SymbolRegular.Link24);
        AddStrategy(ProxyAutoGroupStrategy.Latency, SymbolRegular.ArrowSync24);
        AddStrategy(ProxyAutoGroupStrategy.Udp, SymbolRegular.Pulse24);
        menu.Items.Add(new Separator());
        AddMenuCommand(menu, AppLocalization.T("展开全部分组", "Expand All Groups"), SymbolRegular.ChevronDown20, vm.ExpandAllProxyGroupsCommand, vm.IsProxiesGroupedView);
        AddMenuCommand(menu, AppLocalization.T("折叠全部分组", "Collapse All Groups"), SymbolRegular.ChevronRight16, vm.CollapseAllProxyGroupsCommand, vm.IsProxiesGroupedView);
        AddMenuAction(menu, AppLocalization.T("清除全部分组", "Clear All Groups"), SymbolRegular.Broom24, () => vm.ClearAllProxyGroups());
        OpenGroupMenu(button, menu);
    }

    private void OnAssignGroupToSelectedClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || sender is not FrameworkElement button) return;
        var selected = vm.GetSelectedProxies();
        if (selected.Count == 0) return;

        var groups = vm.GetExistingProxyGroupNames();
        var menu = new ContextMenu();
        foreach (string group in groups)
        {
            AddMenuAction(menu, new TextBlock { Text = group }, SymbolRegular.FolderOpen24,
                () => vm.AssignGroupToProxies(selected, group));
        }
        if (groups.Count > 0) menu.Items.Add(new Separator());

        AddMenuAction(menu, AppLocalization.T("新建分组...", "New Group..."), SymbolRegular.Add24, () =>
        {
            var dialog = new ProxyGroupInputDialog(
                AppLocalization.T("新建分组", "New Group"),
                AppLocalization.T("请输入分组名称", "Enter group name"),
                existingGroups: groups) { Owner = OwnerWindow };
            if (dialog.ShowDialog() == true) vm.AssignGroupToProxies(selected, dialog.GroupName);
        });
        AddMenuAction(menu, AppLocalization.T("智能自动分组选中节点", "Smart-Group Selected Nodes"), SymbolRegular.Wand24,
            () => vm.AutoGroupProxies(ProxyAutoGroupStrategy.Smart, targetProxies: selected));
        AddMenuAction(menu, AppLocalization.T("移出分组（未分组）", "Remove from Group"), SymbolRegular.Dismiss24,
            () => vm.AssignGroupToProxies(selected, null));
        OpenGroupMenu(button, menu);
    }

    private static void AddMenuAction(ContextMenu menu, object header, SymbolRegular icon, Action action) =>
        ActionMenuHelper.AddAction(menu, header, icon, action);

    private static void AddMenuCommand(ContextMenu menu, string header, SymbolRegular icon, ICommand command, bool enabled) =>
        ActionMenuHelper.AddCommand(menu, header, icon, command, isEnabled: enabled);

    private static void OpenGroupMenu(FrameworkElement button, ContextMenu menu) =>
        ActionMenuHelper.OpenDropDownMenu(button, menu);

    internal void PopulateProxyActionsMenu(ContextMenu menu, MainViewModel vm, ProxyProfile proxy)
    {
        menu.Items.Clear();

        ActionMenuHelper.AddCommand(menu, AppLocalization.T("测试延迟", "Test Latency"), SymbolRegular.ArrowSync24, vm.TestProxyCommand, proxy);
        ActionMenuHelper.AddCommand(menu, AppLocalization.T("检测 UDP / XUDP", "Test UDP / XUDP"), SymbolRegular.Pulse24, vm.TestProxyUdpCommand, proxy);
        ActionMenuHelper.AddCommand(menu, AppLocalization.T("检测落地出口 IP", "Detect Exit IP"), SymbolRegular.Globe24, vm.DetectProxyExitIpCommand, proxy);
        if (!string.IsNullOrWhiteSpace(proxy.ExitIp))
        {
            ActionMenuHelper.AddAction(menu, AppLocalization.T("复制出口 IP", "Copy Exit IP"), SymbolRegular.Copy24, () => vm.CopyProxyExitIp(proxy));
        }

        menu.Items.Add(new Separator());
        ActionMenuHelper.AddCommand(menu, AppLocalization.T("复制节点链接 (URI)", "Copy Node URI"), SymbolRegular.Link24, vm.CopySingleProxyUriCommand, proxy);

        MenuItem moveToGroupItem = ActionMenuHelper.CreateMenuItem(AppLocalization.T("移动到分组", "Move to Group"), SymbolRegular.FolderOpen24);
        IReadOnlyList<string> groups = vm.GetExistingProxyGroupNames();
        foreach (string group in groups)
        {
            MenuItem groupItem = ActionMenuHelper.AddAction(
                moveToGroupItem,
                new TextBlock { Text = group },
                SymbolRegular.FolderOpen24,
                () => vm.AssignGroupToProxies([proxy], group));
            groupItem.IsChecked = string.Equals(proxy.GroupName, group, StringComparison.OrdinalIgnoreCase);
        }
        if (groups.Count > 0)
        {
            moveToGroupItem.Items.Add(new Separator());
        }
        ActionMenuHelper.AddAction(moveToGroupItem, AppLocalization.T("新建分组...", "New Group..."), SymbolRegular.Add24, () =>
        {
            var dialog = new ProxyGroupInputDialog(
                AppLocalization.T("新建分组", "New Group"),
                AppLocalization.T("请输入分组名称", "Enter group name"),
                existingGroups: groups) { Owner = OwnerWindow };
            if (dialog.ShowDialog() == true)
            {
                vm.AssignGroupToProxies([proxy], dialog.GroupName);
            }
        });
        if (proxy.HasGroupName)
        {
            ActionMenuHelper.AddAction(moveToGroupItem, AppLocalization.T("移出分组（未分组）", "Remove from Group"), SymbolRegular.Dismiss24,
                () => vm.AssignGroupToProxies([proxy], null));
        }
        menu.Items.Add(moveToGroupItem);

        ActionMenuHelper.AddAction(menu, AppLocalization.T("克隆代理节点", "Clone Node"), SymbolRegular.DocumentCopy24, () => CloneProxy(vm, proxy));
        ActionMenuHelper.AddAction(menu, AppLocalization.T("编辑代理节点", "Edit Node"), SymbolRegular.Edit24, () => EditProxy(vm, proxy));

        menu.Items.Add(new Separator());
        ActionMenuHelper.AddCommand(menu, AppLocalization.T("删除代理节点", "Delete Node"), SymbolRegular.Delete24, vm.DeleteProxyCommand, proxy, isDanger: true);
    }

    private void OnProxyActionsMenuButtonClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || sender is not FrameworkElement button || button.DataContext is not ProxyProfile proxy) return;
        var menu = new ContextMenu();
        PopulateProxyActionsMenu(menu, vm, proxy);
        ActionMenuHelper.OpenDropDownMenu(button, menu);
    }

    private void OnProxyItemContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (sender is not FrameworkElement element) return;
        if (!ActionMenuHelper.IsNearestContextMenuOwner(element, e.OriginalSource)) return;
        if (ViewModel is not { } vm || element.DataContext is not ProxyProfile proxy)
        {
            e.Handled = true;
            return;
        }
        ContextMenu menu = element.ContextMenu ??= new ContextMenu();
        PopulateProxyActionsMenu(menu, vm, proxy);
    }

    private void OnToggleProxyGroupSelectionClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (GetGroupName(sender) is { } name) ViewModel?.ToggleGroupSelection(name);
    }

    private void OnTestProxyGroupClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (ViewModel is not { } vm || GetGroupName(sender) is not { } name) return;
        if (vm.TestGroupProxiesCommand.CanExecute(name)) vm.TestGroupProxiesCommand.Execute(name);
    }

    private void OnRenameProxyGroupClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (ViewModel is not { } vm || GetGroupName(sender) is not { } name || name == ProxyProfile.UngroupedDisplayName) return;

        var dialog = new ProxyGroupInputDialog(
            AppLocalization.T("重命名分组", "Rename Group"),
            AppLocalization.T("请输入新的分组名称", "Enter new group name"),
            name,
            vm.GetExistingProxyGroupNames())
        {
            Owner = OwnerWindow
        };
        if (dialog.ShowDialog() == true) vm.RenameProxyGroup(name, dialog.GroupName);
    }

    private void OnUngroupProxyGroupClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (GetGroupName(sender) is { } name && name != ProxyProfile.UngroupedDisplayName)
        {
            ViewModel?.UngroupProxyGroup(name);
        }
    }

    private void OnAddProxyClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        var dlg = new ProxyEditDialog(null, xrayAvailable: vm.IsXrayCoreAvailable,
            existingGroups: vm.GetExistingProxyGroupNames(),
            availableProxies: vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateProxy(dlg.ResultProxy);
        }
    }

    private void OnBatchImportProxiesClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        var dlg = new ProxyBatchImportDialog(vm.Proxies, vm.IsXrayCoreAvailable, vm.GetExistingProxyGroupNames())
        {
            Owner = OwnerWindow
        };
        if (dlg.ShowDialog() == true && dlg.ImportedProxies.Count > 0)
        {
            var (added, _) = vm.ImportProxies(dlg.ImportedProxies, dlg.SkipDuplicates);
            if (added > 0 && (dlg.AutoGroupImported || dlg.TargetGroupName.Length > 0))
            {
                vm.IsProxiesGroupedView = true;
            }
        }
    }

    private void OnExportProxiesClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        Window? ownerWin = OwnerWindow;
        if (vm.Proxies.Count == 0)
        {
            vm.StatusMessage = AppLocalization.T("暂无可导出的代理节点", "No proxy nodes available to export");
            string emptyMsg = AppLocalization.T(
                "当前暂无可导出的代理节点，请先添加或批量导入代理节点。",
                "No proxy nodes available to export. Add or batch-import nodes first.");
            string exportTitle = AppLocalization.T("导出代理节点", "Export Proxy Nodes");
            if (ownerWin is not null)
            {
                System.Windows.MessageBox.Show(
                    ownerWin,
                    emptyMsg,
                    exportTitle,
                    System.Windows.MessageBoxButton.OK,
                    System.Windows.MessageBoxImage.Information);
            }
            else
            {
                System.Windows.MessageBox.Show(
                    emptyMsg,
                    exportTitle,
                    System.Windows.MessageBoxButton.OK,
                    System.Windows.MessageBoxImage.Information);
            }
            return;
        }

        var allProxies = vm.Proxies.ToList();
        var filteredProxies = vm.FilteredProxies.Cast<ProxyProfile>().ToList();
        bool isFiltered = vm.HasActiveProxyFilter;
        var preselectedIds = vm.GetSelectedProxyIds();

        var dlg = new ProxyBatchExportDialog(allProxies, filteredProxies, isFiltered, preselectedIds, vm.EncryptCredentialsWithDpapi) { Owner = ownerWin };
        dlg.ShowDialog();
        if (!string.IsNullOrWhiteSpace(dlg.LastStatusMessage))
        {
            vm.StatusMessage = dlg.LastStatusMessage;
        }
    }

    private void OnDeleteSelectedProxiesClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        List<ProxyProfile> selected = vm.GetSelectedProxies();
        if (selected.Count == 0) return;

        var selectedIds = selected.Select(p => p.Id).ToHashSet();
        int affectedApps = vm.Apps.Count(a => a.ProxyProfileId.HasValue && selectedIds.Contains(a.ProxyProfileId.Value));
        int affectedAccounts = vm.Apps.Sum(a =>
            a.BrowserAccounts.Count(acc => acc.ProxyProfileId.HasValue && selectedIds.Contains(acc.ProxyProfileId.Value)));

        string prompt = (affectedApps > 0 || affectedAccounts > 0)
            ? AppLocalization.T(
                $"确定要删除选中的 {selected.Count} 个代理节点吗？\n\n其中有 {affectedApps} 个应用和 {affectedAccounts} 个浏览器账户正在绑定这些节点，删除后将自动切换为 Direct（直连）。",
                $"Delete {selected.Count} selected proxy node(s)?\n\n{affectedApps} app(s) and {affectedAccounts} browser account(s) currently use them and will fall back to Direct.")
            : AppLocalization.T(
                $"确定要删除选中的 {selected.Count} 个代理节点吗？此操作无法撤销。",
                $"Delete {selected.Count} selected proxy node(s)? This cannot be undone.");

        string deleteTitle = AppLocalization.T("批量删除代理节点", "Delete Proxy Nodes");
        Window? ownerWin = OwnerWindow;
        System.Windows.MessageBoxResult confirm = ownerWin is not null
            ? System.Windows.MessageBox.Show(
                ownerWin,
                prompt,
                deleteTitle,
                System.Windows.MessageBoxButton.YesNo,
                System.Windows.MessageBoxImage.Question)
            : System.Windows.MessageBox.Show(
                prompt,
                deleteTitle,
                System.Windows.MessageBoxButton.YesNo,
                System.Windows.MessageBoxImage.Question);

        if (confirm == System.Windows.MessageBoxResult.Yes)
        {
            vm.DeleteSelectedProxies();
        }
    }

    private void CloneProxy(MainViewModel vm, ProxyProfile proxy)
    {
        int sourceIndex = vm.Proxies.IndexOf(proxy);
        ProxyProfile draft = vm.CreateClonedProxyDraft(proxy);
        var dlg = new ProxyEditDialog(draft, isCloneMode: true, xrayAvailable: vm.IsXrayCoreAvailable,
            existingGroups: vm.GetExistingProxyGroupNames(),
            availableProxies: vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateProxy(dlg.ResultProxy, insertAfterIndex: sourceIndex >= 0 ? sourceIndex : null);
        }
    }

    private void OnCopyProxyExitIpClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        ViewModel?.CopyProxyExitIp(proxy);
    }

    private void OnManageStrategyGroupsClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        var dlg = new StrategyGroupsDialog(vm);
        if (OwnerWindow is { } owner) dlg.Owner = owner;
        dlg.ShowDialog();
    }

    private void OnManageSubscriptionsClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm) return;
        new ProxySubscriptionsDialog(vm) { Owner = OwnerWindow }.ShowDialog();
    }

    private void EditProxy(MainViewModel vm, ProxyProfile proxy)
    {
        var dlg = new ProxyEditDialog(proxy, xrayAvailable: vm.IsXrayCoreAvailable,
            existingGroups: vm.GetExistingProxyGroupNames(),
            availableProxies: vm.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateProxy(dlg.ResultProxy);
        }
    }
}
