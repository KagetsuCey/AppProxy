using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using SymbolIcon = Wpf.Ui.Controls.SymbolIcon;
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
        AddMenuAction(menu, "仅对未分组节点智能分组", SymbolRegular.Wand24,
            () => vm.AutoGroupProxies(ProxyAutoGroupStrategy.Smart, onlyUngrouped: true));
        AddStrategy(ProxyAutoGroupStrategy.Region, SymbolRegular.Globe24);
        AddStrategy(ProxyAutoGroupStrategy.Protocol, SymbolRegular.List20);
        AddStrategy(ProxyAutoGroupStrategy.Domain, SymbolRegular.Link24);
        AddStrategy(ProxyAutoGroupStrategy.Latency, SymbolRegular.ArrowSync24);
        AddStrategy(ProxyAutoGroupStrategy.Udp, SymbolRegular.Pulse24);
        menu.Items.Add(new Separator());
        AddMenuCommand(menu, "展开全部分组", SymbolRegular.ChevronDown20, vm.ExpandAllProxyGroupsCommand, vm.IsProxiesGroupedView);
        AddMenuCommand(menu, "折叠全部分组", SymbolRegular.ChevronRight16, vm.CollapseAllProxyGroupsCommand, vm.IsProxiesGroupedView);
        AddMenuAction(menu, "清除全部分组", SymbolRegular.Broom24, () => vm.ClearAllProxyGroups());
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

        AddMenuAction(menu, "新建分组...", SymbolRegular.Add24, () =>
        {
            var dialog = new ProxyGroupInputDialog("新建分组", "请输入分组名称", existingGroups: groups) { Owner = OwnerWindow };
            if (dialog.ShowDialog() == true) vm.AssignGroupToProxies(selected, dialog.GroupName);
        });
        AddMenuAction(menu, "智能自动分组选中节点", SymbolRegular.Wand24,
            () => vm.AutoGroupProxies(ProxyAutoGroupStrategy.Smart, targetProxies: selected));
        AddMenuAction(menu, "移出分组（未分组）", SymbolRegular.Dismiss24,
            () => vm.AssignGroupToProxies(selected, null));
        OpenGroupMenu(button, menu);
    }

    private static MenuItem CreateGroupMenuItem(object header, SymbolRegular icon) =>
        new() { Header = header, Icon = new SymbolIcon { Symbol = icon } };

    private static void AddMenuAction(ContextMenu menu, object header, SymbolRegular icon, Action action)
    {
        var item = CreateGroupMenuItem(header, icon);
        item.Click += (_, _) => action();
        menu.Items.Add(item);
    }

    private static void AddMenuCommand(ContextMenu menu, string header, SymbolRegular icon, ICommand command, bool enabled)
    {
        var item = CreateGroupMenuItem(header, icon);
        item.Command = command;
        item.IsEnabled = enabled;
        menu.Items.Add(item);
    }

    private static void OpenGroupMenu(FrameworkElement button, ContextMenu menu)
    {
        button.ContextMenu = menu;
        menu.PlacementTarget = button;
        menu.Placement = PlacementMode.Bottom;
        menu.IsOpen = true;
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

        var dialog = new ProxyGroupInputDialog("重命名分组", "请输入新的分组名称", name, vm.GetExistingProxyGroupNames())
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
            existingGroups: vm.GetExistingProxyGroupNames()) { Owner = OwnerWindow };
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
            vm.StatusMessage = "暂无可导出的代理节点";
            if (ownerWin is not null)
            {
                System.Windows.MessageBox.Show(
                    ownerWin,
                    "当前暂无可导出的代理节点，请先添加或批量导入代理节点。",
                    "导出代理节点",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            else
            {
                System.Windows.MessageBox.Show(
                    "当前暂无可导出的代理节点，请先添加或批量导入代理节点。",
                    "导出代理节点",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            return;
        }

        var allProxies = vm.Proxies.ToList();
        var filteredProxies = vm.FilteredProxies.Cast<ProxyProfile>().ToList();
        bool isFiltered = vm.HasActiveProxyFilter;
        var preselectedIds = vm.GetSelectedProxyIds();

        var dlg = new ProxyBatchExportDialog(allProxies, filteredProxies, isFiltered, preselectedIds) { Owner = ownerWin };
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
            ? $"确定要删除选中的 {selected.Count} 个代理节点吗？\n\n其中有 {affectedApps} 个应用和 {affectedAccounts} 个浏览器账户正在绑定这些节点，删除后将自动切换为 Direct（直连）。"
            : $"确定要删除选中的 {selected.Count} 个代理节点吗？此操作无法撤销。";

        Window? ownerWin = OwnerWindow;
        MessageBoxResult confirm = ownerWin is not null
            ? System.Windows.MessageBox.Show(
                ownerWin,
                prompt,
                "批量删除代理节点",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question)
            : System.Windows.MessageBox.Show(
                prompt,
                "批量删除代理节点",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

        if (confirm == MessageBoxResult.Yes)
        {
            vm.DeleteSelectedProxies();
        }
    }

    private void OnCloneProxyClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || (sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        int sourceIndex = vm.Proxies.IndexOf(proxy);
        ProxyProfile draft = vm.CreateClonedProxyDraft(proxy);
        var dlg = new ProxyEditDialog(draft, isCloneMode: true, xrayAvailable: vm.IsXrayCoreAvailable,
            existingGroups: vm.GetExistingProxyGroupNames()) { Owner = OwnerWindow };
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

    private void OnEditProxyClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not { } vm || (sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        var dlg = new ProxyEditDialog(proxy, xrayAvailable: vm.IsXrayCoreAvailable,
            existingGroups: vm.GetExistingProxyGroupNames()) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            vm.AddOrUpdateProxy(dlg.ResultProxy);
        }
    }
}
