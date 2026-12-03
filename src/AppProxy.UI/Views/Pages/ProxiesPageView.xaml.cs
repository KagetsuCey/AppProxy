using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;

namespace AppProxy.UI.Views.Pages;

public partial class ProxiesPageView : UserControl
{
    public ProxiesPageView()
    {
        InitializeComponent();
    }

    private Window? OwnerWindow => Window.GetWindow(this);

    private void OnAddProxyClick(object sender, RoutedEventArgs e)
    {
        var dlg = new ProxyEditDialog(null, xrayAvailable: App.ViewModel.IsXrayCoreAvailable) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateProxy(dlg.ResultProxy);
        }
    }

    private void OnBatchImportProxiesClick(object sender, RoutedEventArgs e)
    {
        var dlg = new ProxyBatchImportDialog(App.ViewModel.Proxies, App.ViewModel.IsXrayCoreAvailable) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true && dlg.ImportedProxies.Count > 0)
        {
            App.ViewModel.ImportProxies(dlg.ImportedProxies, dlg.SkipDuplicates);
        }
    }

    private void OnExportProxiesClick(object sender, RoutedEventArgs e)
    {
        Window? ownerWin = OwnerWindow;
        if (App.ViewModel.Proxies.Count == 0)
        {
            App.ViewModel.StatusMessage = "暂无可导出的代理节点";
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

        var allProxies = App.ViewModel.Proxies.ToList();
        var filteredProxies = App.ViewModel.FilteredProxies.Cast<ProxyProfile>().ToList();
        bool isFiltered = App.ViewModel.HasActiveProxyFilter;
        var preselectedIds = App.ViewModel.GetSelectedProxyIds();

        var dlg = new ProxyBatchExportDialog(allProxies, filteredProxies, isFiltered, preselectedIds) { Owner = ownerWin };
        dlg.ShowDialog();
        if (!string.IsNullOrWhiteSpace(dlg.LastStatusMessage))
        {
            App.ViewModel.StatusMessage = dlg.LastStatusMessage;
        }
    }

    private void OnDeleteSelectedProxiesClick(object sender, RoutedEventArgs e)
    {
        List<ProxyProfile> selected = App.ViewModel.GetSelectedProxies();
        if (selected.Count == 0) return;

        var selectedIds = selected.Select(p => p.Id).ToHashSet();
        int affectedApps = App.ViewModel.Apps.Count(a => a.ProxyProfileId.HasValue && selectedIds.Contains(a.ProxyProfileId.Value));
        int affectedAccounts = App.ViewModel.Apps.Sum(a =>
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
            App.ViewModel.DeleteSelectedProxies();
        }
    }

    private void OnCloneProxyClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        int sourceIndex = App.ViewModel.Proxies.IndexOf(proxy);
        ProxyProfile draft = App.ViewModel.CreateClonedProxyDraft(proxy);
        var dlg = new ProxyEditDialog(draft, isCloneMode: true, xrayAvailable: App.ViewModel.IsXrayCoreAvailable) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateProxy(dlg.ResultProxy, insertAfterIndex: sourceIndex >= 0 ? sourceIndex : null);
        }
    }

    private void OnCopyProxyExitIpClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        App.ViewModel.CopyProxyExitIp(proxy);
    }

    private void OnEditProxyClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyProfile proxy) return;
        var dlg = new ProxyEditDialog(proxy, xrayAvailable: App.ViewModel.IsXrayCoreAvailable) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateProxy(dlg.ResultProxy);
        }
    }
}
