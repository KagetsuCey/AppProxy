using System.IO;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.UI.Views.Pages;

public partial class AppsPageView : UserControl
{
    public AppsPageView()
    {
        InitializeComponent();
    }

    private Window? OwnerWindow => Window.GetWindow(this);

    private static AppProfile? FindOwnerApp(BrowserAccountProfile account) =>
        App.ViewModel.Apps.FirstOrDefault(a => a.BrowserAccounts.Contains(account));

    private void OnAddAppClick(object sender, RoutedEventArgs e)
    {
        var dlg = new AppEditDialog(null, App.ViewModel.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateApp(dlg.ResultApp);
        }
    }

    private void OnEditAppClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not AppProfile app) return;
        var dlg = new AppEditDialog(app, App.ViewModel.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateApp(dlg.ResultApp);
        }
    }

    private void OnQuickProxyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || App.ViewModel.IsRefreshingProxyChoices) return;
        if (sender is not ComboBox combo || !combo.IsLoaded) return;
        if (e.RemovedItems.Count == 0 && !combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin) return;
        if (combo.DataContext is AppProfile app)
        {
            App.ViewModel.SyncAppBoundProxyName(app);
            App.ViewModel.SaveConfiguration();
        }
    }

    private void OnAddBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not AppProfile app) return;
        var dlg = new BrowserAccountEditDialog(app, null, App.ViewModel.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateBrowserAccount(app, dlg.ResultAccount);
        }
    }

    private void OnEditBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        var dlg = new BrowserAccountEditDialog(owner, account, App.ViewModel.Proxies) { Owner = OwnerWindow };
        if (dlg.ShowDialog() == true)
        {
            App.ViewModel.AddOrUpdateBrowserAccount(owner, dlg.ResultAccount);
        }
    }

    private void OnDeleteBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        Window? ownerWin = OwnerWindow;
        MessageBoxResult confirm = ownerWin is not null
            ? System.Windows.MessageBox.Show(
                ownerWin,
                $"确定要移除「{owner.Name}」下的浏览器账户「{account.Name}」吗？",
                "删除浏览器账户",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question)
            : System.Windows.MessageBox.Show(
                $"确定要移除「{owner.Name}」下的浏览器账户「{account.Name}」吗？",
                "删除浏览器账户",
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
            MessageBoxResult purgeConfirm = ownerWin is not null
                ? System.Windows.MessageBox.Show(
                    ownerWin,
                    $"是否同时删除该账户保存在磁盘上的独立数据目录（包含缓存、Cookie 与登录状态）？\n\n{profileDir}",
                    "清理账户数据目录",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No)
                : System.Windows.MessageBox.Show(
                    $"是否同时删除该账户保存在磁盘上的独立数据目录（包含缓存、Cookie 与登录状态）？\n\n{profileDir}",
                    "清理账户数据目录",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No);
            deleteProfileData = purgeConfirm == MessageBoxResult.Yes;
        }

        App.ViewModel.DeleteBrowserAccount(owner, account, deleteProfileData);
    }

    private async void OnLaunchBrowserAccountClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        await App.ViewModel.LaunchBrowserAccountAsync(owner, account);
    }

    private void OnCreateBrowserAccountShortcutClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        App.ViewModel.CreateBrowserAccountDesktopShortcut(owner, account);
    }

    private void OnOpenBrowserAccountDirClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        App.ViewModel.OpenBrowserAccountProfileDir(owner, account);
    }

    private void OnBrowserAccountProxyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || App.ViewModel.IsRefreshingProxyChoices) return;
        if (sender is not ComboBox combo || !combo.IsLoaded) return;
        if (e.RemovedItems.Count == 0 && !combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin) return;
        if (combo.DataContext is not BrowserAccountProfile account) return;
        AppProfile? owner = FindOwnerApp(account);
        if (owner is null) return;

        App.ViewModel.OnBrowserAccountProxySelectionChanged(owner, account);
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
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files)
        {
            foreach (string file in files)
            {
                App.ViewModel.AddQuickAppFromPath(file);
            }
        }
    }
}
