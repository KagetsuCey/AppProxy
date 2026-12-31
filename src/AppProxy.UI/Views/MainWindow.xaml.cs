using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class MainWindow : FluentWindow
{
    private SystemTrayService? _trayService;
    private bool _allowExit;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = App.ViewModel;
        RestoreWindowBounds();
        Loaded += OnMainWindowLoaded;
        Closing += OnMainWindowClosing;
        PreviewKeyDown += OnMainWindowPreviewKeyDown;
        if (App.ViewModel is not null)
        {
            App.ViewModel.ExitApplicationRequested += ExitApplication;
        }
    }

    private void OnMainWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (Application.Current is not App)
        {
            return;
        }
        EnsureTrayInitialized();
    }

    public void StartMinimizedToTray()
    {
        EnsureTrayInitialized();
        ShowInTaskbar = false;
        Hide();
    }

    private void EnsureTrayInitialized()
    {
        if (_trayService is not null)
        {
            return;
        }

        try
        {
            _trayService = new SystemTrayService
            {
                BuildContextMenu = () => BuildTrayContextMenu(App.ViewModel, BringToForeground, ExitApplication)
            };
            _trayService.RestoreRequested += () => Dispatcher.BeginInvoke(BringToForeground);
            _trayService.ExitRequested += () => Dispatcher.BeginInvoke(ExitApplication);
            _trayService.ShowIcon(BuildTrayTooltip(App.ViewModel));
            App.ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        }
        catch
        {
            _trayService?.Dispose();
            _trayService = null;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.ActiveBridgesCount) or
            nameof(MainViewModel.ActiveConnectionsCount) or
            nameof(MainViewModel.AppLanguage))
        {
            _trayService?.UpdateTooltip(BuildTrayTooltip(App.ViewModel));
        }
    }

    private static string BuildTrayTooltip(MainViewModel vm) =>
        AppLocalization.T(
            $"AppProxy · 活跃桥接 {vm.ActiveBridgesCount} · 活跃连接 {vm.ActiveConnectionsCount}",
            $"AppProxy · {vm.ActiveBridgesCount} bridges · {vm.ActiveConnectionsCount} conns");

    public void BringToForeground()
    {
        if (!IsVisible)
        {
            Show();
        }
        ShowInTaskbar = true;
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public void ExitApplication()
    {
        _allowExit = true;
        if (App.ViewModel is not null)
        {
            App.ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            App.ViewModel.ExitApplicationRequested -= ExitApplication;
        }
        _trayService?.Dispose();
        _trayService = null;
        Close();
        Application.Current?.Shutdown();
    }

    internal static ContextMenu BuildTrayContextMenu(
        MainViewModel vm,
        Action? onRestore = null,
        Action? onExit = null)
    {
        var menu = new ContextMenu();

        var summaryItem = new System.Windows.Controls.MenuItem
        {
            Header = BuildTrayTooltip(vm),
            IsEnabled = false
        };
        menu.Items.Add(summaryItem);

        var showItem = new System.Windows.Controls.MenuItem
        {
            Header = AppLocalization.T("显示主窗口", "Show Main Window"),
            FontWeight = FontWeights.SemiBold
        };
        showItem.Click += (_, _) => onRestore?.Invoke();
        menu.Items.Add(showItem);

        menu.Items.Add(new Separator());

        var quickLaunchRoot = new System.Windows.Controls.MenuItem
        {
            Header = AppLocalization.T("快速启动", "Quick Launch")
        };
        var apps = vm.Apps
            .OrderByDescending(a => a.IsPinned)
            .ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
            .Take(15)
            .ToList();

        if (apps.Count == 0)
        {
            quickLaunchRoot.Items.Add(new System.Windows.Controls.MenuItem
            {
                Header = AppLocalization.T("暂无已配置应用", "No configured apps"),
                IsEnabled = false
            });
        }
        else
        {
            foreach (AppProfile app in apps)
            {
                if (app.RequiresBrowserAccount)
                {
                    var browserItem = new System.Windows.Controls.MenuItem
                    {
                        Header = app.Name
                    };
                    if (app.BrowserAccounts.Count == 0)
                    {
                        browserItem.Items.Add(new System.Windows.Controls.MenuItem
                        {
                            Header = AppLocalization.T("未添加账户", "No accounts"),
                            IsEnabled = false
                        });
                    }
                    else
                    {
                        foreach (BrowserAccountProfile acc in app.BrowserAccounts)
                        {
                            string prefix = acc.IsRunning ? "● " : string.Empty;
                            var accItem = new System.Windows.Controls.MenuItem
                            {
                                Header = $"{prefix}{acc.Name}"
                            };
                            AppProfile capturedApp = app;
                            BrowserAccountProfile capturedAcc = acc;
                            accItem.Click += (_, _) => _ = vm.LaunchBrowserAccountAsync(capturedApp, capturedAcc);
                            browserItem.Items.Add(accItem);
                        }
                    }
                    quickLaunchRoot.Items.Add(browserItem);
                }
                else
                {
                    var appItem = new System.Windows.Controls.MenuItem
                    {
                        Header = app.Name
                    };
                    AppProfile capturedApp = app;
                    appItem.Click += (_, _) => vm.LaunchAppCommand.Execute(capturedApp);
                    quickLaunchRoot.Items.Add(appItem);
                }
            }
        }
        menu.Items.Add(quickLaunchRoot);

        menu.Items.Add(new Separator());

        var sharedProxyItem = new System.Windows.Controls.MenuItem
        {
            Header = vm.IsSharedProxyRunning
                ? AppLocalization.T($"共享代理运行中 (:{vm.SharedProxyPort}) · 点击停止", $"Shared Proxy Running (:{vm.SharedProxyPort}) · Stop")
                : AppLocalization.T("启动共享代理", "Start Shared Proxy")
        };
        sharedProxyItem.Click += (_, _) => vm.ToggleSharedProxyCommand.Execute(null);
        menu.Items.Add(sharedProxyItem);

        var exitItem = new System.Windows.Controls.MenuItem
        {
            Header = AppLocalization.T("退出 AppProxy", "Exit AppProxy")
        };
        exitItem.Click += (_, _) => onExit?.Invoke();
        menu.Items.Add(exitItem);

        return menu;
    }

    private void RestoreWindowBounds()
    {
        var saved = App.ViewModel.GetSavedWindowBounds();
        if (saved.Width is > 0 && saved.Height is > 0)
        {
            double virtualLeft = SystemParameters.VirtualScreenLeft;
            double virtualTop = SystemParameters.VirtualScreenTop;
            double virtualWidth = SystemParameters.VirtualScreenWidth;
            double virtualHeight = SystemParameters.VirtualScreenHeight;
            var (left, top, width, height) = ClampWindowBounds(
                saved.Left,
                saved.Top,
                saved.Width.Value,
                saved.Height.Value,
                MinWidth,
                MinHeight,
                virtualLeft,
                virtualTop,
                virtualWidth,
                virtualHeight);
            Width = width;
            Height = height;
            if (saved.Left.HasValue && saved.Top.HasValue)
            {
                WindowStartupLocation = WindowStartupLocation.Manual;
                Left = left;
                Top = top;
            }
        }

        if (saved.IsMaximized)
        {
            WindowState = WindowState.Maximized;
        }
    }

    internal static (double Left, double Top, double Width, double Height) ClampWindowBounds(
        double? savedLeft,
        double? savedTop,
        double savedWidth,
        double savedHeight,
        double minWidth,
        double minHeight,
        double virtualLeft,
        double virtualTop,
        double virtualWidth,
        double virtualHeight)
    {
        double width = Math.Clamp(savedWidth, minWidth, Math.Max(minWidth, virtualWidth));
        double height = Math.Clamp(savedHeight, minHeight, Math.Max(minHeight, virtualHeight));
        double maxLeft = virtualLeft + Math.Max(0, virtualWidth - width);
        double maxTop = virtualTop + Math.Max(0, virtualHeight - height);
        double left = savedLeft.HasValue
            ? Math.Clamp(savedLeft.Value, virtualLeft, maxLeft)
            : virtualLeft + Math.Max(0, (virtualWidth - width) / 2);
        double top = savedTop.HasValue
            ? Math.Clamp(savedTop.Value, virtualTop, maxTop)
            : virtualTop + Math.Max(0, (virtualHeight - height) / 2);
        return (left, top, width, height);
    }

    private void OnMainWindowClosing(object? sender, CancelEventArgs e)
    {
        Rect bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, Width, Height) : RestoreBounds;
        App.ViewModel.SaveWindowBounds(
            bounds.Width,
            bounds.Height,
            bounds.Left,
            bounds.Top,
            WindowState == WindowState.Maximized);

        if (!_allowExit && App.ViewModel.MinimizeToTrayOnClose && _trayService?.IsIconVisible == true)
        {
            e.Cancel = true;
            Hide();
            ShowInTaskbar = false;
            return;
        }

        if (App.ViewModel is not null)
        {
            App.ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            App.ViewModel.ExitApplicationRequested -= ExitApplication;
        }
        _trayService?.Dispose();
        _trayService = null;
        if (Application.Current is App)
        {
            Application.Current.Shutdown();
        }
    }

    private void OnMainWindowPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            switch (App.ViewModel.SelectedNavIndex)
            {
                case 0: AppsPage.FocusSearchBox(); e.Handled = true; break;
                case 1: ProxiesPage.FocusSearchBox(); e.Handled = true; break;
                case 2: MonitorPage.FocusSearchBox(); e.Handled = true; break;
            }
            return;
        }

        if (e.Key == Key.Escape && Keyboard.Modifiers == ModifierKeys.None)
        {
            switch (App.ViewModel.SelectedNavIndex)
            {
                case 0 when !string.IsNullOrEmpty(App.ViewModel.AppSearchText):
                    App.ViewModel.AppSearchText = string.Empty;
                    e.Handled = true;
                    break;
                case 1 when App.ViewModel.HasSelectedProxies:
                    App.ViewModel.ClearProxySelectionCommand.Execute(null);
                    e.Handled = true;
                    break;
                case 1 when !string.IsNullOrEmpty(App.ViewModel.ProxySearchText):
                    App.ViewModel.ProxySearchText = string.Empty;
                    e.Handled = true;
                    break;
                case 2 when !string.IsNullOrEmpty(App.ViewModel.ConnectionSearchText):
                    App.ViewModel.ConnectionSearchText = string.Empty;
                    e.Handled = true;
                    break;
            }
        }
    }
}
