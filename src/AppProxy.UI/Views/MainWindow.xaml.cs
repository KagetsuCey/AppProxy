using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class MainWindow : FluentWindow
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = App.ViewModel;
        RestoreWindowBounds();
        Closing += OnMainWindowClosing;
        PreviewKeyDown += OnMainWindowPreviewKeyDown;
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
