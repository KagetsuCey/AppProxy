using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Wpf.Ui.Controls;
using Xunit;
using Button = Wpf.Ui.Controls.Button;
using TextBlock = System.Windows.Controls.TextBlock;

namespace AppProxy.Tests;

public class PageViewsCleanupTests
{
    [Fact]
    public Task MonitorPage_ShowsOnlyTheClearButtonForTheActiveTab() =>
        RenderPage(() => new MonitorPageView(), (vm, view, window) =>
        {
            var clearConnections = FindButton(view, "清空连接");
            var clearEvents = FindButton(view, "清空事件");
            foreach (int index in new[] { 0, 1, 0 })
            {
                vm.SelectedMonitorTabIndex = index;
                UpdateLayout(window);
                Assert.Equal(index == 0 ? Visibility.Visible : Visibility.Collapsed, clearConnections.Visibility);
                Assert.Equal(index == 1 ? Visibility.Visible : Visibility.Collapsed, clearEvents.Visibility);
            }
        });

    [Fact]
    public Task SettingsPage_KeepsDownloadProxySelectorAndRemovesInfoBar() =>
        RenderPage(() => new SettingsPageView(), (_, view, _) =>
        {
            var selector = Assert.IsType<ComboBox>(view.FindName("XrayDownloadProxySelector"));
            Assert.Contains(selector, Descendants(view).OfType<ComboBox>());
            Assert.Empty(Descendants(view).OfType<InfoBar>());
        });

    [Fact]
    public Task AppsPage_RendersBothModesAndTogglesOverviewWithoutProxyPill() =>
        RenderPage(() => new AppsPageView(), (vm, view, window) =>
        {
            vm.Apps.Add(new AppProfile { Name = "Cleanup test app", ExePath = "cleanup-test.exe" });
            var list = Assert.IsType<ItemsControl>(view.FindName("AppsListControl"));
            foreach (string mode in new[] { "Card", "Compact" })
            {
                vm.SetAppsViewModeCommand.Execute(mode);
                UpdateLayout(window);
                Assert.Same(view.Resources[$"{mode}AppItemTemplate"], list.ItemTemplate);
                Assert.Contains(Descendants(list).OfType<TextBlock>(), text => text.Text == "Cleanup test app");
                Assert.DoesNotContain(Descendants(list).OfType<FrameworkElement>(),
                    element => element.Name == "CompactProxyPill");
            }

            Assert.Contains(Descendants(list).OfType<ComboBox>(),
                selector => selector.Name == "CompactProxySelector" && selector.IsVisible);
            var overviewLabel = Assert.Single(Descendants(view).OfType<TextBlock>(), text => text.Text == "已配置应用");
            Assert.True(vm.ShowAppsOverviewStrip);
            Assert.True(overviewLabel.IsVisible);
            vm.ToggleAppsOverviewCommand.Execute(null);
            UpdateLayout(window);
            Assert.False(vm.ShowAppsOverviewStrip);
            Assert.False(overviewLabel.IsVisible);
            vm.ToggleAppsOverviewCommand.Execute(null);
            UpdateLayout(window);
            Assert.True(vm.ShowAppsOverviewStrip);
            Assert.True(overviewLabel.IsVisible);
        });

    [Theory]
    [InlineData(700d)]
    [InlineData(960d)]
    public Task AppsPage_FilterToolbarFits(double width) =>
        RenderPage(() => new AppsPageView(), (vm, view, window) =>
        {
            window.Width = width;
            vm.AppBindingFilter = "Direct";
            vm.AppSortMode = "Type";
            AssertFilterToolbarFits(view, window, "直连 (Direct)", "全部架构", "浏览器优先");
        });

    [Theory]
    [InlineData(700d)]
    [InlineData(960d)]
    public Task ProxiesPage_FilterToolbarFits(double width) =>
        RenderPage(() => new ProxiesPageView(), (vm, view, window) =>
        {
            window.Width = width;
            vm.Proxies.Add(new ProxyProfile
            {
                Name = "Cleanup test proxy", Host = "node.example.com", Port = 1080, GroupName = "香港 (HK)"
            });
            vm.ProxySearchText = "Cleanup";
            vm.ProxySortMode = "Latency";
            AssertFilterToolbarFits(view, window, "全部分组", "全部协议", "延迟优先");

            vm.ProxyGroupFilter = "group:香港 (HK)";
            AssertFilterToolbarFits(view, window, "香港 (HK) (1)", "全部协议", "延迟优先");
        });

    [Theory]
    [InlineData(700d)]
    [InlineData(960d)]
    public Task ProxiesPage_SwitchesExportButtonsWithoutOverlap(double width) =>
        RenderPage(() => new ProxiesPageView(), (vm, view, window) =>
        {
            window.Width = width;
            var proxy = new ProxyProfile { Name = "Cleanup test proxy", Host = "node.example.com", Port = 1080 };
            vm.Proxies.Add(proxy);
            UpdateLayout(window);

            var toolbar = Assert.IsType<Border>(view.FindName("ProxyToolbarBorder"));
            var selectionBar = Assert.IsType<Border>(view.FindName("ProxySelectionBar"));
            var export = FindButton(toolbar, "导出");
            var exportSelected = FindButton(selectionBar, "导出选中");
            var actions = Assert.IsType<WrapPanel>(export.Parent);
            var divider = Assert.IsType<Border>(actions.Children[actions.Children.IndexOf(export) - 1]);

            foreach (bool selected in new[] { false, true, false })
            {
                proxy.IsSelected = selected;
                UpdateLayout(window);
                Assert.Equal(selected, vm.HasSelectedProxies);
                Assert.Equal(selected ? Visibility.Collapsed : Visibility.Visible, export.Visibility);
                Assert.Equal(export.Visibility, divider.Visibility);
                Assert.Equal(ControlAppearance.Secondary, export.Appearance);
                Assert.Equal(selected, exportSelected.IsVisible);
                Assert.Equal(ControlAppearance.Primary, exportSelected.Appearance);

                var buttons = Descendants(toolbar).Concat(Descendants(selectionBar))
                    .OfType<Button>().Where(button => button.IsVisible).ToArray();
                for (int i = 0; i < buttons.Length; i++)
                {
                    Rect first = Bounds(buttons[i], view);
                    for (int j = i + 1; j < buttons.Length; j++)
                    {
                        Rect overlap = Rect.Intersect(first, Bounds(buttons[j], view));
                        Assert.True(overlap.IsEmpty || overlap.Width <= 0.5 || overlap.Height <= 0.5,
                            $"'{buttons[i].Content}' overlaps '{buttons[j].Content}' at {width} DIPs.");
                    }
                }
            }
        });

    private static void AssertFilterToolbarFits(FrameworkElement view, Window window, params string[] labels)
    {
        UpdateLayout(window);
        var reset = FindButton(view, "重置");
        Assert.True(reset.IsVisible);
        var toolbar = Assert.IsType<Grid>(reset.Parent);
        var search = Assert.Single(toolbar.Children.OfType<System.Windows.Controls.TextBox>());
        Assert.True(search.IsVisible && search.ActualWidth >= 150,
            $"Search width is {search.ActualWidth} DIPs at {window.Width} DIPs.");

        var selectors = toolbar.Children.OfType<ComboBox>().OrderBy(Grid.GetColumn).ToArray();
        Assert.Equal(labels.Length, selectors.Length);
        for (int i = 0; i < selectors.Length; i++)
        {
            var selector = selectors[i];
            Assert.True(selector.IsVisible);
            var label = Assert.Single(Descendants(selector).OfType<TextBlock>(),
                text => text.IsVisible && text.Text == labels[i]);
            var presenter = Assert.Single(Descendants(selector).OfType<ContentPresenter>(),
                candidate => candidate.IsAncestorOf(label));

            var font = new Typeface(label.FontFamily, label.FontStyle, label.FontWeight, label.FontStretch);
            var fullText = new FormattedText(label.Text, label.Language.GetSpecificCulture(), label.FlowDirection,
                font, label.FontSize, label.Foreground, VisualTreeHelper.GetDpi(label).PixelsPerDip);
            Assert.True(presenter.ActualWidth >= presenter.DesiredSize.Width - 0.5 &&
                        label.ActualWidth >= fullText.Width - 0.5,
                $"'{label.Text}' clips at {window.Width} DIPs.");
        }

        double right = 0;
        foreach (FrameworkElement control in toolbar.Children.OfType<FrameworkElement>()
                     .Where(control => control.IsVisible).OrderBy(Grid.GetColumn))
        {
            Rect bounds = Bounds(control, toolbar);
            Assert.True(bounds.Left >= right - 0.5 && bounds.Right <= toolbar.ActualWidth + 0.5,
                $"Toolbar control in column {Grid.GetColumn(control)} overlaps or overflows at {window.Width} DIPs.");
            right = bounds.Right;
        }
    }

    private static Task RenderPage<T>(Func<T> createView, Action<MainViewModel, T, Window> verify)
        where T : System.Windows.Controls.UserControl =>
        WpfTestHost.RunAsync(() =>
        {
            DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyPageViewsCleanupTests_");
            try
            {
                var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
                service.Save(new AppConfig());
                using var vm = new MainViewModel(service);
                TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
                SourceLevels previousLevel = bindingTrace.Switch.Level;
                using var output = new StringWriter();
                using var listener = new TextWriterTraceListener(output);
                bindingTrace.Switch.Level = SourceLevels.Error;
                bindingTrace.Listeners.Add(listener);
                try
                {
                    T view = createView();
                    var window = new Window
                    {
                        DataContext = vm, Content = view, Width = 960, Height = 800,
                        ShowActivated = false, ShowInTaskbar = false, Opacity = 0
                    };
                    try
                    {
                        window.Show();
                        UpdateLayout(window);
                        verify(vm, view, window);
                    }
                    finally
                    {
                        window.Close();
                    }

                    listener.Flush();
                    Assert.Empty(output.ToString());
                }
                finally
                {
                    bindingTrace.Listeners.Remove(listener);
                    bindingTrace.Switch.Level = previousLevel;
                }
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        });

    private static void UpdateLayout(Window window)
    {
        window.UpdateLayout();
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
        window.UpdateLayout();
    }

    private static Button FindButton(DependencyObject root, string label) =>
        Assert.Single(Descendants(root).OfType<Button>(), button => Equals(button.Content, label));

    private static Rect Bounds(FrameworkElement element, FrameworkElement ancestor) =>
        element.TransformToAncestor(ancestor).TransformBounds(new Rect(element.RenderSize));

    private static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (DependencyObject descendant in Descendants(child))
                yield return descendant;
        }
    }
}
