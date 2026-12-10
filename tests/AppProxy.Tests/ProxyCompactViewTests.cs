using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class ProxyCompactViewTests
{
    [Fact]
    public void TooltipFormatsDetailsAndNotifiesForEachDependency()
    {
        var proxy = new ProxyProfile { Name = "Node" };
        AssertLines("Node (SOCKS5)", "127.0.0.1:1080", "延迟: Untested");

        int notifications = 0;
        proxy.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(ProxyProfile.CompactDetailsTooltip)) notifications++;
        };

        Changes(() => proxy.Name = "Edge");
        Changes(() => proxy.GroupName = "  Asia  ");
        Changes(() => proxy.Host = "edge.example");
        Changes(() => proxy.Port = 443);
        Changes(() => proxy.Username = "user");
        AssertLines("Edge (SOCKS5) · 分组: Asia", "edge.example:443 · 认证", "延迟: Untested");

        Changes(() => proxy.Protocol = ProxyProtocol.Vless);
        Changes(() => proxy.Vless = new VlessSettings { Security = "tls", Network = "ws", Path = "/edge" });
        Changes(() => proxy.LastTestStatus = "Timed out");
        Changes(() => proxy.LastLatencyMs = 48);
        Changes(() => proxy.IsTesting = true);
        Changes(() => proxy.IsTesting = false);
        Changes(() => proxy.ExitDetectError = "Failed");
        Changes(() => proxy.IsDetectingExitIp = true);
        Changes(() => proxy.IsDetectingExitIp = false);
        Changes(() => proxy.ExitIp = "203.0.113.7");
        Changes(() => proxy.ExitCountryCode = "JP");
        Changes(() => proxy.ExitLocation = "Tokyo");
        Changes(() => proxy.ExitIsp = "Example ISP");
        Changes(() => proxy.IsTestingUdp = true);
        Changes(() => proxy.UdpTestState = "Ok");
        Changes(() => proxy.UdpBadgeText = "UDP 可用");
        Changes(() => proxy.IsTestingUdp = false);
        AssertLines("Edge (VLESS TLS) · 分组: Asia", "edge.example:443 · WS · /edge", "延迟: 48 ms",
            "出口: JP · Tokyo · 203.0.113.7 · Example ISP", "UDP: UDP 可用");

        Changes(() => proxy.IsExitIpCopied = true);
        Assert.Contains("出口: ✓ 已复制 203.0.113.7 · Example ISP", proxy.CompactDetailsTooltip);
        Assert.DoesNotContain(nameof(ProxyProfile.CompactDetailsTooltip), JsonSerializer.Serialize(proxy));

        void AssertLines(params string[] lines) =>
            Assert.Equal(string.Join(Environment.NewLine, lines), proxy.CompactDetailsTooltip);

        void Changes(Action change)
        {
            int before = notifications;
            change();
            Assert.Equal(before + 1, notifications);
        }
    }

    [Fact]
    public void ConfigurationRoundTripsCompactAndDefaultsLegacyJsonToCard() => WithConfig(service =>
    {
        service.Save(new AppConfig { ProxiesViewMode = "Compact" });
        Assert.Equal("Compact", service.Load().ProxiesViewMode);
        File.WriteAllText(service.ConfigPath, "{}");
        Assert.Equal("Card", service.Load().ProxiesViewMode);
    });

    [Fact]
    public Task CommandUpdatesAndPersistsNormalizedMode() => WpfTestHost.RunAsync(() => WithConfig(service =>
    {
        service.Save(new AppConfig { ProxiesViewMode = "cOmPaCt" });
        using var vm = new MainViewModel(service);
        AssertMode("Compact");

        SetMode("invalid", "Card");
        SetMode("compact", "Compact");
        SetMode(null, "Card");

        void SetMode(string? parameter, string expected)
        {
            vm.SetProxiesViewModeCommand.Execute(parameter);
            AssertMode(expected);
            Assert.Equal(expected, service.Load().ProxiesViewMode);
        }

        void AssertMode(string expected)
        {
            Assert.Equal(expected, vm.ProxyViewMode);
            Assert.Equal(expected == "Compact", vm.IsCompactProxiesView);
            Assert.Equal(expected == "Card", vm.IsCardProxiesView);
        }
    }));

    [Theory]
    [InlineData(false, 700d)]
    [InlineData(false, 960d)]
    [InlineData(true, 700d)]
    [InlineData(true, 960d)]
    public Task PageSwitchesTemplatesWithSmallerRowsAndCleanLayout(bool grouped, double width) =>
        WpfTestHost.RunAsync(() => WithConfig(service =>
        {
            var proxy = new ProxyProfile
            {
                Name = "Sample node", GroupName = "Asia", Host = "proxy.example",
                ExitIp = "203.0.113.7", ExitLocation = "Tokyo"
            };
            service.Save(new AppConfig());
            using var vm = new MainViewModel(service);
            vm.Proxies.Add(proxy);
            vm.IsProxiesGroupedView = grouped;
            proxy.IsSelected = true;
            proxy.UdpTestState = "Ok";
            proxy.UdpBadgeText = "UDP 可用";

            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);
            try
            {
                var view = new ProxiesPageView { Width = width };
                var window = new Window
                {
                    DataContext = vm, Content = view, SizeToContent = SizeToContent.Width, Height = 800,
                    ShowActivated = false, ShowInTaskbar = false, Opacity = 0
                };
                try
                {
                    window.Show();
                    var toolbar = Assert.IsType<Border>(view.FindName("ProxyToolbarBorder"));
                    var selection = Assert.IsType<Border>(view.FindName("ProxySelectionBar"));
                    var list = Assert.IsType<ItemsControl>(view.FindName("ProxiesListControl"));
                    Assert.Equal(grouped, list.Items.Groups is { Count: > 0 });

                    ContentControl? realizedRowHost = null;
                    double cardHeight = LayoutAndGetRowHeight("CardProxyItemTemplate");
                    vm.SetProxiesViewModeCommand.Execute("Compact");
                    double compactHeight = LayoutAndGetRowHeight("CompactProxyItemTemplate");
                    Assert.True(compactHeight < cardHeight, $"Compact row height {compactHeight} must be below {cardHeight}.");

                    vm.SetProxiesViewModeCommand.Execute("Card");
                    Assert.Equal(cardHeight, LayoutAndGetRowHeight("CardProxyItemTemplate"));

                    double LayoutAndGetRowHeight(string templateKey)
                    {
                        window.UpdateLayout();
                        Assert.Equal(width, view.ActualWidth);
                        AssertNoOverlap(toolbar);
                        AssertNoOverlap(selection);
                        var rowHost = Assert.Single(VisualDescendants(list).OfType<ContentControl>(),
                            element => ReferenceEquals(element.Content, proxy));
                        realizedRowHost ??= rowHost;
                        Assert.Same(realizedRowHost, rowHost);
                        Assert.Same(view.Resources[templateKey], rowHost.ContentTemplate);
                        var presenter = Assert.Single(VisualDescendants(rowHost).OfType<ContentPresenter>(),
                            element => ReferenceEquals(element.Content, proxy) && element.ContentTemplate == rowHost.ContentTemplate);
                        var row = Assert.IsType<Border>(VisualTreeHelper.GetChild(presenter, 0));
                        Assert.True(row.ActualHeight > 0);
                        return row.ActualHeight;
                    }
                }
                finally
                {
                    window.Close();
                }

                listener.Flush();
                Assert.Empty(traceOutput.ToString());
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
            }
        }));

    private static void AssertNoOverlap(FrameworkElement bar)
    {
        Assert.True(bar.IsVisible);
        var buttons = VisualDescendants(bar).OfType<ButtonBase>().Where(button => button.IsVisible).ToArray();
        Assert.NotEmpty(buttons);
        Rect Bounds(ButtonBase button) =>
            button.TransformToAncestor(bar).TransformBounds(new Rect(button.RenderSize));

        for (int i = 0; i < buttons.Length; i++)
        {
            for (int j = i + 1; j < buttons.Length; j++)
            {
                Rect overlap = Rect.Intersect(Bounds(buttons[i]), Bounds(buttons[j]));
                Assert.True(overlap.IsEmpty || overlap.Width <= 0.01 || overlap.Height <= 0.01,
                    $"'{buttons[i].Content}' overlaps '{buttons[j].Content}' in {bar.Name}.");
            }
        }
    }

    private static IEnumerable<DependencyObject> VisualDescendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (DependencyObject descendant in VisualDescendants(child)) yield return descendant;
        }
    }

    private static void WithConfig(Action<ConfigService> action)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyCompactTests_");
        try
        {
            action(new ConfigService(Path.Combine(directory.FullName, "config.json")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
