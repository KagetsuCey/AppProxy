using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class ProxyGroupingTests
{
    [Theory]
    [InlineData("JP-01", "127.0.0.1", "JP", "本地 / 内网")]
    [InlineData("Node", "::1", "", "本地 / 内网")]
    [InlineData("Node", "10.1.2.3", "", "本地 / 内网")]
    [InlineData("Node", "172.16.2.3", "", "本地 / 内网")]
    [InlineData("Node", "192.168.2.3", "", "本地 / 内网")]
    [InlineData("US-01", "node.example.com", "jp", "日本 (JP)")]
    [InlineData("JP-01", "node.example.com", "US", "美国 (US)")]
    [InlineData("Relay 🇭🇰", "node.example.com", "", "香港 (HK)")]
    [InlineData("香港节点", "node.example.com", "", "香港 (HK)")]
    [InlineData("JP-01", "node.example.com", "", "日本 (JP)")]
    [InlineData("Relay", "us-west.example.com", "", "美国 (US)")]
    public void SmartAndRegion_RecognizeLocalAddressesAndRegionClues(
        string name, string host, string exitCode, string expected)
    {
        ProxyProfile proxy = NewProxy(name, host: host);
        proxy.ExitCountryCode = exitCode;

        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Smart));
        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Region));
    }

    [Theory]
    [InlineData("custom-node")]
    [InlineData("bunker-proxy")]
    [InlineData("msg-relay")]
    public void RegionCodes_DoNotMatchInsideWords(string label)
    {
        ProxyProfile proxy = NewProxy(label, host: $"{label}.example.com");

        Assert.Equal("SOCKS5", ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Smart));
        Assert.Empty(ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Region));
    }

    [Theory]
    [InlineData(ProxyProtocol.Vless, "reality", "VLESS (REALITY)")]
    [InlineData(ProxyProtocol.Vless, "tls", "VLESS (TLS)")]
    [InlineData(ProxyProtocol.Socks5, null, "SOCKS5")]
    [InlineData(ProxyProtocol.Http, null, "HTTP")]
    [InlineData(ProxyProtocol.Https, null, "HTTPS")]
    public void Protocol_UsesProtocolAndVlessSecurity(ProxyProtocol protocol, string? security, string expected)
    {
        ProxyProfile proxy = NewProxy("Relay");
        proxy.Protocol = protocol;
        if (security is not null) proxy.Vless = new VlessSettings { Security = security };

        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Protocol));
    }

    [Theory]
    [InlineData("198.51.100.42", "IP 段 198.51.100.x")]
    [InlineData("[2001:db8:abcd:1234::42]", "IPv6 2001:db8:abcd::/48")]
    [InlineData("edge.EU.example.com.", "example.com")]
    [InlineData("edge.example.co.uk", "example.co.uk")]
    [InlineData("192.168.10.20", "本地 / 内网")]
    public void Domain_UsesNetworkPrefixOrRegistrableDomain(string host, string expected)
    {
        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(NewProxy("Relay", host: host), ProxyAutoGroupStrategy.Domain));
    }

    [Theory]
    [InlineData(120, "Available", "低延迟 (≤120ms)")]
    [InlineData(121, "Available", "中延迟 (121-350ms)")]
    [InlineData(350, "Available", "中延迟 (121-350ms)")]
    [InlineData(351, "Available", "高延迟 (>350ms)")]
    [InlineData(null, "Timeout", "不可用 / 超时")]
    [InlineData(null, "Untested", "未测速")]
    public void Latency_UsesThresholdsAndTestStatus(int? latency, string status, string expected)
    {
        ProxyProfile proxy = NewProxy("Relay");
        proxy.LastLatencyMs = latency;
        proxy.LastTestStatus = status;

        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Latency));
    }

    [Theory]
    [InlineData(true, "Ok", "支持 UDP / XUDP")]
    [InlineData(false, "Unsupported", "仅支持 TCP")]
    [InlineData(false, "Error", "UDP 检测失败")]
    [InlineData(false, "Untested", "UDP 未检测")]
    public void Udp_UsesAvailabilityAndTestState(bool available, string state, string expected)
    {
        ProxyProfile proxy = NewProxy("Relay");
        proxy.IsUdpAvailable = available;
        proxy.UdpTestState = state;

        Assert.Equal(expected, ProxyAutoGrouper.InferGroupName(proxy, ProxyAutoGroupStrategy.Udp));
    }

    [Fact]
    public void ApplyAutoGrouping_OnlyUngroupedPreservesCustomGroupsAndReportsCounts()
    {
        ProxyProfile custom = NewProxy("JP-01", "Custom");
        ProxyProfile inferred = NewProxy("US-01");
        ProxyProfile unknown = NewProxy("custom-node");

        var result = ProxyAutoGrouper.ApplyAutoGrouping([custom, inferred, unknown], ProxyAutoGroupStrategy.Region, onlyUngrouped: true);

        Assert.Equal("Custom", custom.GroupName);
        Assert.Equal("美国 (US)", inferred.GroupName);
        Assert.Empty(unknown.GroupName);
        Assert.Equal(1, result.SkippedCustomCount);
        Assert.Equal(1, result.UpdatedCount);
        Assert.Equal(1, result.UnchangedCount);
        Assert.Equal(2, result.GroupNames.Count);
        Assert.Contains("Custom", result.GroupNames);
        Assert.Contains("美国 (US)", result.GroupNames);
    }

    [Fact]
    public void CloneAndDuplicate_PreserveGroupName()
    {
        ProxyProfile proxy = NewProxy("Relay", "手动分组");

        Assert.Equal(proxy.GroupName, proxy.Clone().GroupName);
        Assert.Equal(proxy.GroupName, proxy.CreateDuplicate().GroupName);
    }

    [Fact]
    public void BatchJson_RoundTripsGroupNames()
    {
        ProxyProfile grouped = NewProxy("Grouped", "手动分组");
        ProxyProfile ungrouped = NewProxy("Ungrouped", host: "other.example.com");

        var parsed = ProxyBatchParser.Parse(ProxyBatchParser.ExportToJson([grouped, ungrouped]));

        Assert.Empty(parsed.Errors);
        Assert.Collection(parsed.Proxies,
            proxy => Assert.Equal("手动分组", proxy.GroupName),
            proxy => Assert.Empty(proxy.GroupName));
    }

    [Fact]
    public void ConfigService_RoundTripsGroupingAndLoadsLegacyDefaults() => WithConfig(service =>
    {
        service.Save(new AppConfig
        {
            Proxies = [NewProxy("Relay", "Named")],
            IsProxiesGroupedView = true,
            ProxyAutoGroupRule = "Region",
            CollapsedProxyGroups = ["Named", ProxyProfile.UngroupedDisplayName]
        });

        AppConfig saved = service.Load();
        Assert.True(saved.IsProxiesGroupedView);
        Assert.Equal("Region", saved.ProxyAutoGroupRule);
        Assert.Equal(new[] { "Named", ProxyProfile.UngroupedDisplayName }, saved.CollapsedProxyGroups);
        Assert.Equal("Named", Assert.Single(saved.Proxies).GroupName);

        File.WriteAllText(service.ConfigPath, """
            {"Proxies":[{"Name":"Legacy relay","Host":"legacy.example.com","Port":1080,"Protocol":"Socks5"}]}
            """);

        AppConfig legacy = service.Load();
        Assert.False(legacy.IsProxiesGroupedView);
        Assert.Equal("Smart", legacy.ProxyAutoGroupRule);
        Assert.Empty(legacy.CollapsedProxyGroups);
        ProxyProfile legacyProxy = Assert.Single(legacy.Proxies);
        Assert.Equal("Legacy relay", legacyProxy.Name);
        Assert.Empty(legacyProxy.GroupName);
    });

    [Fact]
    public Task ViewModel_AutoGroupsAndFiltersKeepingSentinelKeysDistinct() => WithViewModel((vm, _) =>
    {
        ProxyProfile unknown = NewProxy("custom-node");
        ProxyProfile namedAll = NewProxy("Custom A", "All");
        ProxyProfile namedUngrouped = NewProxy("Custom B", "Ungrouped");
        ProxyProfile inferred = NewProxy("JP-01");
        foreach (ProxyProfile proxy in new[] { unknown, namedAll, namedUngrouped, inferred }) vm.Proxies.Add(proxy);

        var result = vm.AutoGroupProxies(ProxyAutoGroupStrategy.Region, onlyUngrouped: true);

        Assert.Equal(1, result.UpdatedCount);
        Assert.Equal("日本 (JP)", inferred.GroupName);
        Assert.True(vm.IsProxiesGroupedView);
        Assert.Equal("Region", vm.ProxyAutoGroupRule);
        Assert.Equal(3, vm.ProxyGroupCount);
        Assert.Equal("All", vm.ProxyGroupFilterChoices[0].Key);
        Assert.Contains(vm.ProxyGroupFilterChoices, choice => choice.Key == "group:All" && choice.DisplayName == "All (1)");
        Assert.Contains(vm.ProxyGroupFilterChoices, choice => choice.Key == "group:Ungrouped");
        Assert.Contains(vm.ProxyGroupFilterChoices, choice => choice.Key == "group:日本 (JP)");
        Assert.Equal("Ungrouped", vm.ProxyGroupFilterChoices[^1].Key);
        Assert.Same(unknown, vm.FilteredProxies.Cast<ProxyProfile>().Last());

        vm.ProxyGroupFilter = "group:All";
        Assert.Same(namedAll, Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>()));
        vm.ProxyGroupFilter = "group:Ungrouped";
        Assert.Same(namedUngrouped, Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>()));
        vm.ProxyGroupFilter = "Ungrouped";
        Assert.Same(unknown, Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>()));
        vm.ProxyGroupFilter = "All";
        Assert.Equal(4, vm.FilteredProxyCount);

        vm.ProxySearchText = "日本";
        Assert.Same(inferred, Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>()));
        vm.ProxyGroupFilter = "group:日本 (JP)";
        vm.ResetProxyFiltersCommand.Execute(null);
        Assert.Equal("All", vm.ProxyGroupFilter);
        Assert.Empty(vm.ProxySearchText);
        Assert.Equal(4, vm.FilteredProxyCount);
    });

    [Fact]
    public Task ViewModel_GroupActionsUpdateFilterSelectionAndPersistExpansion() => WithViewModel((vm, service) =>
    {
        ProxyProfile visible = NewProxy("visible relay");
        ProxyProfile hidden = NewProxy("hidden relay");
        ProxyProfile ungrouped = NewProxy("spare relay");
        foreach (ProxyProfile proxy in new[] { visible, hidden, ungrouped }) vm.Proxies.Add(proxy);

        Assert.Equal(2, vm.AssignGroupToProxies([visible, hidden], " Old "));
        Assert.Equal(new[] { "Old" }, vm.GetExistingProxyGroupNames());
        vm.IsProxiesGroupedView = true;
        vm.ProxyGroupFilter = "group:Old";
        vm.SetProxyGroupCollapsed("Old", true);

        Assert.Equal(2, vm.RenameProxyGroup("old", "New"));
        Assert.False(vm.IsProxyGroupCollapsed("Old"));
        Assert.True(vm.IsProxyGroupCollapsed("New"));
        Assert.Equal("group:New", vm.ProxyGroupFilter);
        Assert.Equal(2, vm.FilteredProxyCount);
        Assert.Equal("New", Assert.Single(service.Load().CollapsedProxyGroups));

        vm.ProxySearchText = "visible";
        vm.ToggleGroupSelection("New");
        Assert.True(visible.IsSelected);
        Assert.False(hidden.IsSelected);
        vm.ToggleGroupSelection("New");
        Assert.False(visible.IsSelected);
        vm.ProxySearchText = string.Empty;
        vm.ProxyGroupFilter = "All";

        int expansionChanges = 0;
        vm.ProxyGroupExpansionChanged += (_, _) => expansionChanges++;
        vm.ExpandAllProxyGroupsCommand.Execute(null);
        Assert.False(vm.IsProxyGroupCollapsed("New"));
        Assert.Empty(service.Load().CollapsedProxyGroups);
        vm.CollapseAllProxyGroupsCommand.Execute(null);
        Assert.True(vm.IsProxyGroupCollapsed("New"));
        Assert.True(vm.IsProxyGroupCollapsed(ProxyProfile.UngroupedDisplayName));
        Assert.Equal(2, expansionChanges);
        Assert.Contains(ProxyProfile.UngroupedDisplayName, service.Load().CollapsedProxyGroups);

        vm.ProxyGroupFilter = "group:New";
        Assert.Equal(2, vm.UngroupProxyGroup("New"));
        Assert.False(vm.IsProxyGroupCollapsed("New"));
        Assert.Equal("All", vm.ProxyGroupFilter);
        Assert.All(vm.Proxies, proxy => Assert.False(proxy.HasGroupName));

        Assert.Equal(1, vm.AssignGroupToProxies([visible], "Solo"));
        vm.ProxyGroupFilter = "group:Solo";
        Assert.Equal(1, vm.ClearAllProxyGroups());
        Assert.Empty(vm.GetExistingProxyGroupNames());
        Assert.Equal("All", Assert.Single(vm.ProxyGroupFilterChoices).Key);
        Assert.Equal("All", vm.ProxyGroupFilter);
        Assert.Empty(service.Load().CollapsedProxyGroups);
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ProxiesPage_LayoutAndBindingsAreValidAtBothWidths(bool grouped) => WithViewModel((vm, service) =>
    {
        ProxyProfile first = NewProxy("Node 1", "Alpha");
        ProxyProfile second = NewProxy("Node 2", "Alpha");
        ProxyProfile ungrouped = NewProxy("Node 3");
        first.IsSelected = true;
        foreach (ProxyProfile proxy in new[] { first, second, ungrouped }) vm.Proxies.Add(proxy);
        vm.ProxySearchText = "Node";
        vm.IsProxiesGroupedView = grouped;

        TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
        SourceLevels previousLevel = bindingTrace.Switch.Level;
        using var traceOutput = new StringWriter();
        using var listener = new TextWriterTraceListener(traceOutput);
        bindingTrace.Switch.Level = SourceLevels.Error;
        bindingTrace.Listeners.Add(listener);
        try
        {
            var view = new ProxiesPageView();
            var window = new Window
            {
                DataContext = vm, Content = view, Width = 700, Height = 800,
                ShowActivated = false, ShowInTaskbar = false, Opacity = 0
            };

            try
            {
                window.Show();
                var toolbar = Assert.IsType<Border>(view.FindName("ProxyToolbarBorder"));
                var selectionBar = Assert.IsType<Border>(view.FindName("ProxySelectionBar"));
                var list = Assert.IsType<ItemsControl>(view.FindName("ProxiesListControl"));
                var selectAll = Assert.IsType<CheckBox>(view.FindName("SelectAllProxiesCheckBox"));
                var summary = Assert.IsType<TextBlock>(view.FindName("ProxySelectionSummaryText"));

                foreach (double width in new[] { 700d, 960d })
                {
                    window.Width = width;
                    window.UpdateLayout();

                    Assert.True(selectionBar.IsVisible);
                    Assert.Equal(3, vm.FilteredProxyCount);
                    Assert.Equal(vm.FilteredProxyCount, list.Items.Count);
                    Assert.True(Bounds(toolbar, view).Bottom <= Bounds(selectionBar, view).Top + 0.5);
                    Assert.True(Bounds(selectionBar, view).Bottom <= Bounds(list, view).Top + 0.5);
                    AssertButtonSpacing(toolbar, selectAll, view, width);
                    AssertButtonSpacing(selectionBar, summary, view, width);

                    var expanders = VisualDescendants(list).OfType<Expander>().Where(item => item.IsVisible).ToList();
                    if (!grouped)
                    {
                        Assert.Empty(expanders);
                        Assert.Contains(VisualDescendants(list).OfType<TextBlock>(), text => text.IsVisible && text.Text == "Alpha");
                        continue;
                    }

                    Assert.Equal(2, expanders.Count);
                    var alpha = Assert.Single(expanders, item => item.Header is CollectionViewGroup { Name: "Alpha", ItemCount: 2 });
                    var unnamed = Assert.Single(expanders, item =>
                        item.Header is CollectionViewGroup { ItemCount: 1 } group &&
                        string.Equals(group.Name as string, ProxyProfile.UngroupedDisplayName, StringComparison.Ordinal));
                    Assert.Contains(VisualDescendants(alpha).OfType<TextBlock>(), text => text.IsVisible && text.Text == "Alpha");
                    Assert.Contains(VisualDescendants(alpha).OfType<TextBlock>(),
                        text => text.IsVisible && text.ActualWidth > 0 && text.Text == "2 个节点");
                    Assert.Contains(VisualDescendants(alpha).OfType<Wpf.Ui.Controls.Button>(),
                        button => button.IsVisible && button.Content is "重命名");
                    Assert.DoesNotContain(VisualDescendants(unnamed).OfType<Wpf.Ui.Controls.Button>(),
                        button => button.IsVisible && button.Content is "重命名" or "解散");
                    Assert.True(alpha.IsExpanded);
                    alpha.IsExpanded = false;
                    Assert.True(vm.IsProxyGroupCollapsed("Alpha"));
                    Assert.Contains("Alpha", service.Load().CollapsedProxyGroups);
                    alpha.IsExpanded = true;
                    Assert.False(vm.IsProxyGroupCollapsed("Alpha"));
                    Assert.DoesNotContain("Alpha", service.Load().CollapsedProxyGroups);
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
    });

    private static ProxyProfile NewProxy(string name, string group = "", string host = "node.example.com") =>
        new() { Name = name, GroupName = group, Host = host, Port = 1080 };

    private static void WithConfig(Action<ConfigService> action)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyGroupingTests_");
        try
        {
            action(new ConfigService(Path.Combine(directory.FullName, "config.json")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static Task WithViewModel(Action<MainViewModel, ConfigService> action) =>
        WpfTestHost.RunAsync(() => WithConfig(service =>
        {
            service.Save(new AppConfig());
            using var vm = new MainViewModel(service);
            action(vm, service);
        }));

    private static Rect Bounds(FrameworkElement element, FrameworkElement ancestor) =>
        element.TransformToAncestor(ancestor).TransformBounds(new Rect(element.RenderSize));

    private static void AssertButtonSpacing(FrameworkElement bar, FrameworkElement label, FrameworkElement view, double width)
    {
        var buttons = VisualDescendants(bar).OfType<Wpf.Ui.Controls.Button>().Where(button => button.IsVisible).ToArray();
        Assert.NotEmpty(buttons);
        Assert.True(label.IsVisible);
        for (int i = 0; i < buttons.Length; i++)
        {
            AssertNoOverlap(buttons[i], label);
            for (int j = i + 1; j < buttons.Length; j++) AssertNoOverlap(buttons[i], buttons[j]);
        }

        void AssertNoOverlap(Wpf.Ui.Controls.Button button, FrameworkElement other)
        {
            Rect overlap = Rect.Intersect(Bounds(button, view), Bounds(other, view));
            Assert.True(overlap.IsEmpty || overlap.Width <= 0.5 || overlap.Height <= 0.5,
                $"Button '{button.Content}' overlaps '{(other as ContentControl)?.Content ?? other.Name}' at width {width}.");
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
}
