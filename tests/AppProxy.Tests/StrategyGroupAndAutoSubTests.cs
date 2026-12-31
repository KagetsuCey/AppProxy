using System.IO;
using System.Text.Json;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Views;
using Xunit;

namespace AppProxy.Tests;

public class StrategyGroupAndAutoSubTests
{
    [Fact]
    public void ProxySubscription_IsDueForAutoUpdate_RespectsAllIntervalModes()
    {
        var now = new DateTime(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);
        var manual = new ProxySubscription { Url = "https://example.com/sub", UpdateIntervalHours = null };
        Assert.False(manual.IsDueForAutoUpdate(now, isStartup: true));
        Assert.False(manual.IsDueForAutoUpdate(now, isStartup: false));
        Assert.False(manual.HasAutoUpdate);

        var onStartup = new ProxySubscription { Url = "https://example.com/sub", UpdateIntervalHours = 0 };
        Assert.True(onStartup.IsDueForAutoUpdate(now, isStartup: true));
        Assert.False(onStartup.IsDueForAutoUpdate(now, isStartup: false));
        Assert.True(onStartup.HasAutoUpdate);

        var neverUpdated = new ProxySubscription { Url = "https://example.com/sub", UpdateIntervalHours = 12, LastUpdatedUtc = null };
        Assert.True(neverUpdated.IsDueForAutoUpdate(now, isStartup: false));

        var fresh = new ProxySubscription { Url = "https://example.com/sub", UpdateIntervalHours = 12, LastUpdatedUtc = now.AddHours(-6) };
        Assert.False(fresh.IsDueForAutoUpdate(now, isStartup: true));

        var overdue = new ProxySubscription { Url = "https://example.com/sub", UpdateIntervalHours = 12, LastUpdatedUtc = now.AddHours(-13) };
        Assert.True(overdue.IsDueForAutoUpdate(now, isStartup: false));
    }

    [Fact]
    public async Task ProxyStrategyGroupService_UrlTestHysteresisAndFallbackWorkDeterministically()
    {
        var n1 = new ProxyProfile { Name = "HK-1", GroupName = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.1", Port = 1080 };
        var n2 = new ProxyProfile { Name = "HK-2", GroupName = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.2", Port = 1080 };
        var n3 = new ProxyProfile { Name = "US-1", GroupName = "US", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.3", Port = 1080 };
        List<ProxyProfile> all = [n1, n2, n3];

        var urlGroup = new ProxyStrategyGroup { Name = "Auto-HK", Mode = ProxyStrategyMode.UrlTest, GroupFilter = "HK", ToleranceMs = 50 };
        var latencies = new Dictionary<Guid, int?> { [n1.Id] = 120, [n2.Id] = 60, [n3.Id] = 10 };

        // First probe picks HK-2 (60ms), ignoring US-1 outside group filter.
        StrategyProbeResult r1 = await ProxyStrategyGroupService.ProbeAndSelectAsync(
            urlGroup, all, "example.com", 80, false, null, null,
            customProbeAsync: (p, _) => Task.FromResult(latencies[p.Id]));
        Assert.True(r1.Changed);
        Assert.Equal(n2.Id, urlGroup.SelectedProxyId);
        Assert.Equal(60, urlGroup.LastLatencyMs);

        // Within tolerance (HK-2=80ms, HK-1=45ms, diff=35ms <= 50ms) -> stays on HK-2 to prevent flapping.
        latencies[n1.Id] = 45;
        latencies[n2.Id] = 80;
        StrategyProbeResult r2 = await ProxyStrategyGroupService.ProbeAndSelectAsync(
            urlGroup, all, "example.com", 80, false, null, null,
            customProbeAsync: (p, _) => Task.FromResult(latencies[p.Id]));
        Assert.False(r2.Changed);
        Assert.Equal(n2.Id, urlGroup.SelectedProxyId);

        // Exceeds tolerance (HK-2=150ms, HK-1=45ms, diff=105ms > 50ms) -> switches to HK-1.
        latencies[n2.Id] = 150;
        StrategyProbeResult r3 = await ProxyStrategyGroupService.ProbeAndSelectAsync(
            urlGroup, all, "example.com", 80, false, null, null,
            customProbeAsync: (p, _) => Task.FromResult(latencies[p.Id]));
        Assert.True(r3.Changed);
        Assert.Equal(n1.Id, urlGroup.SelectedProxyId);

        // Fallback mode picks first reachable in list order (HK-1 unreachable -> HK-2).
        var fbGroup = new ProxyStrategyGroup { Name = "FB-HK", Mode = ProxyStrategyMode.Fallback, GroupFilter = "HK" };
        latencies[n1.Id] = null;
        latencies[n2.Id] = 200;
        StrategyProbeResult r4 = await ProxyStrategyGroupService.ProbeAndSelectAsync(
            fbGroup, all, "example.com", 80, false, null, null,
            customProbeAsync: (p, _) => Task.FromResult(latencies[p.Id]));
        Assert.Equal(n2.Id, fbGroup.SelectedProxyId);
        Assert.Equal(1, r4.ReachableCount);
    }

    [Fact]
    public async Task StrategyGroup_IntegratesWithBridgeNativeHostAndRules()
    {
        var n1 = new ProxyProfile { Name = "HK-A", GroupName = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.1", Port = 1080 };
        var n2 = new ProxyProfile { Name = "HK-B", GroupName = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.2", Port = 1080 };
        var sg = new ProxyStrategyGroup { Name = "Auto-HK", Mode = ProxyStrategyMode.UrlTest, GroupFilter = "HK", SelectedProxyId = n2.Id };
        var app = new AppProfile { Name = "Demo", ExePath = @"C:\demo.exe", ProxyProfileId = sg.Id };

        BridgeLaunchRequest req = BridgeLaunchRequest.FromAppProfile(
            app, null, null, true, null, null,
            routingRules: [],
            allProxies: [n1, n2],
            strategyGroups: [sg]);
        Assert.NotNull(req.Proxy);
        Assert.Equal("HK-B", req.Proxy!.Name);
        Assert.NotNull(req.Proxy.FailoverProxy);
        Assert.Equal("HK-A", req.Proxy.FailoverProxy!.Name);

        // NativeMessagingHostRunner exposes strategy groups and allows setRoute with group ID.
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_SgNm_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgSvc.Save(new AppConfig { Proxies = [n1, n2], StrategyGroups = [sg] });

            using var host = new NativeMessagingHostRunner(tempDir);
            string stateJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"getState"}""");
            using (JsonDocument doc = JsonDocument.Parse(stateJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                var proxies = doc.RootElement.GetProperty("data").GetProperty("proxies").EnumerateArray().ToList();
                Assert.Contains(proxies, p => p.GetProperty("id").GetString() == sg.Id.ToString("D") && p.GetProperty("isStrategyGroup").GetBoolean());
            }

            string routeJson = await host.HandleMessageJsonAsync(JsonSerializer.Serialize(new
            {
                id = "2",
                type = "setRoute",
                routeKey = "default",
                enabled = true,
                proxyId = sg.Id.ToString("D")
            }));
            using (JsonDocument doc = JsonDocument.Parse(routeJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            }
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public Task StrategyGroupsDialog_And_SubscriptionsDialog_RenderWithoutBindingErrors() =>
        WpfTestHost.WithViewModelAsync((vm, _) => WpfTestHost.WithBindingTraceGuard(() =>
        {
            vm.AddOrUpdateStrategyGroup(new ProxyStrategyGroup { Name = "Auto-All", Mode = ProxyStrategyMode.UrlTest });
            vm.Subscriptions.Add(new ProxySubscription { Name = "Sub1", Url = "https://example.com/sub", UpdateIntervalHours = 12 });

            var sgDlg = new StrategyGroupsDialog(vm);
            try
            {
                Assert.NotNull(sgDlg.FindName("GroupsListView"));
                Assert.NotNull(sgDlg.FindName("ModeCombo"));
            }
            finally { sgDlg.Close(); }

            var subDlg = new ProxySubscriptionsDialog(vm);
            try
            {
                Assert.NotNull(subDlg.FindName("AutoUpdateCombo"));
            }
            finally { subDlg.Close(); }
        }), seedEmptyConfig: true, prefix: "AppProxy_SgUi_");

    [Fact]
    public async Task StrategyGroup_SyncScopeAndNativeHostTestProxyAndRulesComboWork()
    {
        var hk = new ProxyProfile { Name = "HK-1", GroupName = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.1", Port = 1080 };
        var us = new ProxyProfile { Name = "US-1", GroupName = "US", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.2", Port = 1080 };
        var sg = new ProxyStrategyGroup { Name = "Auto-SG", Mode = ProxyStrategyMode.UrlTest, GroupFilter = "HK", SelectedProxyId = hk.Id };

        // Changing GroupFilter must re-seat SelectedProxyId to a node inside the new scope.
        sg.GroupFilter = "US";
        ProxyStrategyGroupService.SyncGroupActiveNames([sg], [hk, us]);
        Assert.Equal(us.Id, sg.SelectedProxyId);
        Assert.Equal("US-1", sg.ActiveProxyName);

        // NativeMessagingHostRunner testProxy on a Strategy Group probes the group without throwing "Proxy node not found."
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_SgProbe_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgSvc.Save(new AppConfig { Proxies = [hk, us], StrategyGroups = [sg] });
            using var host = new NativeMessagingHostRunner(tempDir);
            string resp = await host.HandleMessageJsonAsync(JsonSerializer.Serialize(new
            {
                id = "1",
                type = "testProxy",
                proxyId = sg.Id.ToString("D")
            }));
            using JsonDocument doc = JsonDocument.Parse(resp);
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal(sg.Id.ToString("D"), doc.RootElement.GetProperty("data").GetProperty("proxyId").GetString());
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }

        // RoutingRulesDialog TargetProxyCombo includes strategy groups.
        await WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            vm.AddOrUpdateProxy(hk);
            vm.AddOrUpdateStrategyGroup(sg);
            var dlg = new RoutingRulesDialog(vm);
            try
            {
                var combo = Assert.IsType<System.Windows.Controls.ComboBox>(dlg.FindName("TargetProxyCombo"));
                var items = combo.ItemsSource.Cast<RuleProxyChoice>().ToList();
                Assert.Contains(items, i => i.Id == sg.Id);
            }
            finally { dlg.Close(); }
        }, seedEmptyConfig: true, prefix: "AppProxy_SgRuleCombo_");
    }
}
