using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Views;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class TrafficRoutingTests
{
    [Fact]
    public void TrafficRouter_EvaluatesPrecedence_AndPreventsDnsLeakForUnknownDomains()
    {
        var rules = new[]
        {
            new RoutingRule { Type = RoutingRuleType.DomainSuffix, Pattern = "force-proxy.cn", Action = RoutingAction.Proxy },
            new RoutingRule { Type = RoutingRuleType.DomainExact, Pattern = "exact-block.example", Action = RoutingAction.Reject },
            new RoutingRule { Type = RoutingRuleType.DomainKeyword, Pattern = "telemetry", Action = RoutingAction.Reject },
            new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "203.0.113.0/24", Action = RoutingAction.Direct },
            new RoutingRule { Type = RoutingRuleType.DomainSuffix, Pattern = "disabled.example", Action = RoutingAction.Reject, Enabled = false }
        };

        TrafficRouter router = TrafficRouter.CreateFromData(
            bypassLan: true,
            bypassCn: true,
            rules,
            CnRulesManager.GetBuiltInBaseline());

        // 1. LAN bypass runs first
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "LAN"),
            router.Evaluate("192.168.1.10", IPAddress.Parse("192.168.1.10"), isFakeIpDomain: false, hasProxy: true));

        // 2. Custom rules override Bypass CN
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Rule"),
            router.Evaluate("api.force-proxy.cn", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Reject, "Rule"),
            router.Evaluate("exact-block.example", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Proxy"),
            router.Evaluate("sub.exact-block.example", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Reject, "Rule"),
            router.Evaluate("my-telemetry.service.com", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "Rule"),
            router.Evaluate("203.0.113.42", IPAddress.Parse("203.0.113.42"), isFakeIpDomain: false, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Proxy"),
            router.Evaluate("disabled.example", null, isFakeIpDomain: true, hasProxy: true));

        // 3. Reject still applies in Direct mode; Proxy rule downgrades to Direct
        Assert.Equal(new RouteDecision(RoutingAction.Reject, "Rule"),
            router.Evaluate("exact-block.example", null, isFakeIpDomain: true, hasProxy: false));
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "Direct"),
            router.Evaluate("api.force-proxy.cn", null, isFakeIpDomain: true, hasProxy: false));

        // 4. Bypass CN: domains & IPv4/IPv6 CIDRs
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "CN"),
            router.Evaluate("www.baidu.com", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "CN"),
            router.Evaluate("foo.gov.cn", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "CN"),
            router.Evaluate("223.5.5.5", IPAddress.Parse("223.5.5.5"), isFakeIpDomain: false, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Direct, "CN"),
            router.Evaluate("2400:3200::1", IPAddress.Parse("2400:3200::1"), isFakeIpDomain: false, hasProxy: true));

        // 5. Unknown domains MUST go to Proxy (never locally resolved)
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Proxy"),
            router.Evaluate("unknown-overseas.example.org", null, isFakeIpDomain: true, hasProxy: true));
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Proxy"),
            router.Evaluate("1.1.1.1", IPAddress.Parse("1.1.1.1"), isFakeIpDomain: false, hasProxy: true));

        // 6. Fake-IP address with domain is never misclassified as LAN/CN IP
        Assert.Equal(new RouteDecision(RoutingAction.Proxy, "Proxy"),
            router.Evaluate("example.com", IPAddress.Parse("198.18.0.10"), isFakeIpDomain: true, hasProxy: true));
    }

    [Fact]
    public void RoutingRule_ValidatePattern_HandlesDomainsAndCidrs()
    {
        Assert.True(RoutingRule.ValidatePattern(RoutingRuleType.DomainSuffix, "+.Example.COM.", out string normSuffix, out _));
        Assert.Equal("example.com", normSuffix);

        Assert.True(RoutingRule.ValidatePattern(RoutingRuleType.IpCidr, "198.51.100.7", out string normIp, out _));
        Assert.Equal("198.51.100.7/32", normIp);

        Assert.True(RoutingRule.ValidatePattern(RoutingRuleType.IpCidr, "2400:3200::/32", out string normV6, out _));
        Assert.Equal("2400:3200::/32", normV6);

        Assert.False(RoutingRule.ValidatePattern(RoutingRuleType.DomainSuffix, "https://example.com/a", out _, out _));
        Assert.False(RoutingRule.ValidatePattern(RoutingRuleType.DomainExact, "*.example.com", out _, out _));
        Assert.False(RoutingRule.ValidatePattern(RoutingRuleType.IpCidr, "1.2.3.4/99", out _, out _));
        Assert.False(RoutingRule.ValidatePattern(RoutingRuleType.DomainKeyword, "bad space", out _, out _));
    }

    [Fact]
    public void CnRulesManager_ParseDomainRulesAndCidrs_FiltersInvalidEntries()
    {
        const string domains = """
            # comment
            domain:bilibili.com @cn
            +.taobao.com
            full:exact-host.example
            regexp:^foo.*$
            keyword:bar
            invalid/path
            """;
        var (suffixes, exacts) = CnRulesManager.ParseDomainRules(domains);
        Assert.Contains("bilibili.com", suffixes);
        Assert.Contains("taobao.com", suffixes);
        Assert.Contains("exact-host.example", exacts);
        Assert.Equal(2, suffixes.Count);
        Assert.Single(exacts);

        const string cidrs = """
            # v4 & v6
            223.5.5.0/24
            2400:3200::/32
            999.1.1.1/24
            1.1.1.1/33
            """;
        var (v4, v6) = CnRulesManager.ParseIpCidrs(cidrs);
        Assert.Single(v4);
        Assert.Single(v6);
        Assert.Equal("223.5.5.0/24", v4[0]);
        Assert.Equal("2400:3200::/32", v6[0]);
    }

    [Fact]
    public async Task CnRulesManager_DownloadFromUrlsAsync_SupportsDirectAndProxyUpdates_AndPersists()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_CnRules_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;

        Task serveHttp = Task.Run(async () =>
        {
            for (int i = 0; i < 4; i++)
            {
                using TcpClient client = await httpListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = client.GetStream();
                byte[] reqBuf = new byte[4096];
                int n = await ns.ReadAsync(reqBuf, cts.Token);
                string req = Encoding.ASCII.GetString(reqBuf, 0, n);
                string body = req.Contains("/domains", StringComparison.Ordinal)
                    ? "domain:custom-cn.example\nfull:only.example\n"
                    : "223.5.5.0/24\n2400:3200::/32\n";
                byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
                string header =
                    $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                await ns.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
                await ns.WriteAsync(bodyBytes, cts.Token);
            }
        }, cts.Token);

        using var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;
        int socksHits = 0;
        Task serveSocks = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient client = await socksListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = client.GetStream();
                byte[] greet = new byte[3];
                await TestProcessHelper.ReadExactAsync(ns, greet, cts.Token);
                await ns.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);
                byte[] hdr = new byte[4];
                await TestProcessHelper.ReadExactAsync(ns, hdr, cts.Token);
                byte[] addr = hdr[3] switch
                {
                    0x01 => new byte[4],
                    0x04 => new byte[16],
                    _ => new byte[1]
                };
                await TestProcessHelper.ReadExactAsync(ns, addr, cts.Token);
                if (hdr[3] == 0x03)
                {
                    await TestProcessHelper.ReadExactAsync(ns, new byte[addr[0]], cts.Token);
                }
                byte[] portBuf = new byte[2];
                await TestProcessHelper.ReadExactAsync(ns, portBuf, cts.Token);
                int targetPort = BinaryPrimitives.ReadUInt16BigEndian(portBuf);
                await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);
                Interlocked.Increment(ref socksHits);

                using var upstream = new TcpClient();
                await upstream.ConnectAsync(IPAddress.Loopback, targetPort, cts.Token);
                using NetworkStream upNs = upstream.GetStream();
                await Task.WhenAny(ns.CopyToAsync(upNs, cts.Token), upNs.CopyToAsync(ns, cts.Token));
            }
        }, cts.Token);

        try
        {
            // Direct update
            CnRulesDownloadResult directRes = await CnRulesManager.DownloadFromUrlsAsync(
                $"http://127.0.0.1:{httpPort}/domains",
                $"http://127.0.0.1:{httpPort}/cidrs",
                baseDir: tempDir,
                bypassGlobalTun: false,
                ct: cts.Token);
            Assert.True(directRes.DomainCount >= 3);
            Assert.Equal(1, directRes.Ipv4CidrCount);
            Assert.Equal(1, directRes.Ipv6CidrCount);

            CnRulesStatus status = CnRulesManager.GetStatus(tempDir);
            Assert.True(status.IsUsingDownloadedRules);

            TrafficRouter router = TrafficRouter.Create(bypassLan: true, bypassCn: true, customRules: null, baseDir: tempDir);
            Assert.Equal(new RouteDecision(RoutingAction.Direct, "CN"),
                router.Evaluate("sub.custom-cn.example", null, isFakeIpDomain: true, hasProxy: true));

            // Proxy update via SOCKS5
            var socksProxy = new ProxyProfile { Name = "MockSocks", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = socksPort };
            await CnRulesManager.DownloadFromUrlsAsync(
                $"http://127.0.0.1:{httpPort}/domains",
                $"http://127.0.0.1:{httpPort}/cidrs",
                baseDir: tempDir,
                downloadProxy: socksProxy,
                bypassGlobalTun: false,
                ct: cts.Token);
            Assert.Equal(2, socksHits);

            await Task.WhenAll(serveHttp, serveSocks);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task LocalProxyBridge_TcpRouting_DirectRuleAndRejectWorkWithoutTouchingProxy()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        Task echoTask = Task.Run(async () =>
        {
            using TcpClient client = await echoListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = client.GetStream();
            byte[] buf = new byte[64];
            int n = await ns.ReadAsync(buf, cts.Token);
            await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
        }, cts.Token);

        uint bridgeId = (uint)Random.Shared.Next(200000, 900000);
        using var shm = new SharedMemoryService(bridgeId);
        using var bridge = new LocalProxyBridge(shm);

        var created = new List<ConnectionRecord>();
        bridge.ConnectionCreated += rec => { lock (created) created.Add(rec); };

        var router = TrafficRouter.CreateFromData(
            bypassLan: false,
            bypassCn: true,
            customRules:
            [
                new RoutingRule { Type = RoutingRuleType.DomainExact, Pattern = "direct-rule.test", Action = RoutingAction.Direct },
                new RoutingRule { Type = RoutingRuleType.DomainExact, Pattern = "blocked.test", Action = RoutingAction.Reject }
            ],
            CnRulesManager.GetBuiltInBaseline());

        // Dummy unreachable proxy port proves Direct & Reject never dial the proxy
        var deadProxy = new ProxyProfile { Name = "DeadProxy", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1 };
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "RoutingTest",
            Proxy = deadProxy,
            BypassLan = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            Router = router
        });

        // 1. Direct rule TCP echo (bind local port & write NAT entry before ConnectAsync to avoid race)
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "RoutingTest",
            Proxy = deadProxy,
            BypassLan = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            Router = TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }],
                cnData: null)
        });
        using (var directClient = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            ushort localPort = (ushort)((IPEndPoint)directClient.Client.LocalEndPoint!).Port;
            shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, (uint)Environment.ProcessId,
                IPAddress.Loopback.GetAddressBytes(), (ushort)echoPort, NativeNatProtocol.Tcp);
            await directClient.ConnectAsync(IPAddress.Loopback, bridge.PortV4, cts.Token);

            using NetworkStream ns = directClient.GetStream();
            byte[] payload = Encoding.ASCII.GetBytes("direct-ok");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("direct-ok", Encoding.ASCII.GetString(resp));
        }

        // 2. Reject rule closes immediately
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "RoutingTest",
            Proxy = deadProxy,
            BypassLan = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            Router = TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Reject }],
                cnData: null)
        });
        using (var rejectClient = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            ushort localPort = (ushort)((IPEndPoint)rejectClient.Client.LocalEndPoint!).Port;
            shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, (uint)Environment.ProcessId,
                IPAddress.Loopback.GetAddressBytes(), (ushort)echoPort, NativeNatProtocol.Tcp);
            await rejectClient.ConnectAsync(IPAddress.Loopback, bridge.PortV4, cts.Token);

            using NetworkStream ns = rejectClient.GetStream();
            byte[] buf = new byte[16];
            int read = await ns.ReadAsync(buf, cts.Token);
            Assert.Equal(0, read);
        }

        await echoTask;
        lock (created)
        {
            Assert.Contains(created, r => r.ProxyName == "Direct (Rule)");
            Assert.Contains(created, r => r.ProxyName == "Reject" && r.RawStatus == "Rejected");
        }
    }

    [Fact]
    public async Task LocalUdpProxyRelay_DirectRuleRelaysDirectlyWithoutSocksProxy()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var udpEcho = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int echoPort = ((IPEndPoint)udpEcho.Client.LocalEndPoint!).Port;

        Task echoTask = Task.Run(async () =>
        {
            UdpReceiveResult req = await udpEcho.ReceiveAsync(cts.Token);
            await udpEcho.SendAsync(req.Buffer, req.Buffer.Length, req.RemoteEndPoint);
        }, cts.Token);

        uint bridgeId = (uint)Random.Shared.Next(200000, 900000);
        using var shm = new SharedMemoryService(bridgeId);
        var created = new List<ConnectionRecord>();
        var session = new SessionContext
        {
            SessionId = 1,
            AppName = "UdpDirectTest",
            Proxy = new ProxyProfile { Name = "HttpOnly", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 1 },
            BypassLan = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            Router = TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }],
                cnData: null)
        };

        using var relay = new LocalUdpProxyRelay(
            shm,
            id => id == 1 ? session : null,
            () => 1,
            r => { lock (created) created.Add(r); },
            _ => { },
            () => { },
            () => { });

        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)client.Client.LocalEndPoint!).Port;
        shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, (uint)Environment.ProcessId,
            IPAddress.Loopback.GetAddressBytes(), (ushort)echoPort, NativeNatProtocol.Udp);

        byte[] payload = Encoding.ASCII.GetBytes("udp-direct-ok");
        await client.SendAsync(payload, payload.Length, new IPEndPoint(IPAddress.Loopback, relay.UdpPortV4));
        UdpReceiveResult reply = await client.ReceiveAsync(cts.Token);
        await echoTask;

        Assert.Equal("udp-direct-ok", Encoding.ASCII.GetString(reply.Buffer));
        lock (created)
        {
            Assert.Contains(created, r => r.ProxyName == "Direct (Rule)" && r.Protocol == "Direct (Rule)/UDP");
        }
    }

    [Fact]
    public void ConfigAndBridgeIpc_BypassCnDefaultsFalse_AndRoundTripsRoutingRules()
    {
        WpfTestHost.WithTempConfig(cfgSvc =>
        {
            var app = new AppProfile { Name = "Browser", ExePath = @"C:\app.exe" };
            Assert.False(app.BypassCn);

            app.BypassCn = true;
            var rule = new RoutingRule
            {
                Type = RoutingRuleType.DomainSuffix,
                Pattern = "internal.corp",
                Action = RoutingAction.Direct,
                Comment = "Corp intranet"
            };
            var disabled = new RoutingRule
            {
                Enabled = false,
                Type = RoutingRuleType.DomainKeyword,
                Pattern = "skip",
                Action = RoutingAction.Reject
            };

            var proxy = new ProxyProfile { Name = "P1", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
            cfgSvc.Save(new AppConfig
            {
                Apps = [app],
                Proxies = [proxy],
                RoutingRules = [rule, disabled],
                RulesDownloadProxyId = proxy.Id
            });

            AppConfig loaded = cfgSvc.Load();
            Assert.True(loaded.Apps[0].BypassCn);
            Assert.Equal(2, loaded.RoutingRules.Count);
            Assert.Equal(proxy.Id, loaded.RulesDownloadProxyId);

            BridgeLaunchRequest req = BridgeLaunchRequest.FromAppProfile(
                app, null, proxy, bypassGlobalTun: true, null, null, routingRules: loaded.RoutingRules);
            string b64 = BridgeIpcCodec.EncodeLaunchRequestBase64(req);
            BridgeLaunchRequest? decoded = BridgeIpcCodec.DecodeLaunchRequestBase64(b64);
            Assert.NotNull(decoded);
            Assert.True(decoded!.BypassCn);
            Assert.Single(decoded.RoutingRules!);
            Assert.Equal("internal.corp", decoded.RoutingRules![0].Pattern);
        }, prefix: "AppProxy_RoutingCfg_");
    }

    [Fact]
    public Task RoutingUi_AppEditDialogRoutingRulesDialogAndSettingsCard_RenderWithoutBindingErrors() =>
        WpfTestHost.WithViewModelAsync((vm, _) => WpfTestHost.WithBindingTraceGuard(() =>
        {
            var appDlg = new AppEditDialog(null, []);
            try
            {
                Assert.NotNull(appDlg.FindName("BypassCnToggle"));
                Assert.Equal(ResizeMode.CanResize, appDlg.ResizeMode);
                Assert.True(appDlg.Height <= 680);
            }
            finally { appDlg.Close(); }

            var rulesDlg = new RoutingRulesDialog(vm);
            try
            {
                Assert.NotNull(rulesDlg.FindName("RulesListView"));
                Assert.NotNull(rulesDlg.FindName("TestInputBox"));
            }
            finally { rulesDlg.Close(); }

            var settingsView = new SettingsPageView();
            Window win = WpfTestHost.CreateHiddenWindow(vm, settingsView);
            try
            {
                win.Show();
                WpfTestHost.UpdateLayout(win);
                Assert.IsType<ComboBox>(settingsView.FindName("RulesDownloadProxySelector"));
            }
            finally { win.Close(); }
        }), seedEmptyConfig: true, prefix: "AppProxy_RoutingUi_");

    [Fact]
    public async Task CnRulesManager_CacheInvalidatesOnFileUpdateAndRemovesStaleIpv6File()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_CnCache_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;
        int phase = 0;

        Task serveHttp = Task.Run(async () =>
        {
            for (int i = 0; i < 4; i++)
            {
                using TcpClient client = await httpListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = client.GetStream();
                byte[] reqBuf = new byte[4096];
                int n = await ns.ReadAsync(reqBuf, cts.Token);
                string req = Encoding.ASCII.GetString(reqBuf, 0, n);
                int currentPhase = Volatile.Read(ref phase);
                string body = req.Contains("/domains", StringComparison.Ordinal)
                    ? (currentPhase == 0 ? "domain:phase-one.example\n" : "domain:phase-two.example\n")
                    : (currentPhase == 0 ? "223.5.5.0/24\n2400:3200::/32\n" : "114.114.114.0/24\n");
                byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
                string header =
                    $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                await ns.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
                await ns.WriteAsync(bodyBytes, cts.Token);
            }
        }, cts.Token);

        try
        {
            await CnRulesManager.DownloadFromUrlsAsync(
                $"http://127.0.0.1:{httpPort}/domains",
                $"http://127.0.0.1:{httpPort}/cidrs",
                baseDir: tempDir,
                bypassGlobalTun: false,
                ct: cts.Token);

            CnRuleSetData first = CnRulesManager.LoadEffectiveRules(tempDir);
            CnRuleSetData firstCached = CnRulesManager.LoadEffectiveRules(tempDir);
            Assert.Same(first, firstCached);
            Assert.Contains("phase-one.example", first.SuffixDomains);
            Assert.Single(first.Ipv6Cidrs);
            Assert.True(File.Exists(AppPaths.GetCnIpv6FilePath(tempDir)));

            // Update to IPv4-only CIDRs; stale cn-ipv6.txt must be deleted and cache invalidated.
            Volatile.Write(ref phase, 1);
            await CnRulesManager.DownloadFromUrlsAsync(
                $"http://127.0.0.1:{httpPort}/domains",
                $"http://127.0.0.1:{httpPort}/cidrs",
                baseDir: tempDir,
                bypassGlobalTun: false,
                ct: cts.Token);

            Assert.False(File.Exists(AppPaths.GetCnIpv6FilePath(tempDir)));
            CnRuleSetData second = CnRulesManager.LoadEffectiveRules(tempDir);
            Assert.NotSame(first, second);
            Assert.Contains("phase-two.example", second.SuffixDomains);
            Assert.DoesNotContain("phase-one.example", second.SuffixDomains);
            Assert.Single(second.Ipv4Cidrs);
            Assert.Equal("114.114.114.0/24", second.Ipv4Cidrs[0]);

            await serveHttp;
        }
        finally
        {
            CnRulesManager.ClearCache();
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task LocalProxyBridge_TcpRouting_RejectedConnectionHasRejectedRawStatusOnCreate()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        uint bridgeId = (uint)Random.Shared.Next(200000, 900000);
        using var shm = new SharedMemoryService(bridgeId);
        using var bridge = new LocalProxyBridge(shm);

        var snapshots = new List<(string Status, string Error)>();
        bridge.ConnectionCreated += rec =>
        {
            lock (snapshots)
            {
                snapshots.Add((rec.RawStatus, rec.RawErrorMessage));
            }
        };

        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "RejectSnapshotTest",
            Proxy = new ProxyProfile { Name = "DeadProxy", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1 },
            BypassLan = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            Router = TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Reject }],
                cnData: null)
        });

        using var rejectClient = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)rejectClient.Client.LocalEndPoint!).Port;
        shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, (uint)Environment.ProcessId,
            IPAddress.Loopback.GetAddressBytes(), 443, NativeNatProtocol.Tcp);
        await rejectClient.ConnectAsync(IPAddress.Loopback, bridge.PortV4, cts.Token);

        using NetworkStream ns = rejectClient.GetStream();
        byte[] buf = new byte[16];
        int read = await ns.ReadAsync(buf, cts.Token);
        Assert.Equal(0, read);

        lock (snapshots)
        {
            Assert.Single(snapshots);
            Assert.Equal("Rejected", snapshots[0].Status);
            Assert.False(string.IsNullOrWhiteSpace(snapshots[0].Error));
        }
    }

    [Fact]
    public async Task LocalUdpProxyRelay_DirectRule_LoopbackWorksEvenWhenBypassGlobalTunEnabled()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var udpEcho = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int echoPort = ((IPEndPoint)udpEcho.Client.LocalEndPoint!).Port;

        Task echoTask = Task.Run(async () =>
        {
            UdpReceiveResult req = await udpEcho.ReceiveAsync(cts.Token);
            await udpEcho.SendAsync(req.Buffer, req.Buffer.Length, req.RemoteEndPoint);
        }, cts.Token);

        uint bridgeId = (uint)Random.Shared.Next(200000, 900000);
        using var shm = new SharedMemoryService(bridgeId);
        var created = new List<ConnectionRecord>();
        var session = new SessionContext
        {
            SessionId = 1,
            AppName = "UdpLoopbackBypassTunTest",
            Proxy = new ProxyProfile { Name = "HttpOnly", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 1 },
            BypassLan = false,
            BypassGlobalTun = true,
            DirectBypassGlobalTun = true,
            Router = TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }],
                cnData: null)
        };

        using var relay = new LocalUdpProxyRelay(
            shm,
            id => id == 1 ? session : null,
            () => 1,
            r => { lock (created) created.Add(r); },
            _ => { },
            () => { },
            () => { });

        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)client.Client.LocalEndPoint!).Port;
        shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, (uint)Environment.ProcessId,
            IPAddress.Loopback.GetAddressBytes(), (ushort)echoPort, NativeNatProtocol.Udp);

        byte[] payload = Encoding.ASCII.GetBytes("udp-loopback-tun-safe");
        await client.SendAsync(payload, payload.Length, new IPEndPoint(IPAddress.Loopback, relay.UdpPortV4));
        UdpReceiveResult reply = await client.ReceiveAsync(cts.Token);
        await echoTask;

        Assert.Equal("udp-loopback-tun-safe", Encoding.ASCII.GetString(reply.Buffer));
        lock (created)
        {
            Assert.Contains(created, r => r.ProxyName == "Direct (Rule)" && r.Protocol == "Direct (Rule)/UDP");
        }
    }

    [Fact]
    public void TrafficRouter_TargetProxyRule_EvaluatesInBothProxyAndDirectModesWithFallback()
    {
        Guid specialId = Guid.NewGuid();
        var rules = new List<RoutingRule>
        {
            new() { Type = RoutingRuleType.DomainSuffix, Pattern = "openai.com", Action = RoutingAction.Proxy, TargetProxyId = specialId },
            new() { Type = RoutingRuleType.DomainSuffix, Pattern = "direct.example", Action = RoutingAction.Direct, TargetProxyId = specialId }
        };

        TrafficRouter router = TrafficRouter.CreateFromData(bypassLan: true, bypassCn: true, rules, cnData: null);

        // Matches rule with TargetProxyId even when hasProxy is false (Direct mode).
        RouteDecision d1 = router.Evaluate("api.openai.com", null, isFakeIpDomain: false, hasProxy: false, hasRuleTargetProxy: id => id == specialId);
        Assert.Equal(RoutingAction.Proxy, d1.Action);
        Assert.Equal("Rule", d1.Reason);
        Assert.Equal(specialId, d1.TargetProxyId);

        // Missing target falls back to default proxy when hasProxy is true, else Direct.
        RouteDecision d2 = router.Evaluate("api.openai.com", null, isFakeIpDomain: false, hasProxy: true, hasRuleTargetProxy: _ => false);
        Assert.Equal(RoutingAction.Proxy, d2.Action);
        Assert.Null(d2.TargetProxyId);

        RouteDecision d3 = router.Evaluate("api.openai.com", null, isFakeIpDomain: false, hasProxy: false, hasRuleTargetProxy: _ => false);
        Assert.Equal(RoutingAction.Direct, d3.Action);
        Assert.Null(d3.TargetProxyId);

        // Direct rule ignores TargetProxyId.
        RouteDecision d4 = router.Evaluate("direct.example", null, isFakeIpDomain: false, hasProxy: true, hasRuleTargetProxy: _ => true);
        Assert.Equal(RoutingAction.Direct, d4.Action);
        Assert.Null(d4.TargetProxyId);
    }

    [Fact]
    public void RoutingRulePresetService_PresetsJsonRoundTripAndTextImportWork()
    {
        var proxies = new List<ProxyProfile>
        {
            new() { Name = "US-Node", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.10", Port = 1080 },
            new() { Name = "JP-Node", Protocol = ProxyProtocol.Http, Host = "203.0.113.20", Port = 8080 }
        };

        RoutingRulePreset aiPreset = RoutingRulePresetService.GetPresets().First(p => p.Id == "ai-services");
        List<RoutingRule> materialized = RoutingRulePresetService.MaterializePreset(aiPreset, proxies[0].Id, proxies[0].Name);
        Assert.NotEmpty(materialized);
        Assert.All(materialized, r =>
        {
            Assert.Equal(RoutingAction.Proxy, r.Action);
            Assert.Equal(proxies[0].Id, r.TargetProxyId);
            Assert.Equal("US-Node", r.TargetProxyName);
        });

        RoutingRulePreset adPreset = RoutingRulePresetService.GetPresets().First(p => p.Id == "ad-block");
        List<RoutingRule> adRules = RoutingRulePresetService.MaterializePreset(adPreset, proxies[0].Id, proxies[0].Name);
        Assert.All(adRules, r =>
        {
            Assert.Equal(RoutingAction.Reject, r.Action);
            Assert.Null(r.TargetProxyId);
        });

        // JSON export/import round-trip (ID match + name fallback when ID changed).
        var namesById = proxies.ToDictionary(p => p.Id, p => p.Name);
        string json = RoutingRulePresetService.ExportToJson(materialized.Take(2), namesById);
        var (imported, skipped) = RoutingRulePresetService.ImportRules(json, proxies);
        Assert.Equal(0, skipped);
        Assert.Equal(2, imported.Count);
        Assert.Equal(proxies[0].Id, imported[0].TargetProxyId);

        var renamedIdProxies = new List<ProxyProfile>
        {
            new() { Id = Guid.NewGuid(), Name = "US-Node", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.1", Port = 1080 }
        };
        var (rebound, _) = RoutingRulePresetService.ImportRules(json, renamedIdProxies);
        Assert.Equal(renamedIdProxies[0].Id, rebound[0].TargetProxyId);
        Assert.Equal("US-Node", rebound[0].TargetProxyName);

        // Clash/Surge text format import.
        const string clashText = """
            # comment
            DOMAIN-SUFFIX,openai.com,US-Node
            DOMAIN,chatgpt.com,PROXY,JP-Node
            DOMAIN-KEYWORD,telemetry,REJECT
            IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
            INVALID-LINE
            """;
        var (parsedText, textSkipped) = RoutingRulePresetService.ImportRules(clashText, proxies);
        Assert.Equal(1, textSkipped);
        Assert.Equal(4, parsedText.Count);
        Assert.Equal(proxies[0].Id, parsedText[0].TargetProxyId);
        Assert.Equal(proxies[1].Id, parsedText[1].TargetProxyId);
        Assert.Equal(RoutingAction.Reject, parsedText[2].Action);
        Assert.Equal(RoutingAction.Direct, parsedText[3].Action);
    }

    [Fact]
    public void BridgeLaunchRequest_FromAppProfile_PopulatesRuleTargetProxies()
    {
        var defaultProxy = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.1", Port = 1080 };
        var usProxy = new ProxyProfile { Name = "US", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.2", Port = 1080 };
        var app = new AppProfile
        {
            Name = "TestApp",
            ExePath = @"C:\Tools\test.exe",
            ProxyProfileId = defaultProxy.Id
        };
        var rules = new List<RoutingRule>
        {
            new() { Type = RoutingRuleType.DomainSuffix, Pattern = "openai.com", Action = RoutingAction.Proxy, TargetProxyId = usProxy.Id },
            new() { Type = RoutingRuleType.DomainSuffix, Pattern = "disabled.example", Action = RoutingAction.Proxy, Enabled = false, TargetProxyId = defaultProxy.Id }
        };

        BridgeLaunchRequest req = BridgeLaunchRequest.FromAppProfile(
            app,
            account: null,
            proxy: defaultProxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            routingRules: rules,
            allProxies: [defaultProxy, usProxy]);

        Assert.NotNull(req.RuleTargetProxies);
        Assert.True(req.RuleTargetProxies!.ContainsKey(usProxy.Id));
        Assert.False(req.RuleTargetProxies.ContainsKey(defaultProxy.Id));
        Assert.Equal("US", req.RuleTargetProxies[usProxy.Id].Name);
    }

    [Fact]
    public Task MainViewModel_CleanupRemovedProxyReferences_ClearsDanglingRuleTargetProxy() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            var node = new ProxyProfile { Name = "TempNode", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.5", Port = 1080 };
            vm.AddOrUpdateProxy(node);
            var rule = new RoutingRule
            {
                Type = RoutingRuleType.DomainSuffix,
                Pattern = "openai.com",
                Action = RoutingAction.Proxy,
                TargetProxyId = node.Id,
                TargetProxyName = node.Name
            };
            vm.AddOrUpdateRoutingRule(rule);
            Assert.Equal("TempNode", vm.RoutingRules[0].TargetProxyName);

            vm.DeleteProxyCommand.Execute(node);
            Assert.Null(vm.RoutingRules[0].TargetProxyId);
            Assert.Equal(string.Empty, vm.RoutingRules[0].TargetProxyName);

            var dlg = new RoutingRulesDialog(vm);
            try
            {
                Assert.NotNull(dlg.FindName("TargetProxyCombo"));
                Assert.NotNull(dlg.FindName("PresetCombo"));
            }
            finally { dlg.Close(); }
        }, seedEmptyConfig: true, prefix: "AppProxy_RuleTargetCleanup_");

    [Fact]
    public void RoutingRulePresetService_StrategyGroupRoundTripAndSizeGuard()
    {
        var group = new ProxyStrategyGroup { Name = "Auto-US", Mode = ProxyStrategyMode.UrlTest };
        var rule = new RoutingRule
        {
            Type = RoutingRuleType.DomainSuffix,
            Pattern = "openai.com",
            Action = RoutingAction.Proxy,
            TargetProxyId = group.Id,
            TargetProxyName = $"⚡ {group.Name}"
        };

        var names = new Dictionary<Guid, string> { [group.Id] = group.Name };
        string json = RoutingRulePresetService.ExportToJson([rule], names);

        var (importedJson, skippedJson) = RoutingRulePresetService.ImportRules(json, [], [group]);
        Assert.Equal(0, skippedJson);
        Assert.Single(importedJson);
        Assert.Equal(group.Id, importedJson[0].TargetProxyId);
        Assert.Equal($"⚡ {group.Name}", importedJson[0].TargetProxyName);

        const string textLine = "DOMAIN-SUFFIX,chatgpt.com,Auto-US";
        var (importedText, skippedText) = RoutingRulePresetService.ImportRules(textLine, [], [group]);
        Assert.Equal(0, skippedText);
        Assert.Single(importedText);
        Assert.Equal(group.Id, importedText[0].TargetProxyId);
        Assert.Equal($"⚡ {group.Name}", importedText[0].TargetProxyName);

        string oversized = new string('a', RoutingRulePresetService.MaxImportBytes + 16);
        Assert.Throws<InvalidDataException>(() => RoutingRulePresetService.ImportRules(oversized));
    }
}
