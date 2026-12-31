using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Views.Pages;
using Wpf.Ui.Controls;
using Xunit;

namespace AppProxy.Tests;

public class NativeMessagingTests
{
    private sealed class InMemoryRegistryStore : INativeMessagingRegistryStore
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? GetDefaultValue(string subKey) =>
            Values.TryGetValue(subKey, out string? v) ? v : null;

        public void SetDefaultValue(string subKey, string value) =>
            Values[subKey] = value;

        public void DeleteKeyTree(string subKey) =>
            Values.Remove(subKey);
    }

    [Fact]
    public async Task BrowserProxyServer_HttpConnectAndPlainHttp_EnforcesAuthAndRouting()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        Task serveEcho = Task.Run(async () =>
        {
            // Connection 1: CONNECT tunnel echo
            using (TcpClient c1 = await echoListener.AcceptTcpClientAsync(cts.Token))
            using (NetworkStream ns1 = c1.GetStream())
            {
                byte[] buf = new byte[64];
                int n = await ns1.ReadAsync(buf, cts.Token);
                await ns1.WriteAsync(buf.AsMemory(0, n), cts.Token);
            }

            // Connection 2: Plain HTTP GET verifying Proxy-Authorization was stripped
            using (TcpClient c2 = await echoListener.AcceptTcpClientAsync(cts.Token))
            using (NetworkStream ns2 = c2.GetStream())
            {
                byte[] buf = new byte[4096];
                int n = await ns2.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                bool hasProxyAuth = req.Contains("Proxy-Authorization", StringComparison.OrdinalIgnoreCase);
                bool hasConnClose = req.Contains("Connection: close", StringComparison.OrdinalIgnoreCase);
                string body = hasProxyAuth ? "LEAKED" : (hasConnClose ? "CLEAN_CLOSE" : "NO_CLOSE");
                string resp = $"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                await ns2.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
            }
        }, cts.Token);

        var directRouter = TrafficRouter.CreateFromData(
            bypassLan: false,
            bypassCn: false,
            [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }],
            cnData: null);
        using var server = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: null,
            Router: directRouter,
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));

        string validAuth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

        // 1. Missing auth -> 407
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n"), cts.Token);
            string resp = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("407 Proxy Authentication Required", resp, StringComparison.Ordinal);
        }

        // 2. Valid auth CONNECT -> 200 + echo
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {validAuth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
            byte[] payload = Encoding.ASCII.GetBytes("tunnel-ok");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("tunnel-ok", Encoding.ASCII.GetString(resp));
        }

        // 3. Plain HTTP forward strips Proxy-Authorization
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"GET http://127.0.0.1:{echoPort}/ping HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {validAuth}\r\nConnection: close\r\n\r\n"), cts.Token);
            using var ms = new MemoryStream();
            await ns.CopyToAsync(ms, cts.Token);
            string fullResp = Encoding.ASCII.GetString(ms.ToArray());
            Assert.EndsWith("CLEAN_CLOSE", fullResp, StringComparison.Ordinal);
        }

        // 4. Reject rule returns 403
        server.SetRoute(BrowserProxyServer.DefaultRouteKey, new BrowserProxyRoute(
            Proxy: null,
            Router: TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Reject }],
                cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {validAuth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("403 Forbidden", hdr, StringComparison.Ordinal);
        }

        await serveEcho;
    }

    [Fact]
    public async Task BrowserProxyServer_Socks5_SupportsMultiContainerRoutesWithPerContainerCredentials()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        Task serveEcho = Task.Run(async () =>
        {
            using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] buf = new byte[64];
            int n = await ns.ReadAsync(buf, cts.Token);
            await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
        }, cts.Token);

        using var server = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: null,
            Router: TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Reject }],
                cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));

        server.SetRoute("firefox-container-1", new BrowserProxyRoute(
            Proxy: null,
            Router: TrafficRouter.CreateFromData(
                bypassLan: false,
                bypassCn: false,
                [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }],
                cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));

        // 1. Wrong password fails auth (0x01)
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] authRep = await Socks5AuthenticateAsync(ns, server.FormatUsername(), "wrong-password", cts.Token);
            Assert.Equal(0x01, authRep[1]);
        }

        // 2. Default route rejects 127.0.0.1 (0x02)
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] authRep = await Socks5AuthenticateAsync(ns, server.FormatUsername(), server.Password, cts.Token);
            Assert.Equal(0x00, authRep[1]);
            byte rep = await Socks5ConnectIpv4Async(ns, IPAddress.Loopback, echoPort, cts.Token);
            Assert.Equal(0x02, rep);
        }

        // 3. Container route allows 127.0.0.1 direct echo (0x00)
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] authRep = await Socks5AuthenticateAsync(ns, server.FormatUsername("firefox-container-1"), server.Password, cts.Token);
            Assert.Equal(0x00, authRep[1]);
            byte rep = await Socks5ConnectIpv4Async(ns, IPAddress.Loopback, echoPort, cts.Token);
            Assert.Equal(0x00, rep);

            byte[] payload = Encoding.ASCII.GetBytes("container-ok");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("container-ok", Encoding.ASCII.GetString(resp));
        }

        await serveEcho;
    }

    [Fact]
    public async Task BrowserProxyServer_RejectsSelfLoopConnection()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new BrowserProxyServer();
        string validAuth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

        foreach (string target in new[] { $"127.0.0.1:{server.Port}", $"[::1]:{server.Port}", $"0.0.0.0:{server.Port}" })
        {
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {validAuth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("403 Forbidden", hdr, StringComparison.Ordinal);
        }
        Assert.Equal(3, server.GetStats().RejectedCount);
    }

    [Fact]
    public async Task NativeMessagingFraming_RoundTripsJsonAndRejectsOversizedFrames()
    {
        using var ms = new MemoryStream();
        using var writeLock = new SemaphoreSlim(1, 1);
        const string sample = """{"id":"1","ok":true,"data":{"msg":"你好"}}""";
        await NativeMessagingFraming.WriteMessageAsync(ms, sample, writeLock, CancellationToken.None);
        ms.Position = 0;

        string? read = await NativeMessagingFraming.ReadMessageAsync(ms, CancellationToken.None);
        Assert.Equal(sample, read);
        Assert.Null(await NativeMessagingFraming.ReadMessageAsync(ms, CancellationToken.None));

        byte[] badLen = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(badLen, NativeMessagingFraming.MaxMessageBytes + 1u);
        using var badStream = new MemoryStream(badLen);
        await Assert.ThrowsAsync<InvalidDataException>(() => NativeMessagingFraming.ReadMessageAsync(badStream, CancellationToken.None));
    }

    [Fact]
    public async Task NativeMessagingHostRunner_HandlesStateRoutingAndSanitizesCredentials()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmHost_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            var secretProxy = new ProxyProfile
            {
                Name = "SecretNode",
                Protocol = ProxyProtocol.Socks5,
                Host = "proxy.example.com",
                Port = 1080,
                Username = "secret-user",
                Password = "super-secret-password",
                Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555" }
            };
            cfgSvc.Save(new AppConfig { Proxies = [secretProxy], BypassGlobalTun = false });

            using var host = new NativeMessagingHostRunner(tempDir);

            string pingJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"ping"}""");
            using (JsonDocument doc = JsonDocument.Parse(pingJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.True(doc.RootElement.GetProperty("data").GetProperty("localProxy").GetProperty("port").GetInt32() > 0);
            }

            string stateJson = await host.HandleMessageJsonAsync("""{"id":"2","type":"getState"}""");
            Assert.DoesNotContain("super-secret-password", stateJson, StringComparison.Ordinal);
            Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", stateJson, StringComparison.Ordinal);
            Assert.Contains("SecretNode", stateJson, StringComparison.Ordinal);

            string setRouteJson = await host.HandleMessageJsonAsync($$"""
                {"id":"3","type":"setRoute","routeKey":"firefox-container-2","enabled":true,"proxyId":"{{secretProxy.Id:D}}","bypassCn":true,"bypassLan":true}
                """);
            using (JsonDocument doc = JsonDocument.Parse(setRouteJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                string user = doc.RootElement.GetProperty("data").GetProperty("localProxy").GetProperty("username").GetString()!;
                Assert.EndsWith(":firefox-container-2", user, StringComparison.Ordinal);
                Assert.True(doc.RootElement.GetProperty("data").GetProperty("containerRoutes").TryGetProperty("firefox-container-2", out _));
            }

            string clearJson = await host.HandleMessageJsonAsync("""{"id":"4","type":"clearContainerRoute","routeKey":"firefox-container-2"}""");
            using (JsonDocument doc = JsonDocument.Parse(clearJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.False(doc.RootElement.GetProperty("data").GetProperty("containerRoutes").TryGetProperty("firefox-container-2", out _));
            }
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task NativeMessagingHostRunner_RefreshSubscriptions_FetchesMergesPersistsAndNeverLeaksUrl()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmSub_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task serveSub = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = client.GetStream();
            byte[] req = new byte[4096];
            _ = await ns.ReadAsync(req, cts.Token);
            string rawList = "socks5://u:subpass@198.51.100.10:1080#SubNode1\n";
            string body = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawList));
            byte[] bodyBytes = Encoding.ASCII.GetBytes(body);
            string header =
                $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSubscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1893456000\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
            await ns.WriteAsync(bodyBytes, cts.Token);
        }, cts.Token);

        try
        {
            string secretUrl = $"http://127.0.0.1:{port}/sub?secret-sub-token=XYZ999";
            var sub = new ProxySubscription
            {
                Name = "TestSub",
                Url = secretUrl,
                GroupName = "SubGroup"
            };
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgSvc.Save(new AppConfig { Subscriptions = [sub], BypassGlobalTun = false });

            using var host = new NativeMessagingHostRunner(tempDir);

            // getState & getSubscriptions must never expose subscription URL/token
            string stateJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"getState"}""", cts.Token);
            Assert.DoesNotContain("secret-sub-token=XYZ999", stateJson, StringComparison.Ordinal);
            Assert.Contains("TestSub", stateJson, StringComparison.Ordinal);

            string subsJson = await host.HandleMessageJsonAsync("""{"id":"2","type":"getSubscriptions"}""", cts.Token);
            Assert.DoesNotContain("secret-sub-token=XYZ999", subsJson, StringComparison.Ordinal);
            Assert.Contains("TestSub", subsJson, StringComparison.Ordinal);

            // refreshSubscriptions fetches, merges, persists to config.json, and sanitizes credentials
            string refreshJson = await host.HandleMessageJsonAsync("""{"id":"3","type":"refreshSubscriptions"}""", cts.Token);
            Assert.DoesNotContain("secret-sub-token=XYZ999", refreshJson, StringComparison.Ordinal);
            Assert.DoesNotContain("subpass", refreshJson, StringComparison.Ordinal);
            using (JsonDocument doc = JsonDocument.Parse(refreshJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                JsonElement data = doc.RootElement.GetProperty("data");
                Assert.Equal(1, data.GetProperty("succeeded").GetInt32());
                Assert.Equal(0, data.GetProperty("failed").GetInt32());
                Assert.Equal(1, data.GetProperty("totalAdded").GetInt32());
                Assert.Contains("SubNode1", data.GetProperty("state").GetProperty("proxies").GetRawText(), StringComparison.Ordinal);
                JsonElement subEl = data.GetProperty("state").GetProperty("subscriptions")[0];
                Assert.Equal(1024, subEl.GetProperty("uploadBytes").GetInt64());
                Assert.Equal(2048, subEl.GetProperty("downloadBytes").GetInt64());
                Assert.Equal(1048576, subEl.GetProperty("totalBytes").GetInt64());
                Assert.Equal(1893456000, subEl.GetProperty("expireUnixSeconds").GetInt64());
            }

            AppConfig persisted = cfgSvc.Load();
            Assert.Contains(persisted.Proxies, p => p.Name == "SubNode1" && p.GroupName == "SubGroup" && p.SubscriptionId == sub.Id);
            await serveSub;
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task NativeMessagingHostRunner_SiteRules_EvaluateSetAndRemoveImmediatelyAffectRouting()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmSite_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            var proxy = new ProxyProfile { Name = "Node1", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.1", Port = 1080 };
            cfgSvc.Save(new AppConfig { Proxies = [proxy], BypassGlobalTun = false });

            using var host = new NativeMessagingHostRunner(tempDir);
            await host.HandleMessageJsonAsync($$"""
                {"id":"0","type":"setRoute","routeKey":"default","enabled":true,"proxyId":"{{proxy.Id:D}}","bypassCn":false,"bypassLan":true}
                """);

            string evalJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"evaluateHost","host":"sub.example.com"}""");
            using (JsonDocument doc = JsonDocument.Parse(evalJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                JsonElement data = doc.RootElement.GetProperty("data");
                Assert.Equal("DomainSuffix", data.GetProperty("suggestedType").GetString());
                Assert.Equal("example.com", data.GetProperty("suggestedPattern").GetString());
                Assert.True(!data.TryGetProperty("matchedRule", out JsonElement mr) || mr.ValueKind == JsonValueKind.Null);
            }

            string evalCn = await host.HandleMessageJsonAsync("""{"id":"1b","type":"evaluateHost","host":"a.b.example.com.cn"}""");
            using (JsonDocument doc = JsonDocument.Parse(evalCn))
            {
                Assert.Equal("example.com.cn", doc.RootElement.GetProperty("data").GetProperty("suggestedPattern").GetString());
            }

            string setRejectJson = await host.HandleMessageJsonAsync("""
                {"id":"2","type":"setSiteRule","pattern":"example.com","ruleType":"DomainSuffix","action":"Reject","host":"sub.example.com"}
                """);
            string ruleId;
            using (JsonDocument doc = JsonDocument.Parse(setRejectJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                JsonElement data = doc.RootElement.GetProperty("data");
                ruleId = data.GetProperty("rule").GetProperty("id").GetString()!;
                Assert.Equal("Reject", data.GetProperty("evaluation").GetProperty("action").GetString());
                Assert.Equal("Rule", data.GetProperty("evaluation").GetProperty("reason").GetString());
                Assert.Equal(1, data.GetProperty("routingRuleCount").GetInt32());
            }

            // Updating same rule replaces action instead of duplicating
            string setDirectJson = await host.HandleMessageJsonAsync("""
                {"id":"3","type":"setSiteRule","pattern":"example.com","ruleType":"DomainSuffix","action":"Direct","host":"sub.example.com"}
                """);
            using (JsonDocument doc = JsonDocument.Parse(setDirectJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.Equal("Direct", doc.RootElement.GetProperty("data").GetProperty("evaluation").GetProperty("action").GetString());
                Assert.Equal(1, doc.RootElement.GetProperty("data").GetProperty("routingRuleCount").GetInt32());
            }

            AppConfig saved = cfgSvc.Load();
            Assert.Single(saved.RoutingRules);
            Assert.Equal(RoutingAction.Direct, saved.RoutingRules[0].Action);

            string removeJson = await host.HandleMessageJsonAsync($$"""
                {"id":"4","type":"removeSiteRule","ruleId":"{{ruleId}}","host":"sub.example.com"}
                """);
            using (JsonDocument doc = JsonDocument.Parse(removeJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.True(doc.RootElement.GetProperty("data").GetProperty("removed").GetBoolean());
                JsonElement evalEl = doc.RootElement.GetProperty("data").GetProperty("evaluation");
                Assert.True(!evalEl.TryGetProperty("matchedRule", out JsonElement mr) || mr.ValueKind == JsonValueKind.Null);
                Assert.Equal(0, doc.RootElement.GetProperty("data").GetProperty("routingRuleCount").GetInt32());
            }

            Assert.Empty(cfgSvc.Load().RoutingRules);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public Task MainViewModel_ConfigHotReload_SyncsExternalChangesAndIgnoresSelfSave() =>
        WpfTestHost.WithViewModelAsync((vm, cfgSvc) =>
        {
            vm.SaveConfiguration();
            Assert.False(vm.ReloadExternalConfigChanges());

            vm.StartConfigWatcher();

            // Simulate external write (e.g. from Native Messaging Host)
            var externalCfg = cfgSvc.Load();
            externalCfg.Proxies.Add(new ProxyProfile
            {
                Name = "ExternalNode",
                Protocol = ProxyProtocol.Socks5,
                Host = "203.0.113.5",
                Port = 1080
            });
            externalCfg.Subscriptions.Add(new ProxySubscription
            {
                Name = "ExternalSub",
                Url = "https://example.com/sub"
            });
            externalCfg.RoutingRules.Add(new RoutingRule
            {
                Type = RoutingRuleType.DomainSuffix,
                Pattern = "hot-reload.example",
                Action = RoutingAction.Direct
            });
            var externalWriter = new ConfigService(cfgSvc.ConfigPath);
            externalWriter.Save(externalCfg);

            // Pump WPF dispatcher synchronously while waiting up to 3s for FileSystemWatcher + 250ms debounce
            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (DateTime.UtcNow < deadline &&
                   (!vm.Proxies.Any(p => p.Name == "ExternalNode") ||
                    !vm.Subscriptions.Any(s => s.Name == "ExternalSub") ||
                    !vm.RoutingRules.Any(r => r.Pattern == "hot-reload.example")))
            {
                Thread.Sleep(50);
                var frame = new System.Windows.Threading.DispatcherFrame();
                System.Windows.Threading.Dispatcher.CurrentDispatcher.BeginInvoke(
                    System.Windows.Threading.DispatcherPriority.Background,
                    new Action(() => frame.Continue = false));
                System.Windows.Threading.Dispatcher.PushFrame(frame);
            }

            Assert.Contains(vm.Proxies, p => p.Name == "ExternalNode");
            Assert.Contains(vm.Subscriptions, s => s.Name == "ExternalSub");
            Assert.Contains(vm.RoutingRules, r => r.Pattern == "hot-reload.example");
        }, seedEmptyConfig: true, prefix: "AppProxy_HotReload_");

    [Fact]
    public void NativeMessagingHostRunner_RedactUrlSecrets_StripsRedirectAndQueryTokens()
    {
        const string subUrl = "https://sub.example.com/api/v1?token=TOPSECRET";
        string msg1 = $"Failed fetching {subUrl}";
        Assert.DoesNotContain("TOPSECRET", NativeMessagingHostRunner.RedactUrlSecrets(msg1, subUrl), StringComparison.Ordinal);

        const string msg2 = "Redirected to https://user:pass@cdn.example.net/list?auth=ABC123#frag failed";
        string redacted2 = NativeMessagingHostRunner.RedactUrlSecrets(msg2, subUrl);
        Assert.DoesNotContain("user:pass", redacted2, StringComparison.Ordinal);
        Assert.DoesNotContain("ABC123", redacted2, StringComparison.Ordinal);
        Assert.DoesNotContain("frag", redacted2, StringComparison.Ordinal);
        Assert.Contains("[redacted]", redacted2, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NativeMessagingHostRunner_AutoSyncsExternalConfigEditsToLiveProxyServer()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmAutoSync_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            var proxy = new ProxyProfile { Name = "Node1", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.1", Port = 1080 };
            cfgSvc.Save(new AppConfig { Proxies = [proxy], BypassGlobalTun = false });

            using var host = new NativeMessagingHostRunner(tempDir);
            string setRouteJson = await host.HandleMessageJsonAsync($$"""
                {"id":"0","type":"setRoute","routeKey":"default","enabled":false,"proxyId":"{{proxy.Id:D}}","bypassCn":false,"bypassLan":false}
                """, cts.Token);
            string user;
            string pass;
            using (JsonDocument doc = JsonDocument.Parse(setRouteJson))
            {
                JsonElement lp = doc.RootElement.GetProperty("data").GetProperty("localProxy");
                user = lp.GetProperty("username").GetString()!;
                pass = lp.GetProperty("password").GetString()!;
            }

            // External desktop edit writes a Reject rule without calling reloadConfig on the host
            AppConfig external = cfgSvc.Load();
            external.RoutingRules.Add(new RoutingRule
            {
                Type = RoutingRuleType.IpCidr,
                Pattern = "127.0.0.1/32",
                Action = RoutingAction.Reject
            });
            new ConfigService(AppPaths.GetConfigFilePath(tempDir)).Save(external);

            // getState auto-detects config hash change and refreshes live BrowserProxyServer + snapshot
            string stateJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"getState"}""", cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(stateJson))
            {
                Assert.Equal(1, doc.RootElement.GetProperty("data").GetProperty("routingRuleCount").GetInt32());
            }

            // 1. evaluateHost still shows Reject rule decision even when proxyEnabled is false
            string evalJson = await host.HandleMessageJsonAsync("""{"id":"2","type":"evaluateHost","host":"127.0.0.1"}""", cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(evalJson))
            {
                JsonElement data = doc.RootElement.GetProperty("data");
                Assert.False(data.GetProperty("proxyEnabled").GetBoolean());
                Assert.Equal("Reject", data.GetProperty("action").GetString());
                Assert.Equal("Rule", data.GetProperty("reason").GetString());
            }

            // 2. Enable route and verify live proxy server enforces externally added Reject rule
            await host.HandleMessageJsonAsync($$"""
                {"id":"3","type":"setRoute","routeKey":"default","enabled":true,"proxyId":"{{proxy.Id:D}}","bypassCn":false,"bypassLan":false}
                """, cts.Token);
            string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, host.LocalProxyPort, cts.Token);
            using NetworkStream ns = client.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
            string resp = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("403 Forbidden", resp, StringComparison.Ordinal);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public Task MainViewModel_ReloadExternalConfigChanges_HandlesDuplicateProxyIdsSafely() =>
        WpfTestHost.WithViewModelAsync((vm, cfgSvc) =>
        {
            Guid dupId = Guid.NewGuid();
            var cfg = cfgSvc.Load();
            cfg.Proxies.Add(new ProxyProfile { Id = dupId, Name = "DupFirst", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.1", Port = 1080 });
            cfg.Proxies.Add(new ProxyProfile { Id = dupId, Name = "DupSecond", Protocol = ProxyProtocol.Socks5, Host = "198.51.100.2", Port = 1081 });
            new ConfigService(cfgSvc.ConfigPath).Save(cfg);

            Assert.True(vm.ReloadExternalConfigChanges());
            Assert.Single(vm.Proxies, p => p.Id == dupId);
        }, seedEmptyConfig: true, prefix: "AppProxy_DupReload_");

    [Fact]
    public void NativeMessagingRegistryService_RegisterAutoRepairsMovedPortableDirAndUnregisterRespectsOwnership()
    {
        string dirA = Path.Combine(Path.GetTempPath(), $"AppProxy_NmDirA_{Guid.NewGuid():N}");
        string dirB = Path.Combine(Path.GetTempPath(), $"AppProxy_NmDirB_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);
        var store = new InMemoryRegistryStore();

        try
        {
            NativeMessagingStatus regA = NativeMessagingRegistryService.Register(
                dirA, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], store);
            int expectedKeyCount = NativeMessagingRegistryService.ChromiumRegistrySubKeys.Length +
                                   NativeMessagingRegistryService.FirefoxRegistrySubKeys.Length;
            Assert.True(regA.IsRegistered);
            Assert.True(regA.IsPathCurrent);
            Assert.Equal(expectedKeyCount, store.Values.Count);

            string chromiumJson = File.ReadAllText(AppPaths.GetNativeHostChromiumManifestPath(dirA));
            Assert.Contains($"chrome-extension://{NativeMessagingRegistryService.DefaultChromiumExtensionId}/", chromiumJson);
            Assert.Contains("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", chromiumJson);

            string firefoxJson = File.ReadAllText(AppPaths.GetNativeHostFirefoxManifestPath(dirA));
            Assert.Contains(NativeMessagingRegistryService.DefaultFirefoxExtensionId, firefoxJson);

            // Unregister from dirB with onlyIfOwnedByBaseDir=true must NOT remove dirA's registration
            Assert.False(NativeMessagingRegistryService.Unregister(dirB, onlyIfOwnedByBaseDir: true, store));
            Assert.Equal(expectedKeyCount, store.Values.Count);

            // Moving portable folder to dirB auto-repairs registry and preserves extra allowed origin
            NativeMessagingStatus staleB = NativeMessagingRegistryService.GetStatus(dirB, store);
            Assert.True(staleB.IsRegistered);
            Assert.False(staleB.IsPathCurrent);

            Assert.True(NativeMessagingRegistryService.SyncRegistrationIfMoved(dirB, store));
            NativeMessagingStatus repairedB = NativeMessagingRegistryService.GetStatus(dirB, store);
            Assert.True(repairedB.IsPathCurrent);
            string repairedJson = File.ReadAllText(AppPaths.GetNativeHostChromiumManifestPath(dirB));
            Assert.Contains("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", repairedJson);

            // Missing single browser key (Firefox) must report IsPathCurrent == false and Sync repairs all expected keys
            store.DeleteKeyTree(NativeMessagingRegistryService.FirefoxRegistrySubKey);
            NativeMessagingStatus partial = NativeMessagingRegistryService.GetStatus(dirB, store);
            Assert.True(partial.IsRegistered);
            Assert.False(partial.IsPathCurrent);
            Assert.True(NativeMessagingRegistryService.SyncRegistrationIfMoved(dirB, store));
            Assert.True(NativeMessagingRegistryService.GetStatus(dirB, store).IsPathCurrent);
            Assert.Equal(expectedKeyCount, store.Values.Count);

            // Owned unregister removes keys and manifests
            Assert.True(NativeMessagingRegistryService.Unregister(dirB, onlyIfOwnedByBaseDir: true, store));
            Assert.Empty(store.Values);
            Assert.False(File.Exists(AppPaths.GetNativeHostChromiumManifestPath(dirB)));
            Assert.False(File.Exists(AppPaths.GetNativeHostFirefoxManifestPath(dirB)));
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(dirA);
            TestProcessHelper.DeleteDirSafe(dirB);
        }
    }

    [Fact]
    public void ExtensionAssets_ManifestsAreValidAndMatchCoreConstants()
    {
        string repoRoot = TestProcessHelper.ResolveRepoRoot();
        string chromiumDir = Path.Combine(repoRoot, "extension", "chromium");
        string firefoxDir = Path.Combine(repoRoot, "extension", "firefox");

        using (JsonDocument cDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(chromiumDir, "manifest.json"))))
        {
            JsonElement root = cDoc.RootElement;
            Assert.Equal(3, root.GetProperty("manifest_version").GetInt32());
            string keyB64 = root.GetProperty("key").GetString()!;
            byte[] hash = SHA256.HashData(Convert.FromBase64String(keyB64));
            var sb = new StringBuilder(32);
            for (int i = 0; i < 16; i++)
            {
                sb.Append((char)('a' + ((hash[i] >> 4) & 0xF)));
                sb.Append((char)('a' + (hash[i] & 0xF)));
            }
            Assert.Equal(NativeMessagingRegistryService.DefaultChromiumExtensionId, sb.ToString());

            Assert.True(File.Exists(Path.Combine(chromiumDir, root.GetProperty("background").GetProperty("service_worker").GetString()!)));
            Assert.True(File.Exists(Path.Combine(chromiumDir, root.GetProperty("action").GetProperty("default_popup").GetString()!)));
            foreach (JsonProperty icon in root.GetProperty("icons").EnumerateObject())
            {
                Assert.True(File.Exists(Path.Combine(chromiumDir, icon.Value.GetString()!)));
            }
        }

        using (JsonDocument fDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(firefoxDir, "manifest.json"))))
        {
            JsonElement root = fDoc.RootElement;
            Assert.Equal(3, root.GetProperty("manifest_version").GetInt32());
            string geckoId = root.GetProperty("browser_specific_settings").GetProperty("gecko").GetProperty("id").GetString()!;
            Assert.Equal(NativeMessagingRegistryService.DefaultFirefoxExtensionId, geckoId);

            string[] requiredData = root.GetProperty("browser_specific_settings")
                .GetProperty("gecko")
                .GetProperty("data_collection_permissions")
                .GetProperty("required")
                .EnumerateArray()
                .Select(e => e.GetString() ?? string.Empty)
                .ToArray();
            Assert.Contains("none", requiredData);

            string[] ffPerms = root.GetProperty("permissions")
                .EnumerateArray()
                .Select(e => e.GetString() ?? string.Empty)
                .ToArray();
            Assert.Contains("alarms", ffPerms);

            foreach (JsonElement script in root.GetProperty("background").GetProperty("scripts").EnumerateArray())
            {
                Assert.True(File.Exists(Path.Combine(firefoxDir, script.GetString()!)));
            }
            Assert.True(File.Exists(Path.Combine(firefoxDir, root.GetProperty("action").GetProperty("default_popup").GetString()!)));
            foreach (JsonProperty icon in root.GetProperty("icons").EnumerateObject())
            {
                Assert.True(File.Exists(Path.Combine(firefoxDir, icon.Value.GetString()!)));
            }
        }

        // Neither extension may use innerHTML (AMO static review / XSS hardening)
        foreach (string jsPath in new[]
        {
            Path.Combine(chromiumDir, "background.js"),
            Path.Combine(chromiumDir, "popup.js"),
            Path.Combine(firefoxDir, "background.js"),
            Path.Combine(firefoxDir, "popup.js")
        })
        {
            Assert.DoesNotContain("innerHTML", File.ReadAllText(jsPath), StringComparison.Ordinal);
        }
    }

    [Fact]
    public Task SettingsPageView_RendersBrowserExtensionCardWithoutBindingErrors() =>
        WpfTestHost.WithViewModelAsync((vm, _) => WpfTestHost.WithBindingTraceGuard(() =>
        {
            var settingsView = new SettingsPageView();
            Window win = WpfTestHost.CreateHiddenWindow(vm, settingsView);
            try
            {
                win.Show();
                WpfTestHost.UpdateLayout(win);
                Assert.IsType<Wpf.Ui.Controls.Button>(settingsView.FindName("NativeHostRegisterButton"));
                Assert.IsType<Wpf.Ui.Controls.Button>(settingsView.FindName("SharedProxyToggleButton"));
                Assert.Empty(WpfTestHost.Descendants(settingsView).OfType<InfoBar>());
            }
            finally
            {
                win.Close();
            }
        }), seedEmptyConfig: true, prefix: "AppProxy_ExtSettings_");

    [Fact]
    public async Task SharedProxyHostService_LoopbackNoAuthAndLanEnforcedAuth_WorksEndToEnd()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        Task serveEcho = Task.Run(async () =>
        {
            for (int i = 0; i < 3; i++)
            {
                using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = c.GetStream();
                byte[] buf = new byte[64];
                int n = await ns.ReadAsync(buf, cts.Token);
                await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
            }
        }, cts.Token);

        using var svc = new SharedProxyHostService();
        var cfg = new AppConfig
        {
            BypassGlobalTun = false,
            RoutingRules =
            [
                new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }
            ]
        };

        // 1. Loopback-only No-Auth mode: HTTP CONNECT & SOCKS5 0x00 both succeed without credentials
        svc.Start(new SharedProxySettings(0, null, BypassCn: false, AllowLan: false, RequireAuth: false, "", ""), cfg);
        Assert.True(svc.IsRunning);
        Assert.False(svc.EffectiveRequireAuth);
        int localPort = svc.ListeningPort;

        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
            byte[] payload = Encoding.ASCII.GetBytes("cli-http");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("cli-http", Encoding.ASCII.GetString(resp));
        }

        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cts.Token);
            byte[] greet = new byte[2];
            await TestProcessHelper.ReadExactAsync(ns, greet, cts.Token);
            Assert.Equal(0x00, greet[1]);
            Assert.Equal(0x00, await Socks5ConnectIpv4Async(ns, IPAddress.Loopback, echoPort, cts.Token));
            byte[] payload = Encoding.ASCII.GetBytes("cli-socks");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("cli-socks", Encoding.ASCII.GetString(resp));
        }

        // 2. Hot-update routing to Reject keeps listening port and blocks non-LAN target immediately
        cfg.RoutingRules = [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "198.51.100.1/32", Action = RoutingAction.Reject }];
        svc.UpdateRouting(new SharedProxySettings(0, null, BypassCn: false, AllowLan: false, RequireAuth: false, "", ""), cfg);
        Assert.Equal(localPort, svc.ListeningPort);
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, localPort, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes("CONNECT 198.51.100.1:443 HTTP/1.1\r\nHost: 198.51.100.1:443\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("403 Forbidden", hdr, StringComparison.Ordinal);
        }

        // 3. AllowLan MUST force authentication even if RequireAuth=false
        cfg.RoutingRules = [new RoutingRule { Type = RoutingRuleType.IpCidr, Pattern = "127.0.0.1/32", Action = RoutingAction.Direct }];
        svc.Start(new SharedProxySettings(0, null, BypassCn: false, AllowLan: true, RequireAuth: false, "lanuser", "lan:pass"), cfg);
        Assert.True(svc.EffectiveRequireAuth);
        int lanPort = svc.ListeningPort;

        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, lanPort, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("407 Proxy Authentication Required", hdr, StringComparison.Ordinal);
        }

        string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes("lanuser:lan:pass"));
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, lanPort, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
            byte[] payload = Encoding.ASCII.GetBytes("lan-ok");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("lan-ok", Encoding.ASCII.GetString(resp));
        }

        // 4. CLI command helper URL-encodes credentials
        string ps = SharedProxyHostService.BuildCliCommand("powershell", lanPort, true, "lanuser", "lan:pass");
        string bash = SharedProxyHostService.BuildCliCommand("bash", lanPort, true, "lanuser", "lan:pass");
        string git = SharedProxyHostService.BuildCliCommand("git", lanPort, false, null, null);
        Assert.Contains("lanuser:lan%3Apass@127.0.0.1:", ps, StringComparison.Ordinal);
        Assert.Contains("export http_proxy=", bash, StringComparison.Ordinal);
        Assert.Contains($"git config --global http.proxy \"http://127.0.0.1:{lanPort}\"", git, StringComparison.Ordinal);

        await serveEcho;
    }

    [Fact]
    public void BrowserProxyServer_BlocksRemoteClientLoopbackAndLanSelfLoop()
    {
        var route = new BrowserProxyRoute(
            Proxy: null,
            Router: TrafficRouter.CreateFromData(bypassLan: true, bypassCn: false, customRules: null, cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null);
        using var server = new BrowserProxyServer(route, new BrowserProxyServerOptions(
            ListenAddress: IPAddress.Any,
            ListenPort: 0,
            RequireAuth: true,
            Username: "lanuser",
            Password: "secret"));

        IPAddress remoteClient = IPAddress.Parse("192.168.1.99");
        Assert.True(server.IsTargetBlockedForClient(remoteClient, "127.0.0.1", 8080, IPAddress.Loopback, out string r1));
        Assert.Equal("RemoteLoopbackBlocked", r1);
        Assert.True(server.IsTargetBlockedForClient(remoteClient, "localhost", 8080, null, out string r2));
        Assert.Equal("RemoteLoopbackBlocked", r2);
        Assert.True(server.IsTargetBlockedForClient(remoteClient, "::1", 8080, IPAddress.IPv6Loopback, out string r3));
        Assert.Equal("RemoteLoopbackBlocked", r3);

        Assert.False(server.IsTargetBlockedForClient(IPAddress.Loopback, "127.0.0.1", 8080, IPAddress.Loopback, out _));
        Assert.True(server.IsTargetBlockedForClient(IPAddress.Loopback, "127.0.0.1", server.Port, IPAddress.Loopback, out string rSelf));
        Assert.Equal("SelfLoop", rSelf);

        IPAddress? localLanIp = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
        if (localLanIp is not null)
        {
            Assert.True(server.IsTargetBlockedForClient(remoteClient, localLanIp.ToString(), server.Port, localLanIp, out string rLanSelf));
            Assert.Equal("SelfLoop", rLanSelf);
        }
    }

    [Fact]
    public async Task BrowserProxyServer_HttpBasicAuth_ValidatesUsernameAndSupportsMultiRoute()
    {
        var route = new BrowserProxyRoute(
            Proxy: null,
            Router: TrafficRouter.CreateFromData(bypassLan: true, bypassCn: false, customRules: null, cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null);

        Assert.Throws<ArgumentException>(() => new BrowserProxyServer(route, new BrowserProxyServerOptions(
            ListenAddress: IPAddress.Loopback,
            ListenPort: 0,
            RequireAuth: true,
            Username: "bad:user",
            Password: "secret")));

        using (var svc = new SharedProxyHostService())
        {
            Assert.Throws<ArgumentException>(() => svc.Start(
                new SharedProxySettings(0, null, false, false, true, "bad:user", "secret"),
                new AppConfig()));
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        Task serveEcho = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = c.GetStream();
                byte[] buf = new byte[32];
                int n = await ns.ReadAsync(buf, cts.Token);
                await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
            }
        }, cts.Token);

        using var server = new BrowserProxyServer(route, new BrowserProxyServerOptions(
            ListenAddress: IPAddress.Loopback,
            ListenPort: 0,
            RequireAuth: true,
            Username: "token",
            Password: "pass:colon"));
        server.SetRoute("work", route);

        foreach (string user in new[] { "token", server.FormatUsername("work") })
        {
            string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:pass:colon"));
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
            byte[] payload = Encoding.ASCII.GetBytes("ok");
            await ns.WriteAsync(payload, cts.Token);
            byte[] resp = new byte[payload.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("ok", Encoding.ASCII.GetString(resp));
        }

        await serveEcho;

        // Wait briefly for the server's accept task to release its active connection counter after EOF.
        var drainDeadline = DateTime.UtcNow.AddSeconds(1);
        while (server.GetCounters().ActiveConnections > 0 && DateTime.UtcNow < drainDeadline)
        {
            await Task.Delay(10, cts.Token);
        }

        BrowserProxyCounters counters = server.GetCounters();
        BrowserProxyStats stats = server.GetStats();
        Assert.Equal(stats.ActiveConnections, counters.ActiveConnections);
        Assert.Equal(stats.TotalConnections, counters.TotalConnections);
        Assert.Equal(stats.DirectCount, counters.DirectCount);
        Assert.Equal(stats.ProxyCount, counters.ProxyCount);
        Assert.Equal(stats.RejectedCount, counters.RejectedCount);
    }

    [Fact]
    public void SharedProxyHostService_PortConflictOnUpdate_PreservesExistingListener()
    {
        using var blocker = new TcpListener(IPAddress.Loopback, 0);
        blocker.Start();
        int occupiedPort = ((IPEndPoint)blocker.LocalEndpoint).Port;

        using var svc = new SharedProxyHostService();
        var cfg = new AppConfig { BypassGlobalTun = false };
        svc.Start(new SharedProxySettings(0, null, false, false, false, "", ""), cfg);
        int originalPort = svc.ListeningPort;
        Assert.True(svc.IsRunning);
        Assert.True(originalPort > 0);

        Assert.Throws<SocketException>(() =>
            svc.UpdateRouting(new SharedProxySettings(occupiedPort, null, false, false, false, "", ""), cfg));

        Assert.True(svc.IsRunning);
        Assert.Equal(originalPort, svc.ListeningPort);
    }

    [Fact]
    public async Task BrowserProxyServer_RejectsUnspecifiedAddressOnAnyPort()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new BrowserProxyServer();
        string validAuth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));
        int otherPort = server.Port == 65530 ? 65531 : server.Port + 1;

        foreach (string target in new[] { $"0.0.0.0:{otherPort}", $"[::]:{otherPort}" })
        {
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {validAuth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("403 Forbidden", hdr, StringComparison.Ordinal);
        }

        Assert.Equal(2, server.GetStats().RejectedCount);
        Assert.All(server.GetStats().RecentRequests, r => Assert.Equal("UnspecifiedAddressBlocked", r.Reason));
    }

    [Fact]
    public async Task BrowserProxyServer_BlocksDnsRebindingToLoopbackAndUnspecified()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var directRouter = TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, [], cnData: null);
        using var server = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: null,
            Router: directRouter,
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));
        string validAuth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

        foreach (IPAddress rebindIp in new[] { IPAddress.Loopback, IPAddress.Any, IPAddress.IPv6Loopback })
        {
            server.DnsResolverOverride = (_, _) => Task.FromResult(new[] { rebindIp });

            // HTTP CONNECT
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
                using NetworkStream ns = c.GetStream();
                await ns.WriteAsync(Encoding.ASCII.GetBytes(
                    $"CONNECT rebind.attacker.test:8080 HTTP/1.1\r\nHost: rebind.attacker.test:8080\r\nProxy-Authorization: Basic {validAuth}\r\n\r\n"), cts.Token);
                string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
                Assert.Contains("403 Forbidden", hdr, StringComparison.Ordinal);
            }

            // SOCKS5 DOMAIN CONNECT
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
                using NetworkStream ns = c.GetStream();
                byte[] authRep = await Socks5AuthenticateAsync(ns, server.FormatUsername(), server.Password, cts.Token);
                Assert.Equal(0x00, authRep[1]);
                byte rep = await Socks5ConnectDomainAsync(ns, "rebind.attacker.test", 8080, cts.Token);
                Assert.Equal(0x02, rep);
            }
        }

        Assert.Contains(server.GetStats().RecentRequests, r => r.Reason == "DnsRebindingBlocked");
    }

    [Fact]
    public async Task BrowserProxyServer_MixedChain_DoesNotSilentlyDropXrayUpstream()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        using var mockXrayListener = new TcpListener(IPAddress.Loopback, 0);
        mockXrayListener.Start();
        int mockXrayPort = ((IPEndPoint)mockXrayListener.LocalEndpoint).Port;
        int mockXrayHits = 0;

        Task serveMockXray = Task.Run(async () =>
        {
            using TcpClient c = await mockXrayListener.AcceptTcpClientAsync(cts.Token);
            Interlocked.Increment(ref mockXrayHits);
            using NetworkStream s = c.GetStream();
            await ServeMinimalSocks5OnceAsync(s, cts.Token);
        }, cts.Token);

        Task serveEcho = Task.Run(async () =>
        {
            using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream s = c.GetStream();
            byte[] buf = new byte[32];
            int n = await s.ReadAsync(buf, cts.Token);
            await s.WriteAsync(buf.AsMemory(0, n), cts.Token);
        }, cts.Token);

        var xrayUpstream = new ProxyProfile
        {
            Name = "XrayEntry",
            Protocol = ProxyProtocol.Vless,
            Host = "entry.invalid",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = "11111111-2222-3333-4444-555555555555",
                Security = "reality",
                Sni = "www.microsoft.com",
                PublicKey = "testkey1234567890"
            }
        };
        int unusedLeafPort = GetUnusedLoopbackPort();
        var nativeLeaf = new ProxyProfile
        {
            Name = "NativeLeaf",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = unusedLeafPort,
            UpstreamProxyId = xrayUpstream.Id
        };

        var router = TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, [], cnData: null);
        int resolverCalled = 0;

        // 1. With XrayTransportResolver provided, mixed chain routes through resolver instead of dialing dead leaf directly.
        using (var serverWithResolver = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: nativeLeaf,
            Router: router,
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null,
            XrayTransportResolver: (p, _) =>
            {
                Interlocked.Increment(ref resolverCalled);
                Assert.Equal(nativeLeaf.Id, p.Id);
                return Task.FromResult((new ProxyProfile
                {
                    Protocol = ProxyProtocol.Socks5,
                    Host = "127.0.0.1",
                    Port = mockXrayPort
                }, false));
            },
            UpstreamHops: [xrayUpstream])))
        {
            string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{serverWithResolver.FormatUsername()}:{serverWithResolver.Password}"));
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, serverWithResolver.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);

            byte[] msg = Encoding.ASCII.GetBytes("MIX_OK");
            await ns.WriteAsync(msg, cts.Token);
            byte[] resp = new byte[msg.Length];
            await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
            Assert.Equal("MIX_OK", Encoding.ASCII.GetString(resp));
        }

        Assert.Equal(1, resolverCalled);
        Assert.Equal(1, mockXrayHits);
        await Task.WhenAll(serveMockXray, serveEcho);

        // 2. Without XrayTransportResolver, must fail (502) instead of silently dialing nativeLeaf directly.
        using var serverNoResolver = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: nativeLeaf,
            Router: router,
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null,
            XrayTransportResolver: null,
            UpstreamHops: [xrayUpstream]));
        string auth2 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{serverNoResolver.FormatUsername()}:{serverNoResolver.Password}"));
        using var c2 = new TcpClient();
        await c2.ConnectAsync(IPAddress.Loopback, serverNoResolver.Port, cts.Token);
        using NetworkStream ns2 = c2.GetStream();
        await ns2.WriteAsync(Encoding.ASCII.GetBytes(
            $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth2}\r\n\r\n"), cts.Token);
        string hdr2 = await ReadUntilDoubleCrlfAsync(ns2, cts.Token);
        Assert.Contains("502 Bad Gateway", hdr2, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NativeMessagingHost_SetRoute_UsesProxyChainAndFailover()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmChain_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var echoListener = new TcpListener(IPAddress.Loopback, 0);
            echoListener.Start();
            int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

            using var hop1Listener = new TcpListener(IPAddress.Loopback, 0);
            hop1Listener.Start();
            int hop1Port = ((IPEndPoint)hop1Listener.LocalEndpoint).Port;
            int hop1Hits = 0;

            using var hop2Listener = new TcpListener(IPAddress.Loopback, 0);
            hop2Listener.Start();
            int hop2Port = ((IPEndPoint)hop2Listener.LocalEndpoint).Port;
            int hop2Hits = 0;

            Task serveEcho = Task.Run(async () =>
            {
                for (int i = 0; i < 2; i++)
                {
                    using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] buf = new byte[64];
                    int n = await s.ReadAsync(buf, cts.Token);
                    await s.WriteAsync(buf.AsMemory(0, n), cts.Token);
                }
            }, cts.Token);

            Task serveHop1 = Task.Run(async () =>
            {
                using TcpClient c = await hop1Listener.AcceptTcpClientAsync(cts.Token);
                Interlocked.Increment(ref hop1Hits);
                using NetworkStream s = c.GetStream();
                await ServeMinimalSocks5OnceAsync(s, cts.Token);
            }, cts.Token);

            Task serveHop2 = Task.Run(async () =>
            {
                for (int i = 0; i < 2; i++)
                {
                    using TcpClient c = await hop2Listener.AcceptTcpClientAsync(cts.Token);
                    Interlocked.Increment(ref hop2Hits);
                    using NetworkStream s = c.GetStream();
                    await ServeMinimalSocks5OnceAsync(s, cts.Token);
                }
            }, cts.Token);

            var entry = new ProxyProfile { Name = "Entry", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop1Port };
            var exit = new ProxyProfile { Name = "Exit", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop2Port, UpstreamProxyId = entry.Id };
            var deadPrimary = new ProxyProfile
            {
                Name = "DeadPrimary",
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = GetUnusedLoopbackPort(),
                FailoverTimeoutSeconds = 1
            };
            // Separate direct backup so failover test hits hop2 directly without requiring hop1 a second time.
            var healthyBackup = new ProxyProfile { Name = "Backup", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop2Port };
            deadPrimary.FailoverProxyId = healthyBackup.Id;

            var cfgService = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgService.Save(new AppConfig
            {
                BypassGlobalTun = false,
                Proxies = [entry, exit, deadPrimary, healthyBackup]
            });

            using var host = new NativeMessagingHostRunner(tempDir);

            // 1. Two-hop chain via setRoute
            string chainRespJson = await host.HandleMessageJsonAsync(
                JsonSerializer.Serialize(new { id = "1", type = "setRoute", routeKey = "default", enabled = true, proxyId = exit.Id.ToString("D"), bypassCn = false, bypassLan = false }),
                cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(chainRespJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), chainRespJson);
                JsonElement lp = doc.RootElement.GetProperty("data").GetProperty("localProxy");
                int proxyPort = lp.GetProperty("port").GetInt32();
                string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{lp.GetProperty("username").GetString()}:{lp.GetProperty("password").GetString()}"));

                using var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, proxyPort, cts.Token);
                using NetworkStream ns = c.GetStream();
                await ns.WriteAsync(Encoding.ASCII.GetBytes(
                    $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
                string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
                Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);

                byte[] payload = Encoding.ASCII.GetBytes("NM_CHAIN_OK");
                await ns.WriteAsync(payload, cts.Token);
                byte[] echo = new byte[payload.Length];
                await TestProcessHelper.ReadExactAsync(ns, echo, cts.Token);
                Assert.Equal("NM_CHAIN_OK", Encoding.ASCII.GetString(echo));
            }
            Assert.Equal(1, hop1Hits);
            Assert.Equal(1, hop2Hits);

            // 2. Failover from dead primary -> healthy backup
            string foRespJson = await host.HandleMessageJsonAsync(
                JsonSerializer.Serialize(new { id = "2", type = "setRoute", routeKey = "default", enabled = true, proxyId = deadPrimary.Id.ToString("D"), bypassCn = false, bypassLan = false }),
                cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(foRespJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), foRespJson);
                JsonElement lp = doc.RootElement.GetProperty("data").GetProperty("localProxy");
                int proxyPort = lp.GetProperty("port").GetInt32();
                string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{lp.GetProperty("username").GetString()}:{lp.GetProperty("password").GetString()}"));

                using var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, proxyPort, cts.Token);
                using NetworkStream ns = c.GetStream();
                await ns.WriteAsync(Encoding.ASCII.GetBytes(
                    $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
                string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
                Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);

                byte[] payload = Encoding.ASCII.GetBytes("NM_FO_OK");
                await ns.WriteAsync(payload, cts.Token);
                byte[] echo = new byte[payload.Length];
                await TestProcessHelper.ReadExactAsync(ns, echo, cts.Token);
                Assert.Equal("NM_FO_OK", Encoding.ASCII.GetString(echo));
            }
            Assert.Equal(2, hop2Hits);

            await Task.WhenAll(serveHop1, serveHop2, serveEcho);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task NativeMessagingHost_SetRoute_RejectsXrayUpstreamChainWhenXrayMissing()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmXray_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var xrayUpstream = new ProxyProfile
            {
                Name = "XrayEntry",
                Protocol = ProxyProtocol.Vless,
                Host = "entry.example.com",
                Port = 443,
                Vless = new VlessSettings
                {
                    Uuid = "11111111-2222-3333-4444-555555555555",
                    Security = "reality",
                    Sni = "www.microsoft.com",
                    PublicKey = "testkey1234567890"
                }
            };
            var nativeLeaf = new ProxyProfile
            {
                Name = "NativeLeaf",
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = 1080,
                UpstreamProxyId = xrayUpstream.Id
            };

            var cfgService = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgService.Save(new AppConfig
            {
                XrayCorePath = string.Empty,
                Proxies = [xrayUpstream, nativeLeaf]
            });

            using var host = new NativeMessagingHostRunner(tempDir);

            string stateJson = await host.HandleMessageJsonAsync("""{"id":"1","type":"getState"}""", cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(stateJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), stateJson);
                JsonElement leafJson = doc.RootElement.GetProperty("data").GetProperty("proxies")
                    .EnumerateArray()
                    .First(p => p.GetProperty("id").GetString() == nativeLeaf.Id.ToString("D"));
                Assert.True(leafJson.GetProperty("requiresXray").GetBoolean());
                Assert.True(leafJson.GetProperty("hasChain").GetBoolean());
                Assert.False(leafJson.GetProperty("hasFailover").GetBoolean());
            }

            string setRouteJson = await host.HandleMessageJsonAsync(
                JsonSerializer.Serialize(new { id = "2", type = "setRoute", routeKey = "default", enabled = true, proxyId = nativeLeaf.Id.ToString("D") }),
                cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(setRouteJson))
            {
                Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.Contains("Xray", doc.RootElement.GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static int GetUnusedLoopbackPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static async Task ServeMinimalSocks5OnceAsync(NetworkStream s, CancellationToken ct)
    {
        byte[] greet = new byte[2];
        await TestProcessHelper.ReadExactAsync(s, greet, ct);
        byte[] methods = new byte[greet[1]];
        await TestProcessHelper.ReadExactAsync(s, methods, ct);
        await s.WriteAsync(new byte[] { 0x05, 0x00 }, ct);

        byte[] req = new byte[4];
        await TestProcessHelper.ReadExactAsync(s, req, ct);
        string host;
        if (req[3] == 0x01)
        {
            byte[] ip = new byte[4];
            await TestProcessHelper.ReadExactAsync(s, ip, ct);
            host = new IPAddress(ip).ToString();
        }
        else if (req[3] == 0x03)
        {
            byte[] lenBuf = new byte[1];
            await TestProcessHelper.ReadExactAsync(s, lenBuf, ct);
            byte[] dom = new byte[lenBuf[0]];
            await TestProcessHelper.ReadExactAsync(s, dom, ct);
            host = Encoding.ASCII.GetString(dom);
        }
        else
        {
            byte[] ip6 = new byte[16];
            await TestProcessHelper.ReadExactAsync(s, ip6, ct);
            host = new IPAddress(ip6).ToString();
        }

        byte[] portBuf = new byte[2];
        await TestProcessHelper.ReadExactAsync(s, portBuf, ct);
        int port = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

        using var remote = new TcpClient();
        await remote.ConnectAsync(host, port, ct);
        await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, ct);
        using NetworkStream rs = remote.GetStream();
        await Task.WhenAny(s.CopyToAsync(rs, ct), rs.CopyToAsync(s, ct));
    }

    private static async Task<byte> Socks5ConnectDomainAsync(Stream stream, string domain, int port, CancellationToken ct)
    {
        byte[] d = Encoding.ASCII.GetBytes(domain);
        byte[] req = new byte[4 + 1 + d.Length + 2];
        req[0] = 0x05;
        req[1] = 0x01;
        req[2] = 0x00;
        req[3] = 0x03;
        req[4] = (byte)d.Length;
        d.CopyTo(req, 5);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(5 + d.Length, 2), (ushort)port);
        await stream.WriteAsync(req, ct);

        byte[] rep = new byte[10];
        await TestProcessHelper.ReadExactAsync(stream, rep, ct);
        return rep[1];
    }

    [Fact]
    public async Task BrowserProxyServer_Failover_ReusesCooldownAcrossRequests()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        using var backupListener = new TcpListener(IPAddress.Loopback, 0);
        backupListener.Start();
        int backupPort = ((IPEndPoint)backupListener.LocalEndpoint).Port;

        // Hold a silent listener that accepts TCP and never replies so the primary waits the full failover timeout.
        using var blackholePrimary = new TcpListener(IPAddress.Loopback, 0);
        blackholePrimary.Start();
        int blackholePort = ((IPEndPoint)blackholePrimary.LocalEndpoint).Port;
        var heldSockets = new List<TcpClient>();
        var acceptBlackhole = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    TcpClient c = await blackholePrimary.AcceptTcpClientAsync(cts.Token);
                    lock (heldSockets) heldSockets.Add(c);
                }
                catch { break; }
            }
        }, cts.Token);

        Task serveEcho = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient c = await echoListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                byte[] buf = new byte[32];
                int n = await s.ReadAsync(buf, cts.Token);
                await s.WriteAsync(buf.AsMemory(0, n), cts.Token);
            }
        }, cts.Token);

        Task serveBackup = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient c = await backupListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                await ServeMinimalSocks5OnceAsync(s, cts.Token);
            }
        }, cts.Token);

        try
        {
            var primary = new ProxyProfile { Name = "SlowPrimary", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = blackholePort, FailoverTimeoutSeconds = 2 };
            var backup = new ProxyProfile { Name = "HealthyBackup", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = backupPort };
            var router = TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, [], cnData: null);
            using var server = new BrowserProxyServer(new BrowserProxyRoute(
                Proxy: primary,
                Router: router,
                BypassGlobalTun: false,
                DirectBypassGlobalTun: false,
                PreferredOutboundInterface: null,
                FailoverCandidates: [primary, backup],
                FailoverTimeoutSeconds: 2));

            string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

            async Task SendConnectEchoAsync(string text)
            {
                using var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
                using NetworkStream ns = c.GetStream();
                await ns.WriteAsync(Encoding.ASCII.GetBytes(
                    $"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
                string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
                Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
                byte[] payload = Encoding.ASCII.GetBytes(text);
                await ns.WriteAsync(payload, cts.Token);
                byte[] resp = new byte[payload.Length];
                await TestProcessHelper.ReadExactAsync(ns, resp, cts.Token);
                Assert.Equal(text, Encoding.ASCII.GetString(resp));
            }

            var sw1 = System.Diagnostics.Stopwatch.StartNew();
            await SendConnectEchoAsync("REQ1");
            sw1.Stop();
            Assert.True(sw1.ElapsedMilliseconds >= 1500, $"Expected first request to hit failover timeout, took {sw1.ElapsedMilliseconds}ms");

            var sw2 = System.Diagnostics.Stopwatch.StartNew();
            await SendConnectEchoAsync("REQ2");
            sw2.Stop();
            Assert.True(sw2.ElapsedMilliseconds < 1000, $"Expected second request to skip dead primary via cooldown, took {sw2.ElapsedMilliseconds}ms");

            await Task.WhenAll(serveBackup, serveEcho);
        }
        finally
        {
            cts.Cancel();
            blackholePrimary.Stop();
            lock (heldSockets)
            {
                foreach (TcpClient h in heldSockets) h.Dispose();
                heldSockets.Clear();
            }
            try { await acceptBlackhole; } catch { }
        }
    }

    [Fact]
    public async Task BrowserProxyServer_PlainHttp_StripsHopByHopHeadersAndRejectsSmuggling()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var originListener = new TcpListener(IPAddress.Loopback, 0);
        originListener.Start();
        int originPort = ((IPEndPoint)originListener.LocalEndpoint).Port;
        string capturedRequest = string.Empty;

        Task serveOrigin = Task.Run(async () =>
        {
            using TcpClient c = await originListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] buf = new byte[4096];
            int n = await ns.ReadAsync(buf, cts.Token);
            capturedRequest = Encoding.ASCII.GetString(buf, 0, n);
            string resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
        }, cts.Token);

        var directRouter = TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, [], cnData: null);
        using var server = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: null,
            Router: directRouter,
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null));
        string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

        // 1. Valid plain HTTP request with hop-by-hop headers and custom Connection header
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            string req =
                $"GET http://127.0.0.1:{originPort}/check HTTP/1.1\r\n" +
                $"Host: 127.0.0.1:{originPort}\r\n" +
                $"Proxy-Authorization: Basic {auth}\r\n" +
                "Connection: keep-alive, X-Custom-Hop\r\n" +
                "Keep-Alive: timeout=5\r\n" +
                "Proxy-Authenticate: Basic\r\n" +
                "TE: trailers\r\n" +
                "Trailers: X-End\r\n" +
                "Upgrade: h2c\r\n" +
                "X-Custom-Hop: secret-hop\r\n" +
                "X-Normal: keep-me\r\n\r\n";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(req), cts.Token);
            using var ms = new MemoryStream();
            await ns.CopyToAsync(ms, cts.Token);
            string fullResp = Encoding.ASCII.GetString(ms.ToArray());
            Assert.Contains("200 OK", fullResp, StringComparison.Ordinal);
        }

        await serveOrigin;
        Assert.DoesNotContain("Proxy-Authorization", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Keep-Alive", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Proxy-Authenticate", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("TE:", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Trailers:", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Upgrade:", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Custom-Hop", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("X-Normal: keep-me", capturedRequest, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: close", capturedRequest, StringComparison.OrdinalIgnoreCase);

        // 2. Reject Content-Length + Transfer-Encoding smuggling attempt
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            string req =
                $"POST http://127.0.0.1:{originPort}/smuggle HTTP/1.1\r\n" +
                $"Host: 127.0.0.1:{originPort}\r\n" +
                $"Proxy-Authorization: Basic {auth}\r\n" +
                "Content-Length: 4\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(req), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("400 Bad Request", hdr, StringComparison.Ordinal);
        }

        // 3. Reject invalid HTTP version
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            string req =
                $"GET http://127.0.0.1:{originPort}/bad HTTP/9.9\r\n" +
                $"Host: 127.0.0.1:{originPort}\r\n" +
                $"Proxy-Authorization: Basic {auth}\r\n\r\n";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(req), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("400 Bad Request", hdr, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task NativeMessagingHost_SetRoute_AutoReloadsDiskConfigChanges()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmAutoReload_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgService = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgService.Save(new AppConfig { Proxies = [] });

            using var host = new NativeMessagingHostRunner(tempDir);

            // Add a brand new proxy on disk WITHOUT calling getState or reloadConfig on host.
            var added = new ProxyProfile { Name = "AddedOnDisk", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
            cfgService.Save(new AppConfig { Proxies = [added] });

            string respJson = await host.HandleMessageJsonAsync(
                JsonSerializer.Serialize(new
                {
                    id = "1",
                    type = "setRoute",
                    routeKey = "default",
                    enabled = true,
                    proxyId = added.Id.ToString("D")
                }),
                cts.Token);

            using JsonDocument doc = JsonDocument.Parse(respJson);
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), respJson);
            Assert.Equal(added.Id.ToString("D"), doc.RootElement.GetProperty("data").GetProperty("route").GetProperty("proxyId").GetString());
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public Task MainViewModel_SaveConfiguration_PreservesExternalRoutingRulesDuringDeferredBatchReload() =>
        WpfTestHost.WithViewModelAsync((vm, cfgService) =>
        {
            vm.IsProxyBatchRunning = true;

            var externalRule = new RoutingRule
            {
                Type = RoutingRuleType.DomainSuffix,
                Pattern = "external-ext.example",
                Action = RoutingAction.Direct,
                Enabled = true
            };
            AppConfig disk = cfgService.Load();
            disk.RoutingRules.Add(externalRule);
            cfgService.Save(disk);

            // Because a batch is running, reload is deferred (_pendingConfigReloadAfterBatch = true).
            Assert.False(vm.ReloadExternalConfigChanges());

            // Saving desktop state mid-batch must preserve the externally added rule instead of overwriting it.
            vm.SaveConfiguration();

            AppConfig afterSave = cfgService.Load();
            Assert.Contains(afterSave.RoutingRules, r => r.Pattern == "external-ext.example" && r.Action == RoutingAction.Direct);
        }, seedEmptyConfig: true, prefix: "AppProxy_SaveRace_");

    [Fact]
    public async Task NativeMessagingHost_TestProxyAndDetectExitIp_CacheResultsInStateSnapshot()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmCache_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var probeListener = new TcpListener(IPAddress.Loopback, 0);
            probeListener.Start();
            int probePort = ((IPEndPoint)probeListener.LocalEndpoint).Port;

            using var socksListener = new TcpListener(IPAddress.Loopback, 0);
            socksListener.Start();
            int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

            Task serveProbe = Task.Run(async () =>
            {
                using TcpClient c = await probeListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                byte[] buf = new byte[512];
                _ = await s.ReadAsync(buf, cts.Token);
                await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"), cts.Token);
            }, cts.Token);

            Task serveSocks = Task.Run(async () =>
            {
                using TcpClient c = await socksListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                await ServeMinimalSocks5OnceAsync(s, cts.Token);
            }, cts.Token);

            var node = new ProxyProfile { Name = "CacheNode", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = socksPort };
            var cfgService = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            cfgService.Save(new AppConfig
            {
                BypassGlobalTun = false,
                TestProbeHost = "127.0.0.1",
                TestProbePort = probePort,
                Proxies = [node]
            });

            using var host = new NativeMessagingHostRunner(tempDir);
            string testResp = await host.HandleMessageJsonAsync(
                JsonSerializer.Serialize(new { id = "1", type = "testProxy", proxyId = node.Id.ToString("D") }),
                cts.Token);
            int? testedLatency;
            using (JsonDocument doc = JsonDocument.Parse(testResp))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), testResp);
                testedLatency = doc.RootElement.GetProperty("data").GetProperty("latencyMs").GetInt32();
                Assert.True(testedLatency > 0);
            }

            string stateResp = await host.HandleMessageJsonAsync("""{"id":"2","type":"getState"}""", cts.Token);
            using (JsonDocument doc = JsonDocument.Parse(stateResp))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), stateResp);
                JsonElement cachedNode = doc.RootElement.GetProperty("data").GetProperty("proxies")
                    .EnumerateArray()
                    .First(p => p.GetProperty("id").GetString() == node.Id.ToString("D"));
                Assert.Equal(testedLatency, cachedNode.GetProperty("latencyMs").GetInt32());
            }

            await Task.WhenAll(serveSocks, serveProbe);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void NativeMessagingRegistryService_RegistersExtendedChromiumAndFirefoxBrowsers()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_RegExt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryRegistryStore();
            NativeMessagingStatus status = NativeMessagingRegistryService.Register(tempDir, null, store);
            Assert.True(status.IsRegistered);
            Assert.True(status.IsPathCurrent);

            Assert.Contains(store.Values.Keys, k => k.Contains(@"Software\Chromium\", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(store.Values.Keys, k => k.Contains(@"Software\Vivaldi\", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(store.Values.Keys, k => k.Contains(@"Software\LibreWolf\", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(store.Values.Keys, k => k.Contains(@"Software\Waterfox\", StringComparison.OrdinalIgnoreCase));

            Assert.True(NativeMessagingRegistryService.Unregister(tempDir, onlyIfOwnedByBaseDir: true, store));
            Assert.Empty(store.Values);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public Task MainViewModel_SharedProxy_SyncWritesBackGeneratedCredentials() =>
        WpfTestHost.WithViewModelAsync((vm, cfgService) =>
        {
            vm.SharedProxyPort = 0;
            vm.SharedProxyAllowLan = false;
            vm.SharedProxyRequireAuth = false;
            vm.SharedProxyUsername = string.Empty;
            vm.SharedProxyPassword = string.Empty;

            vm.StartSharedProxyCore(showErrorInStatus: false);
            Assert.True(vm.IsSharedProxyRunning);
            Assert.Equal(string.Empty, vm.SharedProxyUsername);
            Assert.Equal(string.Empty, vm.SharedProxyPassword);

            vm.SharedProxyAllowLan = true;
            Assert.True(vm.IsSharedProxyRunning);
            Assert.False(string.IsNullOrWhiteSpace(vm.SharedProxyUsername));
            Assert.False(string.IsNullOrWhiteSpace(vm.SharedProxyPassword));

            AppConfig reloaded = cfgService.Load();
            Assert.Equal(vm.SharedProxyUsername, reloaded.SharedProxyUsername);
            Assert.Equal(vm.SharedProxyPassword, reloaded.SharedProxyPassword);
        }, seedEmptyConfig: true, prefix: "AppProxy_SharedCreds_");

    private static async Task<string> ReadUntilDoubleCrlfAsync(Stream stream, CancellationToken ct)
    {
        var ms = new MemoryStream();
        byte[] one = new byte[1];
        while (ms.Length < 16384)
        {
            int n = await stream.ReadAsync(one, ct);
            if (n <= 0) break;
            ms.WriteByte(one[0]);
            if (ms.Length >= 4)
            {
                byte[] buf = ms.GetBuffer();
                long len = ms.Length;
                if (buf[len - 4] == '\r' && buf[len - 3] == '\n' && buf[len - 2] == '\r' && buf[len - 1] == '\n')
                {
                    break;
                }
            }
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    private static async Task<byte[]> Socks5AuthenticateAsync(Stream stream, string user, string pass, CancellationToken ct)
    {
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x02 }, ct);
        byte[] greet = new byte[2];
        await TestProcessHelper.ReadExactAsync(stream, greet, ct);
        Assert.Equal(0x02, greet[1]);

        byte[] u = Encoding.UTF8.GetBytes(user);
        byte[] p = Encoding.UTF8.GetBytes(pass);
        byte[] auth = new byte[3 + u.Length + p.Length];
        auth[0] = 0x01;
        auth[1] = (byte)u.Length;
        u.CopyTo(auth, 2);
        auth[2 + u.Length] = (byte)p.Length;
        p.CopyTo(auth, 3 + u.Length);
        await stream.WriteAsync(auth, ct);

        byte[] rep = new byte[2];
        await TestProcessHelper.ReadExactAsync(stream, rep, ct);
        return rep;
    }

    private static async Task<byte> Socks5ConnectIpv4Async(Stream stream, IPAddress ip, int port, CancellationToken ct)
    {
        byte[] req = new byte[10];
        req[0] = 0x05;
        req[1] = 0x01;
        req[2] = 0x00;
        req[3] = 0x01;
        ip.GetAddressBytes().CopyTo(req, 4);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(8, 2), (ushort)port);
        await stream.WriteAsync(req, ct);

        byte[] rep = new byte[10];
        await TestProcessHelper.ReadExactAsync(stream, rep, ct);
        return rep[1];
    }

    [Fact]
    public async Task SecurityHardening_TrailingDotLoopbackHttpSmugglingAndExtensionRecovery()
    {
        Assert.True(OutboundSocketConnector.IsLoopbackHostOrIp("localhost."));
        Assert.True(OutboundSocketConnector.IsLoopbackHostOrIp("sub.localhost."));

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string ffBg = File.ReadAllText(Path.Combine(repoRoot, "extension", "firefox", "background.js"));
        Assert.DoesNotContain("{ cancel: true }", ffBg, StringComparison.Ordinal);
        Assert.Contains("FAIL_CLOSED_PROXY", ffBg, StringComparison.Ordinal);
        Assert.Contains("disableAllLocal", ffBg, StringComparison.Ordinal);

        string chBg = File.ReadAllText(Path.Combine(repoRoot, "extension", "chromium", "background.js"));
        Assert.Contains("intentionalPorts", chBg, StringComparison.Ordinal);
        Assert.Contains("disableAllLocal", chBg, StringComparison.Ordinal);

        string chHtml = File.ReadAllText(Path.Combine(repoRoot, "extension", "chromium", "popup.html"));
        string ffHtml = File.ReadAllText(Path.Combine(repoRoot, "extension", "firefox", "popup.html"));
        Assert.Contains("id=\"disableAllBtn\"", chHtml, StringComparison.Ordinal);
        Assert.Contains("id=\"disableAllBtn\"", ffHtml, StringComparison.Ordinal);
        Assert.Contains("id=\"permCard\"", ffHtml, StringComparison.Ordinal);

        // Overwrite-install & extension auto-reconnect regression checks
        string issText = File.ReadAllText(Path.Combine(repoRoot, "installer", "AppProxy.iss"));
        Assert.Contains("ExecAsOriginalUser", issText, StringComparison.Ordinal);
        Assert.Contains("--sync-native-host", issText, StringComparison.Ordinal);

        Assert.Contains("scheduleAutoReconnect", chBg, StringComparison.Ordinal);
        Assert.Contains("KEEPALIVE_ALARM", chBg, StringComparison.Ordinal);
        Assert.Contains("keepAlarmOnDisconnect", chBg, StringComparison.Ordinal);

        Assert.Contains("scheduleAutoReconnect", ffBg, StringComparison.Ordinal);
        Assert.Contains("KEEPALIVE_ALARM", ffBg, StringComparison.Ordinal);
        Assert.Contains("updateKeepaliveAlarm", ffBg, StringComparison.Ordinal);

        // BrowserProxyServer rejects duplicate Content-Length and non-CONNECT https:// URIs
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new BrowserProxyServer(initialDefaultRoute: null, options: new BrowserProxyServerOptions(ListenPort: 0, RequireAuth: false));

        using (var c1 = new TcpClient())
        {
            await c1.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c1.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest"), cts.Token);
            string resp = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("400 Bad Request", resp, StringComparison.Ordinal);
        }

        using (var c2 = new TcpClient())
        {
            await c2.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c2.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"), cts.Token);
            string resp = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("400 Bad Request", resp, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void MainViewModel_ShouldAutoSyncNativeMessagingRegistration_OnlyAllowsUiHost()
    {
        Assert.False(AppProxy.UI.ViewModels.MainViewModel.ShouldAutoSyncNativeMessagingRegistration());
        Assert.True(AppProxy.UI.ViewModels.MainViewModel.ShouldAutoSyncNativeMessagingRegistration("AppProxy.UI"));
        Assert.False(AppProxy.UI.ViewModels.MainViewModel.ShouldAutoSyncNativeMessagingRegistration("testhost"));
    }

    [Fact]
    public async Task BrowserProxyServer_RoutesMatchingRuleToDedicatedTargetProxy()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var defaultSocks = new TcpListener(IPAddress.Loopback, 0);
        using var ruleSocks = new TcpListener(IPAddress.Loopback, 0);
        defaultSocks.Start();
        ruleSocks.Start();
        int defaultPort = ((IPEndPoint)defaultSocks.LocalEndpoint).Port;
        int rulePort = ((IPEndPoint)ruleSocks.LocalEndpoint).Port;

        static async Task ServeOneSocksEchoAsync(TcpListener listener, string tag, CancellationToken token)
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(token);
            using NetworkStream ns = client.GetStream();
            byte[] greet = new byte[3];
            await TestProcessHelper.ReadExactAsync(ns, greet, token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00 }, token);
            byte[] hdr = new byte[4];
            await TestProcessHelper.ReadExactAsync(ns, hdr, token);
            byte[] lenBuf = new byte[1];
            await TestProcessHelper.ReadExactAsync(ns, lenBuf, token);
            byte[] domain = new byte[lenBuf[0]];
            await TestProcessHelper.ReadExactAsync(ns, domain, token);
            byte[] portBuf = new byte[2];
            await TestProcessHelper.ReadExactAsync(ns, portBuf, token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, token);
            byte[] payload = Encoding.ASCII.GetBytes($"{tag}:{Encoding.ASCII.GetString(domain)}");
            await ns.WriteAsync(payload, token);
        }

        Task defaultTask = ServeOneSocksEchoAsync(defaultSocks, "DEFAULT", cts.Token);
        Task ruleTask = ServeOneSocksEchoAsync(ruleSocks, "RULE", cts.Token);

        var defaultProxy = new ProxyProfile { Name = "Default", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = defaultPort };
        var ruleProxy = new ProxyProfile { Name = "US-Rule", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = rulePort };
        var rules = new List<RoutingRule>
        {
            new() { Type = RoutingRuleType.DomainSuffix, Pattern = "openai.com", Action = RoutingAction.Proxy, TargetProxyId = ruleProxy.Id }
        };
        var ruleTargets = new Dictionary<Guid, BrowserProxyRuleTarget>
        {
            [ruleProxy.Id] = new(ruleProxy)
        };

        using var server = new BrowserProxyServer(new BrowserProxyRoute(
            Proxy: defaultProxy,
            Router: TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, rules, cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null,
            RuleTargetsByProxyId: ruleTargets));

        string auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{server.FormatUsername()}:{server.Password}"));

        async Task<string> RequestTagAsync(string host)
        {
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
            using NetworkStream ns = c.GetStream();
            await ns.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"), cts.Token);
            string hdr = await ReadUntilDoubleCrlfAsync(ns, cts.Token);
            Assert.Contains("200 Connection Established", hdr, StringComparison.Ordinal);
            byte[] buf = new byte[64];
            int n = await ns.ReadAsync(buf, cts.Token);
            return Encoding.ASCII.GetString(buf, 0, n);
        }

        Assert.Equal("RULE:api.openai.com", await RequestTagAsync("api.openai.com"));
        Assert.Equal("DEFAULT:example.com", await RequestTagAsync("example.com"));
        await Task.WhenAll(defaultTask, ruleTask);

        BrowserProxyStats stats = server.GetStats();
        Assert.Contains(stats.RecentRequests, r => r.Host == "api.openai.com" && r.Reason == "Rule (US-Rule)");
    }

    [Fact]
    public async Task NativeMessagingHost_SetSiteRule_PersistsAndClearsTargetProxyId()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_NmRuleTarget_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgSvc = new ConfigService(AppPaths.GetConfigFilePath(tempDir));
            var defaultNode = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.1", Port = 1080 };
            var usNode = new ProxyProfile { Name = "US", Protocol = ProxyProtocol.Socks5, Host = "203.0.113.2", Port = 1080 };
            cfgSvc.Save(new AppConfig { Proxies = [defaultNode, usNode] });

            using var host = new NativeMessagingHostRunner(tempDir);
            string setJson = await host.HandleMessageJsonAsync(JsonSerializer.Serialize(new
            {
                id = "1",
                type = "setSiteRule",
                pattern = "openai.com",
                ruleType = "DomainSuffix",
                action = "Proxy",
                targetProxyId = usNode.Id.ToString("D"),
                host = "api.openai.com"
            }));
            using (JsonDocument doc = JsonDocument.Parse(setJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.Equal(usNode.Id.ToString("D"), doc.RootElement.GetProperty("data").GetProperty("rule").GetProperty("targetProxyId").GetString());
                Assert.Equal("US", doc.RootElement.GetProperty("data").GetProperty("evaluation").GetProperty("targetProxyName").GetString());
            }

            // Switching action to Direct clears targetProxyId.
            string directJson = await host.HandleMessageJsonAsync(JsonSerializer.Serialize(new
            {
                id = "2",
                type = "setSiteRule",
                pattern = "openai.com",
                ruleType = "DomainSuffix",
                action = "Direct",
                targetProxyId = usNode.Id.ToString("D"),
                host = "api.openai.com"
            }));
            using (JsonDocument doc = JsonDocument.Parse(directJson))
            {
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                Assert.False(doc.RootElement.GetProperty("data").GetProperty("rule").TryGetProperty("targetProxyId", out _));
            }

            AppConfig reloaded = cfgSvc.Load();
            Assert.Single(reloaded.RoutingRules);
            Assert.Equal(RoutingAction.Direct, reloaded.RoutingRules[0].Action);
            Assert.Null(reloaded.RoutingRules[0].TargetProxyId);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public void Extensions_IncludeSiteTargetProxySelectorAndForwarding()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        foreach (string browser in new[] { "chromium", "firefox" })
        {
            string bg = File.ReadAllText(Path.Combine(repoRoot, "extension", browser, "background.js"));
            string html = File.ReadAllText(Path.Combine(repoRoot, "extension", browser, "popup.html"));
            string js = File.ReadAllText(Path.Combine(repoRoot, "extension", browser, "popup.js"));
            Assert.Contains("targetProxyId", bg, StringComparison.Ordinal);
            Assert.Contains("id=\"siteProxySelect\"", html, StringComparison.Ordinal);
            Assert.Contains("siteProxySelect", js, StringComparison.Ordinal);
            Assert.Contains("targetProxyId", js, StringComparison.Ordinal);
        }
    }
}
