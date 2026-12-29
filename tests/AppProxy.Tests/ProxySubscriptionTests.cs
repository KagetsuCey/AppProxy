using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class ProxySubscriptionTests
{
    [Fact]
    public void Parse_Base64SubscriptionAndShadowrocketBase64BodyUris_DecodesCleanly()
    {
        string httpsBody = Convert.ToBase64String(Encoding.UTF8.GetBytes("u1:p@1@edge.example.com:443/#美国洛杉矶[CM]"));
        string socksBody = Convert.ToBase64String(Encoding.UTF8.GetBytes("u2:p2@s5.example.com:1080#日本东京"));
        string httpOuter = Convert.ToBase64String(Encoding.UTF8.GetBytes("u3:p3@h.example.com:8080"));
        string rawLines = string.Join('\n',
            $"https://{httpsBody}",
            $"socks5://{socksBody}",
            $"http://{httpOuter}#外层备注");
        string encodedPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawLines));

        Assert.True(ProxyBatchParser.TryDecodeSubscriptionPayload(encodedPayload, out string decoded));
        Assert.Contains("https://", decoded);

        var parsed = ProxyBatchParser.Parse(encodedPayload, allowXrayProtocols: true);
        Assert.Empty(parsed.Errors);
        Assert.Equal(3, parsed.Proxies.Count);

        Assert.Equal(ProxyProtocol.Https, parsed.Proxies[0].Protocol);
        Assert.Equal("edge.example.com", parsed.Proxies[0].Host);
        Assert.Equal(443, parsed.Proxies[0].Port);
        Assert.Equal("u1", parsed.Proxies[0].Username);
        Assert.Equal("p@1", parsed.Proxies[0].Password);
        Assert.Equal("美国洛杉矶[CM]", parsed.Proxies[0].Name);

        Assert.Equal(ProxyProtocol.Socks5, parsed.Proxies[1].Protocol);
        Assert.Equal("日本东京", parsed.Proxies[1].Name);

        Assert.Equal(ProxyProtocol.Http, parsed.Proxies[2].Protocol);
        Assert.Equal("外层备注", parsed.Proxies[2].Name);
    }

    [Fact]
    public void ParseHeaders_ReadsUserInfoIntervalTitleAndDisposition()
    {
        using var resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
        resp.Headers.TryAddWithoutValidation("Subscription-Userinfo", "upload=1024; download=2048; total=10737418240; expire=1801942401");
        resp.Headers.TryAddWithoutValidation("Profile-Update-Interval", "12");
        resp.Headers.TryAddWithoutValidation("Profile-Title", "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("我的订阅")));

        var meta = ProxySubscriptionService.ParseHeaders(resp);
        Assert.Equal("我的订阅", meta.Title);
        Assert.Equal(1024, meta.UploadBytes);
        Assert.Equal(2048, meta.DownloadBytes);
        Assert.Equal(10737418240L, meta.TotalBytes);
        Assert.Equal(1801942401L, meta.ExpireUnixSeconds);
        Assert.Equal(12, meta.UpdateIntervalHours);

        using var dispResp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
        dispResp.Content.Headers.TryAddWithoutValidation("Content-Disposition", "attachment; filename*=UTF-8''%E6%B5%8B%E8%AF%95%E8%AE%A2%E9%98%85.txt");
        Assert.Equal("测试订阅", ProxySubscriptionService.ParseHeaders(dispResp).Title);
    }

    [Fact]
    public async Task FetchAsync_AgainstLoopbackMockServer_ParsesSupportedAndTalliesUnsupported()
    {
        string httpsBody = Convert.ToBase64String(Encoding.UTF8.GetBytes("u:p@https-node.example:443/#USNode"));
        string vmessB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """{"v":"2","ps":"VMNode","add":"vm.example","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"tcp","tls":"tls"}"""));
        string feed = string.Join('\n',
            $"https://{httpsBody}",
            "socks5://su:sp@s5.example:1080#S5Node",
            "vless://11111111-2222-3333-4444-555555555555@vl.example:443?encryption=none&type=tcp&security=reality&pbk=PBK&sni=www.example.com#VLNode",
            "trojan://trpw@tr.example:443#TRNode",
            $"vmess://{vmessB64}",
            "ss://aes-256-gcm:sspw@ss.example:8388#SSNode",
            "hysteria2://pw@hy1.example:443#HY1",
            "hysteria2://pw@hy2.example:443#HY2",
            "tuic://id:pw@tu.example:443#TU1");
        string bodyB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(feed));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = client.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await stream.ReadAsync(reqBuf, cts.Token);

            byte[] bodyBytes = Encoding.UTF8.GetBytes(bodyB64);
            string header =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "Subscription-Userinfo: upload=100; download=900; total=1048576; expire=1801942401\r\n" +
                "Profile-Update-Interval: 6\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
            await stream.WriteAsync(bodyBytes, cts.Token);
        }, cts.Token);

        SubscriptionFetchResult result = await ProxySubscriptionService.FetchAsync(
            $"http://127.0.0.1:{port}/sub", allowXrayProtocols: true, bypassGlobalTun: false, ct: cts.Token);
        await serverTask;

        Assert.Equal(6, result.Proxies.Count);
        Assert.Equal(2, result.UnsupportedProtocols["hysteria2"]);
        Assert.Equal(1, result.UnsupportedProtocols["tuic"]);
        Assert.Equal("hysteria2 ×2, tuic ×1", ProxySubscriptionService.FormatUnsupportedSummary(result.UnsupportedProtocols));
        Assert.Equal(1048576L, result.Metadata.TotalBytes);
        Assert.Equal(6, result.Metadata.UpdateIntervalHours);
    }

    [Fact]
    public Task MainViewModel_ApplyMergePersistAndDeleteSubscription() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Sub_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var vm = new MainViewModel(new ConfigService(cfgPath));
                vm.Proxies.Clear();

                var sub = new ProxySubscription { Url = "https://sub.example.com/feed", GroupName = "订阅组" };
                var nodeA = new ProxyProfile { Name = "Node A", Protocol = ProxyProtocol.Socks5, Host = "a.example", Port = 1080, Username = "u", Password = "p" };
                var nodeB = new ProxyProfile { Name = "Node B", Protocol = ProxyProtocol.Https, Host = "b.example", Port = 443, Username = "u", Password = "p" };
                var meta = new SubscriptionMetadata("示例订阅", 0, 512, 10240, 1801942401, 12);

                var s1 = vm.ApplySubscriptionNodes(sub, new SubscriptionFetchResult([nodeA, nodeB], [], new Dictionary<string, int>(), meta));
                Assert.Equal((2, 0, 0), (s1.Added, s1.Updated, s1.Removed));
                Assert.Equal("示例订阅", sub.Name);
                Assert.True(sub.HasTrafficInfo);

                var keptA = vm.Proxies.Single(p => p.Host == "a.example");
                Guid originalIdA = keptA.Id;
                keptA.ExitIp = "1.2.3.4";
                var boundApp = new AppProfile { Name = "TestApp", ExePath = "test.exe", ProxyProfileId = originalIdA };
                vm.Apps.Add(boundApp);

                // Refresh: A renamed, B removed, C added
                var nodeARenamed = new ProxyProfile { Name = "Node A v2", Protocol = ProxyProtocol.Socks5, Host = "a.example", Port = 1080, Username = "u", Password = "p" };
                var nodeC = new ProxyProfile { Name = "Node C", Protocol = ProxyProtocol.Https, Host = "c.example", Port = 443, Username = "u", Password = "p" };
                var s2 = vm.ApplySubscriptionNodes(sub, new SubscriptionFetchResult([nodeARenamed, nodeC], [], new Dictionary<string, int>(), meta));
                Assert.Equal((1, 1, 1), (s2.Added, s2.Updated, s2.Removed));

                Assert.Equal(originalIdA, keptA.Id);
                Assert.Equal("Node A v2", keptA.Name);
                Assert.Equal("1.2.3.4", keptA.ExitIp);
                Assert.Equal("Node A v2", boundApp.BoundProxyName);
                Assert.Equal(2, vm.Proxies.Count);

                // Verify persistence round-trip
                AppConfig reloaded = new ConfigService(cfgPath).Load();
                Assert.Single(reloaded.Subscriptions);
                Assert.Equal(sub.Id, reloaded.Proxies.First().SubscriptionId);

                // Detach on delete (removeNodes: false)
                vm.DeleteSubscription(sub, removeNodes: false);
                Assert.Empty(vm.Subscriptions);
                Assert.Equal(2, vm.Proxies.Count);
                Assert.All(vm.Proxies, p => Assert.Null(p.SubscriptionId));

                // Delete with nodes (removeNodes: true)
                var sub2 = new ProxySubscription { Name = "Temp", Url = "https://sub2.example.com/feed" };
                vm.ApplySubscriptionNodes(sub2, new SubscriptionFetchResult([nodeB], [], new Dictionary<string, int>(), meta));
                Assert.Equal(3, vm.Proxies.Count);
                vm.DeleteSubscription(sub2, removeNodes: true);
                Assert.Equal(2, vm.Proxies.Count);
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });

    [Fact]
    public Task ProxySubscriptionsDialog_AndProxiesPage_RenderCleanly() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_SubUi_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            try
            {
                var vm = new MainViewModel(new ConfigService(Path.Combine(tempDir, "config.json")));
                vm.Subscriptions.Add(new ProxySubscription
                {
                    Name = "Test Sub",
                    Url = "https://sub.example.com/feed",
                    GroupName = "香港 (HK)",
                    TotalBytes = 10L * 1024 * 1024 * 1024,
                    DownloadBytes = 2L * 1024 * 1024 * 1024,
                    ExpireUnixSeconds = 1801942401,
                    LastUpdatedUtc = DateTime.UtcNow,
                    LastNodeCount = 12,
                    LastUnsupportedCount = 2
                });

                var page = new ProxiesPageView { DataContext = vm };
                var win = new Window { Width = 960, Height = 720, Content = page };
                try
                {
                    page.Measure(new Size(960, 720));
                    page.Arrange(new Rect(0, 0, 960, 720));
                    page.UpdateLayout();
                    Assert.True(page.ActualWidth > 0);
                }
                finally { win.Close(); }

                var dlg = new ProxySubscriptionsDialog(vm);
                try
                {
                    dlg.Measure(new Size(760, 660));
                    dlg.Arrange(new Rect(0, 0, 760, 660));
                    dlg.UpdateLayout();
                    var listView = Assert.IsType<System.Windows.Controls.ListView>(dlg.FindName("SubscriptionsListView"));
                    Assert.Single(listView.Items);
                    Assert.NotNull(dlg.FindName("UrlBox"));
                    Assert.Equal(Visibility.Collapsed, Assert.IsType<System.Windows.Controls.TextBlock>(dlg.FindName("EmptyStateText")).Visibility);
                }
                finally { dlg.Close(); }
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("localhost", true)]
    [InlineData("sub.localhost", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("172.16.0.5", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("sub.example.com", false)]
    public void ProxySubscriptionService_IsLoopbackOrPrivateHost_ClassifiesCorrectly(string host, bool expected)
    {
        Assert.Equal(expected, ProxySubscriptionService.IsLoopbackOrPrivateHost(host));
    }

    [Theory]
    [InlineData("0.0.0.0", true)]
    [InlineData("0.1.2.3", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("239.255.255.250", true)]
    [InlineData("ff02::1", true)]
    [InlineData("::127.0.0.1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("1.1.1.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("2606:4700:4700::1111", false)]
    public void ProxySubscriptionService_IsPrivateOrLoopbackAddress_BlocksExtendedRanges(string ipStr, bool expected)
    {
        Assert.True(IPAddress.TryParse(ipStr, out IPAddress? ip));
        Assert.Equal(expected, ProxySubscriptionService.IsPrivateOrLoopbackAddress(ip!));
        Assert.Equal(expected, ProxySubscriptionService.IsLoopbackOrPrivateHost(ipStr));
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_StripsAllowInsecureByDefault()
    {
        string vmessB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """{"v":"2","ps":"VM","add":"vm.example","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"tcp","tls":"tls","allowInsecure":1}"""));
        string feed = string.Join('\n',
            "vless://11111111-2222-3333-4444-555555555555@vl.example:443?encryption=none&type=tcp&security=tls&sni=vl.example&allowInsecure=1#VL",
            "trojan://trpw@tr.example:443?sni=tr.example&allowInsecure=1#TR",
            $"vmess://{vmessB64}");
        string body = Convert.ToBase64String(Encoding.UTF8.GetBytes(feed));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = ServeSingleHttpResponseAsync(listener, "200 OK", body, extraHeaders: null, cts.Token);

        SubscriptionFetchResult result = await ProxySubscriptionService.FetchAsync(
            $"http://127.0.0.1:{port}/sub",
            allowXrayProtocols: true,
            bypassGlobalTun: false,
            ct: cts.Token);

        await serverTask;

        Assert.Equal(3, result.Proxies.Count);
        Assert.All(result.Proxies, p =>
        {
            if (p.Vless is not null) Assert.False(p.Vless.AllowInsecure);
            if (p.Trojan is not null) Assert.False(p.Trojan.AllowInsecure);
            if (p.Vmess is not null) Assert.False(p.Vmess.AllowInsecure);
        });
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_RejectsRedirectToUnsupportedScheme()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = ServeSingleHttpResponseAsync(
            listener,
            "302 Found",
            string.Empty,
            "Location: file:///C:/Windows/win.ini\r\n",
            cts.Token);

        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            ProxySubscriptionService.FetchAsync(
                $"http://127.0.0.1:{port}/redirect",
                allowXrayProtocols: true,
                bypassGlobalTun: false,
                ct: cts.Token));

        await serverTask;
        Assert.Contains("file", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_RejectsCrossHostPrivateRedirectFromLoopback()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = ServeSingleHttpResponseAsync(
            listener,
            "302 Found",
            string.Empty,
            "Location: http://169.254.169.254/latest/meta-data/\r\n",
            cts.Token);

        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            ProxySubscriptionService.FetchAsync(
                $"http://127.0.0.1:{port}/sub",
                allowXrayProtocols: true,
                bypassGlobalTun: false,
                ct: cts.Token));

        await serverTask;
        Assert.Contains("169.254.169.254", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static Task ServeSingleHttpResponseAsync(
        TcpListener listener,
        string statusLine,
        string body,
        string? extraHeaders,
        CancellationToken ct)
    {
        return Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(ct);
            using NetworkStream stream = client.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await stream.ReadAsync(reqBuf, ct);
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            string header =
                $"HTTP/1.1 {statusLine}\r\n" +
                $"Content-Type: text/plain; charset=utf-8\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                (extraHeaders ?? string.Empty) +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), ct);
            if (bodyBytes.Length > 0)
            {
                await stream.WriteAsync(bodyBytes, ct);
            }
        }, ct);
    }
}
