using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class ProxyChainAndFailoverTests
{
    [Fact]
    public void ProxyChainResolver_DetectsCyclesAndDepthLimit_AndOrdersHopsProperly()
    {
        var hop1 = new ProxyProfile { Id = Guid.NewGuid(), Name = "Hop1", Host = "1.1.1.1", Port = 1080 };
        var hop2 = new ProxyProfile { Id = Guid.NewGuid(), Name = "Hop2", Host = "2.2.2.2", Port = 1080, UpstreamProxyId = hop1.Id };
        var leaf = new ProxyProfile { Id = Guid.NewGuid(), Name = "Leaf", Host = "3.3.3.3", Port = 1080, UpstreamProxyId = hop2.Id };
        var backup = new ProxyProfile { Id = Guid.NewGuid(), Name = "Backup", Host = "4.4.4.4", Port = 1080 };
        leaf.FailoverProxyId = backup.Id;

        var lookup = ProxyChainResolver.BuildLookup([hop1, hop2, leaf, backup]);
        IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(leaf, lookup, out string? error);
        Assert.Null(error);
        Assert.Equal([hop1.Id, hop2.Id, leaf.Id], chain.Select(p => p.Id));

        IReadOnlyList<ProxyProfile> candidates = ProxyChainResolver.ResolveFailoverCandidates(leaf, lookup);
        Assert.Equal([leaf.Id, backup.Id], candidates.Select(p => p.Id));

        Assert.True(ProxyChainResolver.ValidateReferences(leaf, [hop1, hop2, leaf, backup], out _));

        // Self-reference
        var selfLoop = new ProxyProfile { Id = Guid.NewGuid(), Name = "Self", Host = "1.1.1.1", Port = 1080 };
        selfLoop.UpstreamProxyId = selfLoop.Id;
        Assert.False(ProxyChainResolver.ValidateReferences(selfLoop, [selfLoop], out _));

        // 2-node upstream cycle
        var c1 = new ProxyProfile { Id = Guid.NewGuid(), Name = "C1", Host = "1.1.1.1", Port = 1080 };
        var c2 = new ProxyProfile { Id = Guid.NewGuid(), Name = "C2", Host = "2.2.2.2", Port = 1080, UpstreamProxyId = c1.Id };
        c1.UpstreamProxyId = c2.Id;
        Assert.False(ProxyChainResolver.ValidateReferences(c1, [c1, c2], out _));

        // 2-node failover cycle
        var f1 = new ProxyProfile { Id = Guid.NewGuid(), Name = "F1", Host = "1.1.1.1", Port = 1080 };
        var f2 = new ProxyProfile { Id = Guid.NewGuid(), Name = "F2", Host = "2.2.2.2", Port = 1080, FailoverProxyId = f1.Id };
        f1.FailoverProxyId = f2.Id;
        Assert.False(ProxyChainResolver.ValidateReferences(f1, [f1, f2], out _));

        // Depth > 4
        var d1 = new ProxyProfile { Id = Guid.NewGuid(), Name = "D1" };
        var d2 = new ProxyProfile { Id = Guid.NewGuid(), Name = "D2", UpstreamProxyId = d1.Id };
        var d3 = new ProxyProfile { Id = Guid.NewGuid(), Name = "D3", UpstreamProxyId = d2.Id };
        var d4 = new ProxyProfile { Id = Guid.NewGuid(), Name = "D4", UpstreamProxyId = d3.Id };
        var d5 = new ProxyProfile { Id = Guid.NewGuid(), Name = "D5", UpstreamProxyId = d4.Id };
        Assert.False(ProxyChainResolver.ValidateReferences(d5, [d1, d2, d3, d4, d5], out _));
    }

    [Fact]
    public void XrayConfigBuilder_WithUpstreamHops_EmitsChainedDialerProxyTags()
    {
        var hop0 = new ProxyProfile { Name = "EntrySocks", Protocol = ProxyProtocol.Socks5, Host = "10.0.0.1", Port = 1080 };
        var leaf = new ProxyProfile
        {
            Name = "ExitVless",
            Protocol = ProxyProtocol.Vless,
            Host = "exit.example.com",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = "11111111-2222-3333-4444-555555555555",
                Security = "reality",
                Sni = "www.microsoft.com",
                PublicKey = "testkey1234567890"
            }
        };

        var mapping = new XrayInboundMapping(19001, "socks-in-0", "vless-out-0", leaf, [hop0]);
        string json = XrayConfigBuilder.BuildMultiProxyConfigJson([mapping], "u", "p", physicalDialerPort: 19002);
        JsonNode root = JsonNode.Parse(json)!;
        JsonArray outbounds = root["outbounds"]!.AsArray();

        JsonNode hopNode = outbounds.First(o => o!["tag"]!.GetValue<string>() == "vless-out-0-hop-0")!;
        Assert.Equal("socks", hopNode["protocol"]!.GetValue<string>());
        Assert.Equal("physical-direct", hopNode["streamSettings"]!["sockopt"]!["dialerProxy"]!.GetValue<string>());

        JsonNode leafNode = outbounds.First(o => o!["tag"]!.GetValue<string>() == "vless-out-0")!;
        Assert.Equal("vless-out-0-hop-0", leafNode["streamSettings"]!["sockopt"]!["dialerProxy"]!.GetValue<string>());
    }

    [Fact]
    public void XrayConfigBuilder_MixedChain_XrayUpstreamWithNativeSocks5Leaf_GeneratesDialerProxyOutbound()
    {
        var upstreamVless = new ProxyProfile
        {
            Name = "UpstreamVless",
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
        var leafSocks = new ProxyProfile
        {
            Name = "ExitSocks",
            Protocol = ProxyProtocol.Socks5,
            Host = "exit.example.com",
            Port = 1080,
            Username = "u1",
            Password = "p1",
            UpstreamProxyId = upstreamVless.Id
        };

        var lookup = ProxyChainResolver.BuildLookup([upstreamVless, leafSocks]);
        Assert.True(ProxyChainResolver.ChainRequiresXray(leafSocks, lookup));
        Assert.True(ProxyChainResolver.RequiresXrayCore(leafSocks, [upstreamVless]));

        var mapping = new XrayInboundMapping(19011, "socks-in-0", "xray-out-0", leafSocks, [upstreamVless]);
        string json = XrayConfigBuilder.BuildMultiProxyConfigJson([mapping], "lu", "lp", physicalDialerPort: 19012);
        JsonNode root = JsonNode.Parse(json)!;
        JsonArray outbounds = root["outbounds"]!.AsArray();

        JsonNode hopNode = outbounds.First(o => o!["tag"]!.GetValue<string>() == "xray-out-0-hop-0")!;
        Assert.Equal("vless", hopNode["protocol"]!.GetValue<string>());
        Assert.Equal("physical-direct", hopNode["streamSettings"]!["sockopt"]!["dialerProxy"]!.GetValue<string>());

        JsonNode leafNode = outbounds.First(o => o!["tag"]!.GetValue<string>() == "xray-out-0")!;
        Assert.Equal("socks", leafNode["protocol"]!.GetValue<string>());
        Assert.Equal("xray-out-0-hop-0", leafNode["streamSettings"]!["sockopt"]!["dialerProxy"]!.GetValue<string>());

        JsonNode rule = root["routing"]!["rules"]!.AsArray()[0]!;
        Assert.Equal("socks-in-0", rule["inboundTag"]!.AsArray()[0]!.GetValue<string>());
        Assert.Equal("xray-out-0", rule["outboundTag"]!.GetValue<string>());
    }

    [Fact]
    public async Task ProxyTunnelConnector_TwoHopSocks5Chain_AndFailoverWithCooldown_WorkEndToEnd()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var echoServer = await StartLoopbackEchoServerAsync(cts.Token);
        await using var hop2 = await StartMockSocks5ServerAsync(tag: "H2", cts.Token);
        await using var hop1 = await StartMockSocks5ServerAsync(tag: "H1", cts.Token);

        var hop1Profile = new ProxyProfile { Name = "Hop1", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop1.Port };
        var hop2Profile = new ProxyProfile { Name = "Hop2", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop2.Port };

        // 1. Two-hop SOCKS5 chain: client -> hop1 -> hop2 -> echoServer
        var (chainClient, chainStream) = await ProxyTunnelConnector.ConnectChainAsync(
            [hop1Profile, hop2Profile],
            "127.0.0.1",
            echoServer.Port,
            IPAddress.Loopback,
            bypassGlobalTun: false,
            preferredOutboundInterface: null,
            cts.Token);
        using (chainClient)
        await using (chainStream)
        {
            byte[] msg = Encoding.UTF8.GetBytes("CHAIN_OK");
            await chainStream.WriteAsync(msg, cts.Token);
            byte[] buf = new byte[msg.Length];
            await chainStream.ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("CHAIN_OK", Encoding.UTF8.GetString(buf));
        }

        Assert.Equal(1, hop1.AcceptCount);
        Assert.Equal(1, hop2.AcceptCount);

        // 2. Failover: dead primary port -> healthy backup with cooldown on second connection
        int deadPort = GetUnusedPort();
        var deadPrimary = new ProxyProfile { Name = "DeadPrimary", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = deadPort };
        var failoverState = new ProxyFailoverState(TimeSpan.FromSeconds(30));
        var failoverEvents = new List<string>();

        var candidates = new[]
        {
            new ProxyDialCandidate("DeadPrimary", [deadPrimary], BypassGlobalTun: false),
            new ProxyDialCandidate("Hop2", [hop2Profile], BypassGlobalTun: false)
        };

        var (foClient, foStream, used, failedOver) = await ProxyTunnelConnector.ConnectWithFailoverAsync(
            candidates,
            failoverState,
            TimeSpan.FromMilliseconds(400),
            "127.0.0.1",
            echoServer.Port,
            IPAddress.Loopback,
            preferredOutboundInterface: null,
            (from, to, _) => failoverEvents.Add($"{from}->{to}"),
            cts.Token);
        using (foClient)
        await using (foStream)
        {
            Assert.True(failedOver);
            Assert.Equal("Hop2", used.DisplayName);
            Assert.True(failoverState.IsPrimaryInCooldown);
            Assert.Contains("DeadPrimary->Hop2", failoverEvents);

            byte[] msg = Encoding.UTF8.GetBytes("FO_OK");
            await foStream.WriteAsync(msg, cts.Token);
            byte[] buf = new byte[msg.Length];
            await foStream.ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("FO_OK", Encoding.UTF8.GetString(buf));
        }
    }

    [Fact]
    public async Task ProxyTester_And_ProxyExitIpDetector_FollowTwoHopNativeChain()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;

        Task serveHttp = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient c = await httpListener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                byte[] req = new byte[1024];
                _ = await s.ReadAsync(req, cts.Token);
                const string body = "{\"status\":\"success\",\"query\":\"203.0.113.7\",\"country\":\"Testland\",\"countryCode\":\"TL\",\"city\":\"TestCity\",\"isp\":\"TestISP\"}";
                string resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                await s.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
            }
        }, cts.Token);

        await using var hop2 = await StartMockSocks5ServerAsync("H2", cts.Token);
        await using var hop1 = await StartMockSocks5ServerAsync("H1", cts.Token);

        var hop1Profile = new ProxyProfile { Name = "Hop1", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop1.Port };
        var hop2Profile = new ProxyProfile { Name = "Hop2", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = hop2.Port, UpstreamProxyId = hop1Profile.Id };

        await ProxyTester.TestProxyAsync(
            hop2Profile,
            probeHost: "127.0.0.1",
            probePort: httpPort,
            ct: cts.Token,
            bypassGlobalTun: false,
            upstreamHops: [hop1Profile]);
        Assert.Equal("OK", hop2Profile.LastTestStatus);
        Assert.NotNull(hop2Profile.LastLatencyMs);

        ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(
            hop2Profile,
            [new GeoProbeEndpoint("ip-api", "127.0.0.1", httpPort, false, "/json")],
            bypassGlobalTun: false,
            ct: cts.Token,
            upstreamHops: [hop1Profile]);
        Assert.NotNull(info);
        Assert.Equal("203.0.113.7", info!.Ip);
        Assert.Equal("TL", info.CountryCode);

        Assert.Equal(2, hop1.AcceptCount);
        Assert.Equal(2, hop2.AcceptCount);
        await serveHttp;
    }

    private static int GetUnusedPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private sealed class EchoServer(TcpListener listener, CancellationTokenSource cts) : IAsyncDisposable
    {
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
        public ValueTask DisposeAsync()
        {
            cts.Cancel();
            listener.Stop();
            cts.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private static Task<EchoServer> StartLoopbackEchoServerAsync(CancellationToken outerCt)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await listener.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] buf = new byte[1024];
                    int n = await s.ReadAsync(buf, cts.Token);
                    if (n > 0) await s.WriteAsync(buf.AsMemory(0, n), cts.Token);
                }
                catch { break; }
            }
        });
        return Task.FromResult(new EchoServer(listener, cts));
    }

    private sealed class MockSocks5Server(TcpListener listener, CancellationTokenSource cts) : IAsyncDisposable
    {
        public int AcceptCount;
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
        public ValueTask DisposeAsync()
        {
            cts.Cancel();
            listener.Stop();
            cts.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private static Task<MockSocks5Server> StartMockSocks5ServerAsync(string tag, CancellationToken outerCt)
    {
        _ = tag;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        var server = new MockSocks5Server(listener, cts);
        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                    Interlocked.Increment(ref server.AcceptCount);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (NetworkStream s = client.GetStream())
                        {
                            byte[] greet = new byte[2];
                            await s.ReadExactlyAsync(greet, cts.Token);
                            byte[] methods = new byte[greet[1]];
                            await s.ReadExactlyAsync(methods, cts.Token);
                            await s.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

                            byte[] req = new byte[4];
                            await s.ReadExactlyAsync(req, cts.Token);
                            string host;
                            if (req[3] == 0x01)
                            {
                                byte[] ip = new byte[4];
                                await s.ReadExactlyAsync(ip, cts.Token);
                                host = new IPAddress(ip).ToString();
                            }
                            else
                            {
                                byte[] lenBuf = new byte[1];
                                await s.ReadExactlyAsync(lenBuf, cts.Token);
                                byte[] dom = new byte[lenBuf[0]];
                                await s.ReadExactlyAsync(dom, cts.Token);
                                host = Encoding.ASCII.GetString(dom);
                            }
                            byte[] portBuf = new byte[2];
                            await s.ReadExactlyAsync(portBuf, cts.Token);
                            int port = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

                            using var remote = new TcpClient();
                            await remote.ConnectAsync(host, port, cts.Token);
                            await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);
                            using NetworkStream rs = remote.GetStream();
                            await Task.WhenAny(s.CopyToAsync(rs, cts.Token), rs.CopyToAsync(s, cts.Token));
                        }
                    });
                }
                catch { break; }
            }
        });
        return Task.FromResult(server);
    }

    [Fact]
    public void ProxyBatchParser_JsonRoundTrip_RemapsChainAndFailoverGuids()
    {
        var jump = new ProxyProfile { Id = Guid.NewGuid(), Name = "Jump", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
        var backup = new ProxyProfile { Id = Guid.NewGuid(), Name = "Backup", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1082 };
        var main = new ProxyProfile
        {
            Id = Guid.NewGuid(),
            Name = "Main",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = 1081,
            UpstreamProxyId = jump.Id,
            FailoverProxyId = backup.Id,
            FailoverTimeoutSeconds = 9
        };

        string json = ProxyBatchParser.ExportToJson([jump, backup, main]);
        ProxyBatchParseResult parsed = ProxyBatchParser.Parse(json);
        Assert.Empty(parsed.Errors);
        Assert.Equal(3, parsed.Proxies.Count);

        ProxyProfile pJump = parsed.Proxies.Single(p => p.Name == "Jump");
        ProxyProfile pBackup = parsed.Proxies.Single(p => p.Name == "Backup");
        ProxyProfile pMain = parsed.Proxies.Single(p => p.Name == "Main");

        Assert.NotEqual(jump.Id, pJump.Id);
        Assert.Equal(pJump.Id, pMain.UpstreamProxyId);
        Assert.Equal(pBackup.Id, pMain.FailoverProxyId);
        Assert.Equal(9, pMain.FailoverTimeoutSeconds);
    }

    [Fact]
    public void ProxyChainResolver_ValidateReferences_RejectsDownstreamDepthOverflow()
    {
        var p0 = new ProxyProfile { Id = Guid.NewGuid(), Name = "P0", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1000 };
        var p1 = new ProxyProfile { Id = Guid.NewGuid(), Name = "P1", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1001 };
        var p2 = new ProxyProfile { Id = Guid.NewGuid(), Name = "P2", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1002, UpstreamProxyId = p1.Id };
        var p3 = new ProxyProfile { Id = Guid.NewGuid(), Name = "P3", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1003, UpstreamProxyId = p2.Id };
        var p4 = new ProxyProfile { Id = Guid.NewGuid(), Name = "P4", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1004, UpstreamProxyId = p3.Id };

        // Linking P1 -> P0 pushes downstream P4 chain to 5 hops (> MaxChainDepth = 4).
        p1.UpstreamProxyId = p0.Id;
        Assert.False(ProxyChainResolver.ValidateReferences(p1, [p0, p1, p2, p3, p4], out string err));
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public async Task BrowserProxyServer_LazyXrayFailover_BadBackupDoesNotBreakHealthyPrimary()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var primarySocks = await StartMockSocks5ServerAsync("primary", cts.Token);
        using var echo = new TcpListener(IPAddress.Loopback, 0);
        echo.Start();
        int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
        Task serveEcho = Task.Run(async () =>
        {
            using TcpClient c = await echo.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = c.GetStream();
            byte[] buf = new byte[16];
            int n = await ns.ReadAsync(buf, cts.Token);
            await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
        }, cts.Token);

        var primaryProfile = new ProxyProfile { Name = "Primary", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = primarySocks.Port };
        var badXrayBackup = new ProxyProfile { Name = "BadXray", Protocol = ProxyProtocol.Vless, Host = "example.com", Port = 443 };
        bool backupResolverCalled = false;

        var route = new BrowserProxyRoute(
            Proxy: primaryProfile,
            Router: TrafficRouter.CreateFromData(bypassLan: false, bypassCn: false, customRules: null, cnData: null),
            BypassGlobalTun: false,
            DirectBypassGlobalTun: false,
            PreferredOutboundInterface: null,
            XrayTransportResolver: (_, _) =>
            {
                backupResolverCalled = true;
                throw new InvalidOperationException("Xray backup broken");
            },
            FailoverCandidates: [primaryProfile, badXrayBackup],
            FailoverTimeoutSeconds: 5);

        using var server = new BrowserProxyServer(route, new BrowserProxyServerOptions(ListenPort: 0, RequireAuth: false));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port, cts.Token);
        using NetworkStream ns = client.GetStream();
        await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n"), cts.Token);
        byte[] hdrBuf = new byte[256];
        int hdrN = await ns.ReadAsync(hdrBuf, cts.Token);
        Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(hdrBuf, 0, hdrN), StringComparison.Ordinal);

        byte[] ping = Encoding.ASCII.GetBytes("ok");
        await ns.WriteAsync(ping, cts.Token);
        byte[] pong = new byte[2];
        await ns.ReadExactlyAsync(pong, cts.Token);
        Assert.Equal("ok", Encoding.ASCII.GetString(pong));
        Assert.False(backupResolverCalled);
        await serveEcho;
    }
}
