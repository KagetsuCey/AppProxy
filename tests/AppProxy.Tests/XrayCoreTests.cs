using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class XrayCoreTests
{
    [Fact]
    public void Parse_VlessRealityUri_ParsesAllParametersAndRoundTrips()
    {
        const string realityUri =
            "vless://6611d690-5e50-403e-9a90-e1877a69e350@cat.vanitas.top:8443" +
            "?encryption=none&security=reality&sni=www.hsbc.hk&fp=chrome" +
            "&pbk=UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8" +
            "&sid=7f86960c6a3cfc&spx=%2F150628bbe37dd65&type=tcp&headerType=none#CAT";

        const string visionWsTlsGrpcInput =
            realityUri + "\n" +
            "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443?encryption=none&security=tls&sni=cdn.example.com&fp=firefox&alpn=h2%2Chttp%2F1.1&allowInsecure=1&type=ws&path=%2Fray&host=cdn.example.com#WSNode\n" +
            "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@[2001:db8::1]:8443?encryption=none&security=reality&sni=www.apple.com&pbk=PUBKEY&type=grpc&serviceName=gun&mode=multi&flow=xtls-rprx-vision#GRPCNode";

        ProxyBatchParseResult parsed = ProxyBatchParser.Parse(visionWsTlsGrpcInput, ProxyProtocol.Socks5, allowXrayProtocols: true);

        Assert.Empty(parsed.Errors);
        Assert.Equal(3, parsed.Proxies.Count);

        ProxyProfile p0 = parsed.Proxies[0];
        Assert.Equal(ProxyProtocol.Vless, p0.Protocol);
        Assert.Equal("VLESS", p0.ProtocolDisplay);
        Assert.Equal("REALITY", p0.SecurityBadgeText);
        Assert.True(p0.RequiresXrayCore);
        Assert.Equal("CAT", p0.Name);
        Assert.Equal("cat.vanitas.top", p0.Host);
        Assert.Equal(8443, p0.Port);
        Assert.NotNull(p0.Vless);
        Assert.Equal("6611d690-5e50-403e-9a90-e1877a69e350", p0.Vless!.Uuid);
        Assert.Equal("none", p0.Vless.Encryption);
        Assert.Equal("reality", p0.Vless.Security);
        Assert.Equal("www.hsbc.hk", p0.Vless.Sni);
        Assert.Equal("chrome", p0.Vless.Fingerprint);
        Assert.Equal("UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8", p0.Vless.PublicKey);
        Assert.Equal("7f86960c6a3cfc", p0.Vless.ShortId);
        Assert.Equal("/150628bbe37dd65", p0.Vless.SpiderX);
        Assert.Equal("tcp", p0.Vless.Network);
        Assert.Equal("none", p0.Vless.HeaderType);

        ProxyProfile p1 = parsed.Proxies[1];
        Assert.Equal("TLS", p1.SecurityBadgeText);
        Assert.Equal("ws", p1.Vless!.Network);
        Assert.Equal("/ray", p1.Vless.Path);
        Assert.Equal("cdn.example.com", p1.Vless.HostHeader);
        Assert.Equal("h2,http/1.1", p1.Vless.Alpn);
        Assert.True(p1.Vless.AllowInsecure);

        ProxyProfile p2 = parsed.Proxies[2];
        Assert.Equal("2001:db8::1", p2.Host);
        Assert.Equal("grpc", p2.Vless!.Network);
        Assert.Equal("gun", p2.Vless.ServiceName);
        Assert.Equal("multi", p2.Vless.Mode);
        Assert.Equal("xtls-rprx-vision", p2.Vless.Flow);

        string exportedUris = ProxyBatchParser.ExportToUriLines(parsed.Proxies);
        ProxyBatchParseResult reparsedUris = ProxyBatchParser.Parse(exportedUris, allowXrayProtocols: true);
        Assert.Empty(reparsedUris.Errors);
        Assert.Equal(3, reparsedUris.Proxies.Count);
        Assert.Equal(ProxyBatchParser.BuildDedupeKey(p0), ProxyBatchParser.BuildDedupeKey(reparsedUris.Proxies[0]));
        Assert.Equal(p0.Vless.SpiderX, reparsedUris.Proxies[0].Vless!.SpiderX);
        Assert.Equal(p0.Name, reparsedUris.Proxies[0].Name);

        string exportedJson = ProxyBatchParser.ExportToJson(parsed.Proxies);
        ProxyBatchParseResult reparsedJson = ProxyBatchParser.Parse(exportedJson, allowXrayProtocols: true);
        Assert.Empty(reparsedJson.Errors);
        Assert.Equal(3, reparsedJson.Proxies.Count);
        Assert.Equal(p0.Vless.PublicKey, reparsedJson.Proxies[0].Vless!.PublicKey);
        Assert.Equal(p1.Vless.AllowInsecure, reparsedJson.Proxies[1].Vless!.AllowInsecure);
    }

    [Fact]
    public void Parse_VlessDisallowedWhenXrayUnconfigured_RejectsWithHint()
    {
        const string input =
            "vless://6611d690-5e50-403e-9a90-e1877a69e350@cat.vanitas.top:8443?security=reality&sni=www.hsbc.hk&pbk=ABC#CAT\n" +
            "socks5://127.0.0.1:1080#LocalSocks\n" +
            "http://127.0.0.1:7890#LocalHttp";

        ProxyBatchParseResult result = ProxyBatchParser.Parse(input, ProxyProtocol.Socks5, allowXrayProtocols: false);

        Assert.Equal(2, result.Proxies.Count);
        Assert.Single(result.Errors);
        Assert.Contains("Xray-core", result.Errors[0].Reason);

        const string jsonInput = """
            [
              {
                "Name": "VlessNode",
                "Protocol": "Vless",
                "Host": "cat.vanitas.top",
                "Port": 8443,
                "Vless": {
                  "Uuid": "6611d690-5e50-403e-9a90-e1877a69e350",
                  "Security": "reality",
                  "Sni": "www.hsbc.hk",
                  "PublicKey": "ABC"
                }
              }
            ]
            """;
        ProxyBatchParseResult jsonResult = ProxyBatchParser.Parse(jsonInput, allowXrayProtocols: false);
        Assert.Empty(jsonResult.Proxies);
        Assert.Single(jsonResult.Errors);
        Assert.Contains("Xray-core", jsonResult.Errors[0].Reason);
    }

    [Fact]
    public void XrayConfigBuilder_SingleAndMulti_GeneratesValidRealityAndDialerProxyJson()
    {
        var proxy = new ProxyProfile
        {
            Name = "CAT",
            Protocol = ProxyProtocol.Vless,
            Host = "cat.vanitas.top",
            Port = 8443,
            Vless = new VlessSettings
            {
                Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                Encryption = "none",
                Flow = "xtls-rprx-vision",
                Network = "tcp",
                Security = "reality",
                Sni = "www.hsbc.hk",
                Fingerprint = "chrome",
                PublicKey = "UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8",
                ShortId = "7f86960c6a3cfc",
                SpiderX = "/150628bbe37dd65"
            }
        };

        string json = XrayConfigBuilder.BuildSingleProxyConfigJson(
            localSocksPort: 20808,
            socksUser: "u1",
            socksPass: "p1",
            proxy: proxy,
            physicalDialerPort: 20999,
            physicalDialerUser: "du",
            physicalDialerPass: "dp");

        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        JsonElement inbound = root.GetProperty("inbounds")[0];
        Assert.Equal("socks", inbound.GetProperty("protocol").GetString());
        Assert.Equal(20808, inbound.GetProperty("port").GetInt32());
        Assert.False(inbound.GetProperty("settings").GetProperty("udp").GetBoolean());
        Assert.Equal("u1", inbound.GetProperty("settings").GetProperty("accounts")[0].GetProperty("user").GetString());

        JsonElement vlessOutbound = root.GetProperty("outbounds")[0];
        Assert.False(vlessOutbound.TryGetProperty("mux", out _));
        Assert.Equal("vless", vlessOutbound.GetProperty("protocol").GetString());
        JsonElement vlessSettings = vlessOutbound.GetProperty("settings");
        Assert.False(vlessSettings.TryGetProperty("vnext", out _));
        Assert.Equal("cat.vanitas.top", vlessSettings.GetProperty("address").GetString());
        Assert.Equal(8443, vlessSettings.GetProperty("port").GetInt32());
        Assert.Equal("6611d690-5e50-403e-9a90-e1877a69e350", vlessSettings.GetProperty("id").GetString());
        Assert.Equal("xtls-rprx-vision", vlessSettings.GetProperty("flow").GetString());

        JsonElement stream = vlessOutbound.GetProperty("streamSettings");
        Assert.Equal("reality", stream.GetProperty("security").GetString());
        JsonElement reality = stream.GetProperty("realitySettings");
        Assert.Equal("www.hsbc.hk", reality.GetProperty("serverName").GetString());
        Assert.Equal("chrome", reality.GetProperty("fingerprint").GetString());
        Assert.Equal("UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8", reality.GetProperty("publicKey").GetString());
        Assert.Equal("7f86960c6a3cfc", reality.GetProperty("shortId").GetString());
        Assert.Equal("/150628bbe37dd65", reality.GetProperty("spiderX").GetString());
        Assert.Equal("physical-direct", stream.GetProperty("sockopt").GetProperty("dialerProxy").GetString());

        JsonElement dialerOutbound = root.GetProperty("outbounds")[1];
        Assert.Equal("physical-direct", dialerOutbound.GetProperty("tag").GetString());
        Assert.Equal("socks", dialerOutbound.GetProperty("protocol").GetString());
        JsonElement dialerSettings = dialerOutbound.GetProperty("settings");
        Assert.False(dialerSettings.TryGetProperty("servers", out _));
        Assert.Equal(20999, dialerSettings.GetProperty("port").GetInt32());
        Assert.Equal("du", dialerSettings.GetProperty("user").GetString());
        Assert.Equal("dp", dialerSettings.GetProperty("pass").GetString());

        JsonElement rule = root.GetProperty("routing").GetProperty("rules")[0];
        Assert.Equal("socks-in-0", rule.GetProperty("inboundTag")[0].GetString());
        Assert.Equal("vless-out-0", rule.GetProperty("outboundTag").GetString());
    }

    [Fact]
    public void XrayConfigBuilder_EnableUdp_ConfiguresSocksUdpAndVlessXudp()
    {
        const string flow = "xtls-rprx-vision";
        const int physicalDialerPort = 20999;
        var proxy = new ProxyProfile
        {
            Protocol = ProxyProtocol.Vless,
            Host = "vless.example",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = Guid.NewGuid().ToString(),
                Flow = flow,
                Network = "tcp",
                Security = "tls"
            }
        };

        string single = XrayConfigBuilder.BuildSingleProxyConfigJson(
            20808, string.Empty, string.Empty, proxy, physicalDialerPort: physicalDialerPort, enableUdp: true);
        XrayInboundMapping[] mappings =
        [
            new(20808, "socks-in-0", "vless-out-0", proxy),
            new(20809, "socks-in-1", "vless-out-1", proxy)
        ];
        string multi = XrayConfigBuilder.BuildMultiProxyConfigJson(
            mappings, string.Empty, string.Empty, physicalDialerPort: physicalDialerPort, enableUdp: true);

        AssertUdpConfig(single, 1);
        AssertUdpConfig(multi, mappings.Length);

        static void AssertUdpConfig(string json, int inboundCount)
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement inbounds = doc.RootElement.GetProperty("inbounds");
            JsonElement outbounds = doc.RootElement.GetProperty("outbounds");
            Assert.Equal(inboundCount, inbounds.GetArrayLength());
            for (int i = 0; i < inboundCount; i++)
            {
                JsonElement settings = inbounds[i].GetProperty("settings");
                Assert.True(settings.GetProperty("udp").GetBoolean());
                Assert.Equal("127.0.0.1", settings.GetProperty("ip").GetString());

                JsonElement outbound = outbounds[i];
                Assert.False(outbound.TryGetProperty("mux", out _));
                JsonElement obSettings = outbound.GetProperty("settings");
                Assert.False(obSettings.TryGetProperty("vnext", out _));
                JsonElement multiplex = obSettings.GetProperty("multiplex");
                Assert.False(multiplex.TryGetProperty("maxInnerConns", out _));
                Assert.Equal(16, multiplex.GetProperty("xudpMaxInnerConns").GetInt32());
                Assert.Equal("allow", multiplex.GetProperty("xudpProxyUDP443").GetString());

                Assert.Equal(flow, obSettings.GetProperty("flow").GetString());
                JsonElement sockopt = outbound.GetProperty("streamSettings").GetProperty("sockopt");
                Assert.Equal("physical-direct", sockopt.GetProperty("dialerProxy").GetString());
            }

            JsonElement dialer = outbounds[inboundCount];
            Assert.Equal("physical-direct", dialer.GetProperty("tag").GetString());
            JsonElement dialerSettings = dialer.GetProperty("settings");
            Assert.False(dialerSettings.TryGetProperty("servers", out _));
            Assert.Equal(physicalDialerPort, dialerSettings.GetProperty("port").GetInt32());
        }
    }

    [Fact]
    public void XrayConfigBuilder_SchemaModes_AndVersionResolution_SupportModernTransitionalAndLegacyXray()
    {
        Assert.Equal(XrayConfigSchemaMode.ModernFlat, XrayCoreManager.ResolveSchemaMode("Xray 26.12.31 (Xray, Penetrates Everything.) b1ed35b (go1.27.5 windows/amd64)"));
        Assert.Equal(XrayConfigSchemaMode.ModernFlat, XrayCoreManager.ResolveSchemaMode("Xray 26.12.22 (Xray, Penetrates Everything.)"));
        Assert.Equal(XrayConfigSchemaMode.FlatLegacyMux, XrayCoreManager.ResolveSchemaMode("Xray 26.11.9 (Xray, Penetrates Everything.)"));
        Assert.Equal(XrayConfigSchemaMode.FlatLegacyMux, XrayCoreManager.ResolveSchemaMode("Xray 25.10.15 (Xray, Penetrates Everything.)"));
        Assert.Equal(XrayConfigSchemaMode.LegacyNested, XrayCoreManager.ResolveSchemaMode("Xray 25.8.3 (Xray, Penetrates Everything.)"));
        Assert.Equal(XrayConfigSchemaMode.LegacyNested, XrayCoreManager.ResolveSchemaMode("Xray 1.8.24 (Xray, Penetrates Everything.)"));
        Assert.Equal(XrayConfigSchemaMode.ModernFlat, XrayCoreManager.ResolveSchemaMode(null));

        var vlessTlsSafe = new ProxyProfile
        {
            Name = "SafeTls",
            Protocol = ProxyProtocol.Vless,
            Host = "safe.example",
            Port = 443,
            Vless = new VlessSettings { Uuid = Guid.NewGuid().ToString(), Security = "tls", AllowInsecure = false, Flow = "xtls-rprx-vision" }
        };
        var vlessTlsInsecure = new ProxyProfile
        {
            Name = "InsecureTls",
            Protocol = ProxyProtocol.Vless,
            Host = "insecure.example",
            Port = 443,
            Vless = new VlessSettings { Uuid = Guid.NewGuid().ToString(), Security = "tls", AllowInsecure = true }
        };

        using (JsonDocument doc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(
                   20808, "u", "p", vlessTlsSafe, physicalDialerPort: 20999, enableUdp: true, schemaMode: XrayConfigSchemaMode.FlatLegacyMux)))
        {
            JsonElement ob = doc.RootElement.GetProperty("outbounds")[0];
            Assert.False(ob.GetProperty("settings").TryGetProperty("vnext", out _));
            Assert.False(ob.GetProperty("settings").TryGetProperty("multiplex", out _));
            Assert.True(ob.GetProperty("mux").GetProperty("enabled").GetBoolean());
            Assert.Equal(16, ob.GetProperty("mux").GetProperty("xudpConcurrency").GetInt32());
            Assert.False(ob.GetProperty("streamSettings").GetProperty("tlsSettings").TryGetProperty("allowInsecure", out _));
        }

        using (JsonDocument doc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(
                   20808, "u", "p", vlessTlsInsecure, physicalDialerPort: 20999, enableUdp: true, schemaMode: XrayConfigSchemaMode.LegacyNested)))
        {
            JsonElement ob = doc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("insecure.example", ob.GetProperty("settings").GetProperty("vnext")[0].GetProperty("address").GetString());
            Assert.True(ob.GetProperty("mux").GetProperty("enabled").GetBoolean());
            Assert.True(ob.GetProperty("streamSettings").GetProperty("tlsSettings").GetProperty("allowInsecure").GetBoolean());
            Assert.Equal(20999, doc.RootElement.GetProperty("outbounds")[1].GetProperty("settings").GetProperty("servers")[0].GetProperty("port").GetInt32());
        }
    }

    [Fact]
    public void XraySidecarSession_ResolveFallbackSchemaMode_HandlesModernAndLegacySchemaErrors()
    {
        Assert.Equal(XrayConfigSchemaMode.ModernFlat,
            XraySidecarSession.ResolveFallbackSchemaMode("The feature VLESS outbound \"settings.vnext\" has been removed", XrayConfigSchemaMode.LegacyNested));
        Assert.Equal(XrayConfigSchemaMode.ModernFlat,
            XraySidecarSession.ResolveFallbackSchemaMode("The feature SOCKS outbound \"settings.servers\" has been removed", XrayConfigSchemaMode.LegacyNested));
        Assert.Equal(XrayConfigSchemaMode.ModernFlat,
            XraySidecarSession.ResolveFallbackSchemaMode("migrated to flat \"settings\"", XrayConfigSchemaMode.FlatLegacyMux));

        Assert.Equal(XrayConfigSchemaMode.LegacyNested,
            XraySidecarSession.ResolveFallbackSchemaMode("VLESS settings: \"vnext\" should have one and only one member", XrayConfigSchemaMode.ModernFlat));
        Assert.Equal(XrayConfigSchemaMode.LegacyNested,
            XraySidecarSession.ResolveFallbackSchemaMode("no vnext configured", XrayConfigSchemaMode.ModernFlat));
        Assert.Equal(XrayConfigSchemaMode.LegacyNested,
            XraySidecarSession.ResolveFallbackSchemaMode("no server configured", XrayConfigSchemaMode.ModernFlat));
        Assert.Equal(XrayConfigSchemaMode.LegacyNested,
            XraySidecarSession.ResolveFallbackSchemaMode("Trojan \"servers\" is empty", XrayConfigSchemaMode.ModernFlat));

        Assert.True(XraySidecarSession.IsPermanentConfigError("Failed to start: failed to load config files"));
        Assert.True(XraySidecarSession.IsPermanentConfigError("feature has been removed"));
        Assert.True(XraySidecarSession.IsPermanentConfigError("failed to build outbound handler"));
        Assert.False(XraySidecarSession.IsPermanentConfigError("address already in use"));
    }

    [Fact]
    public void ProxyProfile_SupportsUdpProxy_ReturnsExpectedValuesForAllProtocols()
    {
        Assert.True(new ProxyProfile { Protocol = ProxyProtocol.Socks5 }.SupportsUdpProxy);
        Assert.True(new ProxyProfile { Protocol = ProxyProtocol.Vless }.SupportsUdpProxy);
        Assert.False(new ProxyProfile { Protocol = ProxyProtocol.Http }.SupportsUdpProxy);
        Assert.False(new ProxyProfile { Protocol = ProxyProtocol.Https }.SupportsUdpProxy);
    }

    [Fact]
    public void AppPaths_ResolveXrayExePath_HandlesCustomDefaultAndMissing()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxyXrayPathTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            string coresDir = AppPaths.GetCoresDirectory(tempRoot);
            Directory.CreateDirectory(coresDir);
            string defaultXray = AppPaths.GetDefaultXrayExePath(tempRoot);
            string customXray = Path.Combine(tempRoot, "custom", "xray.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(customXray)!);

            Assert.Null(AppPaths.ResolveXrayExePath(null, tempRoot));

            File.WriteAllText(defaultXray, "stub");
            Assert.Equal(defaultXray, AppPaths.ResolveXrayExePath(null, tempRoot));

            Assert.Null(AppPaths.ResolveXrayExePath(Path.Combine(tempRoot, "missing.exe"), tempRoot));

            File.WriteAllText(customXray, "stub");
            Assert.Equal(customXray, AppPaths.ResolveXrayExePath($"\"{customXray}\"", tempRoot));
            Assert.Equal(customXray, AppPaths.ResolveXrayExePath("custom\\xray.exe", tempRoot));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task PhysicalDirectSocksProxy_EndToEndConnectWithAuth_RelaysTrafficAndRejectsBadAuth()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

        Task echoTask = Task.Run(async () =>
        {
            using TcpClient conn = await echoListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = conn.GetStream();
            byte[] buf = new byte[64];
            int n = await ns.ReadAsync(buf, cts.Token);
            await ns.WriteAsync(buf.AsMemory(0, n), cts.Token);
        }, cts.Token);

        using var dialer = new PhysicalDirectSocksProxy(bypassGlobalTun: false);

        // Bad credentials must be rejected
        var badCredProxy = new ProxyProfile
        {
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = dialer.Port,
            Username = dialer.Username,
            Password = "wrong-password"
        };
        using (var badClient = new TcpClient())
        {
            await badClient.ConnectAsync(IPAddress.Loopback, dialer.Port, cts.Token);
            await Assert.ThrowsAsync<IOException>(() =>
                Socks5TunnelClient.ConnectAsync(badClient.GetStream(), badCredProxy, "127.0.0.1", echoPort, IPAddress.Loopback, cts.Token));
        }

        // Valid credentials must relay payload end-to-end
        var goodCredProxy = new ProxyProfile
        {
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = dialer.Port,
            Username = dialer.Username,
            Password = dialer.Password
        };
        using (var goodClient = new TcpClient())
        {
            await goodClient.ConnectAsync(IPAddress.Loopback, dialer.Port, cts.Token);
            NetworkStream stream = goodClient.GetStream();
            await Socks5TunnelClient.ConnectAsync(stream, goodCredProxy, "127.0.0.1", echoPort, IPAddress.Loopback, cts.Token);

            byte[] msg = Encoding.UTF8.GetBytes("hello-physical-dialer");
            await stream.WriteAsync(msg, cts.Token);

            byte[] recv = new byte[msg.Length];
            int total = 0;
            while (total < recv.Length)
            {
                int r = await stream.ReadAsync(recv.AsMemory(total, recv.Length - total), cts.Token);
                if (r <= 0) break;
                total += r;
            }
            Assert.Equal("hello-physical-dialer", Encoding.UTF8.GetString(recv, 0, total));
        }

        await echoTask;
    }

    [Fact]
    public void ConfigService_PersistsXrayCorePathAndVlessSettings_OmitsVlessForSocks5()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyXrayCfgTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");

        try
        {
            var svc = new ConfigService(cfgPath);
            var cfg = new AppConfig
            {
                XrayCorePath = @"D:\Tools\xray\xray.exe",
                Proxies =
                [
                    new ProxyProfile { Name = "S5", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 },
                    new ProxyProfile
                    {
                        Name = "CAT",
                        Protocol = ProxyProtocol.Vless,
                        Host = "cat.vanitas.top",
                        Port = 8443,
                        Vless = new VlessSettings
                        {
                            Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                            Security = "reality",
                            Sni = "www.hsbc.hk",
                            Fingerprint = "chrome",
                            PublicKey = "PUBKEY",
                            ShortId = "7f86960c6a3cfc",
                            SpiderX = "/150628bbe37dd65"
                        }
                    }
                ]
            };

            svc.Save(cfg);
            string rawJson = File.ReadAllText(cfgPath);
            Assert.Contains("\"XrayCorePath\"", rawJson);

            AppConfig reloaded = svc.Load();
            Assert.Equal(@"D:\Tools\xray\xray.exe", reloaded.XrayCorePath);
            Assert.Equal(2, reloaded.Proxies.Count);
            Assert.Null(reloaded.Proxies[0].Vless);
            Assert.Equal(ProxyProtocol.Vless, reloaded.Proxies[1].Protocol);
            Assert.NotNull(reloaded.Proxies[1].Vless);
            Assert.Equal("www.hsbc.hk", reloaded.Proxies[1].Vless!.Sni);
            Assert.Equal("PUBKEY", reloaded.Proxies[1].Vless!.PublicKey);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ProxyTester_VlessSidecarOverride_MeasuresRealEndToEndHttpLatency_NotEarlySocksAck()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var mockSocksListener = new TcpListener(IPAddress.Loopback, 0);
        mockSocksListener.Start();
        int socksPort = ((IPEndPoint)mockSocksListener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient conn = await mockSocksListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = conn.GetStream();

            // Greeting (VER, NMETHODS, METHOD)
            byte[] greet = new byte[3];
            await ReadExactBytesAsync(ns, greet, cts.Token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            // CONNECT request (ATYP=0x03 domain)
            byte[] hdr = new byte[4];
            await ReadExactBytesAsync(ns, hdr, cts.Token);
            Assert.Equal(0x03, hdr[3]);
            byte[] lenBuf = new byte[1];
            await ReadExactBytesAsync(ns, lenBuf, cts.Token);
            byte[] domainBuf = new byte[lenBuf[0]];
            await ReadExactBytesAsync(ns, domainBuf, cts.Token);
            byte[] portBuf = new byte[2];
            await ReadExactBytesAsync(ns, portBuf, cts.Token);

            // Xray-core local SOCKS5 inbound immediately replies 0x05 0x00 (0-RTT early ACK)
            await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

            // Wait for end-to-end HTTP probe from ProxyTester
            byte[] reqBuf = new byte[512];
            int n = await ns.ReadAsync(reqBuf, cts.Token);
            string reqText = Encoding.ASCII.GetString(reqBuf, 0, n);
            Assert.StartsWith("GET /generate_204 HTTP/1.1", reqText);

            // Simulate genuine remote VLESS + REALITY + target RTT
            await Task.Delay(90, cts.Token);

            byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await ns.WriteAsync(resp, cts.Token);
        }, cts.Token);

        var vlessProxy = new ProxyProfile
        {
            Name = "VLESS EarlyAck Test",
            Protocol = ProxyProtocol.Vless,
            Host = "remote.example.com",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                Security = "reality",
                Sni = "www.hsbc.hk",
                PublicKey = "PUBKEY"
            }
        };

        var sidecarOverride = new ProxyProfile
        {
            Id = vlessProxy.Id,
            Name = vlessProxy.Name,
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = socksPort
        };

        await ProxyTester.TestProxyAsync(
            vlessProxy,
            probeHost: "www.gstatic.com",
            probePort: 80,
            ct: cts.Token,
            bypassGlobalTun: true,
            resolvedTransportOverride: sidecarOverride);
        await serverTask;

        Assert.Equal("OK", vlessProxy.LastTestStatus);
        Assert.NotNull(vlessProxy.LastLatencyMs);
        Assert.True(vlessProxy.LastLatencyMs >= 70, $"Expected genuine >=70ms RTT, got {vlessProxy.LastLatencyMs}ms");
    }

    [Fact]
    public async Task ProxyTester_VlessSidecarOverride_FailsWhenRemoteClosesAfterEarlySocksAck()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var mockSocksListener = new TcpListener(IPAddress.Loopback, 0);
        mockSocksListener.Start();
        int socksPort = ((IPEndPoint)mockSocksListener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient conn = await mockSocksListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = conn.GetStream();

            byte[] greet = new byte[3];
            await ReadExactBytesAsync(ns, greet, cts.Token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            byte[] hdr = new byte[4];
            await ReadExactBytesAsync(ns, hdr, cts.Token);
            byte[] lenBuf = new byte[1];
            await ReadExactBytesAsync(ns, lenBuf, cts.Token);
            byte[] domainBuf = new byte[lenBuf[0]];
            await ReadExactBytesAsync(ns, domainBuf, cts.Token);
            byte[] portBuf = new byte[2];
            await ReadExactBytesAsync(ns, portBuf, cts.Token);

            // Immediate early ACK followed by immediate remote disconnect (no HTTP response bytes)
            await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);
        }, cts.Token);

        var vlessProxy = new ProxyProfile
        {
            Name = "VLESS Unreachable Test",
            Protocol = ProxyProtocol.Vless,
            Host = "unreachable.example.com",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                Security = "reality",
                Sni = "www.hsbc.hk",
                PublicKey = "PUBKEY"
            }
        };

        var sidecarOverride = new ProxyProfile
        {
            Id = vlessProxy.Id,
            Name = vlessProxy.Name,
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = socksPort
        };

        await ProxyTester.TestProxyAsync(
            vlessProxy,
            probeHost: "www.gstatic.com",
            probePort: 80,
            ct: cts.Token,
            bypassGlobalTun: true,
            resolvedTransportOverride: sidecarOverride);
        await serverTask;

        Assert.Null(vlessProxy.LastLatencyMs);
        Assert.StartsWith("Error:", vlessProxy.LastTestStatus);
    }

    private static async Task ReadExactBytesAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int read = 0;
        while (read < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(read, buf.Length - read), ct);
            if (n <= 0) throw new EndOfStreamException();
            read += n;
        }
    }

    [Fact]
    public Task DownloadFromReleaseApiAsync_ViaSocks5ProxyWithAuth_FollowsRedirectAndExtractsXray() =>
        VerifyProxiedDownloadAsync(
            ProxyProtocol.Socks5,
            ["/release", "/download", "/asset.zip"],
            AcceptAuthenticatedSocksConnectAsync,
            new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 });

    [Fact]
    public Task DownloadFromReleaseApiAsync_ViaHttpConnectProxyWithAuth_ExtractsXray() =>
        VerifyProxiedDownloadAsync(
            ProxyProtocol.Http,
            ["/release", "/asset.zip"],
            AcceptAuthenticatedHttpConnectAsync,
            "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray());

    [Fact]
    public async Task DownloadFromReleaseApiAsync_VlessProxyWithoutExistingXray_ThrowsClearError()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyXrayDownloadTests_");
        try
        {
            var proxy = new ProxyProfile
            {
                Protocol = ProxyProtocol.Vless,
                Host = "127.0.0.1",
                Port = 443
            };

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync("http://127.0.0.1:1/release",
                    baseDir: directory.FullName, downloadProxy: proxy));

            Assert.Contains("VLESS", error.Message);
            Assert.Contains("xray.exe", error.Message);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public Task MainViewModel_XrayDownloadProxyChoices_FiltersVlessAndPersistsSelection() =>
        RunOnSta(() => WithSettingsConfig(service =>
        {
            ProxyProfile[] proxies =
            [
                new() { Name = "Socks", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 },
                new() { Name = "HTTP", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 },
                new() { Name = "HTTPS", Protocol = ProxyProtocol.Https, Host = "127.0.0.1", Port = 8443 },
                new() { Name = "VLESS", Protocol = ProxyProtocol.Vless, Host = "127.0.0.1", Port = 443,
                        Vless = new VlessSettings { Uuid = "6611d690-5e50-403e-9a90-e1877a69e350" } }
            ];
            service.Save(new AppConfig
            {
                XrayCorePath = Path.Combine(Path.GetDirectoryName(service.ConfigPath)!, "missing-xray.exe"),
                Proxies = proxies.ToList()
            });

            Guid socksId = proxies[0].Id;
            Guid vlessId = proxies[3].Id;
            using (var vm = new MainViewModel(service))
            {
                Assert.False(vm.IsXrayCoreAvailable);
                Assert.Equal("直连 / 系统默认", vm.XrayDownloadProxyChoices[0].DisplayName);
                Assert.Equal(new[] { Guid.Empty, socksId, proxies[1].Id, proxies[2].Id },
                    vm.XrayDownloadProxyChoices.Select(choice => choice.Id));

                vm.IsXrayCoreAvailable = true;
                Assert.Contains(vm.XrayDownloadProxyChoices, choice => choice.Id == vlessId);

                vm.XrayDownloadProxyId = socksId;
                vm.SaveConfiguration();
            }

            using var reloaded = new MainViewModel(service);
            Assert.Equal(socksId, reloaded.XrayDownloadProxyId);
            reloaded.Proxies.Remove(Assert.Single(reloaded.Proxies, proxy => proxy.Id == socksId));
            Assert.Equal(Guid.Empty, reloaded.XrayDownloadProxyId);
            Assert.DoesNotContain(reloaded.XrayDownloadProxyChoices, choice => choice.Id == socksId);
        }));

    [Fact]
    public Task SettingsPageView_LoadsWithDownloadProxyBindingsOnSta() =>
        RunOnSta(() => WithSettingsConfig(service =>
        {
            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);
            try
            {
                var proxy = new ProxyProfile
                {
                    Name = "Test SOCKS5", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080
                };
                service.Save(new AppConfig { Proxies = [proxy] });
                using var vm = new MainViewModel(service);
                var view = new SettingsPageView { DataContext = vm };

                var size = new Size(800, 600);
                view.Measure(size);
                view.Arrange(new Rect(size));
                view.UpdateLayout();

                var selector = Assert.IsType<ComboBox>(view.FindName("XrayDownloadProxySelector"));
                Assert.Same(vm.XrayDownloadProxyChoices, selector.ItemsSource);
                Assert.Equal(Guid.Empty, selector.SelectedValue);
                selector.SetCurrentValue(ComboBox.SelectedValueProperty, proxy.Id);
                Assert.Equal(proxy.Id, vm.XrayDownloadProxyId);
                Assert.True(selector.IsEnabled);
                vm.IsDownloadingXray = true;
                Assert.False(selector.IsEnabled);
                vm.IsDownloadingXray = false;
                Assert.True(selector.IsEnabled);
                listener.Flush();
                Assert.Empty(traceOutput.ToString());
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
            }
        }));

    private const string ProxyUser = "download-user";
    private const string ProxyPassword = "download-password";
    private const string ReleaseTag = "v26.1.1";
    private const string DetectedVersion = "Xray 26.1.1";

    private static async Task VerifyProxiedDownloadAsync(
        ProxyProtocol protocol,
        string[] expectedPaths,
        Func<Stream, IPEndPoint, CancellationToken, Task> verifyConnect,
        byte[] connectReply)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyXrayDownloadTests_");
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            CancellationToken ct = timeout.Token;
            using var origin = new TcpListener(IPAddress.Loopback, 0);
            using var proxy = new TcpListener(IPAddress.Loopback, 0);
            origin.Start();
            proxy.Start();
            var originEndpoint = (IPEndPoint)origin.LocalEndpoint;
            string originUrl = $"http://{originEndpoint}";
            string assetName = Environment.Is64BitOperatingSystem ? "Xray-windows-64.zip" : "Xray-windows-32.zip";
            byte[] exeBytes = "fake xray executable"u8.ToArray();
            byte[] archive = CreateXrayZip(exeBytes);
            byte[] release = JsonSerializer.SerializeToUtf8Bytes(new
            {
                tag_name = ReleaseTag,
                assets = new[] { new { name = assetName, browser_download_url = originUrl + expectedPaths[1] } }
            });

            Task originTask = ServeReleaseAsync(origin, expectedPaths, release, archive, ct);
            Task proxyTask = RelayThroughProxyAsync(proxy, originEndpoint, expectedPaths, verifyConnect, connectReply, ct);
            var profile = new ProxyProfile
            {
                Protocol = protocol,
                Host = "127.0.0.1",
                Port = ((IPEndPoint)proxy.LocalEndpoint).Port,
                Username = ProxyUser,
                Password = ProxyPassword
            };
            Task<XrayDownloadResult> download = XrayCoreManager.DownloadFromReleaseApiAsync(originUrl + "/release",
                baseDir: directory.FullName, ct: ct, downloadProxy: profile, bypassGlobalTun: false,
                versionDetector: (_, _) => Task.FromResult<string?>(DetectedVersion));

            await Task.WhenAll(originTask, proxyTask, download);
            string exePath = Path.Combine(directory.FullName, "data", "cores", "xray.exe");
            Assert.Equal(new XrayDownloadResult(exePath, ReleaseTag, DetectedVersion), await download);
            Assert.Equal(exeBytes, await File.ReadAllBytesAsync(exePath, ct));
            Assert.Equal(exePath, Assert.Single(Directory.GetFiles(Path.GetDirectoryName(exePath)!)));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static byte[] CreateXrayZip(byte[] exeBytes)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        using (Stream exe = zip.CreateEntry("xray.exe").Open())
        {
            exe.Write(exeBytes);
        }
        return buffer.ToArray();
    }

    private static async Task ServeReleaseAsync(TcpListener origin, string[] expectedPaths,
        byte[] release, byte[] archive, CancellationToken ct)
    {
        foreach (string path in expectedPaths)
        {
            using TcpClient client = await origin.AcceptTcpClientAsync(ct);
            NetworkStream stream = client.GetStream();
            Assert.StartsWith($"GET {path} HTTP/1.1\r\n", await ReadHttpHeadersAsync(stream, ct));
            (string status, string header, byte[] body) = path switch
            {
                "/release" => ("200 OK", "Content-Type: application/json\r\n", release),
                "/download" => ("302 Found", "Location: /asset.zip\r\n", Array.Empty<byte>()),
                "/asset.zip" => ("200 OK", "Content-Type: application/zip\r\n", archive),
                _ => throw new InvalidOperationException($"Unexpected request path {path}.")
            };
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status}\r\n{header}Content-Length: {body.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(body, ct);
        }
    }

    private static async Task RelayThroughProxyAsync(TcpListener proxy, IPEndPoint originEndpoint,
        string[] expectedPaths, Func<Stream, IPEndPoint, CancellationToken, Task> verifyConnect,
        byte[] connectReply, CancellationToken ct)
    {
        foreach (string path in expectedPaths)
        {
            using TcpClient client = await proxy.AcceptTcpClientAsync(ct);
            NetworkStream stream = client.GetStream();
            await verifyConnect(stream, originEndpoint, ct);
            using var upstream = new TcpClient();
            await upstream.ConnectAsync(originEndpoint.Address, originEndpoint.Port, ct);
            NetworkStream target = upstream.GetStream();
            await stream.WriteAsync(connectReply, ct);

            // Each mock response closes its connection, so only one bodyless GET crosses each tunnel.
            string request = await ReadHttpHeadersAsync(stream, ct);
            Assert.StartsWith($"GET {path} HTTP/1.1\r\n", request);
            await target.WriteAsync(Encoding.ASCII.GetBytes(request), ct);
            await target.CopyToAsync(stream, ct);
        }
    }

    private static async Task AcceptAuthenticatedSocksConnectAsync(Stream stream, IPEndPoint target, CancellationToken ct)
    {
        byte[] greeting = new byte[2];
        await ReadExactBytesAsync(stream, greeting, ct);
        Assert.Equal(5, greeting[0]);
        byte[] methods = new byte[greeting[1]];
        await ReadExactBytesAsync(stream, methods, ct);
        Assert.Contains((byte)2, methods);
        await stream.WriteAsync(new byte[] { 5, 2 }, ct);

        byte[] authHeader = new byte[2];
        await ReadExactBytesAsync(stream, authHeader, ct);
        Assert.Equal(1, authHeader[0]);
        byte[] user = new byte[authHeader[1]];
        await ReadExactBytesAsync(stream, user, ct);
        byte[] passwordLength = new byte[1];
        await ReadExactBytesAsync(stream, passwordLength, ct);
        byte[] password = new byte[passwordLength[0]];
        await ReadExactBytesAsync(stream, password, ct);
        Assert.Equal(ProxyUser, Encoding.UTF8.GetString(user));
        Assert.Equal(ProxyPassword, Encoding.UTF8.GetString(password));
        await stream.WriteAsync(new byte[] { 1, 0 }, ct);

        byte[] connect = new byte[10];
        await ReadExactBytesAsync(stream, connect, ct);
        Assert.Equal(new byte[] { 5, 1, 0, 1 }, connect[..4]);
        Assert.Equal(target.Address, new IPAddress(connect[4..8]));
        Assert.Equal(target.Port, BinaryPrimitives.ReadUInt16BigEndian(connect.AsSpan(8)));
    }

    private static async Task AcceptAuthenticatedHttpConnectAsync(Stream stream, IPEndPoint target, CancellationToken ct)
    {
        string[] headers = (await ReadHttpHeadersAsync(stream, ct)).Split("\r\n");
        Assert.Equal($"CONNECT {target} HTTP/1.1", headers[0]);
        string credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ProxyUser}:{ProxyPassword}"));
        Assert.Contains($"Proxy-Authorization: Basic {credentials}", headers);
    }

    private static async Task<string> ReadHttpHeadersAsync(Stream stream, CancellationToken ct)
    {
        byte[] next = new byte[1];
        var headers = new StringBuilder();
        while (headers.Length < 8192)
        {
            await ReadExactBytesAsync(stream, next, ct);
            headers.Append((char)next[0]);
            int end = headers.Length;
            if (end >= 4 && headers[end - 4] == '\r' && headers[end - 3] == '\n'
                && headers[end - 2] == '\r' && headers[end - 1] == '\n')
            {
                return headers.ToString();
            }
        }
        throw new IOException("Mock HTTP headers exceeded 8 KiB.");
    }

    private static void WithSettingsConfig(Action<ConfigService> action)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyXraySettingsTests_");
        try
        {
            action(new ConfigService(Path.Combine(directory.FullName, "config.json")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static Task RunOnSta(Action action) => WpfTestHost.RunAsync(action);

    [Fact]
    public void XrayCoreManager_ParseSha256FromDgst_SupportsOpenSsl3AndLegacyFormatsAndRejectsInvalid()
    {
        const string digestUpper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        const string digestLower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // OpenSSL 3.x multi-line XTLS/Xray-core .dgst format
        string openSsl3 = $"""
            MD5= 0123456789abcdef0123456789abcdef
            SHA1= 0123456789abcdef0123456789abcdef01234567
            SHA2-256= {digestUpper}
            SHA2-512= {digestLower}{digestLower}
            """;
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst(openSsl3));

        // Legacy OpenSSL 1.1.x & alternative formats
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"SHA256= {digestUpper}\n"));
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"SHA256={digestLower}\n"));
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"SHA-256= {digestUpper}\n"));
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"SHA2-256(Xray-windows-64.zip)= {digestLower}\n"));
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"SHA256(Xray-windows-64.zip)= {digestUpper}\n"));
        Assert.Equal(digestLower, XrayCoreManager.ParseSha256FromDgst($"sha256:{digestLower}\n"));

        // Invalid / non-SHA-256 contents must fail closed
        Assert.Null(XrayCoreManager.ParseSha256FromDgst(string.Empty));
        Assert.Null(XrayCoreManager.ParseSha256FromDgst($"MD5= 0123456789abcdef0123456789abcdef\nSHA1= 0123456789abcdef0123456789abcdef01234567\nSHA2-512= {digestLower}{digestLower}\n"));
        Assert.Null(XrayCoreManager.ParseSha256FromDgst($"SHA2-256= {digestLower[..63]}\n"));
        Assert.Null(XrayCoreManager.ParseSha256FromDgst($"SHA2-256= {digestLower}0\n"));
        Assert.Null(XrayCoreManager.ParseSha256FromDgst($"SHA2-256= {digestLower[..63]}g\n"));
        Assert.Null(XrayCoreManager.ParseSha256FromDgst("garbage without delimiter"));
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_FailsClosedOnMalformedDgst()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayDgstTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        string assetName = "Xray-windows-64.zip";
        byte[] dummyZip = Encoding.ASCII.GetBytes("PK\x05\x06" + new string('\0', 18));
        string releaseJson =
            $$"""
            {
              "tag_name": "v25.0.0",
              "assets": [
                { "name": "{{assetName}}", "browser_download_url": "http://127.0.0.1:{{port}}/{{assetName}}" },
                { "name": "{{assetName}}.dgst", "browser_download_url": "http://127.0.0.1:{{port}}/{{assetName}}.dgst" }
              ]
            }
            """;

        Task serverTask = Task.Run(async () =>
        {
            for (int i = 0; i < 3; i++)
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream stream = client.GetStream();
                byte[] buf = new byte[4096];
                int n = await stream.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                string firstLine = req.Split("\r\n")[0];

                byte[] payload;
                string contentType;
                if (firstLine.Contains("/release", StringComparison.Ordinal))
                {
                    payload = Encoding.UTF8.GetBytes(releaseJson);
                    contentType = "application/json";
                }
                else if (firstLine.Contains(".dgst", StringComparison.Ordinal))
                {
                    payload = Encoding.UTF8.GetBytes("MD5= 0123456789abcdef\nno sha256 here\n");
                    contentType = "text/plain";
                }
                else
                {
                    payload = dummyZip;
                    contentType = "application/zip";
                }

                string header =
                    $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
                await stream.WriteAsync(payload, cts.Token);
            }
        }, cts.Token);

        try
        {
            var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"http://127.0.0.1:{port}/release",
                    baseDir: tempDir,
                    bypassGlobalTun: false,
                    ct: cts.Token,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.0.0")));

            await serverTask;
            Assert.Contains("SHA-256", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_RejectsRedirectToUntrustedHostBeforeFollowing()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayRedirTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        string assetName = "Xray-windows-64.zip";
        string releaseJson =
            $$"""
            {
              "tag_name": "v25.0.0",
              "assets": [
                { "name": "{{assetName}}", "browser_download_url": "http://127.0.0.1:{{port}}/redirect" }
              ]
            }
            """;

        Task serverTask = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream stream = client.GetStream();
                byte[] buf = new byte[4096];
                int n = await stream.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                string firstLine = req.Split("\r\n")[0];
                string resp;
                if (firstLine.Contains("/release", StringComparison.Ordinal))
                {
                    byte[] body = Encoding.UTF8.GetBytes(releaseJson);
                    resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                    await stream.WriteAsync(body, cts.Token);
                }
                else
                {
                    resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/xray.zip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                }
            }
        }, cts.Token);

        try
        {
            var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"http://127.0.0.1:{port}/release",
                    baseDir: tempDir,
                    bypassGlobalTun: false,
                    ct: cts.Token,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.0.0")));

            await serverTask;
            Assert.Contains("evil.example.com", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_RejectsOversizedReleaseJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayBigJson_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = client.GetStream();
            byte[] buf = new byte[4096];
            _ = await stream.ReadAsync(buf, cts.Token);
            string resp =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: 5242880\r\n" +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
        }, cts.Token);

        try
        {
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"http://127.0.0.1:{port}/release",
                    baseDir: tempDir,
                    bypassGlobalTun: false,
                    ct: cts.Token,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.0.0")));

            await serverTask;
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }
}
