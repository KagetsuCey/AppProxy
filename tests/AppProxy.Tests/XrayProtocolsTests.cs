using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class XrayProtocolsTests
{
    private const string TestUuid = "11111111-2222-3333-4444-555555555555";
    private const string Ss2022Key = "c2VydmVyS2V5MTIzNDU2Nw==:dXNlcktleTEyMzQ1Njc4OQ==";

    [Fact]
    public void Parse_TrojanUris_ParsesAndRoundTrips()
    {
        string input = string.Join('\n',
            "trojan://p%40ss%3Aword@tr-tls.example.com:443?sni=cdn.example.com&fp=firefox&alpn=h2%2Chttp%2F1.1&allowInsecure=1&type=ws&path=%2Ftrojan&host=cdn.example.com#TrojanWS",
            "trojan://secret123@[2001:db8::9]:8443?security=reality&sni=www.apple.com&pbk=REALITYKEY&sid=01ab&spx=%2Fx&type=grpc&serviceName=trsvc&mode=multi&flow=xtls-rprx-vision#TrojanReality",
            "trojan://defaultsec@tr-default.example.com:443#TrojanDefault");

        var parsed = ProxyBatchParser.Parse(input, allowXrayProtocols: true);
        Assert.Empty(parsed.Errors);
        Assert.Equal(3, parsed.Proxies.Count);

        var (p0, p1, p2) = (parsed.Proxies[0], parsed.Proxies[1], parsed.Proxies[2]);
        Assert.Equal(ProxyProtocol.Trojan, p0.Protocol);
        Assert.Equal("TROJAN", p0.ProtocolDisplay);
        Assert.Equal("TLS", p0.SecurityBadgeText);
        Assert.True(p0.RequiresXrayCore && p0.SupportsUdpProxy && !p0.HasAuth);
        Assert.Equal("p@ss:word", p0.Trojan!.Password);
        Assert.Equal("WS · cdn.example.com · /trojan", p0.ProtocolSummaryText);
        Assert.Equal(p0.ProtocolSummaryText, p0.VlessSummaryText);
        Assert.True(p0.Trojan.AllowInsecure);
        Assert.Equal("h2,http/1.1", p0.Trojan.Alpn);

        Assert.Equal("2001:db8::9", p1.Host);
        Assert.Equal("REALITY", p1.SecurityBadgeText);
        Assert.Equal("trsvc", p1.Trojan!.ServiceName);
        Assert.Equal("REALITYKEY", p1.Trojan.PublicKey);
        Assert.Equal("tls", p2.Trojan!.NormalizedSecurity);

        AssertRoundTrips(parsed.Proxies);
    }

    [Fact]
    public void Parse_VmessUris_ParsesJsonAndUriFallbackAndRoundTrips()
    {
        static string B64(string json) => "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

        string input = string.Join('\n',
            B64($$$"""{"v":"2","ps":"VMessWS","add":"vm.example.com","port":"443","id":"{{{TestUuid}}}","aid":"0","scy":"aes-128-gcm","net":"ws","type":"none","host":"edge.example.com","path":"/vmws","tls":"tls","sni":"edge.example.com","alpn":"h2,http/1.1","fp":"chrome","allowInsecure":1}"""),
            B64($$$"""{"v":"2","ps":"VMessGRPC","add":"grpc.example.com","port":8443,"id":"{{{TestUuid}}}","aid":2,"scy":"auto","net":"grpc","type":"multi","path":"vmgrpc","tls":"tls","sni":"grpc.example.com"}"""),
            B64($$$"""{"v":"2","ps":"VMessXHTTP","add":"xh.example.com","port":80,"id":"{{{TestUuid}}}","aid":0,"scy":"chacha20-poly1305","net":"xhttp","host":"xh.example.com","path":"/xh","mode":"packet-up","tls":""}"""),
            $"vmess://{TestUuid}@uri-vm.example.com:443?security=tls&sni=uri-vm.example.com&type=ws&path=%2Ffallback&aid=1&scy=zero#VMessURI");

        var parsed = ProxyBatchParser.Parse(input, allowXrayProtocols: true);
        Assert.Empty(parsed.Errors);
        Assert.Equal(4, parsed.Proxies.Count);

        var p0 = parsed.Proxies[0];
        Assert.Equal(ProxyProtocol.Vmess, p0.Protocol);
        Assert.Equal("VMESS", p0.ProtocolDisplay);
        Assert.Equal("TLS", p0.SecurityBadgeText);
        Assert.True(p0.RequiresXrayCore && p0.SupportsUdpProxy && p0.Vmess!.AllowInsecure);
        Assert.Equal("aes-128-gcm", p0.Vmess.Cipher);

        Assert.Equal(2, parsed.Proxies[1].Vmess!.AlterId);
        Assert.Equal("vmgrpc", parsed.Proxies[1].Vmess!.ServiceName);
        Assert.Equal("multi", parsed.Proxies[1].Vmess!.Mode);
        Assert.Equal(string.Empty, parsed.Proxies[2].SecurityBadgeText);
        Assert.Equal("packet-up", parsed.Proxies[2].Vmess!.Mode);
        Assert.Equal("zero", parsed.Proxies[3].Vmess!.Cipher);

        AssertRoundTrips(parsed.Proxies);
    }

    [Fact]
    public void Parse_ShadowsocksUris_ParsesSip002Ss2022LegacyAndUotAndRoundTrips()
    {
        string sip002 = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:my-secret-pass"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string legacy = Convert.ToBase64String(Encoding.UTF8.GetBytes("chacha20-ietf-poly1305:legacy-pass@legacy.example.com:8388"));

        string input = string.Join('\n',
            $"ss://{sip002}@ss1.example.com:8388?uot=1#SS-AEAD",
            $"ss://2022-blake3-aes-128-gcm:{Uri.EscapeDataString(Ss2022Key)}@[2001:db8::5]:9443#SS-2022",
            $"ss://{legacy}#SS-Legacy");

        var parsed = ProxyBatchParser.Parse(input, allowXrayProtocols: true);
        Assert.Empty(parsed.Errors);
        Assert.Equal(3, parsed.Proxies.Count);

        var (p0, p1, p2) = (parsed.Proxies[0], parsed.Proxies[1], parsed.Proxies[2]);
        Assert.Equal("SS", p0.ProtocolDisplay);
        Assert.Equal("AEAD", p0.SecurityBadgeText);
        Assert.True(p0.RequiresXrayCore && p0.SupportsUdpProxy && p0.Shadowsocks!.Uot);
        Assert.Equal("aes-256-gcm · UoT", p0.ProtocolSummaryText);

        Assert.Equal("SS-2022", p1.SecurityBadgeText);
        Assert.Equal("2001:db8::5", p1.Host);
        Assert.Equal(Ss2022Key, p1.Shadowsocks!.Password);
        Assert.Equal("chacha20-ietf-poly1305", p2.Shadowsocks!.Method);

        AssertRoundTrips(parsed.Proxies);
    }

    [Fact]
    public void Parse_DisallowsNewXrayProtocolsWhenUnconfigured()
    {
        string vmess = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(
            $$$"""{"v":"2","ps":"VM","add":"vm.example.com","port":443,"id":"{{{TestUuid}}}"}"""));
        var uriResult = ProxyBatchParser.Parse(
            $"trojan://pw@tr.example.com:443#TR\n{vmess}\nss://aes-256-gcm:pw@ss.example.com:8388#SS\nsocks5://127.0.0.1:1080#OK",
            allowXrayProtocols: false);
        Assert.Single(uriResult.Proxies);
        Assert.Equal(3, uriResult.Errors.Count);
        Assert.All(uriResult.Errors, err => Assert.Contains("Xray-core", err.Reason));

        var jsonResult = ProxyBatchParser.Parse($$$"""
            [
              { "Name": "TR", "Protocol": "Trojan", "Host": "tr.example.com", "Port": 443, "Trojan": { "Password": "pw" } },
              { "Name": "VM", "Protocol": "Vmess", "Host": "vm.example.com", "Port": 443, "Vmess": { "Uuid": "{{{TestUuid}}}" } },
              { "Name": "SS", "Protocol": "Shadowsocks", "Host": "ss.example.com", "Port": 8388, "Shadowsocks": { "Method": "aes-256-gcm", "Password": "pw" } }
            ]
            """, allowXrayProtocols: false);
        Assert.Empty(jsonResult.Proxies);
        Assert.Equal(3, jsonResult.Errors.Count);
    }

    [Fact]
    public void XrayConfigBuilder_BuildsSingleAndMixedBatchConfigs()
    {
        var vless = new ProxyProfile
        {
            Name = "VLESS", Protocol = ProxyProtocol.Vless, Host = "vl.example.com", Port = 443,
            Vless = new VlessSettings { Uuid = TestUuid, Security = "reality", Sni = "www.hsbc.hk", PublicKey = "PBK" }
        };
        var trojan = CreateTrojan();
        var vmess = CreateVmess();
        var ss = CreateSs(uot: true, ss2022: true);

        using (var doc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(20810, "u", "p", trojan, 30808, "du", "dp", enableUdp: true)))
        {
            var ob = doc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("trojan-out-0", ob.GetProperty("tag").GetString());
            Assert.Equal("trojan", ob.GetProperty("protocol").GetString());
            Assert.False(ob.TryGetProperty("mux", out _));
            Assert.False(ob.GetProperty("settings").TryGetProperty("servers", out _));
            Assert.Equal("tr-pass", ob.GetProperty("settings").GetProperty("password").GetString());
            Assert.False(ob.GetProperty("settings").TryGetProperty("flow", out _));
            Assert.Equal("physical-direct", ob.GetProperty("streamSettings").GetProperty("sockopt").GetProperty("dialerProxy").GetString());
        }

        using (var doc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(20811, "u", "p", vmess, 30808, "du", "dp", enableUdp: true)))
        {
            var ob = doc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("vmess-out-0", ob.GetProperty("tag").GetString());
            Assert.Equal("vmess", ob.GetProperty("protocol").GetString());
            Assert.False(ob.TryGetProperty("mux", out _));
            Assert.False(ob.GetProperty("settings").TryGetProperty("vnext", out _));
            Assert.Equal(TestUuid, ob.GetProperty("settings").GetProperty("id").GetString());
            Assert.Equal("auto", ob.GetProperty("settings").GetProperty("security").GetString());
            Assert.Equal("cdn.vm.example", ob.GetProperty("streamSettings").GetProperty("httpSettings").GetProperty("host")[0].GetString());
        }

        using (var legacyDoc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(20811, "u", "p", vmess, 30808, "du", "dp", enableUdp: true, schemaMode: XrayConfigSchemaMode.LegacyNested)))
        {
            var ob = legacyDoc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal(2, ob.GetProperty("settings").GetProperty("vnext")[0].GetProperty("users")[0].GetProperty("alterId").GetInt32());
        }

        using (var doc = JsonDocument.Parse(XrayConfigBuilder.BuildSingleProxyConfigJson(20812, "u", "p", ss, 30808, "du", "dp", enableUdp: true)))
        {
            var ob = doc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("ss-out-0", ob.GetProperty("tag").GetString());
            var settings = ob.GetProperty("settings");
            Assert.False(settings.TryGetProperty("servers", out _));
            Assert.True(settings.GetProperty("uot").GetBoolean());
            Assert.Equal(2, settings.GetProperty("UoTVersion").GetInt32());
            Assert.Equal("physical-direct", ob.GetProperty("streamSettings").GetProperty("sockopt").GetProperty("dialerProxy").GetString());
        }

        XrayInboundMapping[] mappings =
        [
            new(21000, "socks-in-0", "vless-out-0", vless),
            new(21001, "socks-in-1", "xray-out-1", trojan),
            new(21002, "socks-in-2", "xray-out-2", vmess),
            new(21003, "socks-in-3", "xray-out-3", ss)
        ];
        using var batchDoc = JsonDocument.Parse(XrayConfigBuilder.BuildMultiProxyConfigJson(mappings, "u", "p", 30808, "du", "dp", enableUdp: true));
        Assert.Equal(4, batchDoc.RootElement.GetProperty("inbounds").GetArrayLength());
        Assert.Equal(6, batchDoc.RootElement.GetProperty("outbounds").GetArrayLength());
        Assert.Equal(4, batchDoc.RootElement.GetProperty("routing").GetProperty("rules").GetArrayLength());
    }

    [Fact]
    public void BridgeProxyConfig_RoundTripsNewProtocols()
    {
        foreach (var original in new[] { CreateTrojan(), CreateVmess(), CreateSs(uot: true, ss2022: false) })
        {
            string json = BridgeIpcCodec.SerializeLine(BridgeProxyConfig.FromProfile(original));
            var roundTripped = BridgeIpcCodec.DeserializeLine<BridgeProxyConfig>(json)!.ToProfile();
            Assert.Equal(original.Protocol, roundTripped.Protocol);
            Assert.Equal(ProxyBatchParser.BuildDedupeKey(original), ProxyBatchParser.BuildDedupeKey(roundTripped));
            Assert.Equal(original.ProtocolSummaryText, roundTripped.ProtocolSummaryText);
        }
    }

    [Fact]
    public void SecurityPolicyAndAutoGrouper_SupportNewProtocols()
    {
        Assert.True(ProxySecurityPolicyAdvisor.Recommend(CreateTrojan()) is { RemoteDns: true, EnableUdpProxy: true, BlockPublicUdp: false });
        Assert.True(ProxySecurityPolicyAdvisor.Recommend(CreateVmess()) is { RemoteDns: true, EnableUdpProxy: true, BlockPublicUdp: false });
        Assert.True(ProxySecurityPolicyAdvisor.Recommend(CreateSs(uot: true, ss2022: true)) is { RemoteDns: true, EnableUdpProxy: true, BlockPublicUdp: false });
        Assert.True(ProxySecurityPolicyAdvisor.Recommend(CreateSs(uot: false, ss2022: false)) is { RemoteDns: true, EnableUdpProxy: false, BlockPublicUdp: true });

        Assert.Equal("TROJAN (TLS)", ProxyAutoGrouper.InferGroupName(CreateTrojan(), ProxyAutoGroupStrategy.Protocol));
        Assert.Equal("VMESS (TLS)", ProxyAutoGrouper.InferGroupName(CreateVmess(), ProxyAutoGroupStrategy.Protocol));
        Assert.Equal("SS (SS-2022)", ProxyAutoGrouper.InferGroupName(CreateSs(uot: true, ss2022: true), ProxyAutoGroupStrategy.Protocol));
        Assert.Equal("SS (AEAD)", ProxyAutoGrouper.InferGroupName(CreateSs(uot: false, ss2022: false), ProxyAutoGroupStrategy.Protocol));

        var jpTrojan = CreateTrojan();
        jpTrojan.Host = "edge.example.com";
        jpTrojan.Trojan!.Sni = "tokyo.example.jp";
        Assert.Equal("日本 (JP)", ProxyAutoGrouper.InferGroupName(jpTrojan, ProxyAutoGroupStrategy.Region));

        var dup = jpTrojan.CreateDuplicate([jpTrojan.Name]);
        Assert.Equal(jpTrojan.Trojan.Password, dup.Trojan!.Password);
        Assert.NotSame(jpTrojan.Trojan, dup.Trojan);
    }

    [Fact]
    public Task MainViewModel_AndViews_HandleNewProtocols() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_XrayProtos_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            try
            {
                var vm = new MainViewModel(new ConfigService(Path.Combine(tempDir, "config.json")));
                vm.Proxies.Clear();

                var ss = CreateSs(uot: true, ss2022: true);
                var (added, skipped) = vm.ImportProxies([CreateTrojan(), CreateVmess(), ss]);
                Assert.Equal((3, 0, 3), (added, skipped, vm.Proxies.Count));
                Assert.Contains("TROJAN 1", vm.ProxyProtocolBreakdownText);
                Assert.Contains("VMESS 1", vm.ProxyProtocolBreakdownText);
                Assert.Contains("SS 1", vm.ProxyProtocolBreakdownText);

                foreach (string filter in new[] { "Trojan", "Vmess", "Shadowsocks" })
                {
                    vm.ProxyProtocolFilter = filter;
                    Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>());
                }
                vm.ProxyProtocolFilter = "All";
                vm.ProxySearchText = "2022-blake3";
                Assert.Single(vm.FilteredProxies.Cast<ProxyProfile>());
                vm.ProxySearchText = string.Empty;

                var view = new ProxiesPageView { DataContext = vm };
                var window = new Window { Width = 960, Height = 720, Content = view };
                try
                {
                    view.Measure(new Size(960, 720));
                    view.Arrange(new Rect(0, 0, 960, 720));
                    view.UpdateLayout();
                    Assert.True(view.ActualWidth > 0);
                }
                finally { window.Close(); }

                var editDialog = new ProxyEditDialog(ss, isCloneMode: false, xrayAvailable: true);
                try
                {
                    editDialog.Measure(new Size(560, 680));
                    editDialog.Arrange(new Rect(0, 0, 560, 680));
                    editDialog.UpdateLayout();
                    Assert.Equal(7, Assert.IsType<ComboBox>(editDialog.FindName("ProtocolCombo")).Items.Count);
                    Assert.Equal(Visibility.Visible, Assert.IsType<StackPanel>(editDialog.FindName("ShadowsocksSettingsPanel")).Visibility);
                }
                finally { editDialog.Close(); }
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });

    private static void AssertRoundTrips(IReadOnlyList<ProxyProfile> proxies)
    {
        var uriReparsed = ProxyBatchParser.Parse(ProxyBatchParser.ExportToUriLines(proxies), allowXrayProtocols: true);
        Assert.Empty(uriReparsed.Errors);
        Assert.Equal(proxies.Count, uriReparsed.Proxies.Count);
        for (int i = 0; i < proxies.Count; i++)
        {
            Assert.Equal(ProxyBatchParser.BuildDedupeKey(proxies[i]), ProxyBatchParser.BuildDedupeKey(uriReparsed.Proxies[i]));
        }

        var jsonReparsed = ProxyBatchParser.Parse(ProxyBatchParser.ExportToJson(proxies), allowXrayProtocols: true);
        Assert.Empty(jsonReparsed.Errors);
        Assert.Equal(proxies.Count, jsonReparsed.Proxies.Count);
        for (int i = 0; i < proxies.Count; i++)
        {
            Assert.Equal(ProxyBatchParser.BuildDedupeKey(proxies[i]), ProxyBatchParser.BuildDedupeKey(jsonReparsed.Proxies[i]));
        }
    }

    private static ProxyProfile CreateTrojan() => new()
    {
        Name = "Trojan Node", Protocol = ProxyProtocol.Trojan, Host = "tr.example.com", Port = 443,
        Trojan = new TrojanSettings { Password = "tr-pass", Security = "tls", Sni = "tr.example.com", Network = "ws", Path = "/tr" }
    };

    private static ProxyProfile CreateVmess() => new()
    {
        Name = "VMess Node", Protocol = ProxyProtocol.Vmess, Host = "vm.example.com", Port = 443,
        Vmess = new VmessSettings { Uuid = TestUuid, AlterId = 2, Cipher = "auto", Security = "tls", Sni = "cdn.vm.example", Network = "h2", HostHeader = "cdn.vm.example", Path = "/h2" }
    };

    private static ProxyProfile CreateSs(bool uot, bool ss2022) => new()
    {
        Name = ss2022 ? "SS2022 Node" : "SS Node", Protocol = ProxyProtocol.Shadowsocks, Host = "ss.example.com", Port = 8388,
        Shadowsocks = new ShadowsocksSettings { Method = ss2022 ? "2022-blake3-aes-128-gcm" : "aes-256-gcm", Password = ss2022 ? Ss2022Key : "ae-pass", Uot = uot, UotVersion = 2 }
    };

    [Fact]
    public void ValidateXraySettings_SeparatesValidAndInvalidNodesForBatchPreValidation()
    {
        var validVless = new ProxyProfile
        {
            Name = "ValidVLESS",
            Protocol = ProxyProtocol.Vless,
            Host = "vl.example.com",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = TestUuid,
                Network = "tcp",
                Security = "tls",
                Sni = "vl.example.com"
            }
        };

        var invalidVless = new ProxyProfile
        {
            Name = "InvalidVLESS",
            Protocol = ProxyProtocol.Vless,
            Host = "bad.example.com",
            Port = 443,
            Vless = null
        };

        var invalidSs = new ProxyProfile
        {
            Name = "InvalidSS",
            Protocol = ProxyProtocol.Shadowsocks,
            Host = "ss.example.com",
            Port = 8388,
            Shadowsocks = null
        };

        var batch = new[] { validVless, invalidVless, invalidSs };
        var filtered = batch.Where(p => p.RequiresXrayCore && p.ValidateXraySettings(out _)).ToList();

        Assert.Single(filtered);
        Assert.Same(validVless, filtered[0]);
    }
}
