using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class ProxyBatchAndExitIpTests
{
    [Fact]
    public void Parse_SupportsUrisHostPortUserPassIpv6Base64AndCollectsErrors()
    {
        string b64UserPass = Convert.ToBase64String(Encoding.UTF8.GetBytes("b64user:b64pass"));
        string input = $"""
            # Comment line should be ignored
            // Another comment line

            socks5://alice:p%40ss@1.2.3.4:1080#Node%20Alpha
            socks5h://{b64UserPass}@[2001:db8::1]:1081#IPv6Node
            http://proxy.example.com:8080
            https://bob:secret@tls.example.com:443#TLS-Node
            198.51.100.10:9000:resUser:pa:ss#123 #Residential 1
            plainUser:plainPass@203.0.113.5:3128#AtFormat
            [2001:db8::2]:1088:v6user:v6pass
            203.0.113.8:7890
            bad_missing_port
            1.2.3.4:99999
            1.2.3.4:1080:onlyUserNoPass
            """;

        ProxyBatchParseResult result = ProxyBatchParser.Parse(input, ProxyProtocol.Socks5);

        Assert.Equal(8, result.Proxies.Count);
        Assert.Equal(3, result.Errors.Count);

        Assert.Equal(ProxyProtocol.Socks5, result.Proxies[0].Protocol);
        Assert.Equal("1.2.3.4", result.Proxies[0].Host);
        Assert.Equal(1080, result.Proxies[0].Port);
        Assert.Equal("alice", result.Proxies[0].Username);
        Assert.Equal("p@ss", result.Proxies[0].Password);
        Assert.Equal("Node Alpha", result.Proxies[0].Name);

        Assert.Equal("2001:db8::1", result.Proxies[1].Host);
        Assert.Equal(1081, result.Proxies[1].Port);
        Assert.Equal("b64user", result.Proxies[1].Username);
        Assert.Equal("b64pass", result.Proxies[1].Password);
        Assert.Equal("IPv6Node", result.Proxies[1].Name);

        Assert.Equal(ProxyProtocol.Http, result.Proxies[2].Protocol);
        Assert.Equal(ProxyProtocol.Https, result.Proxies[3].Protocol);
        Assert.Equal("TLS-Node", result.Proxies[3].Name);

        Assert.Equal("198.51.100.10", result.Proxies[4].Host);
        Assert.Equal(9000, result.Proxies[4].Port);
        Assert.Equal("resUser", result.Proxies[4].Username);
        Assert.Equal("pa:ss#123", result.Proxies[4].Password);
        Assert.Equal("Residential 1", result.Proxies[4].Name);

        Assert.Equal("plainUser", result.Proxies[5].Username);
        Assert.Equal("plainPass", result.Proxies[5].Password);
        Assert.Equal("203.0.113.5", result.Proxies[5].Host);
        Assert.Equal("AtFormat", result.Proxies[5].Name);

        Assert.Equal("2001:db8::2", result.Proxies[6].Host);
        Assert.Equal(1088, result.Proxies[6].Port);
        Assert.Equal("v6user", result.Proxies[6].Username);
        Assert.Equal("v6pass", result.Proxies[6].Password);

        Assert.Equal("203.0.113.8", result.Proxies[7].Host);
        Assert.Equal(7890, result.Proxies[7].Port);

        Assert.Equal(12, result.Errors[0].LineNumber);
        Assert.Equal(13, result.Errors[1].LineNumber);
        Assert.Equal(14, result.Errors[2].LineNumber);
    }

    [Fact]
    public void Parse_SupportsJsonArrayAndAppConfigObject_GeneratesFreshGuids()
    {
        Guid origId = Guid.Parse("11111111-1111-1111-1111-111111111111");
        string jsonArray = """
            [
              {
                "Id": "11111111-1111-1111-1111-111111111111",
                "Name": "HK Node",
                "Protocol": "Socks5",
                "Host": "10.0.0.2",
                "Port": 1080,
                "Username": "u1",
                "Password": "p1"
              },
              {
                "Name": "Invalid Port",
                "Protocol": "Http",
                "Host": "10.0.0.3",
                "Port": 0
              }
            ]
            """;

        ProxyBatchParseResult arrayRes = ProxyBatchParser.Parse(jsonArray);
        Assert.Single(arrayRes.Proxies);
        Assert.Single(arrayRes.Errors);
        Assert.NotEqual(origId, arrayRes.Proxies[0].Id);
        Assert.Equal("HK Node", arrayRes.Proxies[0].Name);
        Assert.Equal("u1", arrayRes.Proxies[0].Username);

        string configJson = """
            {
              "Proxies": [
                { "Name": "FromCfg", "Protocol": "Https", "Host": "proxy.test", "Port": 8443 }
              ],
              "Apps": []
            }
            """;

        ProxyBatchParseResult cfgRes = ProxyBatchParser.Parse(configJson);
        Assert.Single(cfgRes.Proxies);
        Assert.Empty(cfgRes.Errors);
        Assert.Equal(ProxyProtocol.Https, cfgRes.Proxies[0].Protocol);
        Assert.Equal("FromCfg", cfgRes.Proxies[0].Name);
    }

    [Fact]
    public void ExportToUriLines_RoundTripsCleanlyThroughParser()
    {
        var list = new List<ProxyProfile>
        {
            new() { Name = "Node A", Protocol = ProxyProtocol.Socks5, Host = "1.2.3.4", Port = 1080, Username = "u", Password = "p@#" },
            new() { Name = "Node B", Protocol = ProxyProtocol.Http, Host = "example.com", Port = 8080 },
            new() { Name = "Node V6", Protocol = ProxyProtocol.Https, Host = "2001:db8::9", Port = 443 }
        };

        string exported = ProxyBatchParser.ExportToUriLines(list);
        ProxyBatchParseResult reparsed = ProxyBatchParser.Parse(exported);

        Assert.Empty(reparsed.Errors);
        Assert.Equal(3, reparsed.Proxies.Count);
        for (int i = 0; i < list.Count; i++)
        {
            Assert.Equal(list[i].Protocol, reparsed.Proxies[i].Protocol);
            Assert.Equal(list[i].Host, reparsed.Proxies[i].Host);
            Assert.Equal(list[i].Port, reparsed.Proxies[i].Port);
            Assert.Equal(list[i].Username, reparsed.Proxies[i].Username);
            Assert.Equal(list[i].Password, reparsed.Proxies[i].Password);
            Assert.Equal(list[i].Name, reparsed.Proxies[i].Name);
        }
    }

    [Fact]
    public void ExportToJson_RoundTripsCleanlyThroughParser()
    {
        Assert.Equal("[]", ProxyBatchParser.ExportToJson([]));

        var list = new List<ProxyProfile>
        {
            new() { Name = "Node A", Protocol = ProxyProtocol.Socks5, Host = "1.2.3.4", Port = 1080, Username = "u", Password = "p@#:" },
            new() { Name = "Node B", Protocol = ProxyProtocol.Http, Host = "example.com", Port = 8080 },
            new() { Name = "Node V6", Protocol = ProxyProtocol.Https, Host = "2001:db8::9", Port = 443 }
        };

        string json = ProxyBatchParser.ExportToJson(list);
        using (JsonDocument doc = JsonDocument.Parse(json))
        {
            Assert.Equal(JsonValueKind.Array, doc.RootElement.ValueKind);
            Assert.Equal(3, doc.RootElement.GetArrayLength());
        }

        ProxyBatchParseResult reparsed = ProxyBatchParser.Parse(json);
        Assert.Empty(reparsed.Errors);
        Assert.Equal(3, reparsed.Proxies.Count);
        for (int i = 0; i < list.Count; i++)
        {
            Assert.Equal(list[i].Protocol, reparsed.Proxies[i].Protocol);
            Assert.Equal(list[i].Host, reparsed.Proxies[i].Host);
            Assert.Equal(list[i].Port, reparsed.Proxies[i].Port);
            Assert.Equal(list[i].Username, reparsed.Proxies[i].Username);
            Assert.Equal(list[i].Password, reparsed.Proxies[i].Password);
            Assert.Equal(list[i].Name, reparsed.Proxies[i].Name);
        }
    }

    [Fact]
    public void ParseGeoJson_HandlesIpApi_IpWhoIs_And_IpInfo()
    {
        ProxyExitIpInfo? ipApi = ProxyExitIpDetector.ParseGeoJson("ip-api", """
            {"status":"success","country":"日本","countryCode":"JP","regionName":"Tokyo","city":"东京","isp":"NTT","query":"203.0.113.42"}
            """);
        Assert.NotNull(ipApi);
        Assert.Equal("203.0.113.42", ipApi!.Ip);
        Assert.Equal("JP", ipApi.CountryCode);
        Assert.Equal("日本 · 东京", ipApi.LocationDisplay);
        Assert.Equal("NTT", ipApi.Isp);

        ProxyExitIpInfo? ipWho = ProxyExitIpDetector.ParseGeoJson("ipwho", """
            {"ip":"198.51.100.7","success":true,"country":"Singapore","country_code":"SG","region":"Singapore","city":"Singapore","connection":{"isp":"DigitalOcean"}}
            """);
        Assert.NotNull(ipWho);
        Assert.Equal("198.51.100.7", ipWho!.Ip);
        Assert.Equal("SG", ipWho.CountryCode);
        Assert.Equal("Singapore", ipWho.LocationDisplay);
        Assert.Equal("DigitalOcean", ipWho.Isp);

        ProxyExitIpInfo? ipInfo = ProxyExitIpDetector.ParseGeoJson("ipinfo", """
            {"ip":"8.8.4.4","city":"Los Angeles","region":"California","country":"US","org":"AS15169 Google LLC"}
            """);
        Assert.NotNull(ipInfo);
        Assert.Equal("8.8.4.4", ipInfo!.Ip);
        Assert.Equal("US", ipInfo.CountryCode);
        Assert.Equal("US · Los Angeles", ipInfo.LocationDisplay);
        Assert.Equal("AS15169 Google LLC", ipInfo.Isp);

        Assert.Null(ProxyExitIpDetector.ParseGeoJson("ip-api", """{"status":"fail","message":"reserved range"}"""));
        Assert.Null(ProxyExitIpDetector.ParseGeoJson("ipwho", """{"success":false}"""));
    }

    [Fact]
    public async Task DetectAsync_EndToEndOverMockSocks5AndHttpGeoServer_PopulatesProfile()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient conn = await socksListener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = conn.GetStream();

            // Greeting
            byte[] greet = new byte[3];
            await TestProcessHelper.ReadExactAsync(ns, greet, cts.Token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            // CONNECT request (ATYP=0x03 domain)
            byte[] hdr = new byte[4];
            await TestProcessHelper.ReadExactAsync(ns, hdr, cts.Token);
            Assert.Equal(0x03, hdr[3]);
            byte[] lenBuf = new byte[1];
            await TestProcessHelper.ReadExactAsync(ns, lenBuf, cts.Token);
            byte[] domainBuf = new byte[lenBuf[0]];
            await TestProcessHelper.ReadExactAsync(ns, domainBuf, cts.Token);
            byte[] portBuf = new byte[2];
            await TestProcessHelper.ReadExactAsync(ns, portBuf, cts.Token);

            await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

            // Read HTTP GET headers
            byte[] reqBuf = new byte[1024];
            int n = await ns.ReadAsync(reqBuf, cts.Token);
            string reqText = Encoding.ASCII.GetString(reqBuf, 0, n);
            Assert.Contains("GET /geo", reqText);

            string body = """{"status":"success","country":"美国","countryCode":"US","regionName":"CA","city":"洛杉矶","isp":"Cloudflare","query":"104.16.0.1"}""";
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            string respHeader =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                "Connection: close\r\n\r\n";
            await ns.WriteAsync(Encoding.ASCII.GetBytes(respHeader), cts.Token);
            await ns.WriteAsync(bodyBytes, cts.Token);
        }, cts.Token);

        var proxy = new ProxyProfile
        {
            Name = "MockSocks",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = socksPort
        };

        var endpoints = new[]
        {
            new GeoProbeEndpoint("ip-api", "mock.geo.local", 80, false, "/geo")
        };

        ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(proxy, endpoints, bypassGlobalTun: true, ct: cts.Token);
        await serverTask;

        Assert.NotNull(info);
        Assert.Equal("104.16.0.1", proxy.ExitIp);
        Assert.Equal("US", proxy.ExitCountryCode);
        Assert.Equal("美国 · 洛杉矶", proxy.ExitLocation);
        Assert.Equal("Cloudflare", proxy.ExitIsp);
        Assert.True(proxy.HasExitInfo);
        Assert.Equal("Ok", proxy.ExitBadgeState);
        Assert.Equal("US · 美国 · 洛杉矶 · 104.16.0.1", proxy.ExitBadgeText);
        Assert.False(proxy.IsDetectingExitIp);
    }

    [Fact]
    public void ProxyProfile_ExitInfo_PersistsToJsonAndClearsOnDuplicate()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyExitTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");

        try
        {
            var svc = new ConfigService(cfgPath);
            var proxy = new ProxyProfile
            {
                Name = "Tokyo",
                Protocol = ProxyProtocol.Socks5,
                Host = "203.0.113.10",
                Port = 1080,
                ExitIp = "203.0.113.10",
                ExitCountryCode = "JP",
                ExitLocation = "日本 · 东京",
                ExitIsp = "KDDI"
            };

            svc.Save(new AppConfig { Proxies = [proxy] });
            AppConfig reloaded = svc.Load();
            Assert.Single(reloaded.Proxies);
            Assert.Equal("203.0.113.10", reloaded.Proxies[0].ExitIp);
            Assert.Equal("JP", reloaded.Proxies[0].ExitCountryCode);
            Assert.Equal("日本 · 东京", reloaded.Proxies[0].ExitLocation);
            Assert.Equal("KDDI", reloaded.Proxies[0].ExitIsp);

            ProxyProfile dup = reloaded.Proxies[0].CreateDuplicate(["Tokyo"]);
            Assert.Equal(string.Empty, dup.ExitIp);
            Assert.Equal(string.Empty, dup.ExitCountryCode);
            Assert.Equal(string.Empty, dup.ExitLocation);
            Assert.Equal(string.Empty, dup.ExitIsp);
            Assert.False(dup.HasExitInfo);
            Assert.False(dup.IsExitIpCopied);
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
    public void ProxyProfile_ExitIpCopiedState_TransitionsCleanlyAndIsNotPersisted()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyCopyStateTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");

        try
        {
            var proxy = new ProxyProfile
            {
                Name = "SG Node",
                Protocol = ProxyProtocol.Socks5,
                Host = "198.51.100.1",
                Port = 1080,
                ExitIp = "203.0.113.88",
                ExitCountryCode = "SG",
                ExitLocation = "新加坡"
            };

            Assert.Equal("Ok", proxy.ExitBadgeState);
            Assert.Equal("SG · 新加坡 · 203.0.113.88", proxy.ExitBadgeText);

            proxy.IsExitIpCopied = true;
            Assert.Equal("Copied", proxy.ExitBadgeState);
            Assert.Equal("✓ 已复制 203.0.113.88", proxy.ExitBadgeText);

            proxy.IsDetectingExitIp = true;
            Assert.Equal("Detecting", proxy.ExitBadgeState);
            Assert.Equal("检测出口中...", proxy.ExitBadgeText);

            proxy.IsDetectingExitIp = false;
            proxy.IsExitIpCopied = false;
            Assert.Equal("Ok", proxy.ExitBadgeState);
            Assert.Equal("SG · 新加坡 · 203.0.113.88", proxy.ExitBadgeText);

            proxy.IsExitIpCopied = true;
            ProxyProfile dup = proxy.CreateDuplicate(["SG Node"]);
            Assert.False(dup.IsExitIpCopied);

            var svc = new ConfigService(cfgPath);
            svc.Save(new AppConfig { Proxies = [proxy] });
            AppConfig reloaded = svc.Load();
            Assert.Single(reloaded.Proxies);
            Assert.False(reloaded.Proxies[0].IsExitIpCopied);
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
    public void TryParseSingle_ParsesStandardVlessPlainJsonAndReportsMultiLineCount()
    {
        bool okSocks = ProxyBatchParser.TryParseSingle(
            "socks5://alice:pass%401@10.0.0.5:1080#NodeOne",
            ProxyProtocol.Http,
            allowXrayProtocols: false,
            out ProxyProfile? socksProxy,
            out string socksErr,
            out int socksCount);

        Assert.True(okSocks);
        Assert.Empty(socksErr);
        Assert.Equal(1, socksCount);
        Assert.NotNull(socksProxy);
        Assert.Equal(ProxyProtocol.Socks5, socksProxy!.Protocol);
        Assert.Equal("10.0.0.5", socksProxy.Host);
        Assert.Equal(1080, socksProxy.Port);
        Assert.Equal("alice", socksProxy.Username);
        Assert.Equal("pass@1", socksProxy.Password);
        Assert.Equal("NodeOne", socksProxy.Name);

        bool okPlain = ProxyBatchParser.TryParseSingle(
            "192.168.1.50:8080:u1:p1",
            ProxyProtocol.Https,
            allowXrayProtocols: true,
            out ProxyProfile? plainProxy,
            out _,
            out int plainCount);

        Assert.True(okPlain);
        Assert.Equal(1, plainCount);
        Assert.Equal(ProxyProtocol.Https, plainProxy!.Protocol);

        string multi = "socks5://1.1.1.1:1080#A\nhttp://2.2.2.2:8080#B";
        bool okMulti = ProxyBatchParser.TryParseSingle(
            multi,
            ProxyProtocol.Socks5,
            allowXrayProtocols: true,
            out ProxyProfile? firstMulti,
            out _,
            out int multiCount);

        Assert.True(okMulti);
        Assert.Equal(2, multiCount);
        Assert.Equal("A", firstMulti!.Name);

        string vlessUri = "vless://6611d690-5e50-403e-9a90-e1877a69e350@cat.vanitas.top:8443?encryption=none&security=reality&sni=www.hsbc.hk&fp=chrome&pbk=UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8&sid=7f86960c6a3cfc&spx=%2F150628bbe37dd65&type=tcp&headerType=none#CAT";
        bool gatedOut = ProxyBatchParser.TryParseSingle(
            vlessUri,
            ProxyProtocol.Socks5,
            allowXrayProtocols: false,
            out _,
            out string gatedErr,
            out _);
        Assert.False(gatedOut);
        Assert.Contains("Xray-core", gatedErr);

        bool vlessOk = ProxyBatchParser.TryParseSingle(
            vlessUri,
            ProxyProtocol.Socks5,
            allowXrayProtocols: true,
            out ProxyProfile? vlessProxy,
            out _,
            out _);
        Assert.True(vlessOk);
        Assert.Equal(ProxyProtocol.Vless, vlessProxy!.Protocol);
        Assert.Equal("CAT", vlessProxy.Name);
        Assert.Equal("www.hsbc.hk", vlessProxy.Vless?.Sni);
    }

    [Fact]
    public void ExportSingleUri_RoundTripsStandardAndVlessProfiles()
    {
        var std = new ProxyProfile
        {
            Name = "HK Node",
            Protocol = ProxyProtocol.Socks5,
            Host = "203.0.113.10",
            Port = 1080,
            Username = "u1",
            Password = "p#1"
        };
        string stdUri = ProxyBatchParser.ExportSingleUri(std);
        Assert.True(ProxyBatchParser.TryParseSingle(stdUri, ProxyProtocol.Socks5, true, out ProxyProfile? stdParsed, out _, out _));
        Assert.Equal(std.Host, stdParsed!.Host);
        Assert.Equal(std.Port, stdParsed.Port);
        Assert.Equal(std.Password, stdParsed.Password);
        Assert.Equal(std.Name, stdParsed.Name);

        var vless = new ProxyProfile
        {
            Name = "VLESS Reality",
            Protocol = ProxyProtocol.Vless,
            Host = "example.com",
            Port = 443,
            Vless = new VlessSettings
            {
                Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                Security = "reality",
                Network = "ws",
                Sni = "cdn.example.com",
                PublicKey = "UunraCjhfc38MvRAjw_TdUlEL4_o_nYWxIkYbnMAIV8",
                Path = "/ws"
            }
        };
        string vlessUri = ProxyBatchParser.ExportSingleUri(vless);
        Assert.StartsWith("vless://", vlessUri);
        Assert.True(ProxyBatchParser.TryParseSingle(vlessUri, ProxyProtocol.Socks5, true, out ProxyProfile? vlessParsed, out _, out _));
        Assert.Equal(ProxyProtocol.Vless, vlessParsed!.Protocol);
        Assert.Equal("/ws", vlessParsed.Vless?.Path);
        Assert.Equal("cdn.example.com", vlessParsed.Vless?.Sni);
    }

    [Fact]
    public void ProxyProfile_IsSelectedIsNotPersisted_AndVlessSummaryFormatsCleanly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxySelTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");

        try
        {
            var vless = new ProxyProfile
            {
                Name = "VNode",
                Protocol = ProxyProtocol.Vless,
                Host = "example.com",
                Port = 443,
                IsSelected = true,
                Vless = new VlessSettings
                {
                    Uuid = "6611d690-5e50-403e-9a90-e1877a69e350",
                    Network = "ws",
                    Security = "tls",
                    Sni = "edge.example.com",
                    Path = "/ray"
                }
            };

            Assert.True(vless.HasVlessSummary);
            Assert.Equal("WS · edge.example.com · /ray", vless.VlessSummaryText);

            ProxyProfile dup = vless.CreateDuplicate(["VNode"]);
            Assert.False(dup.IsSelected);

            var svc = new ConfigService(cfgPath);
            svc.Save(new AppConfig { Proxies = [vless] });
            AppConfig reloaded = svc.Load();
            Assert.Single(reloaded.Proxies);
            Assert.False(reloaded.Proxies[0].IsSelected);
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
    public void ProxyExitIpDetector_DecodeChunkedBody_HandlesOverflowAndValidChunks()
    {
        byte[] overflow = Encoding.ASCII.GetBytes("7FFFFFFF\r\nabcd\r\n0\r\n\r\n");
        Assert.Empty(ProxyExitIpDetector.DecodeChunkedBody(overflow));

        byte[] truncatedCrlf = Encoding.ASCII.GetBytes("4\r\nabcd");
        Assert.Equal("abcd", Encoding.ASCII.GetString(ProxyExitIpDetector.DecodeChunkedBody(truncatedCrlf)));

        byte[] valid = Encoding.ASCII.GetBytes("5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n");
        Assert.Equal("hello world", Encoding.ASCII.GetString(ProxyExitIpDetector.DecodeChunkedBody(valid)));
    }

    [Fact]
    public void ProxyExitIpDetector_GetDefaultEndpoints_PrefersHttpsBeforePlainHttp()
    {
        GeoProbeEndpoint[] endpoints = ProxyExitIpDetector.GetDefaultEndpoints();
        Assert.True(endpoints.Length >= 3);
        Assert.True(endpoints[0].UseTls);
        Assert.True(endpoints[1].UseTls);
        Assert.False(endpoints[^1].UseTls);
        Assert.Equal("ip-api", endpoints[^1].Source);
    }

    [Fact]
    public async Task ProxyTester_TestProxyAsync_ReportsCanceledInsteadOfTimeoutOnCallerCancel()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource();
        using var serverCts = new CancellationTokenSource();
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var proxy = new ProxyProfile
        {
            Name = "SlowMock",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = port
        };

        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(serverCts.Token);
                accepted.TrySetResult();
                await Task.Delay(Timeout.Infinite, serverCts.Token);
            }
            catch
            {
            }
        });

        Task testTask = ProxyTester.TestProxyAsync(proxy, "example.com", 443, cts.Token, bypassGlobalTun: false);
        try
        {
            await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cts.Cancel();
            await testTask;
        }
        finally
        {
            serverCts.Cancel();
            await serverTask;
        }

        Assert.Equal("Canceled", proxy.LastTestStatus);
        Assert.Equal("Untested", proxy.LatencyLevel);
        Assert.Null(proxy.LastLatencyMs);
        Assert.False(proxy.IsTesting);
    }

    [Fact]
    public void ProxyBatchParser_MalformedPercentEncoding_RecordsErrorWithoutCrashingBatch()
    {
        string input = string.Join('\n',
            "socks5://user:pass@good.example.com:1080#Good",
            "socks5://bad%GGuser:pass@bad.example.com:1080#Bad",
            "socks5://user:pass@bad.example.com:99999#BadPort",
            "http://ok.example.com:8080#AlsoGood");

        ProxyBatchParseResult result = ProxyBatchParser.Parse(input, allowXrayProtocols: true);
        Assert.Contains(result.Proxies, p => p.Name == "Good");
        Assert.Contains(result.Proxies, p => p.Name == "AlsoGood");
        Assert.Single(result.Errors);
    }

    [Fact]
    public void ProxyBatchParser_BuildDedupeKey_DistinguishesVlessAndTrojanTransportPaths()
    {
        var vl1 = new ProxyProfile
        {
            Protocol = ProxyProtocol.Vless,
            Host = "node.example.com",
            Port = 443,
            Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Network = "ws", Security = "tls", Path = "/us" }
        };
        var vl2 = new ProxyProfile
        {
            Protocol = ProxyProtocol.Vless,
            Host = "node.example.com",
            Port = 443,
            Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Network = "ws", Security = "tls", Path = "/jp" }
        };
        Assert.NotEqual(ProxyBatchParser.BuildDedupeKey(vl1), ProxyBatchParser.BuildDedupeKey(vl2));

        var tr1 = new ProxyProfile
        {
            Protocol = ProxyProtocol.Trojan,
            Host = "tr.example.com",
            Port = 443,
            Trojan = new TrojanSettings { Password = "pw", Network = "grpc", Security = "tls", ServiceName = "svc-a" }
        };
        var tr2 = new ProxyProfile
        {
            Protocol = ProxyProtocol.Trojan,
            Host = "tr.example.com",
            Port = 443,
            Trojan = new TrojanSettings { Password = "pw", Network = "grpc", Security = "tls", ServiceName = "svc-b" }
        };
        Assert.NotEqual(ProxyBatchParser.BuildDedupeKey(tr1), ProxyBatchParser.BuildDedupeKey(tr2));
    }
}
