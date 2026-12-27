using System.IO;
using System.Reflection;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Xunit;

namespace AppProxy.Tests;

public class Round2MediumSeverityTests
{
    [Fact]
    public void BridgeIpcProtocol_UserDataDirFlagCheck_DoesNotTriggerOnSubstring()
    {
        var reqWithSubstring = new BridgeLaunchRequest
        {
            AppName = "Chrome",
            ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Arguments = "--foo=bar--user-data-dir",
            ProfileDirOverride = @"C:\profiles\isolated"
        };
        string args = reqWithSubstring.BuildEffectiveArguments(Path.GetTempPath());
        Assert.Contains("--user-data-dir=\"C:\\profiles\\isolated\"", args);

        var reqWithRealFlag = new BridgeLaunchRequest
        {
            AppName = "Chrome",
            ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Arguments = "--user-data-dir=C:\\custom",
            ProfileDirOverride = @"C:\profiles\isolated"
        };
        Assert.Equal("--user-data-dir=C:\\custom", reqWithRealFlag.BuildEffectiveArguments(Path.GetTempPath()));
    }

    [Fact]
    public void ShortcutResolver_SquirrelVersionSort_PrefersApp1_10OverApp1_9()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxy_SqVerTest_" + Guid.NewGuid().ToString("N"));
        string app19 = Path.Combine(tempRoot, "app-1.9.0");
        string app110 = Path.Combine(tempRoot, "app-1.10.0");
        try
        {
            Directory.CreateDirectory(app19);
            Directory.CreateDirectory(app110);
            string updateExe = Path.Combine(tempRoot, "Update.exe");
            File.WriteAllText(updateExe, string.Empty);
            string exe19 = Path.Combine(app19, "App.exe");
            string exe110 = Path.Combine(app110, "App.exe");
            File.WriteAllText(exe19, string.Empty);
            File.WriteAllText(exe110, string.Empty);

            MethodInfo? method = typeof(ShortcutResolver).GetMethod(
                "TryResolveSquirrelTarget",
                BindingFlags.NonPublic | BindingFlags.Static);
            Assert.NotNull(method);

            object[] args = [updateExe, "--process-start-args --foo --processStart \"App.exe\"", tempRoot];
            method!.Invoke(null, args);

            Assert.Equal(exe110, (string)args[0]);
            Assert.Equal("--foo", (string)args[1]);
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true); } catch { }
        }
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
        // Must never throw UriFormatException; valid siblings are always parsed and invalid line recorded.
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

    [Fact]
    public void PhysicalDnsResolver_BuildDnsQueryPacket_EncodesIdnAndRejectsEmptyLabels()
    {
        byte[] idnPacket = PhysicalDnsResolver.BuildDnsQueryPacket("例え.jp", 1, 0x1234);
        Assert.True(idnPacket.Length > 12);
        Assert.Contains("xn--", Encoding.ASCII.GetString(idnPacket), StringComparison.OrdinalIgnoreCase);

        Assert.Throws<ArgumentException>(() => PhysicalDnsResolver.BuildDnsQueryPacket("a..b.com", 1, 0x1234));

        byte[] goodChunk = Encoding.ASCII.GetBytes("5\r\nhello\r\n0\r\n\r\n");
        Assert.Equal("hello", Encoding.ASCII.GetString(PhysicalDnsResolver.DecodeChunkedBody(goodChunk)));
        byte[] badCrlf = Encoding.ASCII.GetBytes("5\r\nhelloXX");
        Assert.Equal("hello", Encoding.ASCII.GetString(PhysicalDnsResolver.DecodeChunkedBody(badCrlf)));
        byte[] twoChunksBadFirstCrlf = Encoding.ASCII.GetBytes("5\r\nhelloXX3\r\nbye\r\n0\r\n\r\n");
        Assert.Equal("hello", Encoding.ASCII.GetString(PhysicalDnsResolver.DecodeChunkedBody(twoChunksBadFirstCrlf)));
    }

    [Fact]
    public Task MainViewModel_PausedTrimPreservesBridgeDisconnect_AndClearConnectionsUpdatesTotal() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_R2Med_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var vm = new MainViewModel(new ConfigService(cfgPath), startBridgeDiscovery: false);
                MethodInfo? tick = typeof(MainViewModel).GetMethod(
                    "OnFlushTimerTick",
                    BindingFlags.NonPublic | BindingFlags.Instance);
                Assert.NotNull(tick);

                vm.EnqueueConnectionUpsert(new BridgeConnectionDto
                {
                    BridgePid = 777,
                    Id = 1,
                    ProcessName = "test.exe",
                    TargetDisplay = "example.com:443",
                    Status = "Active"
                });
                tick!.Invoke(vm, [null, EventArgs.Empty]);
                Assert.Single(vm.Connections);
                Assert.Equal("Active", vm.Connections[0].RawStatus);

                // Pause, enqueue disconnect, flood > 4000 ops, trim via tick, then unpause.
                vm.IsMonitorPaused = true;
                vm.EnqueueBridgeDisconnect(777);
                for (int i = 2; i <= 4050; i++)
                {
                    vm.EnqueueConnectionUpsert(new BridgeConnectionDto
                    {
                        BridgePid = 999,
                        Id = 2,
                        ProcessName = "flood.exe",
                        TargetDisplay = "example.com:80",
                        Status = "Closed"
                    });
                }
                tick.Invoke(vm, [null, EventArgs.Empty]);

                vm.IsMonitorPaused = false;
                while (vm.ProcessPendingConnectionOpsBatch(128) > 0) { }
                Assert.Equal("Closed", vm.Connections.First(c => c.BridgePid == 777 && c.Id == 1).RawStatus);

                bool totalNotified = false;
                vm.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(MainViewModel.ConnectionsTotalDisplayText)) totalNotified = true;
                };
                vm.ClearConnectionsCommand.Execute(null);
                Assert.Empty(vm.Connections);
                Assert.True(totalNotified);

                vm.Dispose();
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        });
}
