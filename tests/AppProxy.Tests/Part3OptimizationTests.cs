using System.IO;
using System.Reflection;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Xunit;

namespace AppProxy.Tests;

public class Part3OptimizationTests
{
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
                Uuid = "11111111-2222-3333-4444-555555555555",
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

    [Fact]
    public Task MainViewModel_IdleFlushTimerTick_IsSafeAndPreservesUpdates() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_Part3Test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var vm = new MainViewModel(new ConfigService(cfgPath), startBridgeDiscovery: false);
                MethodInfo? tick = typeof(MainViewModel).GetMethod(
                    "OnFlushTimerTick",
                    BindingFlags.NonPublic | BindingFlags.Instance);
                Assert.NotNull(tick);

                // Idle ticks must return early without error.
                tick!.Invoke(vm, [null, EventArgs.Empty]);
                Assert.Empty(vm.Connections);
                Assert.Empty(vm.ProcessEvents);

                // Enqueued connection upsert is drained and synced to UI cleanly.
                vm.EnqueueConnectionUpsert(new BridgeConnectionDto
                {
                    BridgePid = 1234,
                    Id = 1,
                    ProcessName = "app.exe",
                    TargetDisplay = "example.com:443",
                    Status = "Active",
                    BytesUp = 512,
                    BytesDown = 1024
                });
                tick.Invoke(vm, [null, EventArgs.Empty]);
                Assert.Single(vm.Connections);
                Assert.Equal("Active", vm.Connections[0].Status);
                Assert.Equal(512, vm.Connections[0].BytesUp);
                Assert.Equal(1024, vm.Connections[0].BytesDown);

                // Update existing connection in place.
                vm.EnqueueConnectionUpsert(new BridgeConnectionDto
                {
                    BridgePid = 1234,
                    Id = 1,
                    ProcessName = "app.exe",
                    TargetDisplay = "example.com:443",
                    Status = "Closed",
                    BytesUp = 2048,
                    BytesDown = 4096
                });
                tick.Invoke(vm, [null, EventArgs.Empty]);
                Assert.Single(vm.Connections);
                Assert.Equal("Closed", vm.Connections[0].Status);
                Assert.Equal(2048, vm.Connections[0].BytesUp);
                Assert.Equal(4096, vm.Connections[0].BytesDown);

                // Paused tick trims nothing small and stays safe.
                vm.IsMonitorPaused = true;
                tick.Invoke(vm, [null, EventArgs.Empty]);
                Assert.Single(vm.Connections);

                vm.Dispose();
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        });
}
