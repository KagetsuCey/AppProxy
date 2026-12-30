using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AppProxy.Bridge;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class BridgeHotSwitchTests
{
    [Fact]
    public async Task BridgeUiTelemetryServer_DuplexCommands_HandleSwitchAndTerminateRoundTrip()
    {
        uint syntheticBridgePid = (uint)(900000 + (Environment.TickCount & 0xFFFF));
        Guid targetProxyId = Guid.NewGuid();
        string? receivedCommandType = null;
        string? receivedProxyName = null;

        using var server = new BridgeUiTelemetryServer(
            syntheticBridgePid,
            alive => new BridgeStatusDto
            {
                BridgePid = syntheticBridgePid,
                AppName = "TestApp",
                TargetPid = 1234,
                PortV4 = 18000,
                Alive = alive,
                CurrentProxyId = receivedCommandType == "switch_proxy" ? targetProxyId : null,
                CurrentProxyName = receivedCommandType == "switch_proxy" ? (receivedProxyName ?? "Direct") : "Direct"
            },
            (cmd, _) =>
            {
                receivedCommandType = cmd.Type;
                receivedProxyName = cmd.Proxy?.Name;
                return Task.FromResult(new UiBridgeCommandResult
                {
                    CommandId = cmd.CommandId,
                    Ok = true,
                    ProxyId = cmd.ProxyId,
                    ProxyName = cmd.Proxy?.Name ?? "Direct",
                    Message = $"Handled {cmd.Type}"
                });
            });

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        server.Start(cts.Token);

        string pipeName = BridgeIpcCodec.GetUiPipeName(syntheticBridgePid);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await client.ConnectAsync(3000, cts.Token);

        using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);
        using var writer = new StreamWriter(client, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        // Read initial status snapshot.
        string? statusLine = await reader.ReadLineAsync(cts.Token);
        Assert.NotNull(statusLine);
        UiBridgeEnvelope? initial = BridgeIpcCodec.DeserializeLine<UiBridgeEnvelope>(statusLine!);
        Assert.Equal("status", initial?.Type);
        Assert.Equal("Direct", initial?.Status?.CurrentProxyName);

        // Send switch_proxy command.
        var switchCmd = new UiBridgeCommand
        {
            CommandId = "cmd-switch-1",
            Type = "switch_proxy",
            ProxyId = targetProxyId,
            Proxy = new BridgeProxyConfig
            {
                Id = targetProxyId,
                Name = "Tokyo-Node",
                Host = "127.0.0.1",
                Port = 1080
            }
        };
        await writer.WriteLineAsync(BridgeIpcCodec.SerializeLine(switchCmd));

        UiBridgeCommandResult? switchResult = null;
        while (switchResult is null)
        {
            string? line = await reader.ReadLineAsync(cts.Token);
            Assert.NotNull(line);
            UiBridgeEnvelope? env = BridgeIpcCodec.DeserializeLine<UiBridgeEnvelope>(line!);
            if (env?.Type == "commandResult" && env.CommandResult?.CommandId == "cmd-switch-1")
            {
                switchResult = env.CommandResult;
            }
        }
        Assert.True(switchResult.Ok);
        Assert.Equal("Tokyo-Node", switchResult.ProxyName);
        Assert.Equal(targetProxyId, switchResult.ProxyId);

        // Send terminate command.
        var termCmd = new UiBridgeCommand { CommandId = "cmd-term-1", Type = "terminate" };
        await writer.WriteLineAsync(BridgeIpcCodec.SerializeLine(termCmd));

        UiBridgeCommandResult? termResult = null;
        while (termResult is null)
        {
            string? line = await reader.ReadLineAsync(cts.Token);
            Assert.NotNull(line);
            UiBridgeEnvelope? env = BridgeIpcCodec.DeserializeLine<UiBridgeEnvelope>(line!);
            if (env?.Type == "commandResult" && env.CommandResult?.CommandId == "cmd-term-1")
            {
                termResult = env.CommandResult;
            }
        }
        Assert.True(termResult.Ok);
        Assert.Equal("terminate", receivedCommandType);
    }

    [Fact]
    public async Task LocalProxyBridge_HotSwitchingSessionContext_RoutesNewConnectionsToNewProxy()
    {
        uint syntheticBridgePid = (uint)(800000 + (Environment.TickCount & 0xFFFF));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var shm = new SharedMemoryService(syntheticBridgePid);
        using var bridge = new LocalProxyBridge(shm);

        await using var echoServer = await StartEchoServerAsync(cts.Token);
        await using var socksA = await StartMockSocks5Async(cts.Token);
        await using var socksB = await StartMockSocks5Async(cts.Token);

        var proxyA = new ProxyProfile { Name = "ProxyA", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = socksA.Port };
        var proxyB = new ProxyProfile { Name = "ProxyB", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = socksB.Port };

        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "HotSwitchApp",
            Proxy = proxyA,
            BypassLan = false,
            RemoteDns = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            DialCandidates = [new ProxyDialCandidate(proxyA.Name, [proxyA], BypassGlobalTun: false)]
        });

        string respA = await SendThroughBridgeAsync(shm, bridge.PortV4, echoServer.Port, "HELLO_A", cts.Token);
        Assert.Equal("HELLO_A", respA);
        Assert.Equal(1, socksA.AcceptCount);
        Assert.Equal(0, socksB.AcceptCount);

        // Hot-switch session context to ProxyB without restarting LocalProxyBridge.
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "HotSwitchApp",
            Proxy = proxyB,
            BypassLan = false,
            RemoteDns = false,
            BypassGlobalTun = false,
            DirectBypassGlobalTun = false,
            DialCandidates = [new ProxyDialCandidate(proxyB.Name, [proxyB], BypassGlobalTun: false)]
        });
        bridge.CloseUdpFlowsForSession(1);

        string respB = await SendThroughBridgeAsync(shm, bridge.PortV4, echoServer.Port, "HELLO_B", cts.Token);
        Assert.Equal("HELLO_B", respB);
        Assert.Equal(1, socksA.AcceptCount);
        Assert.Equal(1, socksB.AcceptCount);
    }

    private static async Task<string> SendThroughBridgeAsync(
        SharedMemoryService shm,
        ushort bridgePortV4,
        int targetPort,
        string message,
        CancellationToken ct)
    {
        using var client = new TcpClient();
        client.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)client.Client.LocalEndPoint!).Port;

        byte[] loopbackBytes = IPAddress.Loopback.GetAddressBytes();
        shm.WriteNatEntryForTest(
            localPort,
            ipFamily: 4,
            NativeTargetAddrType.Ipv4,
            sessionId: 1,
            pid: (uint)Environment.ProcessId,
            loopbackBytes,
            (ushort)targetPort,
            NativeNatProtocol.Tcp);

        await client.ConnectAsync(IPAddress.Loopback, bridgePortV4, ct);
        using NetworkStream stream = client.GetStream();
        byte[] payload = Encoding.UTF8.GetBytes(message);
        await stream.WriteAsync(payload, ct);
        byte[] recv = new byte[payload.Length];
        await stream.ReadExactlyAsync(recv, ct);
        return Encoding.UTF8.GetString(recv);
    }

    private sealed class LoopbackServer(TcpListener listener, CancellationTokenSource cts) : IAsyncDisposable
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

    private static Task<LoopbackServer> StartEchoServerAsync(CancellationToken outerCt)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        var server = new LoopbackServer(listener, cts);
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
        return Task.FromResult(server);
    }

    private static Task<LoopbackServer> StartMockSocks5Async(CancellationToken outerCt)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        var server = new LoopbackServer(listener, cts);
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
                            byte[] ip = new byte[4];
                            await s.ReadExactlyAsync(ip, cts.Token);
                            byte[] portBuf = new byte[2];
                            await s.ReadExactlyAsync(portBuf, cts.Token);
                            int port = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

                            using var remote = new TcpClient();
                            await remote.ConnectAsync(new IPAddress(ip), port, cts.Token);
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
    public void ActiveBridgeItem_UpdateFrom_SuppressesRedundantDisplayNotifications()
    {
        var item = new AppProxy.UI.ViewModels.ActiveBridgeItem { BridgePid = 42 };
        var changed = new List<string?>();
        item.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        var dto = new BridgeStatusDto
        {
            BridgePid = 42,
            TargetPid = 1001,
            AppName = "Demo.exe",
            PortV4 = 12345,
            PortV6 = 0,
            ActiveConnections = 3,
            CurrentProxyName = "Direct"
        };

        item.UpdateFrom(dto);
        Assert.Contains(nameof(AppProxy.UI.ViewModels.ActiveBridgeItem.BridgeMetaDisplay), changed);
        Assert.Contains(nameof(AppProxy.UI.ViewModels.ActiveBridgeItem.ActiveConnsDisplay), changed);

        changed.Clear();
        item.UpdateFrom(dto);
        Assert.DoesNotContain(nameof(AppProxy.UI.ViewModels.ActiveBridgeItem.BridgeMetaDisplay), changed);
        Assert.DoesNotContain(nameof(AppProxy.UI.ViewModels.ActiveBridgeItem.ActiveConnsDisplay), changed);
    }

    [Fact]
    public async Task BridgeUiTelemetryServer_RejectsUnauthorizedControlClient()
    {
        uint syntheticBridgePid = (uint)(920000 + (Environment.TickCount & 0xFFFF));
        bool commandInvoked = false;
        using var server = new BridgeUiTelemetryServer(
            syntheticBridgePid,
            alive => new BridgeStatusDto { BridgePid = syntheticBridgePid, Alive = alive },
            (cmd, _) =>
            {
                commandInvoked = true;
                return Task.FromResult(new UiBridgeCommandResult { CommandId = cmd.CommandId, Ok = true });
            },
            isControlClientAllowed: _ => false);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        server.Start(cts.Token);

        using var client = new NamedPipeClientStream(
            ".",
            BridgeIpcCodec.GetUiPipeName(syntheticBridgePid),
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await client.ConnectAsync(2000, cts.Token);

        string cmdLine = BridgeIpcCodec.SerializeLine(new UiBridgeCommand { CommandId = "unauth1", Type = "switch_proxy" }) + "\n";
        await client.WriteAsync(Encoding.UTF8.GetBytes(cmdLine), cts.Token);
        await client.FlushAsync(cts.Token);

        using var reader = new StreamReader(client, Encoding.UTF8);
        bool sawRejected = false;
        while (!cts.IsCancellationRequested)
        {
            string? line = await reader.ReadLineAsync(cts.Token);
            if (line is null) break;
            var env = BridgeIpcCodec.DeserializeLine<UiBridgeEnvelope>(line);
            if (env?.Type == "commandResult" && env.CommandResult?.CommandId == "unauth1")
            {
                Assert.False(env.CommandResult.Ok);
                Assert.Contains("Unauthorized", env.CommandResult.Message ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                sawRejected = true;
                break;
            }
        }
        Assert.True(sawRejected);
        Assert.False(commandInvoked);
    }

    [Fact]
    public void BridgeDaemonHost_ShouldEnableUdpForChain_DisablesNativeMultiHopAndHttpUpstream()
    {
        var jumpSocks = new ProxyProfile { Name = "Jump", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
        var exitSocks = new ProxyProfile { Name = "Exit", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1081 };
        var jumpHttp = new ProxyProfile { Name = "JumpHttp", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 };
        var exitVless = new ProxyProfile { Name = "ExitVless", Protocol = ProxyProtocol.Vless, Host = "example.com", Port = 443 };

        Assert.True(BridgeDaemonHost.ShouldEnableUdpForChain(exitSocks, [], enableUdpProxy: true, blockPublicUdp: false));
        Assert.False(BridgeDaemonHost.ShouldEnableUdpForChain(exitSocks, [jumpSocks], enableUdpProxy: true, blockPublicUdp: false));
        Assert.False(BridgeDaemonHost.ShouldEnableUdpForChain(exitVless, [jumpHttp], enableUdpProxy: true, blockPublicUdp: false));
        Assert.True(BridgeDaemonHost.ShouldEnableUdpForChain(exitVless, [jumpSocks], enableUdpProxy: true, blockPublicUdp: false));
    }
}
