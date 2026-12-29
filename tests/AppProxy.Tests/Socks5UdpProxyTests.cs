using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public sealed class Socks5UdpProxyTests
{
    [Fact]
    public void Socks5UdpPacket_EncodeDecode_SupportsIpv4Ipv6DomainAndRejectsFragmented()
    {
        byte[] payload = [0x00, 0x80, 0xFF];
        const ushort port = 0xABCD;
        (string Host, IPAddress? Ip, byte AddressType)[] targets =
        [
            ("127.0.0.1", IPAddress.Loopback, 0x01),
            ("::1", IPAddress.IPv6Loopback, 0x04),
            ("udp-fake.example", null, 0x03)
        ];

        foreach (var (host, ip, addressType) in targets)
        {
            byte[] packet = Socks5UdpClient.EncodeDatagram(host, port, ip, payload);
            Assert.Equal(addressType, packet[3]);
            Assert.Equal((byte)0xAB, packet[^(payload.Length + 2)]);
            Assert.Equal((byte)0xCD, packet[^(payload.Length + 1)]);
            AssertDatagram(packet, host, ip, port, payload);

            packet[2] = 1;
            Assert.False(Socks5UdpClient.TryDecodeDatagram(packet, out _, out _, out _, out _));
        }
    }

    [Fact]
    public async Task Socks5UdpAssociation_WithAuthAndZeroBindAddr_RelaysDatagramsAndDetectsControlClose()
    {
        await using var server = new MockSocks5UdpServer();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var association = await Socks5UdpAssociation.CreateAsync(
            server.Proxy, false, null, timeout.Token);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, server.RelayPort), association.RelayEndPoint);
        Assert.True(association.IsAlive);

        const string host = "udp-association.example";
        const ushort port = 5353;
        byte[] payload = [1, 2, 3];
        await association.SendAsync(host, port, null, payload, timeout.Token);
        byte[] buffer = new byte[512];
        int length = await association.ReceiveRawAsync(buffer, timeout.Token);
        AssertDatagram(buffer.AsSpan(0, length), host, null, port, payload);
        var received = Assert.Single(server.Datagrams);
        Assert.Equal(host, received.Host);
        Assert.Equal(port, received.Port);
        Assert.Equal(payload, received.Payload);

        server.CloseActiveControlConnections();
        await WaitUntilAsync(() => !association.IsAlive);
        Assert.False(association.IsAlive);
    }

    [Fact]
    public async Task LocalProxyBridge_UdpRelay_ForwardsFakeIpDomainAndDirectIpViaSocks5()
    {
        await using var server = new MockSocks5UdpServer();
        uint bridgeId = (uint)Random.Shared.Next(200000, 899999);
        using var shm = new SharedMemoryService(bridgeId);
        using var bridge = new LocalProxyBridge(shm);
        var records = new ConcurrentQueue<ConnectionRecord>();
        bridge.ConnectionCreated += records.Enqueue;
        bridge.ConnectionUpdated += records.Enqueue;
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "udp-test.exe",
            Proxy = server.Proxy,
            BypassLan = true,
            RemoteDns = true,
            BypassGlobalTun = false
        });

        uint fakeIpHost = shm.WriteFakeIpForTest("udp-fake.example");
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)client.Client.LocalEndPoint!).Port;
        byte[] addrBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(addrBytes, fakeIpHost);
        shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.FakeIp, 1, 1234,
            addrBytes, 5353, NativeNatProtocol.Udp);

        byte[] payload = [9, 8, 7];
        var endpoint = new IPEndPoint(IPAddress.Loopback, bridge.UdpPortV4);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.SendAsync(payload, endpoint, timeout.Token);
        UdpReceiveResult reply = await client.ReceiveAsync(timeout.Token);
        Assert.Equal(payload, reply.Buffer);
        Assert.Equal(endpoint, reply.RemoteEndPoint);
        AssertRelayed(server, "udp-fake.example", payload);

        bool HasTrafficRecord()
        {
            foreach (ConnectionRecord record in records)
            {
                if (record.Protocol == "SOCKS5/UDP" && record.RawBytesUp >= 3 && record.RawBytesDown >= 3)
                    return true;
            }

            return false;
        }

        await WaitUntilAsync(HasTrafficRecord);
        Assert.True(HasTrafficRecord(), "Expected a SOCKS5/UDP connection record with traffic in both directions.");

        using var directClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort directPort = (ushort)((IPEndPoint)directClient.Client.LocalEndPoint!).Port;
        shm.WriteNatEntryForTest(directPort, 4, NativeTargetAddrType.Ipv4, 1, 1234,
            IPAddress.Parse("1.1.1.1").GetAddressBytes(), 5353, NativeNatProtocol.Udp);
        using var directTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await directClient.SendAsync(payload, endpoint, directTimeout.Token);
        UdpReceiveResult directReply = await directClient.ReceiveAsync(directTimeout.Token);
        Assert.Equal(payload, directReply.Buffer);
        Assert.Equal(endpoint, directReply.RemoteEndPoint);
        AssertRelayed(server, "1.1.1.1", payload);
    }

    [Fact]
    public async Task LocalProxyBridge_UdpRelay_UsesProtocolDisplayOverrideAndReusesFlowAcrossTargets()
    {
        await using var server = new MockSocks5UdpServer();
        uint bridgeId = (uint)Random.Shared.Next(200000, 899999);
        using var shm = new SharedMemoryService(bridgeId);
        using var bridge = new LocalProxyBridge(shm);
        var records = new ConcurrentQueue<ConnectionRecord>();
        bridge.ConnectionCreated += records.Enqueue;
        bridge.RegisterSession(new SessionContext
        {
            SessionId = 1,
            AppName = "udp-test.exe",
            Proxy = server.Proxy,
            ProtocolDisplayOverride = "VLESS (REALITY)"
        });

        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        ushort localPort = (ushort)((IPEndPoint)client.Client.LocalEndPoint!).Port;
        const ushort targetPort = 53;
        var endpoint = new IPEndPoint(IPAddress.Loopback, bridge.UdpPortV4);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await RelayToTargetAsync("1.1.1.1", [1, 2, 3]);
        await RelayToTargetAsync("8.8.8.8", [4, 5, 6]);

        ConnectionRecord record = Assert.Single(records);
        Assert.Equal("VLESS (REALITY)/UDP", record.Protocol);
        await WaitUntilAsync(() => record.RawBytesUp >= 6 && record.RawBytesDown >= 6);
        Assert.True(record.RawBytesUp >= 6);
        Assert.True(record.RawBytesDown >= 6);

        async Task RelayToTargetAsync(string host, byte[] payload)
        {
            shm.WriteNatEntryForTest(localPort, 4, NativeTargetAddrType.Ipv4, 1, 1234,
                IPAddress.Parse(host).GetAddressBytes(), targetPort, NativeNatProtocol.Udp);
            await client.SendAsync(payload, endpoint, timeout.Token);
            UdpReceiveResult reply = await client.ReceiveAsync(timeout.Token);
            Assert.Equal(payload, reply.Buffer);
            Assert.Equal(endpoint, reply.RemoteEndPoint);
            AssertRelayed(server, host, payload, targetPort);
        }
    }

    [Fact]
    public void AppProfile_EnableUdpProxy_DefaultsTrueAndRoundTripsBridgeLaunchRequest()
    {
        var app = new AppProfile();
        var proxy = new ProxyProfile();
        Assert.True(app.EnableUdpProxy);

        foreach (bool enabled in new[] { false, true })
        {
            app.EnableUdpProxy = enabled;
            Assert.Equal(enabled, app.Clone().EnableUdpProxy);
            var request = BridgeLaunchRequest.FromAppProfile(app, null, proxy, true, null, null);
            var decoded = BridgeIpcCodec.DeserializeLine<BridgeLaunchRequest>(BridgeIpcCodec.SerializeLine(request));
            Assert.NotNull(decoded);
            Assert.Equal(enabled, decoded.EnableUdpProxy);
        }
    }

    [Fact]
    public async Task NativeHook_Socks5UdpProxy_RelaysUnconnectedConnectedAndFakeIpUdp()
    {
        const string Csc64Path = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
        if (!File.Exists(Csc64Path))
            return;

        string injectorExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,
            "..", "..", "..", "..", "..", "artifacts", "bin", "x64", "Release", "AppProxy.Injector.x64.exe"));
        Assert.True(File.Exists(injectorExe), $"Injector executable not found at {injectorExe}");

        string tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string sourceFile = Path.Combine(tempDir, "UdpProbe.cs");
            string probeExe = Path.Combine(tempDir, "UdpProbe.exe");
            string outFile = Path.Combine(tempDir, "result.txt");
            await File.WriteAllTextAsync(sourceFile, NativeUdpProbeSource);
            var compilePsi = new ProcessStartInfo(Csc64Path)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            };
            foreach (string argument in new[] { "/nologo", "/target:winexe", "/platform:x64", "/optimize+", $"/out:{probeExe}", sourceFile })
                compilePsi.ArgumentList.Add(argument);

            using var compiler = Process.Start(compilePsi)!;
            string compilerOutput = await compiler.StandardOutput.ReadToEndAsync();
            await compiler.WaitForExitAsync();
            Assert.True(compiler.ExitCode == 0, compilerOutput);

            await using var server = new MockSocks5UdpServer();
            uint bridgeId = (uint)Random.Shared.Next(200000, 899999);
            using var shm = new SharedMemoryService(bridgeId);
            using var bridge = new LocalProxyBridge(shm);
            bridge.RegisterSession(new SessionContext
            {
                SessionId = 1,
                AppName = Path.GetFileName(probeExe),
                Proxy = server.Proxy,
                BypassLan = true,
                RemoteDns = true,
                BypassGlobalTun = false
            });
            const NativeSessionFlags flags =
                NativeSessionFlags.UdpProxy | NativeSessionFlags.RemoteDns | NativeSessionFlags.BypassLan;
            shm.RegisterSession(1, flags);

            var injPsi = new ProcessStartInfo(injectorExe) { UseShellExecute = false, CreateNoWindow = true };
            foreach (string argument in new[] { "--launch", "--exe", probeExe, "--args", $"\"{outFile}\"" })
                injPsi.ArgumentList.Add(argument);
            injPsi.Environment["APPPROXY_BRIDGE_PID"] = bridgeId.ToString(System.Globalization.CultureInfo.InvariantCulture);
            injPsi.Environment["APPPROXY_SESSION_ID"] = "1";
            injPsi.Environment["APPPROXY_FLAGS"] = ((uint)flags).ToString(System.Globalization.CultureInfo.InvariantCulture);
            injPsi.Environment["APPPROXY_SELF_DIR"] = Path.GetDirectoryName(injectorExe)!;
            using var injector = Process.Start(injPsi)!;

            await WaitUntilAsync(() => File.Exists(outFile), 10000);
            Assert.True(File.Exists(outFile), "The injected UDP probe did not write its result within 10 seconds.");
            string result = await File.ReadAllTextAsync(outFile);
            Assert.True(result.StartsWith("OK|", StringComparison.Ordinal), result);
            Assert.True(IPAddress.TryParse(result[3..], out IPAddress? fakeIp) &&
                fakeIp.AddressFamily == AddressFamily.InterNetwork, result);
            AssertRelayed(server, "1.1.1.1", Encoding.ASCII.GetBytes("u1"));
            AssertRelayed(server, "8.8.8.8", Encoding.ASCII.GetBytes("c2"));
            AssertRelayed(server, "udp-test.example", Encoding.ASCII.GetBytes("f3"));
        }
        finally
        {
            // The result can become visible just before Windows releases the probe executable.
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                    break;
                }
                catch (IOException) when (attempt < 20)
                {
                    await Task.Delay(50);
                }
                catch (UnauthorizedAccessException) when (attempt < 20)
                {
                    await Task.Delay(50);
                }
            }
        }
    }

    private static void AssertRelayed(MockSocks5UdpServer server, string host, byte[] payload, ushort port = 5353)
    {
        Assert.Contains(server.Datagrams, datagram =>
            datagram.Host == host && datagram.Port == port && datagram.Payload.AsSpan().SequenceEqual(payload));
    }

    [Fact]
    public void LocalUdpProxyRelay_HasBoundedFlowLimit()
    {
        Assert.InRange(LocalUdpProxyRelay.MaxActiveFlows, 64, 4096);
    }

    private static void AssertDatagram(
        ReadOnlySpan<byte> packet, string host, IPAddress? ip, ushort port, byte[] payload)
    {
        Assert.True(Socks5UdpClient.TryDecodeDatagram(
            packet, out string decodedHost, out IPAddress? decodedIp, out ushort decodedPort, out var decodedPayload));
        Assert.Equal(host, decodedHost);
        Assert.Equal(ip, decodedIp);
        Assert.Equal(port, decodedPort);
        Assert.Equal(payload, decodedPayload.ToArray());
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMilliseconds = 2000)
    {
        long started = Environment.TickCount64;
        while (!condition() && Environment.TickCount64 - started < timeoutMilliseconds)
        {
            await Task.Delay(10);
        }
    }

    private const string NativeUdpProbeSource = """
        using System;
        using System.IO;
        using System.Net;
        using System.Runtime.InteropServices;
        using System.Text;

        internal static class UdpProbe
        {
            [DllImport("ws2_32.dll")]
            private static extern int WSAStartup(ushort version, IntPtr data);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern IntPtr socket(int family, int type, int protocol);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int setsockopt(IntPtr socket, int level, int option, ref int value, int length);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int sendto(IntPtr socket, byte[] buffer, int length, int flags, byte[] target, int targetLength);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int recvfrom(IntPtr socket, byte[] buffer, int length, int flags, [Out] byte[] source, ref int sourceLength);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int connect(IntPtr socket, byte[] target, int targetLength);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int send(IntPtr socket, byte[] buffer, int length, int flags);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int recv(IntPtr socket, byte[] buffer, int length, int flags);
            [DllImport("ws2_32.dll", SetLastError = true)]
            private static extern int getpeername(IntPtr socket, [Out] byte[] peer, ref int peerLength);
            [DllImport("ws2_32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
            private static extern int getaddrinfo(string host, string service, IntPtr hints, out IntPtr result);
            [DllImport("ws2_32.dll")]
            private static extern void freeaddrinfo(IntPtr result);
            [DllImport("ws2_32.dll")]
            private static extern int closesocket(IntPtr socket);

            private static void Main(string[] args)
            {
                string result;
                IntPtr startupData = Marshal.AllocHGlobal(512);
                try
                {
                    Check(WSAStartup(0x0202, startupData) == 0, "WSAStartup");
                    RoundTrip("u1", Address("1.1.1.1"), false);
                    RoundTrip("c2", Address("8.8.8.8"), true);

                    IntPtr info;
                    int error = getaddrinfo("udp-test.example", "5353", IntPtr.Zero, out info);
                    Check(error == 0 && info != IntPtr.Zero, "getaddrinfo returned " + error);
                    try
                    {
                        byte[] target = new byte[16];
                        Marshal.Copy(Marshal.ReadIntPtr(info, 32), target, 0, target.Length);
                        Check(BitConverter.ToUInt16(target, 0) == 2 && Port(target) == 5353, "Fake-IP sockaddr");
                        RoundTrip("f3", target, false);
                        result = "OK|" + Ip(target);
                    }
                    finally
                    {
                        freeaddrinfo(info);
                    }
                }
                catch (Exception exception)
                {
                    result = exception.ToString();
                }
                finally
                {
                    Marshal.FreeHGlobal(startupData);
                }

                string pending = args[0] + ".tmp";
                File.WriteAllText(pending, result);
                File.Move(pending, args[0]);
            }

            private static void RoundTrip(string payload, byte[] target, bool connected)
            {
                IntPtr handle = socket(2, 2, 17);
                Check(handle != new IntPtr(-1), payload + " socket");
                try
                {
                    int timeout = 2000;
                    Check(setsockopt(handle, 0xffff, 0x1006, ref timeout, sizeof(int)) == 0, payload + " SO_RCVTIMEO");
                    byte[] outgoing = Encoding.ASCII.GetBytes(payload);
                    byte[] incoming = new byte[32];
                    byte[] reported = new byte[16];
                    int reportedLength = reported.Length;
                    int received;
                    if (connected)
                    {
                        Check(connect(handle, target, target.Length) == 0, payload + " connect");
                        Check(getpeername(handle, reported, ref reportedLength) == 0, payload + " getpeername");
                        CheckEndpoint(payload, target, reported, reportedLength);
                        Check(send(handle, outgoing, outgoing.Length, 0) == outgoing.Length, payload + " send");
                        received = recv(handle, incoming, incoming.Length, 0);
                    }
                    else
                    {
                        Check(sendto(handle, outgoing, outgoing.Length, 0, target, target.Length) == outgoing.Length,
                            payload + " sendto");
                        received = recvfrom(handle, incoming, incoming.Length, 0, reported, ref reportedLength);
                        Check(received >= 0, payload + " recvfrom");
                        CheckEndpoint(payload, target, reported, reportedLength);
                    }

                    Check(received == outgoing.Length && Encoding.ASCII.GetString(incoming, 0, received) == payload,
                        payload + " reply payload (received length " + received + ")");
                }
                finally
                {
                    closesocket(handle);
                }
            }

            private static byte[] Address(string ip)
            {
                byte[] address = new byte[16];
                address[0] = 2;
                address[2] = 0x14;
                address[3] = 0xe9;
                IPAddress.Parse(ip).GetAddressBytes().CopyTo(address, 4);
                return address;
            }

            private static IPAddress Ip(byte[] address)
            {
                return new IPAddress(new byte[] { address[4], address[5], address[6], address[7] });
            }

            private static int Port(byte[] address)
            {
                return (address[2] << 8) | address[3];
            }

            private static void CheckEndpoint(string payload, byte[] expected, byte[] actual, int length)
            {
                Check(length == 16 && BitConverter.ToUInt16(actual, 0) == 2 &&
                    Ip(actual).Equals(Ip(expected)) && Port(actual) == Port(expected),
                    payload + " endpoint was " + Ip(actual) + ":" + Port(actual));
            }

            private static void Check(bool success, string operation)
            {
                if (!success)
                    throw new InvalidOperationException(operation + " failed (last error " + Marshal.GetLastWin32Error() + ")");
            }
        }
        """;

    private sealed class MockSocks5UdpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly UdpClient _relay = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _stop = new();
        private readonly ConcurrentDictionary<TcpClient, byte> _connections = new();
        private readonly ConcurrentQueue<Task> _handlers = new();
        private readonly Task _acceptLoop;
        private readonly Task _relayLoop;

        public MockSocks5UdpServer()
        {
            _listener.Start();
            _acceptLoop = AcceptAsync(_stop.Token);
            _relayLoop = RelayAsync(_stop.Token);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public int RelayPort => ((IPEndPoint)_relay.Client.LocalEndPoint!).Port;
        public ConcurrentQueue<(string Host, ushort Port, byte[] Payload)> Datagrams { get; } = new();

        public ProxyProfile Proxy => new()
        {
            Host = IPAddress.Loopback.ToString(),
            Port = Port,
            Username = "u",
            Password = "p"
        };

        public void CloseActiveControlConnections()
        {
            foreach (TcpClient client in _connections.Keys)
            {
                client.Dispose();
            }
        }

        private async Task AcceptAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                _connections.TryAdd(client, 0);
                _handlers.Enqueue(HandleControlAsync(client, cancellationToken));
            }
        }

        private async Task HandleControlAsync(TcpClient client, CancellationToken cancellationToken)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[] header = new byte[2];
                await stream.ReadExactlyAsync(header, cancellationToken);
                Assert.Equal((byte)0x05, header[0]);
                byte[] methods = new byte[header[1]];
                await stream.ReadExactlyAsync(methods, cancellationToken);
                Assert.Contains((byte)0x02, methods);
                await stream.WriteAsync(new byte[] { 0x05, 0x02 }, cancellationToken);

                byte[] auth = new byte[5];
                await stream.ReadExactlyAsync(auth, cancellationToken);
                Assert.Equal(new byte[] { 0x01, 0x01, (byte)'u', 0x01, (byte)'p' }, auth);
                await stream.WriteAsync(new byte[] { 0x01, 0x00 }, cancellationToken);

                byte[] request = new byte[4];
                await stream.ReadExactlyAsync(request, cancellationToken);
                Assert.Equal(new byte[] { 0x05, 0x03, 0x00 }, request[..3]);
                int addressLength = request[3] switch
                {
                    0x01 => 4,
                    0x04 => 16,
                    _ => throw new InvalidDataException("Expected an IPv4 or IPv6 UDP ASSOCIATE address.")
                };
                byte[] addressAndPort = new byte[addressLength + 2];
                await stream.ReadExactlyAsync(addressAndPort, cancellationToken);
                Assert.All(addressAndPort, value => Assert.Equal((byte)0, value));

                byte[] reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(8), (ushort)RelayPort);
                await stream.WriteAsync(reply, cancellationToken);

                while (await stream.ReadAsync(header.AsMemory(0, 1), cancellationToken) != 0) { }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (client.Client is null) { }
            catch (IOException) when (client.Client is null) { }
            finally
            {
                _connections.TryRemove(client, out _);
                client.Dispose();
            }
        }

        private async Task RelayAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    UdpReceiveResult datagram = await _relay.ReceiveAsync(cancellationToken);
                    byte[]? reply = RecordAndEncodeReply(datagram.Buffer);
                    if (reply is not null)
                    {
                        await _relay.SendAsync(reply, datagram.RemoteEndPoint, cancellationToken);
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        }

        private byte[]? RecordAndEncodeReply(byte[] datagram)
        {
            if (!Socks5UdpClient.TryDecodeDatagram(
                    datagram, out string host, out IPAddress? ip, out ushort port, out var payload))
            {
                return null;
            }

            Datagrams.Enqueue((host, port, payload.ToArray()));
            return Socks5UdpClient.EncodeDatagram(host, port, ip, payload);
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            try
            {
                await _acceptLoop;
                await Task.WhenAll(_relayLoop, Task.WhenAll(_handlers));
            }
            finally
            {
                _listener.Stop();
                _relay.Dispose();
                CloseActiveControlConnections();
                _stop.Dispose();
            }
        }
    }
}
