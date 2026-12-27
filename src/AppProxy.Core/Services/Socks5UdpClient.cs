using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public static class Socks5UdpClient
{
    public static byte[] EncodeDatagram(
        string targetHost, int targetPort, IPAddress? targetIp, ReadOnlySpan<byte> payload)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)targetPort, (uint)ushort.MaxValue, nameof(targetPort));

        if (targetIp is null) IPAddress.TryParse(targetHost, out targetIp);
        if (targetIp?.IsIPv4MappedToIPv6 == true) targetIp = targetIp.MapToIPv4();

        byte atyp;
        byte[] address;
        int addressOffset = 4;
        if (targetIp is not null)
        {
            atyp = targetIp.AddressFamily == AddressFamily.InterNetwork ? (byte)0x01 : (byte)0x04;
            address = targetIp.GetAddressBytes();
        }
        else
        {
            atyp = 0x03;
            address = Encoding.UTF8.GetBytes(targetHost);
            if (address.Length is 0 or > 255)
            {
                throw new ArgumentException("SOCKS5 domain must be between 1 and 255 bytes.", nameof(targetHost));
            }
            addressOffset++;
        }

        int portOffset = addressOffset + address.Length;
        byte[] datagram = new byte[checked(portOffset + 2 + payload.Length)];
        datagram[3] = atyp;
        if (atyp == 0x03) datagram[4] = (byte)address.Length;
        address.CopyTo(datagram, addressOffset);
        BinaryPrimitives.WriteUInt16BigEndian(datagram.AsSpan(portOffset), (ushort)targetPort);
        payload.CopyTo(datagram.AsSpan(portOffset + 2));
        return datagram;
    }

    public static bool TryDecodeDatagram(
        ReadOnlySpan<byte> datagram, out string sourceHost, out IPAddress? sourceIp,
        out ushort sourcePort, out ReadOnlySpan<byte> payload)
    {
        sourceHost = string.Empty;
        sourceIp = null;
        sourcePort = 0;
        payload = default;
        if (datagram.Length < 7 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
        {
            return false;
        }

        bool isDomain = datagram[3] == 0x03;
        int addressOffset = isDomain ? 5 : 4;
        int addressLength = datagram[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            0x03 => datagram[4],
            _ => 0
        };
        int portOffset = addressOffset + addressLength;
        if (addressLength == 0 || datagram.Length < portOffset + 2) return false;

        ReadOnlySpan<byte> address = datagram.Slice(addressOffset, addressLength);
        if (isDomain)
        {
            sourceHost = Encoding.UTF8.GetString(address);
        }
        else
        {
            sourceIp = new IPAddress(address);
            sourceHost = sourceIp.ToString();
        }

        sourcePort = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(portOffset, 2));
        payload = datagram[(portOffset + 2)..];
        return true;
    }

    internal static void DisableUdpConnectionReset(Socket socket)
    {
        if (OperatingSystem.IsWindows())
        {
            const int SioUdpConnReset = unchecked((int)0x9800000C);
            socket.IOControl(SioUdpConnReset, new byte[sizeof(int)], null);
        }
    }
}

public sealed class Socks5UdpAssociation : IDisposable
{
    private readonly TcpClient _tcp;
    private readonly Socket _udp;
    private readonly CancellationTokenSource _controlClosedCts = new();
    private int _alive = 1;
    private int _disposed;

    private Socks5UdpAssociation(TcpClient tcp, NetworkStream controlStream, Socket udp, IPEndPoint relayEndPoint)
    {
        _tcp = tcp;
        _udp = udp;
        RelayEndPoint = relayEndPoint;
        _ = MonitorControlAsync(controlStream);
    }

    public bool IsAlive => Volatile.Read(ref _alive) != 0;
    public IPEndPoint RelayEndPoint { get; }

    public static async Task<Socks5UdpAssociation> CreateAsync(
        ProxyProfile proxy, bool bypassGlobalTun, string? preferredOutboundInterface, CancellationToken ct)
    {
        TcpClient tcp = await OutboundSocketConnector.ConnectAsync(
            proxy.Host, proxy.Port, null, bypassGlobalTun, preferredOutboundInterface, ct);
        Socket? udp = null;
        try
        {
            tcp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            var remoteIp = ((IPEndPoint)tcp.Client.RemoteEndPoint!).Address;
            if (remoteIp.IsIPv4MappedToIPv6) remoteIp = remoteIp.MapToIPv4();
            NetworkStream stream = tcp.GetStream();
            await Socks5TunnelClient.NegotiateAsync(stream, proxy, ct);

            bool ipv6 = remoteIp.AddressFamily == AddressFamily.InterNetworkV6;
            byte[] request = new byte[ipv6 ? 22 : 10];
            request[0] = 0x05;
            request[1] = 0x03; // UDP ASSOCIATE
            request[3] = ipv6 ? (byte)0x04 : (byte)0x01;
            await stream.WriteAsync(request, ct);

            byte[] reply = new byte[4];
            await Socks5TunnelClient.ReadExactAsync(stream, reply, ct);
            if (reply[0] != 0x05 || reply[2] != 0)
            {
                throw new IOException("Invalid SOCKS5 UDP ASSOCIATE reply header.");
            }
            if (reply[1] != 0)
            {
                throw new IOException(
                    $"SOCKS5 UDP ASSOCIATE failed with reply code 0x{reply[1]:X2} ({Socks5TunnelClient.DescribeReply(reply[1])}).");
            }

            byte atyp = reply[3];
            int addressLength = atyp switch
            {
                0x01 => 4,
                0x04 => 16,
                0x03 => await Socks5TunnelClient.ReadDomainLenAsync(stream, ct),
                _ => throw new IOException($"Unknown SOCKS5 UDP ASSOCIATE reply ATYP: 0x{atyp:X2}.")
            };
            if (addressLength == 0) throw new IOException("SOCKS5 UDP ASSOCIATE returned an empty relay domain.");

            byte[] relayAddress = new byte[addressLength];
            byte[] relayPort = new byte[2];
            await Socks5TunnelClient.ReadExactAsync(stream, relayAddress, ct);
            await Socks5TunnelClient.ReadExactAsync(stream, relayPort, ct);
            ushort port = BinaryPrimitives.ReadUInt16BigEndian(relayPort);
            if (port == 0) throw new IOException("SOCKS5 UDP ASSOCIATE returned relay port 0.");

            OutboundInterfaceInfo? outbound = bypassGlobalTun
                ? PhysicalNetworkSelector.ResolveBestOutboundInterface(preferredOutboundInterface)
                : null;
            IPAddress relayIp;
            if (atyp == 0x03)
            {
                string host = Encoding.UTF8.GetString(relayAddress);
                IPAddress[] addresses = outbound is not null
                    ? await PhysicalDnsResolver.ResolveAsync(host, outbound, ct)
                    : await Dns.GetHostAddressesAsync(host, ct);
                relayIp = addresses.FirstOrDefault(ip => ip.AddressFamily == remoteIp.AddressFamily)
                    ?? addresses.FirstOrDefault()
                    ?? throw new IOException("SOCKS5 UDP relay domain resolved to no IP addresses.");
            }
            else
            {
                relayIp = new IPAddress(relayAddress);
            }
            if (relayIp.IsIPv4MappedToIPv6) relayIp = relayIp.MapToIPv4();
            if (relayIp.Equals(IPAddress.Any) || relayIp.Equals(IPAddress.IPv6Any) ||
                (!LocalProxyBridge.IsLanOrLoopback(remoteIp) && LocalProxyBridge.IsLanOrLoopback(relayIp)))
            {
                relayIp = remoteIp;
            }

            var relay = new IPEndPoint(relayIp, port);
            udp = new Socket(relay.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            Socks5UdpClient.DisableUdpConnectionReset(udp);
            if (outbound is not null && !OutboundSocketConnector.IsLoopbackHostOrIp(relayIp.ToString(), relayIp))
            {
                OutboundSocketConnector.ApplyUnicastInterface(udp, relay.AddressFamily, outbound);
            }
            IPAddress? tcpLocalIp = (tcp.Client.LocalEndPoint as IPEndPoint)?.Address;
            if (tcpLocalIp?.IsIPv4MappedToIPv6 == true) tcpLocalIp = tcpLocalIp.MapToIPv4();
            IPAddress bindIp = tcpLocalIp is not null &&
                               tcpLocalIp.AddressFamily == relay.AddressFamily &&
                               !IPAddress.IsLoopback(tcpLocalIp) &&
                               !tcpLocalIp.Equals(IPAddress.Any) &&
                               !tcpLocalIp.Equals(IPAddress.IPv6Any)
                ? tcpLocalIp
                : (relay.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any);
            udp.Bind(new IPEndPoint(bindIp, 0));
            await udp.ConnectAsync(relay, ct);
            return new Socks5UdpAssociation(tcp, stream, udp, relay);
        }
        catch
        {
            udp?.Dispose();
            tcp.Dispose();
            throw;
        }
    }

    public async Task SendAsync(
        string targetHost, int targetPort, IPAddress? targetIp, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        byte[] datagram = Socks5UdpClient.EncodeDatagram(targetHost, targetPort, targetIp, payload.Span);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _controlClosedCts.Token);
        await _udp.SendAsync(datagram.AsMemory(), SocketFlags.None, linked.Token);
    }

    public async ValueTask<int> ReceiveRawAsync(Memory<byte> buffer, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _controlClosedCts.Token);
        return await _udp.ReceiveAsync(buffer, SocketFlags.None, linked.Token);
    }

    private async Task MonitorControlAsync(NetworkStream stream)
    {
        try
        {
            byte[] buffer = new byte[1];
            while (await stream.ReadAsync(buffer.AsMemory()) != 0) { }
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
        finally
        {
            Volatile.Write(ref _alive, 0);
            _controlClosedCts.Cancel();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Volatile.Write(ref _alive, 0);
        try { _controlClosedCts.Cancel(); } catch { }
        _udp.Dispose();
        _tcp.Dispose();
    }
}
