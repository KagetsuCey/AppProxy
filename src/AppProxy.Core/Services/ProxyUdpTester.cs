using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record ProxyUdpProbeOptions(
    string PrimaryDnsHost = "1.1.1.1",
    int PrimaryDnsPort = 53,
    string SecondaryDnsHost = "8.8.8.8",
    int SecondaryDnsPort = 53,
    string PrimaryStunHost = "stun.cloudflare.com",
    int PrimaryStunPort = 3478,
    string SecondaryStunHost = "stun.l.google.com",
    int SecondaryStunPort = 19302,
    string QuicHost = "1.1.1.1",
    int QuicPort = 443,
    int AssociationTimeoutMs = 8000,
    int DnsProbeTimeoutMs = 3500,
    int SecondaryProbeTimeoutMs = 2500);

public sealed record ProxyUdpTestResult(
    bool Supported,
    bool ProtocolUnsupported,
    bool IsVlessXudp,
    bool? IsFullCone,
    bool? SupportsQuic443,
    int? LatencyMs,
    string? UdpExitEndpoint,
    string? ErrorMessage);

public static class ProxyUdpTester
{
    private const int ReceiveBufferSize = 4096;
    private const uint StunMagicCookie = 0x2112A442;

    private delegate bool ProbeResponseMatcher(ReadOnlySpan<byte> payload, ushort sourcePort);

    public static Task<ProxyUdpTestResult> TestUdpAsync(
        ProxyProfile proxy,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        CancellationToken ct = default,
        string? xrayCorePath = null,
        ProxyProfile? resolvedTransportOverride = null) =>
        TestUdpAsync(proxy, options: null, bypassGlobalTun, preferredOutboundInterface, ct, xrayCorePath, resolvedTransportOverride);

    public static async Task<ProxyUdpTestResult> TestUdpAsync(
        ProxyProfile proxy,
        ProxyUdpProbeOptions? options,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        CancellationToken ct = default,
        string? xrayCorePath = null,
        ProxyProfile? resolvedTransportOverride = null)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        options ??= new ProxyUdpProbeOptions();

        if (!proxy.SupportsUdpProxy)
        {
            proxy.IsTestingUdp = false;
            proxy.IsUdpAvailable = false;
            proxy.UdpTestState = "Unsupported";
            proxy.UdpBadgeText = "仅 TCP";
            proxy.UdpTooltipText = "HTTP / HTTPS 协议仅代理 TCP，不支持 UDP 转发";
            return new ProxyUdpTestResult(false, ProtocolUnsupported: true, false, null, null, null, null, proxy.UdpTooltipText);
        }

        proxy.IsTestingUdp = true;
        proxy.IsUdpAvailable = false;
        proxy.UdpTestState = "Testing";
        proxy.UdpBadgeText = "UDP 检测中...";
        proxy.UdpTooltipText = "正在检测 UDP / XUDP 转发能力...";

        XraySidecarSession? sidecar = null;
        try
        {
            ct.ThrowIfCancellationRequested();
            ProxyProfile transportProxy = proxy;
            bool effectiveBypass = bypassGlobalTun;

            if (proxy.RequiresXrayCore)
            {
                if (resolvedTransportOverride is not null)
                {
                    transportProxy = resolvedTransportOverride;
                }
                else
                {
                    string? xrayExe = XrayCoreManager.ResolveXrayPath(xrayCorePath);
                    if (xrayExe is null)
                    {
                        proxy.UdpTestState = "Error";
                        proxy.UdpBadgeText = "缺少 Xray";
                        proxy.UdpTooltipText = proxy.Protocol == ProxyProtocol.Vless
                            ? "未配置 Xray-core 内核，无法检测 VLESS XUDP"
                            : $"未配置 Xray-core 内核，无法检测 {proxy.ProtocolDisplay} UDP";
                        return new ProxyUdpTestResult(false, false, false, null, null, null, null, proxy.UdpTooltipText);
                    }

                    using var sidecarCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    sidecarCts.CancelAfter(options.AssociationTimeoutMs);
                    sidecar = await XraySidecarSession.StartSingleAsync(
                        xrayExe, proxy, bypassGlobalTun, preferredOutboundInterface, sidecarCts.Token, enableUdp: true);
                    transportProxy = sidecar.PrimaryLocalSocksProfile;
                }

                effectiveBypass = false;
            }

            using var assocCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            assocCts.CancelAfter(options.AssociationTimeoutMs);
            using Socks5UdpAssociation association = await Socks5UdpAssociation.CreateAsync(
                transportProxy, effectiveBypass, preferredOutboundInterface, assocCts.Token);

            int latencyMs = await ProbeDnsAsync(association, options, ct);
            string? ep1 = await ProbeStunAsync(
                association, options.PrimaryStunHost, options.PrimaryStunPort, options.SecondaryProbeTimeoutMs, ct);
            string? ep2 = await ProbeStunAsync(
                association, options.SecondaryStunHost, options.SecondaryStunPort, options.SecondaryProbeTimeoutMs, ct);
            bool multiTargetOk = ep1 is not null && ep2 is not null;
            string? udpExit = ep1 ?? ep2;
            bool? isFullCone = multiTargetOk ? string.Equals(ep1, ep2, StringComparison.OrdinalIgnoreCase) : null;

            bool? supportsQuic443 = null;
            if (!string.IsNullOrWhiteSpace(options.QuicHost) && options.QuicPort > 0)
            {
                supportsQuic443 = await ProbeQuicAsync(association, options, ct);
            }

            ct.ThrowIfCancellationRequested();
            bool isVless = proxy.Protocol == ProxyProtocol.Vless;
            bool isVlessXudp = isVless && multiTargetOk;
            string badgeMode = isVlessXudp
                ? "XUDP"
                : isVless
                    ? "VLESS UDP"
                    : proxy.Protocol switch
                    {
                        ProxyProtocol.Trojan => "Trojan UDP",
                        ProxyProtocol.Vmess => "VMess UDP",
                        ProxyProtocol.Shadowsocks => proxy.Shadowsocks?.Uot == true ? "SS UoT" : "SS UDP",
                        _ => "UDP"
                    };
            string modeDetail = isVlessXudp
                ? "模式: VLESS XUDP"
                : isVless
                    ? "模式: VLESS UDP (STUN 未响应)"
                    : proxy.Protocol switch
                    {
                        ProxyProtocol.Trojan => "模式: Trojan 加密 UDP",
                        ProxyProtocol.Vmess => "模式: VMess 加密 UDP",
                        ProxyProtocol.Shadowsocks => proxy.Shadowsocks?.Uot == true
                            ? "模式: Shadowsocks UoT (UDP over TCP)"
                            : "模式: Shadowsocks 原生 UDP",
                        _ => "模式: SOCKS5 UDP ASSOCIATE"
                    };
            proxy.UdpBadgeText = isFullCone switch
            {
                true => $"{badgeMode} · Full-Cone · {latencyMs} ms",
                false => $"{badgeMode} · Symmetric · {latencyMs} ms",
                null => $"{badgeMode} · {latencyMs} ms"
            };
            proxy.UdpTooltipText = string.Join(
                Environment.NewLine,
                modeDetail,
                $"UDP DNS: 可用 ({latencyMs} ms)",
                isFullCone switch
                {
                    true => $"NAT 映射: Full-Cone ({udpExit})",
                    false => $"NAT 映射: Symmetric ({udpExit})",
                    null => udpExit is not null ? $"NAT 映射: 部分探测 ({udpExit})" : "NAT 映射: 未检出 (STUN 超时)"
                },
                supportsQuic443 switch
                {
                    true => "QUIC (UDP:443): 可用",
                    false => "QUIC (UDP:443): 不可用或超时",
                    null => "QUIC (UDP:443): 未检测"
                });
            proxy.IsUdpAvailable = true;
            proxy.UdpTestState = "Ok";
            return new ProxyUdpTestResult(true, false, isVlessXudp, isFullCone, supportsQuic443, latencyMs, udpExit, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            proxy.UdpTestState = "Error";
            proxy.IsUdpAvailable = false;
            proxy.UdpBadgeText = "UDP 已取消";
            proxy.UdpTooltipText = "UDP/XUDP 检测已取消";
            return new ProxyUdpTestResult(false, false, false, null, null, null, null, proxy.UdpTooltipText);
        }
        catch (Exception ex)
        {
            proxy.UdpTestState = "Error";
            proxy.IsUdpAvailable = false;
            proxy.UdpBadgeText = "UDP 不可用";
            string extraHint = proxy.Protocol == ProxyProtocol.Shadowsocks &&
                               bypassGlobalTun &&
                               proxy.Shadowsocks?.Uot != true
                ? $"{Environment.NewLine}提示: 全局 TUN 绕过当前仅代理 TCP 出站，可在节点编辑中启用 UoT (UDP over TCP) 或关闭全局 TUN 隔离。"
                : string.Empty;
            proxy.UdpTooltipText = $"UDP/XUDP 检测失败: {ex.Message}{extraHint}";
            return new ProxyUdpTestResult(false, false, false, null, null, null, null, ex.Message);
        }
        finally
        {
            sidecar?.Dispose();
            proxy.IsTestingUdp = false;
        }
    }

    private static async Task<int> ProbeDnsAsync(
        Socks5UdpAssociation association, ProxyUdpProbeOptions options, CancellationToken ct)
    {
        // One recursive A/IN question for example.com.
        byte[] query = new byte[29];
        query[2] = 0x01;
        query[5] = 0x01;
        query[12] = 7;
        "example"u8.CopyTo(query.AsSpan(13));
        query[20] = 3;
        "com"u8.CopyTo(query.AsSpan(21));
        query[26] = 0x01;
        query[28] = 0x01;
        RandomNumberGenerator.Fill(query.AsSpan(0, 2));

        var sw = Stopwatch.StartNew();
        bool answered = await ProbeAsync(
            association, options.PrimaryDnsHost, options.PrimaryDnsPort, query, options.DnsProbeTimeoutMs, MatchesDnsResponse, ct);
        if (!answered && !string.IsNullOrWhiteSpace(options.SecondaryDnsHost))
        {
            ushort primaryId = BinaryPrimitives.ReadUInt16BigEndian(query);
            do
            {
                RandomNumberGenerator.Fill(query.AsSpan(0, 2));
            }
            while (BinaryPrimitives.ReadUInt16BigEndian(query) == primaryId);

            sw.Restart();
            answered = await ProbeAsync(
                association, options.SecondaryDnsHost, options.SecondaryDnsPort, query, options.DnsProbeTimeoutMs, MatchesDnsResponse, ct);
        }

        ct.ThrowIfCancellationRequested();
        if (!answered)
        {
            throw new TimeoutException("UDP DNS 探测超时（上游可能不支持或禁用了 UDP 转发）");
        }

        return Math.Max(1, (int)sw.ElapsedMilliseconds);

        bool MatchesDnsResponse(ReadOnlySpan<byte> payload, ushort _) =>
            payload.Length >= 12 && payload[..2].SequenceEqual(query.AsSpan(0, 2)) && (payload[2] & 0x80) != 0;
    }

    private static async Task<string?> ProbeStunAsync(
        Socks5UdpAssociation association, string host, int port, int timeoutMs, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host) || port <= 0)
        {
            return null;
        }

        byte[] request = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(request, 0x0001);
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(4), StunMagicCookie);
        RandomNumberGenerator.Fill(request.AsSpan(8));

        string? endpoint = null;
        await ProbeOptionalAsync(association, host, port, request, timeoutMs, MatchesStunResponse, ct);
        return endpoint;

        bool MatchesStunResponse(ReadOnlySpan<byte> payload, ushort _)
        {
            endpoint = ParseStunEndpoint(payload, request.AsSpan(8));
            return endpoint is not null;
        }
    }

    private static string? ParseStunEndpoint(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> transactionId)
    {
        if (payload.Length < 20 ||
            BinaryPrimitives.ReadUInt16BigEndian(payload) != 0x0101 ||
            BinaryPrimitives.ReadUInt32BigEndian(payload[4..]) != StunMagicCookie ||
            !payload.Slice(8, 12).SequenceEqual(transactionId))
        {
            return null;
        }

        int attributesLength = BinaryPrimitives.ReadUInt16BigEndian(payload[2..]);
        if (attributesLength > payload.Length - 20 || (attributesLength & 3) != 0)
        {
            return null;
        }

        ReadOnlySpan<byte> attributes = payload.Slice(20, attributesLength);
        string? mappedEndpoint = null;
        while (!attributes.IsEmpty)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(attributes);
            int length = BinaryPrimitives.ReadUInt16BigEndian(attributes[2..]);
            int paddedLength = (length + 3) & ~3;
            if (paddedLength > attributes.Length - 4)
            {
                return null;
            }

            if (type is 0x0020 or 0x0001)
            {
                bool xorMapped = type == 0x0020;
                string? endpoint = ParseStunAddress(attributes.Slice(4, length), xorMapped, payload.Slice(4, 16));
                if (xorMapped && endpoint is not null)
                {
                    return endpoint;
                }

                mappedEndpoint ??= endpoint;
            }

            attributes = attributes[(4 + paddedLength)..];
        }

        return mappedEndpoint;
    }

    private static string? ParseStunAddress(ReadOnlySpan<byte> attribute, bool xorMapped, ReadOnlySpan<byte> xorMask)
    {
        if (attribute.Length < 4)
        {
            return null;
        }

        int addressLength = attribute[1] switch
        {
            0x01 => 4,
            0x02 => 16,
            _ => 0
        };
        if (addressLength == 0 || attribute.Length != 4 + addressLength)
        {
            return null;
        }

        int port = BinaryPrimitives.ReadUInt16BigEndian(attribute[2..]);
        Span<byte> address = stackalloc byte[addressLength];
        attribute[4..].CopyTo(address);
        if (xorMapped)
        {
            port ^= 0x2112;
            for (int i = 0; i < address.Length; i++)
            {
                address[i] ^= xorMask[i];
            }
        }

        var ip = new IPAddress(address);
        return addressLength == 16 ? $"[{ip}]:{port}" : $"{ip}:{port}";
    }

    private static Task<bool> ProbeQuicAsync(
        Socks5UdpAssociation association, ProxyUdpProbeOptions options, CancellationToken ct)
    {
        // An unsupported version elicits Version Negotiation without completing a QUIC handshake.
        byte[] packet = new byte[1200];
        packet[0] = 0xC0;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(1), 0x0a0a0a0a);
        packet[5] = 8;
        RandomNumberGenerator.Fill(packet.AsSpan(6, 8));
        packet[14] = 8;
        RandomNumberGenerator.Fill(packet.AsSpan(15, 8));

        return ProbeOptionalAsync(
            association, options.QuicHost, options.QuicPort, packet, options.SecondaryProbeTimeoutMs,
            (payload, sourcePort) => MatchesQuicResponse(payload, sourcePort, options.QuicPort, packet), ct);
    }

    private static bool MatchesQuicResponse(
        ReadOnlySpan<byte> payload, ushort sourcePort, int targetPort, ReadOnlySpan<byte> request)
    {
        if (payload.Length < 7 || (payload[0] & 0x80) == 0 || BinaryPrimitives.ReadUInt32BigEndian(payload[1..]) != 0)
        {
            return false;
        }

        int dcidLength = payload[5];
        if (dcidLength > payload.Length - 7)
        {
            return false;
        }

        int scidLengthOffset = 6 + dcidLength;
        int scidLength = payload[scidLengthOffset];
        int scidOffset = scidLengthOffset + 1;
        if (scidLength > payload.Length - scidOffset)
        {
            return false;
        }

        ReadOnlySpan<byte> dcid = payload.Slice(6, dcidLength);
        ReadOnlySpan<byte> scid = payload.Slice(scidOffset, scidLength);
        ReadOnlySpan<byte> clientDcid = request.Slice(6, 8);
        ReadOnlySpan<byte> clientScid = request.Slice(15, 8);
        int versionsLength = payload.Length - scidOffset - scidLength;

        return (dcid.SequenceEqual(clientScid) && scid.SequenceEqual(clientDcid)) ||
            (dcid.SequenceEqual(clientDcid) && scid.SequenceEqual(clientScid)) ||
            (sourcePort == targetPort && dcid.SequenceEqual(clientScid) && versionsLength >= 4 && (versionsLength & 3) == 0);
    }

    private static async Task<bool> ProbeOptionalAsync(
        Socks5UdpAssociation association, string host, int port, byte[] request, int timeoutMs,
        ProbeResponseMatcher matchesResponse, CancellationToken ct)
    {
        try
        {
            return await ProbeAsync(association, host, port, request, timeoutMs, matchesResponse, ct);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or SocketException or ArgumentException)
        {
            return false;
        }
    }

    private static async Task<bool> ProbeAsync(
        Socks5UdpAssociation association, string host, int port, byte[] request, int timeoutMs,
        ProbeResponseMatcher matchesResponse, CancellationToken ct)
    {
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        probeCts.CancelAfter(timeoutMs);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
        try
        {
            IPAddress.TryParse(host, out IPAddress? targetIp);
            await association.SendAsync(host, port, targetIp, request, probeCts.Token);
            while (true)
            {
                int length;
                try
                {
                    length = await association.ReceiveRawAsync(buffer.AsMemory(0, ReceiveBufferSize), probeCts.Token);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.MessageSize)
                {
                    continue;
                }

                if (MatchesDatagram(buffer.AsSpan(0, length), matchesResponse))
                {
                    return true;
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && probeCts.IsCancellationRequested)
        {
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool MatchesDatagram(ReadOnlySpan<byte> datagram, ProbeResponseMatcher matchesResponse) =>
        Socks5UdpClient.TryDecodeDatagram(datagram, out _, out _, out ushort sourcePort, out ReadOnlySpan<byte> payload) &&
        matchesResponse(payload, sourcePort);
}
