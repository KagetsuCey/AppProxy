using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed class RuleTargetSession
{
    public required ProxyProfile PrimaryProxy { get; init; }
    public bool BypassGlobalTun { get; init; } = true;
    public string? ProtocolDisplayOverride { get; init; }
    public IReadOnlyList<ProxyDialCandidate>? DialCandidates { get; init; }
    public ProxyFailoverState FailoverState { get; } = new();
    public TimeSpan FailoverTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public ProxyProfile? FailoverUdpProxy { get; init; }
    public bool FailoverUdpBypassGlobalTun { get; init; }
}

public sealed class SessionContext
{
    public uint SessionId { get; init; }
    public string AppName { get; init; } = string.Empty;
    public ProxyProfile? Proxy { get; set; }
    public bool BypassLan { get; set; } = true;
    public bool RemoteDns { get; set; } = true;
    public bool BypassGlobalTun { get; set; } = true;
    public bool DirectBypassGlobalTun { get; set; } = true;
    public string? PreferredOutboundInterface { get; set; }
    public string? ProtocolDisplayOverride { get; set; }
    public TrafficRouter? Router { get; set; }
    public IReadOnlyList<ProxyDialCandidate>? DialCandidates { get; set; }
    public ProxyFailoverState FailoverState { get; } = new();
    public TimeSpan FailoverTimeout { get; set; } = TimeSpan.FromSeconds(5);
    public Action<string, string, string>? OnProxyFailover { get; set; }
    public ProxyProfile? FailoverUdpProxy { get; set; }
    public bool FailoverUdpBypassGlobalTun { get; set; }
    public IReadOnlyDictionary<Guid, RuleTargetSession>? RuleTargets { get; set; }
}

public sealed class LocalProxyBridge : IDisposable
{
    private readonly SharedMemoryService _shm;
    private readonly TcpListener _listenerV4;
    private readonly TcpListener _listenerV6;
    private readonly LocalUdpProxyRelay _udpRelay;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<uint, SessionContext> _sessions = new();
    private long _nextConnId;
    private int _activeConnections;

    public ushort PortV4 { get; }
    public ushort PortV6 { get; }
    public ushort UdpPortV4 => _udpRelay.UdpPortV4;
    public ushort UdpPortV6 => _udpRelay.UdpPortV6;
    public int ActiveConnections => Volatile.Read(ref _activeConnections);

    public event Action<ConnectionRecord>? ConnectionCreated;
    public event Action<ConnectionRecord>? ConnectionUpdated;

    public LocalProxyBridge(SharedMemoryService shm)
    {
        _shm = shm;

        _listenerV4 = new TcpListener(IPAddress.Loopback, 0);
        _listenerV4.Start(256);
        PortV4 = (ushort)((IPEndPoint)_listenerV4.LocalEndpoint).Port;

        ushort v6Port = 0;
        _listenerV6 = new TcpListener(IPAddress.IPv6Loopback, 0);
        try
        {
            _listenerV6.Start(256);
            v6Port = (ushort)((IPEndPoint)_listenerV6.LocalEndpoint).Port;
        }
        catch
        {
            // IPv6 loopback may be disabled on some systems; IPv4 bridge still operates
        }
        PortV6 = v6Port;

        _shm.SetBridgePorts(PortV4, PortV6);

        _udpRelay = new LocalUdpProxyRelay(
            shm,
            sessionId => _sessions.TryGetValue(sessionId, out SessionContext? session) ? session : null,
            () => Interlocked.Increment(ref _nextConnId),
            record => ConnectionCreated?.Invoke(record),
            record => ConnectionUpdated?.Invoke(record),
            () => Interlocked.Increment(ref _activeConnections),
            () => Interlocked.Decrement(ref _activeConnections));

        _ = AcceptLoopAsync(_listenerV4, ipFamily: 4, _cts.Token);
        if (PortV6 != 0)
        {
            _ = AcceptLoopAsync(_listenerV6, ipFamily: 6, _cts.Token);
        }
    }

    public void RegisterSession(SessionContext context)
    {
        _sessions[context.SessionId] = context;
    }

    public void UnregisterSession(uint sessionId)
    {
        _sessions.TryRemove(sessionId, out _);
    }

    public void CloseUdpFlowsForSession(uint sessionId)
    {
        _udpRelay.CloseFlowsForSession(sessionId);
    }

    private async Task AcceptLoopAsync(TcpListener listener, byte ipFamily, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                continue;
            }

            _ = Task.Run(() => HandleClientAsync(client, ipFamily, ct), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient localClient, byte ipFamily, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        ConnectionRecord? record = null;
        TcpClient? upstreamClient = null;
        Stream? upstreamStream = null;

        try
        {
            localClient.NoDelay = true;
            if (localClient.Client.RemoteEndPoint is not IPEndPoint remoteEp)
            {
                return;
            }

            ushort localPort = (ushort)remoteEp.Port;
            NatLookupResult? nat = _shm.LookupNatAndResolveTarget(localPort, ipFamily);
            if (nat is null)
            {
                return;
            }

            _sessions.TryGetValue(nat.SessionId, out SessionContext? session);
            ProxyProfile? proxy = session?.Proxy;
            bool bypassLan = session?.BypassLan ?? true;
            bool isFakeIpDomain = nat.TargetType == NativeTargetAddrType.FakeIp;

            RouteDecision decision = session?.Router is not null
                ? session.Router.Evaluate(
                    nat.TargetHost,
                    nat.TargetIp,
                    isFakeIpDomain,
                    hasProxy: proxy is not null,
                    hasRuleTargetProxy: id => session.RuleTargets is not null && session.RuleTargets.ContainsKey(id))
                : (proxy is null || (bypassLan && nat.TargetIp is not null && IsLanOrLoopback(nat.TargetIp))
                    ? new RouteDecision(RoutingAction.Direct, proxy is null ? "Direct" : "LAN")
                    : new RouteDecision(RoutingAction.Proxy, "Proxy"));

            RuleTargetSession? ruleTarget = decision.Action == RoutingAction.Proxy &&
                                            decision.TargetProxyId is Guid rpid &&
                                            session?.RuleTargets is not null &&
                                            session.RuleTargets.TryGetValue(rpid, out RuleTargetSession? rt)
                ? rt
                : null;
            ProxyProfile? effectiveProxy = ruleTarget?.PrimaryProxy ?? proxy;

            bool shouldReject = decision.Action == RoutingAction.Reject;
            bool shouldDirect = decision.Action == RoutingAction.Direct || effectiveProxy is null;
            string processLabel = session is not null && !string.IsNullOrEmpty(session.AppName)
                ? session.AppName
                : ResolveProcessName(nat.Pid);

            string targetDisplay = IPAddress.TryParse(nat.TargetHost, out var parsed) && parsed.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{nat.TargetHost}]:{nat.TargetPort}"
                : $"{nat.TargetHost}:{nat.TargetPort}";

            string proxyLabel = shouldReject
                ? "Reject"
                : shouldDirect
                    ? decision.FormatTcpLabel()
                    : ruleTarget is not null
                        ? $"{effectiveProxy!.Name} (Rule)"
                        : effectiveProxy!.Name;
            string protocolLabel = shouldReject
                ? "Reject"
                : shouldDirect
                    ? decision.FormatTcpLabel()
                    : ruleTarget is not null
                        ? (ruleTarget.ProtocolDisplayOverride ?? effectiveProxy!.ProtocolDisplay)
                        : (session?.ProtocolDisplayOverride ?? effectiveProxy!.ProtocolDisplay);

            record = new ConnectionRecord
            {
                Id = Interlocked.Increment(ref _nextConnId),
                BridgePid = _shm.BridgeId,
                StartTime = DateTime.Now,
                ProcessName = processLabel,
                Pid = nat.Pid,
                TargetDisplay = targetDisplay,
                FakeIp = nat.FakeIpString ?? string.Empty,
                ProxyName = proxyLabel,
                Protocol = protocolLabel,
                Status = shouldReject ? "Rejected" : "Connecting",
                ErrorMessage = shouldReject ? "Blocked by routing rule" : string.Empty
            };
            if (shouldReject)
            {
                record.UpdateState("Rejected", error: "Blocked by routing rule");
                ConnectionCreated?.Invoke(record);
                return;
            }

            ConnectionCreated?.Invoke(record);

            var sw = Stopwatch.StartNew();
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            IReadOnlyList<ProxyDialCandidate>? activeCandidates = ruleTarget is not null
                ? ruleTarget.DialCandidates
                : session?.DialCandidates;
            ProxyFailoverState activeFailoverState = ruleTarget?.FailoverState ?? session?.FailoverState ?? new ProxyFailoverState();
            TimeSpan activeFailoverTimeout = ruleTarget?.FailoverTimeout ?? session?.FailoverTimeout ?? TimeSpan.FromSeconds(5);
            int candidateCount = activeCandidates?.Count ?? 1;
            int failoverSec = Math.Max(1, (int)Math.Ceiling(activeFailoverTimeout.TotalSeconds));
            int budgetSec = Math.Clamp(candidateCount * failoverSec + 10, 15, 90);
            connectCts.CancelAfter(TimeSpan.FromSeconds(budgetSec));

            bool bypassGlobalTun = ruleTarget?.BypassGlobalTun ?? session?.BypassGlobalTun ?? true;
            bool directBypassGlobalTun = session?.DirectBypassGlobalTun ?? session?.BypassGlobalTun ?? true;
            string? preferredOutbound = session?.PreferredOutboundInterface;

            if (shouldDirect)
            {
                upstreamClient = await OutboundSocketConnector.ConnectAsync(
                    nat.TargetHost,
                    nat.TargetPort,
                    isFakeIpDomain ? null : nat.TargetIp,
                    directBypassGlobalTun,
                    preferredOutbound,
                    connectCts.Token);
                upstreamStream = upstreamClient.GetStream();
            }
            else if (activeCandidates is { Count: > 0 } dialCandidates)
            {
                var (dialClient, dialStream, usedCandidate, failedOver) = await ProxyTunnelConnector.ConnectWithFailoverAsync(
                    dialCandidates,
                    activeFailoverState,
                    activeFailoverTimeout,
                    nat.TargetHost,
                    nat.TargetPort,
                    nat.TargetIp,
                    preferredOutbound,
                    session?.OnProxyFailover,
                    connectCts.Token);
                upstreamClient = dialClient;
                upstreamStream = dialStream;
                string nextProxyName = failedOver
                    ? $"{usedCandidate.DisplayName} (Failover)"
                    : (ruleTarget is not null ? $"{usedCandidate.DisplayName} (Rule)" : usedCandidate.DisplayName);
                string nextProtocol = !string.IsNullOrEmpty(usedCandidate.ProtocolDisplayOverride)
                    ? usedCandidate.ProtocolDisplayOverride
                    : usedCandidate.Hops[^1].ProtocolDisplay;
                record.UpdateRouteDisplay(nextProxyName, nextProtocol);
            }
            else
            {
                upstreamClient = await OutboundSocketConnector.ConnectAsync(
                    effectiveProxy!.Host,
                    effectiveProxy.Port,
                    null,
                    bypassGlobalTun,
                    preferredOutbound,
                    connectCts.Token);
                NetworkStream baseStream = upstreamClient.GetStream();
                if (effectiveProxy.Protocol == ProxyProtocol.Socks5)
                {
                    await Socks5TunnelClient.ConnectAsync(
                        baseStream,
                        effectiveProxy,
                        nat.TargetHost,
                        nat.TargetPort,
                        nat.TargetIp,
                        connectCts.Token);
                    upstreamStream = baseStream;
                }
                else
                {
                    upstreamStream = await HttpConnectTunnelClient.ConnectAsync(
                        baseStream,
                        effectiveProxy,
                        nat.TargetHost,
                        nat.TargetPort,
                        connectCts.Token);
                }
            }

            sw.Stop();
            record.UpdateState("Active", (int)sw.ElapsedMilliseconds);
            ConnectionUpdated?.Invoke(record);

            using NetworkStream localStream = localClient.GetStream();
            Task upTask = RelayAsync(
                localStream,
                upstreamStream,
                localClient.Client,
                upstreamClient.Client,
                bytes => record.AddBytesUp(bytes),
                ct);
            Task downTask = RelayAsync(
                upstreamStream,
                localStream,
                upstreamClient.Client,
                localClient.Client,
                bytes => record.AddBytesDown(bytes),
                ct);

            await Task.WhenAll(upTask, downTask);
            record.UpdateState("Closed");
            ConnectionUpdated?.Invoke(record);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            if (record is not null)
            {
                record.UpdateState("Error", error: "Connection timed out");
                ConnectionUpdated?.Invoke(record);
            }
        }
        catch (OperationCanceledException)
        {
            if (record is not null)
            {
                record.UpdateState("Closed");
                ConnectionUpdated?.Invoke(record);
            }
        }
        catch (Exception ex)
        {
            if (record is not null)
            {
                record.UpdateState("Error", error: ex.Message);
                ConnectionUpdated?.Invoke(record);
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
            upstreamStream?.Dispose();
            upstreamClient?.Dispose();
            localClient.Dispose();
        }
    }

    private static async Task RelayAsync(
        Stream source,
        Stream destination,
        Socket sourceSocket,
        Socket destSocket,
        Action<long> onBytes,
        CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                if (read <= 0)
                {
                    break;
                }
                await destination.WriteAsync(buffer.AsMemory(0, read), ct);
                onBytes(read);
            }

            Stream effectiveDest = destination;
            while (effectiveDest is HttpConnectTunnelClient.PrefixedReadStream prs)
            {
                effectiveDest = prs.InnerStream;
            }
            if (effectiveDest is NetworkStream)
            {
                try { destSocket.Shutdown(SocketShutdown.Send); } catch { }
            }
            else if (effectiveDest is SslStream ssl)
            {
                try { await ssl.ShutdownAsync(); } catch { }
            }
        }
        catch
        {
            try { sourceSocket.Shutdown(SocketShutdown.Both); } catch { }
            try { destSocket.Shutdown(SocketShutdown.Both); } catch { }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static bool IsLanOrLoopback(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        byte[] b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
        {
            // Never bypass Fake-IP (198.18.0.0/15)
            if (b[0] == 198 && (b[1] & 0xFE) == 18) return false;

            if (b[0] == 127 || b[0] == 10 || b[0] == 0) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            if (b[0] >= 224) return true;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
        {
            // Never bypass Fake-IPv6 (fd98:0018::/96)
            if (b[0] == 0xFD && b[1] == 0x98 && b[2] == 0x00 && b[3] == 0x18) return false;

            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal || ip.Equals(IPAddress.IPv6None)) return true;
            if ((b[0] & 0xFE) == 0xFC) return true;
            return false;
        }

        return false;
    }

    internal static string ResolveProcessName(uint pid)
    {
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName + ".exe";
        }
        catch
        {
            return $"PID:{pid}";
        }
    }

    private int _disposedFlag;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        _cts.Cancel();
        try { _listenerV4.Stop(); } catch { }
        try { _listenerV6.Stop(); } catch { }
        _udpRelay.Dispose();
    }
}
