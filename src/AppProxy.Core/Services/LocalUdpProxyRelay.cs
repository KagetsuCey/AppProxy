using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed class LocalUdpProxyRelay : IDisposable
{
    private const int DatagramBufferSize = 65536;
    private const int ReceiversPerSocket = 4;
    internal const int MaxActiveFlows = 512;

    private readonly SharedMemoryService _shm;
    private readonly Func<uint, SessionContext?> _sessionLookup;
    private readonly Func<long> _nextConnId;
    private readonly Action<ConnectionRecord> _onCreated;
    private readonly Action<ConnectionRecord> _onUpdated;
    private readonly Action _onFlowOpened;
    private readonly Action _onFlowClosed;
    private readonly TimeSpan _idleTimeout;
    private readonly Socket _socketV4;
    private readonly Socket? _socketV6;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _backgroundLoops;
    private readonly ConcurrentDictionary<(byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId), UdpFlowEntry> _flows = new();
    private readonly Dictionary<(byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId), FlowGate> _flowGates = new();
    private readonly HashSet<Task> _activeReceiveLoops = new();
    private readonly SemaphoreSlim _pendingOpenSlots = new(32, 32);
    private readonly object _flowLock = new();
    private bool _disposed;

    public ushort UdpPortV4 { get; }
    public ushort UdpPortV6 { get; }

    public LocalUdpProxyRelay(
        SharedMemoryService shm,
        Func<uint, SessionContext?> sessionLookup,
        Func<long> nextConnId,
        Action<ConnectionRecord> onCreated,
        Action<ConnectionRecord> onUpdated,
        Action onFlowOpened,
        Action onFlowClosed,
        TimeSpan? idleTimeout = null)
    {
        _shm = shm;
        _sessionLookup = sessionLookup;
        _nextConnId = nextConnId;
        _onCreated = onCreated;
        _onUpdated = onUpdated;
        _onFlowOpened = onFlowOpened;
        _onFlowClosed = onFlowClosed;
        _idleTimeout = idleTimeout ?? TimeSpan.FromSeconds(60);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_idleTimeout, TimeSpan.Zero, nameof(idleTimeout));

        _socketV4 = BindLoopback(IPAddress.Loopback);
        try
        {
            UdpPortV4 = (ushort)((IPEndPoint)_socketV4.LocalEndPoint!).Port;
            try
            {
                _socketV6 = BindLoopback(IPAddress.IPv6Loopback);
                UdpPortV6 = (ushort)((IPEndPoint)_socketV6.LocalEndPoint!).Port;
            }
            catch (SocketException)
            {
                // IPv6 loopback may be disabled.
            }

            _shm.SetBridgeUdpPorts(UdpPortV4, UdpPortV6);
        }
        catch
        {
            _socketV4.Dispose();
            _socketV6?.Dispose();
            _cts.Dispose();
            throw;
        }

        var loops = new List<Task> { ReapIdleFlowsAsync(_cts.Token) };
        for (int i = 0; i < ReceiversPerSocket; i++)
        {
            loops.Add(ReceiveLocalAsync(_socketV4, 4, _cts.Token));
            if (_socketV6 is not null)
            {
                loops.Add(ReceiveLocalAsync(_socketV6, 6, _cts.Token));
            }
        }
        _backgroundLoops = Task.WhenAll(loops);
    }

    private static Socket BindLoopback(IPAddress address)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            Socks5UdpClient.DisableUdpConnectionReset(socket);
            socket.Bind(new IPEndPoint(address, 0));
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task ReceiveLocalAsync(Socket socket, byte ipFamily, CancellationToken ct)
    {
        EndPoint any = new IPEndPoint(ipFamily == 4 ? IPAddress.Any : IPAddress.IPv6Any, 0);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DatagramBufferSize);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    SocketReceiveFromResult received = await socket.ReceiveFromAsync(
                        buffer.AsMemory(0, DatagramBufferSize), SocketFlags.None, any, ct);
                    if (received.RemoteEndPoint is IPEndPoint client)
                    {
                        await ForwardAsync(socket, ipFamily, client, buffer.AsMemory(0, received.ReceivedBytes), ct);
                    }
                }
                catch (Exception) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Debug.WriteLine(ex);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private readonly record struct ResolvedUdpRoute(
        NatLookupResult Nat,
        SessionContext Session,
        RouteDecision Decision,
        bool IsDirect,
        Guid RuleProxyId);

    private bool TryResolveRoute(
        byte ipFamily,
        ushort localPort,
        out ResolvedUdpRoute route)
    {
        route = default;
        NatLookupResult? nat = _shm.LookupNatAndResolveTarget(localPort, ipFamily, NativeNatProtocol.Udp);
        if (nat is null) return false;

        SessionContext? session = _sessionLookup(nat.SessionId);
        if (session is null) return false;

        bool isFakeIp = nat.TargetType == NativeTargetAddrType.FakeIp;
        RouteDecision decision = session.Router is not null
            ? session.Router.Evaluate(
                nat.TargetHost,
                nat.TargetIp,
                isFakeIp,
                hasProxy: session.Proxy is not null,
                hasRuleTargetProxy: id => session.RuleTargets is not null && session.RuleTargets.ContainsKey(id))
            : (session.BypassLan && !isFakeIp && nat.TargetIp is not null && LocalProxyBridge.IsLanOrLoopback(nat.TargetIp)
                ? new RouteDecision(RoutingAction.Direct, "LAN")
                : new RouteDecision(RoutingAction.Proxy, "Proxy"));

        if (decision.Action == RoutingAction.Reject) return false;

        bool isDirect;
        Guid ruleProxyId = Guid.Empty;
        if (decision.Action == RoutingAction.Direct)
        {
            // Preserve legacy behavior: LAN bypass skips the relay unless matched by a custom rule.
            if (decision.Reason == "LAN") return false;
            isDirect = true;
        }
        else if (decision.TargetProxyId is Guid rpid &&
                 session.RuleTargets is not null &&
                 session.RuleTargets.TryGetValue(rpid, out RuleTargetSession? rt))
        {
            if (rt.PrimaryProxy.Protocol != ProxyProtocol.Socks5) return false;
            ruleProxyId = rpid;
            isDirect = false;
        }
        else
        {
            if (session.Proxy is not { Protocol: ProxyProtocol.Socks5 }) return false;
            isDirect = false;
        }

        route = new ResolvedUdpRoute(nat, session, decision, isDirect, ruleProxyId);
        return true;
    }

    private async Task ForwardAsync(
        Socket socket, byte ipFamily, IPEndPoint client, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        ushort localPort = (ushort)client.Port;
        if (!TryResolveRoute(ipFamily, localPort, out ResolvedUdpRoute route))
        {
            return;
        }

        var key = (ipFamily, localPort, route.IsDirect, route.RuleProxyId);
        if (_flows.TryGetValue(key, out UdpFlowEntry? fastEntry) && fastEntry.IsAlive)
        {
            FlowGate gate = RentGate(key);
            if (gate.Semaphore.Wait(0))
            {
                bool needsOpen;
                try
                {
                    needsOpen = await ForwardUnderHeldGateAsync(socket, key, client, route, payload, allowOpen: false, ct);
                }
                finally
                {
                    gate.Semaphore.Release();
                    ReturnGate(key, gate);
                }
                if (!needsOpen) return;
            }
            else
            {
                ReturnGate(key, gate);
            }
        }

        if (!_pendingOpenSlots.Wait(0))
        {
            return;
        }
        byte[] payloadCopy = payload.ToArray();
        TrackReceiveLoop(OpenAndForwardBackgroundAsync(socket, ipFamily, route, client, payloadCopy, ct));
    }

    private async Task OpenAndForwardBackgroundAsync(
        Socket socket, byte ipFamily, ResolvedUdpRoute route, IPEndPoint client, byte[] payload, CancellationToken ct)
    {
        try
        {
            if (ct.IsCancellationRequested) return;
            var key = (ipFamily, (ushort)client.Port, route.IsDirect, route.RuleProxyId);
            await ForwardWithGateAsync(socket, key, client, route, payload, allowOpen: true, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Debug.WriteLine(ex);
        }
        finally
        {
            _pendingOpenSlots.Release();
        }
    }

    private async Task ForwardWithGateAsync(
        Socket socket, (byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, IPEndPoint client,
        ResolvedUdpRoute route, ReadOnlyMemory<byte> payload, bool allowOpen, CancellationToken ct)
    {
        FlowGate gate = RentGate(key);
        try
        {
            await gate.Semaphore.WaitAsync(ct);
            try
            {
                await ForwardUnderHeldGateAsync(socket, key, client, route, payload, allowOpen, ct);
            }
            finally
            {
                gate.Semaphore.Release();
            }
        }
        finally
        {
            ReturnGate(key, gate);
        }
    }

    private async Task<bool> ForwardUnderHeldGateAsync(
        Socket socket, (byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, IPEndPoint client,
        ResolvedUdpRoute route, ReadOnlyMemory<byte> payload, bool allowOpen, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        NatLookupResult nat = route.Nat;
        SessionContext session = route.Session;
        RouteDecision decision = route.Decision;
        bool isFakeIp = nat.TargetType == NativeTargetAddrType.FakeIp;

        if (_flows.TryGetValue(key, out UdpFlowEntry? entry) &&
            (!entry.IsAlive ||
             entry.SessionId != nat.SessionId ||
             !ReferenceEquals(entry.Session, session) ||
             entry.Record.Pid != nat.Pid))
        {
            CloseFlow(key, entry);
            entry = null;
        }

        if (entry is null)
        {
            if (!allowOpen) return true;
            entry = await OpenFlowAsync(key, socket, client, nat, session, decision, ct);
        }
        if (entry is null) return false;

        Interlocked.Exchange(ref entry.LastActivityTicks, Stopwatch.GetTimestamp());
        try
        {
            await entry.Transport.SendAsync(
                nat.TargetHost,
                nat.TargetPort,
                isFakeIp ? null : nat.TargetIp,
                payload,
                ct);
        }
        catch (Exception ex)
        {
            CloseFlow(key, entry, ct.IsCancellationRequested || !entry.IsAlive ? null : ex.Message);
            return false;
        }

        entry.Record.AddBytesUp(payload.Length);
        return false;
    }

    private async Task<UdpFlowEntry?> OpenFlowAsync(
        (byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, Socket socket, IPEndPoint client, NatLookupResult nat,
        SessionContext session, RouteDecision decision, CancellationToken ct)
    {
        RuleTargetSession? ruleTarget = key.RuleProxyId != Guid.Empty &&
                                        session.RuleTargets is not null &&
                                        session.RuleTargets.TryGetValue(key.RuleProxyId, out RuleTargetSession? rt)
            ? rt
            : null;
        string targetDisplay = IPAddress.TryParse(nat.TargetHost, out IPAddress? ip) &&
            ip.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{nat.TargetHost}]:{nat.TargetPort}"
            : $"{nat.TargetHost}:{nat.TargetPort}";
        string proxyName = key.IsDirect
            ? decision.FormatTcpLabel()
            : ruleTarget is not null
                ? $"{ruleTarget.PrimaryProxy.Name} (Rule)"
                : session.Proxy!.Name;
        string protocolLabel = key.IsDirect
            ? decision.FormatUdpLabel()
            : decision.FormatUdpLabel(ruleTarget?.ProtocolDisplayOverride ?? session.ProtocolDisplayOverride);

        var record = new ConnectionRecord
        {
            Id = _nextConnId(),
            BridgePid = _shm.BridgeId,
            StartTime = DateTime.Now,
            ProcessName = string.IsNullOrEmpty(session.AppName)
                ? LocalProxyBridge.ResolveProcessName(nat.Pid)
                : session.AppName,
            Pid = nat.Pid,
            TargetDisplay = targetDisplay,
            FakeIp = nat.FakeIpString ?? string.Empty,
            ProxyName = proxyName,
            Protocol = protocolLabel,
            Status = "Connecting"
        };

        _onFlowOpened();
        IUdpRelayTransport? transport = null;
        UdpFlowEntry entry;
        try
        {
            _onCreated(record);
            var sw = Stopwatch.StartNew();
            TimeSpan activeFailoverTimeout = ruleTarget?.FailoverTimeout ?? session.FailoverTimeout;
            ProxyFailoverState activeFailoverState = ruleTarget?.FailoverState ?? session.FailoverState;
            ProxyProfile? activePrimary = ruleTarget?.PrimaryProxy ?? session.Proxy;
            bool activeBypass = ruleTarget?.BypassGlobalTun ?? session.BypassGlobalTun;
            ProxyProfile? activeBackup = ruleTarget is not null ? ruleTarget.FailoverUdpProxy : session.FailoverUdpProxy;
            bool activeBackupBypass = ruleTarget is not null ? ruleTarget.FailoverUdpBypassGlobalTun : session.FailoverUdpBypassGlobalTun;
            int udpFailoverSec = Math.Max(1, (int)Math.Ceiling(activeFailoverTimeout.TotalSeconds));
            if (key.IsDirect)
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(15));
                bool isLoopbackTarget =
                    (nat.TargetIp is not null && IPAddress.IsLoopback(nat.TargetIp)) ||
                    OutboundSocketConnector.IsLoopbackHostOrIp(nat.TargetHost);
                transport = new DirectUdpTransport(
                    key.IpFamily,
                    session.DirectBypassGlobalTun && !isLoopbackTarget,
                    session.PreferredOutboundInterface);
            }
            else
            {
                bool hasBackup = activeBackup is { Protocol: ProxyProtocol.Socks5 };
                bool primaryInCooldown = hasBackup && activeFailoverState.IsPrimaryInCooldown;

                ProxyProfile firstProxy = primaryInCooldown ? activeBackup! : activePrimary!;
                bool firstBypass = primaryInCooldown ? activeBackupBypass : activeBypass;
                ProxyProfile? secondProxy = hasBackup
                    ? (primaryInCooldown ? activePrimary! : activeBackup!)
                    : null;
                bool secondBypass = primaryInCooldown ? activeBypass : activeBackupBypass;
                int firstTimeoutSec = hasBackup ? Math.Clamp(udpFailoverSec, 1, 60) : 15;

                try
                {
                    using var firstCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    firstCts.CancelAfter(TimeSpan.FromSeconds(firstTimeoutSec));
                    Socks5UdpAssociation association = await Socks5UdpAssociation.CreateAsync(
                        firstProxy, firstBypass, session.PreferredOutboundInterface, firstCts.Token);
                    transport = new Socks5UdpTransport(association);
                    if (!primaryInCooldown)
                    {
                        activeFailoverState.RecordPrimarySuccess();
                    }
                    else
                    {
                        record.UpdateRouteDisplay($"{firstProxy.Name} (Failover)", record.RawProtocol);
                    }
                }
                catch (Exception primaryEx) when (!ct.IsCancellationRequested && secondProxy is not null)
                {
                    if (!primaryInCooldown)
                    {
                        activeFailoverState.RecordPrimaryFailure();
                    }
                    session.OnProxyFailover?.Invoke(firstProxy.Name, secondProxy.Name, primaryEx.Message);
                    using var secondCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    secondCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(udpFailoverSec + 5, 10, 60)));
                    Socks5UdpAssociation backupAssoc = await Socks5UdpAssociation.CreateAsync(
                        secondProxy, secondBypass, session.PreferredOutboundInterface, secondCts.Token);
                    transport = new Socks5UdpTransport(backupAssoc);
                    if (primaryInCooldown)
                    {
                        activeFailoverState.RecordPrimarySuccess();
                        record.UpdateRouteDisplay(secondProxy.Name, record.RawProtocol);
                    }
                    else
                    {
                        record.UpdateRouteDisplay($"{secondProxy.Name} (Failover)", record.RawProtocol);
                    }
                }
            }
            record.UpdateState("Active", (int)sw.ElapsedMilliseconds);
            _onUpdated(record);

            entry = new UdpFlowEntry(transport, client, nat.SessionId, session, record);
            ((byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) Key, UdpFlowEntry Entry)? evicted = null;
            bool sessionBecameStale = false;
            lock (_flowLock)
            {
                if (_disposed) throw new OperationCanceledException(ct);
                if (!ReferenceEquals(_sessionLookup(nat.SessionId), session))
                {
                    sessionBecameStale = true;
                }
                else
                {
                    if (_flows.Count >= MaxActiveFlows && !_flows.ContainsKey(key))
                    {
                        long oldestTicks = long.MaxValue;
                        (byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) oldestKey = default;
                        UdpFlowEntry? oldestEntry = null;
                        foreach (var kv in _flows)
                        {
                            long ticks = Interlocked.Read(ref kv.Value.LastActivityTicks);
                            if (ticks < oldestTicks)
                            {
                                oldestTicks = ticks;
                                oldestKey = kv.Key;
                                oldestEntry = kv.Value;
                            }
                        }
                        if (oldestEntry is not null)
                        {
                            evicted = (oldestKey, oldestEntry);
                        }
                    }
                    _flows[key] = entry;
                }
            }
            if (sessionBecameStale)
            {
                transport.Dispose();
                record.UpdateState("Closed", error: "Session hot-switched");
                try { _onUpdated(record); }
                finally { _onFlowClosed(); }
                return null;
            }
            if (evicted is not null)
            {
                CloseFlow(evicted.Value.Key, evicted.Value.Entry, error: "Flow evicted (limit reached)");
            }
        }
        catch (Exception ex)
        {
            transport?.Dispose();
            record.UpdateState("Error", error: ex.Message);
            try { _onUpdated(record); }
            finally { _onFlowClosed(); }
            return null;
        }

        TrackReceiveLoop(ReceiveLoopAsync(key, entry, socket, ct));
        return entry;
    }

    private void TrackReceiveLoop(Task loopTask)
    {
        lock (_flowLock)
        {
            _activeReceiveLoops.Add(loopTask);
        }
        _ = loopTask.ContinueWith(t =>
        {
            lock (_flowLock)
            {
                _activeReceiveLoops.Remove(t);
            }
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private async Task ReceiveLoopAsync(
        (byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, UdpFlowEntry entry, Socket socket, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DatagramBufferSize);
        string? error = null;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                ReadOnlyMemory<byte> reply = await entry.Transport.ReceivePayloadAsync(buffer.AsMemory(0, DatagramBufferSize), ct);
                if (reply.IsEmpty) continue;

                Interlocked.Exchange(ref entry.LastActivityTicks, Stopwatch.GetTimestamp());
                await socket.SendToAsync(reply, SocketFlags.None, entry.ClientEndPoint, ct);
                entry.Record.AddBytesDown(reply.Length);
            }
        }
        catch (Exception ex)
        {
            if (!ct.IsCancellationRequested && entry.IsAlive) error = ex.Message;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            CloseFlow(key, entry, error);
        }
    }

    private async Task ReapIdleFlowsAsync(CancellationToken ct)
    {
        long intervalTicks = Math.Min(_idleTimeout.Ticks / 2, TimeSpan.FromSeconds(5).Ticks);
        using var timer = new PeriodicTimer(TimeSpan.FromTicks(Math.Max(intervalTicks, TimeSpan.TicksPerMillisecond)));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                foreach (var (key, entry) in _flows)
                {
                    if (Stopwatch.GetElapsedTime(Interlocked.Read(ref entry.LastActivityTicks)) < _idleTimeout) continue;
                    FlowGate gate = RentGate(key);
                    try
                    {
                        if (!gate.Semaphore.Wait(0)) continue;
                        try
                        {
                            if (Stopwatch.GetElapsedTime(Interlocked.Read(ref entry.LastActivityTicks)) >= _idleTimeout)
                            {
                                CloseFlow(key, entry);
                            }
                        }
                        finally
                        {
                            gate.Semaphore.Release();
                        }
                    }
                    finally
                    {
                        ReturnGate(key, gate);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private FlowGate RentGate((byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key)
    {
        lock (_flowLock)
        {
            if (!_flowGates.TryGetValue(key, out FlowGate? gate))
            {
                gate = new FlowGate();
                _flowGates.Add(key, gate);
            }
            gate.Users++;
            return gate;
        }
    }

    private void ReturnGate((byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, FlowGate gate)
    {
        lock (_flowLock)
        {
            if (--gate.Users == 0)
            {
                _flowGates.Remove(key);
                gate.Semaphore.Dispose();
            }
        }
    }

    private void CloseFlow((byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) key, UdpFlowEntry entry, string? error = null)
    {
        lock (_flowLock)
        {
            if (!_flows.TryGetValue(key, out UdpFlowEntry? current) || current != entry) return;
            entry.Transport.Dispose();
            _flows.TryRemove(key, out _);
        }

        try
        {
            if (error is not null)
            {
                entry.Record.UpdateState("Error", error: error);
            }
            else if (entry.Record.RawStatus == "Active")
            {
                entry.Record.UpdateState("Closed");
            }
            _onUpdated(entry.Record);
        }
        finally
        {
            _onFlowClosed();
        }
    }

    public void CloseFlowsForSession(uint sessionId)
    {
        var toClose = new List<((byte IpFamily, ushort LocalPort, bool IsDirect, Guid RuleProxyId) Key, UdpFlowEntry Entry)>();
        foreach (var kv in _flows)
        {
            if (kv.Value.SessionId == sessionId)
            {
                toClose.Add((kv.Key, kv.Value));
            }
        }
        foreach (var (key, entry) in toClose)
        {
            CloseFlow(key, entry);
        }
    }

    public void Dispose()
    {
        lock (_flowLock)
        {
            if (_disposed) return;
            _disposed = true;
        }

        _cts.Cancel();
        try
        {
            foreach (var (key, entry) in _flows)
            {
                CloseFlow(key, entry);
            }
        }
        finally
        {
            _socketV4.Dispose();
            _socketV6?.Dispose();
            _ = DisposeCancellationSourceAsync();
        }
    }

    private async Task DisposeCancellationSourceAsync()
    {
        Task[] receiveLoops;
        lock (_flowLock)
        {
            receiveLoops = _activeReceiveLoops.Count > 0 ? [.. _activeReceiveLoops] : [];
        }

        try
        {
            await _backgroundLoops;
        }
        catch
        {
        }

        if (receiveLoops.Length > 0)
        {
            try
            {
                await Task.WhenAll(receiveLoops);
            }
            catch
            {
            }
        }

        try
        {
            _cts.Dispose();
        }
        catch
        {
        }
    }

    private sealed class FlowGate
    {
        public SemaphoreSlim Semaphore { get; } = new(1, 1);
        public int Users { get; set; }
    }

    private interface IUdpRelayTransport : IDisposable
    {
        bool IsAlive { get; }
        Task SendAsync(string host, int port, IPAddress? preResolvedIp, ReadOnlyMemory<byte> payload, CancellationToken ct);
        Task<ReadOnlyMemory<byte>> ReceivePayloadAsync(Memory<byte> buffer, CancellationToken ct);
    }

    private sealed class Socks5UdpTransport(Socks5UdpAssociation association) : IUdpRelayTransport
    {
        public bool IsAlive => association.IsAlive;

        public Task SendAsync(string host, int port, IPAddress? preResolvedIp, ReadOnlyMemory<byte> payload, CancellationToken ct) =>
            association.SendAsync(host, port, preResolvedIp, payload, ct);

        public async Task<ReadOnlyMemory<byte>> ReceivePayloadAsync(Memory<byte> buffer, CancellationToken ct)
        {
            int length = await association.ReceiveRawAsync(buffer, ct);
            if (Socks5UdpClient.TryDecodeDatagram(buffer.Span[..length], out _, out _, out _, out var payload))
            {
                return buffer.Slice(length - payload.Length, payload.Length);
            }
            return ReadOnlyMemory<byte>.Empty;
        }

        public void Dispose() => association.Dispose();
    }

    private sealed class DirectUdpTransport : IUdpRelayTransport
    {
        private const int MaxDnsCacheEntries = 256;
        private readonly Socket _socket;
        private readonly AddressFamily _family;
        private readonly bool _bypassGlobalTun;
        private readonly string? _preferredInterface;
        private readonly ConcurrentDictionary<string, (IPAddress Address, DateTime ExpiresUtc, long NetworkEpoch)> _dnsCache = new(StringComparer.OrdinalIgnoreCase);
        private readonly EndPoint _anyEndPoint;
        private int _disposed;

        public bool IsAlive => Volatile.Read(ref _disposed) == 0;

        public DirectUdpTransport(byte ipFamily, bool bypassGlobalTun, string? preferredInterface)
        {
            _family = ipFamily == 6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            _bypassGlobalTun = bypassGlobalTun;
            _preferredInterface = preferredInterface;
            _anyEndPoint = new IPEndPoint(_family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);

            _socket = new Socket(_family, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                Socks5UdpClient.DisableUdpConnectionReset(_socket);
                if (_bypassGlobalTun)
                {
                    OutboundInterfaceInfo? outbound = PhysicalNetworkSelector.ResolveBestOutboundInterface(_preferredInterface);
                    if (outbound is not null)
                    {
                        OutboundSocketConnector.ApplyUnicastInterface(_socket, _family, outbound);
                    }
                }
                _socket.Bind(_anyEndPoint);
            }
            catch
            {
                _socket.Dispose();
                throw;
            }
        }

        public async Task SendAsync(string host, int port, IPAddress? preResolvedIp, ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            IPAddress targetIp = preResolvedIp ?? await ResolveTargetAsync(host, ct);
            if (_family == AddressFamily.InterNetwork && targetIp.IsIPv4MappedToIPv6)
            {
                targetIp = targetIp.MapToIPv4();
            }
            if (targetIp.AddressFamily != _family)
            {
                throw new SocketException((int)SocketError.AddressFamilyNotSupported);
            }
            await _socket.SendToAsync(payload, SocketFlags.None, new IPEndPoint(targetIp, port), ct);
        }

        public async Task<ReadOnlyMemory<byte>> ReceivePayloadAsync(Memory<byte> buffer, CancellationToken ct)
        {
            SocketReceiveFromResult received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, _anyEndPoint, ct);
            return received.ReceivedBytes > 0 ? buffer[..received.ReceivedBytes] : ReadOnlyMemory<byte>.Empty;
        }

        private async Task<IPAddress> ResolveTargetAsync(string host, CancellationToken ct)
        {
            if (IPAddress.TryParse(host, out IPAddress? literal))
            {
                if (_family == AddressFamily.InterNetwork && literal.IsIPv4MappedToIPv6)
                {
                    literal = literal.MapToIPv4();
                }
                if (literal.AddressFamily != _family)
                {
                    throw new SocketException((int)SocketError.AddressFamilyNotSupported);
                }
                return literal;
            }

            long currentEpoch = PhysicalNetworkSelector.NetworkEpoch;
            DateTime nowUtc = DateTime.UtcNow;
            if (_dnsCache.TryGetValue(host, out var cached) &&
                cached.ExpiresUtc > nowUtc &&
                cached.NetworkEpoch == currentEpoch)
            {
                return cached.Address;
            }

            OutboundInterfaceInfo? outbound = _bypassGlobalTun && !OutboundSocketConnector.IsLoopbackHostOrIp(host)
                ? PhysicalNetworkSelector.ResolveBestOutboundInterface(_preferredInterface)
                : null;
            IPAddress[] addresses = outbound is not null
                ? await PhysicalDnsResolver.ResolveAsync(host, outbound, ct)
                : await Dns.GetHostAddressesAsync(host, ct);

            IPAddress? chosen = null;
            foreach (IPAddress candidate in addresses)
            {
                IPAddress normalized = _family == AddressFamily.InterNetwork && candidate.IsIPv4MappedToIPv6
                    ? candidate.MapToIPv4()
                    : candidate;
                if (normalized.AddressFamily == _family)
                {
                    chosen = normalized;
                    break;
                }
            }
            if (chosen is null)
            {
                throw new SocketException((int)SocketError.HostNotFound);
            }

            if (_dnsCache.Count >= MaxDnsCacheEntries && !_dnsCache.ContainsKey(host))
            {
                foreach (var kv in _dnsCache)
                {
                    if (kv.Value.ExpiresUtc <= nowUtc || kv.Value.NetworkEpoch != currentEpoch)
                    {
                        _dnsCache.TryRemove(kv.Key, out _);
                    }
                }
                if (_dnsCache.Count >= MaxDnsCacheEntries)
                {
                    _dnsCache.Clear();
                }
            }

            _dnsCache[host] = (chosen, nowUtc.AddMinutes(2), currentEpoch);
            return chosen;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _socket.Dispose();
            }
        }
    }

    private sealed class UdpFlowEntry(
        IUdpRelayTransport transport, IPEndPoint clientEndPoint, uint sessionId, SessionContext session, ConnectionRecord record)
    {
        public IUdpRelayTransport Transport { get; } = transport;
        public bool IsAlive => Transport.IsAlive;
        public IPEndPoint ClientEndPoint { get; } = clientEndPoint;
        public uint SessionId { get; } = sessionId;
        public SessionContext Session { get; } = session;
        public ConnectionRecord Record { get; } = record;
        public long LastActivityTicks = Stopwatch.GetTimestamp();
    }
}
