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
    private readonly ConcurrentDictionary<(byte IpFamily, ushort LocalPort), UdpFlowEntry> _flows = new();
    private readonly Dictionary<(byte IpFamily, ushort LocalPort), FlowGate> _flowGates = new();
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

    private async Task ForwardAsync(
        Socket socket, byte ipFamily, IPEndPoint client, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        ushort localPort = (ushort)client.Port;
        var key = (ipFamily, localPort);
        if (_flows.TryGetValue(key, out UdpFlowEntry? fastEntry) && fastEntry.Association.IsAlive)
        {
            FlowGate gate = RentGate(key);
            if (gate.Semaphore.Wait(0))
            {
                bool needsOpen;
                try
                {
                    needsOpen = await ForwardUnderHeldGateAsync(socket, key, client, payload, allowOpen: false, ct);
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
        TrackReceiveLoop(OpenAndForwardBackgroundAsync(socket, ipFamily, client, payloadCopy, ct));
    }

    private async Task OpenAndForwardBackgroundAsync(
        Socket socket, byte ipFamily, IPEndPoint client, byte[] payload, CancellationToken ct)
    {
        try
        {
            if (ct.IsCancellationRequested) return;
            var key = (ipFamily, (ushort)client.Port);
            await ForwardWithGateAsync(socket, key, client, payload, allowOpen: true, ct);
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
        Socket socket, (byte IpFamily, ushort LocalPort) key, IPEndPoint client,
        ReadOnlyMemory<byte> payload, bool allowOpen, CancellationToken ct)
    {
        FlowGate gate = RentGate(key);
        try
        {
            await gate.Semaphore.WaitAsync(ct);
            try
            {
                await ForwardUnderHeldGateAsync(socket, key, client, payload, allowOpen, ct);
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
        Socket socket, (byte IpFamily, ushort LocalPort) key, IPEndPoint client,
        ReadOnlyMemory<byte> payload, bool allowOpen, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        NatLookupResult? nat = _shm.LookupNatAndResolveTarget(key.LocalPort, key.IpFamily, NativeNatProtocol.Udp);
        if (nat is null) return false;

        SessionContext? session = _sessionLookup(nat.SessionId);
        if (session?.Proxy is not { Protocol: ProxyProtocol.Socks5 } proxy) return false;
        if (session.BypassLan && nat.TargetType != NativeTargetAddrType.FakeIp &&
            nat.TargetIp is not null && LocalProxyBridge.IsLanOrLoopback(nat.TargetIp))
        {
            return false;
        }

        if (_flows.TryGetValue(key, out UdpFlowEntry? entry) &&
            (!entry.Association.IsAlive || entry.SessionId != nat.SessionId || entry.Record.Pid != nat.Pid))
        {
            CloseFlow(key, entry);
            entry = null;
        }

        if (entry is null)
        {
            if (!allowOpen) return true;
            entry = await OpenFlowAsync(key, socket, client, nat, session, proxy, ct);
        }
        if (entry is null) return false;

        Interlocked.Exchange(ref entry.LastActivityTicks, Stopwatch.GetTimestamp());
        try
        {
            await entry.Association.SendAsync(nat.TargetHost, nat.TargetPort, nat.TargetIp, payload, ct);
        }
        catch (Exception ex)
        {
            CloseFlow(key, entry, ct.IsCancellationRequested || !entry.Association.IsAlive ? null : ex.Message);
            return false;
        }

        entry.Record.AddBytesUp(payload.Length);
        return false;
    }

    private async Task<UdpFlowEntry?> OpenFlowAsync(
        (byte IpFamily, ushort LocalPort) key, Socket socket, IPEndPoint client, NatLookupResult nat,
        SessionContext session, ProxyProfile proxy, CancellationToken ct)
    {
        string targetDisplay = IPAddress.TryParse(nat.TargetHost, out IPAddress? ip) &&
            ip.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{nat.TargetHost}]:{nat.TargetPort}"
            : $"{nat.TargetHost}:{nat.TargetPort}";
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
            ProxyName = proxy.Name,
            Protocol = string.IsNullOrWhiteSpace(session.ProtocolDisplayOverride)
                ? "SOCKS5/UDP"
                : $"{session.ProtocolDisplayOverride}/UDP",
            Status = "Connecting"
        };

        _onFlowOpened();
        Socks5UdpAssociation? association = null;
        UdpFlowEntry entry;
        try
        {
            _onCreated(record);
            var sw = Stopwatch.StartNew();
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(15));
            association = await Socks5UdpAssociation.CreateAsync(
                proxy, session.BypassGlobalTun, session.PreferredOutboundInterface, connectCts.Token);
            record.UpdateState("Active", (int)sw.ElapsedMilliseconds);
            _onUpdated(record);

            entry = new UdpFlowEntry(association, client, nat.SessionId, record);
            ((byte IpFamily, ushort LocalPort) Key, UdpFlowEntry Entry)? evicted = null;
            lock (_flowLock)
            {
                if (_disposed) throw new OperationCanceledException(ct);
                if (_flows.Count >= MaxActiveFlows && !_flows.ContainsKey(key))
                {
                    long oldestTicks = long.MaxValue;
                    (byte IpFamily, ushort LocalPort) oldestKey = default;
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
            if (evicted is not null)
            {
                CloseFlow(evicted.Value.Key, evicted.Value.Entry, error: "Flow evicted (limit reached)");
            }
        }
        catch (Exception ex)
        {
            association?.Dispose();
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
        (byte IpFamily, ushort LocalPort) key, UdpFlowEntry entry, Socket socket, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DatagramBufferSize);
        string? error = null;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int length = await entry.Association.ReceiveRawAsync(buffer.AsMemory(0, DatagramBufferSize), ct);
                if (!TryGetReplyPayload(buffer, length, out ReadOnlyMemory<byte> reply)) continue;

                Interlocked.Exchange(ref entry.LastActivityTicks, Stopwatch.GetTimestamp());
                await socket.SendToAsync(reply, SocketFlags.None, entry.ClientEndPoint, ct);
                entry.Record.AddBytesDown(reply.Length);
            }
        }
        catch (Exception ex)
        {
            if (!ct.IsCancellationRequested && entry.Association.IsAlive) error = ex.Message;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            CloseFlow(key, entry, error);
        }
    }

    private static bool TryGetReplyPayload(byte[] buffer, int length, out ReadOnlyMemory<byte> reply)
    {
        if (Socks5UdpClient.TryDecodeDatagram(buffer.AsSpan(0, length), out _, out _, out _, out var payload))
        {
            reply = buffer.AsMemory(length - payload.Length, payload.Length);
            return true;
        }

        reply = default;
        return false;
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

    private FlowGate RentGate((byte IpFamily, ushort LocalPort) key)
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

    private void ReturnGate((byte IpFamily, ushort LocalPort) key, FlowGate gate)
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

    private void CloseFlow((byte IpFamily, ushort LocalPort) key, UdpFlowEntry entry, string? error = null)
    {
        lock (_flowLock)
        {
            if (!_flows.TryGetValue(key, out UdpFlowEntry? current) || current != entry) return;
            entry.Association.Dispose();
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

    private sealed class UdpFlowEntry(
        Socks5UdpAssociation association, IPEndPoint clientEndPoint, uint sessionId, ConnectionRecord record)
    {
        public Socks5UdpAssociation Association { get; } = association;
        public IPEndPoint ClientEndPoint { get; } = clientEndPoint;
        public uint SessionId { get; } = sessionId;
        public ConnectionRecord Record { get; } = record;
        public long LastActivityTicks = Stopwatch.GetTimestamp();
    }
}
