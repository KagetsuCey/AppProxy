using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.Bridge;

internal sealed class BridgeUiTelemetryServer : IDisposable
{
    private sealed class UiSubscriber : IDisposable
    {
        private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
        private readonly NamedPipeServerStream _pipe;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly CancellationTokenSource _disposeCts = new();
        private int _disposed;

        public UiSubscriber(NamedPipeServerStream pipe)
        {
            _pipe = pipe;
        }

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public async Task<bool> TrySendLineAsync(string line, CancellationToken ct, int timeoutMs = 1500)
        {
            if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
            {
                return false;
            }

            bool lockAcquired = false;
            try
            {
                if (!_pipe.IsConnected)
                {
                    Dispose();
                    return false;
                }

                using var lockTimerCts = new CancellationTokenSource(timeoutMs);
                using var linkedLockCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token, lockTimerCts.Token);
                try
                {
                    await _writeLock.WaitAsync(linkedLockCts.Token);
                    lockAcquired = true;
                }
                catch (OperationCanceledException) when (
                    ct.IsCancellationRequested &&
                    !lockTimerCts.IsCancellationRequested &&
                    Volatile.Read(ref _disposed) == 0 &&
                    _pipe.IsConnected)
                {
                    // Caller token (e.g. _telemetryCts) canceled before acquiring lock;
                    // keep healthy pipe alive for shutdown BridgeExited / Alive=false broadcast.
                    return false;
                }

                if (Volatile.Read(ref _disposed) != 0 || !_pipe.IsConnected)
                {
                    Dispose();
                    return false;
                }

                if (ct.IsCancellationRequested)
                {
                    return false;
                }

                byte[] payload = Utf8NoBom.GetBytes(line + "\n");
                using var ioTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
                ioTimeoutCts.CancelAfter(timeoutMs);

                Task writeTask = _pipe.WriteAsync(payload, ioTimeoutCts.Token).AsTask();
                try
                {
                    await writeTask.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs + 250));
                }
                catch
                {
                    _ = writeTask.ContinueWith(
                        static t => _ = t.Exception,
                        CancellationToken.None,
                        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                    throw;
                }
                return true;
            }
            catch
            {
                Dispose();
                return false;
            }
            finally
            {
                if (lockAcquired)
                {
                    _writeLock.Release();
                }
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            // Abort blocked pipe I/O immediately. Deliberately avoid disposing _writeLock or _disposeCts,
            // because .NET SemaphoreSlim.Dispose() while WaitAsync(ct) is pending leaves waiters hung indefinitely.
            try { _disposeCts.Cancel(); } catch { }
            try { _pipe.Dispose(); } catch { }
        }
    }

    private readonly uint _bridgePid;
    private readonly Func<bool, BridgeStatusDto> _buildStatusDto;
    private readonly ConcurrentQueue<BridgeEventDto> _recentEvents = new();
    private readonly ConcurrentDictionary<long, ConnectionRecord> _trackedConnections = new();
    private readonly ConcurrentQueue<long> _trackedConnectionOrder = new();
    private readonly ConcurrentDictionary<long, (string Status, long Up, long Down)> _lastBroadcastConnState = new();
    private readonly ConcurrentDictionary<int, UiSubscriber> _uiSubscribers = new();
    private int _nextSubscriberId;
    private int _disposed;

    public BridgeUiTelemetryServer(uint bridgePid, Func<bool, BridgeStatusDto> buildStatusDto)
    {
        _bridgePid = bridgePid;
        _buildStatusDto = buildStatusDto;
    }

    public bool HasSubscribers => !_uiSubscribers.IsEmpty;

    public void Start(CancellationToken ct)
    {
        StartAcceptLoop(ct);
        _ = TelemetryTickerLoopAsync(ct);
    }

    public void OnConnectionCreated(ConnectionRecord record, CancellationToken ct)
    {
        TrackConnection(record);
        _ = BroadcastConnectionAsync(record, ct);
    }

    public void OnConnectionUpdated(ConnectionRecord record, CancellationToken ct)
    {
        TrackConnection(record);
        _ = BroadcastConnectionAsync(record, ct);
    }

    private void TrackConnection(ConnectionRecord record)
    {
        if (_trackedConnections.TryAdd(record.Id, record))
        {
            _trackedConnectionOrder.Enqueue(record.Id);
        }
        else
        {
            _trackedConnections[record.Id] = record;
        }

        while (_trackedConnections.Count > 1500 && _trackedConnectionOrder.TryDequeue(out long oldest))
        {
            _trackedConnections.TryRemove(oldest, out _);
            _lastBroadcastConnState.TryRemove(oldest, out _);
        }
    }

    public void RecordAndBroadcastEvent(ProcessEventRecord record, CancellationToken ct)
    {
        BridgeEventDto dto = EnqueueEvent(record);
        if (_uiSubscribers.IsEmpty || ct.IsCancellationRequested) return;

        string line = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "event",
            BridgePid = _bridgePid,
            Event = dto
        });
        _ = BroadcastLineAsync(line, ct);
    }

    public Task BroadcastStatusAsync(bool alive, CancellationToken ct = default, int timeoutMs = 1500)
    {
        if (_uiSubscribers.IsEmpty || ct.IsCancellationRequested) return Task.CompletedTask;

        string line = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "status",
            BridgePid = _bridgePid,
            Status = _buildStatusDto(alive)
        });
        return BroadcastLineAsync(line, ct, timeoutMs);
    }

    public async Task BroadcastShutdownAsync(ProcessEventRecord exitedEvent)
    {
        BridgeEventDto exitedDto = EnqueueEvent(exitedEvent);
        if (_uiSubscribers.IsEmpty) return;

        using var shutdownEventCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        string exitEventLine = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "event",
            BridgePid = _bridgePid,
            Event = exitedDto
        });
        await BroadcastLineAsync(exitEventLine, shutdownEventCts.Token, timeoutMs: 250);

        if (!_uiSubscribers.IsEmpty)
        {
            using var shutdownStatusCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await BroadcastStatusAsync(alive: false, shutdownStatusCts.Token, timeoutMs: 250);
        }

        try
        {
            await Task.Delay(100, CancellationToken.None);
        }
        catch
        {
        }
    }

    private BridgeEventDto EnqueueEvent(ProcessEventRecord record)
    {
        var dto = BridgeEventDto.FromRecord(record);
        _recentEvents.Enqueue(dto);
        while (_recentEvents.Count > 500)
        {
            _recentEvents.TryDequeue(out _);
        }
        return dto;
    }

    private async Task TelemetryTickerLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(250, ct);
                if (_uiSubscribers.IsEmpty) continue;

                foreach (var kv in _trackedConnections)
                {
                    var rec = kv.Value;
                    string status = rec.RawStatus;
                    long up = rec.RawBytesUp;
                    long down = rec.RawBytesDown;

                    if (_lastBroadcastConnState.TryGetValue(rec.Id, out var prev) &&
                        prev.Status == status &&
                        prev.Up == up &&
                        prev.Down == down)
                    {
                        continue;
                    }

                    await BroadcastConnectionAsync(rec, ct);
                }

                await BroadcastStatusAsync(alive: true, ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private Task BroadcastConnectionAsync(ConnectionRecord record, CancellationToken ct = default)
    {
        _lastBroadcastConnState[record.Id] = (record.RawStatus, record.RawBytesUp, record.RawBytesDown);
        if (_uiSubscribers.IsEmpty || ct.IsCancellationRequested) return Task.CompletedTask;

        string line = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "conn",
            BridgePid = _bridgePid,
            Connection = BridgeConnectionDto.FromRecord(record)
        });
        return BroadcastLineAsync(line, ct);
    }

    private async Task BroadcastLineAsync(string line, CancellationToken ct = default, int timeoutMs = 1500)
    {
        if (_uiSubscribers.IsEmpty || ct.IsCancellationRequested) return;

        var snapshot = _uiSubscribers.ToArray();
        if (snapshot.Length == 1)
        {
            var (id, sub) = snapshot[0];
            bool ok = await sub.TrySendLineAsync(line, ct, timeoutMs);
            if (!ok && (sub.IsDisposed || !ct.IsCancellationRequested) &&
                _uiSubscribers.TryRemove(id, out var removed))
            {
                removed.Dispose();
            }
            return;
        }

        var tasks = new Task[snapshot.Length];
        for (int i = 0; i < snapshot.Length; i++)
        {
            int id = snapshot[i].Key;
            UiSubscriber sub = snapshot[i].Value;
            tasks[i] = SendToSubscriberAsync(id, sub, line, ct, timeoutMs);
        }
        await Task.WhenAll(tasks);
    }

    private async Task SendToSubscriberAsync(int id, UiSubscriber sub, string line, CancellationToken ct, int timeoutMs)
    {
        bool ok = await sub.TrySendLineAsync(line, ct, timeoutMs);
        if (!ok && (sub.IsDisposed || !ct.IsCancellationRequested) &&
            _uiSubscribers.TryRemove(id, out var removed))
        {
            removed.Dispose();
        }
    }

    private static NamedPipeServerStream CreateUiTelemetryPipeServer(string pipeName)
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? currentUser = identity.User;
            if (currentUser is not null)
            {
                var security = new PipeSecurity();
                security.AddAccessRule(new PipeAccessRule(
                    currentUser,
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));

                return NamedPipeServerStreamAcl.Create(
                    pipeName,
                    PipeDirection.Out,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    security);
            }
        }
        catch
        {
            // Fall back to default pipe security if current WindowsIdentity SID cannot be resolved.
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.Out,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    }

    private void StartAcceptLoop(CancellationToken ct)
    {
        string pipeName = BridgeIpcCodec.GetUiPipeName(_bridgePid);
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    server = CreateUiTelemetryPipeServer(pipeName);

                    await server.WaitForConnectionAsync(ct);
                    var sub = new UiSubscriber(server);
                    server = null;

                    if (Volatile.Read(ref _disposed) != 0)
                    {
                        sub.Dispose();
                        break;
                    }

                    int id = Interlocked.Increment(ref _nextSubscriberId);
                    _uiSubscribers[id] = sub;
                    if (Volatile.Read(ref _disposed) != 0)
                    {
                        if (_uiSubscribers.TryRemove(id, out var rem))
                        {
                            rem.Dispose();
                        }
                        break;
                    }
                    _ = SendInitialSnapshotAsync(id, sub, ct);
                }
                catch (OperationCanceledException)
                {
                    server?.Dispose();
                    break;
                }
                catch
                {
                    server?.Dispose();
                    try
                    {
                        await Task.Delay(100, ct);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
        });
    }

    private async Task SendInitialSnapshotAsync(int subscriberId, UiSubscriber sub, CancellationToken ct)
    {
        try
        {
            string statusLine = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
            {
                Type = "status",
                BridgePid = _bridgePid,
                Status = _buildStatusDto(true)
            });
            if (!await sub.TrySendLineAsync(statusLine, ct))
            {
                if ((sub.IsDisposed || !ct.IsCancellationRequested) && _uiSubscribers.TryRemove(subscriberId, out var rem))
                {
                    rem.Dispose();
                }
                return;
            }

            foreach (var ev in _recentEvents.ToArray())
            {
                if (ct.IsCancellationRequested) break;
                string evLine = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
                {
                    Type = "event",
                    BridgePid = _bridgePid,
                    Event = ev
                });
                if (!await sub.TrySendLineAsync(evLine, ct))
                {
                    if ((sub.IsDisposed || !ct.IsCancellationRequested) && _uiSubscribers.TryRemove(subscriberId, out var rem))
                    {
                        rem.Dispose();
                    }
                    return;
                }
            }

            foreach (var conn in _trackedConnections.Values.OrderBy(c => c.Id))
            {
                if (ct.IsCancellationRequested) break;
                string connLine = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
                {
                    Type = "conn",
                    BridgePid = _bridgePid,
                    Connection = BridgeConnectionDto.FromRecord(conn)
                });
                if (!await sub.TrySendLineAsync(connLine, ct))
                {
                    if ((sub.IsDisposed || !ct.IsCancellationRequested) && _uiSubscribers.TryRemove(subscriberId, out var rem))
                    {
                        rem.Dispose();
                    }
                    return;
                }
            }
        }
        catch
        {
            if ((sub.IsDisposed || !ct.IsCancellationRequested) && _uiSubscribers.TryRemove(subscriberId, out var rem))
            {
                rem.Dispose();
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (var kv in _uiSubscribers)
        {
            if (_uiSubscribers.TryRemove(kv.Key, out var sub))
            {
                sub.Dispose();
            }
        }
    }
}
