using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using AppProxy.Core.Interop;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Microsoft.Win32.SafeHandles;

namespace AppProxy.UI.Services;

public sealed class AppLauncherService : IDisposable
{
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);
    private sealed class BridgePipeClient : IDisposable
    {
        private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
        public NamedPipeClientStream Pipe { get; }
        public SemaphoreSlim WriteLock { get; } = new(1, 1);
        public ConcurrentDictionary<string, TaskCompletionSource<UiBridgeCommandResult>> PendingCommands { get; } = new(StringComparer.Ordinal);
        private int _disposed;

        public BridgePipeClient(NamedPipeClientStream pipe) => Pipe = pipe;

        public async Task<UiBridgeCommandResult> SendCommandAsync(UiBridgeCommand command, CancellationToken ct, TimeSpan timeout)
        {
            if (Volatile.Read(ref _disposed) != 0 || !Pipe.IsConnected)
            {
                return new UiBridgeCommandResult
                {
                    CommandId = command.CommandId,
                    Ok = false,
                    Message = AppLocalization.T("后台桥接控制管道未连接。", "Bridge control pipe is not connected.")
                };
            }

            var tcs = new TaskCompletionSource<UiBridgeCommandResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            PendingCommands[command.CommandId] = tcs;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);
            try
            {
                string line = BridgeIpcCodec.SerializeLine(command) + "\n";
                byte[] bytes = Utf8NoBom.GetBytes(line);
                await WriteLock.WaitAsync(timeoutCts.Token);
                try
                {
                    await Pipe.WriteAsync(bytes, timeoutCts.Token);
                    await Pipe.FlushAsync(timeoutCts.Token);
                }
                finally
                {
                    WriteLock.Release();
                }

                return await tcs.Task.WaitAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                Dispose();
                return new UiBridgeCommandResult
                {
                    CommandId = command.CommandId,
                    Ok = false,
                    Message = AppLocalization.T("桥接控制指令超时。", "Bridge control command timed out.")
                };
            }
            catch (Exception ex)
            {
                Dispose();
                return new UiBridgeCommandResult
                {
                    CommandId = command.CommandId,
                    Ok = false,
                    Message = ex.Message
                };
            }
            finally
            {
                PendingCommands.TryRemove(command.CommandId, out _);
            }
        }

        public void CompleteCommand(UiBridgeCommandResult result)
        {
            if (PendingCommands.TryRemove(result.CommandId, out var tcs))
            {
                tcs.TrySetResult(result);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            foreach (var kv in PendingCommands)
            {
                if (PendingCommands.TryRemove(kv.Key, out var tcs))
                {
                    tcs.TrySetResult(new UiBridgeCommandResult
                    {
                        CommandId = kv.Key,
                        Ok = false,
                        Message = AppLocalization.T("桥接连接已断开。", "Bridge connection closed.")
                    });
                }
            }
            try { Pipe.Dispose(); } catch { }
        }
    }

    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<uint, BridgeStatusDto> _activeBridges = new();
    private readonly ConcurrentDictionary<uint, BridgePipeClient> _connectedPipes = new();
    private readonly ConcurrentDictionary<uint, byte> _attachedPipes = new();
    private int _disposed;

    public event Action<ProcessEventRecord>? ProcessEventReceived;
    public event Action<BridgeConnectionDto>? ConnectionUpserted;
    public event Action<BridgeStatusDto>? BridgeStatusUpdated;
    public event Action<uint>? BridgeDisconnected;

    public IReadOnlyCollection<BridgeStatusDto> ActiveBridges => _activeBridges.Values.ToArray();

    public AppLauncherService(bool startBridgeDiscovery = true)
    {
        if (startBridgeDiscovery)
        {
            StartBridgeDiscoveryLoop();
        }
    }

    public async Task<(bool Ok, uint Pid, string Message)> LaunchAppAsync(
        AppProfile app,
        ProxyProfile? proxy,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? xrayCorePath = null,
        BrowserAccountProfile? account = null,
        IEnumerable<RoutingRule>? routingRules = null,
        IEnumerable<ProxyProfile>? allProxies = null,
        IEnumerable<ProxyStrategyGroup>? strategyGroups = null)
    {
        if (string.IsNullOrWhiteSpace(app.ExePath) || !File.Exists(app.ExePath))
        {
            return (false, 0, $"Executable not found: {app.ExePath}");
        }

        if (account is null && app.RequiresBrowserAccount)
        {
            string appName = string.IsNullOrWhiteSpace(app.Name) ? Path.GetFileName(app.ExePath) : app.Name;
            return (false, 0, AppLocalization.T(
                $"浏览器应用「{appName}」不支持直接启动，请先添加并选择独立浏览器账户后启动。",
                $"Browser app \"{appName}\" cannot be launched directly. Add and select an isolated browser account first."));
        }

        string baseDir = AppPaths.ResolveBaseDirectory();
        BridgeLaunchRequest request = BridgeLaunchRequest.FromAppProfile(
            app,
            account,
            proxy,
            bypassGlobalTun,
            preferredOutboundInterface,
            xrayCorePath,
            baseDir,
            routingRules,
            allProxies,
            strategyGroups);

        string? profileDirScope = request.ResolveInstanceProfileScope(baseDir);
        string? excludeProfileSubtree = request.ResolveExcludedProfileSubtree(baseDir);
        var limitCheck = ProcessInstanceCounter.CheckCanLaunch(
            request.ExePath,
            request.MaxInstances,
            request.AppName,
            profileDirScope,
            excludeProfileSubtree);
        if (!limitCheck.Allowed)
        {
            return (false, 0, limitCheck.BlockReason!);
        }

        string bridgeExePath = AppPaths.GetBridgeExePath(baseDir);
        if (!File.Exists(bridgeExePath))
        {
            return (false, 0, $"Background bridge executable missing at {bridgeExePath}. Please build AppProxy.Bridge.");
        }

        string requestJson = BridgeIpcCodec.SerializeLine(request);
        uint spawnedBridgePid;
        string handshakeLine;
        try
        {
            (spawnedBridgePid, handshakeLine) = await DetachedProcessLauncher.StartDetachedAndReadFirstLineAsync(
                bridgeExePath,
                "--launch-stdin",
                baseDir,
                TimeSpan.FromSeconds(12),
                stdinPayload: requestJson);
        }
        catch (Exception ex)
        {
            return (false, 0, $"Failed to start background bridge process: {ex.Message}");
        }

        BridgeHandshakeResponse? handshake = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(handshakeLine))
            {
                handshake = BridgeIpcCodec.DeserializeLine<BridgeHandshakeResponse>(handshakeLine.Trim());
            }
        }
        catch
        {
        }

        uint effectiveBridgePid = handshake?.BridgePid is > 0 ? handshake.BridgePid : spawnedBridgePid;
        if (handshake is null || !handshake.Ok)
        {
            string errMsg = handshake?.Error ?? (string.IsNullOrWhiteSpace(handshakeLine)
                ? "Background bridge exited without handshake response."
                : handshakeLine.Trim());
            return (false, 0, errMsg);
        }

        var initialStatus = new BridgeStatusDto
        {
            BridgePid = effectiveBridgePid,
            AppName = request.AppName,
            TargetPid = handshake.TargetPid,
            PortV4 = handshake.PortV4,
            PortV6 = handshake.PortV6,
            ActiveConnections = 0,
            Alive = true,
            AccountId = request.AccountId,
            AccountName = request.AccountName,
            CurrentProxyId = proxy?.Id,
            CurrentProxyName = proxy is not null ? proxy.Name : "Direct"
        };
        _activeBridges[effectiveBridgePid] = initialStatus;
        BridgeStatusUpdated?.Invoke(initialStatus);

        EnsureAttachedToBridgePipe(effectiveBridgePid);

        string statusOut = !string.IsNullOrWhiteSpace(handshake.Warning)
            ? $"Launched PID {handshake.TargetPid} ({handshake.Arch}) via Bridge #{effectiveBridgePid} - {handshake.Warning}"
            : $"Launched PID {handshake.TargetPid} ({handshake.Arch}) via Bridge #{effectiveBridgePid}";
        return (true, handshake.TargetPid, statusOut);
    }

    private void StartBridgeDiscoveryLoop()
    {
        CancellationToken ct = _cts.Token;
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    DiscoverRunningBridges();
                    await Task.Delay(2000, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                }
            }
        });
    }

    private void DiscoverRunningBridges()
    {
        var livePids = new HashSet<uint>();
        try
        {
            foreach (var proc in Process.GetProcessesByName("AppProxy.Bridge"))
            {
                using (proc)
                {
                    try
                    {
                        if (!proc.HasExited)
                        {
                            uint pid = (uint)proc.Id;
                            livePids.Add(pid);
                            EnsureAttachedToBridgePipe(pid);
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }

        foreach (uint trackedPid in _activeBridges.Keys)
        {
            if (!livePids.Contains(trackedPid) && _activeBridges.TryRemove(trackedPid, out _))
            {
                BridgeDisconnected?.Invoke(trackedPid);
            }
        }
    }

    private void EnsureAttachedToBridgePipe(uint bridgePid)
    {
        if (bridgePid == 0 || Volatile.Read(ref _disposed) != 0 || !_attachedPipes.TryAdd(bridgePid, 1))
        {
            return;
        }

        CancellationToken ct;
        try { ct = _cts.Token; }
        catch (ObjectDisposedException)
        {
            _attachedPipes.TryRemove(bridgePid, out _);
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await ConnectAndReadBridgePipeAsync(bridgePid, ct);
            }
            finally
            {
                _attachedPipes.TryRemove(bridgePid, out _);
                if (!IsProcessAlive(bridgePid) && _activeBridges.TryRemove(bridgePid, out _))
                {
                    BridgeDisconnected?.Invoke(bridgePid);
                }
            }
        });
    }

    public async Task<(bool Ok, string Message)> SwitchBridgeProxyAsync(
        uint bridgePid,
        ProxyProfile? newProxy,
        IEnumerable<ProxyProfile>? allProxies,
        string? xrayCorePath,
        CancellationToken ct = default,
        IReadOnlyList<ProxyProfile>? overrideCandidates = null,
        Guid? overrideProxyId = null)
    {
        if (!_connectedPipes.TryGetValue(bridgePid, out BridgePipeClient? pipeClient))
        {
            return (false, AppLocalization.T($"桥接 #{bridgePid} 当前未建立控制连接。", $"Bridge #{bridgePid} control pipe is not connected."));
        }

        IReadOnlyDictionary<Guid, ProxyProfile>? lookup = allProxies is not null
            ? ProxyChainResolver.BuildLookup(allProxies)
            : null;
        BridgeProxyConfig? proxyDto = overrideCandidates is { Count: > 0 }
            ? BridgeProxyConfig.FromCandidates(overrideCandidates, lookup)
            : (newProxy is not null ? BridgeProxyConfig.FromProfile(newProxy, lookup) : null);
        var cmd = new UiBridgeCommand
        {
            CommandId = Guid.NewGuid().ToString("N"),
            Type = "switch_proxy",
            ProxyId = overrideProxyId ?? newProxy?.Id,
            Proxy = proxyDto,
            XrayCorePath = string.IsNullOrWhiteSpace(xrayCorePath) ? null : xrayCorePath.Trim()
        };

        UiBridgeCommandResult res = await pipeClient.SendCommandAsync(cmd, ct, TimeSpan.FromSeconds(15));
        if (res.Ok && _activeBridges.TryGetValue(bridgePid, out BridgeStatusDto? existing))
        {
            var updated = new BridgeStatusDto
            {
                BridgePid = existing.BridgePid,
                AppName = existing.AppName,
                TargetPid = existing.TargetPid,
                PortV4 = existing.PortV4,
                PortV6 = existing.PortV6,
                ActiveConnections = existing.ActiveConnections,
                Alive = existing.Alive,
                AccountId = existing.AccountId,
                AccountName = existing.AccountName,
                CurrentProxyId = res.ProxyId,
                CurrentProxyName = res.ProxyName ?? (newProxy?.Name ?? "Direct")
            };
            _activeBridges[bridgePid] = updated;
            BridgeStatusUpdated?.Invoke(updated);
        }
        return (res.Ok, res.Message ?? (res.Ok ? "OK" : "Failed"));
    }

    public async Task<(bool Ok, string Message)> TerminateBridgeAsync(uint bridgePid, CancellationToken ct = default)
    {
        if (!_connectedPipes.TryGetValue(bridgePid, out BridgePipeClient? pipeClient))
        {
            return (false, AppLocalization.T($"桥接 #{bridgePid} 当前未建立控制连接。", $"Bridge #{bridgePid} control pipe is not connected."));
        }

        var cmd = new UiBridgeCommand
        {
            CommandId = Guid.NewGuid().ToString("N"),
            Type = "terminate"
        };
        UiBridgeCommandResult res = await pipeClient.SendCommandAsync(cmd, ct, TimeSpan.FromSeconds(5));
        return (res.Ok, res.Message ?? (res.Ok ? "OK" : "Failed"));
    }

    private async Task ConnectAndReadBridgePipeAsync(uint bridgePid, CancellationToken ct)
    {
        string pipeName = BridgeIpcCodec.GetUiPipeName(bridgePid);
        var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

        try
        {
            await client.ConnectAsync(2000, ct);
            if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint serverPid) || serverPid != bridgePid)
            {
                client.Dispose();
                return;
            }
        }
        catch
        {
            client.Dispose();
            return;
        }

        using var pipeClient = new BridgePipeClient(client);
        _connectedPipes[bridgePid] = pipeClient;
        try
        {
            const int MaxUiPipeLineBytes = 256 * 1024;
            using var lineBuffer = new MemoryStream(1024);
            byte[] chunk = new byte[4096];
            int chunkOffset = 0;
            int chunkLen = 0;
            while (!ct.IsCancellationRequested && client.IsConnected)
            {
                string? line;
                try
                {
                    (line, chunkOffset, chunkLen) = await ReadBoundedUiLineAsync(
                        client, lineBuffer, chunk, chunkOffset, chunkLen, MaxUiPipeLineBytes, ct);
                }
                catch
                {
                    break;
                }

                if (line is null) break;
                if (lineBuffer.Capacity > 16 * 1024)
                {
                    lineBuffer.SetLength(0);
                    lineBuffer.Capacity = 4096;
                }
                if (string.IsNullOrWhiteSpace(line)) continue;

                try
                {
                    var env = BridgeIpcCodec.DeserializeLine<UiBridgeEnvelope>(line);
                    if (env is null) continue;

                    switch (env.Type)
                    {
                        case "status" when env.Status is not null:
                            if (env.Status.Alive)
                            {
                                _activeBridges[env.Status.BridgePid] = env.Status;
                                BridgeStatusUpdated?.Invoke(env.Status);
                            }
                            else if (_activeBridges.TryRemove(env.Status.BridgePid, out _))
                            {
                                BridgeDisconnected?.Invoke(env.Status.BridgePid);
                            }
                            break;

                        case "event" when env.Event is not null:
                            ProcessEventReceived?.Invoke(env.Event.ToRecord());
                            break;

                        case "conn" when env.Connection is not null:
                            ConnectionUpserted?.Invoke(env.Connection);
                            break;

                        case "commandResult" when env.CommandResult is not null:
                            pipeClient.CompleteCommand(env.CommandResult);
                            break;
                    }
                }
                catch
                {
                }
            }
        }
        finally
        {
            _connectedPipes.TryRemove(bridgePid, out _);
        }
    }

    internal static async Task<(string? Line, int Offset, int Length)> ReadBoundedUiLineAsync(
        Stream stream,
        MemoryStream lineBuffer,
        byte[] chunk,
        int chunkOffset,
        int chunkLen,
        int maxLineBytes,
        CancellationToken ct)
    {
        lineBuffer.SetLength(0);
        while (true)
        {
            if (chunkOffset >= chunkLen)
            {
                chunkOffset = 0;
                chunkLen = await stream.ReadAsync(chunk, ct);
                if (chunkLen <= 0)
                {
                    if (lineBuffer.Length == 0)
                    {
                        return (null, 0, 0);
                    }
                    return (Encoding.UTF8.GetString(lineBuffer.GetBuffer(), 0, (int)lineBuffer.Length).TrimEnd('\r'), 0, 0);
                }
            }

            int newlineIdx = Array.IndexOf(chunk, (byte)'\n', chunkOffset, chunkLen - chunkOffset);
            if (newlineIdx >= 0)
            {
                int segmentLen = newlineIdx - chunkOffset;
                if (lineBuffer.Length + segmentLen > maxLineBytes)
                {
                    throw new InvalidDataException($"UI bridge pipe line exceeded {maxLineBytes} bytes.");
                }
                if (segmentLen > 0)
                {
                    lineBuffer.Write(chunk, chunkOffset, segmentLen);
                }
                string result = Encoding.UTF8.GetString(lineBuffer.GetBuffer(), 0, (int)lineBuffer.Length).TrimEnd('\r');
                return (result, newlineIdx + 1, chunkLen);
            }

            int remaining = chunkLen - chunkOffset;
            if (lineBuffer.Length + remaining > maxLineBytes)
            {
                throw new InvalidDataException($"UI bridge pipe line exceeded {maxLineBytes} bytes.");
            }
            lineBuffer.Write(chunk, chunkOffset, remaining);
            chunkOffset = chunkLen;
        }
    }

    private static bool IsProcessAlive(uint pid)
    {
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        // Only detach UI pipe subscriptions; never terminate running AppProxy.Bridge.exe processes.
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
    }
}
