using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Interop;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.Bridge;

internal sealed class BridgeDaemonHost : IDisposable
{
    private sealed class InjectorOutput
    {
        [JsonPropertyName("ok")]
        public bool Ok { get; set; }

        [JsonPropertyName("pid")]
        public uint Pid { get; set; }

        [JsonPropertyName("arch")]
        public string? Arch { get; set; }

        [JsonPropertyName("error")]
        public string? Error { get; set; }
    }

    private sealed class PipeLogPayload
    {
        [JsonPropertyName("ts")]
        public long Ts { get; set; }

        [JsonPropertyName("sessionId")]
        public uint SessionId { get; set; }

        [JsonPropertyName("pid")]
        public uint Pid { get; set; }

        [JsonPropertyName("parentPid")]
        public uint ParentPid { get; set; }

        [JsonPropertyName("arch")]
        public string? Arch { get; set; }

        [JsonPropertyName("process")]
        public string? Process { get; set; }

        [JsonPropertyName("event")]
        public string? Event { get; set; }

        [JsonPropertyName("message")]
        public string? Message { get; set; }
    }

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

                await _pipe.WriteAsync(payload, ioTimeoutCts.Token)
                    .AsTask()
                    .WaitAsync(TimeSpan.FromMilliseconds(timeoutMs + 250));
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

    private readonly BridgeLaunchRequest _request;
    private readonly uint _bridgePid;
    private readonly SharedMemoryService _shm;
    private readonly LocalProxyBridge _bridge;
    private readonly JobObjectTracker _jobTracker;
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationTokenSource _telemetryCts;

    private readonly ConcurrentQueue<BridgeEventDto> _recentEvents = new();
    private readonly ConcurrentDictionary<long, ConnectionRecord> _trackedConnections = new();
    private readonly ConcurrentDictionary<long, (string Status, long Up, long Down)> _lastBroadcastConnState = new();
    private readonly ConcurrentDictionary<int, UiSubscriber> _uiSubscribers = new();
    private int _nextSubscriberId;
    private uint _targetPid;
    private string _appDisplayName = string.Empty;
    private string _lastOutboundLabel = string.Empty;
    private bool _effectiveBypassTun;
    private XraySidecarSession? _xraySidecar;
    private bool _disposed;

    public BridgeDaemonHost(BridgeLaunchRequest request)
    {
        _request = request;
        _bridgePid = (uint)Environment.ProcessId;
        _telemetryCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        _shm = new SharedMemoryService(_bridgePid);
        _bridge = new LocalProxyBridge(_shm);
        _jobTracker = new JobObjectTracker();

        _bridge.ConnectionCreated += OnBridgeConnectionCreated;
        _bridge.ConnectionUpdated += OnBridgeConnectionUpdated;
        PhysicalNetworkSelector.NetworkChanged += OnPhysicalNetworkChanged;
    }

    public async Task<int> RunAsync(Action<BridgeHandshakeResponse> sendHandshake)
    {
        if (!File.Exists(_request.ExePath))
        {
            sendHandshake(new BridgeHandshakeResponse
            {
                Ok = false,
                BridgePid = _bridgePid,
                Error = $"Executable not found: {_request.ExePath}"
            });
            return 1;
        }

        if (AppProfile.IsSupportedBrowserExe(_request.ExePath) &&
            !_request.AccountId.HasValue &&
            string.IsNullOrWhiteSpace(_request.ProfileDirOverride))
        {
            sendHandshake(new BridgeHandshakeResponse
            {
                Ok = false,
                BridgePid = _bridgePid,
                Error = $"浏览器应用「{Path.GetFileName(_request.ExePath)}」不支持直接启动，请通过独立浏览器账户启动。"
            });
            return 1;
        }

        _appDisplayName = string.IsNullOrWhiteSpace(_request.AppName)
            ? Path.GetFileName(_request.ExePath)
            : _request.AppName;

        string baseDir = AppPaths.ResolveBaseDirectory();
        string? effectiveProfileDir = _request.ResolveEffectiveProfileDirectory(baseDir);
        string? profileDirScope = _request.ResolveInstanceProfileScope(baseDir);
        string? excludeProfileSubtree = _request.ResolveExcludedProfileSubtree(baseDir);

        var preCheck = ProcessInstanceCounter.CheckCanLaunch(
            _request.ExePath,
            _request.MaxInstances,
            _appDisplayName,
            profileDirScope,
            excludeProfileSubtree);
        if (!preCheck.Allowed)
        {
            sendHandshake(new BridgeHandshakeResponse
            {
                Ok = false,
                BridgePid = _bridgePid,
                Error = preCheck.BlockReason
            });
            return 1;
        }

        string nativeDir = AppPaths.GetNativeDirectory();
        string detectedArch = PeArchitectureDetector.DetectArchitecture(_request.ExePath);
        string injectorName = detectedArch == "x86" ? "AppProxy.Injector.x86.exe" : "AppProxy.Injector.x64.exe";
        string injectorPath = Path.Combine(nativeDir, injectorName);

        if (!File.Exists(injectorPath))
        {
            string fallback = Path.Combine(nativeDir, "AppProxy.Injector.x64.exe");
            if (File.Exists(fallback))
            {
                injectorPath = fallback;
            }
            else
            {
                sendHandshake(new BridgeHandshakeResponse
                {
                    Ok = false,
                    BridgePid = _bridgePid,
                    Error = $"Native injector missing at {injectorPath}. Please build native x86/x64 projects."
                });
                return 1;
            }
        }

        const uint sessionId = 1;
        ProxyProfile? proxyProfile = _request.Proxy?.ToProfile();
        _effectiveBypassTun = _request.BypassGlobalTun && _request.IgnoreSystemProxy;
        bool activeTunDetected = PhysicalNetworkSelector.HasActiveTunAdapter();
        bool bypassDirectThroughBridge = proxyProfile is null && _effectiveBypassTun && activeTunDetected;

        NativeSessionFlags flags = NativeSessionFlags.None;
        if (proxyProfile is null && !bypassDirectThroughBridge) flags |= NativeSessionFlags.DirectMode;
        if (_request.RemoteDns) flags |= NativeSessionFlags.RemoteDns;
        if (_request.BypassLan) flags |= NativeSessionFlags.BypassLan;
        if (_request.InjectChildren) flags |= NativeSessionFlags.InjectChildren;
        if (_request.IgnoreSystemProxy) flags |= NativeSessionFlags.IgnoreSystemProxy;

        _shm.RegisterSession(sessionId, flags);

        StartNativeLogPipeServer();
        StartUiTelemetryPipeServer();
        _ = TelemetryTickerLoopAsync(_telemetryCts.Token);

        ProxyProfile? sessionTransportProxy = proxyProfile;
        bool sessionBypassTun = _effectiveBypassTun;
        string? protocolDisplayOverride = null;

        if (proxyProfile is not null && proxyProfile.RequiresXrayCore)
        {
            string? xrayExe = XrayCoreManager.ResolveXrayPath(_request.XrayCorePath);
            if (xrayExe is null)
            {
                sendHandshake(new BridgeHandshakeResponse
                {
                    Ok = false,
                    BridgePid = _bridgePid,
                    Error = "该应用绑定了 VLESS 节点，但尚未配置 Xray-core 内核。请先在「系统设置 → Xray-core 托管内核」中指定 xray.exe 路径或一键下载。"
                });
                return 1;
            }

            try
            {
                _xraySidecar = await XraySidecarSession.StartSingleAsync(
                    xrayExe,
                    proxyProfile,
                    _effectiveBypassTun,
                    _request.PreferredOutboundInterface,
                    _cts.Token);
            }
            catch (Exception ex)
            {
                sendHandshake(new BridgeHandshakeResponse
                {
                    Ok = false,
                    BridgePid = _bridgePid,
                    Error = $"启动 Xray-core 托管内核失败: {ex.Message}"
                });
                return 1;
            }

            sessionTransportProxy = _xraySidecar.PrimaryLocalSocksProfile;
            sessionBypassTun = false;
            protocolDisplayOverride = proxyProfile.HasSecurityBadge
                ? $"{proxyProfile.ProtocolDisplay} ({proxyProfile.SecurityBadgeText})"
                : proxyProfile.ProtocolDisplay;

            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = sessionId,
                Pid = (uint)_xraySidecar.ProcessId,
                ParentPid = _bridgePid,
                Arch = Environment.Is64BitOperatingSystem ? "x64" : "x86",
                ProcessName = "xray.exe",
                EventType = "XrayCore",
                Message = $"Managed Xray-core started on 127.0.0.1:{sessionTransportProxy.Port} for {proxyProfile.Name} ({protocolDisplayOverride})"
            });
        }

        string sessionProcessLabel = !string.IsNullOrWhiteSpace(_request.AccountName)
            ? $"{Path.GetFileName(_request.ExePath)} [{_request.AccountName}]"
            : Path.GetFileName(_request.ExePath);

        _bridge.RegisterSession(new SessionContext
        {
            SessionId = sessionId,
            AppName = sessionProcessLabel,
            Proxy = sessionTransportProxy,
            BypassLan = _request.BypassLan,
            RemoteDns = _request.RemoteDns,
            BypassGlobalTun = sessionBypassTun,
            PreferredOutboundInterface = _request.PreferredOutboundInterface,
            ProtocolDisplayOverride = protocolDisplayOverride
        });

        string? dirToCreate = profileDirScope ?? effectiveProfileDir;
        if (!string.IsNullOrWhiteSpace(dirToCreate))
        {
            try
            {
                Directory.CreateDirectory(dirToCreate);
            }
            catch
            {
            }
        }

        string effectiveArgs = _request.BuildEffectiveArguments(baseDir);
        string exeB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(_request.ExePath));
        string argsB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(effectiveArgs));
        string workDir = string.IsNullOrWhiteSpace(_request.WorkingDirectory)
            ? (Path.GetDirectoryName(_request.ExePath) ?? string.Empty)
            : _request.WorkingDirectory;
        string workDirB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(workDir));

        var injectorArgs = new StringBuilder($"--launch --detach-console --exe-b64 {exeB64}");
        if (!string.IsNullOrEmpty(argsB64))
        {
            injectorArgs.Append($" --args-b64 {argsB64}");
        }
        if (!string.IsNullOrEmpty(workDirB64))
        {
            injectorArgs.Append($" --workdir-b64 {workDirB64}");
        }

        var extraEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["APPPROXY_BRIDGE_PID"] = _bridgePid.ToString(),
            ["APPPROXY_SESSION_ID"] = sessionId.ToString(),
            ["APPPROXY_FLAGS"] = ((uint)flags).ToString(),
            ["APPPROXY_SELF_DIR"] = nativeDir
        };

        string[]? removeEnvKeys = _request.IgnoreSystemProxy
            ? ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "SOCKS_PROXY"]
            : null;

        int existingInstances;
        int exitCode;
        string stdout;
        string stderr;
        using (await ProcessInstanceCounter.AcquireLaunchLockAsync(
                   _request.ExePath,
                   ct: _cts.Token,
                   profileDirScope: profileDirScope))
        {
            var limitCheck = ProcessInstanceCounter.CheckCanLaunch(
                _request.ExePath,
                _request.MaxInstances,
                _appDisplayName,
                profileDirScope,
                excludeProfileSubtree);
            if (!limitCheck.Allowed)
            {
                sendHandshake(new BridgeHandshakeResponse
                {
                    Ok = false,
                    BridgePid = _bridgePid,
                    Error = limitCheck.BlockReason
                });
                return 1;
            }

            existingInstances = limitCheck.RunningCount;

            try
            {
                (exitCode, stdout, stderr) = await _jobTracker.RunInJobAndCaptureAsync(
                    injectorPath,
                    injectorArgs.ToString(),
                    nativeDir,
                    extraEnv,
                    _cts.Token,
                    removeEnvKeys);
            }
            catch (Exception ex)
            {
                sendHandshake(new BridgeHandshakeResponse
                {
                    Ok = false,
                    BridgePid = _bridgePid,
                    Error = $"Failed to launch native injector: {ex.Message}"
                });
                return 1;
            }
        }

        InjectorOutput? result = null;
        try
        {
            result = JsonSerializer.Deserialize<InjectorOutput>(stdout.Trim());
        }
        catch
        {
        }

        if (exitCode != 0 || result is null || !result.Ok)
        {
            string errMsg = result?.Error ?? (string.IsNullOrWhiteSpace(stderr) ? stdout : stderr);
            sendHandshake(new BridgeHandshakeResponse
            {
                Ok = false,
                BridgePid = _bridgePid,
                Error = $"Launch injection failed: {errMsg.Trim()}"
            });
            return 1;
        }

        _targetPid = result.Pid;
        _jobTracker.TrackPidFallback(_targetPid);
        _jobTracker.StartTargetExitWatchdog(new JobTargetMonitorOptions
        {
            TargetExePath = _request.ExePath,
            TargetPid = _targetPid,
            OnJobCleanup = summary =>
            {
                if (string.IsNullOrWhiteSpace(summary)) return;
                RecordAndBroadcastEvent(new ProcessEventRecord
                {
                    Timestamp = DateTime.Now,
                    BridgePid = _bridgePid,
                    SessionId = sessionId,
                    Pid = _targetPid,
                    ParentPid = _bridgePid,
                    Arch = result.Arch ?? detectedArch,
                    ProcessName = Path.GetFileName(_request.ExePath),
                    EventType = "JobCleanup",
                    Message = $"Target exited; cleaned up lingering job descendant(s): {summary}"
                });
            }
        });

        bool warnSingleInstanceHandoff = !_request.IsolateProfileDir && existingInstances > 0;
        OutboundInterfaceInfo? outboundIface = _effectiveBypassTun
            ? PhysicalNetworkSelector.ResolveBestOutboundInterface(_request.PreferredOutboundInterface)
            : null;
        _lastOutboundLabel = outboundIface?.DisplaySummary ?? string.Empty;

        string launchMsg = proxyProfile is not null
            ? $"Launched via {proxyProfile.Name} ({proxyProfile.ProtocolDisplay} {proxyProfile.EndpointDisplay}) [Bridge #{_bridgePid}]"
            : $"Launched in Direct mode [Bridge #{_bridgePid}]";
        if (!string.IsNullOrWhiteSpace(_request.AccountName))
        {
            launchMsg += $" [Account: {_request.AccountName}]";
        }
        if (_effectiveBypassTun)
        {
            string tunTag = activeTunDetected ? "TUN Bypassed" : "Physical NIC";
            string nicTag = outboundIface is not null ? outboundIface.DisplaySummary : "System Default";
            launchMsg += $" [Outbound: {nicTag} ({tunTag})]";
        }
        if (warnSingleInstanceHandoff)
        {
            launchMsg += $" [Warning: {existingInstances} existing instance(s) detected; single-instance apps may hand off to the un-injected process]";
        }

        RecordAndBroadcastEvent(new ProcessEventRecord
        {
            Timestamp = DateTime.Now,
            BridgePid = _bridgePid,
            SessionId = sessionId,
            Pid = _targetPid,
            ParentPid = _bridgePid,
            Arch = result.Arch ?? detectedArch,
            ProcessName = Path.GetFileName(_request.ExePath),
            EventType = "Launched",
            Message = launchMsg
        });

        _ = MonitorEarlySingleInstanceExitAsync(_targetPid, sessionId, Path.GetFileName(_request.ExePath), warnSingleInstanceHandoff);

        sendHandshake(new BridgeHandshakeResponse
        {
            Ok = true,
            BridgePid = _bridgePid,
            PortV4 = _bridge.PortV4,
            PortV6 = _bridge.PortV6,
            TargetPid = _targetPid,
            Arch = result.Arch ?? detectedArch,
            Warning = warnSingleInstanceHandoff
                ? $"Note: {existingInstances} existing instance(s) detected; close background instances if traffic is not captured"
                : null
        });

        await BroadcastStatusAsync(alive: true);

        // Block until the entire target process tree (root + all children in the Job Object) exits
        // or the exit watchdog confirms the target application has closed leaving only orphans.
        await _jobTracker.AllProcessesExited;

        // Cancel background telemetry & pipe acceptors immediately so alive=true cannot race shutdown.
        _telemetryCts.Cancel();

        var exitedEvent = new ProcessEventRecord
        {
            Timestamp = DateTime.Now,
            BridgePid = _bridgePid,
            SessionId = sessionId,
            Pid = _targetPid,
            ParentPid = _bridgePid,
            Arch = result.Arch ?? detectedArch,
            ProcessName = Path.GetFileName(_request.ExePath),
            EventType = "BridgeExited",
            Message = $"Target process tree exited; releasing background bridge #{_bridgePid}"
        };
        var exitedDto = BridgeEventDto.FromRecord(exitedEvent);
        _recentEvents.Enqueue(exitedDto);
        while (_recentEvents.Count > 500)
        {
            _recentEvents.TryDequeue(out _);
        }

        if (!_uiSubscribers.IsEmpty)
        {
            using var shutdownEventCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            string exitEventLine = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
            {
                Type = "event",
                BridgePid = _bridgePid,
                Event = exitedDto
            });
            await BroadcastLineToUiSubscribersAsync(exitEventLine, shutdownEventCts.Token, timeoutMs: 250);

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
        return 0;
    }

    private void OnBridgeConnectionCreated(ConnectionRecord record)
    {
        _trackedConnections[record.Id] = record;
        while (_trackedConnections.Count > 1500)
        {
            long oldest = _trackedConnections.Keys.Min();
            _trackedConnections.TryRemove(oldest, out _);
            _lastBroadcastConnState.TryRemove(oldest, out _);
        }
        _ = BroadcastConnectionAsync(record);
    }

    private void OnBridgeConnectionUpdated(ConnectionRecord record)
    {
        _trackedConnections[record.Id] = record;
        _ = BroadcastConnectionAsync(record);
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

    private void RecordAndBroadcastEvent(ProcessEventRecord record)
    {
        var dto = BridgeEventDto.FromRecord(record);
        _recentEvents.Enqueue(dto);
        while (_recentEvents.Count > 500)
        {
            _recentEvents.TryDequeue(out _);
        }

        if (_uiSubscribers.IsEmpty || _telemetryCts.IsCancellationRequested) return;

        string line = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "event",
            BridgePid = _bridgePid,
            Event = dto
        });
        _ = BroadcastLineToUiSubscribersAsync(line, _telemetryCts.Token);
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
        return BroadcastLineToUiSubscribersAsync(line, ct);
    }

    private Task BroadcastStatusAsync(bool alive, CancellationToken ct = default, int timeoutMs = 1500)
    {
        if (_uiSubscribers.IsEmpty || ct.IsCancellationRequested) return Task.CompletedTask;

        string line = BridgeIpcCodec.SerializeLine(new UiBridgeEnvelope
        {
            Type = "status",
            BridgePid = _bridgePid,
            Status = BuildStatusDto(alive)
        });
        return BroadcastLineToUiSubscribersAsync(line, ct, timeoutMs);
    }

    private BridgeStatusDto BuildStatusDto(bool alive) => new()
    {
        BridgePid = _bridgePid,
        AppName = _appDisplayName,
        TargetPid = _targetPid,
        PortV4 = _bridge.PortV4,
        PortV6 = _bridge.PortV6,
        ActiveConnections = alive ? _bridge.ActiveConnections : 0,
        Alive = alive,
        AccountId = _request.AccountId,
        AccountName = _request.AccountName
    };

    private async Task BroadcastLineToUiSubscribersAsync(string line, CancellationToken ct = default, int timeoutMs = 1500)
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
            PipeOptions.Asynchronous);
    }

    private void StartUiTelemetryPipeServer()
    {
        string pipeName = BridgeIpcCodec.GetUiPipeName(_bridgePid);
        CancellationToken ct = _telemetryCts.Token;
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

                    int id = Interlocked.Increment(ref _nextSubscriberId);
                    _uiSubscribers[id] = sub;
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
                Status = BuildStatusDto(alive: true)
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

    private void StartNativeLogPipeServer()
    {
        string pipeName = $"AppProxy_Log_{_bridgePid}";
        CancellationToken ct = _telemetryCts.Token;
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    server = new NamedPipeServerStream(
                        pipeName,
                        PipeDirection.In,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous);

                    await server.WaitForConnectionAsync(ct);
                    var connectedPipe = server;
                    server = null;
                    _ = Task.Run(() => ReadNativeLogClientAsync(connectedPipe, ct), ct);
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

    private async Task ReadNativeLogClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        using (var reader = new StreamReader(pipe, Encoding.UTF8))
        {
            while (!ct.IsCancellationRequested && pipe.IsConnected)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(ct);
                }
                catch
                {
                    break;
                }

                if (line is null) break;
                if (string.IsNullOrWhiteSpace(line)) continue;

                try
                {
                    var payload = JsonSerializer.Deserialize<PipeLogPayload>(line);
                    if (payload is not null)
                    {
                        TryTrackChildPidFromMessage(payload.Event, payload.Message);

                        var record = new ProcessEventRecord
                        {
                            Timestamp = payload.Ts > 0
                                ? DateTimeOffset.FromUnixTimeMilliseconds(payload.Ts).LocalDateTime
                                : DateTime.Now,
                            BridgePid = _bridgePid,
                            SessionId = payload.SessionId,
                            Pid = payload.Pid,
                            ParentPid = payload.ParentPid,
                            Arch = payload.Arch ?? string.Empty,
                            ProcessName = payload.Process ?? string.Empty,
                            EventType = payload.Event ?? "Log",
                            Message = payload.Message ?? string.Empty
                        };
                        RecordAndBroadcastEvent(record);
                    }
                }
                catch
                {
                }
            }
        }
    }

    private void TryTrackChildPidFromMessage(string? eventType, string? message)
    {
        if (!string.Equals(eventType, "ChildSpawned", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        const string prefix = "Child PID ";
        if (message.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            int start = prefix.Length;
            int end = start;
            while (end < message.Length && char.IsDigit(message[end]))
            {
                end++;
            }
            if (end > start && uint.TryParse(message.AsSpan(start, end - start), out uint childPid) && childPid != 0)
            {
                _jobTracker.TrackPidFallback(childPid);
            }
        }
    }

    private async Task MonitorEarlySingleInstanceExitAsync(uint pid, uint sessionId, string processName, bool hadExisting)
    {
        try
        {
            using var target = Process.GetProcessById((int)pid);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_telemetryCts.Token);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            await target.WaitForExitAsync(cts.Token);

            string hint = hadExisting
                ? $"PID {pid} exited immediately (ExitCode={target.ExitCode}) because an existing {processName} instance took over. Close all existing {processName} windows/tray processes first."
                : $"PID {pid} exited shortly after launch (ExitCode={target.ExitCode}).";

            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = sessionId,
                Pid = pid,
                ParentPid = _bridgePid,
                Arch = string.Empty,
                ProcessName = processName,
                EventType = "Warning",
                Message = hint
            });
        }
        catch
        {
        }
    }

    private void OnPhysicalNetworkChanged()
    {
        if (_disposed || !_effectiveBypassTun) return;
        try
        {
            OutboundInterfaceInfo? current = PhysicalNetworkSelector.ResolveBestOutboundInterface(_request.PreferredOutboundInterface);
            string newLabel = current?.DisplaySummary ?? "System Default";
            if (string.Equals(newLabel, _lastOutboundLabel, StringComparison.Ordinal))
            {
                return;
            }

            string prev = string.IsNullOrEmpty(_lastOutboundLabel) ? "None" : _lastOutboundLabel;
            _lastOutboundLabel = newLabel;

            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = 1,
                Pid = _targetPid,
                ParentPid = _bridgePid,
                Arch = string.Empty,
                ProcessName = Path.GetFileName(_request.ExePath),
                EventType = "NetworkChanged",
                Message = $"Physical outbound interface changed: {prev} -> {newLabel}"
            });
        }
        catch
        {
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        PhysicalNetworkSelector.NetworkChanged -= OnPhysicalNetworkChanged;
        _cts.Cancel();
        _telemetryCts.Cancel();

        foreach (var kv in _uiSubscribers)
        {
            if (_uiSubscribers.TryRemove(kv.Key, out var sub))
            {
                sub.Dispose();
            }
        }

        _bridge.Dispose();
        _xraySidecar?.Dispose();
        _shm.Dispose();
        _jobTracker.Dispose();
        _telemetryCts.Dispose();
        _cts.Dispose();
    }
}
