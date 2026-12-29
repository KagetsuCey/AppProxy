using System.Diagnostics;
using System.IO;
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

        [JsonPropertyName("errorCode")]
        public string? ErrorCode { get; set; }

        [JsonPropertyName("win32Error")]
        public uint Win32Error { get; set; }
    }

    private const uint SessionId = 1;

    private readonly BridgeLaunchRequest _request;
    private readonly uint _bridgePid;
    private readonly SharedMemoryService _shm;
    private readonly LocalProxyBridge _bridge;
    private readonly JobObjectTracker _jobTracker;
    private readonly BridgeUiTelemetryServer _telemetryServer;
    private readonly NativeLogPipeReceiver _nativeLogReceiver;
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationTokenSource _telemetryCts;

    private uint _targetPid;
    private string _appDisplayName = string.Empty;
    private string _lastOutboundLabel = string.Empty;
    private bool _effectiveBypassTun;
    private XraySidecarSession? _xraySidecar;
    private int _disposed;

    public BridgeDaemonHost(BridgeLaunchRequest request)
    {
        _request = request;
        _bridgePid = (uint)Environment.ProcessId;
        _telemetryCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        _shm = new SharedMemoryService(_bridgePid);
        _bridge = new LocalProxyBridge(_shm);
        _jobTracker = new JobObjectTracker();
        _telemetryServer = new BridgeUiTelemetryServer(_bridgePid, BuildStatusDto);
        _nativeLogReceiver = new NativeLogPipeReceiver(
            _bridgePid,
            _jobTracker.TrackPidFallback,
            RecordAndBroadcastEvent);

        _bridge.ConnectionCreated += OnBridgeConnectionCreated;
        _bridge.ConnectionUpdated += OnBridgeConnectionUpdated;
        PhysicalNetworkSelector.NetworkChanged += OnPhysicalNetworkChanged;
    }

    public async Task<int> RunAsync(Action<BridgeHandshakeResponse> sendHandshake)
    {
        if (!TryValidateLaunchContext(
                sendHandshake,
                out string baseDir,
                out string? effectiveProfileDir,
                out string? profileDirScope,
                out string? excludeProfileSubtree))
        {
            return 1;
        }

        if (!TryResolveInjectorPath(sendHandshake, out string nativeDir, out string detectedArch, out string injectorPath))
        {
            return 1;
        }

        ProxyProfile? proxyProfile = _request.Proxy?.ToProfile();
        _effectiveBypassTun = _request.BypassGlobalTun && _request.IgnoreSystemProxy;
        bool activeTunDetected = PhysicalNetworkSelector.HasActiveTunAdapter();
        NativeSessionFlags flags = BuildSessionFlags(proxyProfile, activeTunDetected);

        _shm.RegisterSession(SessionId, flags);
        _nativeLogReceiver.Start(_telemetryCts.Token);
        _telemetryServer.Start(_telemetryCts.Token);

        var (sidecarOk, sessionTransportProxy, sessionBypassTun, protocolDisplayOverride) =
            await PrepareSessionTransportAsync(proxyProfile, sendHandshake);
        if (!sidecarOk)
        {
            return 1;
        }

        RegisterBridgeSession(sessionTransportProxy, sessionBypassTun, protocolDisplayOverride);
        EnsureProfileDirectory(profileDirScope ?? effectiveProfileDir);

        var (launchOk, result, existingInstances) = await LaunchAndInjectTargetAsync(
            baseDir,
            nativeDir,
            injectorPath,
            flags,
            profileDirScope,
            excludeProfileSubtree,
            sendHandshake);
        if (!launchOk || result is null)
        {
            return 1;
        }

        _targetPid = result.Pid;
        _jobTracker.TrackPidFallback(_targetPid);
        string resolvedArch = result.Arch ?? detectedArch;
        ConfigureExitWatchdog(resolvedArch);

        EmitLaunchedEventAndHandshake(
            proxyProfile,
            activeTunDetected,
            existingInstances,
            resolvedArch,
            sendHandshake);

        await _telemetryServer.BroadcastStatusAsync(alive: true);

        // Block until the entire target process tree (root + all children in the Job Object) exits
        // or the exit watchdog confirms the target application has closed leaving only orphans.
        await _jobTracker.AllProcessesExited;

        // Cancel background telemetry & pipe acceptors immediately so alive=true cannot race shutdown.
        _telemetryCts.Cancel();

        await _telemetryServer.BroadcastShutdownAsync(new ProcessEventRecord
        {
            Timestamp = DateTime.Now,
            BridgePid = _bridgePid,
            SessionId = SessionId,
            Pid = _targetPid,
            ParentPid = _bridgePid,
            Arch = resolvedArch,
            ProcessName = Path.GetFileName(_request.ExePath),
            EventType = "BridgeExited",
            Message = $"Target process tree exited; releasing background bridge #{_bridgePid}"
        });
        return 0;
    }

    private bool TryValidateLaunchContext(
        Action<BridgeHandshakeResponse> sendHandshake,
        out string baseDir,
        out string? effectiveProfileDir,
        out string? profileDirScope,
        out string? excludeProfileSubtree)
    {
        baseDir = string.Empty;
        effectiveProfileDir = null;
        profileDirScope = null;
        excludeProfileSubtree = null;

        if (!File.Exists(_request.ExePath))
        {
            FailHandshake(sendHandshake, $"Executable not found: {_request.ExePath}");
            return false;
        }

        TargetCompatibilityResult compat = TargetCompatibilityInspector.Inspect(_request.ExePath);
        if (compat.Severity == TargetCompatibilitySeverity.Blocked)
        {
            FailHandshake(sendHandshake, $"{compat.Summary}\n\n{compat.Detail}");
            return false;
        }

        if (AppProfile.IsSupportedBrowserExe(_request.ExePath) &&
            !_request.AccountId.HasValue &&
            string.IsNullOrWhiteSpace(_request.ProfileDirOverride))
        {
            FailHandshake(
                sendHandshake,
                AppLocalization.T(
                    $"浏览器应用「{Path.GetFileName(_request.ExePath)}」不支持直接启动，请通过独立浏览器账户启动。",
                    $"Browser app \"{Path.GetFileName(_request.ExePath)}\" cannot be launched directly. Launch via an isolated browser account."));
            return false;
        }

        _appDisplayName = string.IsNullOrWhiteSpace(_request.AppName)
            ? Path.GetFileName(_request.ExePath)
            : _request.AppName;

        baseDir = AppPaths.ResolveBaseDirectory();
        effectiveProfileDir = _request.ResolveEffectiveProfileDirectory(baseDir);
        profileDirScope = _request.ResolveInstanceProfileScope(baseDir);
        excludeProfileSubtree = _request.ResolveExcludedProfileSubtree(baseDir);

        var preCheck = ProcessInstanceCounter.CheckCanLaunch(
            _request.ExePath,
            _request.MaxInstances,
            _appDisplayName,
            profileDirScope,
            excludeProfileSubtree);
        if (!preCheck.Allowed)
        {
            FailHandshake(sendHandshake, preCheck.BlockReason);
            return false;
        }

        return true;
    }

    private bool TryResolveInjectorPath(
        Action<BridgeHandshakeResponse> sendHandshake,
        out string nativeDir,
        out string detectedArch,
        out string injectorPath)
    {
        nativeDir = AppPaths.GetNativeDirectory();
        detectedArch = PeArchitectureDetector.DetectArchitecture(_request.ExePath);
        string injectorName = detectedArch == "x86" ? "AppProxy.Injector.x86.exe" : "AppProxy.Injector.x64.exe";
        injectorPath = Path.Combine(nativeDir, injectorName);

        if (!File.Exists(injectorPath))
        {
            string fallback = Path.Combine(nativeDir, "AppProxy.Injector.x64.exe");
            if (File.Exists(fallback))
            {
                injectorPath = fallback;
            }
            else
            {
                FailHandshake(
                    sendHandshake,
                    $"Native injector missing at {injectorPath}. Please build native x86/x64 projects.");
                return false;
            }
        }

        return true;
    }

    private bool ShouldEnableUdpProxy(ProxyProfile? proxyProfile) =>
        proxyProfile is not null &&
        proxyProfile.SupportsUdpProxy &&
        _request.EnableUdpProxy &&
        !_request.BlockPublicUdp;

    private NativeSessionFlags BuildSessionFlags(ProxyProfile? proxyProfile, bool activeTunDetected)
    {
        bool bypassDirectThroughBridge = proxyProfile is null && _effectiveBypassTun && activeTunDetected;
        NativeSessionFlags flags = NativeSessionFlags.None;
        if (proxyProfile is null && !bypassDirectThroughBridge) flags |= NativeSessionFlags.DirectMode;
        if (_request.RemoteDns) flags |= NativeSessionFlags.RemoteDns;
        if (_request.BypassLan) flags |= NativeSessionFlags.BypassLan;
        if (_request.InjectChildren) flags |= NativeSessionFlags.InjectChildren;
        if (_request.IgnoreSystemProxy) flags |= NativeSessionFlags.IgnoreSystemProxy;
        if (_request.BlockPublicUdp) flags |= NativeSessionFlags.BlockPublicUdp;
        if (ShouldEnableUdpProxy(proxyProfile)) flags |= NativeSessionFlags.UdpProxy;
        return flags;
    }

    private async Task<(bool Ok, ProxyProfile? TransportProxy, bool SessionBypassTun, string? ProtocolDisplayOverride)>
        PrepareSessionTransportAsync(ProxyProfile? proxyProfile, Action<BridgeHandshakeResponse> sendHandshake)
    {
        if (proxyProfile is null || !proxyProfile.RequiresXrayCore)
        {
            return (true, proxyProfile, _effectiveBypassTun, null);
        }

        string? xrayExe = XrayCoreManager.ResolveXrayPath(_request.XrayCorePath);
        if (xrayExe is null)
        {
            FailHandshake(
                sendHandshake,
                AppLocalization.T(
                    $"该应用绑定了 {proxyProfile.ProtocolDisplay} 节点，但尚未配置 Xray-core 内核。请先在「系统设置 → Xray-core 托管内核」中指定 xray.exe 路径或一键下载。",
                    $"This app uses a {proxyProfile.ProtocolDisplay} node, but Xray-core is not configured. Configure or download xray.exe in Settings → Xray-core."));
            return (false, null, false, null);
        }

        bool enableUdp = ShouldEnableUdpProxy(proxyProfile);
        try
        {
            _xraySidecar = await XraySidecarSession.StartSingleAsync(
                xrayExe,
                proxyProfile,
                _effectiveBypassTun,
                _request.PreferredOutboundInterface,
                _cts.Token,
                enableUdp: enableUdp);
        }
        catch (Exception ex)
        {
            FailHandshake(sendHandshake, AppLocalization.T($"启动 Xray-core 托管内核失败: {ex.Message}", $"Failed to start Xray-core: {ex.Message}"));
            return (false, null, false, null);
        }

        ProxyProfile localSocksProfile = _xraySidecar.PrimaryLocalSocksProfile;
        string protocolDisplayOverride = proxyProfile.HasSecurityBadge
            ? $"{proxyProfile.ProtocolDisplay} ({proxyProfile.SecurityBadgeText})"
            : proxyProfile.ProtocolDisplay;

        RecordAndBroadcastEvent(new ProcessEventRecord
        {
            Timestamp = DateTime.Now,
            BridgePid = _bridgePid,
            SessionId = SessionId,
            Pid = (uint)_xraySidecar.ProcessId,
            ParentPid = _bridgePid,
            Arch = Environment.Is64BitOperatingSystem ? "x64" : "x86",
            ProcessName = "xray.exe",
            EventType = "XrayCore",
            Message = $"Managed Xray-core started on 127.0.0.1:{localSocksProfile.Port} for {proxyProfile.Name} ({protocolDisplayOverride})" +
                (enableUdp ? (proxyProfile.Protocol == ProxyProtocol.Vless ? " [UDP/XUDP]" : " [UDP]") : string.Empty)
        });

        return (true, localSocksProfile, false, protocolDisplayOverride);
    }

    private void RegisterBridgeSession(
        ProxyProfile? sessionTransportProxy,
        bool sessionBypassTun,
        string? protocolDisplayOverride)
    {
        string sessionProcessLabel = !string.IsNullOrWhiteSpace(_request.AccountName)
            ? $"{Path.GetFileName(_request.ExePath)} [{_request.AccountName}]"
            : Path.GetFileName(_request.ExePath);

        TrafficRouter router = TrafficRouter.Create(
            _request.BypassLan,
            _request.BypassCn,
            _request.RoutingRules,
            AppPaths.ResolveBaseDirectory());

        _bridge.RegisterSession(new SessionContext
        {
            SessionId = SessionId,
            AppName = sessionProcessLabel,
            Proxy = sessionTransportProxy,
            BypassLan = _request.BypassLan,
            RemoteDns = _request.RemoteDns,
            BypassGlobalTun = sessionBypassTun,
            DirectBypassGlobalTun = _effectiveBypassTun,
            PreferredOutboundInterface = _request.PreferredOutboundInterface,
            ProtocolDisplayOverride = protocolDisplayOverride,
            Router = router
        });
    }

    private static void EnsureProfileDirectory(string? dirToCreate)
    {
        if (string.IsNullOrWhiteSpace(dirToCreate)) return;
        try
        {
            Directory.CreateDirectory(dirToCreate);
        }
        catch
        {
        }
    }

    private async Task<(bool Ok, InjectorOutput? Output, int ExistingInstances)> LaunchAndInjectTargetAsync(
        string baseDir,
        string nativeDir,
        string injectorPath,
        NativeSessionFlags flags,
        string? profileDirScope,
        string? excludeProfileSubtree,
        Action<BridgeHandshakeResponse> sendHandshake)
    {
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
            ["APPPROXY_SESSION_ID"] = SessionId.ToString(),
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
                FailHandshake(sendHandshake, limitCheck.BlockReason);
                return (false, null, 0);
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
                FailHandshake(sendHandshake, $"Failed to launch native injector: {ex.Message}");
                return (false, null, 0);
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
            string formattedErr = TargetCompatibilityInspector.FormatInjectorFailure(
                result?.ErrorCode,
                result?.Win32Error ?? 0,
                errMsg,
                _request.ExePath);
            FailHandshake(sendHandshake, formattedErr);
            return (false, null, 0);
        }

        return (true, result, existingInstances);
    }

    private void ConfigureExitWatchdog(string resolvedArch)
    {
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
                    SessionId = SessionId,
                    Pid = _targetPid,
                    ParentPid = _bridgePid,
                    Arch = resolvedArch,
                    ProcessName = Path.GetFileName(_request.ExePath),
                    EventType = "JobCleanup",
                    Message = $"Target exited; cleaned up lingering job descendant(s): {summary}"
                });
            }
        });
    }

    private void EmitLaunchedEventAndHandshake(
        ProxyProfile? proxyProfile,
        bool activeTunDetected,
        int existingInstances,
        string resolvedArch,
        Action<BridgeHandshakeResponse> sendHandshake)
    {
        bool warnSingleInstanceHandoff = !_request.IsolateProfileDir && existingInstances > 0;
        OutboundInterfaceInfo? outboundIface = _effectiveBypassTun
            ? PhysicalNetworkSelector.ResolveBestOutboundInterface(_request.PreferredOutboundInterface)
            : null;
        Volatile.Write(ref _lastOutboundLabel, outboundIface?.DisplaySummary ?? string.Empty);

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
        if (_request.BypassCn)
        {
            launchMsg += " [BypassCN]";
        }
        if (_request.RoutingRules is { Count: > 0 } rules)
        {
            launchMsg += $" [Rules: {rules.Count}]";
        }
        if (warnSingleInstanceHandoff)
        {
            launchMsg += $" [Warning: {existingInstances} existing instance(s) detected; single-instance apps may hand off to the un-injected process]";
        }

        string targetExeName = Path.GetFileName(_request.ExePath);
        RecordAndBroadcastEvent(new ProcessEventRecord
        {
            Timestamp = DateTime.Now,
            BridgePid = _bridgePid,
            SessionId = SessionId,
            Pid = _targetPid,
            ParentPid = _bridgePid,
            Arch = resolvedArch,
            ProcessName = targetExeName,
            EventType = "Launched",
            Message = launchMsg
        });

        _ = MonitorEarlySingleInstanceExitAsync(_targetPid, SessionId, targetExeName, warnSingleInstanceHandoff);

        sendHandshake(new BridgeHandshakeResponse
        {
            Ok = true,
            BridgePid = _bridgePid,
            PortV4 = _bridge.PortV4,
            PortV6 = _bridge.PortV6,
            TargetPid = _targetPid,
            Arch = resolvedArch,
            Warning = warnSingleInstanceHandoff
                ? $"Note: {existingInstances} existing instance(s) detected; close background instances if traffic is not captured"
                : null
        });
    }

    private void FailHandshake(Action<BridgeHandshakeResponse> sendHandshake, string? error)
    {
        sendHandshake(new BridgeHandshakeResponse
        {
            Ok = false,
            BridgePid = _bridgePid,
            Error = error
        });
    }

    private void OnBridgeConnectionCreated(ConnectionRecord record) =>
        _telemetryServer.OnConnectionCreated(record, _telemetryCts.Token);

    private void OnBridgeConnectionUpdated(ConnectionRecord record) =>
        _telemetryServer.OnConnectionUpdated(record, _telemetryCts.Token);

    private void RecordAndBroadcastEvent(ProcessEventRecord record) =>
        _telemetryServer.RecordAndBroadcastEvent(record, _telemetryCts.Token);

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

    private async Task MonitorEarlySingleInstanceExitAsync(uint pid, uint sessionId, string processName, bool hadExisting)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        try
        {
            CancellationToken telemetryToken = _telemetryCts.Token;
            using var target = Process.GetProcessById((int)pid);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(telemetryToken);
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
        if (Volatile.Read(ref _disposed) != 0 || !_effectiveBypassTun) return;
        try
        {
            OutboundInterfaceInfo? current = PhysicalNetworkSelector.ResolveBestOutboundInterface(_request.PreferredOutboundInterface);
            string newLabel = current?.DisplaySummary ?? "System Default";
            string prevLabel = Volatile.Read(ref _lastOutboundLabel);
            if (string.Equals(newLabel, prevLabel, StringComparison.Ordinal))
            {
                return;
            }

            string prev = string.IsNullOrEmpty(prevLabel) ? "None" : prevLabel;
            Volatile.Write(ref _lastOutboundLabel, newLabel);

            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = SessionId,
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
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        PhysicalNetworkSelector.NetworkChanged -= OnPhysicalNetworkChanged;
        _bridge.ConnectionCreated -= OnBridgeConnectionCreated;
        _bridge.ConnectionUpdated -= OnBridgeConnectionUpdated;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _telemetryCts.Cancel(); } catch (ObjectDisposedException) { }

        _telemetryServer.Dispose();
        _bridge.Dispose();
        _xraySidecar?.Dispose();
        _shm.Dispose();
        _jobTracker.Dispose();
    }
}
