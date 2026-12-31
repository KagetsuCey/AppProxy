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

    private sealed record ActiveProxyInfo(Guid? Id, string Name);

    private uint _targetPid;
    private string _appDisplayName = string.Empty;
    private string _lastOutboundLabel = string.Empty;
    private bool _effectiveBypassTun;
    private XraySidecarSession? _xraySidecar;
    private volatile ActiveProxyInfo _activeProxy = new(null, "Direct");
    private readonly SemaphoreSlim _switchLock = new(1, 1);
    private int _disposed;

    public BridgeDaemonHost(BridgeLaunchRequest request)
    {
        _request = request;
        _bridgePid = (uint)Environment.ProcessId;
        _telemetryCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        _shm = new SharedMemoryService(_bridgePid);
        _bridge = new LocalProxyBridge(_shm);
        _jobTracker = new JobObjectTracker();
        _telemetryServer = new BridgeUiTelemetryServer(_bridgePid, BuildStatusDto, HandleUiCommandAsync, IsControlClientAllowed);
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

        var prepared = await PrepareCandidatesAndSidecarAsync(_request.Proxy, _cts.Token);
        if (!prepared.Ok)
        {
            FailHandshake(sendHandshake, prepared.Error);
            return 1;
        }

        _xraySidecar = prepared.Sidecar;
        _activeProxy = new ActiveProxyInfo(proxyProfile?.Id, proxyProfile is not null ? proxyProfile.Name : "Direct");

        RegisterBridgeSession(
            prepared.PrimaryTransport,
            prepared.PrimaryBypassTun,
            prepared.ProtocolDisplayOverride,
            prepared.DialCandidates,
            prepared.FailoverUdpProxy,
            prepared.FailoverUdpBypassTun,
            TimeSpan.FromSeconds(Math.Clamp(proxyProfile?.FailoverTimeoutSeconds ?? 5, 1, 60)),
            prepared.RuleTargets);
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

    private bool IsControlClientAllowed(uint clientPid)
    {
        if (clientPid == 0 || clientPid == _targetPid)
        {
            return false;
        }
        return !_jobTracker.ContainsProcess(clientPid);
    }

    internal static bool ShouldEnableUdpForChain(
        ProxyProfile? leaf,
        IReadOnlyList<ProxyProfile>? upstreamHops,
        bool enableUdpProxy,
        bool blockPublicUdp)
    {
        if (leaf is null || !enableUdpProxy || blockPublicUdp || !leaf.SupportsUdpProxy)
        {
            return false;
        }

        if (upstreamHops is { Count: > 0 })
        {
            // Pure native multi-hop chains do not tunnel UDP through upstream hops (would bypass upstream and leak IP).
            if (!ProxyChainResolver.RequiresXrayCore(leaf, upstreamHops))
            {
                return false;
            }
            if (upstreamHops.Any(h => h.Protocol is ProxyProtocol.Http or ProxyProtocol.Https))
            {
                return false;
            }
        }

        return true;
    }

    private bool ShouldEnableUdpProxy(ProxyProfile? proxyProfile, IReadOnlyList<ProxyProfile>? upstreamHops = null) =>
        ShouldEnableUdpForChain(proxyProfile, upstreamHops, _request.EnableUdpProxy, _request.BlockPublicUdp);

    private bool HasEnabledRuleTargetProxy()
    {
        if (_request.RoutingRules is null || _request.RuleTargetProxies is null || _request.RuleTargetProxies.Count == 0)
        {
            return false;
        }
        return _request.RoutingRules.Any(r =>
            r is not null &&
            r.Enabled &&
            r.Action == RoutingAction.Proxy &&
            r.TargetProxyId is Guid tid &&
            _request.RuleTargetProxies.ContainsKey(tid));
    }

    private bool HasAnyRuleTargetUdpSupport()
    {
        if (!_request.EnableUdpProxy || _request.BlockPublicUdp || _request.RuleTargetProxies is null)
        {
            return false;
        }
        foreach (BridgeProxyConfig cfg in _request.RuleTargetProxies.Values)
        {
            foreach (var (leaf, upstream) in FlattenBridgeCandidates(cfg))
            {
                if (ShouldEnableUdpProxy(leaf, upstream))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private NativeSessionFlags BuildSessionFlags(
        ProxyProfile? proxyProfile,
        bool activeTunDetected,
        IReadOnlyList<ProxyProfile>? upstreamHops = null)
    {
        bool hasRuleTargets = HasEnabledRuleTargetProxy();
        bool bypassDirectThroughBridge = proxyProfile is null && ((_effectiveBypassTun && activeTunDetected) || hasRuleTargets);
        NativeSessionFlags flags = NativeSessionFlags.None;
        if (proxyProfile is null && !bypassDirectThroughBridge) flags |= NativeSessionFlags.DirectMode;
        if (_request.RemoteDns) flags |= NativeSessionFlags.RemoteDns;
        if (_request.BypassLan) flags |= NativeSessionFlags.BypassLan;
        if (_request.InjectChildren) flags |= NativeSessionFlags.InjectChildren;
        if (_request.IgnoreSystemProxy) flags |= NativeSessionFlags.IgnoreSystemProxy;
        if (_request.BlockPublicUdp) flags |= NativeSessionFlags.BlockPublicUdp;
        if (ShouldEnableUdpProxy(proxyProfile, upstreamHops) || HasAnyRuleTargetUdpSupport()) flags |= NativeSessionFlags.UdpProxy;
        return flags;
    }

    private sealed record PreparedTransport(
        bool Ok,
        string? Error,
        XraySidecarSession? Sidecar,
        List<ProxyDialCandidate> DialCandidates,
        ProxyProfile? PrimaryTransport,
        bool PrimaryBypassTun,
        ProxyProfile? FailoverUdpProxy,
        bool FailoverUdpBypassTun,
        string? ProtocolDisplayOverride,
        Dictionary<Guid, RuleTargetSession> RuleTargets);

    private static List<(ProxyProfile Leaf, List<ProxyProfile> UpstreamHops)> FlattenBridgeCandidates(BridgeProxyConfig? root)
    {
        var result = new List<(ProxyProfile, List<ProxyProfile>)>();
        BridgeProxyConfig? cur = root;
        int depth = 0;
        while (cur is not null && depth < ProxyChainResolver.MaxFailoverCandidates)
        {
            ProxyProfile leaf = cur.ToProfile();
            var upstream = new List<ProxyProfile>();
            if (cur.UpstreamChain is { Count: > 0 } chain)
            {
                foreach (BridgeProxyConfig hop in chain.Take(ProxyChainResolver.MaxChainDepth - 1))
                {
                    upstream.Add(hop.ToProfile());
                }
            }
            result.Add((leaf, upstream));
            cur = cur.FailoverProxy;
            depth++;
        }
        return result;
    }

    private async Task<PreparedTransport> PrepareCandidatesAndSidecarAsync(
        BridgeProxyConfig? proxyConfig,
        CancellationToken ct)
    {
        var ruleTargets = new Dictionary<Guid, RuleTargetSession>();
        var flattenedRuleTargets = new Dictionary<Guid, List<(ProxyProfile Leaf, List<ProxyProfile> UpstreamHops)>>();
        if (_request.RuleTargetProxies is { Count: > 0 } && _request.RoutingRules is { Count: > 0 })
        {
            foreach (RoutingRule rule in _request.RoutingRules)
            {
                if (rule is null || !rule.Enabled || rule.Action != RoutingAction.Proxy || rule.TargetProxyId is not Guid tid)
                {
                    continue;
                }
                if (flattenedRuleTargets.ContainsKey(tid)) continue;
                if (_request.RuleTargetProxies.TryGetValue(tid, out BridgeProxyConfig? rtCfg) && rtCfg is not null)
                {
                    List<(ProxyProfile Leaf, List<ProxyProfile> UpstreamHops)> rtFlat = FlattenBridgeCandidates(rtCfg);
                    if (rtFlat.Count > 0)
                    {
                        flattenedRuleTargets[tid] = rtFlat;
                    }
                }
            }
        }

        List<(ProxyProfile Leaf, List<ProxyProfile> UpstreamHops)> flattened = proxyConfig is not null
            ? FlattenBridgeCandidates(proxyConfig)
            : [];
        if (flattened.Count == 0 && flattenedRuleTargets.Count == 0)
        {
            return new PreparedTransport(true, null, null, [], null, _effectiveBypassTun, null, false, null, ruleTargets);
        }

        var xrayLeaves = new List<ProxyProfile>();
        var xrayLeafIds = new HashSet<Guid>();
        var xrayChains = new Dictionary<Guid, IReadOnlyList<ProxyProfile>>();
        var skippedBackupIds = new HashSet<Guid>();
        var skippedRuleTargetIds = new HashSet<Guid>();
        bool primaryNeedsXray = flattened.Count > 0 && ProxyChainResolver.RequiresXrayCore(flattened[0].Leaf, flattened[0].UpstreamHops);
        string? trustedXrayPath = _request.XrayCorePath;
        if (string.IsNullOrWhiteSpace(trustedXrayPath))
        {
            try { trustedXrayPath = new ConfigService().Load().XrayCorePath; } catch { }
        }
        string? resolvedXrayExe = XrayCoreManager.ResolveXrayPath(trustedXrayPath);

        for (int i = 0; i < flattened.Count; i++)
        {
            var (leaf, upstream) = flattened[i];
            if (!ProxyChainResolver.RequiresXrayCore(leaf, upstream)) continue;

            if (i > 0)
            {
                if (resolvedXrayExe is null ||
                    !leaf.ValidateXraySettings(out _) ||
                    upstream.Any(h => h.RequiresXrayCore && !h.ValidateXraySettings(out _)))
                {
                    skippedBackupIds.Add(leaf.Id);
                    RecordAndBroadcastEvent(new ProcessEventRecord
                    {
                        Timestamp = DateTime.Now,
                        BridgePid = _bridgePid,
                        SessionId = SessionId,
                        Pid = _targetPid,
                        ParentPid = _bridgePid,
                        ProcessName = Path.GetFileName(_request.ExePath),
                        EventType = "Warning",
                        Message = $"Skipped invalid failover backup node \"{leaf.Name}\" (missing Xray-core or invalid settings)."
                    });
                    continue;
                }
            }

            if (xrayLeafIds.Add(leaf.Id))
            {
                xrayLeaves.Add(leaf);
            }
            if (upstream.Count > 0)
            {
                xrayChains[leaf.Id] = upstream;
            }
        }

        foreach (var (tid, rtFlat) in flattenedRuleTargets)
        {
            for (int i = 0; i < rtFlat.Count; i++)
            {
                var (leaf, upstream) = rtFlat[i];
                if (!ProxyChainResolver.RequiresXrayCore(leaf, upstream)) continue;

                bool invalid = resolvedXrayExe is null ||
                               !leaf.ValidateXraySettings(out _) ||
                               upstream.Any(h => h.RequiresXrayCore && !h.ValidateXraySettings(out _));
                if (invalid)
                {
                    if (i == 0)
                    {
                        skippedRuleTargetIds.Add(tid);
                        RecordAndBroadcastEvent(new ProcessEventRecord
                        {
                            Timestamp = DateTime.Now,
                            BridgePid = _bridgePid,
                            SessionId = SessionId,
                            Pid = _targetPid,
                            ParentPid = _bridgePid,
                            ProcessName = Path.GetFileName(_request.ExePath),
                            EventType = "Warning",
                            Message = $"Skipped rule target node \"{leaf.Name}\" (missing Xray-core or invalid settings)."
                        });
                        break;
                    }
                    skippedBackupIds.Add(leaf.Id);
                    continue;
                }

                if (xrayLeafIds.Add(leaf.Id))
                {
                    xrayLeaves.Add(leaf);
                }
                if (upstream.Count > 0)
                {
                    xrayChains[leaf.Id] = upstream;
                }
            }
        }

        XraySidecarSession? newSidecar = null;
        if (xrayLeaves.Count > 0)
        {
            if (resolvedXrayExe is null)
            {
                ProxyProfile firstXrayHop = flattened
                    .SelectMany(f => f.UpstreamHops.Append(f.Leaf))
                    .FirstOrDefault(h => h.RequiresXrayCore) ?? xrayLeaves[0];
                string protoName = firstXrayHop.ProtocolDisplay;
                return new PreparedTransport(
                    false,
                    AppLocalization.T(
                        $"该应用绑定了 {protoName} 节点，但尚未配置 Xray-core 内核。请先在「系统设置 → Xray-core 托管内核」中指定 xray.exe 路径或一键下载。",
                        $"This app uses a {protoName} node, but Xray-core is not configured. Configure or download xray.exe in Settings → Xray-core."),
                    null, [], null, false, null, false, null, ruleTargets);
            }

            bool enableUdp = flattened.Any(f => !skippedBackupIds.Contains(f.Leaf.Id) && ShouldEnableUdpProxy(f.Leaf, f.UpstreamHops)) ||
                             flattenedRuleTargets
                                 .Where(kv => !skippedRuleTargetIds.Contains(kv.Key))
                                 .SelectMany(kv => kv.Value)
                                 .Any(f => !skippedBackupIds.Contains(f.Leaf.Id) && ShouldEnableUdpProxy(f.Leaf, f.UpstreamHops));
            try
            {
                newSidecar = await XraySidecarSession.StartBatchAsync(
                    resolvedXrayExe,
                    xrayLeaves,
                    _effectiveBypassTun,
                    _request.PreferredOutboundInterface,
                    ct,
                    enableUdp: enableUdp,
                    upstreamChainsByProxyId: xrayChains.Count > 0 ? xrayChains : null);
            }
            catch (Exception ex) when (!primaryNeedsXray && xrayLeaves.Count > 0)
            {
                // Keep healthy native primary running when only Xray backups or rule targets fail to start.
                foreach (ProxyProfile skipped in xrayLeaves)
                {
                    skippedBackupIds.Add(skipped.Id);
                }
                foreach (var (tid, rtFlat) in flattenedRuleTargets)
                {
                    if (ProxyChainResolver.RequiresXrayCore(rtFlat[0].Leaf, rtFlat[0].UpstreamHops))
                    {
                        skippedRuleTargetIds.Add(tid);
                    }
                }
                RecordAndBroadcastEvent(new ProcessEventRecord
                {
                    Timestamp = DateTime.Now,
                    BridgePid = _bridgePid,
                    SessionId = SessionId,
                    Pid = _targetPid,
                    ParentPid = _bridgePid,
                    ProcessName = Path.GetFileName(_request.ExePath),
                    EventType = "Warning",
                    Message = $"Skipped Xray failover/rule target node(s): {ex.Message}"
                });
            }
            catch (Exception ex)
            {
                return new PreparedTransport(
                    false,
                    AppLocalization.T($"启动 Xray-core 托管内核失败: {ex.Message}", $"Failed to start Xray-core: {ex.Message}"),
                    null, [], null, false, null, false, null, ruleTargets);
            }

            if (newSidecar is not null)
            {
                RecordAndBroadcastEvent(new ProcessEventRecord
                {
                    Timestamp = DateTime.Now,
                    BridgePid = _bridgePid,
                    SessionId = SessionId,
                    Pid = (uint)newSidecar.ProcessId,
                    ParentPid = _bridgePid,
                    Arch = Environment.Is64BitOperatingSystem ? "x64" : "x86",
                    ProcessName = "xray.exe",
                    EventType = "XrayCore",
                    Message = $"Managed Xray-core started for {xrayLeaves.Count} node(s) on 127.0.0.1:{newSidecar.PrimaryLocalSocksProfile.Port}" +
                        (enableUdp ? " [UDP]" : string.Empty)
                });
            }
        }

        var dialCandidates = new List<ProxyDialCandidate>(flattened.Count);
        ProxyProfile? primaryTransport = null;
        bool primaryBypassTun = _effectiveBypassTun;
        string? protocolDisplayOverride = null;
        ProxyProfile? failoverUdpProxy = null;
        bool failoverUdpBypassTun = false;

        for (int i = 0; i < flattened.Count; i++)
        {
            var (leaf, upstream) = flattened[i];
            if (skippedBackupIds.Contains(leaf.Id)) continue;

            ProxyProfile hopTransport;
            IReadOnlyList<ProxyProfile> hops;
            bool hopBypassTun;
            string? hopProtoOverride = null;

            bool candidateRequiresXray = ProxyChainResolver.RequiresXrayCore(leaf, upstream);
            if (candidateRequiresXray)
            {
                hopTransport = newSidecar!.GetLocalSocksProfile(leaf.Id) ?? newSidecar.PrimaryLocalSocksProfile;
                hops = [hopTransport];
                hopBypassTun = false;
                hopProtoOverride = leaf.HasSecurityBadge
                    ? $"{leaf.ProtocolDisplay} ({leaf.SecurityBadgeText})"
                    : leaf.ProtocolDisplay;
            }
            else
            {
                hopTransport = leaf;
                hops = upstream.Count > 0 ? [.. upstream, leaf] : [leaf];
                hopBypassTun = _effectiveBypassTun;
            }

            dialCandidates.Add(new ProxyDialCandidate(leaf.Name, hops, hopBypassTun, hopProtoOverride));
            if (i == 0)
            {
                primaryTransport = hopTransport;
                primaryBypassTun = hopBypassTun;
                protocolDisplayOverride = hopProtoOverride;
            }
            else if (failoverUdpProxy is null && ShouldEnableUdpProxy(leaf, upstream) && hopTransport.Protocol == ProxyProtocol.Socks5)
            {
                failoverUdpProxy = hopTransport;
                failoverUdpBypassTun = hopBypassTun;
            }
        }

        foreach (var (tid, rtFlat) in flattenedRuleTargets)
        {
            if (skippedRuleTargetIds.Contains(tid)) continue;
            var rtCandidates = new List<ProxyDialCandidate>(rtFlat.Count);
            ProxyProfile? rtPrimary = null;
            bool rtBypassTun = _effectiveBypassTun;
            string? rtProtoOverride = null;
            ProxyProfile? rtFailoverUdp = null;
            bool rtFailoverUdpBypass = false;

            for (int i = 0; i < rtFlat.Count; i++)
            {
                var (leaf, upstream) = rtFlat[i];
                if (i > 0 && skippedBackupIds.Contains(leaf.Id)) continue;
                bool needsXray = ProxyChainResolver.RequiresXrayCore(leaf, upstream);
                if (needsXray && newSidecar is null)
                {
                    if (i == 0) break;
                    continue;
                }

                ProxyProfile hopTransport;
                IReadOnlyList<ProxyProfile> hops;
                bool hopBypassTun;
                string? hopProtoOverride = null;
                if (needsXray)
                {
                    hopTransport = newSidecar!.GetLocalSocksProfile(leaf.Id) ?? newSidecar.PrimaryLocalSocksProfile;
                    hops = [hopTransport];
                    hopBypassTun = false;
                    hopProtoOverride = leaf.HasSecurityBadge
                        ? $"{leaf.ProtocolDisplay} ({leaf.SecurityBadgeText})"
                        : leaf.ProtocolDisplay;
                }
                else
                {
                    hopTransport = leaf;
                    hops = upstream.Count > 0 ? [.. upstream, leaf] : [leaf];
                    hopBypassTun = _effectiveBypassTun;
                }

                rtCandidates.Add(new ProxyDialCandidate(leaf.Name, hops, hopBypassTun, hopProtoOverride));
                if (i == 0)
                {
                    rtPrimary = hopTransport;
                    rtBypassTun = hopBypassTun;
                    rtProtoOverride = hopProtoOverride;
                }
                else if (rtFailoverUdp is null && ShouldEnableUdpProxy(leaf, upstream) && hopTransport.Protocol == ProxyProtocol.Socks5)
                {
                    rtFailoverUdp = hopTransport;
                    rtFailoverUdpBypass = hopBypassTun;
                }
            }

            if (rtPrimary is not null)
            {
                ruleTargets[tid] = new RuleTargetSession
                {
                    PrimaryProxy = rtPrimary,
                    BypassGlobalTun = rtBypassTun,
                    ProtocolDisplayOverride = rtProtoOverride,
                    DialCandidates = rtCandidates,
                    FailoverTimeout = TimeSpan.FromSeconds(Math.Clamp(rtFlat[0].Leaf.FailoverTimeoutSeconds, 1, 60)),
                    FailoverUdpProxy = rtFailoverUdp,
                    FailoverUdpBypassGlobalTun = rtFailoverUdpBypass
                };
            }
        }

        return new PreparedTransport(
            true,
            null,
            newSidecar,
            dialCandidates,
            primaryTransport,
            primaryBypassTun,
            failoverUdpProxy,
            failoverUdpBypassTun,
            protocolDisplayOverride,
            ruleTargets);
    }

    private void RegisterBridgeSession(
        ProxyProfile? sessionTransportProxy,
        bool sessionBypassTun,
        string? protocolDisplayOverride,
        IReadOnlyList<ProxyDialCandidate>? dialCandidates = null,
        ProxyProfile? failoverUdpProxy = null,
        bool failoverUdpBypassTun = false,
        TimeSpan? failoverTimeout = null,
        IReadOnlyDictionary<Guid, RuleTargetSession>? ruleTargets = null)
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
            Router = router,
            DialCandidates = dialCandidates,
            FailoverTimeout = failoverTimeout ?? TimeSpan.FromSeconds(5),
            FailoverUdpProxy = failoverUdpProxy,
            FailoverUdpBypassGlobalTun = failoverUdpBypassTun,
            RuleTargets = ruleTargets,
            OnProxyFailover = (from, to, err) => RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = SessionId,
                Pid = _targetPid,
                ParentPid = _bridgePid,
                ProcessName = Path.GetFileName(_request.ExePath),
                EventType = "ProxyFailover",
                Message = $"Primary proxy \"{from}\" failed ({err}); failed over to \"{to}\""
            })
        });
    }

    private async Task<UiBridgeCommandResult> HandleUiCommandAsync(UiBridgeCommand cmd, CancellationToken ct)
    {
        if (string.Equals(cmd.Type, "switch_proxy", StringComparison.OrdinalIgnoreCase))
        {
            return await SwitchProxyAsync(cmd, ct);
        }

        if (string.Equals(cmd.Type, "terminate", StringComparison.OrdinalIgnoreCase))
        {
            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = SessionId,
                Pid = _targetPid,
                ParentPid = _bridgePid,
                ProcessName = Path.GetFileName(_request.ExePath),
                EventType = "BridgeTerminated",
                Message = $"Terminate requested by UI for bridge #{_bridgePid}"
            });
            _jobTracker.TerminateJobProcesses(0);
            return new UiBridgeCommandResult
            {
                CommandId = cmd.CommandId,
                Ok = true,
                Message = AppLocalization.T("已请求终止目标进程树。", "Termination requested for target process tree.")
            };
        }

        return new UiBridgeCommandResult
        {
            CommandId = cmd.CommandId,
            Ok = false,
            Message = $"Unsupported command: {cmd.Type}"
        };
    }

    private async Task<UiBridgeCommandResult> SwitchProxyAsync(UiBridgeCommand cmd, CancellationToken ct)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return new UiBridgeCommandResult
            {
                CommandId = cmd.CommandId,
                Ok = false,
                Message = AppLocalization.T("后台桥接正在关闭。", "Bridge is shutting down.")
            };
        }

        await _switchLock.WaitAsync(ct);
        XraySidecarSession? pendingSidecar = null;
        bool committed = false;
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return new UiBridgeCommandResult
                {
                    CommandId = cmd.CommandId,
                    Ok = false,
                    Message = AppLocalization.T("后台桥接正在关闭。", "Bridge is shutting down.")
                };
            }

            // Ignore untrusted cmd.XrayCorePath from pipe input; always use bridge-trusted path.
            PreparedTransport prepared = await PrepareCandidatesAndSidecarAsync(cmd.Proxy, ct);
            pendingSidecar = prepared.Sidecar;
            if (!prepared.Ok)
            {
                return new UiBridgeCommandResult
                {
                    CommandId = cmd.CommandId,
                    Ok = false,
                    Message = prepared.Error
                };
            }

            if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
            {
                return new UiBridgeCommandResult
                {
                    CommandId = cmd.CommandId,
                    Ok = false,
                    Message = AppLocalization.T("后台桥接正在关闭。", "Bridge is shutting down.")
                };
            }

            ProxyProfile? newProfile = cmd.Proxy?.ToProfile();
            List<ProxyProfile>? upstreamHops = cmd.Proxy?.UpstreamChain?
                .Take(ProxyChainResolver.MaxChainDepth - 1)
                .Select(h => h.ToProfile())
                .ToList();
            bool activeTun = PhysicalNetworkSelector.HasActiveTunAdapter();
            NativeSessionFlags newFlags = BuildSessionFlags(newProfile, activeTun, upstreamHops);

            // Register new bridge session BEFORE flipping shared memory flags so redirected sockets
            // never hit a stale Direct session during Direct -> Proxy hot-switches.
            RegisterBridgeSession(
                prepared.PrimaryTransport,
                prepared.PrimaryBypassTun,
                prepared.ProtocolDisplayOverride,
                prepared.DialCandidates,
                prepared.FailoverUdpProxy,
                prepared.FailoverUdpBypassTun,
                TimeSpan.FromSeconds(Math.Clamp(newProfile?.FailoverTimeoutSeconds ?? 5, 1, 60)),
                prepared.RuleTargets);

            _shm.RegisterSession(SessionId, newFlags);

            XraySidecarSession? previousSidecar = Interlocked.Exchange(ref _xraySidecar, pendingSidecar);
            committed = true;
            pendingSidecar = null;

            _bridge.CloseUdpFlowsForSession(SessionId);

            if (previousSidecar is not null)
            {
                try { previousSidecar.Dispose(); } catch { }
            }

            string nextName = newProfile is not null
                ? (string.IsNullOrWhiteSpace(newProfile.Name) ? newProfile.EndpointDisplay : newProfile.Name)
                : "Direct";
            var active = new ActiveProxyInfo(cmd.ProxyId ?? newProfile?.Id, nextName);
            _activeProxy = active;

            RecordAndBroadcastEvent(new ProcessEventRecord
            {
                Timestamp = DateTime.Now,
                BridgePid = _bridgePid,
                SessionId = SessionId,
                Pid = _targetPid,
                ParentPid = _bridgePid,
                ProcessName = Path.GetFileName(_request.ExePath),
                EventType = "ProxySwitched",
                Message = $"Hot-switched active proxy to \"{active.Name}\""
            });

            await _telemetryServer.BroadcastStatusAsync(alive: true, ct);
            return new UiBridgeCommandResult
            {
                CommandId = cmd.CommandId,
                Ok = true,
                ProxyId = active.Id,
                ProxyName = active.Name,
                Message = AppLocalization.T($"已热切换至 {active.Name}", $"Hot-switched to {active.Name}")
            };
        }
        finally
        {
            if (!committed && pendingSidecar is not null)
            {
                try { pendingSidecar.Dispose(); } catch { }
            }
            _switchLock.Release();
        }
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

    private BridgeStatusDto BuildStatusDto(bool alive)
    {
        ActiveProxyInfo active = _activeProxy;
        return new BridgeStatusDto
        {
            BridgePid = _bridgePid,
            AppName = _appDisplayName,
            TargetPid = _targetPid,
            PortV4 = _bridge.PortV4,
            PortV6 = _bridge.PortV6,
            ActiveConnections = alive ? _bridge.ActiveConnections : 0,
            Alive = alive,
            AccountId = _request.AccountId,
            AccountName = _request.AccountName,
            CurrentProxyId = active.Id,
            CurrentProxyName = active.Name
        };
    }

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
        XraySidecarSession? sidecar = Interlocked.Exchange(ref _xraySidecar, null);
        sidecar?.Dispose();
        _shm.Dispose();
        _jobTracker.Dispose();
    }
}
