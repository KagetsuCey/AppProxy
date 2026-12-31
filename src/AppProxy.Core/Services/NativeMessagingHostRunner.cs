using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

/// <summary>
/// Implements Chrome / Firefox Native Messaging 4-byte little-endian length-prefixed UTF-8 JSON framing.
/// </summary>
public static class NativeMessagingFraming
{
    public const int MaxMessageBytes = 1024 * 1024;

    public static async Task<string?> ReadMessageAsync(Stream stdin, CancellationToken ct)
    {
        byte[] lenBuf = new byte[4];
        int offset = 0;
        while (offset < 4)
        {
            int n = await stdin.ReadAsync(lenBuf.AsMemory(offset, 4 - offset), ct);
            if (n <= 0)
            {
                if (offset == 0) return null;
                throw new InvalidDataException("Truncated Native Messaging length header.");
            }
            offset += n;
        }

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf);
        if (length == 0 || length > MaxMessageBytes)
        {
            throw new InvalidDataException($"Invalid Native Messaging frame length: {length}");
        }

        byte[] payload = new byte[length];
        offset = 0;
        while (offset < payload.Length)
        {
            int n = await stdin.ReadAsync(payload.AsMemory(offset, payload.Length - offset), ct);
            if (n <= 0)
            {
                throw new InvalidDataException("Truncated Native Messaging payload.");
            }
            offset += n;
        }

        return Encoding.UTF8.GetString(payload);
    }

    public static async Task WriteMessageAsync(
        Stream stdout,
        string json,
        SemaphoreSlim writeLock,
        CancellationToken ct)
    {
        byte[] payload = Encoding.UTF8.GetBytes(json);
        if (payload.Length > MaxMessageBytes)
        {
            throw new InvalidDataException($"Outgoing Native Messaging frame exceeds {MaxMessageBytes} bytes.");
        }

        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (uint)payload.Length);

        await writeLock.WaitAsync(ct);
        try
        {
            await stdout.WriteAsync(lenBuf, ct);
            await stdout.WriteAsync(payload, ct);
            await stdout.FlushAsync(ct);
        }
        finally
        {
            writeLock.Release();
        }
    }
}

public sealed record NativeRouteState(
    string RouteKey,
    bool Enabled,
    Guid? ProxyId,
    bool BypassCn,
    bool BypassLan);

/// <summary>
/// Browser Native Messaging host runner that reuses AppProxy.Core (config, TrafficRouter,
/// CnRulesManager, XraySidecarSession, OutboundSocketConnector, ProxyTester, ProxyExitIpDetector)
/// without WPF or DLL injection.
/// </summary>
public sealed class NativeMessagingHostRunner : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly Regex UrlUserInfoRegex = new(
        @"(https?://)[^/\s@]+@",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex UrlQueryOrFragmentRegex = new(
        @"(https?://[^\s?#]+)[?#][^\s]*",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly string? _baseDir;
    private readonly ConfigService _configService;
    private readonly BrowserProxyServer _proxyServer;
    private readonly SemaphoreSlim _stateLock = new(1, 1);
    private readonly SemaphoreSlim _xrayLock = new(1, 1);
    private readonly SemaphoreSlim _probeSlots = new(8, 8);
    private readonly Dictionary<Guid, XraySidecarSession> _xraySidecars = new();
    private readonly Dictionary<string, NativeRouteState> _routeStates = new(StringComparer.Ordinal);
    private AppConfig _config;
    private string? _lastConfigHash;
    private int _updatingCnRules;
    private int _refreshingSubscriptions;
    private int _disposed;

    public int LocalProxyPort => _proxyServer.Port;

    public NativeMessagingHostRunner(string? baseDir = null)
    {
        _baseDir = baseDir;
        _configService = new ConfigService(AppPaths.GetConfigFilePath(baseDir));
        _config = _configService.Load();
        _lastConfigHash = _configService.TryComputeFileHash();
        AppLocalization.SetLanguage(_config.Language);

        _routeStates[BrowserProxyServer.DefaultRouteKey] = new NativeRouteState(
            BrowserProxyServer.DefaultRouteKey,
            Enabled: false,
            ProxyId: null,
            BypassCn: false,
            BypassLan: true);

        _proxyServer = new BrowserProxyServer(BuildServerRoute(_routeStates[BrowserProxyServer.DefaultRouteKey]));
    }

    public static async Task RunStdioAsync(
        Stream stdin,
        Stream stdout,
        string? baseDir = null,
        CancellationToken ct = default)
    {
        using var host = new NativeMessagingHostRunner(baseDir);
        using var writeLock = new SemaphoreSlim(1, 1);
        using var concurrencyGate = new SemaphoreSlim(16, 16);
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inFlight = new List<Task>();
        var inFlightLock = new object();

        try
        {
            while (!runCts.IsCancellationRequested)
            {
                string? rawJson = await NativeMessagingFraming.ReadMessageAsync(stdin, runCts.Token);
                if (rawJson is null)
                {
                    break;
                }

                await concurrencyGate.WaitAsync(runCts.Token);
                Task task = Task.Run(async () =>
                {
                    try
                    {
                        string responseJson = await host.HandleMessageJsonAsync(rawJson, runCts.Token);
                        if (!runCts.IsCancellationRequested)
                        {
                            try
                            {
                                await NativeMessagingFraming.WriteMessageAsync(stdout, responseJson, writeLock, runCts.Token);
                            }
                            catch
                            {
                                // Pipe closed by browser.
                            }
                        }
                    }
                    finally
                    {
                        concurrencyGate.Release();
                    }
                }, CancellationToken.None);

                lock (inFlightLock)
                {
                    inFlight.RemoveAll(t => t.IsCompleted);
                    inFlight.Add(task);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            runCts.Cancel();
            Task[] pending;
            lock (inFlightLock) pending = [.. inFlight];
            try
            {
                await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch
            {
            }
        }
    }

    public async Task<string> HandleMessageJsonAsync(string rawJson, CancellationToken ct = default)
    {
        string? id = null;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(rawJson);
            JsonElement root = doc.RootElement;
            if (root.TryGetProperty("id", out JsonElement idEl))
            {
                id = idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : idEl.ToString();
            }

            string type = root.TryGetProperty("type", out JsonElement typeEl) && typeEl.ValueKind == JsonValueKind.String
                ? (typeEl.GetString() ?? string.Empty)
                : string.Empty;

            object data = type switch
            {
                "ping" => BuildPingPayload(),
                "getState" => await GetStateAsync(ct),
                "reloadConfig" => await ReloadConfigAsync(ct),
                "getSubscriptions" => GetSubscriptionsPayload(),
                "refreshSubscriptions" => await RefreshSubscriptionsAsync(root, ct),
                "evaluateHost" => await EvaluateHostAsync(root, ct),
                "setSiteRule" => await SetSiteRuleAsync(root, ct),
                "removeSiteRule" => await RemoveSiteRuleAsync(root, ct),
                "setRoute" => await SetRouteAsync(root, ct),
                "clearContainerRoute" => await ClearContainerRouteAsync(root, ct),
                "testProxy" => await TestProxyAsync(root, ct),
                "detectExitIp" => await DetectExitIpAsync(root, ct),
                "updateCnRules" => await UpdateCnRulesAsync(root, ct),
                "getStats" => _proxyServer.GetStats(),
                _ => throw new InvalidOperationException($"Unsupported Native Messaging command: {type}")
            };

            return JsonSerializer.Serialize(new { id, ok = true, data }, JsonOptions);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { id, ok = false, error = ex.Message }, JsonOptions);
        }
    }

    private object BuildPingPayload()
    {
        AppConfig cfg = Volatile.Read(ref _config);
        return new
        {
            version = ResolveVersion(),
            hostPid = Environment.ProcessId,
            localProxy = BuildLocalProxyInfo(BrowserProxyServer.DefaultRouteKey),
            xrayAvailable = XrayCoreManager.ResolveXrayPath(cfg.XrayCorePath, _baseDir) is not null,
            bypassGlobalTun = cfg.BypassGlobalTun
        };
    }

    private async Task<object> GetStateAsync(CancellationToken ct)
    {
        await _stateLock.WaitAsync(ct);
        try
        {
            await ReloadConfigIfChangedUnderLockAsync(ct);
            return BuildStateSnapshot();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private bool IsValidProxyOrGroupId(Guid id) =>
        _config.Proxies.Any(p => p.Id == id) ||
        (_config.StrategyGroups?.Any(g => g.Id == id) == true);

    private static bool IsValidProxyOrGroupId(AppConfig cfg, Guid id) =>
        cfg.Proxies.Any(p => p.Id == id) ||
        (cfg.StrategyGroups?.Any(g => g.Id == id) == true);

    private static string? ResolveProxyOrGroupName(AppConfig cfg, Guid id) =>
        cfg.Proxies.FirstOrDefault(p => p.Id == id)?.Name ??
        cfg.StrategyGroups?.FirstOrDefault(g => g.Id == id)?.Name;

    private async Task ReloadConfigIfChangedUnderLockAsync(CancellationToken ct = default)
    {
        string? diskHash = _configService.TryComputeFileHash();
        if (string.IsNullOrEmpty(diskHash) ||
            string.Equals(diskHash, _lastConfigHash, StringComparison.Ordinal))
        {
            return;
        }

        _config = _configService.Load();
        _lastConfigHash = diskHash;
        AppLocalization.SetLanguage(_config.Language);
        await DisposeAllXraySidecarsAsync(ct);

        foreach (var key in _routeStates.Keys.ToList())
        {
            NativeRouteState st = _routeStates[key];
            if (st.ProxyId.HasValue && !IsValidProxyOrGroupId(st.ProxyId.Value))
            {
                st = st with { ProxyId = null, Enabled = false };
                _routeStates[key] = st;
            }
            _proxyServer.SetRoute(key, BuildServerRoute(st));
        }
    }

    private async Task<object> ReloadConfigAsync(CancellationToken ct)
    {
        await _stateLock.WaitAsync(ct);
        try
        {
            _config = _configService.Load();
            _lastConfigHash = _configService.TryComputeFileHash();
            AppLocalization.SetLanguage(_config.Language);

            // Rebuild Xray sidecars lazily on next request so edited node credentials or TUN settings take effect.
            await DisposeAllXraySidecarsAsync(ct);

            foreach (var key in _routeStates.Keys.ToList())
            {
                NativeRouteState st = _routeStates[key];
                if (st.ProxyId.HasValue && !IsValidProxyOrGroupId(st.ProxyId.Value))
                {
                    st = st with { ProxyId = null, Enabled = false };
                    _routeStates[key] = st;
                }
                _proxyServer.SetRoute(key, BuildServerRoute(st));
            }
            return BuildStateSnapshot();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> SetRouteAsync(JsonElement root, CancellationToken ct)
    {
        string routeKey = TryGetString(root, "routeKey") ?? BrowserProxyServer.DefaultRouteKey;
        if (string.IsNullOrWhiteSpace(routeKey)) routeKey = BrowserProxyServer.DefaultRouteKey;

        bool enabled = TryGetBool(root, "enabled") ?? false;
        bool bypassCn = TryGetBool(root, "bypassCn") ?? false;
        bool bypassLan = TryGetBool(root, "bypassLan") ?? true;
        Guid? proxyId = TryParseGuid(TryGetString(root, "proxyId"));

        await _stateLock.WaitAsync(ct);
        try
        {
            await ReloadConfigIfChangedUnderLockAsync(ct);

            if (enabled && proxyId.HasValue)
            {
                IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
                ProxyProfile? proxy = ProxyStrategyGroupService.ResolveEffectiveProxy(
                    proxyId.Value, _config.Proxies, _config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
                if (proxy is null)
                {
                    throw new InvalidOperationException(matchedGroup is not null
                        ? AppLocalization.T($"策略组「{matchedGroup.Name}」内暂无可用节点。", $"Strategy group \"{matchedGroup.Name}\" has no available nodes.")
                        : "Selected proxy node no longer exists in AppProxy config.");
                }
                _ = ProxyChainResolver.ResolveUpstreamChain(proxy, lookup, out string? chainError);
                if (!string.IsNullOrEmpty(chainError))
                {
                    throw new InvalidOperationException(chainError);
                }

                if (ProxyChainResolver.ChainRequiresXray(proxy, lookup) &&
                    XrayCoreManager.ResolveXrayPath(_config.XrayCorePath, _baseDir) is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选节点或其前置链路依赖 Xray-core，请先在 AppProxy 设置页配置或下载 xray.exe。",
                        "Selected node or its upstream chain requires Xray-core. Configure or download xray.exe in AppProxy Settings first."));
                }
            }

            var state = new NativeRouteState(routeKey, enabled, proxyId, bypassCn, bypassLan);
            _proxyServer.SetRoute(routeKey, BuildServerRoute(state));
            _routeStates[routeKey] = state;
            await CleanupUnusedXraySidecarsAsync(ct);

            return new
            {
                route = state,
                localProxy = BuildLocalProxyInfo(routeKey),
                containerRoutes = BuildContainerRoutesPayload()
            };
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> ClearContainerRouteAsync(JsonElement root, CancellationToken ct)
    {
        string routeKey = TryGetString(root, "routeKey") ?? string.Empty;
        if (string.IsNullOrWhiteSpace(routeKey) ||
            string.Equals(routeKey, BrowserProxyServer.DefaultRouteKey, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("A non-default container routeKey is required.");
        }

        await _stateLock.WaitAsync(ct);
        try
        {
            _routeStates.Remove(routeKey);
            _proxyServer.RemoveRoute(routeKey);
            await CleanupUnusedXraySidecarsAsync(ct);
            return new { containerRoutes = BuildContainerRoutesPayload() };
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> TestProxyAsync(JsonElement root, CancellationToken ct)
    {
        Guid proxyId = TryParseGuid(TryGetString(root, "proxyId"))
            ?? throw new InvalidOperationException("proxyId is required.");

        ProxyProfile proxyClone;
        IReadOnlyList<ProxyProfile>? upstreamHops = null;
        AppConfig cfg;
        ProxyStrategyGroup? matchedGroupClone = null;
        List<ProxyProfile>? allProxiesClone = null;
        await _stateLock.WaitAsync(ct);
        try
        {
            await ReloadConfigIfChangedUnderLockAsync(ct);
            ProxyStrategyGroup? group = _config.StrategyGroups?.FirstOrDefault(g => g.Id == proxyId);
            if (group is not null)
            {
                matchedGroupClone = group.Clone();
                allProxiesClone = _config.Proxies.Select(p => p.Clone()).ToList();
                cfg = _config;
                proxyClone = null!;
            }
            else
            {
                IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
                ProxyProfile original = lookup.GetValueOrDefault(proxyId)
                    ?? throw new InvalidOperationException("Proxy node not found.");
                IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(original, lookup, out string? chainError);
                if (!string.IsNullOrEmpty(chainError))
                {
                    throw new InvalidOperationException(chainError);
                }
                if (chain.Count > 1)
                {
                    upstreamHops = chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList();
                }
                proxyClone = original.Clone();
                cfg = _config;
            }
        }
        finally
        {
            _stateLock.Release();
        }

        if (matchedGroupClone is not null && allProxiesClone is not null)
        {
            StrategyProbeResult probeResult;
            await _probeSlots.WaitAsync(ct);
            try
            {
                probeResult = await ProxyStrategyGroupService.ProbeAndSelectAsync(
                    matchedGroupClone,
                    allProxiesClone,
                    string.IsNullOrWhiteSpace(cfg.TestProbeHost) ? "www.gstatic.com" : cfg.TestProbeHost,
                    cfg.TestProbePort is > 0 and <= 65535 ? cfg.TestProbePort : 80,
                    cfg.BypassGlobalTun,
                    string.IsNullOrWhiteSpace(cfg.PreferredOutboundInterface) ? null : cfg.PreferredOutboundInterface,
                    cfg.XrayCorePath,
                    ct);
            }
            finally
            {
                _probeSlots.Release();
            }

            await _stateLock.WaitAsync(ct);
            try
            {
                ProxyStrategyGroup? liveGroup = _config.StrategyGroups?.FirstOrDefault(g => g.Id == proxyId);
                if (liveGroup is not null)
                {
                    bool changed = liveGroup.SelectedProxyId != matchedGroupClone.SelectedProxyId;
                    liveGroup.SelectedProxyId = matchedGroupClone.SelectedProxyId;
                    liveGroup.ActiveProxyName = matchedGroupClone.ActiveProxyName;
                    liveGroup.LastLatencyMs = matchedGroupClone.LastLatencyMs;
                    liveGroup.LastProbedUtc = matchedGroupClone.LastProbedUtc;
                    liveGroup.LastSummary = matchedGroupClone.LastSummary;

                    foreach (ProxyProfile probed in allProxiesClone)
                    {
                        ProxyProfile? liveProxy = _config.Proxies.FirstOrDefault(p => p.Id == probed.Id);
                        if (liveProxy is not null && probed.LastLatencyMs.HasValue)
                        {
                            liveProxy.LastLatencyMs = probed.LastLatencyMs;
                            liveProxy.LastTestStatus = probed.LastTestStatus;
                        }
                    }

                    if (changed)
                    {
                        _configService.Save(_config);
                        _lastConfigHash = _configService.TryComputeFileHash();
                        foreach (var key in _routeStates.Keys.ToList())
                        {
                            _proxyServer.SetRoute(key, BuildServerRoute(_routeStates[key]));
                        }
                    }
                }
            }
            finally
            {
                _stateLock.Release();
            }

            return new
            {
                proxyId = proxyId.ToString("D"),
                latencyMs = probeResult.BestLatencyMs,
                status = probeResult.Summary
            };
        }

        await _probeSlots.WaitAsync(ct);
        try
        {
            await ProxyTester.TestProxyAsync(
                proxyClone,
                string.IsNullOrWhiteSpace(cfg.TestProbeHost) ? "www.gstatic.com" : cfg.TestProbeHost,
                cfg.TestProbePort is > 0 and <= 65535 ? cfg.TestProbePort : 80,
                ct,
                cfg.BypassGlobalTun,
                string.IsNullOrWhiteSpace(cfg.PreferredOutboundInterface) ? null : cfg.PreferredOutboundInterface,
                cfg.XrayCorePath,
                upstreamHops: upstreamHops);
        }
        finally
        {
            _probeSlots.Release();
        }

        await _stateLock.WaitAsync(ct);
        try
        {
            ProxyProfile? live = _config.Proxies.FirstOrDefault(p => p.Id == proxyId);
            if (live is not null)
            {
                live.LastLatencyMs = proxyClone.LastLatencyMs;
                live.LastTestStatus = proxyClone.LastTestStatus;
            }
        }
        finally
        {
            _stateLock.Release();
        }

        return new
        {
            proxyId = proxyId.ToString("D"),
            latencyMs = proxyClone.LastLatencyMs,
            status = proxyClone.LastTestStatus
        };
    }

    private async Task<object> DetectExitIpAsync(JsonElement root, CancellationToken ct)
    {
        Guid proxyId = TryParseGuid(TryGetString(root, "proxyId"))
            ?? throw new InvalidOperationException("proxyId is required.");

        ProxyProfile proxyClone;
        IReadOnlyList<ProxyProfile>? upstreamHops = null;
        AppConfig cfg;
        Guid effectiveProxyId;
        await _stateLock.WaitAsync(ct);
        try
        {
            await ReloadConfigIfChangedUnderLockAsync(ct);
            IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
            ProxyProfile? original = ProxyStrategyGroupService.ResolveEffectiveProxy(
                proxyId, _config.Proxies, _config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (original is null)
            {
                throw new InvalidOperationException(matchedGroup is not null
                    ? AppLocalization.T($"策略组「{matchedGroup.Name}」内暂无可用节点。", $"Strategy group \"{matchedGroup.Name}\" has no available nodes.")
                    : "Proxy node not found.");
            }
            effectiveProxyId = original.Id;
            IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(original, lookup, out string? chainError);
            if (!string.IsNullOrEmpty(chainError))
            {
                throw new InvalidOperationException(chainError);
            }
            if (chain.Count > 1)
            {
                upstreamHops = chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList();
            }
            proxyClone = original.Clone();
            cfg = _config;
        }
        finally
        {
            _stateLock.Release();
        }

        ProxyExitIpInfo? info;
        await _probeSlots.WaitAsync(ct);
        try
        {
            info = await ProxyExitIpDetector.DetectAsync(
                proxyClone,
                cfg.BypassGlobalTun,
                string.IsNullOrWhiteSpace(cfg.PreferredOutboundInterface) ? null : cfg.PreferredOutboundInterface,
                ct,
                cfg.XrayCorePath,
                upstreamHops: upstreamHops);
        }
        finally
        {
            _probeSlots.Release();
        }

        await _stateLock.WaitAsync(ct);
        try
        {
            ProxyProfile? live = _config.Proxies.FirstOrDefault(p => p.Id == effectiveProxyId);
            if (live is not null)
            {
                if (info is not null)
                {
                    live.ExitIp = proxyClone.ExitIp;
                    live.ExitCountryCode = proxyClone.ExitCountryCode;
                    live.ExitLocation = proxyClone.ExitLocation;
                    live.ExitIsp = proxyClone.ExitIsp;
                    live.ExitDetectError = string.Empty;
                }
                else
                {
                    live.ExitDetectError = proxyClone.ExitDetectError;
                }
            }
        }
        finally
        {
            _stateLock.Release();
        }

        return new
        {
            proxyId = proxyId.ToString("D"),
            ip = info?.Ip ?? string.Empty,
            countryCode = info?.CountryCode ?? string.Empty,
            location = info?.LocationDisplay ?? string.Empty,
            isp = info?.Isp ?? string.Empty,
            error = info is null ? proxyClone.ExitDetectError : string.Empty
        };
    }

    private async Task<object> UpdateCnRulesAsync(JsonElement root, CancellationToken ct)
    {
        if (Interlocked.CompareExchange(ref _updatingCnRules, 1, 0) != 0)
        {
            throw new InvalidOperationException(AppLocalization.T(
                "正在更新国内规则库，请稍候。",
                "CN rules update is already in progress."));
        }

        try
        {
            Guid? downloadProxyId = TryParseGuid(TryGetString(root, "downloadProxyId"));
            ProxyProfile? downloadProxy = null;
            AppConfig cfg;

            await _stateLock.WaitAsync(ct);
            try
            {
                await ReloadConfigIfChangedUnderLockAsync(ct);
                cfg = _config;
                if (downloadProxyId.HasValue)
                {
                    downloadProxy = _config.Proxies.FirstOrDefault(p => p.Id == downloadProxyId.Value)?.Clone();
                }
            }
            finally
            {
                _stateLock.Release();
            }

            CnRulesDownloadResult result = await CnRulesManager.DownloadRulesAsync(
                baseDir: _baseDir,
                progress: null,
                ct: ct,
                downloadProxy: downloadProxy,
                bypassGlobalTun: cfg.BypassGlobalTun,
                preferredOutboundInterface: string.IsNullOrWhiteSpace(cfg.PreferredOutboundInterface) ? null : cfg.PreferredOutboundInterface,
                existingXrayCorePath: cfg.XrayCorePath);

            await _stateLock.WaitAsync(ct);
            try
            {
                foreach (var key in _routeStates.Keys.ToList())
                {
                    _proxyServer.SetRoute(key, BuildServerRoute(_routeStates[key]));
                }
            }
            finally
            {
                _stateLock.Release();
            }

            return new
            {
                updatedUtc = result.UpdatedUtc,
                cnRules = CnRulesManager.GetStatus(_baseDir)
            };
        }
        finally
        {
            Interlocked.Exchange(ref _updatingCnRules, 0);
        }
    }

    private BrowserProxyRoute BuildServerRoute(NativeRouteState state)
    {
        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
        ProxyProfile? proxy = null;
        IReadOnlyList<ProxyProfile>? failoverCandidates = null;
        IReadOnlyList<ProxyProfile>? upstreamHops = null;
        Dictionary<Guid, IReadOnlyList<ProxyProfile>>? upstreamChainsById = null;

        if (state.Enabled && state.ProxyId.HasValue)
        {
            ProxyProfile? found = ProxyStrategyGroupService.ResolveEffectiveProxy(
                state.ProxyId.Value, _config.Proxies, _config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (found is not null)
            {
                IReadOnlyList<ProxyProfile> candidates = matchedGroup is not null
                    ? ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, _config.Proxies)
                    : ProxyChainResolver.ResolveFailoverCandidates(found, lookup);
                failoverCandidates = candidates.Select(p => p.Clone()).ToList();
                proxy = failoverCandidates[0];

                upstreamChainsById = new Dictionary<Guid, IReadOnlyList<ProxyProfile>>();
                foreach (ProxyProfile candidate in candidates)
                {
                    IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(candidate, lookup, out _);
                    if (chain.Count > 1)
                    {
                        upstreamChainsById[candidate.Id] = chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList();
                    }
                }

                if (upstreamChainsById.TryGetValue(proxy.Id, out IReadOnlyList<ProxyProfile>? primaryHops))
                {
                    upstreamHops = primaryHops;
                }
            }
        }

        bool bypassLan = state.BypassLan;
        bool bypassCn = state.Enabled && state.BypassCn;
        TrafficRouter router = TrafficRouter.Create(
            bypassLan,
            bypassCn,
            state.Enabled ? _config.RoutingRules : null,
            _baseDir);

        string? preferredNic = string.IsNullOrWhiteSpace(_config.PreferredOutboundInterface)
            ? null
            : _config.PreferredOutboundInterface;

        Dictionary<Guid, BrowserProxyRuleTarget>? ruleTargets = state.Enabled
            ? RoutingRulePresetService.BuildBrowserRuleTargets(_config)
            : null;

        return new BrowserProxyRoute(
            proxy,
            router,
            _config.BypassGlobalTun,
            _config.BypassGlobalTun,
            preferredNic,
            ResolveXrayTransportAsync,
            UpstreamHops: upstreamHops,
            FailoverCandidates: failoverCandidates,
            FailoverTimeoutSeconds: proxy?.FailoverTimeoutSeconds ?? 5,
            UpstreamChainsByProxyId: upstreamChainsById,
            RuleTargetsByProxyId: ruleTargets);
    }

    private async Task<(ProxyProfile TransportProxy, bool EffectiveBypassTun)> ResolveXrayTransportAsync(
        ProxyProfile proxy,
        CancellationToken ct)
    {
        await _xrayLock.WaitAsync(ct);
        try
        {
            if (_xraySidecars.TryGetValue(proxy.Id, out XraySidecarSession? existing))
            {
                if (existing.IsAlive)
                {
                    return (existing.PrimaryLocalSocksProfile, false);
                }
                try { existing.Dispose(); } catch { }
                _xraySidecars.Remove(proxy.Id);
            }

            AppConfig cfg = Volatile.Read(ref _config);
            string? xrayExe = XrayCoreManager.ResolveXrayPath(cfg.XrayCorePath, _baseDir)
                ?? throw new InvalidOperationException("Xray-core executable not configured.");

            string? preferredNic = string.IsNullOrWhiteSpace(cfg.PreferredOutboundInterface)
                ? null
                : cfg.PreferredOutboundInterface;

            IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(cfg.Proxies);
            IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(proxy, lookup, out _);
            IReadOnlyList<ProxyProfile>? upstreamHops = chain.Count > 1
                ? chain.Take(chain.Count - 1).ToList()
                : null;

            XraySidecarSession session = await XraySidecarSession.StartSingleAsync(
                xrayExe, proxy, cfg.BypassGlobalTun, preferredNic, ct, enableUdp: false, upstreamHops: upstreamHops);
            _xraySidecars[proxy.Id] = session;
            return (session.PrimaryLocalSocksProfile, false);
        }
        finally
        {
            _xrayLock.Release();
        }
    }

    private async Task DisposeAllXraySidecarsAsync(CancellationToken ct = default)
    {
        await _xrayLock.WaitAsync(ct);
        try
        {
            foreach (XraySidecarSession s in _xraySidecars.Values)
            {
                try { s.Dispose(); } catch { }
            }
            _xraySidecars.Clear();
        }
        finally
        {
            _xrayLock.Release();
        }
    }

    private async Task CleanupUnusedXraySidecarsAsync(CancellationToken ct = default)
    {
        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
        var activeIds = new HashSet<Guid>();
        bool anyRouteEnabled = false;
        foreach (NativeRouteState route in _routeStates.Values)
        {
            if (!route.Enabled) continue;
            anyRouteEnabled = true;
            if (!route.ProxyId.HasValue) continue;
            ProxyProfile? found = ProxyStrategyGroupService.ResolveEffectiveProxy(
                route.ProxyId.Value, _config.Proxies, _config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (matchedGroup is not null)
            {
                foreach (ProxyProfile candidate in ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, _config.Proxies))
                {
                    activeIds.Add(candidate.Id);
                }
            }
            else if (found is not null)
            {
                foreach (ProxyProfile candidate in ProxyChainResolver.ResolveFailoverCandidates(found, lookup))
                {
                    activeIds.Add(candidate.Id);
                }
            }
            else
            {
                activeIds.Add(route.ProxyId.Value);
            }
        }

        if (anyRouteEnabled && _config.RoutingRules is not null)
        {
            foreach (RoutingRule rule in _config.RoutingRules)
            {
                if (rule is null || !rule.Enabled || rule.Action != RoutingAction.Proxy || !rule.TargetProxyId.HasValue)
                {
                    continue;
                }
                ProxyProfile? ruleProxy = ProxyStrategyGroupService.ResolveEffectiveProxy(
                    rule.TargetProxyId.Value, _config.Proxies, _config.StrategyGroups, out ProxyStrategyGroup? ruleGroup);
                if (ruleGroup is not null)
                {
                    foreach (ProxyProfile candidate in ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(ruleGroup, _config.Proxies))
                    {
                        activeIds.Add(candidate.Id);
                    }
                }
                else if (ruleProxy is not null)
                {
                    foreach (ProxyProfile candidate in ProxyChainResolver.ResolveFailoverCandidates(ruleProxy, lookup))
                    {
                        activeIds.Add(candidate.Id);
                    }
                }
            }
        }

        await _xrayLock.WaitAsync(ct);
        try
        {
            foreach (Guid id in _xraySidecars.Keys.ToList())
            {
                if (!activeIds.Contains(id))
                {
                    _xraySidecars[id].Dispose();
                    _xraySidecars.Remove(id);
                }
            }
        }
        finally
        {
            _xrayLock.Release();
        }
    }

    private object GetSubscriptionsPayload() => new
    {
        subscriptions = BuildSubscriptionsPayload(Volatile.Read(ref _config))
    };

    private static List<object> BuildSubscriptionsPayload(AppConfig cfg) =>
        (cfg.Subscriptions ?? []).Select(s => (object)new
        {
            id = s.Id.ToString("D"),
            name = string.IsNullOrWhiteSpace(s.Name) ? ProxySubscriptionService.InferDefaultName(s.Url, null) : s.Name,
            groupName = s.GroupName ?? string.Empty,
            nodeCount = s.LastNodeCount,
            lastUpdatedUtc = s.LastUpdatedUtc,
            uploadBytes = s.UploadBytes,
            downloadBytes = s.DownloadBytes,
            totalBytes = s.TotalBytes,
            expireUnixSeconds = s.ExpireUnixSeconds,
            trafficSummary = s.TrafficSummaryText,
            lastError = s.LastError ?? string.Empty
        }).ToList();

    private async Task<object> RefreshSubscriptionsAsync(JsonElement root, CancellationToken ct)
    {
        if (Interlocked.CompareExchange(ref _refreshingSubscriptions, 1, 0) != 0)
        {
            throw new InvalidOperationException(AppLocalization.T(
                "正在更新订阅，请稍候。",
                "Subscription refresh is already in progress."));
        }

        try
        {
            Guid? targetSubId = TryParseGuid(TryGetString(root, "subscriptionId"));
            AppConfig snapshot;
            List<ProxySubscription> targets;

            await _stateLock.WaitAsync(ct);
            try
            {
                snapshot = _configService.Load();
                _config = snapshot;
                AppLocalization.SetLanguage(snapshot.Language);

                List<ProxySubscription> allSubs = snapshot.Subscriptions ?? [];
                if (allSubs.Count == 0)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "AppProxy 中暂无已保存的订阅，请先在桌面端添加。",
                        "No saved subscriptions found in AppProxy config."));
                }

                if (targetSubId.HasValue)
                {
                    ProxySubscription? found = allSubs.FirstOrDefault(s => s.Id == targetSubId.Value)
                        ?? throw new InvalidOperationException("Subscription not found in AppProxy config.");
                    targets = [found.Clone()];
                }
                else
                {
                    targets = allSubs.Select(s => s.Clone()).ToList();
                }
            }
            finally
            {
                _stateLock.Release();
            }

            bool allowXray = XrayCoreManager.ResolveXrayPath(snapshot.XrayCorePath, _baseDir) is not null;
            string? preferredNic = string.IsNullOrWhiteSpace(snapshot.PreferredOutboundInterface)
                ? null
                : snapshot.PreferredOutboundInterface;

            var fetchedResults = new List<(Guid SubId, string SubName, SubscriptionFetchResult? Result, string? Error)>(targets.Count);
            foreach (ProxySubscription sub in targets)
            {
                ct.ThrowIfCancellationRequested();
                ProxyProfile? fetchProxy = sub.FetchProxyId.HasValue
                    ? snapshot.Proxies.FirstOrDefault(p => p.Id == sub.FetchProxyId.Value)?.Clone()
                    : null;
                try
                {
                    SubscriptionFetchResult res = await ProxySubscriptionService.FetchAsync(
                        sub.Url,
                        allowXrayProtocols: allowXray,
                        fetchProxy: fetchProxy,
                        bypassGlobalTun: snapshot.BypassGlobalTun,
                        preferredOutboundInterface: preferredNic,
                        xrayCorePath: snapshot.XrayCorePath,
                        ct: ct);
                    fetchedResults.Add((sub.Id, sub.Name, res, null));
                }
                catch (Exception ex)
                {
                    string safeError = RedactUrlSecrets(ex.Message, sub.Url);
                    fetchedResults.Add((sub.Id, sub.Name, null, safeError));
                }
            }

            int succeeded = 0;
            int failed = 0;
            int totalAdded = 0;
            int totalUpdated = 0;
            int totalRemoved = 0;
            var perSub = new List<object>(fetchedResults.Count);
            object statePayload;

            await _stateLock.WaitAsync(ct);
            try
            {
                AppConfig latest = _configService.Load();
                latest.Subscriptions ??= [];
                latest.Proxies ??= [];

                foreach (var item in fetchedResults)
                {
                    ProxySubscription? liveSub = latest.Subscriptions.FirstOrDefault(s => s.Id == item.SubId);
                    if (liveSub is null)
                    {
                        continue;
                    }

                    if (item.Result is not null)
                    {
                        SubscriptionMergeStats stats = ProxySubscriptionService.MergeIntoProxyList(
                            latest.Proxies, liveSub, item.Result);
                        succeeded++;
                        totalAdded += stats.Added;
                        totalUpdated += stats.Updated;
                        totalRemoved += stats.Removed;
                        perSub.Add(new
                        {
                            id = liveSub.Id.ToString("D"),
                            name = liveSub.Name,
                            ok = true,
                            added = stats.Added,
                            updated = stats.Updated,
                            removed = stats.Removed,
                            error = string.Empty
                        });
                    }
                    else
                    {
                        string safeErr = item.Error ?? "Fetch failed";
                        liveSub.LastError = safeErr;
                        failed++;
                        perSub.Add(new
                        {
                            id = liveSub.Id.ToString("D"),
                            name = liveSub.Name,
                            ok = false,
                            added = 0,
                            updated = 0,
                            removed = 0,
                            error = safeErr
                        });
                    }
                }

                var validIds = latest.Proxies.Select(p => p.Id).ToHashSet();
                if (latest.RoutingRules is not null)
                {
                    foreach (RoutingRule rule in latest.RoutingRules)
                    {
                        if (rule.TargetProxyId is Guid tid && !IsValidProxyOrGroupId(latest, tid))
                        {
                            rule.TargetProxyId = null;
                            rule.TargetProxyName = string.Empty;
                        }
                    }
                }
                if (latest.StrategyGroups is not null)
                {
                    foreach (ProxyStrategyGroup sg in latest.StrategyGroups)
                    {
                        if (sg.SelectedProxyId is Guid selId && !validIds.Contains(selId))
                        {
                            sg.SelectedProxyId = null;
                        }
                    }
                    ProxyStrategyGroupService.SyncGroupActiveNames(latest.StrategyGroups, latest.Proxies);
                }

                _configService.Save(latest);
                _config = latest;
                _lastConfigHash = _configService.TryComputeFileHash();
                await DisposeAllXraySidecarsAsync(ct);

                foreach (var key in _routeStates.Keys.ToList())
                {
                    NativeRouteState st = _routeStates[key];
                    if (st.ProxyId.HasValue && !IsValidProxyOrGroupId(st.ProxyId.Value))
                    {
                        st = st with { ProxyId = null, Enabled = false };
                        _routeStates[key] = st;
                    }
                    _proxyServer.SetRoute(key, BuildServerRoute(st));
                }

                statePayload = BuildStateSnapshot();
            }
            finally
            {
                _stateLock.Release();
            }

            return new
            {
                succeeded,
                failed,
                totalAdded,
                totalUpdated,
                totalRemoved,
                results = perSub,
                state = statePayload
            };
        }
        finally
        {
            Interlocked.Exchange(ref _refreshingSubscriptions, 0);
        }
    }

    private static readonly HashSet<string> TwoLabelPublicSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.cn", "org.cn", "net.cn", "gov.cn", "edu.cn", "ac.cn",
        "co.uk", "org.uk", "ac.uk",
        "co.jp", "ne.jp", "or.jp",
        "com.hk", "com.tw", "com.au", "com.sg", "com.br"
    };

    private static (RoutingRuleType Type, string Pattern) SuggestSiteRule(string rawHost)
    {
        string host = (rawHost ?? string.Empty).Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            string cidr = ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"{ip}/128" : $"{ip}/32";
            return (RoutingRuleType.IpCidr, cidr);
        }

        string[] parts = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 2)
        {
            return (RoutingRuleType.DomainSuffix, host);
        }

        string lastTwo = $"{parts[^2]}.{parts[^1]}";
        if (TwoLabelPublicSuffixes.Contains(lastTwo) && parts.Length >= 3)
        {
            return (RoutingRuleType.DomainSuffix, $"{parts[^3]}.{lastTwo}");
        }
        return (RoutingRuleType.DomainSuffix, lastTwo);
    }

    private static RoutingRule? FindFirstMatchingRule(IReadOnlyList<RoutingRule>? rules, string normalizedHost, IPAddress? ip)
    {
        if (rules is null || rules.Count == 0) return null;
        string? domain = ip is null && !string.IsNullOrEmpty(normalizedHost) ? normalizedHost : null;

        foreach (RoutingRule rule in rules)
        {
            if (rule is null || !rule.Enabled) continue;
            if (!RoutingRule.ValidatePattern(rule.Type, rule.Pattern, out string normPattern, out _)) continue;

            bool matched = rule.Type switch
            {
                RoutingRuleType.DomainExact => domain is not null && string.Equals(domain, normPattern, StringComparison.OrdinalIgnoreCase),
                RoutingRuleType.DomainSuffix => domain is not null &&
                    (string.Equals(domain, normPattern, StringComparison.OrdinalIgnoreCase) ||
                     (domain.Length > normPattern.Length &&
                      domain[domain.Length - normPattern.Length - 1] == '.' &&
                      domain.EndsWith(normPattern, StringComparison.OrdinalIgnoreCase))),
                RoutingRuleType.DomainKeyword => domain is not null && domain.Contains(normPattern, StringComparison.OrdinalIgnoreCase),
                RoutingRuleType.IpCidr => ip is not null && IPNetwork.TryParse(normPattern, out IPNetwork net) && net.Contains(ip),
                _ => false
            };

            if (matched) return rule;
        }
        return null;
    }

    internal static string RedactUrlSecrets(string message, string? subUrl)
    {
        if (string.IsNullOrEmpty(message)) return string.Empty;
        string result = message;
        if (!string.IsNullOrEmpty(subUrl))
        {
            result = result.Replace(subUrl, "[redacted]", StringComparison.OrdinalIgnoreCase);
        }
        result = UrlUserInfoRegex.Replace(result, "$1[redacted]@");
        result = UrlQueryOrFragmentRegex.Replace(result, "$1?[redacted]");
        return result;
    }

    private static string SanitizeRuleComment(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "Browser Extension";
        var sb = new StringBuilder(Math.Min(raw.Length, 200));
        foreach (char ch in raw.Trim())
        {
            if (ch < 0x20) continue;
            sb.Append(ch);
            if (sb.Length >= 200) break;
        }
        return sb.Length == 0 ? "Browser Extension" : sb.ToString();
    }

    private object EvaluateHostForRoute(AppConfig cfg, NativeRouteState routeState, string rawHost)
    {
        string normalizedHost = (rawHost ?? string.Empty).Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        IPAddress? ip = IPAddress.TryParse(normalizedHost, out IPAddress? parsedIp)
            ? (parsedIp.IsIPv4MappedToIPv6 ? parsedIp.MapToIPv4() : parsedIp)
            : null;
        var (suggestedType, suggestedPattern) = SuggestSiteRule(normalizedHost);

        bool hasProxy = routeState.ProxyId.HasValue;
        TrafficRouter router = TrafficRouter.Create(
            routeState.BypassLan,
            routeState.BypassCn,
            cfg.RoutingRules,
            _baseDir);
        RouteDecision decision = router.Evaluate(
            normalizedHost,
            ip,
            isFakeIpDomain: false,
            hasProxy: hasProxy,
            hasRuleTargetProxy: id => IsValidProxyOrGroupId(cfg, id));
        RoutingRule? matched = FindFirstMatchingRule(cfg.RoutingRules, normalizedHost, ip);
        string? decisionTargetId = decision.TargetProxyId is Guid dTid && IsValidProxyOrGroupId(cfg, dTid)
            ? dTid.ToString("D")
            : null;
        string? decisionTargetName = decision.TargetProxyId is Guid dTidName
            ? ResolveProxyOrGroupName(cfg, dTidName)
            : null;
        string? matchedTargetId = matched?.TargetProxyId is Guid mTid && IsValidProxyOrGroupId(cfg, mTid)
            ? mTid.ToString("D")
            : null;
        string? matchedTargetName = matched?.TargetProxyId is Guid mTidName
            ? ResolveProxyOrGroupName(cfg, mTidName)
            : null;

        return new
        {
            host = normalizedHost,
            proxyEnabled = routeState.Enabled,
            suggestedType = suggestedType.ToString(),
            suggestedPattern,
            action = decision.Action.ToString(),
            reason = decision.Reason,
            targetProxyId = decisionTargetId,
            targetProxyName = decisionTargetName,
            matchedRule = matched is null
                ? null
                : new
                {
                    id = matched.Id.ToString("D"),
                    type = matched.Type.ToString(),
                    pattern = matched.Pattern,
                    action = matched.Action.ToString(),
                    targetProxyId = matchedTargetId,
                    targetProxyName = matchedTargetName,
                    comment = matched.Comment ?? string.Empty
                }
        };
    }

    private NativeRouteState GetRouteStateSnapshot(string? routeKey)
    {
        string key = string.IsNullOrWhiteSpace(routeKey) ? BrowserProxyServer.DefaultRouteKey : routeKey.Trim();
        return _routeStates.TryGetValue(key, out NativeRouteState? st)
            ? st
            : _routeStates[BrowserProxyServer.DefaultRouteKey];
    }

    private async Task<object> EvaluateHostAsync(JsonElement root, CancellationToken ct)
    {
        string rawHost = TryGetString(root, "host") ?? string.Empty;
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            throw new InvalidOperationException("host is required.");
        }

        string? routeKey = TryGetString(root, "routeKey");
        await _stateLock.WaitAsync(ct);
        try
        {
            await ReloadConfigIfChangedUnderLockAsync(ct);
            return EvaluateHostForRoute(_config, GetRouteStateSnapshot(routeKey), rawHost);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> SetSiteRuleAsync(JsonElement root, CancellationToken ct)
    {
        string rawPattern = TryGetString(root, "pattern") ?? string.Empty;
        string rawAction = TryGetString(root, "action") ?? string.Empty;
        string? rawType = TryGetString(root, "ruleType");
        Guid? targetProxyId = TryParseGuid(TryGetString(root, "targetProxyId"));
        string comment = SanitizeRuleComment(TryGetString(root, "comment"));
        string evalHost = TryGetString(root, "host") ?? rawPattern;
        string? routeKey = TryGetString(root, "routeKey");

        if (!Enum.TryParse(rawAction, ignoreCase: true, out RoutingAction action))
        {
            throw new InvalidOperationException($"Invalid routing action: {rawAction}");
        }

        if (action != RoutingAction.Proxy)
        {
            targetProxyId = null;
        }

        RoutingRuleType ruleType = !string.IsNullOrWhiteSpace(rawType) &&
                                   Enum.TryParse(rawType, ignoreCase: true, out RoutingRuleType parsedType)
            ? parsedType
            : SuggestSiteRule(rawPattern).Type;

        if (!RoutingRule.ValidatePattern(ruleType, rawPattern, out string normalized, out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        await _stateLock.WaitAsync(ct);
        try
        {
            string? diskHashBefore = _configService.TryComputeFileHash();
            bool externalConfigChanged = !string.Equals(diskHashBefore, _lastConfigHash, StringComparison.Ordinal);
            AppConfig latest = _configService.Load();
            latest.RoutingRules ??= [];

            string? targetProxyName = null;
            if (action == RoutingAction.Proxy && targetProxyId.HasValue)
            {
                IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(latest.Proxies);
                ProxyProfile? targetProxy = ProxyStrategyGroupService.ResolveEffectiveProxy(
                    targetProxyId.Value, latest.Proxies, latest.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
                if (targetProxy is null)
                {
                    throw new InvalidOperationException(matchedGroup is not null
                        ? AppLocalization.T($"策略组「{matchedGroup.Name}」内暂无可用节点。", $"Strategy group \"{matchedGroup.Name}\" has no available nodes.")
                        : "Selected proxy node no longer exists in AppProxy config.");
                }
                _ = ProxyChainResolver.ResolveUpstreamChain(targetProxy, lookup, out string? chainError);
                if (!string.IsNullOrEmpty(chainError))
                {
                    throw new InvalidOperationException(chainError);
                }
                if (ProxyChainResolver.ChainRequiresXray(targetProxy, lookup) &&
                    XrayCoreManager.ResolveXrayPath(latest.XrayCorePath, _baseDir) is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选节点或其前置链路依赖 Xray-core，请先在 AppProxy 设置页配置或下载 xray.exe。",
                        "Selected node or its upstream chain requires Xray-core. Configure or download xray.exe in AppProxy Settings first."));
                }
                targetProxyName = matchedGroup?.Name ?? targetProxy.Name;
            }

            RoutingRule? existing = latest.RoutingRules.FirstOrDefault(r =>
                r.Type == ruleType &&
                string.Equals(r.Pattern, normalized, StringComparison.OrdinalIgnoreCase));

            RoutingRule targetRule;
            if (existing is not null)
            {
                existing.Action = action;
                existing.TargetProxyId = targetProxyId;
                existing.TargetProxyName = targetProxyName ?? string.Empty;
                existing.Enabled = true;
                if (string.IsNullOrWhiteSpace(existing.Comment))
                {
                    existing.Comment = comment;
                }
                latest.RoutingRules.Remove(existing);
                latest.RoutingRules.Insert(0, existing);
                targetRule = existing;
            }
            else
            {
                targetRule = new RoutingRule
                {
                    Enabled = true,
                    Type = ruleType,
                    Pattern = normalized,
                    Action = action,
                    TargetProxyId = targetProxyId,
                    TargetProxyName = targetProxyName ?? string.Empty,
                    Comment = comment
                };
                latest.RoutingRules.Insert(0, targetRule);
            }

            _configService.Save(latest);
            _config = latest;
            _lastConfigHash = _configService.TryComputeFileHash();
            if (externalConfigChanged)
            {
                await DisposeAllXraySidecarsAsync(ct);
            }
            foreach (var key in _routeStates.Keys.ToList())
            {
                NativeRouteState st = _routeStates[key];
                if (externalConfigChanged && st.ProxyId.HasValue && latest.Proxies.All(p => p.Id != st.ProxyId.Value))
                {
                    st = st with { ProxyId = null, Enabled = false };
                    _routeStates[key] = st;
                }
                _proxyServer.SetRoute(key, BuildServerRoute(st));
            }
            await CleanupUnusedXraySidecarsAsync(ct);

            return new
            {
                rule = new
                {
                    id = targetRule.Id.ToString("D"),
                    type = targetRule.Type.ToString(),
                    pattern = targetRule.Pattern,
                    action = targetRule.Action.ToString(),
                    targetProxyId = targetProxyId?.ToString("D"),
                    targetProxyName,
                    comment = targetRule.Comment
                },
                evaluation = EvaluateHostForRoute(latest, GetRouteStateSnapshot(routeKey), evalHost),
                routingRuleCount = latest.RoutingRules?.Count(r => r.Enabled) ?? 0
            };
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> RemoveSiteRuleAsync(JsonElement root, CancellationToken ct)
    {
        Guid? ruleId = TryParseGuid(TryGetString(root, "ruleId"));
        string? rawPattern = TryGetString(root, "pattern");
        string? rawType = TryGetString(root, "ruleType");
        string evalHost = TryGetString(root, "host") ?? rawPattern ?? string.Empty;
        string? routeKey = TryGetString(root, "routeKey");

        await _stateLock.WaitAsync(ct);
        try
        {
            string? diskHashBefore = _configService.TryComputeFileHash();
            bool externalConfigChanged = !string.Equals(diskHashBefore, _lastConfigHash, StringComparison.Ordinal);
            AppConfig latest = _configService.Load();
            latest.RoutingRules ??= [];

            int removedCount = 0;
            if (ruleId.HasValue)
            {
                removedCount = latest.RoutingRules.RemoveAll(r => r.Id == ruleId.Value);
            }
            else if (!string.IsNullOrWhiteSpace(rawPattern))
            {
                RoutingRuleType ruleType = !string.IsNullOrWhiteSpace(rawType) &&
                                           Enum.TryParse(rawType, ignoreCase: true, out RoutingRuleType parsedType)
                    ? parsedType
                    : SuggestSiteRule(rawPattern).Type;
                if (RoutingRule.ValidatePattern(ruleType, rawPattern, out string normalized, out _))
                {
                    removedCount = latest.RoutingRules.RemoveAll(r =>
                        r.Type == ruleType &&
                        string.Equals(r.Pattern, normalized, StringComparison.OrdinalIgnoreCase));
                }
            }

            if (removedCount > 0)
            {
                _configService.Save(latest);
                var validIds = latest.Proxies.Select(p => p.Id).ToHashSet();
                bool cleanedRules = false;
                if (latest.RoutingRules is not null)
                {
                    foreach (RoutingRule rule in latest.RoutingRules)
                    {
                        if (rule.TargetProxyId is Guid tid && !validIds.Contains(tid))
                        {
                            rule.TargetProxyId = null;
                            rule.TargetProxyName = string.Empty;
                            cleanedRules = true;
                        }
                    }
                }
                if (cleanedRules)
                {
                    _configService.Save(latest);
                }
                _config = latest;
                _lastConfigHash = _configService.TryComputeFileHash();
                if (externalConfigChanged)
                {
                    await DisposeAllXraySidecarsAsync(ct);
                }
                foreach (var key in _routeStates.Keys.ToList())
                {
                    NativeRouteState st = _routeStates[key];
                    if (externalConfigChanged && st.ProxyId.HasValue && latest.Proxies.All(p => p.Id != st.ProxyId.Value))
                    {
                        st = st with { ProxyId = null, Enabled = false };
                        _routeStates[key] = st;
                    }
                    _proxyServer.SetRoute(key, BuildServerRoute(st));
                }
            }

            return new
            {
                removed = removedCount > 0,
                evaluation = !string.IsNullOrWhiteSpace(evalHost)
                    ? EvaluateHostForRoute(latest, GetRouteStateSnapshot(routeKey), evalHost)
                    : null,
                routingRuleCount = latest.RoutingRules?.Count(r => r.Enabled) ?? 0
            };
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private object BuildStateSnapshot()
    {
        bool xrayAvailable = XrayCoreManager.ResolveXrayPath(_config.XrayCorePath, _baseDir) is not null;
        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(_config.Proxies);
        var sanitizedProxies = new List<object>();
        if (_config.StrategyGroups is { Count: > 0 })
        {
            ProxyStrategyGroupService.SyncGroupActiveNames(_config.StrategyGroups, _config.Proxies);
            string groupLabel = AppLocalization.T("策略组", "Strategy Groups");
            foreach (ProxyStrategyGroup g in _config.StrategyGroups)
            {
                IReadOnlyList<ProxyProfile> candidates = ProxyStrategyGroupService.GetCandidates(g, _config.Proxies);
                sanitizedProxies.Add(new
                {
                    id = g.Id.ToString("D"),
                    name = g.Name,
                    group = groupLabel,
                    protocol = g.ProtocolDisplay,
                    endpoint = g.StatusDisplay,
                    isStrategyGroup = true,
                    requiresXray = candidates.Any(p => ProxyChainResolver.ChainRequiresXray(p, lookup)),
                    hasChain = false,
                    hasFailover = candidates.Count > 1,
                    latencyMs = g.LastLatencyMs,
                    exitIp = string.Empty,
                    exitCountryCode = string.Empty,
                    exitLocation = string.Empty
                });
            }
        }

        sanitizedProxies.AddRange(_config.Proxies.Select(p => (object)new
        {
            id = p.Id.ToString("D"),
            name = p.Name,
            group = p.GroupName ?? string.Empty,
            protocol = p.ProtocolDisplay,
            endpoint = p.EndpointDisplay,
            isStrategyGroup = false,
            requiresXray = ProxyChainResolver.ChainRequiresXray(p, lookup),
            hasChain = p.UpstreamProxyId.HasValue && lookup.ContainsKey(p.UpstreamProxyId.Value),
            hasFailover = p.FailoverProxyId.HasValue && lookup.ContainsKey(p.FailoverProxyId.Value),
            latencyMs = p.LastLatencyMs,
            exitIp = p.ExitIp ?? string.Empty,
            exitCountryCode = p.ExitCountryCode ?? string.Empty,
            exitLocation = p.ExitLocation ?? string.Empty
        }));

        return new
        {
            version = ResolveVersion(),
            language = AppLocalization.NormalizeLanguageSetting(_config.Language),
            bypassGlobalTun = _config.BypassGlobalTun,
            xrayAvailable,
            cnRules = CnRulesManager.GetStatus(_baseDir),
            routingRuleCount = _config.RoutingRules?.Count(r => r.Enabled) ?? 0,
            proxies = sanitizedProxies,
            subscriptions = BuildSubscriptionsPayload(_config),
            activeRoute = _routeStates[BrowserProxyServer.DefaultRouteKey],
            containerRoutes = BuildContainerRoutesPayload(),
            localProxy = BuildLocalProxyInfo(BrowserProxyServer.DefaultRouteKey),
            stats = _proxyServer.GetStats()
        };
    }

    private object BuildLocalProxyInfo(string routeKey) => new
    {
        host = "127.0.0.1",
        port = _proxyServer.Port,
        username = _proxyServer.FormatUsername(routeKey),
        password = _proxyServer.Password
    };

    private Dictionary<string, object> BuildContainerRoutesPayload()
    {
        var map = new Dictionary<string, object>(StringComparer.Ordinal);
        foreach (var kv in _routeStates)
        {
            if (string.Equals(kv.Key, BrowserProxyServer.DefaultRouteKey, StringComparison.Ordinal)) continue;
            map[kv.Key] = new
            {
                route = kv.Value,
                username = _proxyServer.FormatUsername(kv.Key)
            };
        }
        return map;
    }

    private static string? TryGetString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static bool? TryGetBool(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) &&
        (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False)
            ? el.GetBoolean()
            : null;

    private static Guid? TryParseGuid(string? raw) =>
        Guid.TryParse(raw, out Guid g) ? g : null;

    private static string ResolveVersion()
    {
        Assembly asm = typeof(NativeMessagingHostRunner).Assembly;
        string? infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            int plus = infoVer.IndexOf('+');
            return (plus >= 0 ? infoVer[..plus] : infoVer).Trim();
        }
        Version? v = asm.GetName().Version;
        return v is not null ? $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}" : "1.0.0";
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _proxyServer.Dispose();

        try
        {
            _xrayLock.Wait();
            try
            {
                foreach (XraySidecarSession s in _xraySidecars.Values)
                {
                    try { s.Dispose(); } catch { }
                }
                _xraySidecars.Clear();
            }
            finally
            {
                _xrayLock.Release();
            }
        }
        catch (ObjectDisposedException)
        {
        }

        try { _probeSlots.Dispose(); } catch { }
        try { _stateLock.Dispose(); } catch { }
        try { _xrayLock.Dispose(); } catch { }
    }
}
