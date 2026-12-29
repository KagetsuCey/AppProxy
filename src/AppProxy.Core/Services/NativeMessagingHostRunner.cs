using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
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

    private readonly string? _baseDir;
    private readonly ConfigService _configService;
    private readonly BrowserProxyServer _proxyServer;
    private readonly SemaphoreSlim _stateLock = new(1, 1);
    private readonly SemaphoreSlim _xrayLock = new(1, 1);
    private readonly SemaphoreSlim _probeSlots = new(8, 8);
    private readonly Dictionary<Guid, XraySidecarSession> _xraySidecars = new();
    private readonly Dictionary<string, NativeRouteState> _routeStates = new(StringComparer.Ordinal);
    private AppConfig _config;
    private int _updatingCnRules;
    private int _disposed;

    public int LocalProxyPort => _proxyServer.Port;

    public NativeMessagingHostRunner(string? baseDir = null)
    {
        _baseDir = baseDir;
        _configService = new ConfigService(AppPaths.GetConfigFilePath(baseDir));
        _config = _configService.Load();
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

                Task task = Task.Run(async () =>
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
                "getState" => await GetStateAsync(),
                "reloadConfig" => await ReloadConfigAsync(),
                "setRoute" => await SetRouteAsync(root),
                "clearContainerRoute" => await ClearContainerRouteAsync(root),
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

    private async Task<object> GetStateAsync()
    {
        await _stateLock.WaitAsync();
        try
        {
            return BuildStateSnapshot();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<object> ReloadConfigAsync()
    {
        await _stateLock.WaitAsync();
        try
        {
            _config = _configService.Load();
            AppLocalization.SetLanguage(_config.Language);

            // Rebuild Xray sidecars lazily on next request so edited node credentials or TUN settings take effect.
            await DisposeAllXraySidecarsAsync();

            foreach (var key in _routeStates.Keys.ToList())
            {
                NativeRouteState st = _routeStates[key];
                if (st.ProxyId.HasValue && _config.Proxies.All(p => p.Id != st.ProxyId.Value))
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

    private async Task<object> SetRouteAsync(JsonElement root)
    {
        string routeKey = TryGetString(root, "routeKey") ?? BrowserProxyServer.DefaultRouteKey;
        if (string.IsNullOrWhiteSpace(routeKey)) routeKey = BrowserProxyServer.DefaultRouteKey;

        bool enabled = TryGetBool(root, "enabled") ?? false;
        bool bypassCn = TryGetBool(root, "bypassCn") ?? false;
        bool bypassLan = TryGetBool(root, "bypassLan") ?? true;
        Guid? proxyId = TryParseGuid(TryGetString(root, "proxyId"));

        await _stateLock.WaitAsync();
        try
        {
            if (enabled && proxyId.HasValue)
            {
                ProxyProfile? proxy = _config.Proxies.FirstOrDefault(p => p.Id == proxyId.Value)
                    ?? throw new InvalidOperationException("Selected proxy node no longer exists in AppProxy config.");
                if (proxy.RequiresXrayCore && XrayCoreManager.ResolveXrayPath(_config.XrayCorePath, _baseDir) is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选节点依赖 Xray-core，请先在 AppProxy 设置页配置或下载 xray.exe。",
                        "Selected node requires Xray-core. Configure or download xray.exe in AppProxy Settings first."));
                }
            }

            var state = new NativeRouteState(routeKey, enabled, proxyId, bypassCn, bypassLan);
            _routeStates[routeKey] = state;
            _proxyServer.SetRoute(routeKey, BuildServerRoute(state));
            await CleanupUnusedXraySidecarsAsync();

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

    private async Task<object> ClearContainerRouteAsync(JsonElement root)
    {
        string routeKey = TryGetString(root, "routeKey") ?? string.Empty;
        if (string.IsNullOrWhiteSpace(routeKey) ||
            string.Equals(routeKey, BrowserProxyServer.DefaultRouteKey, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("A non-default container routeKey is required.");
        }

        await _stateLock.WaitAsync();
        try
        {
            _routeStates.Remove(routeKey);
            _proxyServer.RemoveRoute(routeKey);
            await CleanupUnusedXraySidecarsAsync();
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
        AppConfig cfg;
        await _stateLock.WaitAsync(ct);
        try
        {
            ProxyProfile original = _config.Proxies.FirstOrDefault(p => p.Id == proxyId)
                ?? throw new InvalidOperationException("Proxy node not found.");
            proxyClone = original.Clone();
            cfg = _config;
        }
        finally
        {
            _stateLock.Release();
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
                cfg.XrayCorePath);
        }
        finally
        {
            _probeSlots.Release();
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
        AppConfig cfg;
        await _stateLock.WaitAsync(ct);
        try
        {
            ProxyProfile original = _config.Proxies.FirstOrDefault(p => p.Id == proxyId)
                ?? throw new InvalidOperationException("Proxy node not found.");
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
                cfg.XrayCorePath);
        }
        finally
        {
            _probeSlots.Release();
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
        ProxyProfile? proxy = state.Enabled && state.ProxyId.HasValue
            ? _config.Proxies.FirstOrDefault(p => p.Id == state.ProxyId.Value)?.Clone()
            : null;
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

        return new BrowserProxyRoute(
            proxy,
            router,
            _config.BypassGlobalTun,
            _config.BypassGlobalTun,
            preferredNic,
            ResolveXrayTransportAsync);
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

            XraySidecarSession session = await XraySidecarSession.StartSingleAsync(
                xrayExe, proxy, cfg.BypassGlobalTun, preferredNic, ct);
            _xraySidecars[proxy.Id] = session;
            return (session.PrimaryLocalSocksProfile, false);
        }
        finally
        {
            _xrayLock.Release();
        }
    }

    private async Task DisposeAllXraySidecarsAsync()
    {
        await _xrayLock.WaitAsync();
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

    private async Task CleanupUnusedXraySidecarsAsync()
    {
        var activeIds = _routeStates.Values
            .Where(s => s.Enabled && s.ProxyId.HasValue)
            .Select(s => s.ProxyId!.Value)
            .ToHashSet();

        await _xrayLock.WaitAsync();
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

    private object BuildStateSnapshot()
    {
        bool xrayAvailable = XrayCoreManager.ResolveXrayPath(_config.XrayCorePath, _baseDir) is not null;
        var sanitizedProxies = _config.Proxies.Select(p => new
        {
            id = p.Id.ToString("D"),
            name = p.Name,
            group = p.GroupName ?? string.Empty,
            protocol = p.ProtocolDisplay,
            endpoint = p.EndpointDisplay,
            requiresXray = p.RequiresXrayCore,
            latencyMs = p.LastLatencyMs,
            exitIp = p.ExitIp ?? string.Empty,
            exitCountryCode = p.ExitCountryCode ?? string.Empty,
            exitLocation = p.ExitLocation ?? string.Empty
        }).ToList();

        return new
        {
            version = ResolveVersion(),
            language = AppLocalization.NormalizeLanguageSetting(_config.Language),
            bypassGlobalTun = _config.BypassGlobalTun,
            xrayAvailable,
            cnRules = CnRulesManager.GetStatus(_baseDir),
            routingRuleCount = _config.RoutingRules?.Count(r => r.Enabled) ?? 0,
            proxies = sanitizedProxies,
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
