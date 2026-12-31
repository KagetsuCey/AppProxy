using System.Net;
using System.Security.Cryptography;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record SharedProxySettings(
    int Port,
    Guid? ProxyNodeId,
    bool BypassCn,
    bool AllowLan,
    bool RequireAuth,
    string Username,
    string Password);

/// <summary>
/// Manages an optional local/LAN mixed (HTTP CONNECT + SOCKS5) proxy powered by BrowserProxyServer,
/// reusing AppProxy's TrafficRouter (Bypass CN + custom rules), BypassGlobalTun, and XraySidecarSession
/// for CLI tools, Git, WSL, IDEs, and devices that cannot be DLL-injected.
/// </summary>
public sealed class SharedProxyHostService : IDisposable
{
    private readonly SemaphoreSlim _xrayLock = new(1, 1);
    private readonly Dictionary<Guid, XraySidecarSession> _xraySidecars = new();
    private readonly object _lock = new();

    private BrowserProxyServer? _server;
    private AppConfig? _activeConfig;
    private string? _activeBaseDir;
    private SharedProxySettings? _activeSettings;
    private bool _effectiveRequireAuth;
    private string _effectiveUsername = string.Empty;
    private string _effectivePassword = string.Empty;
    private int _disposed;
    private long _routeGeneration;

    public bool IsRunning
    {
        get { lock (_lock) return _server is not null; }
    }

    public int ListeningPort
    {
        get { lock (_lock) return _server?.Port ?? 0; }
    }

    public bool EffectiveRequireAuth
    {
        get { lock (_lock) return _effectiveRequireAuth; }
    }

    public string EffectiveUsername
    {
        get { lock (_lock) return _effectiveUsername; }
    }

    public string EffectivePassword
    {
        get { lock (_lock) return _effectivePassword; }
    }

    public IPAddress ListenAddress
    {
        get { lock (_lock) return _server?.ListenAddress ?? IPAddress.Loopback; }
    }

    public void Start(SharedProxySettings settings, AppConfig config, string? baseDir = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        ValidateSettings(settings, config, baseDir);

        bool requireAuth = settings.AllowLan || settings.RequireAuth;
        string username = requireAuth
            ? (!string.IsNullOrWhiteSpace(settings.Username) ? settings.Username.Trim() : "appproxy")
            : string.Empty;
        string password = requireAuth
            ? (!string.IsNullOrWhiteSpace(settings.Password) ? settings.Password : RandomNumberGenerator.GetHexString(16))
            : string.Empty;

        BrowserProxyRoute route = BuildRoute(settings, config, baseDir);
        var options = new BrowserProxyServerOptions(
            ListenAddress: settings.AllowLan ? IPAddress.Any : IPAddress.Loopback,
            ListenPort: settings.Port,
            RequireAuth: requireAuth,
            Username: requireAuth ? username : null,
            Password: requireAuth ? password : null);

        lock (_lock)
        {
            BrowserProxyServer newServer;
            if (_server is not null && (settings.Port == 0 || _server.Port != settings.Port))
            {
                // Bind the new port before tearing down the existing listener so port conflicts preserve service.
                newServer = new BrowserProxyServer(route, options);
                _server.Dispose();
            }
            else
            {
                StopInternal();
                try
                {
                    newServer = new BrowserProxyServer(route, options);
                }
                catch
                {
                    DisposeAllXraySidecars();
                    throw;
                }
            }

            Interlocked.Increment(ref _routeGeneration);
            DisposeAllXraySidecars();

            _server = newServer;
            _activeConfig = config;
            _activeBaseDir = baseDir;
            _activeSettings = settings;
            _effectiveRequireAuth = requireAuth;
            _effectiveUsername = username;
            _effectivePassword = password;
        }
    }

    public void UpdateRouting(SharedProxySettings settings, AppConfig config, string? baseDir = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(config);

        bool needsRestart;
        lock (_lock)
        {
            if (_server is null || _activeSettings is null)
            {
                return;
            }

            needsRestart =
                _activeSettings.Port != settings.Port ||
                _activeSettings.AllowLan != settings.AllowLan ||
                _activeSettings.RequireAuth != settings.RequireAuth ||
                !string.Equals(_activeSettings.Username ?? string.Empty, settings.Username ?? string.Empty, StringComparison.Ordinal) ||
                !string.Equals(_activeSettings.Password ?? string.Empty, settings.Password ?? string.Empty, StringComparison.Ordinal);

            if (!needsRestart)
            {
                ValidateSettings(settings, config, baseDir);
                Interlocked.Increment(ref _routeGeneration);
                DisposeAllXraySidecars();
                _activeConfig = config;
                _activeBaseDir = baseDir;
                _activeSettings = settings;
                _server.SetRoute(BrowserProxyServer.DefaultRouteKey, BuildRoute(settings, config, baseDir));
            }
        }

        if (needsRestart)
        {
            Start(settings, config, baseDir);
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            StopInternal();
        }
        DisposeAllXraySidecars();
    }

    public BrowserProxyCounters? GetCounters()
    {
        lock (_lock)
        {
            return _server?.GetCounters();
        }
    }

    public BrowserProxyStats? GetStats()
    {
        lock (_lock)
        {
            return _server?.GetStats();
        }
    }

    public static string BuildCliCommand(
        string shellKind,
        int port,
        bool requireAuth,
        string? username,
        string? password)
    {
        string authPrefix = requireAuth && !string.IsNullOrEmpty(username)
            ? $"{Uri.EscapeDataString(username)}:{Uri.EscapeDataString(password ?? string.Empty)}@"
            : string.Empty;
        string httpUrl = $"http://{authPrefix}127.0.0.1:{port}";
        string socksUrl = $"socks5h://{authPrefix}127.0.0.1:{port}";

        return (shellKind ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "bash" or "sh" or "wsl" =>
                $"export http_proxy=\"{httpUrl}\" https_proxy=\"{httpUrl}\" all_proxy=\"{socksUrl}\"",
            "git" =>
                $"git config --global http.proxy \"{httpUrl}\" && git config --global https.proxy \"{httpUrl}\"",
            _ =>
                $"$env:HTTP_PROXY=\"{httpUrl}\"; $env:HTTPS_PROXY=\"{httpUrl}\"; $env:ALL_PROXY=\"{socksUrl}\""
        };
    }

    private static void ValidateSettings(SharedProxySettings settings, AppConfig config, string? baseDir)
    {
        if (settings.Port != 0 && settings.Port is < 1024 or > 65535)
        {
            throw new ArgumentOutOfRangeException(
                nameof(settings),
                AppLocalization.T("共享代理端口必须在 1024–65535 之间。", "Shared proxy port must be between 1024 and 65535."));
        }

        if ((settings.AllowLan || settings.RequireAuth) && !string.IsNullOrWhiteSpace(settings.Username))
        {
            string trimmedUser = settings.Username.Trim();
            foreach (char ch in trimmedUser)
            {
                if (ch < 0x21 || ch > 0x7E || ch == ':')
                {
                    throw new ArgumentException(
                        AppLocalization.T(
                            "用户名不能包含冒号 (:) 或空白控制字符。",
                            "Username cannot contain ':' or whitespace/control characters."),
                        nameof(settings));
                }
            }
        }

        if (settings.ProxyNodeId.HasValue)
        {
            IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(config.Proxies);
            ProxyProfile? proxy = ProxyStrategyGroupService.ResolveEffectiveProxy(
                settings.ProxyNodeId.Value, config.Proxies, config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (proxy is not null)
            {
                _ = ProxyChainResolver.ResolveUpstreamChain(proxy, lookup, out string? chainError);
                if (!string.IsNullOrEmpty(chainError))
                {
                    throw new InvalidOperationException(chainError);
                }

                if (ProxyChainResolver.ChainRequiresXray(proxy, lookup) &&
                    XrayCoreManager.ResolveXrayPath(config.XrayCorePath, baseDir) is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选节点或其前置链路依赖 Xray-core，请先配置或下载 xray.exe。",
                        "Selected node or its upstream chain requires Xray-core. Configure or download xray.exe first."));
                }
            }
            else if (matchedGroup is not null)
            {
                throw new InvalidOperationException(AppLocalization.T(
                    $"策略组「{matchedGroup.Name}」内暂无可用节点。",
                    $"Strategy group \"{matchedGroup.Name}\" has no available nodes."));
            }
        }
    }

    private BrowserProxyRoute BuildRoute(SharedProxySettings settings, AppConfig config, string? baseDir)
    {
        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(config.Proxies);
        ProxyProfile? proxy = null;
        IReadOnlyList<ProxyProfile>? failoverCandidates = null;
        IReadOnlyList<ProxyProfile>? upstreamHops = null;
        Dictionary<Guid, IReadOnlyList<ProxyProfile>>? upstreamChainsById = null;

        if (settings.ProxyNodeId.HasValue)
        {
            ProxyProfile? found = ProxyStrategyGroupService.ResolveEffectiveProxy(
                settings.ProxyNodeId.Value, config.Proxies, config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (found is not null)
            {
                IReadOnlyList<ProxyProfile> candidates = matchedGroup is not null
                    ? ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, config.Proxies)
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

        TrafficRouter router = TrafficRouter.Create(
            bypassLan: true,
            bypassCn: settings.BypassCn,
            customRules: config.RoutingRules,
            baseDir: baseDir);
        string? preferredNic = string.IsNullOrWhiteSpace(config.PreferredOutboundInterface)
            ? null
            : config.PreferredOutboundInterface;

        return new BrowserProxyRoute(
            proxy,
            router,
            config.BypassGlobalTun,
            config.BypassGlobalTun,
            preferredNic,
            ResolveXrayTransportAsync,
            UpstreamHops: upstreamHops,
            FailoverCandidates: failoverCandidates,
            FailoverTimeoutSeconds: proxy?.FailoverTimeoutSeconds ?? 5,
            UpstreamChainsByProxyId: upstreamChainsById,
            RuleTargetsByProxyId: RoutingRulePresetService.BuildBrowserRuleTargets(config));
    }

    private async Task<(ProxyProfile TransportProxy, bool EffectiveBypassTun)> ResolveXrayTransportAsync(
        ProxyProfile proxy,
        CancellationToken ct)
    {
        await _xrayLock.WaitAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            long genBefore = Volatile.Read(ref _routeGeneration);

            if (_xraySidecars.TryGetValue(proxy.Id, out XraySidecarSession? existing))
            {
                if (existing.IsAlive)
                {
                    return (existing.PrimaryLocalSocksProfile, false);
                }
                try { existing.Dispose(); } catch { }
                _xraySidecars.Remove(proxy.Id);
            }

            AppConfig cfg;
            string? baseDir;
            lock (_lock)
            {
                cfg = _activeConfig ?? throw new InvalidOperationException("Shared proxy is not running.");
                baseDir = _activeBaseDir;
            }

            string? xrayExe = XrayCoreManager.ResolveXrayPath(cfg.XrayCorePath, baseDir)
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

            if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _routeGeneration) != genBefore)
            {
                try { session.Dispose(); } catch { }
                throw new OperationCanceledException("Shared proxy was stopped or reconfigured while starting Xray-core.");
            }

            _xraySidecars[proxy.Id] = session;
            return (session.PrimaryLocalSocksProfile, false);
        }
        finally
        {
            _xrayLock.Release();
        }
    }

    private void StopInternal()
    {
        _server?.Dispose();
        _server = null;
        _activeSettings = null;
        _effectiveRequireAuth = false;
        _effectiveUsername = string.Empty;
        _effectivePassword = string.Empty;
    }

    private void DisposeAllXraySidecars()
    {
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
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Interlocked.Increment(ref _routeGeneration);
        Stop();
    }
}
