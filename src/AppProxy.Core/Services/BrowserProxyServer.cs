using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record BrowserProxyRuleTarget(
    ProxyProfile Proxy,
    IReadOnlyList<ProxyProfile>? UpstreamHops = null,
    IReadOnlyList<ProxyProfile>? FailoverCandidates = null,
    int FailoverTimeoutSeconds = 5,
    IReadOnlyDictionary<Guid, IReadOnlyList<ProxyProfile>>? UpstreamChainsByProxyId = null);

public sealed record BrowserProxyRoute(
    ProxyProfile? Proxy,
    TrafficRouter Router,
    bool BypassGlobalTun,
    bool DirectBypassGlobalTun,
    string? PreferredOutboundInterface,
    Func<ProxyProfile, CancellationToken, Task<(ProxyProfile TransportProxy, bool EffectiveBypassTun)>>? XrayTransportResolver = null,
    IReadOnlyList<ProxyProfile>? UpstreamHops = null,
    IReadOnlyList<ProxyProfile>? FailoverCandidates = null,
    int FailoverTimeoutSeconds = 5,
    IReadOnlyDictionary<Guid, IReadOnlyList<ProxyProfile>>? UpstreamChainsByProxyId = null,
    IReadOnlyDictionary<Guid, BrowserProxyRuleTarget>? RuleTargetsByProxyId = null);

public sealed record BrowserProxyRequestLog(
    DateTime TimestampUtc,
    string Host,
    int Port,
    string Action,
    string Reason,
    string RouteKey);

public readonly record struct BrowserProxyCounters(
    int ActiveConnections,
    long TotalConnections,
    long DirectCount,
    long ProxyCount,
    long RejectedCount);

public sealed record BrowserProxyStats(
    int ActiveConnections,
    long TotalConnections,
    long DirectCount,
    long ProxyCount,
    long RejectedCount,
    IReadOnlyList<BrowserProxyRequestLog> RecentRequests);

public sealed record BrowserProxyServerOptions(
    IPAddress? ListenAddress = null,
    int ListenPort = 0,
    bool RequireAuth = true,
    string? Username = null,
    string? Password = null);

/// <summary>
/// Loopback-only (or auth-enforced LAN) dual-protocol (HTTP/HTTPS CONNECT + RFC 1928/1929 SOCKS5) forwarding proxy
/// with per-session cryptographic credentials, self-loop protection, and route-key multiplexing
/// (supporting Chromium fixed_servers HTTP auth, Firefox multi-container SOCKS5 routing, and CLI shared proxy mode).
/// </summary>
public sealed class BrowserProxyServer : IDisposable
{
    public const string DefaultRouteKey = "default";
    private const int MaxHttpHeaderBytes = 64 * 1024;
    private const int MaxRecentLogs = 25;
    private const int MaxRouteKeyLength = 128;

    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _connectionSlots = new(256, 256);
    private readonly ConcurrentDictionary<string, BrowserProxyRoute> _routes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ProxyFailoverState> _routeFailoverStates = new(StringComparer.Ordinal);
    private readonly byte[] _tokenBytes;
    private readonly byte[] _passwordBytes;
    private readonly Queue<BrowserProxyRequestLog> _recentLogs = new(MaxRecentLogs);
    private readonly object _logLock = new();

    private int _activeConnections;
    private long _totalConnections;
    private long _directCount;
    private long _proxyCount;
    private long _rejectedCount;
    private int _disposed;

    private static readonly object LocalIpCacheLock = new();
    private static HashSet<IPAddress> _cachedLocalIps = new();
    private static long _cachedLocalIpsEpoch = -1;
    private static DateTime _cachedLocalIpsUtc = DateTime.MinValue;

    public IPAddress ListenAddress { get; }
    public bool RequireAuth { get; }
    public int Port { get; }
    public string Token { get; }
    public string Password { get; }
    internal Func<string, CancellationToken, Task<IPAddress[]>>? DnsResolverOverride { get; set; }

    public BrowserProxyServer(BrowserProxyRoute? initialDefaultRoute = null)
        : this(initialDefaultRoute, options: null)
    {
    }

    public BrowserProxyServer(BrowserProxyRoute? initialDefaultRoute, BrowserProxyServerOptions? options)
    {
        ListenAddress = options?.ListenAddress ?? IPAddress.Loopback;
        // Security invariant: non-loopback (LAN) listeners MUST always require authentication.
        RequireAuth = !IPAddress.IsLoopback(ListenAddress) || (options?.RequireAuth ?? true);

        if (RequireAuth && !string.IsNullOrEmpty(options?.Username))
        {
            ValidateUsername(options.Username);
        }

        Token = !string.IsNullOrEmpty(options?.Username)
            ? options.Username
            : RandomNumberGenerator.GetHexString(16);
        Password = !string.IsNullOrEmpty(options?.Password)
            ? options.Password
            : RandomNumberGenerator.GetHexString(32);
        _tokenBytes = Encoding.UTF8.GetBytes(Token);
        _passwordBytes = Encoding.UTF8.GetBytes(Password);

        if (initialDefaultRoute is not null)
        {
            _routes[DefaultRouteKey] = initialDefaultRoute;
        }
        else
        {
            _routes[DefaultRouteKey] = new BrowserProxyRoute(
                Proxy: null,
                Router: TrafficRouter.CreateFromData(bypassLan: true, bypassCn: false, customRules: null, cnData: null),
                BypassGlobalTun: true,
                DirectBypassGlobalTun: true,
                PreferredOutboundInterface: null);
        }

        int listenPort = options?.ListenPort ?? 0;
        _listener = new TcpListener(ListenAddress, listenPort);
        _listener.Start(128);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

        _ = AcceptLoopAsync(_cts.Token);
    }

    public string FormatUsername(string? routeKey = null)
    {
        string normalized = NormalizeRouteKey(routeKey);
        return string.Equals(normalized, DefaultRouteKey, StringComparison.Ordinal)
            ? Token
            : $"{Token}:{normalized}";
    }

    public void SetRoute(string routeKey, BrowserProxyRoute route)
    {
        ArgumentNullException.ThrowIfNull(route);
        string normalized = NormalizeRouteKey(routeKey);
        _routes[normalized] = route;
        _routeFailoverStates[normalized] = new ProxyFailoverState();
    }

    public bool RemoveRoute(string routeKey)
    {
        string normalized = NormalizeRouteKey(routeKey);
        if (string.Equals(normalized, DefaultRouteKey, StringComparison.Ordinal))
        {
            return false;
        }
        _routeFailoverStates.TryRemove(normalized, out _);
        return _routes.TryRemove(normalized, out _);
    }

    public BrowserProxyRoute GetEffectiveRoute(string routeKey)
    {
        if (_routes.TryGetValue(routeKey, out BrowserProxyRoute? specific))
        {
            return specific;
        }
        return _routes[DefaultRouteKey];
    }

    public BrowserProxyCounters GetCounters() => new(
        Volatile.Read(ref _activeConnections),
        Interlocked.Read(ref _totalConnections),
        Interlocked.Read(ref _directCount),
        Interlocked.Read(ref _proxyCount),
        Interlocked.Read(ref _rejectedCount));

    public BrowserProxyStats GetStats()
    {
        BrowserProxyRequestLog[] recent;
        lock (_logLock)
        {
            recent = [.. _recentLogs];
        }
        return new BrowserProxyStats(
            Volatile.Read(ref _activeConnections),
            Interlocked.Read(ref _totalConnections),
            Interlocked.Read(ref _directCount),
            Interlocked.Read(ref _proxyCount),
            Interlocked.Read(ref _rejectedCount),
            recent);
    }

    public static void ValidateUsername(string username)
    {
        if (string.IsNullOrEmpty(username))
        {
            throw new ArgumentException("Username cannot be empty.", nameof(username));
        }
        foreach (char ch in username)
        {
            if (ch < 0x21 || ch > 0x7E || ch == ':')
            {
                throw new ArgumentException("Username cannot contain ':' or whitespace/control characters.", nameof(username));
            }
        }
    }

    private static string NormalizeRouteKey(string? routeKey)
    {
        if (string.IsNullOrWhiteSpace(routeKey))
        {
            return DefaultRouteKey;
        }
        string trimmed = routeKey.Trim();
        if (trimmed.Length > MaxRouteKeyLength)
        {
            throw new ArgumentException($"Route key exceeds {MaxRouteKeyLength} characters.", nameof(routeKey));
        }
        foreach (char ch in trimmed)
        {
            if (ch < 0x21 || ch > 0x7E || ch == ':')
            {
                throw new ArgumentException("Route key contains invalid characters.", nameof(routeKey));
            }
        }
        return trimmed;
    }

    private bool TryAuthenticateAndParseRoute(string username, string password, out string routeKey)
    {
        routeKey = DefaultRouteKey;
        byte[] passBytes = Encoding.UTF8.GetBytes(password);
        if (!CryptographicOperations.FixedTimeEquals(passBytes, _passwordBytes))
        {
            return false;
        }

        byte[] userBytes = Encoding.UTF8.GetBytes(username);
        if (CryptographicOperations.FixedTimeEquals(userBytes, _tokenBytes))
        {
            routeKey = DefaultRouteKey;
            return true;
        }

        if (userBytes.Length > _tokenBytes.Length + 1 &&
            userBytes[_tokenBytes.Length] == (byte)':' &&
            CryptographicOperations.FixedTimeEquals(userBytes.AsSpan(0, _tokenBytes.Length), _tokenBytes))
        {
            string candidate = Encoding.UTF8.GetString(userBytes.AsSpan(_tokenBytes.Length + 1));
            if (candidate.Length == 0 || candidate.Length > MaxRouteKeyLength)
            {
                return false;
            }
            foreach (char ch in candidate)
            {
                if (ch < 0x21 || ch > 0x7E || ch == ':')
                {
                    return false;
                }
            }
            routeKey = candidate;
            return true;
        }

        return false;
    }

    private static IPAddress? GetClientIp(TcpClient client)
    {
        try
        {
            if (client.Client.RemoteEndPoint is IPEndPoint ep)
            {
                return ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
            }
        }
        catch
        {
        }
        return null;
    }

    private static bool IsLocalInterfaceIp(IPAddress ip)
    {
        IPAddress norm = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        long epoch = PhysicalNetworkSelector.NetworkEpoch;
        DateTime now = DateTime.UtcNow;

        lock (LocalIpCacheLock)
        {
            if (_cachedLocalIpsEpoch != epoch || (now - _cachedLocalIpsUtc) > TimeSpan.FromSeconds(5))
            {
                var set = new HashSet<IPAddress>();
                try
                {
                    foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                        {
                            IPAddress a = ua.Address.IsIPv4MappedToIPv6 ? ua.Address.MapToIPv4() : ua.Address;
                            set.Add(a);
                        }
                    }
                }
                catch
                {
                }
                _cachedLocalIps = set;
                _cachedLocalIpsEpoch = epoch;
                _cachedLocalIpsUtc = now;
            }
            return _cachedLocalIps.Contains(norm);
        }
    }

    internal bool IsTargetBlockedForClient(
        IPAddress? clientIp,
        string host,
        int port,
        IPAddress? preResolvedIp,
        out string reason)
    {
        string trimmed = (host ?? string.Empty).Trim().Trim('[', ']');
        IPAddress? ip = preResolvedIp;
        if (ip is null && IPAddress.TryParse(trimmed, out IPAddress? parsed))
        {
            ip = parsed;
        }

        if (port == Port)
        {
            if (ip is not null)
            {
                if (IsLocalOrUnspecifiedAddress(ip) || (!IPAddress.IsLoopback(ListenAddress) && IsLocalInterfaceIp(ip)))
                {
                    reason = "SelfLoop";
                    return true;
                }
            }
            else if (OutboundSocketConnector.IsLoopbackHostOrIp(trimmed))
            {
                reason = "SelfLoop";
                return true;
            }
        }

        if (ip is not null && IsUnspecifiedAddress(ip))
        {
            reason = "UnspecifiedAddressBlocked";
            return true;
        }

        bool isLoopbackClient = clientIp is not null && IPAddress.IsLoopback(clientIp);
        if (!isLoopbackClient)
        {
            if (ip is not null)
            {
                if (IsLocalOrUnspecifiedAddress(ip))
                {
                    reason = "RemoteLoopbackBlocked";
                    return true;
                }
            }
            else if (OutboundSocketConnector.IsLoopbackHostOrIp(trimmed))
            {
                reason = "RemoteLoopbackBlocked";
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    private static bool IsUnspecifiedAddress(IPAddress ip)
    {
        IPAddress norm = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        return IPAddress.Any.Equals(norm) || IPAddress.IPv6Any.Equals(norm);
    }

    private static bool IsLoopbackDomainName(string host)
    {
        string trimmed = (host ?? string.Empty).Trim().Trim('[', ']').TrimEnd('.');
        return string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase) ||
               trimmed.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsLocalOrUnspecifiedAddress(IPAddress ip)
    {
        IPAddress norm = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        return IPAddress.IsLoopback(norm) || IPAddress.Any.Equals(norm) || IPAddress.IPv6Any.Equals(norm);
    }

    private void RecordRequest(string host, int port, RouteDecision decision, string routeKey)
    {
        switch (decision.Action)
        {
            case RoutingAction.Reject:
                Interlocked.Increment(ref _rejectedCount);
                break;
            case RoutingAction.Direct:
                Interlocked.Increment(ref _directCount);
                break;
            default:
                Interlocked.Increment(ref _proxyCount);
                break;
        }

        var entry = new BrowserProxyRequestLog(
            DateTime.UtcNow,
            host,
            port,
            decision.Action.ToString(),
            decision.Reason,
            routeKey);
        lock (_logLock)
        {
            if (_recentLogs.Count >= MaxRecentLogs)
            {
                _recentLogs.Dequeue();
            }
            _recentLogs.Enqueue(entry);
        }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                continue;
            }

            bool acquired;
            try
            {
                acquired = _connectionSlots.Wait(0);
            }
            catch (ObjectDisposedException)
            {
                client.Dispose();
                break;
            }
            if (!acquired)
            {
                client.Dispose();
                continue;
            }

            _ = Task.Run(async () =>
            {
                Interlocked.Increment(ref _activeConnections);
                Interlocked.Increment(ref _totalConnections);
                try
                {
                    await HandleClientAsync(client, ct);
                }
                finally
                {
                    Interlocked.Decrement(ref _activeConnections);
                    try { _connectionSlots.Release(); } catch (ObjectDisposedException) { }
                }
            }, CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient localClient, CancellationToken ct)
    {
        try
        {
            localClient.NoDelay = true;
            using NetworkStream localStream = localClient.GetStream();

            using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(TimeSpan.FromSeconds(10));
            CancellationToken hct = handshakeCts.Token;

            byte[] firstByte = new byte[1];
            int n = await localStream.ReadAsync(firstByte.AsMemory(0, 1), hct);
            if (n <= 0)
            {
                return;
            }

            if (firstByte[0] == 0x05)
            {
                await HandleSocks5Async(localClient, localStream, hct, ct);
            }
            else
            {
                await HandleHttpAsync(localClient, localStream, firstByte[0], hct, ct);
            }
        }
        catch
        {
            // Ignore abrupt disconnects and malformed local probes.
        }
        finally
        {
            localClient.Dispose();
        }
    }

    private async Task HandleSocks5Async(
        TcpClient localClient,
        NetworkStream localStream,
        CancellationToken hct,
        CancellationToken ct)
    {
        byte[] nMethodsBuf = new byte[1];
        await ReadExactAsync(localStream, nMethodsBuf, hct);
        if (nMethodsBuf[0] == 0) return;

        byte[] methods = new byte[nMethodsBuf[0]];
        await ReadExactAsync(localStream, methods, hct);
        string routeKey = DefaultRouteKey;
        if (!RequireAuth && Array.IndexOf(methods, (byte)0x00) >= 0)
        {
            await localStream.WriteAsync(new byte[] { 0x05, 0x00 }, hct);
        }
        else if (Array.IndexOf(methods, (byte)0x02) >= 0)
        {
            await localStream.WriteAsync(new byte[] { 0x05, 0x02 }, hct);

            // RFC 1929 username/password auth
            byte[] authHeader = new byte[2];
            await ReadExactAsync(localStream, authHeader, hct);
            if (authHeader[0] != 0x01)
            {
                await localStream.WriteAsync(new byte[] { 0x01, 0x01 }, hct);
                return;
            }

            byte[] userBuf = new byte[authHeader[1]];
            if (userBuf.Length > 0) await ReadExactAsync(localStream, userBuf, hct);
            byte[] passLenBuf = new byte[1];
            await ReadExactAsync(localStream, passLenBuf, hct);
            byte[] passBuf = new byte[passLenBuf[0]];
            if (passBuf.Length > 0) await ReadExactAsync(localStream, passBuf, hct);

            string user = Encoding.UTF8.GetString(userBuf);
            string pass = Encoding.UTF8.GetString(passBuf);
            if (!TryAuthenticateAndParseRoute(user, pass, out routeKey))
            {
                await localStream.WriteAsync(new byte[] { 0x01, 0x01 }, hct);
                return;
            }
            await localStream.WriteAsync(new byte[] { 0x01, 0x00 }, hct);
        }
        else
        {
            await localStream.WriteAsync(new byte[] { 0x05, 0xFF }, hct);
            return;
        }

        // Request: VER (1) + CMD (1) + RSV (1) + ATYP (1)
        byte[] req = new byte[4];
        await ReadExactAsync(localStream, req, hct);
        if (req[0] != 0x05) return;
        if (req[1] != 0x01) // CONNECT only
        {
            await SendSocks5ReplyAsync(localStream, 0x07, hct);
            return;
        }

        string targetHost;
        IPAddress? preResolvedIp = null;
        switch (req[3])
        {
            case 0x01:
            {
                byte[] addr = new byte[4];
                await ReadExactAsync(localStream, addr, hct);
                preResolvedIp = new IPAddress(addr);
                targetHost = preResolvedIp.ToString();
                break;
            }
            case 0x03:
            {
                byte[] lenBuf = new byte[1];
                await ReadExactAsync(localStream, lenBuf, hct);
                byte[] domainBuf = new byte[lenBuf[0]];
                if (domainBuf.Length > 0) await ReadExactAsync(localStream, domainBuf, hct);
                targetHost = Encoding.UTF8.GetString(domainBuf);
                if (IPAddress.TryParse(targetHost, out IPAddress? parsed))
                {
                    preResolvedIp = parsed;
                }
                break;
            }
            case 0x04:
            {
                byte[] addr = new byte[16];
                await ReadExactAsync(localStream, addr, hct);
                preResolvedIp = new IPAddress(addr);
                targetHost = preResolvedIp.ToString();
                break;
            }
            default:
                await SendSocks5ReplyAsync(localStream, 0x08, hct);
                return;
        }

        byte[] portBuf = new byte[2];
        await ReadExactAsync(localStream, portBuf, hct);
        int targetPort = BinaryPrimitives.ReadUInt16BigEndian(portBuf);

        IPAddress? clientIp = GetClientIp(localClient);
        if (IsTargetBlockedForClient(clientIp, targetHost, targetPort, preResolvedIp, out string blockReason))
        {
            RecordRequest(targetHost, targetPort, new RouteDecision(RoutingAction.Reject, blockReason), routeKey);
            await SendSocks5ReplyAsync(localStream, 0x02, hct);
            return;
        }

        BrowserProxyRoute route = GetEffectiveRoute(routeKey);
        RouteDecision decision = route.Router.Evaluate(
            targetHost,
            preResolvedIp,
            isFakeIpDomain: false,
            hasProxy: route.Proxy is not null,
            hasRuleTargetProxy: id => route.RuleTargetsByProxyId is not null && route.RuleTargetsByProxyId.ContainsKey(id));
        BrowserProxyRuleTarget? ruleTarget = ResolveRuleTarget(route, decision);
        RecordRequest(targetHost, targetPort, FormatDecisionForLog(decision, ruleTarget), routeKey);

        if (decision.Action == RoutingAction.Reject)
        {
            await SendSocks5ReplyAsync(localStream, 0x02, hct);
            return;
        }

        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int socksCandidates = ruleTarget?.FailoverCandidates is { Count: > 0 } rfc
            ? rfc.Count
            : (route.FailoverCandidates is { Count: > 0 } fc ? fc.Count : 1);
        int socksFailoverSec = Math.Clamp(ruleTarget?.FailoverTimeoutSeconds ?? route.FailoverTimeoutSeconds, 1, 60);
        connectCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(socksCandidates * socksFailoverSec + 10, 15, 90)));

        (TcpClient? upstreamClient, Stream? upstreamStream) = (null, null);
        try
        {
            try
            {
                (upstreamClient, upstreamStream) = await ConnectUpstreamAsync(
                    clientIp, routeKey, route, decision, targetHost, targetPort, preResolvedIp, connectCts.Token);
            }
            catch (UnauthorizedAccessException)
            {
                string denyReason = clientIp is not null && IPAddress.IsLoopback(clientIp)
                    ? "DnsRebindingBlocked"
                    : "RemoteLoopbackBlocked";
                RecordRequest(targetHost, targetPort, new RouteDecision(RoutingAction.Reject, denyReason), routeKey);
                await SendSocks5ReplyAsync(localStream, 0x02, connectCts.Token);
                return;
            }
            catch (SocketException sex)
            {
                byte rep = sex.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => 0x05,
                    SocketError.NetworkUnreachable => 0x03,
                    SocketError.HostUnreachable => 0x04,
                    _ => 0x01
                };
                await SendSocks5ReplyAsync(localStream, rep, connectCts.Token);
                return;
            }
            catch
            {
                await SendSocks5ReplyAsync(localStream, 0x01, connectCts.Token);
                return;
            }

            await SendSocks5ReplyAsync(localStream, 0x00, connectCts.Token);
            await RelayBidirectionalAsync(localClient.Client, localStream, upstreamClient.Client, upstreamStream, ct);
        }
        finally
        {
            if (upstreamStream is not null && upstreamClient is not null && !ReferenceEquals(upstreamStream, upstreamClient.GetStream()))
            {
                await upstreamStream.DisposeAsync();
            }
            upstreamClient?.Dispose();
        }
    }

    private async Task HandleHttpAsync(
        TcpClient localClient,
        NetworkStream localStream,
        byte firstByte,
        CancellationToken hct,
        CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxHttpHeaderBytes);
        try
        {
            buffer[0] = firstByte;
            int totalRead = 1;
            int headerEnd = -1;

            while (totalRead < MaxHttpHeaderBytes)
            {
                int read = await localStream.ReadAsync(buffer.AsMemory(totalRead, MaxHttpHeaderBytes - totalRead), hct);
                if (read <= 0) return;
                totalRead += read;
                headerEnd = FindHeaderEnd(buffer.AsSpan(0, totalRead));
                if (headerEnd >= 0) break;
            }

            if (headerEnd < 0)
            {
                await SendHttpStatusAsync(localStream, "431 Request Header Fields Too Large", hct);
                return;
            }

            string headerText = Encoding.ASCII.GetString(buffer, 0, headerEnd);
            int bodyStart = headerEnd + 4;
            int remainingLen = totalRead - bodyStart;
            string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
            if (lines.Length == 0) return;

            string[] requestParts = lines[0].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (requestParts.Length < 3)
            {
                await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                return;
            }

            string method = requestParts[0];
            string target = requestParts[1];
            string version = requestParts[2];

            if (!IsValidHttpToken(method) ||
                !IsValidHttpVersion(version) ||
                ContainsControlChars(target, allowHorizontalTab: false))
            {
                await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                return;
            }

            string? proxyAuthValue = null;
            bool hasContentLength = false;
            long contentLength = 0;
            bool hasTransferEncoding = false;
            bool hasHostHeader = false;
            for (int i = 1; i < lines.Length; i++)
            {
                string line = lines[i];
                if (line.Length == 0) continue;
                int colon = line.IndexOf(':');
                if (colon <= 0 || ContainsControlChars(line, allowHorizontalTab: true))
                {
                    await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                    return;
                }
                string name = line[..colon].Trim();
                string value = line[(colon + 1)..].Trim();
                if (!IsValidHttpToken(name))
                {
                    await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                    return;
                }
                if (string.Equals(name, "Proxy-Authorization", StringComparison.OrdinalIgnoreCase))
                {
                    proxyAuthValue ??= value;
                }
                else if (string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    if (hasContentLength || !long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out contentLength) || contentLength < 0)
                    {
                        await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                        return;
                    }
                    hasContentLength = true;
                }
                else if (string.Equals(name, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    hasTransferEncoding = true;
                }
                else if (string.Equals(name, "Host", StringComparison.OrdinalIgnoreCase))
                {
                    if (hasHostHeader)
                    {
                        await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                        return;
                    }
                    hasHostHeader = true;
                }
            }

            if (hasContentLength && hasTransferEncoding)
            {
                await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                return;
            }

            string routeKey = DefaultRouteKey;
            if (RequireAuth && !TryAuthenticateHttpHeader(proxyAuthValue, out routeKey))
            {
                byte[] challenge = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                    "Proxy-Authenticate: Basic realm=\"AppProxy\"\r\n" +
                    "Connection: close\r\nContent-Length: 0\r\n\r\n");
                await localStream.WriteAsync(challenge, hct);
                return;
            }

            bool isConnect = string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase);
            string targetHost;
            int targetPort;
            string forwardPathAndQuery = "/";

            if (isConnect)
            {
                if (!TryParseAuthority(target, defaultPort: 443, out targetHost, out targetPort))
                {
                    await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                    return;
                }
            }
            else
            {
                if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) ||
                    !string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase))
                {
                    await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                    return;
                }
                targetHost = uri.Host;
                targetPort = uri.IsDefaultPort ? 80 : uri.Port;
                forwardPathAndQuery = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
                if (ContainsControlChars(forwardPathAndQuery, allowHorizontalTab: false))
                {
                    await SendHttpStatusAsync(localStream, "400 Bad Request", hct);
                    return;
                }
            }

            string trimmedHost = targetHost.Trim().Trim('[', ']');
            IPAddress? preResolvedIp = IPAddress.TryParse(trimmedHost, out IPAddress? parsedIp) ? parsedIp : null;
            IPAddress? clientIp = GetClientIp(localClient);
            if (IsTargetBlockedForClient(clientIp, trimmedHost, targetPort, preResolvedIp, out string blockReason))
            {
                RecordRequest(targetHost, targetPort, new RouteDecision(RoutingAction.Reject, blockReason), routeKey);
                await SendHttpStatusAsync(localStream, "403 Forbidden", hct);
                return;
            }

            BrowserProxyRoute route = GetEffectiveRoute(routeKey);
            RouteDecision decision = route.Router.Evaluate(
                targetHost,
                preResolvedIp,
                isFakeIpDomain: false,
                hasProxy: route.Proxy is not null,
                hasRuleTargetProxy: id => route.RuleTargetsByProxyId is not null && route.RuleTargetsByProxyId.ContainsKey(id));
            BrowserProxyRuleTarget? ruleTarget = ResolveRuleTarget(route, decision);
            RecordRequest(targetHost, targetPort, FormatDecisionForLog(decision, ruleTarget), routeKey);

            if (decision.Action == RoutingAction.Reject)
            {
                await SendHttpStatusAsync(localStream, "403 Forbidden", hct);
                return;
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            int candidateCount = ruleTarget?.FailoverCandidates is { Count: > 0 } rfc
                ? rfc.Count
                : (route.FailoverCandidates is { Count: > 0 } fc ? fc.Count : 1);
            int failoverSec = Math.Clamp(ruleTarget?.FailoverTimeoutSeconds ?? route.FailoverTimeoutSeconds, 1, 60);
            connectCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(candidateCount * failoverSec + 10, 15, 90)));

            (TcpClient? upstreamClient, Stream? upstreamStream) = (null, null);
            try
            {
                try
                {
                    (upstreamClient, upstreamStream) = await ConnectUpstreamAsync(
                        clientIp, routeKey, route, decision, targetHost, targetPort, preResolvedIp, connectCts.Token);
                }
                catch (UnauthorizedAccessException)
                {
                    string denyReason = clientIp is not null && IPAddress.IsLoopback(clientIp)
                        ? "DnsRebindingBlocked"
                        : "RemoteLoopbackBlocked";
                    RecordRequest(targetHost, targetPort, new RouteDecision(RoutingAction.Reject, denyReason), routeKey);
                    await SendHttpStatusAsync(localStream, "403 Forbidden", connectCts.Token);
                    return;
                }
                catch
                {
                    await SendHttpStatusAsync(localStream, "502 Bad Gateway", connectCts.Token);
                    return;
                }

                if (isConnect)
                {
                    byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await localStream.WriteAsync(ok, connectCts.Token);
                    if (remainingLen > 0)
                    {
                        await upstreamStream.WriteAsync(buffer.AsMemory(bodyStart, remainingLen), connectCts.Token);
                    }
                    await RelayBidirectionalAsync(localClient.Client, localStream, upstreamClient.Client, upstreamStream, ct);
                }
                else
                {
                    byte[] rewrittenHeader = BuildForwardedHttpHeader(
                        method, forwardPathAndQuery, version, lines, targetHost, targetPort);
                    await upstreamStream.WriteAsync(rewrittenHeader, connectCts.Token);

                    if (hasContentLength)
                    {
                        long toForward = Math.Min(remainingLen, contentLength);
                        if (toForward > 0)
                        {
                            await upstreamStream.WriteAsync(buffer.AsMemory(bodyStart, (int)toForward), ct);
                        }
                        long remainingBody = contentLength - toForward;
                        if (remainingBody > 0)
                        {
                            await CopyExactAsync(localStream, upstreamStream, remainingBody, ct);
                        }
                        try { upstreamClient.Client.Shutdown(SocketShutdown.Send); } catch { }
                        await CopyStreamAsync(upstreamStream, localStream, localClient.Client, ct);
                    }
                    else if (hasTransferEncoding)
                    {
                        if (remainingLen > 0)
                        {
                            await upstreamStream.WriteAsync(buffer.AsMemory(bodyStart, remainingLen), ct);
                        }
                        await RelayBidirectionalAsync(localClient.Client, localStream, upstreamClient.Client, upstreamStream, ct);
                    }
                    else
                    {
                        // Disallow pipelined 2nd HTTP request smuggling (and Proxy-Authorization leak) after header-only request.
                        try { upstreamClient.Client.Shutdown(SocketShutdown.Send); } catch { }
                        await CopyStreamAsync(upstreamStream, localStream, localClient.Client, ct);
                    }
                }
            }
            finally
            {
                if (upstreamStream is not null && upstreamClient is not null && !ReferenceEquals(upstreamStream, upstreamClient.GetStream()))
                {
                    await upstreamStream.DisposeAsync();
                }
                upstreamClient?.Dispose();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static BrowserProxyRuleTarget? ResolveRuleTarget(BrowserProxyRoute route, RouteDecision decision) =>
        decision.Action == RoutingAction.Proxy &&
        decision.TargetProxyId is Guid ruleProxyId &&
        route.RuleTargetsByProxyId is not null &&
        route.RuleTargetsByProxyId.TryGetValue(ruleProxyId, out BrowserProxyRuleTarget? rt)
            ? rt
            : null;

    private static RouteDecision FormatDecisionForLog(RouteDecision decision, BrowserProxyRuleTarget? ruleTarget) =>
        ruleTarget is not null
            ? decision with { Reason = $"Rule ({ruleTarget.Proxy.Name})" }
            : decision;

    private async Task<(TcpClient Client, Stream Stream)> ConnectUpstreamAsync(
        IPAddress? clientIp,
        string routeKey,
        BrowserProxyRoute route,
        RouteDecision decision,
        string targetHost,
        int targetPort,
        IPAddress? preResolvedIp,
        CancellationToken ct)
    {
        BrowserProxyRuleTarget? ruleTarget = ResolveRuleTarget(route, decision);
        ProxyProfile? activeProxy = ruleTarget?.Proxy ?? route.Proxy;
        if (decision.Action == RoutingAction.Direct || activeProxy is null)
        {
            bool bypassTun = route.DirectBypassGlobalTun &&
                             !OutboundSocketConnector.IsLoopbackHostOrIp(targetHost, preResolvedIp);
            IPAddress? effectiveIp = preResolvedIp;
            bool isLoopbackClient = clientIp is not null && IPAddress.IsLoopback(clientIp);
            string trimmedTarget = (targetHost ?? string.Empty).Trim().Trim('[', ']');
            bool isDomainTarget = effectiveIp is null &&
                                  !IPAddress.TryParse(trimmedTarget, out _) &&
                                  !IsLoopbackDomainName(trimmedTarget);

            if (effectiveIp is null && (!isLoopbackClient || isDomainTarget))
            {
                IPAddress[] resolvedIps;
                if (DnsResolverOverride is not null)
                {
                    resolvedIps = await DnsResolverOverride(targetHost ?? string.Empty, ct);
                }
                else if (bypassTun)
                {
                    OutboundInterfaceInfo? candidate = PhysicalNetworkSelector
                        .ResolveOutboundCandidates(route.PreferredOutboundInterface)
                        .FirstOrDefault();
                    resolvedIps = candidate is not null
                        ? await PhysicalDnsResolver.ResolveAsync(targetHost ?? string.Empty, candidate, ct)
                        : await Dns.GetHostAddressesAsync(targetHost ?? string.Empty, ct);
                }
                else
                {
                    resolvedIps = await Dns.GetHostAddressesAsync(targetHost ?? string.Empty, ct);
                }

                if (resolvedIps.Length == 0)
                {
                    throw new SocketException((int)SocketError.HostNotFound);
                }

                bool checkLocalInterfaces = targetPort == Port && !IPAddress.IsLoopback(ListenAddress);
                foreach (IPAddress resolved in resolvedIps)
                {
                    if (IsLocalOrUnspecifiedAddress(resolved) ||
                        (checkLocalInterfaces && IsLocalInterfaceIp(resolved)))
                    {
                        throw new UnauthorizedAccessException(isLoopbackClient
                            ? "DNS rebinding to loopback or unspecified address is blocked."
                            : "Remote client is not allowed to connect to host loopback or proxy port.");
                    }
                }

                effectiveIp = resolvedIps.FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork)
                              ?? resolvedIps[0];
            }

            TcpClient direct = await OutboundSocketConnector.ConnectAsync(
                targetHost ?? string.Empty,
                targetPort,
                effectiveIp,
                bypassTun,
                route.PreferredOutboundInterface,
                ct);
            return (direct, direct.GetStream());
        }

        IReadOnlyList<ProxyProfile> candidateProfiles = ruleTarget is not null
            ? (ruleTarget.FailoverCandidates is { Count: > 0 } rfc ? rfc : [ruleTarget.Proxy])
            : (route.FailoverCandidates is { Count: > 0 } fc ? fc : [activeProxy]);

        string failoverStateKey = ruleTarget is not null
            ? $"{routeKey}#rule:{ruleTarget.Proxy.Id:N}"
            : routeKey;
        ProxyFailoverState failoverState = _routeFailoverStates.GetOrAdd(failoverStateKey, _ => new ProxyFailoverState());
        TimeSpan attemptTimeout = TimeSpan.FromSeconds(Math.Clamp(
            ruleTarget?.FailoverTimeoutSeconds ?? route.FailoverTimeoutSeconds, 1, 60));

        IReadOnlyList<ProxyProfile>? primaryExplicitHops = ruleTarget is not null
            ? ruleTarget.UpstreamHops
            : route.UpstreamHops;
        IReadOnlyDictionary<Guid, IReadOnlyList<ProxyProfile>>? upstreamChainsMap = ruleTarget is not null
            ? ruleTarget.UpstreamChainsByProxyId
            : route.UpstreamChainsByProxyId;

        var ordered = new List<(ProxyProfile Profile, int OriginalIndex)>(candidateProfiles.Count);
        var cooled = new List<(ProxyProfile Profile, int OriginalIndex)>();
        for (int i = 0; i < candidateProfiles.Count; i++)
        {
            if (candidateProfiles.Count > 1 && failoverState.IsCandidateInCooldown(i))
            {
                cooled.Add((candidateProfiles[i], i));
            }
            else
            {
                ordered.Add((candidateProfiles[i], i));
            }
        }
        ordered.AddRange(cooled);

        Exception? lastError = null;
        for (int i = 0; i < ordered.Count; i++)
        {
            (ProxyProfile candidateProfile, int originalIndex) = ordered[i];
            bool hasMore = i < ordered.Count - 1;
            IReadOnlyList<ProxyProfile>? candidateUpstream = null;
            if (originalIndex == 0 && primaryExplicitHops is { Count: > 0 } explicitHops)
            {
                candidateUpstream = explicitHops;
            }
            else if (upstreamChainsMap is not null &&
                     upstreamChainsMap.TryGetValue(candidateProfile.Id, out IReadOnlyList<ProxyProfile>? resolvedHops) &&
                     resolvedHops.Count > 0)
            {
                candidateUpstream = resolvedHops;
            }

            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (hasMore)
            {
                attemptCts.CancelAfter(attemptTimeout);
            }

            try
            {
                IReadOnlyList<ProxyProfile> hops;
                bool effectiveBypass;
                if (ProxyChainResolver.RequiresXrayCore(candidateProfile, candidateUpstream))
                {
                    if (route.XrayTransportResolver is null)
                    {
                        throw new InvalidOperationException("Xray-core transport resolver is not configured.");
                    }
                    // Lazy per-candidate sidecar resolution so healthy primaries aren't broken by bad backups.
                    var (transportProxy, xrayBypass) = await route.XrayTransportResolver(candidateProfile, attemptCts.Token);
                    hops = [transportProxy];
                    effectiveBypass = xrayBypass;
                }
                else
                {
                    hops = candidateUpstream is { Count: > 0 }
                        ? [.. candidateUpstream, candidateProfile]
                        : [candidateProfile];
                    effectiveBypass = route.BypassGlobalTun;
                }

                var (upstream, stream) = await ProxyTunnelConnector.ConnectChainAsync(
                    hops,
                    targetHost,
                    targetPort,
                    preResolvedIp,
                    effectiveBypass,
                    route.PreferredOutboundInterface,
                    attemptCts.Token);

                failoverState.RecordCandidateSuccess(originalIndex);
                return (upstream, stream);
            }
            catch (Exception ex) when (
                hasMore &&
                !ct.IsCancellationRequested &&
                ex is IOException or SocketException or TimeoutException or OperationCanceledException or InvalidOperationException)
            {
                lastError = ex;
                failoverState.RecordCandidateFailure(originalIndex);
            }
        }

        throw lastError ?? new IOException("All proxy candidates failed.");
    }

    private bool TryAuthenticateHttpHeader(string? headerValue, out string routeKey)
    {
        routeKey = DefaultRouteKey;
        if (string.IsNullOrWhiteSpace(headerValue)) return false;
        const string prefix = "Basic ";
        if (!headerValue.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;

        string b64 = headerValue[prefix.Length..].Trim();
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(b64);
        }
        catch
        {
            return false;
        }

        string creds = Encoding.UTF8.GetString(decoded);
        // RFC 7617: username cannot contain ':', whereas password may contain ':'.
        int firstSep = creds.IndexOf(':');
        if (firstSep <= 0) return false;
        if (TryAuthenticateAndParseRoute(creds[..firstSep], creds[(firstSep + 1)..], out routeKey))
        {
            return true;
        }

        // Also support multi-route usernames formatted as "<token>:<routeKey>" over HTTP Basic Auth.
        int secondSep = creds.IndexOf(':', firstSep + 1);
        if (secondSep > firstSep + 1 &&
            TryAuthenticateAndParseRoute(creds[..secondSep], creds[(secondSep + 1)..], out routeKey))
        {
            return true;
        }

        return false;
    }

    private static bool IsValidHttpToken(string value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        foreach (char ch in value)
        {
            if (ch <= 0x20 || ch >= 0x7F || "()<>@,;:\\\"/[]?={}".Contains(ch))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsValidHttpVersion(string version) =>
        string.Equals(version, "HTTP/1.1", StringComparison.Ordinal) ||
        string.Equals(version, "HTTP/1.0", StringComparison.Ordinal);

    private static bool ContainsControlChars(string value, bool allowHorizontalTab)
    {
        foreach (char ch in value)
        {
            if (ch >= 0x7F) return true;
            if (ch < 0x20 && !(allowHorizontalTab && ch == '\t')) return true;
        }
        return false;
    }

    private static byte[] BuildForwardedHttpHeader(
        string method,
        string pathAndQuery,
        string version,
        string[] lines,
        string host,
        int port)
    {
        var hopByHop = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Connection",
            "Keep-Alive",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "Proxy-Connection",
            "TE",
            "Trailers",
            "Upgrade"
        };

        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            string name = line[..colon].Trim();
            if (string.Equals(name, "Connection", StringComparison.OrdinalIgnoreCase))
            {
                string val = line[(colon + 1)..];
                foreach (string rawToken in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (IsValidHttpToken(rawToken) &&
                        !string.Equals(rawToken, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(rawToken, "Content-Length", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(rawToken, "Host", StringComparison.OrdinalIgnoreCase))
                    {
                        hopByHop.Add(rawToken);
                    }
                }
            }
        }

        var sb = new StringBuilder(512);
        sb.Append(method).Append(' ').Append(pathAndQuery).Append(' ').Append(version).Append("\r\n");

        string hostHeader = port == 80
            ? host
            : (host.Contains(':') && !host.StartsWith('[') ? $"[{host}]:{port}" : $"{host}:{port}");
        sb.Append("Host: ").Append(hostHeader).Append("\r\n");

        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            string name = line[..colon].Trim();
            if (hopByHop.Contains(name) || string.Equals(name, "Host", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            sb.Append(line).Append("\r\n");
        }

        // Prevent HTTP/1.1 Keep-Alive reuse from smuggling a second request's Proxy-Authorization header upstream.
        sb.Append("Connection: close\r\n\r\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static async Task CopyExactAsync(Stream source, Stream destination, long remainingBytes, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            while (remainingBytes > 0 && !ct.IsCancellationRequested)
            {
                int toRead = (int)Math.Min(buffer.Length, remainingBytes);
                int read = await source.ReadAsync(buffer.AsMemory(0, toRead), ct);
                if (read <= 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), ct);
                remainingBytes -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool TryParseAuthority(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority)) return false;

        if (authority.StartsWith('['))
        {
            int close = authority.IndexOf(']');
            if (close <= 1) return false;
            host = authority[1..close];
            if (close + 1 < authority.Length)
            {
                if (authority[close + 1] != ':' ||
                    !int.TryParse(authority[(close + 2)..], out port) ||
                    port is <= 0 or > 65535)
                {
                    return false;
                }
            }
            return true;
        }

        int colon = authority.LastIndexOf(':');
        if (colon > 0)
        {
            host = authority[..colon];
            if (!int.TryParse(authority[(colon + 1)..], out port) || port is <= 0 or > 65535)
            {
                return false;
            }
            return !string.IsNullOrWhiteSpace(host);
        }

        host = authority;
        return !string.IsNullOrWhiteSpace(host);
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> span)
    {
        ReadOnlySpan<byte> delimiter = "\r\n\r\n"u8;
        return span.IndexOf(delimiter);
    }

    private static async Task RelayBidirectionalAsync(
        Socket localSocket,
        Stream localStream,
        Socket upstreamSocket,
        Stream upstreamStream,
        CancellationToken ct)
    {
        Task up = CopyStreamAsync(localStream, upstreamStream, upstreamSocket, ct);
        Task down = CopyStreamAsync(upstreamStream, localStream, localSocket, ct);
        await Task.WhenAll(up, down);
    }

    private static async Task CopyStreamAsync(Stream source, Stream destination, Socket destSocket, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                if (read <= 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), ct);
            }
        }
        catch
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            try { destSocket.Shutdown(SocketShutdown.Send); } catch { }
        }
    }

    private static Task SendHttpStatusAsync(Stream stream, string status, CancellationToken ct)
    {
        byte[] resp = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        return stream.WriteAsync(resp, ct).AsTask();
    }

    private static Task SendSocks5ReplyAsync(Stream stream, byte rep, CancellationToken ct)
    {
        byte[] reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        return stream.WriteAsync(reply, ct).AsTask();
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (n <= 0) throw new EndOfStreamException();
            offset += n;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        try { _cts.Dispose(); } catch { }
        try { _connectionSlots.Dispose(); } catch { }
    }
}
