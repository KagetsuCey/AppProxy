using System.IO;
using System.Net;
using System.Net.Sockets;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record ProxyDialCandidate(
    string DisplayName,
    IReadOnlyList<ProxyProfile> Hops,
    bool BypassGlobalTun,
    string? ProtocolDisplayOverride = null);

/// <summary>
/// Tracks per-session primary proxy cooldown so that after a primary outage, new connections
/// fail over immediately to backup candidates and periodically probe the primary again.
/// </summary>
public sealed class ProxyFailoverState
{
    private readonly TimeSpan _cooldown;
    private long _primaryFailedUntilUtcTicks;

    public ProxyFailoverState(TimeSpan? cooldown = null)
    {
        _cooldown = cooldown ?? TimeSpan.FromSeconds(30);
    }

    public bool IsPrimaryInCooldown =>
        DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _primaryFailedUntilUtcTicks);

    public void RecordPrimaryFailure()
    {
        long until = DateTimeOffset.UtcNow.Add(_cooldown).UtcTicks;
        Interlocked.Exchange(ref _primaryFailedUntilUtcTicks, until);
    }

    public void RecordPrimarySuccess()
    {
        Interlocked.Exchange(ref _primaryFailedUntilUtcTicks, 0);
    }
}

public static class ProxyTunnelConnector
{
    public static async Task<(TcpClient Client, Stream Stream)> ConnectChainAsync(
        IReadOnlyList<ProxyProfile> hops,
        string targetHost,
        int targetPort,
        IPAddress? targetIp,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        CancellationToken ct)
    {
        if (hops is null || hops.Count == 0)
        {
            throw new ArgumentException("At least one proxy hop is required.", nameof(hops));
        }

        ProxyProfile first = hops[0];
        TcpClient upstreamClient = await OutboundSocketConnector.ConnectAsync(
            first.Host,
            first.Port,
            preResolvedIp: null,
            bypassGlobalTun,
            preferredOutboundInterface,
            ct);

        Stream activeStream = upstreamClient.GetStream();
        try
        {
            for (int i = 0; i < hops.Count; i++)
            {
                ProxyProfile hop = hops[i];
                bool isLast = i == hops.Count - 1;
                string nextHost = isLast ? targetHost : hops[i + 1].Host;
                int nextPort = isLast ? targetPort : hops[i + 1].Port;
                IPAddress? nextIp = isLast ? targetIp : null;

                if (hop.Protocol == ProxyProtocol.Socks5)
                {
                    await Socks5TunnelClient.ConnectAsync(activeStream, hop, nextHost, nextPort, nextIp, ct);
                }
                else if (hop.Protocol is ProxyProtocol.Http or ProxyProtocol.Https)
                {
                    activeStream = await HttpConnectTunnelClient.ConnectAsync(activeStream, hop, nextHost, nextPort, ct);
                }
                else
                {
                    throw new InvalidOperationException($"Unsupported direct tunnel protocol in chain: {hop.Protocol}");
                }
            }

            return (upstreamClient, activeStream);
        }
        catch
        {
            if (!ReferenceEquals(activeStream, upstreamClient.GetStream()))
            {
                try { activeStream.Dispose(); } catch { }
            }
            upstreamClient.Dispose();
            throw;
        }
    }

    public static async Task<(TcpClient Client, Stream Stream, ProxyDialCandidate UsedCandidate, bool FailedOver)> ConnectWithFailoverAsync(
        IReadOnlyList<ProxyDialCandidate> candidates,
        ProxyFailoverState? failoverState,
        TimeSpan primaryTimeout,
        string targetHost,
        int targetPort,
        IPAddress? targetIp,
        string? preferredOutboundInterface,
        Action<string, string, string>? onFailover,
        CancellationToken ct)
    {
        if (candidates is null || candidates.Count == 0)
        {
            throw new ArgumentException("At least one proxy candidate is required.", nameof(candidates));
        }

        if (candidates.Count == 1)
        {
            var (client, stream) = await ConnectChainAsync(
                candidates[0].Hops,
                targetHost,
                targetPort,
                targetIp,
                candidates[0].BypassGlobalTun,
                preferredOutboundInterface,
                ct);
            failoverState?.RecordPrimarySuccess();
            return (client, stream, candidates[0], false);
        }

        bool primaryInCooldown = failoverState?.IsPrimaryInCooldown == true;
        var ordered = new List<(ProxyDialCandidate Candidate, int OriginalIndex)>(candidates.Count);
        if (primaryInCooldown)
        {
            for (int i = 1; i < candidates.Count; i++)
            {
                ordered.Add((candidates[i], i));
            }
            ordered.Add((candidates[0], 0));
        }
        else
        {
            for (int i = 0; i < candidates.Count; i++)
            {
                ordered.Add((candidates[i], i));
            }
        }

        TimeSpan effectiveAttemptTimeout = primaryTimeout <= TimeSpan.Zero
            ? TimeSpan.FromSeconds(5)
            : primaryTimeout;
        Exception? lastError = null;

        for (int i = 0; i < ordered.Count; i++)
        {
            (ProxyDialCandidate candidate, int originalIndex) = ordered[i];
            bool hasMore = i < ordered.Count - 1;
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (hasMore)
            {
                attemptCts.CancelAfter(effectiveAttemptTimeout);
            }

            try
            {
                var (client, stream) = await ConnectChainAsync(
                    candidate.Hops,
                    targetHost,
                    targetPort,
                    targetIp,
                    candidate.BypassGlobalTun,
                    preferredOutboundInterface,
                    attemptCts.Token);

                if (originalIndex == 0)
                {
                    failoverState?.RecordPrimarySuccess();
                }

                return (client, stream, candidate, originalIndex != 0);
            }
            catch (Exception ex) when (
                hasMore &&
                !ct.IsCancellationRequested &&
                ex is IOException or SocketException or TimeoutException or OperationCanceledException or InvalidOperationException)
            {
                lastError = ex;
                if (originalIndex == 0)
                {
                    failoverState?.RecordPrimaryFailure();
                }
                string nextName = ordered[i + 1].Candidate.DisplayName;
                string errText = ex is OperationCanceledException
                    ? $"Timed out after {effectiveAttemptTimeout.TotalSeconds:0.#}s"
                    : ex.Message;
                onFailover?.Invoke(candidate.DisplayName, nextName, errText);
            }
        }

        throw lastError ?? new IOException("All proxy candidates failed.");
    }
}
