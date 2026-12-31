using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record StrategyProbeResult(
    bool Changed,
    Guid? SelectedProxyId,
    string SelectedProxyName,
    int? BestLatencyMs,
    int ProbedCount,
    int ReachableCount,
    string Summary);

/// <summary>
/// Resolves virtual URLTest / Fallback strategy groups to concrete proxy nodes and ordered failover
/// candidates, and probes candidate groups with bounded concurrency and hysteresis tolerance.
/// </summary>
public static class ProxyStrategyGroupService
{
    public static IReadOnlyList<ProxyProfile> GetCandidates(
        ProxyStrategyGroup group,
        IEnumerable<ProxyProfile>? proxies)
    {
        ArgumentNullException.ThrowIfNull(group);
        if (proxies is null)
        {
            return [];
        }

        string filter = group.GroupFilter?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(filter))
        {
            return proxies.Where(p => p is not null).ToList();
        }
        if (ProxyProfile.IsUngroupedName(filter))
        {
            return proxies.Where(p => p is not null && !p.HasGroupName).ToList();
        }
        return proxies
            .Where(p => p is not null && string.Equals(p.GroupName?.Trim(), filter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    public static ProxyProfile? ResolveEffectiveProxy(
        Guid id,
        IReadOnlyList<ProxyProfile>? proxies,
        IReadOnlyList<ProxyStrategyGroup>? groups,
        out ProxyStrategyGroup? matchedGroup)
    {
        matchedGroup = null;
        if (proxies is { Count: > 0 })
        {
            ProxyProfile? directMatch = proxies.FirstOrDefault(p => p.Id == id);
            if (directMatch is not null)
            {
                return directMatch;
            }
        }

        if (groups is null || groups.Count == 0)
        {
            return null;
        }

        matchedGroup = groups.FirstOrDefault(g => g.Id == id);
        if (matchedGroup is null)
        {
            return null;
        }

        IReadOnlyList<ProxyProfile> candidates = GetCandidates(matchedGroup, proxies);
        if (candidates.Count == 0)
        {
            return null;
        }

        if (matchedGroup.SelectedProxyId is Guid selId)
        {
            ProxyProfile? active = candidates.FirstOrDefault(p => p.Id == selId);
            if (active is not null)
            {
                return active;
            }
        }

        return candidates[0];
    }

    public static IReadOnlyList<ProxyProfile> ResolveOrderedFailoverCandidates(
        ProxyStrategyGroup group,
        IReadOnlyList<ProxyProfile>? proxies)
    {
        ArgumentNullException.ThrowIfNull(group);
        IReadOnlyList<ProxyProfile> candidates = GetCandidates(group, proxies);
        if (candidates.Count == 0)
        {
            return [];
        }

        var ordered = new List<ProxyProfile>(Math.Min(candidates.Count, ProxyChainResolver.MaxFailoverCandidates));
        var added = new HashSet<Guid>();

        if (group.SelectedProxyId is Guid selId)
        {
            ProxyProfile? active = candidates.FirstOrDefault(p => p.Id == selId);
            if (active is not null && added.Add(active.Id))
            {
                ordered.Add(active);
            }
        }

        IEnumerable<ProxyProfile> rest = group.Mode == ProxyStrategyMode.UrlTest
            ? candidates.OrderBy(p => p.LastLatencyMs ?? int.MaxValue)
            : candidates;

        foreach (ProxyProfile p in rest)
        {
            if (ordered.Count >= ProxyChainResolver.MaxFailoverCandidates)
            {
                break;
            }
            if (added.Add(p.Id))
            {
                ordered.Add(p);
            }
        }

        return ordered;
    }

    public static async Task<StrategyProbeResult> ProbeAndSelectAsync(
        ProxyStrategyGroup group,
        IReadOnlyList<ProxyProfile> allProxies,
        string probeHost,
        int probePort,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        string? xrayCorePath,
        CancellationToken ct = default,
        Func<ProxyProfile, CancellationToken, Task<int?>>? customProbeAsync = null)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(allProxies);

        IReadOnlyList<ProxyProfile> candidates = GetCandidates(group, allProxies);
        DateTime nowUtc = DateTime.UtcNow;
        if (candidates.Count == 0)
        {
            string emptyMsg = AppLocalization.T("分组内无可用节点", "No matching nodes in group");
            bool changed = group.SelectedProxyId.HasValue || group.ActiveProxyName.Length > 0;
            group.SelectedProxyId = null;
            group.ActiveProxyName = string.Empty;
            group.LastLatencyMs = null;
            group.LastProbedUtc = nowUtc;
            group.LastSummary = emptyMsg;
            return new StrategyProbeResult(changed, null, string.Empty, null, 0, 0, emptyMsg);
        }

        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(allProxies);
        bool xrayAvailable = customProbeAsync is not null || XrayCoreManager.ResolveXrayPath(xrayCorePath) is not null;
        string host = string.IsNullOrWhiteSpace(probeHost) ? "www.gstatic.com" : probeHost;
        int port = probePort is > 0 and <= 65535 ? probePort : 80;

        var results = new (ProxyProfile Proxy, int? LatencyMs)[candidates.Count];
        using var gate = new SemaphoreSlim(6, 6);
        int probedCount = 0;

        var tasks = candidates.Select(async (candidate, idx) =>
        {
            if (!xrayAvailable && ProxyChainResolver.ChainRequiresXray(candidate, lookup))
            {
                results[idx] = (candidate, null);
                return;
            }

            await gate.WaitAsync(ct);
            try
            {
                Interlocked.Increment(ref probedCount);
                int? latency;
                if (customProbeAsync is not null)
                {
                    latency = await customProbeAsync(candidate, ct);
                }
                else
                {
                    ProxyProfile clone = candidate.Clone();
                    IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(candidate, lookup, out string? chainErr);
                    if (!string.IsNullOrEmpty(chainErr))
                    {
                        results[idx] = (candidate, null);
                        return;
                    }
                    IReadOnlyList<ProxyProfile>? upstreamHops = chain.Count > 1
                        ? chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList()
                        : null;
                    await ProxyTester.TestProxyAsync(
                        clone,
                        host,
                        port,
                        ct,
                        bypassGlobalTun,
                        preferredOutboundInterface,
                        xrayCorePath,
                        upstreamHops: upstreamHops);
                    candidate.LastLatencyMs = clone.LastLatencyMs;
                    candidate.LastTestStatus = clone.LastTestStatus;
                    latency = clone.LastLatencyMs;
                }
                results[idx] = (candidate, latency is > 0 ? latency : null);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                results[idx] = (candidate, null);
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        await Task.WhenAll(tasks);

        var reachable = results.Where(r => r.LatencyMs.HasValue).ToList();
        if (reachable.Count == 0)
        {
            string failMsg = AppLocalization.T(
                $"全部不可用（已测 {probedCount}）",
                $"All unreachable ({probedCount} probed)");
            group.LastProbedUtc = nowUtc;
            group.LastLatencyMs = null;
            group.LastSummary = failMsg;
            return new StrategyProbeResult(false, group.SelectedProxyId, group.ActiveProxyName, null, probedCount, 0, failMsg);
        }

        Guid? prevId = group.SelectedProxyId;
        (ProxyProfile Chosen, int Latency) winner;
        if (group.Mode == ProxyStrategyMode.Fallback)
        {
            var first = reachable[0];
            winner = (first.Proxy, first.LatencyMs!.Value);
        }
        else
        {
            var fastest = reachable.OrderBy(r => r.LatencyMs!.Value).First();
            var currentMatch = prevId.HasValue
                ? reachable.FirstOrDefault(r => r.Proxy.Id == prevId.Value)
                : default;

            if (currentMatch.Proxy is not null &&
                currentMatch.LatencyMs.HasValue &&
                (currentMatch.LatencyMs.Value - fastest.LatencyMs!.Value) <= group.ToleranceMs)
            {
                winner = (currentMatch.Proxy, currentMatch.LatencyMs.Value);
            }
            else
            {
                winner = (fastest.Proxy, fastest.LatencyMs!.Value);
            }
        }

        bool selectionChanged = prevId != winner.Chosen.Id;
        string summary = AppLocalization.T(
            $"可用 {reachable.Count}/{probedCount} · 当前 {winner.Chosen.Name} ({winner.Latency} ms)",
            $"{reachable.Count}/{probedCount} ok · Active {winner.Chosen.Name} ({winner.Latency} ms)");

        group.SelectedProxyId = winner.Chosen.Id;
        group.ActiveProxyName = winner.Chosen.Name;
        group.LastLatencyMs = winner.Latency;
        group.LastProbedUtc = nowUtc;
        group.LastSummary = summary;

        return new StrategyProbeResult(
            selectionChanged,
            winner.Chosen.Id,
            winner.Chosen.Name,
            winner.Latency,
            probedCount,
            reachable.Count,
            summary);
    }

    public static void SyncGroupActiveNames(
        IEnumerable<ProxyStrategyGroup>? groups,
        IEnumerable<ProxyProfile>? proxies)
    {
        if (groups is null) return;
        IReadOnlyList<ProxyProfile> allProxies = proxies as IReadOnlyList<ProxyProfile> ?? proxies?.ToList() ?? [];
        foreach (ProxyStrategyGroup group in groups)
        {
            IReadOnlyList<ProxyProfile> candidates = GetCandidates(group, allProxies);
            ProxyProfile? active = group.SelectedProxyId is Guid selId
                ? candidates.FirstOrDefault(p => p.Id == selId)
                : null;
            if (active is not null)
            {
                group.ActiveProxyName = active.Name;
            }
            else if (candidates.Count > 0)
            {
                group.SelectedProxyId = candidates[0].Id;
                group.ActiveProxyName = candidates[0].Name;
            }
            else
            {
                group.SelectedProxyId = null;
                group.ActiveProxyName = string.Empty;
            }
        }
    }
}
