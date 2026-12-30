using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

/// <summary>
/// Resolves and validates proxy chaining (upstream hops) and primary/backup failover references
/// with cycle detection and strict depth bounds.
/// </summary>
public static class ProxyChainResolver
{
    public const int MaxChainDepth = 4;
    public const int MaxFailoverCandidates = 4;

    public static IReadOnlyDictionary<Guid, ProxyProfile> BuildLookup(IEnumerable<ProxyProfile>? proxies)
    {
        var map = new Dictionary<Guid, ProxyProfile>();
        if (proxies is null)
        {
            return map;
        }

        foreach (ProxyProfile proxy in proxies)
        {
            if (proxy is not null)
            {
                map.TryAdd(proxy.Id, proxy);
            }
        }
        return map;
    }

    /// <summary>
    /// Returns ordered hops [entryHop, ..., leaf] for connecting through <paramref name="leaf"/>.
    /// </summary>
    public static IReadOnlyList<ProxyProfile> ResolveUpstreamChain(
        ProxyProfile leaf,
        IReadOnlyDictionary<Guid, ProxyProfile>? allProxies,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        error = null;

        var reversed = new List<ProxyProfile>(MaxChainDepth) { leaf };
        var visited = new HashSet<Guid> { leaf.Id };
        ProxyProfile current = leaf;

        while (current.UpstreamProxyId is Guid upstreamId && upstreamId != Guid.Empty)
        {
            if (allProxies is null || !allProxies.TryGetValue(upstreamId, out ProxyProfile? upstream))
            {
                break;
            }

            if (!visited.Add(upstream.Id))
            {
                error = AppLocalization.T(
                    $"检测到链式代理循环引用：{upstream.Name}",
                    $"Detected proxy chain cycle at \"{upstream.Name}\"");
                break;
            }

            if (reversed.Count >= MaxChainDepth)
            {
                error = AppLocalization.T(
                    $"链式代理跳数超过上限（最多 {MaxChainDepth} 跳）",
                    $"Proxy chain exceeds maximum depth ({MaxChainDepth} hops)");
                break;
            }

            reversed.Add(upstream);
            current = upstream;
        }

        reversed.Reverse();
        return reversed;
    }

    /// <summary>
    /// Returns ordered failover candidates [primary, backup1, ...] with cycle protection.
    /// </summary>
    public static IReadOnlyList<ProxyProfile> ResolveFailoverCandidates(
        ProxyProfile primary,
        IReadOnlyDictionary<Guid, ProxyProfile>? allProxies)
    {
        ArgumentNullException.ThrowIfNull(primary);

        var list = new List<ProxyProfile>(MaxFailoverCandidates) { primary };
        var visited = new HashSet<Guid> { primary.Id };
        ProxyProfile current = primary;

        while (current.FailoverProxyId is Guid failoverId && failoverId != Guid.Empty)
        {
            if (allProxies is null || !allProxies.TryGetValue(failoverId, out ProxyProfile? backup))
            {
                break;
            }

            if (!visited.Add(backup.Id) || list.Count >= MaxFailoverCandidates)
            {
                break;
            }

            list.Add(backup);
            current = backup;
        }

        return list;
    }

    public static bool ValidateReferences(
        ProxyProfile editing,
        IEnumerable<ProxyProfile>? allProxies,
        out string error)
    {
        ArgumentNullException.ThrowIfNull(editing);
        error = string.Empty;

        if (editing.UpstreamProxyId == editing.Id)
        {
            error = AppLocalization.T("前置代理不能指向节点自身。", "Upstream proxy cannot reference the node itself.");
            return false;
        }

        if (editing.FailoverProxyId == editing.Id)
        {
            error = AppLocalization.T("备用故障转移节点不能指向节点自身。", "Failover backup proxy cannot reference the node itself.");
            return false;
        }

        var lookup = new Dictionary<Guid, ProxyProfile>();
        if (allProxies is not null)
        {
            foreach (ProxyProfile p in allProxies)
            {
                if (p is not null && p.Id != editing.Id)
                {
                    lookup.TryAdd(p.Id, p);
                }
            }
        }
        lookup[editing.Id] = editing;

        _ = ResolveUpstreamChain(editing, lookup, out string? chainError);
        if (!string.IsNullOrEmpty(chainError))
        {
            error = chainError;
            return false;
        }

        // Check failover cycle explicitly for clear validation feedback.
        var visited = new HashSet<Guid> { editing.Id };
        ProxyProfile cur = editing;
        while (cur.FailoverProxyId is Guid nextId && nextId != Guid.Empty)
        {
            if (!lookup.TryGetValue(nextId, out ProxyProfile? next))
            {
                break;
            }
            if (!visited.Add(next.Id))
            {
                error = AppLocalization.T(
                    $"检测到主备故障转移循环引用：{next.Name}",
                    $"Detected failover cycle at \"{next.Name}\"");
                return false;
            }
            if (visited.Count > MaxFailoverCandidates)
            {
                error = AppLocalization.T(
                    $"主备故障转移链长度超过上限（最多 {MaxFailoverCandidates} 个节点）",
                    $"Failover chain exceeds maximum length ({MaxFailoverCandidates} nodes)");
                return false;
            }
            cur = next;
        }

        // Also verify every downstream node referencing this node doesn't exceed max chain depth or failover length.
        foreach (ProxyProfile node in lookup.Values)
        {
            if (node.Id == editing.Id) continue;

            _ = ResolveUpstreamChain(node, lookup, out string? downstreamChainErr);
            if (!string.IsNullOrEmpty(downstreamChainErr))
            {
                error = downstreamChainErr;
                return false;
            }

            var dVisited = new HashSet<Guid> { node.Id };
            ProxyProfile dCur = node;
            while (dCur.FailoverProxyId is Guid dNextId && dNextId != Guid.Empty)
            {
                if (!lookup.TryGetValue(dNextId, out ProxyProfile? dNext)) break;
                if (!dVisited.Add(dNext.Id))
                {
                    error = AppLocalization.T(
                        $"检测到主备故障转移循环引用：{dNext.Name}",
                        $"Detected failover cycle at \"{dNext.Name}\"");
                    return false;
                }
                if (dVisited.Count > MaxFailoverCandidates)
                {
                    error = AppLocalization.T(
                        $"主备故障转移链长度超过上限（最多 {MaxFailoverCandidates} 个节点）",
                        $"Failover chain exceeds maximum length ({MaxFailoverCandidates} nodes)");
                    return false;
                }
                dCur = dNext;
            }
        }

        return true;
    }

    /// <summary>
    /// Returns true if the leaf node or any resolved upstream hop requires Xray-core.
    /// </summary>
    public static bool RequiresXrayCore(ProxyProfile leaf, IReadOnlyList<ProxyProfile>? upstreamHops)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        if (leaf.RequiresXrayCore)
        {
            return true;
        }

        if (upstreamHops is { Count: > 0 })
        {
            for (int i = 0; i < upstreamHops.Count; i++)
            {
                if (upstreamHops[i].RequiresXrayCore)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Resolves the full upstream chain for <paramref name="leaf"/> and returns true if any hop requires Xray-core.
    /// </summary>
    public static bool ChainRequiresXray(ProxyProfile leaf, IReadOnlyDictionary<Guid, ProxyProfile>? allProxies)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        if (leaf.RequiresXrayCore)
        {
            return true;
        }

        IReadOnlyList<ProxyProfile> chain = ResolveUpstreamChain(leaf, allProxies, out _);
        for (int i = 0; i < chain.Count; i++)
        {
            if (chain[i].RequiresXrayCore)
            {
                return true;
            }
        }

        return false;
    }
}
