using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record RoutingRulePresetEntry(
    RoutingRuleType Type,
    string Pattern,
    string Comment);

public sealed record RoutingRulePreset(
    string Id,
    string NameZh,
    string NameEn,
    string DescriptionZh,
    string DescriptionEn,
    RoutingAction DefaultAction,
    IReadOnlyList<RoutingRulePresetEntry> Rules)
{
    public string DisplayName => AppLocalization.T(NameZh, NameEn);
    public string Description => AppLocalization.T(DescriptionZh, DescriptionEn);
}

public static class RoutingRulePresetService
{
    public const int MaxImportBytes = 4 * 1024 * 1024;
    public const int MaxImportedRules = 20_000;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class ExportRuleDto
    {
        [JsonPropertyName("enabled")]
        public bool Enabled { get; set; } = true;

        [JsonPropertyName("type")]
        public RoutingRuleType Type { get; set; } = RoutingRuleType.DomainSuffix;

        [JsonPropertyName("pattern")]
        public string Pattern { get; set; } = string.Empty;

        [JsonPropertyName("action")]
        public RoutingAction Action { get; set; } = RoutingAction.Direct;

        [JsonPropertyName("targetProxyId")]
        public Guid? TargetProxyId { get; set; }

        [JsonPropertyName("targetProxyName")]
        public string? TargetProxyName { get; set; }

        [JsonPropertyName("comment")]
        public string? Comment { get; set; }
    }

    private sealed class ExportWrapperDto
    {
        [JsonPropertyName("version")]
        public int Version { get; set; } = 1;

        [JsonPropertyName("rules")]
        public List<ExportRuleDto> Rules { get; set; } = [];
    }

    private static readonly IReadOnlyList<RoutingRulePreset> BuiltInPresets =
    [
        new(
            Id: "ai-services",
            NameZh: "AI 服务分流（走代理）",
            NameEn: "AI Services (Proxy)",
            DescriptionZh: "OpenAI / ChatGPT / Claude / Gemini / Perplexity / Grok",
            DescriptionEn: "OpenAI / ChatGPT / Claude / Gemini / Perplexity / Grok",
            DefaultAction: RoutingAction.Proxy,
            Rules:
            [
                new(RoutingRuleType.DomainSuffix, "openai.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "chatgpt.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "oaistatic.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "oaiusercontent.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "anthropic.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "claude.ai", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "gemini.google.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "aistudio.google.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "generativelanguage.googleapis.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "perplexity.ai", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "grok.com", "Preset: AI"),
                new(RoutingRuleType.DomainSuffix, "x.ai", "Preset: AI")
            ]),
        new(
            Id: "dev-services",
            NameZh: "开发与代码托管（走代理）",
            NameEn: "Developer Services (Proxy)",
            DescriptionZh: "GitHub / npm / PyPI / NuGet / Docker / Hugging Face",
            DescriptionEn: "GitHub / npm / PyPI / NuGet / Docker / Hugging Face",
            DefaultAction: RoutingAction.Proxy,
            Rules:
            [
                new(RoutingRuleType.DomainSuffix, "github.com", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "githubusercontent.com", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "githubassets.com", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "npmjs.org", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "pypi.org", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "nuget.org", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "docker.io", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "gcr.io", "Preset: Dev"),
                new(RoutingRuleType.DomainSuffix, "huggingface.co", "Preset: Dev")
            ]),
        new(
            Id: "streaming",
            NameZh: "海外流媒体（走代理）",
            NameEn: "Streaming Media (Proxy)",
            DescriptionZh: "Netflix / YouTube / Disney+ / Spotify / Twitch",
            DescriptionEn: "Netflix / YouTube / Disney+ / Spotify / Twitch",
            DefaultAction: RoutingAction.Proxy,
            Rules:
            [
                new(RoutingRuleType.DomainSuffix, "netflix.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "nflxvideo.net", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "youtube.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "googlevideo.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "ytimg.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "disneyplus.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "spotify.com", "Preset: Streaming"),
                new(RoutingRuleType.DomainSuffix, "twitch.tv", "Preset: Streaming")
            ]),
        new(
            Id: "ad-block",
            NameZh: "常见广告与追踪阻断（Reject）",
            NameEn: "Ads & Trackers (Reject)",
            DescriptionZh: "常见第三方广告与统计域名",
            DescriptionEn: "Common third-party ad and analytics domains",
            DefaultAction: RoutingAction.Reject,
            Rules:
            [
                new(RoutingRuleType.DomainSuffix, "doubleclick.net", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "googlesyndication.com", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "googleadservices.com", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "google-analytics.com", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "adservice.google.com", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "umeng.com", "Preset: AdBlock"),
                new(RoutingRuleType.DomainSuffix, "cnzz.com", "Preset: AdBlock")
            ])
    ];

    public static IReadOnlyList<RoutingRulePreset> GetPresets() => BuiltInPresets;

    public static List<RoutingRule> MaterializePreset(
        RoutingRulePreset preset,
        Guid? targetProxyId = null,
        string? targetProxyName = null)
    {
        ArgumentNullException.ThrowIfNull(preset);
        bool attachTarget = preset.DefaultAction == RoutingAction.Proxy && targetProxyId.HasValue;
        var list = new List<RoutingRule>(preset.Rules.Count);
        foreach (RoutingRulePresetEntry entry in preset.Rules)
        {
            list.Add(new RoutingRule
            {
                Enabled = true,
                Type = entry.Type,
                Pattern = entry.Pattern,
                Action = preset.DefaultAction,
                TargetProxyId = attachTarget ? targetProxyId : null,
                TargetProxyName = attachTarget ? (targetProxyName ?? string.Empty) : string.Empty,
                Comment = entry.Comment
            });
        }
        return list;
    }

    public static string ExportToJson(
        IEnumerable<RoutingRule> rules,
        IReadOnlyDictionary<Guid, string>? proxyNamesById = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var dtos = new List<ExportRuleDto>();
        foreach (RoutingRule r in rules)
        {
            if (r is null) continue;
            Guid? targetId = r.Action == RoutingAction.Proxy ? r.TargetProxyId : null;
            string? targetName = null;
            if (targetId is Guid tid)
            {
                if (proxyNamesById is not null && proxyNamesById.TryGetValue(tid, out string? mapped) && !string.IsNullOrWhiteSpace(mapped))
                {
                    targetName = mapped;
                }
                else if (!string.IsNullOrWhiteSpace(r.TargetProxyName))
                {
                    targetName = r.TargetProxyName;
                }
            }

            dtos.Add(new ExportRuleDto
            {
                Enabled = r.Enabled,
                Type = r.Type,
                Pattern = r.Pattern,
                Action = r.Action,
                TargetProxyId = targetId,
                TargetProxyName = targetName,
                Comment = string.IsNullOrWhiteSpace(r.Comment) ? null : r.Comment.Trim()
            });
        }

        return JsonSerializer.Serialize(new ExportWrapperDto { Version = 1, Rules = dtos }, JsonOptions);
    }

    public static (List<RoutingRule> Rules, int SkippedCount) ImportRules(
        string? content,
        IReadOnlyList<ProxyProfile>? availableProxies = null,
        IReadOnlyList<ProxyStrategyGroup>? availableStrategyGroups = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return ([], 0);
        }

        if (Encoding.UTF8.GetByteCount(content) > MaxImportBytes)
        {
            throw new InvalidDataException(
                AppLocalization.T("规则内容体积超出安全上限（最大 4 MB）。", "Routing rules content exceeds safety size limit (max 4 MB)."));
        }

        string trimmed = content.Trim();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            return ImportFromJson(trimmed, availableProxies, availableStrategyGroups);
        }

        return ImportFromTextLines(trimmed, availableProxies, availableStrategyGroups);
    }

    private static (List<RoutingRule> Rules, int SkippedCount) ImportFromJson(
        string json,
        IReadOnlyList<ProxyProfile>? availableProxies,
        IReadOnlyList<ProxyStrategyGroup>? availableStrategyGroups)
    {
        List<ExportRuleDto>? dtos = null;
        try
        {
            if (json.StartsWith('{'))
            {
                ExportWrapperDto? wrapper = JsonSerializer.Deserialize<ExportWrapperDto>(json, JsonOptions);
                dtos = wrapper?.Rules;
            }
            else
            {
                dtos = JsonSerializer.Deserialize<List<ExportRuleDto>>(json, JsonOptions);
            }
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(
                AppLocalization.T($"分流规则 JSON 解析失败: {ex.Message}", $"Invalid routing rules JSON: {ex.Message}"),
                ex);
        }

        if (dtos is null || dtos.Count == 0)
        {
            return ([], 0);
        }

        if (dtos.Count > MaxImportedRules)
        {
            throw new InvalidDataException(
                AppLocalization.T($"导入规则数量超出安全上限（最多 {MaxImportedRules} 条）。", $"Imported rule count exceeds safety limit (max {MaxImportedRules})."));
        }

        var rules = new List<RoutingRule>(dtos.Count);
        int skipped = 0;
        foreach (ExportRuleDto? dto in dtos)
        {
            if (dto is null || !RoutingRule.ValidatePattern(dto.Type, dto.Pattern, out string normalized, out _))
            {
                skipped++;
                continue;
            }

            (Guid? resolvedId, string resolvedName) = ResolveTargetProxy(
                dto.Action,
                dto.TargetProxyId,
                dto.TargetProxyName,
                availableProxies,
                availableStrategyGroups);

            rules.Add(new RoutingRule
            {
                Enabled = dto.Enabled,
                Type = dto.Type,
                Pattern = normalized,
                Action = dto.Action,
                TargetProxyId = resolvedId,
                TargetProxyName = resolvedName,
                Comment = dto.Comment?.Trim() ?? string.Empty
            });
        }

        return (rules, skipped);
    }

    private static (List<RoutingRule> Rules, int SkippedCount) ImportFromTextLines(
        string text,
        IReadOnlyList<ProxyProfile>? availableProxies,
        IReadOnlyList<ProxyStrategyGroup>? availableStrategyGroups)
    {
        var rules = new List<RoutingRule>();
        int skipped = 0;

        string[] lines = text.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);
        foreach (string rawLine in lines)
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) ||
                line.StartsWith('#') ||
                line.StartsWith("//", StringComparison.Ordinal) ||
                line.StartsWith(';'))
            {
                continue;
            }

            string[] parts = line.Split(',');
            if (parts.Length < 2)
            {
                skipped++;
                continue;
            }

            string rawType = parts[0].Trim().ToUpperInvariant();
            RoutingRuleType? ruleType = rawType switch
            {
                "DOMAIN-SUFFIX" or "DOMAINSUFFIX" => RoutingRuleType.DomainSuffix,
                "DOMAIN" or "DOMAIN-EXACT" or "DOMAINEXACT" => RoutingRuleType.DomainExact,
                "DOMAIN-KEYWORD" or "DOMAINKEYWORD" => RoutingRuleType.DomainKeyword,
                "IP-CIDR" or "IP-CIDR6" or "IPCIDR" => RoutingRuleType.IpCidr,
                _ => null
            };
            if (ruleType is null)
            {
                skipped++;
                continue;
            }

            string rawPattern = parts[1].Trim();
            if (!RoutingRule.ValidatePattern(ruleType.Value, rawPattern, out string normalized, out _))
            {
                skipped++;
                continue;
            }

            RoutingAction action = RoutingAction.Proxy;
            Guid? targetProxyId = null;
            string targetProxyName = string.Empty;
            string comment = string.Empty;

            int commentStartIdx = 3;
            if (parts.Length >= 3)
            {
                string rawAction = parts[2].Trim();
                if (string.Equals(rawAction, "DIRECT", StringComparison.OrdinalIgnoreCase))
                {
                    action = RoutingAction.Direct;
                }
                else if (string.Equals(rawAction, "REJECT", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(rawAction, "BLOCK", StringComparison.OrdinalIgnoreCase))
                {
                    action = RoutingAction.Reject;
                }
                else if (string.Equals(rawAction, "PROXY", StringComparison.OrdinalIgnoreCase))
                {
                    action = RoutingAction.Proxy;
                }
                else if (string.Equals(rawAction, "no-resolve", StringComparison.OrdinalIgnoreCase))
                {
                    action = RoutingAction.Proxy;
                }
                else if (TryFindTargetByName(availableProxies, availableStrategyGroups, rawAction, out Guid matchedId, out string matchedName))
                {
                    action = RoutingAction.Proxy;
                    targetProxyId = matchedId;
                    targetProxyName = matchedName;
                }
                else
                {
                    action = RoutingAction.Proxy;
                    comment = rawAction;
                }
            }

            if (parts.Length > commentStartIdx)
            {
                var extraParts = new List<string>();
                for (int i = commentStartIdx; i < parts.Length; i++)
                {
                    string extra = parts[i].Trim();
                    if (string.IsNullOrEmpty(extra) ||
                        string.Equals(extra, "no-resolve", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (action == RoutingAction.Proxy &&
                        !targetProxyId.HasValue &&
                        TryFindTargetByName(availableProxies, availableStrategyGroups, extra, out Guid matchedId, out string matchedName))
                    {
                        targetProxyId = matchedId;
                        targetProxyName = matchedName;
                        continue;
                    }
                    extraParts.Add(extra);
                }
                if (extraParts.Count > 0)
                {
                    comment = string.IsNullOrEmpty(comment)
                        ? string.Join(", ", extraParts)
                        : $"{comment}, {string.Join(", ", extraParts)}";
                }
            }

            if (rules.Count >= MaxImportedRules)
            {
                throw new InvalidDataException(
                    AppLocalization.T($"导入规则数量超出安全上限（最多 {MaxImportedRules} 条）。", $"Imported rule count exceeds safety limit (max {MaxImportedRules})."));
            }

            rules.Add(new RoutingRule
            {
                Enabled = true,
                Type = ruleType.Value,
                Pattern = normalized,
                Action = action,
                TargetProxyId = action == RoutingAction.Proxy ? targetProxyId : null,
                TargetProxyName = action == RoutingAction.Proxy ? targetProxyName : string.Empty,
                Comment = comment
            });
        }

        return (rules, skipped);
    }

    private static (Guid? TargetId, string TargetName) ResolveTargetProxy(
        RoutingAction action,
        Guid? rawId,
        string? rawName,
        IReadOnlyList<ProxyProfile>? availableProxies,
        IReadOnlyList<ProxyStrategyGroup>? availableStrategyGroups)
    {
        if (action != RoutingAction.Proxy)
        {
            return (null, string.Empty);
        }

        bool hasProxies = availableProxies is { Count: > 0 };
        bool hasGroups = availableStrategyGroups is { Count: > 0 };
        if (!hasProxies && !hasGroups)
        {
            return (rawId, rawName ?? string.Empty);
        }

        if (rawId is Guid id)
        {
            ProxyProfile? byId = availableProxies?.FirstOrDefault(p => p.Id == id);
            if (byId is not null)
            {
                return (byId.Id, byId.Name);
            }
            ProxyStrategyGroup? groupById = availableStrategyGroups?.FirstOrDefault(g => g.Id == id);
            if (groupById is not null)
            {
                return (groupById.Id, $"⚡ {groupById.Name}");
            }
        }

        if (!string.IsNullOrWhiteSpace(rawName) &&
            TryFindTargetByName(availableProxies, availableStrategyGroups, rawName.Trim(), out Guid matchedId, out string matchedName))
        {
            return (matchedId, matchedName);
        }

        return (null, string.Empty);
    }

    private static bool TryFindTargetByName(
        IReadOnlyList<ProxyProfile>? availableProxies,
        IReadOnlyList<ProxyStrategyGroup>? availableStrategyGroups,
        string name,
        out Guid matchedId,
        out string matchedName)
    {
        matchedId = Guid.Empty;
        matchedName = string.Empty;
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        string trimmed = name.Trim();
        ProxyProfile? foundProxy = availableProxies?.FirstOrDefault(p =>
            string.Equals(p.Name?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
        if (foundProxy is not null)
        {
            matchedId = foundProxy.Id;
            matchedName = foundProxy.Name ?? string.Empty;
            return true;
        }

        string normalizedGroupName = trimmed.TrimStart('⚡', ' ');
        ProxyStrategyGroup? foundGroup = availableStrategyGroups?.FirstOrDefault(g =>
            string.Equals(g.Name?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(g.Name?.Trim(), normalizedGroupName, StringComparison.OrdinalIgnoreCase));
        if (foundGroup is not null)
        {
            matchedId = foundGroup.Id;
            matchedName = $"⚡ {foundGroup.Name}";
            return true;
        }

        return false;
    }

    public static Dictionary<Guid, BrowserProxyRuleTarget> BuildBrowserRuleTargets(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var result = new Dictionary<Guid, BrowserProxyRuleTarget>();
        if (config.RoutingRules is null || config.RoutingRules.Count == 0 || config.Proxies is null || config.Proxies.Count == 0)
        {
            return result;
        }

        IReadOnlyDictionary<Guid, ProxyProfile> lookup = ProxyChainResolver.BuildLookup(config.Proxies);
        foreach (RoutingRule rule in config.RoutingRules)
        {
            if (rule is null || !rule.Enabled || rule.Action != RoutingAction.Proxy || !rule.TargetProxyId.HasValue)
            {
                continue;
            }

            Guid targetId = rule.TargetProxyId.Value;
            if (result.ContainsKey(targetId)) continue;

            ProxyProfile? found = ProxyStrategyGroupService.ResolveEffectiveProxy(
                targetId, config.Proxies, config.StrategyGroups, out ProxyStrategyGroup? matchedGroup);
            if (found is null) continue;

            _ = ProxyChainResolver.ResolveUpstreamChain(found, lookup, out string? chainError);
            if (!string.IsNullOrEmpty(chainError)) continue;

            IReadOnlyList<ProxyProfile> candidates = matchedGroup is not null
                ? ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, config.Proxies)
                : ProxyChainResolver.ResolveFailoverCandidates(found, lookup);
            if (candidates.Count == 0) continue;

            var clonedCandidates = candidates.Select(p => p.Clone()).ToList();
            var upstreamChainsById = new Dictionary<Guid, IReadOnlyList<ProxyProfile>>();
            foreach (ProxyProfile candidate in candidates)
            {
                IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(candidate, lookup, out _);
                if (chain.Count > 1)
                {
                    upstreamChainsById[candidate.Id] = chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList();
                }
            }

            ProxyProfile primaryClone = clonedCandidates[0];
            upstreamChainsById.TryGetValue(primaryClone.Id, out IReadOnlyList<ProxyProfile>? primaryHops);

            result[targetId] = new BrowserProxyRuleTarget(
                Proxy: primaryClone,
                UpstreamHops: primaryHops,
                FailoverCandidates: clonedCandidates,
                FailoverTimeoutSeconds: primaryClone.FailoverTimeoutSeconds,
                UpstreamChainsByProxyId: upstreamChainsById);
        }

        return result;
    }
}
