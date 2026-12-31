using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed class BridgeLaunchRequest
{
    [JsonPropertyName("appName")]
    public string AppName { get; set; } = string.Empty;

    [JsonPropertyName("exePath")]
    public string ExePath { get; set; } = string.Empty;

    [JsonPropertyName("arguments")]
    public string Arguments { get; set; } = string.Empty;

    [JsonPropertyName("workingDirectory")]
    public string WorkingDirectory { get; set; } = string.Empty;

    [JsonPropertyName("remoteDns")]
    public bool RemoteDns { get; set; } = true;

    [JsonPropertyName("bypassLan")]
    public bool BypassLan { get; set; } = true;

    [JsonPropertyName("bypassCn")]
    public bool BypassCn { get; set; }

    [JsonPropertyName("routingRules")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<RoutingRule>? RoutingRules { get; set; }

    [JsonPropertyName("injectChildren")]
    public bool InjectChildren { get; set; } = true;

    [JsonPropertyName("ignoreSystemProxy")]
    public bool IgnoreSystemProxy { get; set; } = true;

    [JsonPropertyName("enableUdpProxy")]
    public bool EnableUdpProxy { get; set; } = true;

    [JsonPropertyName("blockPublicUdp")]
    public bool BlockPublicUdp { get; set; }

    private int _maxInstances = 1;

    [JsonPropertyName("maxInstances")]
    public int MaxInstances
    {
        get => _maxInstances < 1 ? 1 : _maxInstances;
        set => _maxInstances = value < 1 ? 1 : value;
    }

    [JsonPropertyName("isolateProfileDir")]
    public bool IsolateProfileDir { get; set; }

    [JsonPropertyName("accountId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? AccountId { get; set; }

    [JsonPropertyName("accountName")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AccountName { get; set; }

    [JsonPropertyName("profileDirOverride")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProfileDirOverride { get; set; }

    [JsonPropertyName("profileRootFolderName")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProfileRootFolderName { get; set; }

    [JsonPropertyName("bypassGlobalTun")]
    public bool BypassGlobalTun { get; set; } = true;

    [JsonPropertyName("preferredOutboundInterface")]
    public string? PreferredOutboundInterface { get; set; }

    [JsonPropertyName("xrayCorePath")]
    public string? XrayCorePath { get; set; }

    [JsonPropertyName("language")]
    public string? Language { get; set; }

    [JsonPropertyName("proxy")]
    public BridgeProxyConfig? Proxy { get; set; }

    [JsonPropertyName("ruleTargetProxies")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<Guid, BridgeProxyConfig>? RuleTargetProxies { get; set; }

    public string? ResolveEffectiveProfileDirectory(string baseDir)
    {
        if (!string.IsNullOrWhiteSpace(ProfileDirOverride))
        {
            return ProfileDirOverride.Trim();
        }

        if (IsolateProfileDir)
        {
            string rootName = !string.IsNullOrWhiteSpace(ProfileRootFolderName)
                ? ProfileRootFolderName.Trim()
                : AppName;
            return AppPaths.GetAppProfileDirectory(rootName, ExePath, baseDir);
        }

        return null;
    }

    public string? ResolveInstanceProfileScope(string baseDir)
    {
        if (!AccountId.HasValue && string.IsNullOrWhiteSpace(ProfileDirOverride))
        {
            return null;
        }

        string effectiveArgs = BuildEffectiveArguments(baseDir);
        string? fromArgs = ProcessInstanceCounter.TryExtractBrowserProfileDirectory(effectiveArgs);
        return !string.IsNullOrWhiteSpace(fromArgs)
            ? fromArgs
            : ResolveEffectiveProfileDirectory(baseDir);
    }

    public string? ResolveExcludedProfileSubtree(string baseDir)
    {
        if (AccountId.HasValue || !string.IsNullOrWhiteSpace(ProfileDirOverride))
        {
            return null;
        }

        string rootName = !string.IsNullOrWhiteSpace(ProfileRootFolderName)
            ? ProfileRootFolderName.Trim()
            : AppName;
        string appProfileDir = AppPaths.GetAppProfileDirectory(rootName, ExePath, baseDir);
        return Path.Combine(appProfileDir, AppPaths.AccountsFolderName);
    }

    public static string EscapeArgForQuotes(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        string cleaned = value
            .Replace("\"", string.Empty, StringComparison.Ordinal)
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal)
            .Replace("\0", string.Empty, StringComparison.Ordinal)
            .Trim();
        int trailingBackslashes = 0;
        for (int i = cleaned.Length - 1; i >= 0 && cleaned[i] == '\\'; i--)
        {
            trailingBackslashes++;
        }
        return trailingBackslashes > 0 ? cleaned + new string('\\', trailingBackslashes) : cleaned;
    }

    public string BuildEffectiveArguments(string baseDir)
    {
        string rawArgs = Arguments?.Trim() ?? string.Empty;
        string? profileDir = ResolveEffectiveProfileDirectory(baseDir);
        if (string.IsNullOrWhiteSpace(profileDir))
        {
            return rawArgs;
        }

        string safeProfileDir = EscapeArgForQuotes(profileDir);
        if (string.IsNullOrEmpty(safeProfileDir))
        {
            return rawArgs;
        }

        if (AppProfile.IsFirefoxBrowserExe(ExePath))
        {
            bool hasProfileFlag = ContainsCommandLineFlag(rawArgs, "-profile", "--profile", "-P");
            bool hasNoRemoteFlag = ContainsCommandLineFlag(rawArgs, "-no-remote", "--no-remote");

            var parts = new List<string>(3);
            if (!string.IsNullOrEmpty(rawArgs)) parts.Add(rawArgs);
            if (!hasProfileFlag) parts.Add($"-profile \"{safeProfileDir}\"");
            if (!hasNoRemoteFlag) parts.Add("-no-remote");
            return string.Join(' ', parts);
        }

        if (ContainsCommandLineFlag(rawArgs, "--user-data-dir"))
        {
            return rawArgs;
        }

        string userDataArg = $"--user-data-dir=\"{safeProfileDir}\"";
        return string.IsNullOrEmpty(rawArgs) ? userDataArg : $"{rawArgs} {userDataArg}";
    }

    public static BridgeLaunchRequest FromAppProfile(
        AppProfile app,
        BrowserAccountProfile? account,
        ProxyProfile? proxy,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        string? xrayCorePath,
        string? baseDir = null,
        IEnumerable<RoutingRule>? routingRules = null,
        IEnumerable<ProxyProfile>? allProxies = null,
        IEnumerable<ProxyStrategyGroup>? strategyGroups = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        IReadOnlyList<ProxyProfile>? proxyList = allProxies as IReadOnlyList<ProxyProfile> ?? allProxies?.ToList();
        IReadOnlyList<ProxyStrategyGroup>? groupList = strategyGroups as IReadOnlyList<ProxyStrategyGroup> ?? strategyGroups?.ToList();
        IReadOnlyDictionary<Guid, ProxyProfile>? proxyLookup = proxyList is not null
            ? ProxyChainResolver.BuildLookup(proxyList)
            : null;

        BridgeProxyConfig? BuildBridgeProxy(Guid targetId)
        {
            if (proxyList is null) return null;
            ProxyProfile? effective = ProxyStrategyGroupService.ResolveEffectiveProxy(
                targetId, proxyList, groupList, out ProxyStrategyGroup? matchedGroup);
            if (matchedGroup is not null)
            {
                IReadOnlyList<ProxyProfile> ordered = ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, proxyList);
                return ordered.Count > 0 ? BridgeProxyConfig.FromCandidates(ordered, proxyLookup) : null;
            }
            return effective is not null ? BridgeProxyConfig.FromProfile(effective, proxyLookup) : null;
        }

        List<RoutingRule>? enabledRules = routingRules?
            .Where(r => r is not null && r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern))
            .Select(r => r.Clone())
            .ToList();
        if (enabledRules is { Count: 0 })
        {
            enabledRules = null;
        }

        Dictionary<Guid, BridgeProxyConfig>? ruleTargetProxies = null;
        if (enabledRules is not null && proxyList is not null)
        {
            foreach (RoutingRule rule in enabledRules)
            {
                if (rule.Action != RoutingAction.Proxy || rule.TargetProxyId is not Guid tid) continue;
                if (ruleTargetProxies is not null && ruleTargetProxies.ContainsKey(tid)) continue;
                BridgeProxyConfig? targetCfg = BuildBridgeProxy(tid);
                if (targetCfg is not null)
                {
                    ruleTargetProxies ??= new Dictionary<Guid, BridgeProxyConfig>();
                    ruleTargetProxies[tid] = targetCfg;
                }
            }
        }

        Guid? boundId = account is not null ? account.ProxyProfileId : app.ProxyProfileId;
        BridgeProxyConfig? primaryBridgeProxy = null;
        if (boundId is Guid bId && proxyList is not null && groupList is { Count: > 0 } &&
            groupList.Any(g => g.Id == bId))
        {
            primaryBridgeProxy = BuildBridgeProxy(bId);
        }
        else if (proxy is not null)
        {
            primaryBridgeProxy = BridgeProxyConfig.FromProfile(proxy, proxyLookup);
        }

        string appDisplayName = string.IsNullOrWhiteSpace(app.Name)
            ? Path.GetFileName(app.ExePath)
            : app.Name;

        string workingDir = string.IsNullOrWhiteSpace(app.WorkingDirectory)
            ? (Path.GetDirectoryName(app.ExePath) ?? string.Empty)
            : app.WorkingDirectory;

        string? rootFolder = string.IsNullOrWhiteSpace(app.ProfileRootFolderName)
            ? null
            : app.ProfileRootFolderName.Trim();

        if (account is null)
        {
            if (app.RequiresBrowserAccount)
            {
                throw new InvalidOperationException(AppLocalization.T(
                    $"浏览器应用「{appDisplayName}」不支持直接启动，请先添加并选择独立浏览器账户后启动。",
                    $"Browser app \"{appDisplayName}\" cannot be launched directly. Add and select an isolated browser account first."));
            }

            return new BridgeLaunchRequest
            {
                AppName = appDisplayName,
                ExePath = app.ExePath,
                Arguments = app.Arguments ?? string.Empty,
                WorkingDirectory = workingDir,
                RemoteDns = app.RemoteDns,
                BypassLan = app.BypassLan,
                BypassCn = app.BypassCn,
                RoutingRules = enabledRules,
                InjectChildren = app.InjectChildren,
                IgnoreSystemProxy = app.IgnoreSystemProxy,
                BlockPublicUdp = app.BlockPublicUdp,
                EnableUdpProxy = app.EnableUdpProxy,
                MaxInstances = app.MaxInstances,
                IsolateProfileDir = app.GetEffectiveIsolateProfileDir(),
                AccountId = null,
                AccountName = null,
                ProfileDirOverride = null,
                ProfileRootFolderName = rootFolder,
                BypassGlobalTun = bypassGlobalTun,
                PreferredOutboundInterface = preferredOutboundInterface,
                XrayCorePath = xrayCorePath,
                Language = AppLocalization.CurrentLanguage,
                Proxy = primaryBridgeProxy,
                RuleTargetProxies = ruleTargetProxies
            };
        }

        string accountDisplayName = string.IsNullOrWhiteSpace(account.Name)
            ? account.GetEffectiveFolderName()
            : account.Name.Trim();

        string baseArgs = app.Arguments?.Trim() ?? string.Empty;
        string extraArgs = account.ExtraArguments?.Trim() ?? string.Empty;
        string mergedArgs = string.IsNullOrEmpty(baseArgs)
            ? extraArgs
            : string.IsNullOrEmpty(extraArgs)
                ? baseArgs
                : $"{baseArgs} {extraArgs}";

        string effectiveBaseDir = AppPaths.ResolveBaseDirectory(baseDir);
        string accountProfileDir = AppPaths.GetBrowserAccountProfileDirectory(app, account, effectiveBaseDir);

        return new BridgeLaunchRequest
        {
            AppName = $"{appDisplayName} · {accountDisplayName}",
            ExePath = app.ExePath,
            Arguments = mergedArgs,
            WorkingDirectory = workingDir,
            RemoteDns = app.RemoteDns,
            BypassLan = app.BypassLan,
            BypassCn = app.BypassCn,
            RoutingRules = enabledRules,
            InjectChildren = app.InjectChildren,
            IgnoreSystemProxy = app.IgnoreSystemProxy,
            BlockPublicUdp = app.BlockPublicUdp,
            EnableUdpProxy = app.EnableUdpProxy,
            MaxInstances = 1,
            IsolateProfileDir = true,
            AccountId = account.Id,
            AccountName = accountDisplayName,
            ProfileDirOverride = accountProfileDir,
            ProfileRootFolderName = rootFolder,
            BypassGlobalTun = bypassGlobalTun,
            PreferredOutboundInterface = preferredOutboundInterface,
            XrayCorePath = xrayCorePath,
            Language = AppLocalization.CurrentLanguage,
            Proxy = primaryBridgeProxy,
            RuleTargetProxies = ruleTargetProxies
        };
    }

    private static bool ContainsCommandLineFlag(string commandLine, params string[] flags)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;

        foreach (string token in SplitCommandLineTokens(commandLine))
        {
            foreach (string flag in flags)
            {
                if (string.Equals(token, flag, StringComparison.OrdinalIgnoreCase) ||
                    token.StartsWith(flag + "=", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static List<string> SplitCommandLineTokens(string commandLine)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < commandLine.Length; i++)
        {
            char c = commandLine[i];
            if (c == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }
                continue;
            }

            current.Append(c);
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString());
        }

        return tokens;
    }
}

public sealed class BridgeProxyConfig
{
    [JsonPropertyName("id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? Id { get; set; }

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Socks5;

    [JsonPropertyName("host")]
    public string Host { get; set; } = "127.0.0.1";

    [JsonPropertyName("port")]
    public int Port { get; set; } = 1080;

    [JsonPropertyName("username")]
    public string Username { get; set; } = string.Empty;

    [JsonPropertyName("password")]
    public string Password { get; set; } = string.Empty;

    [JsonPropertyName("vless")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public VlessSettings? Vless { get; set; }

    [JsonPropertyName("trojan")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public TrojanSettings? Trojan { get; set; }

    [JsonPropertyName("vmess")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public VmessSettings? Vmess { get; set; }

    [JsonPropertyName("shadowsocks")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ShadowsocksSettings? Shadowsocks { get; set; }

    [JsonPropertyName("upstreamChain")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<BridgeProxyConfig>? UpstreamChain { get; set; }

    [JsonPropertyName("failoverProxy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public BridgeProxyConfig? FailoverProxy { get; set; }

    [JsonPropertyName("failoverTimeoutSeconds")]
    public int FailoverTimeoutSeconds { get; set; } = 5;

    public static BridgeProxyConfig FromCandidates(
        IReadOnlyList<ProxyProfile> candidates,
        IReadOnlyDictionary<Guid, ProxyProfile>? allProxies = null)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (candidates.Count == 0)
        {
            throw new ArgumentException("At least one proxy candidate is required.", nameof(candidates));
        }

        BridgeProxyConfig dto = FromProfileSingle(candidates[0]);
        if (allProxies is not null)
        {
            IReadOnlyList<ProxyProfile> primaryChain = ProxyChainResolver.ResolveUpstreamChain(candidates[0], allProxies, out _);
            if (primaryChain.Count > 1)
            {
                dto.UpstreamChain = primaryChain.Take(primaryChain.Count - 1).Select(FromProfileSingle).ToList();
            }
        }

        if (candidates.Count > 1)
        {
            BridgeProxyConfig? tail = null;
            for (int i = candidates.Count - 1; i >= 1; i--)
            {
                BridgeProxyConfig backupDto = FromProfileSingle(candidates[i]);
                if (allProxies is not null)
                {
                    IReadOnlyList<ProxyProfile> backupChain = ProxyChainResolver.ResolveUpstreamChain(candidates[i], allProxies, out _);
                    if (backupChain.Count > 1)
                    {
                        backupDto.UpstreamChain = backupChain.Take(backupChain.Count - 1).Select(FromProfileSingle).ToList();
                    }
                }
                backupDto.FailoverProxy = tail;
                tail = backupDto;
            }
            dto.FailoverProxy = tail;
        }

        return dto;
    }

    public static BridgeProxyConfig FromProfile(
        ProxyProfile profile,
        IReadOnlyDictionary<Guid, ProxyProfile>? allProxies = null)
    {
        var dto = FromProfileSingle(profile);
        if (allProxies is null)
        {
            return dto;
        }

        IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(profile, allProxies, out _);
        if (chain.Count > 1)
        {
            // Exclude the leaf itself; store ordered upstream hops [entryHop, ..., immediateUpstream].
            dto.UpstreamChain = chain.Take(chain.Count - 1).Select(FromProfileSingle).ToList();
        }

        IReadOnlyList<ProxyProfile> candidates = ProxyChainResolver.ResolveFailoverCandidates(profile, allProxies);
        if (candidates.Count > 1)
        {
            BridgeProxyConfig? tail = null;
            for (int i = candidates.Count - 1; i >= 1; i--)
            {
                BridgeProxyConfig backupDto = FromProfileSingle(candidates[i]);
                IReadOnlyList<ProxyProfile> backupChain = ProxyChainResolver.ResolveUpstreamChain(candidates[i], allProxies, out _);
                if (backupChain.Count > 1)
                {
                    backupDto.UpstreamChain = backupChain.Take(backupChain.Count - 1).Select(FromProfileSingle).ToList();
                }
                backupDto.FailoverProxy = tail;
                tail = backupDto;
            }
            dto.FailoverProxy = tail;
        }

        return dto;
    }

    private static BridgeProxyConfig FromProfileSingle(ProxyProfile profile) => new()
    {
        Id = profile.Id,
        Name = profile.Name,
        Protocol = profile.Protocol,
        Host = profile.Host,
        Port = profile.Port,
        Username = profile.Username,
        Password = profile.Password,
        Vless = profile.Vless?.Clone(),
        Trojan = profile.Trojan?.Clone(),
        Vmess = profile.Vmess?.Clone(),
        Shadowsocks = profile.Shadowsocks?.Clone(),
        FailoverTimeoutSeconds = profile.FailoverTimeoutSeconds
    };

    public ProxyProfile ToProfile() => new()
    {
        Id = Id ?? Guid.NewGuid(),
        Name = Name,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        Password = Password,
        Vless = Vless?.Clone(),
        Trojan = Trojan?.Clone(),
        Vmess = Vmess?.Clone(),
        Shadowsocks = Shadowsocks?.Clone(),
        FailoverTimeoutSeconds = FailoverTimeoutSeconds
    };
}

public sealed class BridgeHandshakeResponse
{
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("bridgePid")]
    public uint BridgePid { get; set; }

    [JsonPropertyName("portV4")]
    public ushort PortV4 { get; set; }

    [JsonPropertyName("portV6")]
    public ushort PortV6 { get; set; }

    [JsonPropertyName("targetPid")]
    public uint TargetPid { get; set; }

    [JsonPropertyName("arch")]
    public string? Arch { get; set; }

    [JsonPropertyName("warning")]
    public string? Warning { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}

public sealed class UiBridgeEnvelope
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty; // "status" | "event" | "conn" | "commandResult"

    [JsonPropertyName("bridgePid")]
    public uint BridgePid { get; set; }

    [JsonPropertyName("status")]
    public BridgeStatusDto? Status { get; set; }

    [JsonPropertyName("event")]
    public BridgeEventDto? Event { get; set; }

    [JsonPropertyName("conn")]
    public BridgeConnectionDto? Connection { get; set; }

    [JsonPropertyName("commandResult")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public UiBridgeCommandResult? CommandResult { get; set; }
}

public sealed class UiBridgeCommand
{
    [JsonPropertyName("commandId")]
    public string CommandId { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty; // "switch_proxy" | "terminate"

    [JsonPropertyName("proxy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public BridgeProxyConfig? Proxy { get; set; }

    [JsonPropertyName("proxyId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? ProxyId { get; set; }

    [JsonPropertyName("xrayCorePath")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? XrayCorePath { get; set; }
}

public sealed class UiBridgeCommandResult
{
    [JsonPropertyName("commandId")]
    public string CommandId { get; set; } = string.Empty;

    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("message")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Message { get; set; }

    [JsonPropertyName("proxyId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? ProxyId { get; set; }

    [JsonPropertyName("proxyName")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProxyName { get; set; }
}

public sealed class BridgeStatusDto
{
    [JsonPropertyName("bridgePid")]
    public uint BridgePid { get; set; }

    [JsonPropertyName("appName")]
    public string AppName { get; set; } = string.Empty;

    [JsonPropertyName("targetPid")]
    public uint TargetPid { get; set; }

    [JsonPropertyName("portV4")]
    public ushort PortV4 { get; set; }

    [JsonPropertyName("portV6")]
    public ushort PortV6 { get; set; }

    [JsonPropertyName("activeConnections")]
    public int ActiveConnections { get; set; }

    [JsonPropertyName("alive")]
    public bool Alive { get; set; }

    [JsonPropertyName("accountId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? AccountId { get; set; }

    [JsonPropertyName("accountName")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AccountName { get; set; }

    [JsonPropertyName("currentProxyId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? CurrentProxyId { get; set; }

    [JsonPropertyName("currentProxyName")]
    public string CurrentProxyName { get; set; } = "Direct";
}

public sealed class BridgeEventDto
{
    [JsonPropertyName("timestampMs")]
    public long TimestampMs { get; set; }

    [JsonPropertyName("bridgePid")]
    public uint BridgePid { get; set; }

    [JsonPropertyName("sessionId")]
    public uint SessionId { get; set; }

    [JsonPropertyName("pid")]
    public uint Pid { get; set; }

    [JsonPropertyName("parentPid")]
    public uint ParentPid { get; set; }

    [JsonPropertyName("arch")]
    public string Arch { get; set; } = string.Empty;

    [JsonPropertyName("processName")]
    public string ProcessName { get; set; } = string.Empty;

    [JsonPropertyName("eventType")]
    public string EventType { get; set; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    public static BridgeEventDto FromRecord(ProcessEventRecord r) => new()
    {
        TimestampMs = new DateTimeOffset(r.Timestamp).ToUnixTimeMilliseconds(),
        BridgePid = r.BridgePid,
        SessionId = r.SessionId,
        Pid = r.Pid,
        ParentPid = r.ParentPid,
        Arch = r.Arch,
        ProcessName = r.ProcessName,
        EventType = r.EventType,
        Message = r.Message
    };

    public ProcessEventRecord ToRecord() => new()
    {
        Timestamp = TimestampMs > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(TimestampMs).LocalDateTime
            : DateTime.Now,
        BridgePid = BridgePid,
        SessionId = SessionId,
        Pid = Pid,
        ParentPid = ParentPid,
        Arch = Arch,
        ProcessName = ProcessName,
        EventType = EventType,
        Message = Message
    };
}

public sealed class BridgeConnectionDto
{
    [JsonPropertyName("id")]
    public long Id { get; set; }

    [JsonPropertyName("bridgePid")]
    public uint BridgePid { get; set; }

    [JsonPropertyName("startTimeMs")]
    public long StartTimeMs { get; set; }

    [JsonPropertyName("processName")]
    public string ProcessName { get; set; } = string.Empty;

    [JsonPropertyName("pid")]
    public uint Pid { get; set; }

    [JsonPropertyName("targetDisplay")]
    public string TargetDisplay { get; set; } = string.Empty;

    [JsonPropertyName("fakeIp")]
    public string FakeIp { get; set; } = string.Empty;

    [JsonPropertyName("proxyName")]
    public string ProxyName { get; set; } = "Direct";

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "Direct";

    [JsonPropertyName("status")]
    public string Status { get; set; } = "Connecting";

    [JsonPropertyName("latencyMs")]
    public int LatencyMs { get; set; }

    [JsonPropertyName("bytesUp")]
    public long BytesUp { get; set; }

    [JsonPropertyName("bytesDown")]
    public long BytesDown { get; set; }

    [JsonPropertyName("errorMessage")]
    public string ErrorMessage { get; set; } = string.Empty;

    public static BridgeConnectionDto FromRecord(ConnectionRecord r) => new()
    {
        Id = r.Id,
        BridgePid = r.BridgePid,
        StartTimeMs = new DateTimeOffset(r.StartTime).ToUnixTimeMilliseconds(),
        ProcessName = r.ProcessName,
        Pid = r.Pid,
        TargetDisplay = r.TargetDisplay,
        FakeIp = r.FakeIp,
        ProxyName = r.ProxyName,
        Protocol = r.Protocol,
        Status = r.RawStatus,
        LatencyMs = r.RawLatencyMs,
        BytesUp = r.RawBytesUp,
        BytesDown = r.RawBytesDown,
        ErrorMessage = r.RawErrorMessage
    };

    public ConnectionRecord ToRecord()
    {
        var rec = new ConnectionRecord
        {
            Id = Id,
            BridgePid = BridgePid,
            StartTime = StartTimeMs > 0
                ? DateTimeOffset.FromUnixTimeMilliseconds(StartTimeMs).LocalDateTime
                : DateTime.Now,
            ProcessName = ProcessName,
            Pid = Pid,
            TargetDisplay = TargetDisplay,
            FakeIp = FakeIp,
            ProxyName = ProxyName,
            Protocol = Protocol,
            Status = Status,
            LatencyMs = LatencyMs,
            BytesUp = BytesUp,
            BytesDown = BytesDown,
            ErrorMessage = ErrorMessage
        };
        rec.ApplySnapshot(Status, LatencyMs, BytesUp, BytesDown, ErrorMessage);
        return rec;
    }
}

public static class BridgeIpcCodec
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static string GetUiPipeName(uint bridgePid) => $"AppProxy_Ui_{bridgePid}";

    public static string EncodeLaunchRequestBase64(BridgeLaunchRequest request)
    {
        string json = JsonSerializer.Serialize(request, JsonOptions);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
    }

    public static BridgeLaunchRequest? DecodeLaunchRequestBase64(string base64)
    {
        if (string.IsNullOrWhiteSpace(base64)) return null;
        byte[] bytes = Convert.FromBase64String(base64);
        string json = Encoding.UTF8.GetString(bytes);
        return JsonSerializer.Deserialize<BridgeLaunchRequest>(json, JsonOptions);
    }

    public static string SerializeLine<T>(T value) =>
        JsonSerializer.Serialize(value, JsonOptions);

    public static T? DeserializeLine<T>(string line) =>
        JsonSerializer.Deserialize<T>(line, JsonOptions);
}
