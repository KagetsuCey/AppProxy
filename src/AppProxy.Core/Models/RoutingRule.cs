using System.Net;
using System.Text.Json.Serialization;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

public enum RoutingRuleType
{
    DomainSuffix,
    DomainExact,
    DomainKeyword,
    IpCidr
}

public enum RoutingAction
{
    Direct,
    Proxy,
    Reject
}

public partial class RoutingRule : ObservableObject
{
    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    private bool _enabled = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TypeDisplay))]
    private RoutingRuleType _type = RoutingRuleType.DomainSuffix;

    [ObservableProperty]
    private string _pattern = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActionDisplay))]
    [NotifyPropertyChangedFor(nameof(HasTargetProxy))]
    private RoutingAction _action = RoutingAction.Direct;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTargetProxy))]
    [NotifyPropertyChangedFor(nameof(ActionDisplay))]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private Guid? _targetProxyId;

    [JsonIgnore]
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActionDisplay))]
    private string _targetProxyName = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasComment))]
    private string _comment = string.Empty;

    [JsonIgnore]
    public bool HasComment => !string.IsNullOrWhiteSpace(Comment);

    [JsonIgnore]
    public bool HasTargetProxy => Action == RoutingAction.Proxy && TargetProxyId.HasValue;

    [JsonIgnore]
    public string TypeDisplay => Type switch
    {
        RoutingRuleType.DomainSuffix => AppLocalization.T("域名后缀", "Domain Suffix"),
        RoutingRuleType.DomainExact => AppLocalization.T("精确域名", "Exact Domain"),
        RoutingRuleType.DomainKeyword => AppLocalization.T("域名关键字", "Domain Keyword"),
        RoutingRuleType.IpCidr => "IP / CIDR",
        _ => Type.ToString()
    };

    [JsonIgnore]
    public string ActionDisplay => Action switch
    {
        RoutingAction.Direct => AppLocalization.T("直连", "Direct"),
        RoutingAction.Proxy => TargetProxyId.HasValue && !string.IsNullOrWhiteSpace(TargetProxyName)
            ? AppLocalization.T($"代理 → {TargetProxyName}", $"Proxy → {TargetProxyName}")
            : AppLocalization.T("代理", "Proxy"),
        RoutingAction.Reject => AppLocalization.T("阻断", "Reject"),
        _ => Action.ToString()
    };

    public void NotifyLocalizationChanged()
    {
        OnPropertyChanged(nameof(TypeDisplay));
        OnPropertyChanged(nameof(ActionDisplay));
    }

    public RoutingRule Clone() => new()
    {
        Id = Id,
        Enabled = Enabled,
        Type = Type,
        Pattern = Pattern,
        Action = Action,
        TargetProxyId = TargetProxyId,
        TargetProxyName = TargetProxyName,
        Comment = Comment
    };

    public static bool ValidatePattern(
        RoutingRuleType type,
        string? rawPattern,
        out string normalized,
        out string error)
    {
        normalized = string.Empty;
        error = string.Empty;

        string trimmed = rawPattern?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            error = AppLocalization.T("规则匹配内容不能为空。", "Rule pattern cannot be empty.");
            return false;
        }

        if (trimmed.Any(char.IsWhiteSpace))
        {
            error = AppLocalization.T("规则匹配内容不能包含空白字符。", "Rule pattern cannot contain whitespace.");
            return false;
        }

        if (type == RoutingRuleType.IpCidr)
        {
            string candidate = trimmed;
            int slashIdx = candidate.IndexOf('/');
            string ipPart;
            int prefixLen;
            if (slashIdx < 0)
            {
                ipPart = candidate;
                if (!IPAddress.TryParse(ipPart, out IPAddress? singleIp))
                {
                    error = AppLocalization.T($"无效的 IP 或 CIDR: {trimmed}", $"Invalid IP or CIDR: {trimmed}");
                    return false;
                }
                prefixLen = singleIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                normalized = $"{singleIp}/{prefixLen}";
                return true;
            }

            if (candidate.IndexOf('/', slashIdx + 1) >= 0)
            {
                error = AppLocalization.T($"无效的 CIDR 格式: {trimmed}", $"Invalid CIDR format: {trimmed}");
                return false;
            }

            ipPart = candidate[..slashIdx];
            string prefixPart = candidate[(slashIdx + 1)..];
            if (!IPAddress.TryParse(ipPart, out IPAddress? ip) || !int.TryParse(prefixPart, out prefixLen))
            {
                error = AppLocalization.T($"无效的 CIDR 格式: {trimmed}", $"Invalid CIDR format: {trimmed}");
                return false;
            }

            int maxPrefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (prefixLen < 0 || prefixLen > maxPrefix)
            {
                error = AppLocalization.T(
                    $"CIDR 前缀长度必须在 0–{maxPrefix} 之间。",
                    $"CIDR prefix length must be between 0 and {maxPrefix}.");
                return false;
            }

            normalized = $"{ip}/{prefixLen}";
            return true;
        }

        string domain = trimmed.ToLowerInvariant();
        if (type == RoutingRuleType.DomainSuffix)
        {
            if (domain.StartsWith("+.", StringComparison.Ordinal))
            {
                domain = domain[2..];
            }
            else if (domain.StartsWith('.'))
            {
                domain = domain[1..];
            }
        }
        domain = domain.TrimEnd('.');

        if (string.IsNullOrWhiteSpace(domain))
        {
            error = AppLocalization.T("请输入有效的域名或关键字。", "Enter a valid domain or keyword.");
            return false;
        }

        if (type is RoutingRuleType.DomainSuffix or RoutingRuleType.DomainExact)
        {
            if (domain.Contains('/') || domain.Contains(':') || domain.Contains('*') || domain.Contains(".."))
            {
                error = AppLocalization.T(
                    $"无效的域名格式（请勿包含协议、路径或通配符）: {trimmed}",
                    $"Invalid domain (omit scheme, path, and wildcards): {trimmed}");
                return false;
            }
        }

        normalized = domain;
        return true;
    }
}
