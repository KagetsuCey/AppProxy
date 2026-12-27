using System.Text.Json.Serialization;
using AppProxy.Core.Services;

namespace AppProxy.Core.Models;

/// <summary>
/// VMess protocol and transport/security parameters (used when ProxyProtocol == Vmess via managed Xray-core).
/// </summary>
public sealed class VmessSettings
{
    public string Uuid { get; set; } = string.Empty;

    public int AlterId { get; set; }

    public string Cipher { get; set; } = "auto";

    public string Network { get; set; } = "tcp";

    public string HeaderType { get; set; } = "none";

    public string Security { get; set; } = "none";

    public string Sni { get; set; } = string.Empty;

    public string Fingerprint { get; set; } = string.Empty;

    public string Alpn { get; set; } = string.Empty;

    public bool AllowInsecure { get; set; }

    public string Path { get; set; } = string.Empty;

    public string HostHeader { get; set; } = string.Empty;

    public string ServiceName { get; set; } = string.Empty;

    public string Mode { get; set; } = string.Empty;

    [JsonIgnore]
    public string NormalizedCipher => string.IsNullOrWhiteSpace(Cipher)
        ? "auto"
        : Cipher.Trim().ToLowerInvariant();

    [JsonIgnore]
    public string NormalizedSecurity => string.IsNullOrWhiteSpace(Security)
        ? "none"
        : Security.Trim().ToLowerInvariant();

    [JsonIgnore]
    public string NormalizedNetwork => string.IsNullOrWhiteSpace(Network)
        ? "tcp"
        : Network.Trim().ToLowerInvariant();

    public bool Validate(out string error)
    {
        if (string.IsNullOrWhiteSpace(Uuid))
        {
            error = AppLocalization.T("VMess 节点缺少 UUID (id)", "VMess node is missing UUID (id)");
            return false;
        }

        if (AlterId < 0)
        {
            error = AppLocalization.T("VMess AlterId (aid) 不能为负数", "VMess AlterId (aid) cannot be negative");
            return false;
        }

        error = string.Empty;
        return true;
    }

    public VmessSettings Clone() => new()
    {
        Uuid = Uuid,
        AlterId = AlterId,
        Cipher = Cipher,
        Network = Network,
        HeaderType = HeaderType,
        Security = Security,
        Sni = Sni,
        Fingerprint = Fingerprint,
        Alpn = Alpn,
        AllowInsecure = AllowInsecure,
        Path = Path,
        HostHeader = HostHeader,
        ServiceName = ServiceName,
        Mode = Mode
    };
}
