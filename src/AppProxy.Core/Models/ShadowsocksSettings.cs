using System.Text.Json.Serialization;

namespace AppProxy.Core.Models;

/// <summary>
/// Shadowsocks / SS-2022 protocol parameters (used when ProxyProtocol == Shadowsocks via managed Xray-core).
/// </summary>
public sealed class ShadowsocksSettings
{
    public string Method { get; set; } = "aes-256-gcm";

    public string Password { get; set; } = string.Empty;

    public bool Uot { get; set; }

    public int UotVersion { get; set; } = 2;

    public string Plugin { get; set; } = string.Empty;

    [JsonIgnore]
    public string NormalizedMethod => string.IsNullOrWhiteSpace(Method)
        ? "aes-256-gcm"
        : Method.Trim().ToLowerInvariant();

    [JsonIgnore]
    public bool IsSs2022 => NormalizedMethod.StartsWith("2022-blake3-", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public bool IsPlainMethod => NormalizedMethod is "none" or "plain";

    public bool Validate(out string error)
    {
        if (string.IsNullOrWhiteSpace(Method))
        {
            error = "Shadowsocks 节点缺少加密方式 (method)";
            return false;
        }

        if (!IsPlainMethod && string.IsNullOrWhiteSpace(Password))
        {
            error = "Shadowsocks 节点缺少密码 (password)";
            return false;
        }

        error = string.Empty;
        return true;
    }

    public ShadowsocksSettings Clone() => new()
    {
        Method = Method,
        Password = Password,
        Uot = Uot,
        UotVersion = UotVersion,
        Plugin = Plugin
    };
}
