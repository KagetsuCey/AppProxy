using System.Net;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public enum ProxySecuritySeverity
{
    Neutral,
    Safe,
    Info,
    Warning
}

public sealed record ProxySecurityPolicyPreset(
    bool RemoteDns,
    bool BypassLan,
    bool InjectChildren,
    bool IgnoreSystemProxy,
    bool EnableUdpProxy,
    bool BlockPublicUdp,
    ProxySecuritySeverity Severity,
    string Title,
    string Detail,
    string ShortSummary);

public static class ProxySecurityPolicyAdvisor
{
    public static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;

        string trimmed = host.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            trimmed = trimmed[1..^1];
        }

        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (!IPAddress.TryParse(trimmed, out IPAddress? ip)) return false;

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        return IPAddress.IsLoopback(ip);
    }

    public static ProxySecurityPolicyPreset Recommend(ProxyProfile? proxy) => proxy switch
    {
        null => new(
            RemoteDns: false, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: false, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Neutral,
            Title: "直连模式 (Direct)",
            Detail: "不经过代理服务器；关闭 Fake-IP 与公网 UDP 阻断，保留系统代理隔离以防被 Clash/v2rayN 等全局规则劫持。",
            ShortSummary: "直连模式（保留系统代理隔离）"),
        { Protocol: ProxyProtocol.Vless } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: true, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Safe,
            Title: "VLESS 加密隧道",
            Detail: "全程加密传输，已开启远程 DNS (Fake-IP)、子进程继承、系统代理隔离与 Xray XUDP 全协议 UDP 代理（含 QUIC/DNS）。",
            ShortSummary: "Fake-IP + VLESS XUDP 加密"),
        { Protocol: ProxyProtocol.Trojan } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: true, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Safe,
            Title: "Trojan 加密隧道",
            Detail: "全程加密传输，已开启远程 DNS (Fake-IP)、子进程继承、系统代理隔离与 Trojan 原生加密 UDP 转发（含 QUIC/DNS）。",
            ShortSummary: "Fake-IP + Trojan 加密 UDP"),
        { Protocol: ProxyProtocol.Vmess } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: true, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Safe,
            Title: "VMess 加密隧道",
            Detail: "全程加密传输，已开启远程 DNS (Fake-IP)、子进程继承、系统代理隔离与 VMess 加密 UDP 转发（含 QUIC/DNS）。",
            ShortSummary: "Fake-IP + VMess 加密 UDP"),
        { Protocol: ProxyProtocol.Shadowsocks, Shadowsocks.Uot: true } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: true, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Safe,
            Title: "Shadowsocks (UoT 加密隧道)",
            Detail: "已启用 UDP over TCP (UoT)，TCP 与 UDP 均经加密 TCP 隧道转发并兼容全局 TUN 绕过。",
            ShortSummary: "Fake-IP + SS UoT 加密 UDP"),
        { Protocol: ProxyProtocol.Shadowsocks } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: false, BlockPublicUdp: true, Severity: ProxySecuritySeverity.Info,
            Title: "Shadowsocks（未启用 UoT）",
            Detail: "默认仅通过 TCP 链路绕过全局 TUN；已自动开启远程 DNS 与「严格阻断公网 UDP」。如需转发 UDP，请在节点中启用 UoT。",
            ShortSummary: "Fake-IP + 阻断公网 UDP（可开 UoT）"),
        { Protocol: ProxyProtocol.Socks5, Host: var host } when IsLoopbackHost(host) => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: true, BlockPublicUdp: false, Severity: ProxySecuritySeverity.Info,
            Title: "本地回环 SOCKS5",
            Detail: "目标为本机回环代理，已开启远程 DNS (Fake-IP)、子进程继承、系统代理隔离与 SOCKS5 UDP 转发。若上游未加密转发，可按需开启严格阻断公网 UDP。",
            ShortSummary: "Fake-IP + 本地 SOCKS5 UDP"),
        { Protocol: ProxyProtocol.Socks5 } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: false, BlockPublicUdp: true, Severity: ProxySecuritySeverity.Warning,
            Title: "公网明文 SOCKS5（高隐私防护）",
            Detail: "公网 SOCKS5 不提供传输加密；为防止明文 DNS、WebRTC 与 UDP 载荷泄露，已自动开启远程 DNS 与「严格阻断公网 UDP」，强制流量仅走 TCP。",
            ShortSummary: "Fake-IP + 阻断公网 UDP（防明文泄露）"),
        { Protocol: ProxyProtocol.Https } => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: false, BlockPublicUdp: true, Severity: ProxySecuritySeverity.Info,
            Title: "HTTPS CONNECT（仅 TCP）",
            Detail: "HTTPS 代理仅支持 TCP；已自动关闭 UDP 转发并开启「严格阻断公网 UDP」与 Fake-IP，防止 QUIC/WebRTC 绕过直连。",
            ShortSummary: "Fake-IP + 阻断公网 UDP（仅 TCP）"),
        _ => new(
            RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
            EnableUdpProxy: false, BlockPublicUdp: true, Severity: ProxySecuritySeverity.Warning,
            Title: "HTTP 明文代理（高隐私防护）",
            Detail: "HTTP 代理仅代理 TCP 且握手为明文；已自动开启 Fake-IP 与「严格阻断公网 UDP」，建议敏感场景改用 HTTPS 或 VLESS 节点。",
            ShortSummary: "Fake-IP + 阻断公网 UDP（仅 TCP）")
    };

    public static ProxySecurityPolicyPreset RecommendForBrowser() => new(
        RemoteDns: true, BypassLan: true, InjectChildren: true, IgnoreSystemProxy: true,
        EnableUdpProxy: false, BlockPublicUdp: true, Severity: ProxySecuritySeverity.Safe,
        Title: "浏览器高隐私默认策略",
        Detail: "为浏览器启用远程 DNS (Fake-IP)、系统代理隔离、子进程继承与「严格阻断公网 UDP」，防止 QUIC / WebRTC 真实或内网 IP 泄露。",
        ShortSummary: "Fake-IP + 阻断公网 UDP（防 WebRTC 泄露）");

    public static ProxySecurityPolicyPreset ApplyTo(AppProfile app, ProxyProfile? proxy)
    {
        ArgumentNullException.ThrowIfNull(app);
        return ApplyPreset(app, Recommend(proxy));
    }

    public static ProxySecurityPolicyPreset ApplyBrowserDefaults(AppProfile app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return ApplyPreset(app, RecommendForBrowser());
    }

    public static bool Matches(AppProfile app, ProxySecurityPolicyPreset preset) =>
        app.RemoteDns == preset.RemoteDns &&
        app.BypassLan == preset.BypassLan &&
        app.InjectChildren == preset.InjectChildren &&
        app.IgnoreSystemProxy == preset.IgnoreSystemProxy &&
        app.EnableUdpProxy == preset.EnableUdpProxy &&
        app.BlockPublicUdp == preset.BlockPublicUdp;

    private static ProxySecurityPolicyPreset ApplyPreset(AppProfile app, ProxySecurityPolicyPreset preset)
    {
        app.RemoteDns = preset.RemoteDns;
        app.BypassLan = preset.BypassLan;
        app.InjectChildren = preset.InjectChildren;
        app.IgnoreSystemProxy = preset.IgnoreSystemProxy;
        app.EnableUdpProxy = preset.EnableUdpProxy;
        app.BlockPublicUdp = preset.BlockPublicUdp;
        return preset;
    }
}
