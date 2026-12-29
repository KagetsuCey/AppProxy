# AppProxy 安全与隐私使用指南

本指南说明如何在日常与高隐私要求场景下安全配置和使用 **AppProxy**，降低真实 IP 泄露、DNS 泄露、明文嗅探、子进程脱轨与多账号关联风险。

## 1. 防护边界

- **默认提供**：Fake-IP 远程 DNS 防泄漏、四层系统代理隔离与物理网卡全局 TUN 绕过（`IP_UNICAST_IF` / `IPV6_UNICAST_IF` + DoH over IP:443）、子进程自动注入继承、公网 UDP 可控化（严格阻断或加密隧道封装）、浏览器多账户独立 Profile 目录隔离。
- **已知边界**：Microsoft Store/UWP（AppContainer）与 PPL 进程无法用户态注入；提权目标需以管理员运行 AppProxy；不修改 Canvas/WebGL/UA 等浏览器硬件指纹（WebRTC 需配合阻断公网 UDP 或浏览器策略）；未注入的系统服务或已有单实例浏览器主进程不在接管范围内。

## 2. 协议选择与节点体检

### 2.1 优先使用加密隧道（托管 `xray-core`）
- **VLESS（REALITY / TLS）**：TCP 与 UDP（**XUDP**）均封装在加密 TCP 隧道中，无需服务端额外开放公网 UDP 端口，直接兼容 `BypassGlobalTun`。
- **Trojan（TLS / REALITY）与 VMess（AEAD / TLS）**：TCP 与原生 UDP 均在加密 TCP 流内传输，同样直接兼容 `BypassGlobalTun`。
- **Shadowsocks / SS-2022**：推荐使用 AEAD 或 `2022-blake3-*` 算法。开启 `BypassGlobalTun` 时建议同时勾选 **UoT (UDP over TCP)**，使 UDP 经 TCP 加密隧道转发；未开启 UoT 时，建议开启「严格阻断公网 UDP」。

### 2.2 慎用公网明文协议（SOCKS5 / HTTP）
- 公网明文 `SOCKS5`（含 `UDP ASSOCIATE`）与 `HTTP` 不提供链路加密，凭据、目标域名/IP、DNS 与 UDP 载荷均易被监听或篡改，建议仅用于 `127.0.0.1` 或受信任内网中转。
- `HTTPS CONNECT` 仅在代理握手阶段加密且**仅代理 TCP**。

### 2.3 使用前节点体检
在「代理节点」页右键或通过 `⋯ 操作 ▾` 菜单执行：
1. **检测落地出口 IP**：核验真实出口 IP、国家地区与运营商是否符合预期。
2. **检测 UDP / XUDP**：确认徽章（`XUDP` / `Trojan UDP` / `VMess UDP` / `SS UoT` / `UDP`）、NAT 映射（`Full-Cone` / `Symmetric`）与 `QUIC (UDP:443)` 状态。

## 3. 系统设置基线

| 设置项 | 推荐值 | 说明 |
| --- | --- | --- |
| **全局 TUN 网卡隔离 (`BypassGlobalTun`)** | **开启** | 自动绕开 `Wintun` / `sing-tun` / `Clash` 等虚拟网卡并使用物理网卡 DoH 解析。 |
| **物理出口网卡** | **自动选择（或主力物理网卡）** | 多网卡切换时自动故障转移。 |
| **Xray-core 下载代理** | **可信加密节点** | 在线下载校验 `.dgst` SHA-256，安装后亦可用 Xray 节点更新。 |

## 4. 应用策略矩阵

必开基础项：`RemoteDns`（Fake-IP）、`IgnoreSystemProxy`、`InjectChildren`、`BypassLan`（高隐私公共 Wi-Fi 可关）、`MaxInstances = 1`。

`BlockPublicUdp` 优先于 `EnableUdpProxy`，开启后对公网 UDP 直接返回 `WSAECONNREFUSED`。

| 场景 | 建议协议 | `EnableUdpProxy` | `BlockPublicUdp` | 说明 |
| --- | --- | :---: | :---: | --- |
| **最高隐私（浏览器 / 多账号 / 敏感操作）** | `VLESS` / `Trojan` / `VMess` / `SS (UoT)` | 任意（被阻断覆盖） | **开启** | 强制公网仅走加密 TCP，阻断 QUIC 与公网 WebRTC STUN。 |
| **加密全协议（日常浏览 / QUIC / 语音）** | `VLESS` / `Trojan` / `VMess` / `SS (UoT)` | **开启** | 关闭 | TCP + UDP 全部经加密 TCP 隧道转发并绕过全局 TUN。 |
| **公网明文 SOCKS5 / HTTP / HTTPS / 未开 UoT 的 SS** | 上述协议 | **关闭** | **开启** | 防止明文 UDP 载荷、STUN/QUIC 泄露或直连。 |

新增应用或切换节点时，`ProxySecurityPolicyAdvisor` 会按上表自动推荐安全开关；编辑已有应用时保留自定义配置并提供一键「应用推荐」。

## 5. 浏览器多账号与 WebRTC 防护

- 浏览器默认强制多账户模式（`data\profiles\<Browser>\accounts\<Account>`），为每个账户绑定独立出口节点并使用账户专属桌面快捷方式启动，避免与外部未注入实例抢占。
- WebRTC 防护最稳妥做法是开启「严格阻断公网 UDP」；若必须使用网页音视频通话，请同时在浏览器内限制 WebRTC 非代理 UDP 与 mDNS 暴露。

## 6. 浏览器扩展与共享混合代理安全

- **扩展最小数据暴露**：所有订阅 URL/Token、上游节点密码与 VLESS UUID/公钥均保留在本地 `data\config.json`；Native Messaging Host 仅向扩展返回脱敏摘要与数值化流量/到期信息，且扩展代码严格禁止 `innerHTML`。
- **回环默认与局域网强制认证**：共享混合代理默认仅监听 `127.0.0.1`；一旦开启「允许局域网接入（`0.0.0.0`）」，系统强制启用 Basic / RFC 1929 认证（未填写密码时自动生成 16 字节十六进制随机密码并回写界面，用户名禁止包含 `:` 与空白控制字符）。
- **远程回环 SSRF 与自环防护**：对于来自非回环地址的局域网客户端，`BrowserProxyServer` 会直接拒绝访问宿主机 `127.0.0.1` / `::1` / `localhost` / `0.0.0.0`（含直连前 DNS 解析后指向回环地址的域名，防 DNS 重绑定），并在监听 `0.0.0.0` 时比对本机网卡地址集合阻止局域网 IP 自环 DoS。

## 7. 自检与凭据安全

- **上线前自检**：确认「实时监控」中出现 `Launched` / `Injected` / `HookInit`（及 `XrayCore`）事件，活跃连接协议符合预期（如 `VLESS (REALITY)`、`TROJAN (TLS)`、`VMESS (TLS)`、`SS (SS-2022)`），并通过在线 IP / DNS / WebRTC 测试页复核，关闭窗口后确认桥接优雅退出。
- **本机敏感数据**：节点凭据与 Cookie 位于相对 `data\` 目录（`config.json`、`profiles\`、`logs\`），严禁打包外发或提交至 Git；可在「系统设置」开启 **Windows DPAPI 凭据加密**（`CurrentUser` 作用域，保护 `config.json` 中的密码、UUID、公钥、订阅链接及共享代理密码），并在 JSON 导出时勾选 DPAPI 加密。若凭据曾暴露，请及时在服务端轮换密钥/密码。
- **进程与管道隔离**：UI 通过 `--launch-stdin`、Xray 通过 `stdin:` 内存管道传参（不落盘、不进命令行），UI 控制/遥测管道（`AppProxy_Ui_<pid>` 全双工，支持热切换与终止）与单实例唤起管道均限制当前用户 ACL，子进程采用句柄白名单隔离，日志管道限长 16 KB 并校验父子 PID。
