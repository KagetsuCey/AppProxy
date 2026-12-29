# AppProxy 后续待办与路线图

> 本文档记录仓库后续规划的待做功能（与 `docs/SECURITY_GUIDE.md` 并列维护）。

---

## 1. 浏览器扩展与 Native Messaging 伴侣模式（已完成）

通过 WebExtension 浏览器插件提供免 DLL 注入、无单实例冲突的浏览器代理体验，并通过 Native Messaging 复用零 WPF 依赖的 `AppProxy.Core` 与 `AppProxy.Bridge.exe`。

### 1.1 纯浏览器插件能力边界

| AppProxy 现有能力 | 纯插件实现方式 | 浏览器差异 / 限制 |
| --- | --- | --- |
| **浏览器内系统代理隔离** | `chrome.proxy` / `browser.proxy`（`fixed_servers` / `pac_script`） | 仅作用于浏览器自身，无法绕过宿主机全局 TUN |
| **节点管理 / 订阅 / 分组 / 导出** | 纯 JS 复用 URI 解析、Base64 订阅、6 策略自动分组与筛选 UI | Chromium 与 Firefox 均支持 |
| **HTTP / HTTPS / 无认证 SOCKS5** | 代理 API + `webRequest.onAuthRequired` 自动填充 HTTP 认证 | **Chromium 不支持带账号密码的 SOCKS5 认证**；Firefox `proxy.onRequest` 原生支持 |
| **多账户独立代理与存储隔离** | Firefox `contextualIdentities`（多容器）+ `proxy.onRequest`；Chromium 多 Profile | Firefox 可单窗口内按标签页分流并隔离 Cookie；Chromium `chrome.proxy` 仅 Profile 级 |
| **防 DNS 泄露（远程解析）** | SOCKS5 默认由代理端解析域名（无需 Fake-IP） | Firefox 支持 `proxyDNS: true`；Chrome `socks5://` 默认远端解析 |
| **WebRTC 防泄露** | `privacy.network.webRTCIPHandlingPolicy = "disable_non_proxied_udp"` | 可部分替代 `BlockPublicUdp`，防止非代理 UDP 暴露真实 IP |
| **简化实时请求监控** | `webRequest` 事件记录域名、状态码与耗时 | 仅可见 HTTP(S)/WebSocket，不可见底层 TCP/UDP Socket 与字节统计 |
| **基础测速 / 出口 IP 检测** | `fetch` 探测页或 `ip-api` | 无法做原始 TCP/UDP、STUN Full-Cone 或 QUIC 443 探测 |

**纯浏览器沙盒无法实现**：
- 原生 `VLESS` / `Trojan` / `VMess` / `Shadowsocks`（无原始 Socket API，无法直连或托管 `xray-core`）
- 绕过本机全局 TUN 虚拟网卡（无法调用 `IP_UNICAST_IF` 绑定物理网卡）
- 原始 UDP / QUIC 代理转发与 `ProxyUdpTester` 体检
- 接管浏览器以外的桌面应用与子进程注入

### 1.2 已落地架构：WebExtension + Native Messaging Host

```text
[浏览器扩展 UI + 代理调度]  <--- stdin/stdout (Native Messaging) --->  [AppProxy.Bridge.exe --native-host (复用 AppProxy.Core)]
```

- [x] **浏览器扩展端（`extension/chromium/` MV3 & `extension/firefox/` MV3）**：
  - 节点搜索/分组筛选、Bypass CN 开关、WebRTC 防泄露开关、中英文切换、实时统计面板、单节点测速与出口 IP 检测、CN 规则更新。
  - **当前站点一键分流规则**：弹窗顶部展示当前活动标签页域名与命中规则，一键设为 `Direct` / `Proxy` / `Reject` 或清除规则（Chromium 使用 `activeTab` 最小权限）。
  - **可折叠订阅详情面板**：展示节点数、流量使用进度条、到期时间与最近错误，支持单条 `↻` 与全部更新（共享并发互斥锁防止重复请求）。
  - **桌面端 ↔ 扩展配置双向热重载**：桌面端通过 `FileSystemWatcher` + 内容哈希检测外部配置变更并自动刷新，扩展端保存后双向即时可见。
  - Chromium 通过 `chrome.proxy` + `webRequestAuthProvider`（`asyncBlocking`）自动认证本地回环 HTTP 代理；Firefox 通过 `browser.proxy.onRequest` + `contextualIdentities` 实现**单窗口多容器独立代理与 Cookie 隔离**（SOCKS5 认证 + `proxyDNS: true`）。
- [x] **本地 Native Messaging Host（`BrowserProxyServer` + `NativeMessagingHostRunner` + `NativeMessagingRegistryService`）**：
  - 复用 `AppProxy.Bridge.exe`（零新增 .NET 可执行文件），在 `127.0.0.1:<随机端口>` 提供带一次性随机凭据与自回环防护的 HTTP CONNECT / SOCKS5 双协议回环代理。
  - 完整继承 `data\config.json`、`TrafficRouter`（Bypass CN / 自定义规则）、`BypassGlobalTun`、`XraySidecarSession`（`stdin:` 内存传参）、延迟测速与出口 IP 检测；所有凭据留在本地不传给扩展。
  - 支持 `HKCU` 一键注册/取消注册、便携版移动目录启动自动刷新路径，并集成到 `AppProxy.UI` 设置页与 Inno Setup 7 安装脚本。

---

## 2. 代理分流：绕过国内网站（Bypass CN）与自定义规则（已完成）

- [x] 在 `AppProxy.Core` 实现统一托管层分流引擎（`TrafficRouter`：域名后缀/精确匹配 + 有序 CN IP CIDR 二分查找），支持按应用开关 `BypassCn`（默认关闭）及自定义 `Direct` / `Proxy` / `Reject` 规则。
- [x] 兼容全部协议（`SOCKS5` / `HTTP` / `HTTPS` 及托管 `xray-core`），在「实时监控」清晰标记 `Direct (CN)` / `Direct (Rule)` / `Reject`，零 C++ Hook 与共享内存 ABI 改动。
- [x] 规则数据存于 `data\rules\`，内置精简基线并支持在「系统设置」通过直连或指定代理一键更新（含 HTTPS / SSRF 重定向与体积校验）。
- [x] 同步支持 `LocalUdpProxyRelay` 的国内/规则直连 UDP 转发（绑定物理网卡绕过全局 TUN）与规则阻断，严防未知域名泄露至本地 DNS。

---

## 3. 共享混合代理端口（CLI / WSL / 局域网，已完成）

- [x] 通过 `SharedProxyHostService` 复用 `BrowserProxyServer`，在「系统设置」提供可随程序自动启停的 HTTP CONNECT + SOCKS5 混合监听端口，无缝继承 `Bypass CN`、自定义规则、`BypassGlobalTun` 与 `xray-core` Sidecar。
- [x] 仅本机回环时可选免认证，开启局域网接入（`0.0.0.0`）时强制认证（支持一键随机密码与物理局域网 IPv4 显示），并内置远程客户端访问本机回环 SSRF（含 DNS 重绑定）及局域网 IP 自环 DoS 防护。
- [x] 提供 PowerShell / Bash / WSL / Git 环境变量一键复制、失焦保存避免逐字重启、新端口冲突保留旧监听以及无锁计数器轮询。

---

## 4. 其他长期演进（已完成）

- [x] **UI 单实例保护与自动唤起**：通过 `SingleInstanceGuard`（命名 `Mutex` + 当前用户 ACL 命名管道）确保桌面端仅保留单个实例，重复启动时自动唤起并前置已有主窗口。
- [x] **运行中应用热切换代理节点**：将 `AppProxy_Ui_<pid>` 升级为全双工控制管道（保持当前用户 ACL），支持在「实时监控 → 活跃桥接」免重启热切换节点（含链式/故障转移与 Xray sidecar 预热替换）及一键停止对应进程树。
- [x] **系统托盘常驻与快速启动菜单**：关闭主窗口默认最小化至托盘（可在「系统设置」关闭），基于原生 `Shell_NotifyIconW`（零额外依赖）支持右键快速启动应用/浏览器账户、启停共享代理与彻底退出。
- [x] **链式代理与节点主备 Failover**：支持最多 4 跳前置中转链与最多 4 级主备故障转移（含循环引用校验、冷却窗口与 `xray-core` `dialerProxy` 链式支持），覆盖 `LocalProxyBridge`、`LocalUdpProxyRelay`、`BrowserProxyServer` 与 `SharedProxyHostService`。
- [x] **敏感凭据可选 DPAPI 加密**：通过 `CredentialProtector`（Windows `CurrentUser` DPAPI）为 `data\config.json`（密码、UUID、公钥、ShortId、订阅 URL 与共享代理密码）及 JSON 导出备份提供可选加密存储，兼容明文配置平滑读取。
