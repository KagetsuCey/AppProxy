# AppProxy 后续待办与路线图

> 本文档记录仓库后续规划的待做功能（与 `docs/SECURITY_GUIDE.md` 并列维护）。

---

## 1. 浏览器扩展与 Native Messaging 伴侣模式（待做）

通过 WebExtension 浏览器插件提供免 DLL 注入、无单实例冲突的浏览器代理体验，并按需通过 Native Messaging 复用零 WPF 依赖的 `AppProxy.Core`。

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

### 1.2 推荐架构：WebExtension + Native Messaging Host

```text
[浏览器扩展 UI + 代理调度]  <--- stdin/stdout (Native Messaging) --->  [轻量本地 Host (复用 AppProxy.Core)]
```

- [ ] **浏览器扩展端（Chromium MV3 / Firefox）**：
  - 节点/订阅/分组管理、搜索下拉选择器与中英文切换。
  - 路由调度：Firefox 结合多账户容器实现**单窗口每标签页独立节点与独立 Cookie**；Chromium 通过 `chrome.proxy` + PAC（或独立 Profile）控制。
  - 内置 WebRTC 防泄露开关与简化请求监控面板。
- [ ] **本地 Native Messaging Host（复用 `AppProxy.Core`）**：
  - 将任意节点（含 `VLESS` / `Trojan` / `VMess` / `SS` 及**带认证 `SOCKS5`**）在本地映射为无认证回环代理 `127.0.0.1:<port>`（Firefox 可按容器分配独立端口）。
  - 完整继承 `BypassGlobalTun`（物理网卡绑定 + DoH）、`XraySidecarSession`（`stdin:` 内存传参）、批量测速、落地出口 IP 与 UDP/XUDP 能力检测。

---

## 2. 代理分流：绕过国内网站（Bypass CN）与自定义规则（已完成）

- [x] 在 `AppProxy.Core` 实现统一托管层分流引擎（`TrafficRouter`：域名后缀/精确匹配 + 有序 CN IP CIDR 二分查找），支持按应用开关 `BypassCn`（默认关闭）及自定义 `Direct` / `Proxy` / `Reject` 规则。
- [x] 兼容全部协议（`SOCKS5` / `HTTP` / `HTTPS` 及托管 `xray-core`），在「实时监控」清晰标记 `Direct (CN)` / `Direct (Rule)` / `Reject`，零 C++ Hook 与共享内存 ABI 改动。
- [x] 规则数据存于 `data\rules\`，内置精简基线并支持在「系统设置」通过直连或指定代理一键更新（含 HTTPS / SSRF 重定向与体积校验）。
- [x] 同步支持 `LocalUdpProxyRelay` 的国内/规则直连 UDP 转发（绑定物理网卡绕过全局 TUN）与规则阻断，严防未知域名泄露至本地 DNS。

---

## 3. 其他长期演进（待做）

- [ ] **运行中应用热切换代理节点**：通过 `AppProxy_Ui_<pid>` 控制管道实现免重启切换节点与活跃 Bridge 管理。
- [ ] **系统托盘常驻与快速启动菜单**：关闭主窗口最小化至托盘，托盘右键快速启动应用与查看活跃会话数。
- [ ] **链式代理与节点主备 Failover**：支持前置中转代理与主节点超时自动切换备用节点。
- [ ] **敏感凭据可选 DPAPI 加密**：为 `data\config.json` 中的代理凭据提供可选本机 DPAPI 加密存储（导出备份可选加密/明文）。
