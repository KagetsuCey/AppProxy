# AppProxy Companion 浏览器扩展隐私政策 / Privacy Policy

**生效日期 / Effective Date:** 2026-12-30  
**适用扩展 / Applies to:** AppProxy Companion（Chromium / Firefox MV3）  
**源代码仓库 / Source Code:** https://github.com/KagetsuCey/AppProxy

---

## 简体中文

### 1. 数据收集声明
**AppProxy Companion 不收集、不存储于云端、不出售、也不向任何第三方或开发者服务器上传您的任何个人数据、浏览历史、Cookie、表单内容、代理凭据或设备标识符。** 本扩展不包含任何统计分析（Analytics）、遥测（Telemetry）或广告代码。

### 2. 本地通信与架构
本扩展是 Windows 桌面端 **AppProxy** 的本地伴侣插件，仅在您的计算机本地与 AppProxy 进行通信：
- **Native Messaging（标准输入/输出管道）**：仅与您在本地注册的 `com.appproxy.host`（`AppProxy.Bridge.exe --native-host`）通信。
- **本机回环代理（`127.0.0.1`）**：流量仅转发至您本机随机端口上的临时代理服务，并使用每次会话随机生成的凭据进行认证。
- **代理出口**：实际的外部网络连接完全由您在本地 AppProxy 桌面端自行配置的上游节点与分流规则决定。

### 3. 权限用途说明
| 权限 | 用途说明 |
| --- | --- |
| `proxy` | 将浏览器流量指向本地 `127.0.0.1` 回环代理，或按规则/断线阻断（Fail-Closed）策略控制代理行为。 |
| `nativeMessaging` | 按需启动并与本地 `AppProxy.Bridge.exe` 通信，同步节点摘要、分流规则、订阅更新与测速结果。 |
| `webRequest` / `webRequestAuthProvider`（Chromium） | 仅用于自动应答本地 `127.0.0.1` 回环代理的一次性随机 HTTP 认证质询，不记录或篡改网页内容。 |
| `privacy` | 在用户开启「WebRTC 防泄露」时设置 `disable_non_proxied_udp` 策略，防止真实 IP 经非代理 UDP 泄露。 |
| `activeTab` | 仅在您打开扩展弹窗时读取当前活动标签页的域名，以便一键添加 `Direct` / `Proxy` / `Reject` 分流规则。 |
| `storage` | 仅在浏览器本地存储界面语言、代理开关、所选节点 ID 与断线阻断等偏好设置。 |
| `alarms` | 在代理开启期间维持 Service Worker / 后台脚本保活与宿主断线后的自动重连检查。 |
| `contextualIdentities` / `cookies`（Firefox） | 用于读取 Firefox 多账户容器名称与 `cookieStoreId`，实现单窗口多容器独立代理与隔离。 |
| `<all_urls>`（主机权限） | 允许代理配置、认证回调与 Firefox `proxy.onRequest` 覆盖您主动访问的所有 HTTP/HTTPS 站点；不会用于抓包上传或注入网页脚本。 |

### 4. 凭据安全与本地存储
- 您的上游节点密码、VLESS/VMess UUID、REALITY 公钥/ShortId 与订阅 URL 始终仅保存在本地桌面端 `data\config.json`（支持 Windows DPAPI 加密），**不会发送给浏览器扩展**。
- 卸载扩展时，浏览器会自动清除 `storage.local` 中的全部扩展偏好设置。

### 5. 联系方式
如对本隐私政策有疑问，请通过 GitHub Issues 联系维护者：https://github.com/KagetsuCey/AppProxy/issues

---

## English

### 1. Zero Data Collection
**AppProxy Companion does not collect, sell, track, or transmit any personal data, browsing history, cookies, page contents, proxy credentials, or device identifiers to the developer or any third party.** The extension contains no analytics, telemetry, or advertising code.

### 2. Local-Only Communication
This extension is a local companion for the **AppProxy** Windows desktop application:
- **Native Messaging (stdio)**: Communicates strictly with the locally registered `com.appproxy.host` (`AppProxy.Bridge.exe --native-host`) on your machine.
- **Loopback Proxy (`127.0.0.1`)**: Browser traffic is routed through an ephemeral local loopback port authenticated with per-session cryptographic credentials.
- **User-Controlled Upstream**: Any external network traffic flows exclusively to the proxy servers and routing rules you explicitly configure in AppProxy Desktop.

### 3. Permission Justifications
| Permission | Purpose |
| --- | --- |
| `proxy` | Configure the browser to use the local `127.0.0.1` loopback proxy or apply Fail-Closed protection when the local host disconnects. |
| `nativeMessaging` | Launch and communicate with the local `AppProxy.Bridge.exe` host to sync sanitized node summaries, routing rules, subscription refreshes, and latency/exit checks. |
| `webRequest` / `webRequestAuthProvider` (Chromium) | Automatically answer Basic authentication challenges from the local `127.0.0.1` loopback proxy using per-session credentials. Does not inspect, store, or modify webpage contents. |
| `privacy` | Apply `disable_non_proxied_udp` when WebRTC Guard is enabled to prevent real IP leaks over non-proxied UDP. |
| `activeTab` | Read only the active tab's hostname when you open the popup so you can add a one-click `Direct` / `Proxy` / `Reject` rule for that site. |
| `storage` | Store extension UI preferences locally (language, enabled toggle, selected node ID, bypass options, and Fail-Closed flag). |
| `alarms` | Keep background routing active and retry connecting to the local Native Host if it restarts while proxying is enabled. |
| `contextualIdentities` / `cookies` (Firefox) | Read Firefox Multi-Account Container metadata (`cookieStoreId`) to route each container through its own assigned proxy node. |
| `<all_urls>` (host permission) | Required so proxy routing, auth handling, and Firefox `proxy.onRequest` cover websites you visit. The extension never injects content scripts or uploads site data. |

### 4. Credential Security & Retention
- Upstream proxy passwords, VLESS/VMess UUIDs, REALITY keys, and subscription URLs remain exclusively in AppProxy Desktop's local `data\config.json` (with optional Windows DPAPI encryption) and are **never sent to the browser extension**.
- Uninstalling the extension removes all local preferences stored in `storage.local`.

### 5. Contact
Questions or privacy reports may be submitted via GitHub Issues: https://github.com/KagetsuCey/AppProxy/issues
