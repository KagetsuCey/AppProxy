# AppProxy 安全与隐私使用指南

本指南说明如何在日常与高隐私要求场景下安全配置和使用 **AppProxy**，最大程度降低**真实 IP 泄露、DNS 泄露、协议明文嗅探、子进程脱轨以及多账号关联**风险。

---

## 1. 威胁模型与防护边界

### AppProxy 默认提供的防护
- **本地 DNS 防泄露（Fake-IP）**：拦截应用域名解析并返回虚拟 IP（`198.18.0.0/15` / `fd98:0018::/96`），隧道建连时由后台桥接/上游代理远端解析真实域名，避免 ISP 或本地路由器看到域名查询。
- **系统代理与全局 TUN 隔离**：屏蔽 Windows 系统代理（WinINet / WinHTTP / 注册表）、剥离 `HTTP_PROXY` 等环境变量，并通过物理网卡绑定（`IP_UNICAST_IF` / `IPV6_UNICAST_IF` + DoH over IP:443）绕开本机 Clash / v2rayN / 全局 VPN 的 `strict_route` 劫持与路由串线。
- **子进程代理继承**：自动注入受控应用派生的 x86/x64 子进程，避免渲染进程、网络服务或工具链子进程绕过代理直连。
- **公网 UDP / QUIC 可控化**：支持对公网 UDP 实施严格阻断（返回 `WSAECONNREFUSED`），或将其封装至加密隧道（VLESS XUDP）。
- **浏览器多账号物理隔离**：为每个浏览器账户分配独立的数据目录与专属代理节点，阻止 Cookie、本地存储与出口 IP 跨账号混用。

### 已知技术边界（需配合外部措施）
- **Microsoft Store / UWP（AppContainer）与 PPL 系统进程**：受 Windows 内核安全机制保护的沙盒应用或 PPL 进程会拦截用户态 DLL 注入（AppProxy 会在启动前识别并阻断提示）；请改用官方独立桌面安装包版本。
- **提权目标应用**：若目标程序要求管理员权限运行（`requireAdministrator` / `highestAvailable`），普通权限运行的 AppProxy 无法注入，请以管理员身份启动 AppProxy。
- **浏览器高级指纹与本地网卡枚举**：AppProxy 负责网络隔离与目录隔离，但**不修改 Canvas / WebGL / Font / User-Agent 等浏览器硬件指纹**；在允许 WebRTC 的情况下，浏览器仍可能读取本机网卡局域网 IP 写入 SDP，需配合浏览器内 WebRTC 策略或扩展收口。
- **非 Socket 类进程间绕过**：若目标程序把网络请求委托给未注入的系统常驻后台服务（或已有未注入的单实例浏览器主进程），流量不会经过 AppProxy。

---

## 2. 代理协议与节点选择

### 2.1 首选加密隧道：VLESS + REALITY / TLS
- **TCP 与 UDP 均受加密保护**：配合托管 `xray-core` 使用 **VLESS + REALITY** 或 **VLESS + TLS** 节点时，本机回环到 `xray.exe` 仅在 `127.0.0.1` 内部传递，所有离开本机进入公网的 TCP 连接、远程 DNS 与 UDP 数据报（**XUDP**）全部封装在加密隧道中。
- **无需额外开放服务端 UDP 端口**：诸如 3x-ui 搭建的 `VLESS + TCP + REALITY` 节点，只需要服务端开放原有的 TCP 入站端口（例如 `8443`）并允许 VPS 正常对外发起 UDP 即可，无需映射公网 UDP 端口。
- **仅在 VLESS 会话启用 UDP 代理**：在本地生成带随机用户名/密码的回环 SOCKS5 入站（`udp: true`, `ip: 127.0.0.1`）以及开启 XUDP（`mux.enabled = true`, `concurrency = -1`）的 VLESS 出站——既保留 TCP 的直通 / `xtls-rprx-vision` 特性，又让多目标 UDP（DNS、STUN、QUIC）复用 Full-Cone XUDP 隧道。

### 2.2 慎用公网明文协议：SOCKS5 / HTTP
- **公网明文 SOCKS5（含 `UDP ASSOCIATE`）与 HTTP 不提供链路加密**：你的代理账号密码、访问的目标域名/IP、DNS 查询和 UDP 载荷在从本机到公网代理服务器的沿途均以明文传输，容易被中间网络监听、篡改或注入伪造 UDP 回包。
- **安全使用建议**：
  - 将明文 **SOCKS5 / HTTP** 节点仅用于连接本机回环工具（`127.0.0.1`）或受信任局域网/WireGuard 内网中转；
  - 若上游仅为纯公网明文 SOCKS5，**不要**在敏感应用上依赖它传递未二次加密的 UDP 流量，优先开启「严格阻断公网 UDP」或切换至 **VLESS (REALITY / TLS)**。
- **HTTPS CONNECT** 仅在客户端到代理握手阶段使用 TLS 加密且**仅代理 TCP**（不支持 UDP）。

### 2.3 使用前必检（节点体检）
在「代理节点」页面对目标节点执行：
1. **查出口（节点菜单 `⋯ 操作 ▾` / 右键 →「检测落地出口 IP」，或工具栏「全部查出口」）**：核验真实出口 IP、国家地区与运营商是否符合预期，确保节点未错配或失效。
2. **UDP 检测（节点菜单 `⋯ 操作 ▾` / 右键 →「检测 UDP / XUDP」，或工具栏「全部测 UDP」）**：
   - 检查是否显示 `XUDP · Full-Cone · <ms>`（或对本地/内网 SOCKS5 显示 `UDP · Full-Cone`）；
   - 悬停徽章确认 `UDP DNS`、`NAT 映射` 与 `QUIC (UDP:443)` 状态，排查节点是否被上游路由规则拦截了 `UDP:443` 或仅工作在 `Symmetric` NAT 下。

---

## 3. 系统设置安全基线

打开 AppProxy「系统设置」页，建议保持以下配置：

| 设置项 | 推荐值 | 安全作用 |
| --- | --- | --- |
| **全局 TUN 网卡隔离（`BypassGlobalTun`）** | **开启** | 自动避开 `Wintun` / `sing-tun` / `Clash` 等虚拟网卡，绑定物理网卡出口并使用物理网卡 DoH 解析域名代理地址，避免代理流量被本机 TUN 劫持回环或错分流。 |
| **物理出口网卡** | **自动选择（或手动指定主力物理网卡）** | 多网卡（有线 + Wi-Fi + 虚拟网卡）环境建议显式确认物理网卡；拔插或切换网络时桥接会自动触发故障转移。 |
| **Xray-core 下载代理** | **选择已有的 VLESS / 安全中转节点** | 如无法直连 GitHub 或担心下载链路被干扰，从「下载代理」下拉框选择可信节点下载/更新 `xray.exe`（核心就绪后亦可用 VLESS 节点更新自身）。 |

---

## 4. 应用级网络策略矩阵

在「配置应用」（编辑应用或浏览器账户策略）中：

### 4.1 必开基础防泄露项
- **远程 DNS 解析（Fake-IP，`RemoteDns`）**：**保持开启**，彻底阻断本机 `getaddrinfo` / `GetAddrInfoExW` 引起的本地 DNS 泄露。
- **忽略系统代理（`IgnoreSystemProxy`）**：**保持开启**，避免应用偷偷读取系统代理或 `HTTP_PROXY` 环境变量导致流量分叉。
- **自动注入子进程（`InjectChildren`）**：**保持开启**，确保 Chromium、Electron、Git、Python、命令行工具派生的子进程全部继承同一套 Hook 规则。
- **绕过局域网与回环地址（`BypassLan`）**：
  - 日常使用保持**开启**（访问路由器/NAS/本地开发服务需要直连，`198.18.0.0/15` Fake-IP 永远不会被绕过）；
  - 若运行在公共 Wi-Fi 或纯极高隐私隔离场景且无需访问本地局域网资源，可**关闭**以避免程序探测或误连内网地址。
- **最大运行实例数（`MaxInstances`）**：建议保留默认 **`1`**（或严格控制数目），防止单实例程序被已有未注入进程接管而造成脱轨直连。

### 4.2 UDP 策略二选一（按风险偏好配置）

> **优先级规则**：**严格阻断公网 UDP（`BlockPublicUdp`）优先级高于 启用 UDP 代理（`EnableUdpProxy`）**。一旦开启「严格阻断公网 UDP」，应用向公网发起的 `connect` / `sendto` / `WSASendTo` 均会被 Hook 层直接拒绝并返回 `WSAECONNREFUSED`。

| 使用场景 | 代理协议建议 | 启用 UDP 代理 | 严格阻断公网 UDP | 行为与安全性说明 |
| --- | --- | :---: | :---: | --- |
| **最高隐私（推荐浏览器 / 多账号 / 敏感操作）** | `VLESS (REALITY/TLS)` | 任意（被阻断覆盖） | **开启** | 强制所有公网出站走受控加密 TCP；拦截 HTTP/3 QUIC 与 WebRTC 公网 STUN 探测，网站自动平稳回落到 HTTPS (TCP)，最大程度消除 UDP 绕过与侧信道泄露风险。 |
| **加密全协议（日常浏览 / QUIC / 语音 / 联机游戏）** | `VLESS (REALITY/TLS)` | **开启** | 关闭 | 全部 TCP + UDP（含 DNS、QUIC、STUN）均封装进 VLESS REALITY/TLS 加密隧道并通过 XUDP 转发，既享受低延迟又保持链路上加密与真实 IP 隐藏。 |
| **使用公网明文 SOCKS5 / HTTP / HTTPS** | `SOCKS5` / `HTTP(S)` | **关闭**（或仅用于本地中转） | **开启** | 对 `HTTP`/`HTTPS` 节点即使开启 UDP 代理也会在转发失败/未启用时拦截 Fake-IP 与远程 DNS UDP 53 查询；开启 `BlockPublicUdp` 可防止应用将公网 UDP 直接直连发出。 |

### 4.3 自动安全隐私推荐（按节点类型自动勾选）
AppProxy 内置节点安全策略推荐器，当你**新增应用、在应用编辑弹窗切换绑定节点、或在应用卡片快捷切换节点**时，会自动按照上表基线勾选安全配置（`ProxySecurityPolicyAdvisor`）：
- **VLESS**：开启 Fake-IP、绕过局域网、注入子进程、忽略系统代理、`EnableUdpProxy`，关闭 `BlockPublicUdp`。
- **本机回环 SOCKS5**（`127.0.0.1` / `localhost` / `::1`）：同上，允许通过回环转发 UDP。
- **公网明文 SOCKS5 / HTTP / HTTPS**：开启 Fake-IP，自动**关闭 `EnableUdpProxy` 并开启 `BlockPublicUdp`**，防止明文 UDP 载荷或 STUN/QUIC 泄露。
- **Direct（直连）**：关闭 Fake-IP 与公网 UDP 阻断，保留系统代理隔离与绕过局域网。
- **新增浏览器**：无论默认节点为何，均默认开启 `BlockPublicUdp` 防范 WebRTC 泄露。
- **尊重已有自定义设置**：打开已有应用的编辑弹窗时不会覆盖你手动调整过的开关（若偏离推荐，弹窗安全横幅会提示「当前已自定义」并提供一键「应用推荐」按钮）；切换浏览器某个独立账户的节点时，也不会擅自改写同应用下其他账户共用的开关，仅在状态栏给出安全提示。

---

## 5. 浏览器多账号防关联与 WebRTC 防护

AppProxy 对主流浏览器（Chrome / Edge / Brave / Vivaldi / Opera / Chromium 与 Firefox / LibreWolf / Waterfox / Floorp / Zen）默认启用**强制多账户独立目录模式**：

1. **一账号一账户卡片一节点**：
   - 在浏览器卡片内为每个独立身份创建单独账户，每个账户拥有独立的 `data\profiles\<Browser>\accounts\<Account>` 数据目录，互不共享 Cookie、缓存、扩展和历史记录；
   - 为不同账户绑定**不同出口 IP 的代理节点**，防止通过出口 IP 与 Cookie 同时关联账号。
2. **禁止在 AppProxy 外部抢先启动同类浏览器**：
   - 若外部已经启动了指向同一数据目录的浏览器进程，从外部快捷方式再点开链接可能发生单实例接管；建议始终通过 AppProxy 界面或 AppProxy 生成的**账户专属桌面快捷方式**启动对应账户。
3. **补强浏览器 WebRTC 防泄露**：
   - 即使代理接管了 UDP，浏览器仍可能通过系统网卡枚举 API 读取本机内网 IP 并写入 WebRTC SDP；
   - **最稳妥做法**：对浏览器账户开启 AppProxy 的 **「严格阻断公网 UDP」**；若业务必须使用网页音视频通话，建议同时在浏览器扩展/隐私设置中限制 WebRTC 仅使用代理后的路由（禁用非代理 UDP 与 mDNS 本地地址暴露）。

---

## 6. 上线前防泄露自检清单

每次新增节点或为敏感应用配置完新账户后，建议按以下 4 步核验：

1. **启动方式确认**：查看「实时监控 → 事件日志」，确认目标进程与所有子进程均出现 `Launched` / `Injected` / `HookInit` 成功事件，若绑定 VLESS 节点还应出现 `XrayCore` 事件（开启 UDP 时末尾带有 `[UDP/XUDP]`）。
2. **连接协议核查**：在「实时监控 → 活跃连接」确认浏览器/应用的真实流量协议显示为预期的代理协议（例如 `VLESS (REALITY)`、`VLESS (REALITY)/UDP` 或 `HTTPS`），且不存在预期外的直连记录。
3. **在线防泄露验证**（通过 AppProxy 拉起的浏览器访问测试页）：
   - **出口 IP 测试**：显示节点所在国家/地区与预期出口 IP，与本地真实 IP 完全不同；
   - **DNS 泄露测试**：仅出现节点/远端出口侧的 DNS 解析节点，无本地 ISP DNS；
   - **WebRTC 测试**：未泄露本地公网 IP；开启「严格阻断公网 UDP」时不应出现可连通的外部 STUN 反射地址（可在监控事件日志中观察到限频的 `UdpBlocked` 记录，属正常预期拦截）。
4. **验证退出清理**：关闭目标浏览器窗口后，确认对应桥接在监控栏优雅退出（不再残留后台未受控进程）。

---

## 7. 本机数据、凭据与运维安全

- **敏感文件位于相对 `data\` 目录**：
  - `data\config.json`：包含所有已导入的代理服务器地址、用户名、密码及 VLESS UUID / PublicKey / ShortId 等凭据；
  - `data\profiles\`：包含各浏览器独立账户的登录态 Cookie 与会话数据；
  - `data\logs\`：崩溃与诊断日志。
- **严禁将 `data\` 目录打包外发或提交至版本库**（仓库 `.gitignore` 已忽略 `data/`、`config.json`、`profiles/` 与 `*.log`）。执行打包脚本或分享便携版文件夹前，请务必清理或备份迁移走个人 `data\` 目录。
- **定期与异常后密钥轮换**：若节点链接、UUID、密码曾在聊天/日志/不安全网络环境中明文暴露，请及时在服务端（如 3x-ui 面板）重置 UUID / ShortId 或代理密码并同步更新节点配置。
- **最小化明文持久化与 `v1.2.1` 安全加固**：AppProxy 通过 `--launch-stdin` 匿名管道向后台桥接传递启动参数，并通过 `xray.exe run -c stdin:` 内存管道传递 VLESS 配置（均不写入命令行参数或磁盘临时配置文件）；同时遥测管道限制当前登录用户 ACL 接入，子进程采用 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 句柄白名单隔离，日志管道限定单行 16 KB 与父子 PID 校验，在线下载 `Xray-core` 时校验 `.dgst` SHA-256 并采用重定向/DNS fail-closed 策略。请保持在受信任的单用户桌面环境运行。
