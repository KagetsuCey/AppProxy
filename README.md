<div align="center">

<img src="src/AppProxy.UI/Assets/AppProxy.png" alt="AppProxy Logo" width="96" />

# AppProxy

**Windows 轻量应用级代理启动器与多账户网络隔离引擎 — 不开全局 TUN，按进程、按浏览器账户、按容器精准分流**

**简体中文** | [English](README.en.md) · [界面预览](#界面预览) · [方案对比](#方案对比) · [快速使用](#快速使用) · [赞助支持](#赞助支持) · [下载最新版](https://github.com/KagetsuCey/AppProxy/releases/latest)

[![Latest Release](https://img.shields.io/github/v/release/KagetsuCey/AppProxy?style=flat-square&color=0078D4)](https://github.com/KagetsuCey/AppProxy/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/KagetsuCey/AppProxy/total?style=flat-square&color=107C10)](https://github.com/KagetsuCey/AppProxy/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square&logo=windows)](https://github.com/KagetsuCey/AppProxy/releases/latest)
[![Runtime](https://img.shields.io/badge/.NET-10%20Desktop-512BD4?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/download/dotnet/10.0)
[![License](https://img.shields.io/badge/License-MITNC--1.0-orange?style=flat-square)](LICENSE)
[![Afdian Sponsor](https://img.shields.io/badge/%E7%88%B1%E5%8F%91%E7%94%B5-%E6%94%AF%E6%8C%81%E9%A1%B9%E7%9B%AE-946CE6?style=flat-square)](https://afdian.com/a/star_destroyer)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=ko-fi&logoColor=white)](https://ko-fi.com/star_destroyer)

</div>

Windows Fluent WPF 应用级代理注入启动工具。启动应用时拉起独立的后台桥接进程（`AppProxy.Bridge.exe`），挂起主线程并通过 Early-Bird APC 注入原生 x86/x64 Hook DLL，将 TCP、UDP、Fake-IP DNS 及派生子进程流量透明转发到指定代理节点。

- **原生支持**：`SOCKS5`（含 RFC 1929 认证与 `UDP ASSOCIATE`）、`HTTP` / `HTTPS CONNECT`（仅 TCP）
- **可选托管 `xray-core`**：`VLESS`（REALITY / TLS / Vision / `XUDP`）、`Trojan`（TLS / REALITY）、`VMess`（AEAD / TLS）、`Shadowsocks / SS-2022`（含可选 UDP over TCP `UoT`）

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/apps.png" alt="应用管理与多账户浏览器隔离" /><br />
      <sub><b>应用管理</b>：单进程代理绑定、浏览器多账户隔离与独立配置目录</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/proxies.png" alt="代理节点、协议分组与测速/出口识别" /><br />
      <sub><b>代理节点</b>：托管 Xray-core、自动分组、批量测速与落地出口识别</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/monitor.png" alt="实时流量监控与运行中热切换" /><br />
      <sub><b>实时监控</b>：连接/流量统计、注入与 Fake-IP 事件日志、活跃桥接热切换</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/extension.png" alt="浏览器扩展伴侣 Native Messaging" width="260" /><br />
      <sub><b>浏览器扩展伴侣</b>：Native Messaging 免注入连接、Bypass CN 与 WebRTC 防护</sub>
    </td>
  </tr>
</table>

## 方案对比

| 维度 | **AppProxy** | Proxifier | 全局 TUN 客户端<br>（Clash / sing-box 等） | 纯浏览器代理扩展<br>（SwitchyOmega 等） |
| :--- | :--- | :--- | :--- | :--- |
| **费用与源码** | 免费使用 · 源码公开（`MITNC-1.0`） | 商业收费（约 $39.95） | 多免费开源 | 多免费开源 |
| **分流粒度** | **单进程 + 子进程 + 浏览器多账户 + Firefox 容器 + 共享端口** | 进程 / 域名 / IP 规则 | 系统网卡级 / 规则分流 | 仅浏览器标签页 / 域名 |
| **驱动 / 权限要求** | **免装网络驱动，默认免管理员运行** | 需安装驱动 / 较高权限 | 需安装 `Wintun` 等虚拟网卡与管理员权限 | 无需驱动 / 权限 |
| **与现有全局 TUN 共存** | **支持（内置 `BypassGlobalTun` 物理网卡穿透）** | 易产生路由环路或冲突 | 需手动配置路由排除 | 依赖宿主机网络 |
| **协议与容错能力** | 原生 `SOCKS5`/`HTTP(S)` + 可选托管 `xray-core` + 最多 4 跳链式与主备 Failover | 主要支持 `SOCKS` / `HTTPS` 链式 | 多协议支持 | 仅 `HTTP` / `SOCKS` |
| **隐私与防泄露** | Fake-IP DNS、四层系统代理隔离、WebRTC 保护、Fail-Closed、可选 DPAPI 加密 | 远程 DNS | 取决于内核与 DNS 规则 | 受限于浏览器 API |

## 核心特性

- **独立后台桥接**：每个会话运行无窗口 `AppProxy.Bridge.exe`（`AppProxy.Core` / `AppProxy.Bridge` 零 WPF 依赖），关闭 UI 不中断代理，重开自动热重连，并通过 Job Object + IOCP 在主进程退出后自动回收孤儿进程。
- **双架构注入与子进程继承 (`x86` / `x64`)**：基于 `IsWow64Process2` 与 Early-Bird User APC 注入（兼容 ACG/CFG），自动继承同构与跨架构子进程。
- **系统代理隔离与全局 TUN 绕过（默认开启）**：四层系统代理隔离（环境变量、注册表、WinINet、WinHTTP）；自动排除 `Wintun` / `sing-tun` / `Clash` 等虚拟网卡，通过 `IP_UNICAST_IF` / `IPV6_UNICAST_IF` 绑定物理出口并使用物理网卡 DoH 解析。
- **Winsock TCP/UDP 与 Fake-IP DNS**：拦截 `connect` / `WSAConnect*` / `ConnectEx` / `sendto` / `WSASend*` / `recvfrom` / `WSARecvFrom` 及 `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW`（兼容 `webio.dll` / WinHTTP），本地分配 Fake-IP（`198.18.0.0/15` / `fd98:0018::/96`）并由桥接层远端解析。
- **安全加固**：`--launch-stdin` 与 `xray -c stdin:` 内存传参、句柄白名单、管道 ACL 与限流校验、下载 `.dgst` SHA-256 校验、跨进程配置锁与共享内存 `LayoutHash` 校验（详情见 [安全与隐私使用指南](docs/SECURITY_GUIDE.md)）。
- **WPF Fluent UI 与便携存储**：
  - **多语言（i18n）**：支持简体中文 / English / 跟随系统实时切换（零额外卫星语言目录）。
  - **应用与多账户浏览器**：拖放 `.exe` / `.lnk`、卡片/紧凑双视图与虚拟化、置顶/筛选/排序、最大实例上限、浏览器强制多账户隔离与免 UI 桌面快捷方式。
  - **代理节点与托管 `xray-core`**：订阅导入/同步与定时自动更新（启动时 / 按小时）、URLTest / Fallback 自动优选策略组、批量导入导出、分组与 6 策略自动分组、延迟/出口 IP/UDP 能力检测与进度取消；可选配置或下载 `xray.exe` 以解锁 `VLESS` / `Trojan` / `VMess` / `Shadowsocks`。
  - **实时监控、自更新与便携备份**：活跃连接、事件日志与活跃桥接三标签页视图（支持运行中应用免重启热切换节点与停止进程树）、暂停刷新、右键复制/按进程过滤、窗口状态记忆；支持 UI 单实例自动唤起、关闭最小化至系统托盘（右键快速启动）与 Windows 开机静默自启；内置应用内检查更新（SHA-256 校验、便携版自动覆盖并支持失败安全回滚）；全部用户数据存于程序相对 `data\`，支持可选 Windows DPAPI 加密与跨机 AES-256-GCM 口令加密配置备份/恢复。
  - **分流规则增强**：自定义规则支持按规则指定出口节点/策略组（`Rule → Target Proxy`，同步覆盖桌面注入应用、共享端口与浏览器扩展）、4 套内置场景预设（AI 服务 / 开发服务 / 海外流媒体 / 广告阻断）以及 JSON / Clash-Surge 文本规则导入导出。
  - **链式代理与主备故障转移**：节点编辑支持配置前置中转代理（最多 4 跳，兼容 `SOCKS5`/`HTTP(S)` 及 `xray-core` `dialerProxy`）与主备故障转移（含循环引用检测、超时切换与冷却恢复）。
  - **浏览器扩展伴侣（`extension/`，Native Messaging）**：提供免 DLL 注入的 Chromium MV3 与 Firefox MV3（支持多账户容器分流）扩展，按需由浏览器拉起 `AppProxy.Bridge.exe --native-host` 复用节点、`Bypass CN`、`xray-core` 与全局 TUN 绕过；支持当前站点一键分流规则（`Direct` / `Proxy` / `Reject`）、可折叠订阅详情面板（流量进度/到期/单条与批量更新）及桌面端 ↔ 扩展配置双向热重载（详见 [extension/README.md](extension/README.md)）。
  - **共享混合代理端口（CLI / WSL / 局域网）**：在「系统设置」按需启停复用的 HTTP CONNECT + SOCKS5 混合监听端口，本机默认免认证、开启局域网接入强制认证并支持随机密码生成与物理局域网 IPv4 展示；内置远程访问本机回环 SSRF（含 DNS 重绑定）与局域网 IP 自环 DoS 防护，提供 PowerShell / Bash / WSL / Git 环境变量一键复制。

## 目录结构

```text
AppProxy.sln
├── src/
│   ├── native/
│   │   ├── AppProxy.Common/      # 共享内存（自动生成 SharedLayout.g.h）与日志管道协议
│   │   ├── AppProxy.Hook/        # x86/x64 注入 Hook DLL (MinHook + /MT)
│   │   └── AppProxy.Injector/    # x86/x64 挂起 APC 注入器与 --dump-abi 探测
│   ├── protocol/
│   │   └── shared_layout.json    # C++/C# 共享内存布局与 IPC 命名单一真相源
│   ├── AppProxy.Core/            # 无 WPF 依赖核心库（模型、隧道、TUN 绕过、Xray Sidecar、共享内存、分组与策略）
│   ├── AppProxy.Bridge/          # 独立后台桥接进程
│   └── AppProxy.UI/              # .NET 10 WPF-UI 桌面端（4 个 PageView + Themes/Strings.{zh-CN,en-US}.xaml + 模块化 MainViewModel.*.cs）
├── docs/
│   ├── SECURITY_GUIDE.md         # 安全与隐私使用指南
│   └── ROADMAP.md                # 后续待办与路线图（浏览器扩展伴侣模式、绕过国内分流等）
├── .github/workflows/            # GitHub Actions 自动构建、测试与发版工作流
├── installer/AppProxy.iss        # Inno Setup 7 安装脚本
├── extension/                    # Chromium / Firefox MV3 浏览器伴侣扩展（Native Messaging）
├── tests/AppProxy.Tests/         # xUnit 单元测试、ABI 契约与 UI/集成回归测试
└── scripts/                      # generate_shared_layout.ps1 / build.bat / package.bat / package.ps1
```

## 快速使用

> 安全防泄露与高隐私配置请参阅 [安全与隐私使用指南](docs/SECURITY_GUIDE.md)。

1. **配置代理节点**：在「代理节点」页手动添加、粘贴单条链接快填或批量导入；支持 `vless://` / `trojan://` / `vmess://` / `ss://` 时需先在「系统设置 → Xray-core 托管内核」配置或下载 `xray.exe`。
2. **添加应用与策略**：拖放 `.exe` 或 `.lnk` 到应用列表并绑定代理节点。`ProxySecurityPolicyAdvisor` 会按节点加密与 UDP 能力自动推荐隐私开关（并对明文或开启 `AllowInsecure` 的节点告警、编辑已有应用保留自定义开关），策略矩阵请参阅 [安全与隐私使用指南](docs/SECURITY_GUIDE.md)。
3. **关键选项**：
   - `IgnoreSystemProxy`（推荐开启）：忽略系统代理与 `HTTP_PROXY` 等环境变量。
   - `RemoteDns`（推荐开启）：Fake-IP 防本地 DNS 泄漏。
   - `BypassLan`：内网与回环地址直连（Fake-IP 网段始终走代理）。
   - `BypassCn`（默认关闭）：命中内置或在线更新的国内域名/IP CIDR 时直连（`data\rules\`，支持通过代理更新，不会把未知域名泄露给本地 DNS），并可在「系统设置 → 自定义规则」管理 `Direct` / `Proxy` / `Reject` 规则。
   - `InjectChildren`：自动注入派生子进程。
   - `EnableUdpProxy`（默认开启）/ `BlockPublicUdp`（优先于转发，返回 `WSAECONNREFUSED`）。
   - `MaxInstances`（默认 `1`）：防止单实例程序被已有未注入进程接管。
   - 浏览器应用默认强制多账户隔离模式（`data\profiles\<Browser>\accounts\<Account>`），每个账户独立绑定节点并支持并行多开。
4. **桌面快捷方式与后台模式**：应用/账户卡片菜单可生成桌面快捷方式免 UI 直启。`AppProxy.Bridge.exe` 支持三种入口：
   - `--launch-stdin`（UI 默认，匿名管道传入 JSON，不暴露密码）
   - `--launch-app-id <Guid> [--account-id <AccountGuid>]`（桌面快捷方式读取 `data\config.json`）
   - `--launch-b64 <Base64Json>`（兼容/脚本模式，不建议在含密码的生产场景使用）
5. **备份与迁移**：直接复制整个 `AppProxy\`（含 `data\`）目录即可。卸载安装包时默认保留 `data\`，静默卸载附 `/PURGEDATA` 可一并删除。

### 常见问题与升级提示

- **应用秒退或未接管流量**：退出后台已有的未注入单实例进程，或使用浏览器多账户隔离模式启动。
- **从旧版本升级至 `v1.3.0`**：需预先安装 [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0)；旧版不带 `--account-id` 的浏览器快捷方式需在自动迁移至 `account1` 后重新生成；便携版覆盖升级前请先退出所有旧版 UI/Bridge 及已注入应用（共享内存 ABI 为 `v3`）。
- **本机同时开启全局代理/TUN**：确认 `IgnoreSystemProxy` 与 `BypassGlobalTun` 已开启，在监控事件中核查 `system-proxy-isolated` 与 `[Outbound: <物理网卡> (TUN Bypassed)]`。
- **排查命令行凭据**：`Get-CimInstance Win32_Process -Filter "Name='AppProxy.Bridge.exe'" | Select-Object ProcessId, CommandLine`（UI 启动应仅见 `--launch-stdin`）。
- **SmartScreen / 杀软提示**：未签名发布包请先核对 `SHA256SUMS.txt` 后放行。

## 构建与打包

- **运行环境**：Windows 10/11 (x64) + [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0)
- **开发环境**：Visual Studio 2022+（C++ x86/x64 工具链 + .NET 10 SDK）；安装包可选 Inno Setup 7（`ISCC.exe`）。

```bat
scripts\build.bat     :: 生成布局契约、编译原生 x86/x64、Bridge、UI 并跑全部测试
scripts\package.bat   :: 精简框架依赖单文件打包（便携 ZIP + 安装包 + SHA256SUMS.txt）
```

定向打包或指定版本：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -PortableOnly
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 1.5.1
```

### GitHub Actions 自动打包与发布

- **CI（`.github/workflows/ci.yml`）**：在 `main` 分支的 `push` / `pull_request` 及手动触发（`workflow_dispatch`）时自动运行，依次执行共享内存 ABI 校验、原生 `x86/x64` 编译、全部单元测试、框架依赖单文件便携包与 Inno Setup 7 安装包构建（`-RequireInstaller`）、SHA-256 校验，并上传构建产物（保留 14 天）。
- **Release（`.github/workflows/release.yml`）**：推送 `vX.Y.Z`（或预发布 `vX.Y.Z-*`）标签时自动完成构建、测试、打包与 SHA-256 校验，并自动创建/更新 GitHub Release 上传 `setup.exe`、`portable.zip` 和 `SHA256SUMS.txt`；也支持在 Actions 页面手动触发（可选自定义版本号、仅打包或发布为 Draft / Pre-release）。

## 维护约定（Architecture & Invariants）

1. **零 WPF 耦合**：`AppProxy.Core` 与 `AppProxy.Bridge` 禁止 `<UseWPF>true</UseWPF>`；PE 架构检测统一复用 `PeArchitectureDetector`。
2. **系统代理隔离与全局 TUN 绕过**：保持四层系统代理隔离；出口绑定仅设 `IP_UNICAST_IF`（大端）/ `IPV6_UNICAST_IF`（主机序），**切勿** `Bind` 本地 IP 或对回环地址绑网卡；域名节点优先经物理网卡 DoH over IP:443 解析并随 `NetworkEpoch` 失效缓存。
3. **共享内存单一真相源与 DNS 超集**：修改 `src/protocol/shared_layout.json` 后须运行 `scripts/generate_shared_layout.ps1` 并双架构重编，严禁手改 `.g.h` / `.g.cs`；`HookedGetAddrInfoExW` 必须保留 `FakeAddrInfoExNode`。
4. **管道 ACL 与线程安全**：`AppProxy_Ui_<pid>` 保持当前用户 ACL，**切勿**收紧 `AppProxy_Log_<pid>` ACL 以免阻断沙盒低完整性子进程；`MainViewModel.Monitor` 仅在 UI 线程批量刷盘 `_pendingConnectionOps`。
5. **精简打包不变量**：`Directory.Build.props` 设置 `<SatelliteResourceLanguages>en</SatelliteResourceLanguages>`；仅在 `scripts\package.ps1` 启用 `--self-contained false -p:PublishSingleFile=true`，不要写入 `.csproj`。打包前请备份 `artifacts\package\AppProxy\data\`。
6. **回归测试基线**：托管测试运行 `dotnet test tests\AppProxy.Tests\AppProxy.Tests.csproj -c Release`（覆盖安全策略、国际化、订阅与 Xray 协议、共享内存 ABI、系统代理隔离、TUN 绕过、UDP 与 UI 交互回归）；全量原生+托管回归运行 `scripts\build.bat`。

## UDP / QUIC 与注入边界

- **UDP 转发**：`SOCKS5` 使用 `UDP ASSOCIATE`；`VLESS` 使用 Xray `XUDP`；`Trojan` 与 `VMess` 原生经加密 TCP 流承载 UDP；`Shadowsocks` 启用 `UoT` 后经 TCP 隧道转发 UDP（兼容 `BypassGlobalTun`）。`HTTP` / `HTTPS` 仅代理 TCP；`BlockPublicUdp` 优先于 `EnableUdpProxy`。
- **Windows 注入边界**：`\WindowsApps\` 下的 Microsoft Store/UWP（AppContainer）与 PPL 受保护进程会拦截用户态注入；声明提权清单的目标应用需以管理员身份运行 AppProxy。

## 赞助支持

AppProxy 坚持**免费使用、源码公开、无广告、无弹窗催捐**。如果这个项目帮你省去了折腾全局路由或购买商业软件的成本，欢迎通过以下方式请作者喝杯咖啡——你的支持将用于持续维护更新、浏览器扩展商店上架以及后续代码签名等相关费用：

<div align="center">

[![前往爱发电支持 AppProxy](https://img.shields.io/badge/%E7%88%B1%E5%8F%91%E7%94%B5-%E6%94%AF%E6%8C%81%20AppProxy-946CE6?style=for-the-badge)](https://afdian.com/a/star_destroyer)
[![Support AppProxy on Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20Me%20a%20Coffee-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/star_destroyer)

- **爱发电（国内推荐，支持微信 / 支付宝，月度发电或一次性打赏）**：[https://afdian.com/a/star_destroyer](https://afdian.com/a/star_destroyer)
- **Ko-fi（海外推荐，支持 PayPal / 国际银行卡）**：[https://ko-fi.com/star_destroyer](https://ko-fi.com/star_destroyer)

<br />

<img src="docs/images/wechat.png" alt="微信赞赏码" width="220" /><br />
<sub>微信赞赏码</sub>

</div>

> 哪怕只是点一个 **Star**、提交 Issue 反馈问题，或把 AppProxy 分享给有需要的朋友，也是对项目非常大的鼓励。如赞助后希望出现在致谢名单中，可在爱发电留言附上你的 GitHub ID 或昵称。

## 许可协议

- 本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（SPDX: `LicenseRef-MITNC-1.0`，源自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）：在标准 MIT 许可条款基础上，明确排除 Anthropic, PBC 及其关联方、代理与相关模型/爬虫/训练管线等使用权限（属于 source-available 许可协议，非 OSI 认证的开源协议）。
- 第三方开源组件声明见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。
