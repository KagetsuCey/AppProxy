# AppProxy

**简体中文** | [English](README.en.md)

Windows Fluent WPF 应用级代理注入启动工具。启动应用时拉起独立的后台桥接进程（`AppProxy.Bridge.exe`），挂起主线程并通过 Early-Bird APC 注入原生 x86/x64 Hook DLL，将 TCP、UDP、Fake-IP DNS 及派生子进程流量透明转发到指定代理节点。

- **原生支持**：`SOCKS5`（含 RFC 1929 认证与 `UDP ASSOCIATE`）、`HTTP` / `HTTPS CONNECT`（仅 TCP）
- **可选托管 `xray-core`**：`VLESS`（REALITY / TLS / Vision / `XUDP`）、`Trojan`（TLS / REALITY）、`VMess`（AEAD / TLS）、`Shadowsocks / SS-2022`（含可选 UDP over TCP `UoT`）

## 核心特性

- **独立后台桥接与生命周期回收**：每个会话运行独立的无窗口 `AppProxy.Bridge.exe`（脱离 UI 进程树，`AppProxy.Core` / `AppProxy.Bridge` 零 WPF 依赖）。关闭 UI 不会中断代理，重开 UI 自动热重连。通过 Windows Job Object + IOCP 绑定目标进程树，主进程退出后自动清理孤儿辅助进程并优雅退出。
- **双架构注入与子进程继承 (`x86` / `x64`)**：使用 `IsWow64Process2` 识别实际位数，Early-Bird User APC (`QueueUserAPC(LoadLibraryW)`) 注入兼容 ACG/CFG，并 Hook `CreateProcess*` / `ResumeThread` / `LoadLibrary*` 实现同构与跨架构子进程自动继承。
- **系统代理隔离与全局 TUN 绕过（默认开启）**：
  - `IgnoreSystemProxy`：四层拦截（环境变量清除、`kernelbase` 注册表 Hook、WinINet Hook、WinHTTP Hook），隔离本机系统代理干扰。
  - `BypassGlobalTun`：过滤 `Wintun` / `sing-tun` / `Clash` / `TAP-Windows` 等虚拟网卡，通过 `IP_UNICAST_IF` / `IPV6_UNICAST_IF` 绑定物理出口网卡，公网域名节点走物理网卡 DoH over IP:443 并支持网卡切换自动故障转移。
- **Winsock TCP/UDP 与 Fake-IP DNS**：
  - Hook `connect`、`WSAConnect*`、`ConnectEx`、`sendto`、`WSASendTo`、`WSASendMsg`、`recvfrom`、`WSARecvFrom` 等接口，兼容阻塞/非阻塞/IOCP 模型。
  - Hook `getaddrinfo`、`GetAddrInfoW`、`GetAddrInfoExW`（通过 `FakeAddrInfoExNode` 覆盖 `ADDRINFOEXW` ~ `ADDRINFOEX7`，兼容 `webio.dll` / WinHTTP）、`gethostbyname`。本地分配 Fake-IP（`198.18.0.0/15` / `fd98:0018::/96`），桥接层还原域名远端解析。
- **安全加固**：UI 启动桥接采用 `--launch-stdin` 匿名管道（凭据不进命令行）；子进程使用 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 句柄白名单；`AppProxy_Ui_<pid>` 限制当前用户 ACL，`AppProxy_Log_<pid>` 保留沙盒可写并限流/限长（16 KB）/校验父子 PID；Xray 下载校验 `.dgst` SHA-256；配置读写受跨进程命名 `Mutex` 保护并自动备份损坏 JSON；共享内存布局由 `src/protocol/shared_layout.json` 单一真相源生成并校验 `LayoutHash`。
- **WPF Fluent UI 与便携存储**：
  - **国际化（i18n）**：支持**简体中文 / English / 跟随系统（Auto）**实时无重启切换（基于编译期 XAML `ResourceDictionary` + `AppLocalization`，不生成额外卫星语言目录），完整覆盖 4 个主页面、全部 7 个弹窗、模型徽章/自动分组、Core 校验与诊断、`AppProxy.Bridge` 快捷方式/启动提示及出口 IP 查询语言（`ip-api` `lang=en`/`zh-CN`）。
  - **应用管理**：支持拖放 `.exe` / `.lnk`、卡片/紧凑双视图与 UI 虚拟化、置顶/筛选/排序、双击快速编辑、最大实例数上限、**浏览器强制多账户独立 Profile 与专属代理绑定**（Chromium 系与 Firefox 系）、免 UI 桌面快捷方式、右键/下拉操作菜单（`⋯ 操作 ▾`）。
  - **代理节点**：支持订阅链接导入与管理（兼容 Base64 订阅列表、Shadowrocket/GHelper Base64 体 URI、`Subscription-Userinfo` 流量/到期解析与增量更新）、单链接快填与批量导入/双栏导出（`socks5://`、`http(s)://`、`vless://`、`trojan://`、`vmess://`、`ss://`、`host:port:user:pass`、JSON）、节点分组与 6 种自动分组策略、卡片/紧凑双视图与概览折叠、双击快速编辑、延迟测速、落地出口 IP 检测、UDP/XUDP 能力检测（DNS + 双 STUN + QUIC 443）及批量检测进度条与一键取消。
  - **可选托管 `xray-core`**：未配置时仅开放原生 `SOCKS5 / HTTP / HTTPS`；在「系统设置」可指定本地 `xray.exe` 或经直连/代理一键下载至 `data\cores\xray.exe`。运行时通过 `xray.exe run -c stdin:` 内存管道传递配置，绑定 Kill-on-Close Job Object，并通过 `dialerProxy` 链入 `PhysicalDirectSocksProxy` 继承全局 TUN 绕过。
  - **实时监控**：活跃连接与事件日志双标签页筛选（默认窗宽免横向滚动，悬停查看 Fake-IP）、暂停/继续刷新、独立筛选空状态与行右键复制/按进程过滤，UI 线程 FIFO 批量刷盘。
  - **交互与便携存储**：支持窗口位置/大小/最大化状态记忆（含多屏边界裁剪）、可缩放高 DPI 弹窗、状态栏语义色与 `EN`/`中文` 快捷切换、`Ctrl+F` 聚焦搜索 / `Esc` 清空筛选或退出多选；所有用户数据统一存于程序根目录相对 `data\`（`config.json`、`profiles\`、`cores\`、`logs\`）。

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
├── docs/SECURITY_GUIDE.md        # 安全与隐私使用指南
├── installer/AppProxy.iss        # Inno Setup 7 安装脚本
├── tests/AppProxy.Tests/         # xUnit 单元测试、ABI 契约与 UI/集成回归测试
└── scripts/                      # generate_shared_layout.ps1 / build.bat / package.bat / package.ps1
```

## 快速使用

> 安全防泄露与高隐私配置请参阅 [安全与隐私使用指南](docs/SECURITY_GUIDE.md)。

1. **配置代理节点**：在「代理节点」页手动添加、粘贴单条链接快填或批量导入；支持 `vless://` / `trojan://` / `vmess://` / `ss://` 时需先在「系统设置 → Xray-core 托管内核」配置或下载 `xray.exe`。
2. **添加应用与策略**：拖放 `.exe` 或 `.lnk` 到应用列表并绑定代理节点。`ProxySecurityPolicyAdvisor` 会按协议自动推荐隐私开关（加密的 `VLESS` / `Trojan` / `VMess`、启用 `UoT` 的 `SS` 及回环 `SOCKS5` 开启 Fake-IP + UDP；明文 Xray 节点如 `VLESS`/`Trojan` `security=none`、`VMess` `security=none` + `cipher=none|zero`、`SS` `none`/`plain` 以及开启 `AllowInsecure` 的 TLS 节点给出 `Warning` 告警并严格阻断公网 UDP；公网明文 `SOCKS5` / `HTTP(S)` / 未开 `UoT` 的 `SS` 及新增浏览器同样开启 Fake-IP + 严格阻断公网 UDP；编辑已有应用保留自定义开关）。
3. **关键选项**：
   - `IgnoreSystemProxy`（推荐开启）：忽略系统代理与 `HTTP_PROXY` 等环境变量。
   - `RemoteDns`（推荐开启）：Fake-IP 防本地 DNS 泄漏。
   - `BypassLan`：内网与回环地址直连（Fake-IP 网段始终走代理）。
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
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 1.3.0
```

## 维护约定（Architecture & Invariants）

1. **零 WPF 耦合**：`AppProxy.Core` 与 `AppProxy.Bridge` 禁止 `<UseWPF>true</UseWPF>`；PE 架构检测统一复用 `PeArchitectureDetector`。
2. **系统代理隔离与全局 TUN 绕过**：保持四层系统代理隔离；出口绑定仅设 `IP_UNICAST_IF`（大端）/ `IPV6_UNICAST_IF`（主机序），**切勿** `Bind` 本地 IP 或对回环地址绑网卡；域名节点优先经物理网卡 DoH over IP:443 解析并随 `NetworkEpoch` 失效缓存。
3. **共享内存单一真相源与 DNS 超集**：修改 `src/protocol/shared_layout.json` 后须运行 `scripts/generate_shared_layout.ps1` 并双架构重编，严禁手改 `.g.h` / `.g.cs`；`HookedGetAddrInfoExW` 必须保留 `FakeAddrInfoExNode`。
4. **管道 ACL 与线程安全**：`AppProxy_Ui_<pid>` 保持当前用户 ACL，**切勿**收紧 `AppProxy_Log_<pid>` ACL 以免阻断沙盒低完整性子进程；`MainViewModel.Monitor` 仅在 UI 线程批量刷盘 `_pendingConnectionOps`。
5. **精简打包不变量**：`Directory.Build.props` 设置 `<SatelliteResourceLanguages>en</SatelliteResourceLanguages>`；仅在 `scripts\package.ps1` 启用 `--self-contained false -p:PublishSingleFile=true`，不要写入 `.csproj`。打包前请备份 `artifacts\package\AppProxy\data\`。
6. **回归测试基线**：`dotnet test tests\AppProxy.Tests\AppProxy.Tests.csproj -c Release` 当前共 **324 项**测试（含 `ProxySecurityPolicyTests`、`UiUxOptimizationsTests`、`LocalizationTests`、`ProxySubscriptionTests`、`XrayProtocolsTests`、`XrayCoreTests`、`SecurityHardeningTests`、`ArchitectureGuardTests`、`SharedLayoutAbiTests`、`SystemProxyIsolationTests`、`TunBypassTests`、`Socks5UdpProxyTests`、`ProxyUdpTesterTests`、`ItemActionMenuTests` 等），全量原生+托管回归运行 `scripts\build.bat`。

## UDP / QUIC 与注入边界

- **UDP 转发**：`SOCKS5` 使用 `UDP ASSOCIATE`；`VLESS` 使用 Xray `XUDP`；`Trojan` 与 `VMess` 原生经加密 TCP 流承载 UDP；`Shadowsocks` 启用 `UoT` 后经 TCP 隧道转发 UDP（兼容 `BypassGlobalTun`）。`HTTP` / `HTTPS` 仅代理 TCP；`BlockPublicUdp` 优先于 `EnableUdpProxy`。
- **Windows 注入边界**：`\WindowsApps\` 下的 Microsoft Store/UWP（AppContainer）与 PPL 受保护进程会拦截用户态注入；声明提权清单的目标应用需以管理员身份运行 AppProxy。

## 许可协议

- 本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（SPDX: `LicenseRef-MITNC-1.0`，源自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）：在标准 MIT 许可条款基础上，明确排除 Anthropic, PBC 及其关联方、代理与相关模型/爬虫/训练管线等使用权限（属于 source-available 许可协议，非 OSI 认证的开源协议）。
- 第三方开源组件声明见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。
