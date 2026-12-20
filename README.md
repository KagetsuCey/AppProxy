# AppProxy

Windows Fluent WPF 应用级代理注入启动工具。通过配置代理节点与目标应用程序，在启动应用时拉起独立的后台代理桥接进程并挂起目标主线程注入原生 x86/x64 Hook DLL，将应用的 TCP 连接、UDP 流量（SOCKS5 `UDP ASSOCIATE` / VLESS `Xray XUDP`）、DNS 解析（Fake-IP）及派生子进程流量透明转发到指定的 **SOCKS5** 或 **HTTP/HTTPS CONNECT** 代理（配置可选托管 `xray-core` 后亦支持 **VLESS / REALITY / TLS**）。

## 核心特性

- **独立后台桥接进程（`AppProxy.Bridge.exe`）与自动生命周期回收**：
  - 每个启动的应用会话拥有独立的无窗口后台桥接进程 `AppProxy.Bridge.exe`（通过 `CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP` 脱离 UI 进程树运行）；`AppProxy.Core` 与 `AppProxy.Bridge` 均已彻底脱离 WPF 依赖（仅依赖轻量级 `Microsoft.NETCore.App`）。
  - **退出/关闭 `AppProxy.UI.exe` 不会中断已启动应用的代理连接与 Fake-IP DNS 解析**；重新打开 UI 界面可自动重新发现运行中的后台桥接并恢复实时监控快照。
  - 通过 **Windows Job Object + IOCP (`JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`) + 退出看门狗** 绑定目标应用及其全部派生子进程树（Hook 层自动剥离 `CREATE_BREAKAWAY_FROM_JOB`）。当主目标进程退出后，自动识别并清理残余的 `ELECTRON_RUN_AS_NODE`、Chromium `--type=renderer/gpu/utility` 子进程及 `crashpad_handler` 等孤儿进程（同时保留具备可见 GUI 窗口的自重启子进程），随后释放回环端口与共享内存并优雅退出。
- **双架构支持 (`x86` / `x64`) + ACG/CFG 安全注入与子进程继承**：
  - 使用 `IsWow64Process2` 自动识别实际运行位数（兼容 `.NET AnyCPU` 与跨架构子进程）。
  - 通过 **Early-Bird User APC (`QueueUserAPC(LoadLibraryW)`)** 在主线程恢复进入 OEP 前完成注入（仅分配 `PAGE_READWRITE` 内存，不修改 `.text` 为 RWX，兼容 ACG / CFG），并在创建目标及子进程时显式剥离 CIG / ACG 等缓解策略，支持注入 Edge 等微软签名与沙盒系应用。
  - Hook `CreateProcessW` / `CreateProcessA` / `CreateProcessAsUserW` / `ResumeThread` 与 `LoadLibrary*`（支持延迟加载模块补装 Hook），实现父子进程同构或跨架构自动注入继承。
- **系统代理隔离（`IgnoreSystemProxy`，默认开启）与全局 TUN 网卡绕过（`BypassGlobalTun`，默认开启）**：
  - 确保通过 AppProxy 启动的应用**不受本机全局系统代理（如 Clash / v2rayN）或全局 TUN 虚拟网卡干扰**，流量严格走 AppProxy 指定代理节点。
  - 启动与注入阶段同步清除 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `FTP_PROXY` / `SOCKS_PROXY`（含小写变体）并在派生子进程环境块中持续剥离。
  - 原生层 Hook `kernelbase` 注册表查询（`RegQueryValueEx*` / `RegGetValue*`，拦截 `Internet Settings` 及 `DefaultConnectionSettings` 二进制配置）、**WinINet**（`InternetOpen*` / `InternetQueryOption*`）与 **WinHTTP**（`WinHttpOpen`、`WinHttpGetIEProxyConfigForCurrentUser`、`WinHttpGetProxyForUrl`、`WinHttpReadProxySettings` 等 9 个 API），向目标进程统一返回直连配置，使连接交由 Winsock Hook 透明接管。
  - 后台桥接与节点测速在网络出口层自动过滤 `Wintun` / `sing-tun` / `Clash` / `TAP-Windows` 等虚拟网卡，通过 **`IP_UNICAST_IF` / `IPV6_UNICAST_IF`** 绑定物理出口网卡，并对域名代理节点采用物理网卡 **DoH over IP:443** 解析（绕开 `strict_route` 的 53 端口 WFP 拦截与 Fake-IP 污染）；同时监听操作系统网卡变化事件，在网线拔插、DHCP IP 变更或有线/Wi-Fi 切换时自动故障转移。
- **Winsock & 异步 Socket 拦截**：
  - Hook `connect`、`WSAConnect`、`WSAConnectByNameW/A`、`WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER -> ConnectEx / WSASendMsg)`、`getpeername`、`closesocket`，以及 UDP 收发接口 `sendto`、`WSASendTo`、`WSASendMsg`、`recvfrom`、`WSARecvFrom`、`WSAGetOverlappedResult`（重定向与 Fake-IP DNS 失败时采用 fail-closed 策略）。
  - 兼容阻塞、非阻塞（`FIONBIO`）、`WSAEventSelect` 及 `ConnectEx` + IOCP 模型（支持 Chromium/Electron、Go、Node.js、Python、.NET、cURL、Git 等）。
  - SOCKS5 通过 `UDP ASSOCIATE`、VLESS 通过 Xray-core `XUDP` 加密隧道（本地回环 SOCKS5 开启 `udp: true` 与 `ip: 127.0.0.1`，出站启用 `mux` 的 `concurrency: -1`、`xudpConcurrency: 16`、`xudpProxyUDP443: "allow"`）转发 UDP 流量（含 QUIC 和 UDP DNS），按应用默认开启 `EnableUdpProxy`。`BlockPublicUdp` 优先于 UDP 转发；HTTP 与 HTTPS 目前仅代理 TCP。
- **远程 DNS 解析 / Fake-IP (`198.18.0.0/15` 与 `fd98:0018::/96`)**：
  - Hook `getaddrinfo`、`GetAddrInfoW`、`GetAddrInfoExW`、`gethostbyname` 与对应的 `freeaddrinfo*`。
  - `GetAddrInfoExW` / `FreeAddrInfoExW` 完整兼容 `AI_EXTENDED` 扩展结构体（`ADDRINFOEX2W` ~ `ADDRINFOEX7`，通过全零超集结构 `FakeAddrInfoExNode` 与双架构 `static_assert` 偏移校验，正确填充 `ai_version` / `ai_fqdn` / `ai_canonname` / `ai_ttl`），彻底兼容依赖 WinHTTP / `webio.dll` 的应用（如 Steam WebSocket CM）。
  - 域名在本地分配虚拟 IP 并写入跨进程共享内存，实际隧道建立时由独立桥接器还原原始域名发送给代理服务器（零本地 DNS 泄漏）。
  - 进程内 Fake-IP 缓存命中时执行 O(1) 跨进程共享内存一致性校验；环形缓冲（16,384 槽位）回绕时基于 `lastUsedTick` 采用窗口近似 LRU 驱逐，避免热点域名被立刻覆盖或命中陈旧缓存。
- **安全通信与稳定性加固**：
  - UI 启动后台桥接进程时通过**一次性匿名 Stdin 管道 (`--launch-stdin`)** 传递启动配置，代理用户名与密码不出现在常驻进程命令行中；子进程启动采用 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 句柄白名单隔离，配置读写受跨进程命名 `Mutex` 保护并自动备份损坏 JSON。
  - UI 遥测命名管道（`AppProxy_Ui_<pid>`）通过 `PipeSecurity` ACL（回退路径含 `PipeOptions.CurrentUserOnly`）限制仅当前登录用户可连接；原生日志管道（`AppProxy_Log_<pid>`）保留沙盒可写权限并启用单行 16 KB 上限、32 并发限流与父子 PID 校验。
  - Xray-core 在线下载校验证书来源与 `.dgst` 文件 `SHA256=`，先验版本可执行再原子替换；UI 监控面板采用有序 FIFO 队列在 UI 线程统一批量刷盘连接更新与桥接断开事件，避免高并发下的跨线程竞争。
  - 跨进程共享内存布局由 `src/protocol/shared_layout.json` 单一真相源自动生成 C++（`SharedLayout.g.h`）与 C#（`SharedLayout.g.cs`），并在连接阶段校验 `magic`、`version`、64 位 `LayoutHash` 与结构体总字节数，ABI 不匹配时立即报错并安全降级。
  - 通过 `TargetCompatibilityInspector` 与注入器结构化错误码前置识别 Microsoft Store/UWP（AppContainer）、PPL 受保护进程与管理员提权应用并输出清晰中文排查指引，配合 `ArchitectureGuardTests` 自动化守卫零 WPF 耦合、原生四端版本号及双管道 ACL 边界。
- **C# .NET 8 WPF Fluent UI**：
  - 应用管理：支持拖放 `.exe` 或应用快捷方式（`.lnk`，自动解析 Squirrel/Electron `Update.exe` 目标）自动提取图标、启动参数、工作目录与 PE 架构识别；顶部提供可一键折叠/展开的**3 栏运行时概览卡片**（状态持久化；应用数与 x64/x86 分布、代理绑定汇总、DNS/隔离策略），精简多余状态徽章与重复节点胶囊标签并调优筛选/排序下拉框宽度避免中文标签截断；列表采用**像素级 UI 虚拟化**（`VirtualizingStackPanel` + `Standard` 虚拟化模式）并支持**卡片 / 紧凑双视图切换**（持久化），配合**应用置顶（Pin）**、**默认 / 名称 / 浏览器优先排序**及按**全部 / 已置顶 / 浏览器 / 已绑定代理 / 直连**与 PE 架构组合筛选搜索和实时筛选计数；每个应用卡片/紧凑行与浏览器独立账户行的右侧操作按钮（创建快捷方式、打开目录、置顶、编辑、删除等）已收拢至统一的**操作下拉菜单按钮（`⋯ 操作 ▾` / `⋯ ▾`）**，且支持**在卡片/行任意位置右键直接调出**同一菜单；支持**最大运行实例数上限**配置、**浏览器强制多账户独立 Profile 与专属代理绑定**（支持 Chrome / Edge / Brave / Vivaldi / Opera / Chromium 的 `--user-data-dir` 与 Firefox / LibreWolf / Waterfox / Floorp / Zen 的 `-profile -no-remote`，浏览器不再支持直接启动，每个账户拥有独立数据目录 `data\profiles\<Browser>\accounts\<Account>`、独立绑定代理节点并支持同时并行多开，旧版单目录配置启动时自动迁移至 `account1`；多账户面板支持单项及全局一键展开/收起，且在账户数 > 2 或应用总数 ≥ 8 时默认智能折叠，无账户浏览器保持引导可见）与**一键生成应用或账户桌面快捷方式**（免打开 UI 双击直启代理）。
  - 代理节点管理：支持 SOCKS5（含 RFC 1929 认证）、HTTP / HTTPS CONNECT（含 Basic 认证），配置 `xray-core` 后额外开放 **VLESS**（REALITY / TLS / Vision / TCP / WS / gRPC / HTTPUpgrade / XHTTP）；顶部展示**3 栏概览条与 Xray-core 就绪快捷状态徽章**，工具栏采用**双层响应式布局**（第一层提供关键字搜索、分组筛选、协议筛选、延迟/名称排序与一键重置筛选，并加宽右侧筛选/排序下拉框避免标签截断；第二层左侧固定全选与实时节点数徽章，右侧自动换行排布分组视图切换、自动分组、全部测速/查出口/测 UDP/导出与**卡片 / 紧凑双视图切换**（`ProxiesViewMode` 持久化），消除窄窗下全选与列表/按钮重叠），勾选节点后自动展开**防重叠可换行上下文批量操作栏**（移动到分组、导出选中、测速选中、查出口选中、测 UDP 选中、删除选中，并自动隐藏工具栏顶部重复导出按钮）；节点列表启用**像素级 UI 虚拟化**（`VirtualizingStackPanel` + `Standard`，含 `IsVirtualizingWhenGrouping`）并支持**卡片 / 紧凑双视图原地切换**（单行高密度紧凑模式与平铺/分组视图原生兼容，悬浮展示完整 `CompactDetailsTooltip` 详情并保留全部快捷操作），支持**节点分组与多策略自动分组**（`ProxyAutoGrouper` 支持智能、地区/出口、协议类型、域名/网段、延迟等级、UDP 能力 6 种自动分组策略及仅对未分组节点智能分组，分组视图提供可折叠组头持久化与组级全选/测速/重命名/解散操作，平铺视图卡片展示所属分组徽章；`ProxyEditDialog`、`ProxyBatchImportDialog` 与 `ProxyBatchExportDialog` 同步支持指定/自动分组与按分组筛选），卡片视图节点右侧划分为上下双行规整的**诊断区与管理区**。支持**添加/编辑弹窗顶部粘贴单条链接快速填充**（`ProxyEditDialog` 直接粘贴 `socks5://` / `http(s)://` / `vless://` / `host:port:user:pass` 等自动解析填表）、**多格式批量导入 / 双栏勾选导出**（`ProxyBatchExportDialog` 支持左侧清单勾选/搜索/全选反选 + 右侧 URI / JSON（含 `GroupName`）实时预览与保存）、**节点 UDP / VLESS XUDP 能力检测**（支持单节点、全部与选中批量检测，基于同一会话探测 UDP DNS 延迟、双 STUN Full-Cone / Symmetric NAT 映射与 QUIC UDP:443，卡片展示语义徽章与详情提示）、**节点落地出口 IP / 国家地区与运营商检测**（经代理隧道直连并绕过全局 TUN，点击出口徽章就地复制且优先采用 Win32 原生剪贴板 API 避免卡顿），以及节点右侧统一的**操作下拉菜单按钮（`⋯ 操作 ▾` / `⋯ ▾`，支持右键调出）**，集成测试延迟、检测 UDP/XUDP、查出口、复制出口 IP、复制单节点链接、移动到分组（含新建/移出）、克隆与编辑/删除操作。
  - **可选托管 `xray-core` 内核（VLESS / REALITY / TLS）**：
    - 未配置 `xray.exe` 时保持轻量并仅开放原生 `SOCKS5 / HTTP / HTTPS`；在「系统设置」直接展示 `Xray-core` 就绪状态徽章、版本号、内核路径与全局 TUN 隔离配置（移除冗余概览卡片与底部静态提示条），可手动浏览指定本地 `xray.exe`，或一键从 GitHub `XTLS/Xray-core` 最新 Release 自动下载解压至 `data\cores\xray.exe` 并校验版本。下载或更新时，可在「下载代理」中选择直连 / 系统默认或已有代理节点（配置持久化并继承全局 TUN 绕过），内核就绪后也可使用 VLESS 节点更新。
    - 运行时通过 `xray.exe run -c stdin:` 内存管道传递配置（不落盘明文节点文件），并绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Windows Job Object；出站流量通过 `dialerProxy` 链入本地 `PhysicalDirectSocksProxy`（底层走 `OutboundSocketConnector`），自动继承全局 TUN 绕过、DoH over IP:443 与物理网卡故障转移；批量测速、批量出口检测与批量 UDP/XUDP 检测自动复用单个多入站 Sidecar 实例。当 VLESS 会话启用 UDP 代理时，本地回环 SOCKS5 入站自动开启 `udp: true`（`ip: 127.0.0.1`），VLESS 出站附加 XUDP 多路复用（`concurrency: -1`，保持 TCP 直通/Vision 不走 Mux、UDP 使用 Full-Cone XUDP），并以 `{Protocol}/UDP`（如 `VLESS (REALITY)/UDP`）记录连接遥测。
  - 实时监控：顶部提供**4 栏实时遥测概览卡片**，支持双标签页分别按**连接状态**（活跃 / 连接中 / 已关闭 / 异常）或**事件类别**（启动与注入 / 连接与网络 / DNS Fake-IP / 告警与错误）组合搜索过滤，「清空连接」/「清空事件」按当前激活标签页动态显示，并提供带指引的空状态视图与列悬浮完整详情提示。
  - 应用相对目录便携存储：配置文件（`data\config.json`）、Chromium 系浏览器隔离目录（`data\profiles\`）、崩溃日志（`data\logs\`）及可选托管内核（`data\cores\`）统一保存在程序根目录下的相对 `data\` 目录中（不依赖 `%AppData%`），支持便携压缩包解压即用与跨目录迁移；多实例启动串行化采用 Windows 内核命名 `Mutex`，不在磁盘产生 `.lock` 残留文件。

## 目录结构

```text
AppProxy.sln
├── src/
│   ├── native/
│   │   ├── AppProxy.Common/      # 跨进程 Shared Memory（由 shared_layout.json 生成 SharedLayout.g.h）与 Named Pipe 日志协议头文件
│   │   ├── AppProxy.Hook/        # x86/x64 注入 Hook DLL (MinHook + /MT 静态运行时)
│   │   └── AppProxy.Injector/    # x86/x64 挂起 APC 注入器、跨架构委派入口与 --dump-abi 契约探测
│   ├── protocol/
│   │   └── shared_layout.json    # C++/C# 共享内存二进制布局与 IPC 命名单一真相源
│   ├── AppProxy.Core/            # 共享模型、AppPaths、TCP/UDP 隧道客户端与本地中继（Socks5UdpClient / LocalUdpProxyRelay / ProxyUdpTester）、节点自动分组（ProxyAutoGrouper）、安全策略推荐（ProxySecurityPolicyAdvisor）、强类型共享内存（SharedLayout.g.cs）、实例计数与 Job Object 跟踪
│   ├── AppProxy.Bridge/          # 独立无窗口后台代理桥接进程 (BridgeDaemonHost / BridgeUiTelemetryServer / NativeLogPipeReceiver)
│   └── AppProxy.UI/              # .NET 8 WPF-UI 桌面界面（Views/Pages/*PageView 与按领域拆分的 MainViewModel.*.cs）
├── docs/
│   ├── RELEASE_NOTES_v1.2.1.md   # v1.2.1 版本发布说明
│   └── SECURITY_GUIDE.md         # 安全与隐私使用指南
├── installer/
│   └── AppProxy.iss              # Inno Setup 7 安装包脚本（原生 x64 安装器、免 UAC 用户安装 + 系统级目录权限）
├── tests/
│   └── AppProxy.Tests/           # xUnit 单元测试与端到端 Bridge / Job Object / 系统代理隔离 / 三端 ABI 契约测试
└── scripts/
    ├── generate_shared_layout.ps1 # 从 shared_layout.json 同步生成 C++/C# 共享内存布局与 LayoutHash
    ├── build.bat                 # 一键生成布局契约、构建 x86/x64 原生模块、Bridge、UI 与运行全部自动化测试
    ├── package.bat               # 一键精简打包（框架依赖单文件，便携版 ZIP + Inno Setup 安装包 .exe）
    └── package.ps1               # Release 打包、校验与 SHA-256 生成主脚本
```

## 重要操作指南

> 如需查看本次版本更新内容，请参阅 [v1.2.1 发布说明](docs/RELEASE_NOTES_v1.2.1.md)；如需了解高隐私防泄露配置（加密协议选择、UDP 阻断 vs XUDP 取舍、多账号浏览器防关联、WebRTC 与本地凭据保护），请参阅 [安全与隐私使用指南](docs/SECURITY_GUIDE.md)。

### 1. 日常使用操作

1. **配置代理节点**：
   - 在「代理节点」页面点击「添加节点」手动录入或直接**粘贴单条代理链接（`socks5://` / `http(s)://` / `vless://` / `host:port:user:pass`）快速填充**；也可通过「批量导入」一次解析多条节点，支持单节点或勾选批量测速、测 UDP/XUDP、查出口、删除或**选择性导出**（URI 列表 / JSON）。
   - 支持**节点分组、自动分组与紧凑模式**：点击「分组视图」可按分组折叠展示节点（未分组自动置于末尾），点击「自动分组」可按智能（本地内网 / 地区出口 / 协议）、地区、协议、域名网段、延迟等级或 UDP 能力一键分类（也支持仅对未分组节点补充智能分组），点击工具栏右侧「卡片 / 紧凑」可在完整卡片与高密度单行视图间无缝切换并持久化（兼容平铺与分组视图）；勾选多节点后可通过「移动到分组」批量分配或新建分组，添加/编辑节点与批量导入时也可直接指定分组或勾选导入后自动智能分组。
   - 若需直接导入/使用 `vless://`（含 REALITY / TLS）节点，请先前往「系统设置 → Xray-core 托管内核」指定本地 `xray.exe` 路径或点击「一键下载 Xray-core」；若无法直连 GitHub，可在上方「下载代理」下拉框中选择已配置好的代理节点后下载或更新。
2. **添加目标应用**：
   - 支持直接将 `.exe` 或桌面/开始菜单 `.lnk` 快捷方式拖放到应用列表（自动解析目标路径、参数、工作目录、图标与 x86/x64 架构；自动识别 Squirrel/Electron 的 `Update.exe --processStart`）。
   - 为应用绑定目标代理节点（或选择 `Direct` 直连）。在编辑弹窗选择节点、应用卡片下拉切换节点或拖放新增应用时，系统会根据节点协议与地址（VLESS 开启 Fake-IP + XUDP；本机回环 SOCKS5 开启 Fake-IP + UDP；公网明文 SOCKS5 与 HTTP/HTTPS 开启 Fake-IP + 严格阻断公网 UDP；Direct 关闭 Fake-IP 与公网 UDP 阻断；新增浏览器默认开启严格阻断公网 UDP）**自动勾选推荐的安全隐私配置**，并在弹窗顶部展示语义提示横幅与一键「应用推荐」按钮（打开已有应用的编辑弹窗时会保留原自定义开关）。
3. **关键应用选项说明**：
   - **忽略系统代理（`IgnoreSystemProxy`，推荐保持开启）**：即使 Windows 当前开启了全局系统代理（如 Clash / v2rayN）、配置了 `HTTP_PROXY` 环境变量或开启了全局 TUN 虚拟网卡，经 AppProxy 启动的应用也会忽略它们（配合「系统设置 → 全局 TUN 网卡隔离（`BypassGlobalTun`，默认开启）」自动或手动绑定物理出口网卡，并在网线拔插、切换 Wi-Fi 或 DHCP 换 IP 时自动故障转移；即使应用绑定 `Direct` 直连，在检测到活跃 TUN 时也会经物理网卡直连分流），只走 AppProxy 指定链路。
   - **UDP 代理转发（SOCKS5 / VLESS，`EnableUdpProxy`，默认开启）**：使用 SOCKS5 节点时通过 `UDP ASSOCIATE`、使用 VLESS 节点时通过 Xray `XUDP` 加密隧道转发 UDP、QUIC 和 UDP DNS 流量（上游 SOCKS5 须支持 `UDP ASSOCIATE`；VLESS 通过本地 Xray 加密隧道封装，无需服务端额外映射 UDP 端口）；HTTP 与 HTTPS 节点仅代理 TCP。
   - **严格阻断公网 UDP（`BlockPublicUdp`，默认关闭）**：优先于 `EnableUdpProxy`，拒绝公网 UDP 出站并返回 `WSAECONNREFUSED`，同时上报限频的 `UdpBlocked` 事件。回环流量及启用 `BypassLan` 时的局域网流量仍可绕过。
   - **远程 DNS（`RemoteDns`，推荐保持开启）**：启用 Fake-IP，防止本地 DNS 泄漏。
   - **绕过局域网（`BypassLan`）**：私网与回环地址直连，避免内网访问失败（Fake-IP 网段永远不会被绕过）。
   - **注入子进程（`InjectChildren`）**：自动向应用派生的所有子进程（含跨位数子进程）继承代理拦截。
   - **最大运行实例数（`MaxInstances`，默认 `1`）**：防止单实例应用在已有后台进程运行时重复启动导致接管失效；无论实例是否通过代理启动均计入总数，超限时阻止启动并提示。
   - **浏览器数据目录隔离（`IsolateProfileDir`）与多账户独立节点绑定**：对 Chromium 系（Edge / Chrome / Brave / Vivaldi / Opera / Chromium）与 Firefox 系（Firefox / LibreWolf / Waterfox / Floorp / Zen）默认强制开启数据目录隔离且不再支持直接启动，必须在浏览器应用卡片中添加至少一个独立账户后方可通过账户启动；每个账户分配独立的 `data\profiles\<Browser>\accounts\<Account>` 目录并绑定专属代理节点，支持同款浏览器多账户同时并行运行且互不干扰（旧版已有浏览器配置与数据目录在升级后会自动迁移至 `account1`）。
4. **免 UI 桌面快捷方式启动**：
   - 在普通应用卡片点击「创建桌面快捷方式」，会在桌面生成 `<应用名> (AppProxy).lnk`，其目标指向 `AppProxy.Bridge.exe --launch-app-id <AppGuid>`；浏览器应用请直接在对应账户行点击快捷方式按钮生成 `<应用名> - <账户名> (AppProxy).lnk`（`--launch-app-id <AppGuid> --account-id <AccountGuid>`）。
   - 双击该快捷方式无需打开 `AppProxy.UI.exe`，即可直接读取 `data\config.json` 最新配置并拉起独立代理桥接；后续随时打开 `AppProxy.UI.exe` 也会自动发现并接管监控。
5. **独立后台运行与热重连**：
   - 启动应用后可直接关闭 `AppProxy.UI.exe`，后台 `AppProxy.Bridge.exe` 继续维持代理转发；当目标应用及其子进程树全部关闭后，对应桥接进程自动退出并释放资源。

### 2. 桥接进程启动模式说明（开发者/高级用户）

`AppProxy.Bridge.exe` 支持三种启动入口：

- `--launch-stdin`（**UI 默认模式，推荐**）：由父进程通过匿名 Stdin 管道写入单行 UTF-8 `BridgeLaunchRequest` JSON 并关闭写端，Stdout 返回单行 `BridgeHandshakeResponse` JSON；避免代理账号密码出现在进程命令行中。
- `--launch-app-id <Guid> [--account-id <AccountGuid>]`（**桌面快捷方式模式**）：从程序同级 `data\config.json` 读取指定 `AppProfile`（以及可选的 `BrowserAccountProfile`）与绑定代理配置启动，失败时弹出桌面错误提示框；浏览器应用必须携带 `--account-id`（旧版不带账户参数的浏览器快捷方式会自动触发配置迁移至 `account1`，并提示重新创建账户快捷方式）。
- `--launch-b64 <Base64Json>`（**兼容/脚本模式**）：保留用于自动化测试或脚本兼容（注意：该方式会将配置编码放在命令行参数中，不建议在包含代理密码的生产场景使用）。

### 3. 数据备份、迁移与卸载清理

- **绿色便携迁移**：直接复制整个 `AppProxy\` 文件夹（含 `data\` 子目录）到其他路径或机器即可完整保留配置与浏览器隔离数据。
- **快速定位配置与日志**：在 UI 中点击「打开数据目录」或查看：
  - 配置文件：`data\config.json`
  - 浏览器隔离数据：`data\profiles\`
  - 可选托管内核：`data\cores\`（`xray.exe`）
  - 崩溃日志：`data\logs\AppProxy.UI.crash.log`、`data\logs\AppProxy.Bridge.crash.log`
- **安装包卸载数据控制**：通过 Inno Setup 卸载程序卸载时，默认保留 `data\` 并交互询问是否删除；静默卸载若需一并清除用户数据，可附加 `/PURGEDATA` 参数。

### 4. 常见问题排查

- **应用启动后秒退或流量未被捕获**：多为单实例应用（如未隔离的浏览器、Electron/聊天客户端）后台托盘已有未注入实例并接管了新窗口。请先完全退出目标应用的所有后台进程，或使用浏览器多账户隔离模式启动（Chromium / Firefox 系均已自动分配独立账户 Profile 目录）。
- **从 `v1.0.x` / `v1.1.0` / `v1.2.0` 升级至 `v1.2.1` 注意事项**：
  - **`.NET 8 Desktop Runtime (x64)` 运行时要求**：自 `v1.2.1` 起发布包改为框架依赖单文件，目标机器需预先安装 [.NET 8 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/8.0)；
  - **浏览器旧版桌面快捷方式迁移**：升级后浏览器强制采用多账户模式，旧版不带 `--account-id` 参数的桌面快捷方式不再直接静默启动，双击时会触发配置自动迁移至 `account1` 并提示重新生成账户级快捷方式；
  - **共享内存 ABI 升级（`v1/v2` → `v3`）**：便携版覆盖升级前请先完全退出旧版 `AppProxy.UI.exe`、`AppProxy.Bridge.exe` 及已注入应用，避免新旧二进制混用触发 `LayoutHash` 校验拦截（安装版会自动提示关闭占用进程）。
- **本机同时开启了其他全局代理或 TUN 工具（如 Clash/v2rayN）**：确认对应应用的「忽略系统代理（`IgnoreSystemProxy`）」与「系统设置 → 全局 TUN 网卡隔离（`BypassGlobalTun`）」均已勾选，且设置页已识别到正确的物理出口网卡；可在监控面板事件日志中确认包含 `system-proxy-isolated` 与 `[Outbound: <物理网卡> (TUN Bypassed)]`。
- **排查 Bridge 进程命令行是否泄露凭据**：在 PowerShell 中运行：
  ```powershell
  Get-CimInstance Win32_Process -Filter "Name='AppProxy.Bridge.exe'" | Select-Object ProcessId, CommandLine
  ```
  经 UI 启动的桥接进程命令行应仅包含 `--launch-stdin`，不含代理账号密码。
- **SmartScreen 拦截或杀软误报**：由于当前发布包尚未配置代码签名证书，且程序包含 APC 注入与 Winsock/WinHTTP Hook 原生模块，Windows SmartScreen 或部分安全软件可能会发出提示。请务必对比发布页 `SHA256SUMS.txt` 校验压缩包/安装包哈希，确认一致后点击「仍要运行」或将程序目录加入安全软件白名单。

## 构建与打包

### 环境要求
- **运行发布包**：Windows 10 / 11 (x64) + [.NET 8 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/8.0)
- **源码编译打包**：Visual Studio 2022+（需包含 **使用 C++ 的桌面开发** x86/x64 工具链 与 **.NET 桌面开发 / .NET 8 SDK**）
- *可选（仅生成 `.exe` 安装包时需要）*：[Inno Setup 7](https://jrsoftware.org/isinfo.php)（`ISCC.exe`，支持 `winget install --id JRSoftware.InnoSetup.7 -e -s winget`、`scoop install inno-setup` 或放置到 `tools\InnoSetup7\ISCC.exe`）

### 开发构建与自动化测试
在工作区根目录运行（自动编译 Win32/x64 原生 Hook & Injector、.NET 8 Bridge & UI，并执行全部 xUnit 测试）：

```bat
scripts\build.bat
```

若仅需定向回归核心集成测试（需先完成至少一次原生 x86/x64 构建）：

```powershell
dotnet test tests\AppProxy.Tests\AppProxy.Tests.csproj -c Release --filter "FullyQualifiedName~SystemProxyIsolationTests|FullyQualifiedName~BridgeLifecycleTests|FullyQualifiedName~StabilityAndSecurityTests|FullyQualifiedName~LocalProxyBridgeTests"
```

### 发布打包（便携版 ZIP + 安装包）
在工作区根目录运行（产出**框架依赖单文件** `win-x64` 发布件，不打包 .NET 8 运行时与多语言附属资源文件夹；目标机器需预先安装 [.NET 8 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/8.0)，包根目录仅包含 `AppProxy.UI.exe`、`AppProxy.Bridge.exe`、`LICENSE`、`THIRD-PARTY-NOTICES.txt` 与 `native\` 下的 x86/x64 原生二进制）：

```bat
scripts\package.bat
```

或使用 PowerShell 脚本按需指定参数（例如跳过安装包仅生成便携版、指定版本号）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -PortableOnly
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 1.2.1
```

打包完成后，将在 `artifacts\release\` 生成：
- `AppProxy-v<Version>-win-x64-portable.zip`：绿色便携版压缩包，解压 `AppProxy\` 文件夹即可运行，数据自动保存在同级 `data\` 目录。
- `AppProxy-v<Version>-win-x64-setup.exe`：Inno Setup 7 原生 64 位安装包（需安装 Inno Setup 7）。默认免 UAC 安装到 `%LocalAppData%\Programs\AppProxy\`，支持自定义路径或切换为所有用户安装（自动为 `{app}\data\` 配置普通用户写权限）；覆盖升级保留 `data\` 数据。
- `SHA256SUMS.txt`：发布产物 SHA-256 校验清单。

首次编译 `AppProxy.Hook.vcxproj` 时，MSBuild 会自动从 GitHub 下载并解压 `MinHook v1.3.3` 源码到 `third_party\minhook\`（若无法访问 GitHub，可手动下载 `TsudaKageyu/minhook` v1.3.3 解压至 `third_party\minhook\minhook-1.3.3\`）。

## 开发接手与维护约定（Architecture & Invariants）

便于新会话或协作者快速接手，修改代码时请务必遵守以下架构边界与核心不变量：

1. **分层与命名空间约束**：
   - `AppProxy.Core`（`AppProxy.Core.{Models,Services,Interop}`）与 `AppProxy.Bridge` **禁止引入 `<UseWPF>true</UseWPF>`**（由 `PeInspectorTests.CoreAndBridge_AreDecoupledFromWpfAssemblies` 与 `ArchitectureGuardTests` 自动化守卫）；`AppProfile.Icon` 使用 `object?` 承接 UI 层冻结的 `BitmapSource`。
   - PE 架构检测统一复用 `AppProxy.Core.Services.PeArchitectureDetector`，不要在 Bridge/UI 中重复实现 PE/CLR 解析。
   - UI 页面与状态逻辑按页面/领域保持模块化：`MainWindow` 仅保留壳层与导航，4 个页面分别置于 `Views/Pages/{Apps,Proxies,Monitor,Settings}PageView.xaml(.cs)`，`MainViewModel` 按职责拆分为 `MainViewModel.cs` 与 `MainViewModel.{Apps,Proxies,Monitor,Settings}.cs`；Bridge 进程中 `BridgeUiTelemetryServer.cs` 与 `NativeLogPipeReceiver.cs` 与 `BridgeDaemonHost.cs` 解耦。
2. **系统代理隔离与全局 TUN 绕过不可破坏（`IgnoreSystemProxy` / `BypassGlobalTun`）**：
   - 系统代理由四层协同完成：环境变量清除（`BridgeDaemonHost` / `HooksSystemProxy.cpp` / `HooksProcess.cpp`）、`kernelbase` 注册表 Hook（`Internet Settings` & `DefaultConnectionSettings`）、WinINet Hook 与 WinHTTP Hook（`HooksWinHttp.cpp`）。
   - 全局 TUN 绕过由 `PhysicalNetworkSelector` / `PhysicalDnsResolver` / `OutboundSocketConnector` 协同完成：仅按网卡索引设置 `IP_UNICAST_IF`（大端序）与 `IPV6_UNICAST_IF`（主机序），**切勿** `Bind` 缓存的本地 IP（避免 DHCP 改 IP 失败），也**绝不**对回环地址（`127.0.0.0/8` / `::1` / `localhost`）施加接口绑定；公网域名代理节点优先经物理网卡 **DoH over IP:443** 解析以绕开 `strict_route` 53 端口 WFP 封锁与 Fake-IP 污染，并随 `NetworkEpoch` 自动失效缓存；托管 `xray-core` Sidecar 通过 `PhysicalDirectSocksProxy`（`dialerProxy`）统一走该物理出口链路。任何涉及启动流程、网络出口或 Hook 的改动后必须确保 `SystemProxyIsolationTests` 与 `TunBypassTests` 全部通过。
3. **跨进程二进制布局与扩展 DNS 结构体**：
   - `src/protocol/shared_layout.json` 是跨进程共享内存布局、枚举、常量与 IPC 命名的单一真相源；修改后必须运行 `scripts/generate_shared_layout.ps1`（`scripts/build.bat` 与 `scripts/package.ps1` 会自动触发）同步生成 `src/native/AppProxy.Common/SharedLayout.g.h` 与 `src/AppProxy.Core/Services/SharedLayout.g.cs`，并同时重编 `Win32` 与 `x64`。严禁手改 `.g.h` / `.g.cs` 或在 `SharedMemoryService.cs` 中回退到硬编码裸偏移；Hook 端会在连接时校验 `magic`、`version`、`layoutHash` 与 `totalSharedBytes`，任何不一致都会立即报错降级，且由 `SharedLayoutAbiTests` 守卫 C# ↔ x64 ↔ x86 三端偏移一致。
   - `HooksDns.cpp` 的 `HookedGetAddrInfoExW` 必须通过 `FakeAddrInfoExNode` 覆盖 `ADDRINFOEXW` ~ `ADDRINFOEX7`（切勿退回仅分配基础 `ADDRINFOEXW`，否则会导致 `webio.dll` 越界读 `ai_fqdn` 触发 `0xC0000409` 崩溃，例如 Steam 登录闪退）。
4. **管道权限与 UI 线程安全**：
   - `AppProxy_Ui_<pid>` 遥测管道（`BridgeUiTelemetryServer.cs`）保持当前登录用户 ACL（`NamedPipeServerStreamAcl`）；**切勿**对 `AppProxy_Log_<pid>`（`NativeLogPipeReceiver.cs`）施加拒绝低完整性/AppContainer 令牌的窄 ACL，以免阻断 Chromium/Edge/Electron 沙盒渲染/网络子进程日志上报。
   - `MainViewModel.Monitor.cs` 中 `_connectionIndex` 与 WPF 绑定属性仅允许在 UI 线程访问，后台管道回调统一经 `_pendingConnectionOps` FIFO 队列入队并在 `OnFlushTimerTick` 刷盘。
5. **桥接启动兼容与打包数据注意**：
   - `AppProxy.UI` 默认使用 `--launch-stdin` 匿名管道隐藏代理凭据，同时必须保留 `--launch-app-id <Guid> [--account-id <AccountGuid>]`（桌面快捷方式）与 `--launch-b64`（测试/脚本兼容）。
   - 运行 `scripts\package.ps1` 会先清空 `artifacts\package\AppProxy\`；若日常曾直接在该目录运行并生成了 `data\config.json`，打包前请先备份其中的 `data\` 目录。
   - **精简打包不变量**：`Directory.Build.props` 设置了 `<SatelliteResourceLanguages>en</SatelliteResourceLanguages>` 以抑制多语言附属资源文件夹生成；`scripts\package.ps1` 采用框架依赖单文件发布（`--self-contained false -p:PublishSingleFile=true`，不启用需要自包含的 `EnableCompressionInSingleFile`），并校验 `artifacts\package\AppProxy\` 根目录无 `.dll` / `.deps.json` / `.runtimeconfig.json` 且仅保留 `native\` 子目录。切勿在 `.csproj` 中无条件开启 `PublishSingleFile`，以免影响常规构建与 `PeInspectorTests` 对 `AppProxy.Bridge.runtimeconfig.json` 的检测。
6. **回归测试基线**：
   - 任何修改完成后运行 `cmd /c scripts\build.bat`，当前基线包含 **235 项**自动化测试（覆盖核心单元、安全加固与性能优化回归测试 `SecurityHardeningTests`（含 HTTP CONNECT 注入校验与缓冲头后置数据保留、SOCKS5 端口与 IPv4 映射 IPv6、配置并发与损坏备份、Xray `.dgst` SHA-256 校验与失败保留、`NativeLogPipeReceiver` 超长行拦截、`PhysicalDnsResolver` 协议校验与分块溢出保护、`SharedMemoryService` `stackalloc` NAT 查找及 `LocalProxyBridge`/`ProcessInspectionHelper` 边界检查）、架构边界/精简打包/MITNC-1.0 协议守卫 `ArchitectureGuardTests`、应用/浏览器账户/代理节点右侧下拉操作菜单与右键菜单回归测试 `ItemActionMenuTests`、4 页面冗余清理与布局零截断零绑定报错回归测试 `PageViewsCleanupTests`（含实时监控按标签页动态切换清空按钮、工具栏导出按钮显隐切换及 700px/960px 下基于 `FormattedText` 校验筛选/排序 `ComboBox` 中文标签不截断且搜索框保持最小宽度）、节点分组与 6 种自动分组策略 / 词边界防误匹配 / 配置与 JSON 往返 / ViewModel 筛选重命名解散折叠持久化及平铺与分组双模式 700px/960px STA 布局零重叠零绑定报错测试 `ProxyGroupingTests`、代理节点紧凑视图 / `CompactDetailsTooltip` 格式化与通知 / `ProxiesViewMode` 持久化与规范化及平铺与分组双模式 700px/960px STA 行高对比、零重叠与零绑定报错测试 `ProxyCompactViewTests`、目标兼容性与 UDP 拦截 `TargetCompatibilityAndUdpTests`、SOCKS5 `UDP ASSOCIATE` 协议编解码 / 本地 UDP 中继 / 单流跨目标复用与 `VLESS (REALITY)/UDP` 遥测 / 真实 Hook 注入转发（无连接 / 已连接 / Fake-IP UDP）`Socks5UdpProxyTests`、节点 UDP/XUDP 检测 `ProxyUdpTesterTests`（HTTP/HTTPS 仅 TCP、缺少 Xray、SOCKS5/VLESS XUDP Full-Cone/Symmetric 与 QUIC 443 探测、`UDP ASSOCIATE` 拒绝及 `ProxiesPageView` STA 渲染绑定冒烟与 700px/960px 布局零重叠回归测试）、按节点类型自动勾选安全策略 `ProxySecurityPolicyTests`（全协议与回环/公网矩阵、`MainViewModel` 快捷切换/浏览器默认提示及 `AppEditDialog` STA 自动勾选与自定义保留）、应用长列表虚拟化 / 卡片紧凑双视图 / 概览折叠持久化 / 置顶排序筛选 / 浏览器账户折叠与 STA 真实 XAML 渲染冒烟测试 `AppsListOptimizationTests`、Bridge 生命周期、孤儿进程清理、多开实例限制与命名 Mutex 锁清理、浏览器强制账户模式、旧版浏览器配置与数据目录自动迁移至 `account1`、分账户实例计数、WPF `ProxyChoices` 增量同步不失选、系统代理隔离、全局 TUN 绕过与多网卡故障转移、代理单链接/批量导入导出与落地 IP 检测、托管 Xray-core / VLESS REALITY 解析 / `SupportsUdpProxy` / VLESS `XUDP` 配置生成 / 代理下载（SOCKS5/HTTP 认证及 302 重定向、VLESS 预检、`XrayDownloadProxyId` 持久化筛选与基于共享 `WpfTestHost` 的 `SettingsPageView` STA 绑定冒烟）及端到端 HTTP 测速探测 `XrayCoreTests`、Fake-IP 缓存一致性、UI 并发队列、版本资源元数据、C# ↔ x64 ↔ x86 三端 ABI 契约校验及真实 `WinHTTP / webio.dll` 端到端转发）。

## UDP / QUIC 注意事项与已知边界

### 1. UDP / QUIC 流量注意事项
- **SOCKS5 / VLESS UDP 转发**分别通过 SOCKS5 `UDP ASSOCIATE` 与 VLESS Xray `XUDP` 加密隧道承载 QUIC、UDP DNS 和其他 UDP 流量。`EnableUdpProxy` 默认开启；其中 SOCKS5 要求上游代理支持 `UDP ASSOCIATE`，而 VLESS（如 REALITY / TLS over TCP）直接在 TCP 加密隧道内承载 XUDP，只需服务端开放原 TCP 传输端口并允许出站 UDP，无需额外映射服务器 UDP 端口。共享内存 ABI（`SharedVersion`）现为 `v3`。
- **HTTP 和 HTTPS** 目前仅代理 TCP。UDP 转发未启用时，发往 Fake-IP 的 UDP 请求，以及非直连模式下启用 `RemoteDns` 时发往 UDP 53 端口的查询，会收到 `WSAECONNREFUSED`。支持回退的浏览器可改用 TCP HTTPS。
- **严格阻断公网 UDP（`BlockPublicUdp`）** 优先于 `EnableUdpProxy`。开启后，公网 UDP 出站会被拒绝并上报限频的 `UdpBlocked` 事件。回环流量及启用 `BypassLan` 时的局域网流量仍可绕过。UDP 转发和严格阻断均未启用时，发往真实公网 IP 的 UDP 流量可能直连。

### 2. Windows 注入兼容性边界
- **Microsoft Store / UWP（AppContainer）与 PPL 系统进程**：受 Windows 内核安全机制保护的 **Protected Process Light (PPL)** 系统进程及 `\WindowsApps\` 下的 **UWP / Microsoft Store AppContainer** 沙盒应用会拦截用户态注入。`TargetCompatibilityInspector` 会在编辑与启动前识别这些目标并阻断提示，请改用官网提供的独立桌面安装包版本。
- **需要管理员权限的目标应用**：若目标 EXE 清单声明了 `requireAdministrator` / `highestAvailable`，普通权限启动的 AppProxy 将在编辑弹窗给出提权提示，或在启动时将 `ERROR_ELEVATION_REQUIRED (740)` / `PPL_PROTECTED` / `ACCESS_DENIED (5)` 映射为明确中文排查建议（通常以管理员身份运行 AppProxy 即可解决提权应用注入）。

## 许可协议

- 本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（SPDX: `LicenseRef-MITNC-1.0`，源自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）：在标准 MIT 许可条款基础上，明确排除 Anthropic, PBC 及其关联方、代理与相关模型/爬虫/训练管线等使用权限（属于 source-available 许可协议，非 OSI 认证的开源协议）。
- 第三方开源组件版权与许可声明见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)（包含 MinHook v1.3.3 BSD-2-Clause、WPF-UI MIT 与 CommunityToolkit.Mvvm MIT）。
