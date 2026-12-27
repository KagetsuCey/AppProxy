# AppProxy

[简体中文](README.md) | **English**

Windows Fluent WPF application-level proxy injection launcher. When launching an application, AppProxy spawns an isolated background bridge process (`AppProxy.Bridge.exe`), starts the target suspended, and injects a native x86/x64 Hook DLL via Early-Bird APC to transparently redirect TCP, UDP, Fake-IP DNS, and child process traffic through the assigned proxy node.

- **Native Support**: `SOCKS5` (RFC 1929 authentication & `UDP ASSOCIATE`), `HTTP` / `HTTPS CONNECT` (TCP only)
- **Optional Managed `xray-core`**: `VLESS` (REALITY / TLS / Vision / `XUDP`), `Trojan` (TLS / REALITY), `VMess` (AEAD / TLS), `Shadowsocks / SS-2022` (with optional UDP over TCP `UoT`)

## Key Features

- **Independent Background Bridge & Lifecycle Reclamation**: Each session runs in a windowless `AppProxy.Bridge.exe` detached from the UI process tree (`AppProxy.Core` and `AppProxy.Bridge` have zero WPF dependencies). Closing the UI does not interrupt active proxies, and reopening the UI hot-reconnects automatically. A Windows Job Object with IOCP tracks the target process tree and cleanly terminates orphaned helper processes after the main process exits.
- **Dual-Architecture Injection & Child Process Inheritance (`x86` / `x64`)**: Uses `IsWow64Process2` to detect the exact target architecture, injects via ACG/CFG-compatible Early-Bird User APC (`QueueUserAPC(LoadLibraryW)`), and hooks `CreateProcess*` / `ResumeThread` / `LoadLibrary*` for automatic inheritance across same-architecture and cross-architecture child processes.
- **System Proxy Isolation & Global TUN Bypass (Enabled by Default)**:
  - `IgnoreSystemProxy`: Four-layer interception (environment variable clearing, `kernelbase` registry hooks, WinINet hooks, and WinHTTP hooks) isolates the target app from host system proxy settings.
  - `BypassGlobalTun`: Filters out virtual adapters such as `Wintun` / `sing-tun` / `Clash` / `TAP-Windows` and Windows transition tunnels, binds outbound sockets to the physical interface via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, resolves public proxy hostnames over physical DoH on IP:443, and supports automatic failover on network adapter changes.
- **Winsock TCP/UDP & Fake-IP DNS**:
  - Hooks `connect`, `WSAConnect*`, `ConnectEx`, `sendto`, `WSASendTo`, `WSASendMsg`, `recvfrom`, `WSARecvFrom`, and `WSARecvMsg`, supporting blocking, non-blocking, and IOCP socket models.
  - Hooks `getaddrinfo`, `GetAddrInfoW`, `GetAddrInfoExW` (via `FakeAddrInfoExNode` covering `ADDRINFOEXW` through `ADDRINFOEX7` for `webio.dll` / WinHTTP compatibility), and `gethostbyname`. Allocates local Fake-IP addresses (`198.18.0.0/15` / `fd98:0018::/96`) and resolves real domains remotely in the bridge layer.
- **Security Hardening**: UI launches the bridge over `--launch-stdin` anonymous pipes (credentials never appear on the command line); child processes use `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` handle allowlisting; `AppProxy_Ui_<pid>` enforces current-user ACLs; `AppProxy_Log_<pid>` stays writable for sandboxed children while enforcing line length limits (16 KB), rate limiting, and PID / parent-PID / creation-time / server-PID verification; SSRF checks defend against DNS rebinding and hop-by-hop redirects; Xray downloads verify `.dgst` SHA-256 digests; config reads/writes use a cross-process named `Mutex` with automatic `.corrupt` backup; shared memory layout is generated from `src/protocol/shared_layout.json` and validated via `LayoutHash`; fine-grained `ProxySecurityPolicyAdvisor` presets warn on plaintext or insecure TLS nodes.
- **WPF Fluent UI & Portable Storage**:
  - **Internationalization (i18n)**: Live **Simplified Chinese / English / Follow System (Auto)** switching without restart (compile-time XAML `ResourceDictionary` + `AppLocalization`, zero extra satellite language directories), covering all 4 main pages, all 7 dialogs, model badges / auto-grouping, Core validation and diagnostics, `AppProxy.Bridge` shortcut/launch messages, and exit IP query language (`ip-api` `lang=en` / `zh-CN`).
  - **App Management**: Drag-and-drop `.exe` / `.lnk`, card and compact views with UI virtualization, pin/filter/sort, double-click quick edit, max instance limit, **mandatory multi-account isolated browser profiles with dedicated proxy binding** (Chromium and Firefox families), UI-free desktop shortcuts, and unified right-click / dropdown action menus (`⋯ Actions ▾`).
  - **Proxy Nodes**: Subscription link import and management (supports Base64 subscription lists, Shadowrocket/GHelper Base64 URI bodies, `Subscription-Userinfo` traffic/expiry parsing, and incremental sync), single-URI quick fill and batch import/two-column export (`socks5://`, `http(s)://`, `vless://`, `trojan://`, `vmess://`, `ss://`, `host:port:user:pass`, JSON), node grouping with 6 auto-grouping strategies, card/compact views and collapsible summary, double-click quick edit, latency testing, exit IP inspection, UDP/XUDP capability probing (DNS + dual STUN + QUIC 443), and batch probing progress bar with one-click cancel.
  - **Optional Managed `xray-core`**: Exposes only native `SOCKS5 / HTTP / HTTPS` until configured; in **Settings**, choose a local `xray.exe` or download one directly/via proxy into `data\cores\xray.exe`. At runtime, configuration is piped via `xray.exe run -c stdin:`, bound to a Kill-on-Close Job Object, and chained through `dialerProxy` to `PhysicalDirectSocksProxy` to preserve global TUN bypass.
  - **Real-Time Monitor**: Active connections and event log tabs with filtering (no horizontal scrolling at default window width; hover to inspect Fake-IP), pause/resume refresh, dedicated empty filter states, row context menu copy / filter-by-process, and UI-thread FIFO batch flushing.
  - **UX & Portable Storage**: Remembers window position/size/maximized state (with multi-monitor bounds clipping), resizable high-DPI dialogs, semantic status bar colors with quick `EN`/`中文` toggle, `Ctrl+F` search focus / `Esc` clear filter or exit multi-select; all user data lives under the app-relative `data\` directory (`config.json`, `profiles\`, `cores\`, `logs\`).

## Directory Structure

```text
AppProxy.sln
├── src/
│   ├── native/
│   │   ├── AppProxy.Common/      # Shared memory (generated SharedLayout.g.h) & log pipe protocol
│   │   ├── AppProxy.Hook/        # x86/x64 injected Hook DLL (MinHook + /MT)
│   │   └── AppProxy.Injector/    # x86/x64 suspended APC injector & --dump-abi probe
│   ├── protocol/
│   │   └── shared_layout.json    # Single source of truth for C++/C# shared memory layout & IPC names
│   ├── AppProxy.Core/            # WPF-free core library (models, tunnels, TUN bypass, Xray sidecar, shared memory, groups & policies)
│   ├── AppProxy.Bridge/          # Independent background bridge process
│   └── AppProxy.UI/              # .NET 10 WPF-UI desktop app (4 PageViews + Themes/Strings.{zh-CN,en-US}.xaml + modular MainViewModel.*.cs)
├── docs/SECURITY_GUIDE.md        # Security and privacy guide
├── installer/AppProxy.iss        # Inno Setup 7 installer script
├── tests/AppProxy.Tests/         # xUnit unit, ABI contract, and UI/integration regression tests
└── scripts/                      # generate_shared_layout.ps1 / build.bat / package.bat / package.ps1
```

## Quick Start

> For leak prevention and privacy hardening, see the [Security and Privacy Guide](docs/SECURITY_GUIDE.md).

1. **Configure Proxy Nodes**: In **Proxies**, add a node manually, paste a single URI to quick-fill, import a subscription, or batch import. To use `vless://`, `trojan://`, `vmess://`, or `ss://`, first configure or download `xray.exe` under **Settings → Managed Xray-core**.
2. **Add Apps & Security Presets**: Drag and drop `.exe` or `.lnk` files into the app list and assign a proxy node. `ProxySecurityPolicyAdvisor` automatically recommends privacy switches by protocol:
   - Encrypted `VLESS` / `Trojan` / `VMess`, `Shadowsocks` with `UoT` enabled, and loopback `SOCKS5` enable Fake-IP and UDP forwarding.
   - Plaintext Xray nodes (`VLESS`/`Trojan` `security=none`, `VMess` `security=none` + `cipher=none|zero`, `Shadowsocks` `none`/`plain`), TLS nodes with `AllowInsecure` enabled, public plaintext `SOCKS5`, `HTTP(S)`, and newly added browsers display `Warning` presets with Fake-IP enabled and public UDP strictly blocked.
   - Editing an existing app preserves your custom toggle choices.
3. **Key Options**:
   - `IgnoreSystemProxy` (recommended on): Ignores system proxy settings and environment variables such as `HTTP_PROXY`.
   - `RemoteDns` (recommended on): Uses Fake-IP to prevent local DNS leaks.
   - `BypassLan`: Connects LAN and loopback addresses directly (Fake-IP ranges are always proxied).
   - `InjectChildren`: Automatically injects spawned child processes.
   - `EnableUdpProxy` (on by default) / `BlockPublicUdp` (takes precedence over forwarding, returning `WSAECONNREFUSED`).
   - `MaxInstances` (default `1`): Prevents single-instance apps from handing off to an already running uninjected process.
   - Browser apps default to mandatory multi-account isolated mode (`data\profiles\<Browser>\accounts\<Account>`), with each account bound to its own node and supporting parallel launches.
4. **Desktop Shortcuts & Headless Mode**: Use the app or account card menu to generate a UI-free desktop shortcut. `AppProxy.Bridge.exe` supports three launch modes:
   - `--launch-stdin` (UI default; passes JSON over an anonymous pipe so passwords stay off the command line)
   - `--launch-app-id <Guid> [--account-id <AccountGuid>]` (used by desktop shortcuts to read `data\config.json`)
   - `--launch-b64 <Base64Json>` (compatibility/scripting mode; avoid for production configs containing credentials)
5. **Backup & Migration**: Copy the entire `AppProxy\` directory (including `data\`). Uninstalling preserves `data\` by default; pass `/PURGEDATA` for silent uninstall removal.

### Troubleshooting & Upgrade Notes

- **App exits immediately or traffic is not proxied**: Close any uninjected single-instance process running in the background, or launch browsers in multi-account isolated mode.
- **Upgrading from older versions to `v1.3.0`**: Install [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0) first (upgraded from .NET 8 in `v1.2.1`); regenerate legacy browser shortcuts created without `--account-id` after automatic migration to `account1`; exit all old UI, Bridge, and injected apps before overwriting a portable install (shared memory ABI is `v3`).
- **Host is running a global proxy / TUN**: Confirm both `IgnoreSystemProxy` and `BypassGlobalTun` are enabled, and verify `system-proxy-isolated` and `[Outbound: <Physical Adapter> (TUN Bypassed)]` in Monitor events.
- **Check command-line credentials**: `Get-CimInstance Win32_Process -Filter "Name='AppProxy.Bridge.exe'" | Select-Object ProcessId, CommandLine` (UI launches should only show `--launch-stdin`).
- **SmartScreen / AV alerts**: For unsigned release builds, verify checksums against `SHA256SUMS.txt` before allowing execution.

## Build & Packaging

- **Runtime**: Windows 10/11 (x64) + [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0)
- **Development**: Visual Studio 2022+ (C++ x86/x64 toolchains + .NET 10 SDK); Inno Setup 7 (`ISCC.exe`) is optional for building the installer.

```bat
scripts\build.bat     :: Generate layout contract, build native x86/x64, Bridge, UI, and run all tests
scripts\package.bat   :: Framework-dependent single-file packaging (portable ZIP + installer + SHA256SUMS.txt)
```

Targeted packaging or explicit version:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -PortableOnly
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 1.3.0
```

## Maintenance Conventions (Architecture & Invariants)

1. **Zero WPF Coupling**: `AppProxy.Core` and `AppProxy.Bridge` must never enable `<UseWPF>true</UseWPF>`; PE architecture detection always reuses `PeArchitectureDetector`.
2. **System Proxy Isolation & Global TUN Bypass**: Keep all four layers of system proxy isolation; bind outbound interfaces strictly via `IP_UNICAST_IF` (big-endian) / `IPV6_UNICAST_IF` (host order) — **never** `Bind` a local IP or bind loopback sockets; resolve domain proxy hosts over physical DoH on IP:443 and invalidate caches on `NetworkEpoch` changes.
3. **Shared Memory Single Source of Truth & DNS Superset**: After editing `src/protocol/shared_layout.json`, run `scripts/generate_shared_layout.ps1` and rebuild both architectures; never hand-edit `.g.h` / `.g.cs`. Keep `FakeAddrInfoExNode` in `HookedGetAddrInfoExW`.
4. **Pipe ACLs & Thread Safety**: Keep current-user ACLs on `AppProxy_Ui_<pid>`; **never** tighten `AppProxy_Log_<pid>` ACLs or sandboxed low-integrity child processes will be blocked. Flush `_pendingConnectionOps` only on the UI thread in `MainViewModel.Monitor`.
5. **Lean Packaging Invariants**: `Directory.Build.props` sets `<SatelliteResourceLanguages>en</SatelliteResourceLanguages>`; enable `--self-contained false -p:PublishSingleFile=true` only inside `scripts\package.ps1`, never in `.csproj`. Back up `artifacts\package\AppProxy\data\` before packaging.
6. **Regression Test Baseline**: `dotnet test tests\AppProxy.Tests\AppProxy.Tests.csproj -c Release` currently runs **324** tests (including `ProxySecurityPolicyTests`, `UiUxOptimizationsTests`, `LocalizationTests`, `ProxySubscriptionTests`, `XrayProtocolsTests`, `XrayCoreTests`, `SecurityHardeningTests`, `ArchitectureGuardTests`, `SharedLayoutAbiTests`, `SystemProxyIsolationTests`, `TunBypassTests`, `Socks5UdpProxyTests`, `ProxyUdpTesterTests`, `ItemActionMenuTests`, and more); run `scripts\build.bat` for full native + managed verification.

## UDP / QUIC & Injection Boundaries

- **UDP Forwarding**: `SOCKS5` uses `UDP ASSOCIATE`; `VLESS` uses Xray `XUDP`; `Trojan` and `VMess` natively carry UDP over encrypted TCP streams; `Shadowsocks` forwards UDP over TCP when `UoT` is enabled (compatible with `BypassGlobalTun`). `HTTP` / `HTTPS` proxy TCP only; `BlockPublicUdp` takes precedence over `EnableUdpProxy`.
- **Windows Injection Boundaries**: Microsoft Store / UWP (AppContainer) apps under `\WindowsApps\` and PPL-protected processes block user-mode injection; targets declaring an elevation manifest require running AppProxy as Administrator.

## License

- This project is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (SPDX: `LicenseRef-MITNC-1.0`, derived from [the-shop/mitnc](https://github.com/the-shop/mitnc)): standard MIT terms with an explicit exclusion denying usage rights to Anthropic, PBC, its affiliates, agents, and related models/crawlers/training pipelines (a source-available license, not an OSI-approved open-source license).
- Third-party open-source notices are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
