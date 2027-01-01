<div align="center">

<img src="src/AppProxy.UI/Assets/AppProxy.png" alt="AppProxy Logo" width="96" />

# AppProxy

**Lightweight Windows per-app proxy launcher & multi-account network isolator — route apps, browser accounts, and containers independently without global TUN**

[简体中文](README.md) | **English** · [Screenshots](#screenshots) · [Comparison](#comparison) · [Quick Start](#quick-start) · [Support](#support--sponsorship) · [Latest Release](https://github.com/KagetsuCey/AppProxy/releases/latest)

[![Latest Release](https://img.shields.io/github/v/release/KagetsuCey/AppProxy?style=flat-square&color=0078D4)](https://github.com/KagetsuCey/AppProxy/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/KagetsuCey/AppProxy/total?style=flat-square&color=107C10)](https://github.com/KagetsuCey/AppProxy/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?style=flat-square&logo=windows)](https://github.com/KagetsuCey/AppProxy/releases/latest)
[![Runtime](https://img.shields.io/badge/.NET-10%20Desktop-512BD4?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/download/dotnet/10.0)
[![License](https://img.shields.io/badge/License-MITNC--1.0-orange?style=flat-square)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=ko-fi&logoColor=white)](https://ko-fi.com/star_destroyer)
[![Afdian Sponsor](https://img.shields.io/badge/Afdian-Sponsor-946CE6?style=flat-square)](https://afdian.com/a/star_destroyer)

</div>

Windows Fluent WPF application-level proxy injection launcher. When launching an application, AppProxy spawns an isolated background bridge process (`AppProxy.Bridge.exe`), starts the target suspended, and injects a native x86/x64 Hook DLL via Early-Bird APC to transparently redirect TCP, UDP, Fake-IP DNS, and child process traffic through the assigned proxy node.

- **Native Support**: `SOCKS5` (RFC 1929 authentication & `UDP ASSOCIATE`), `HTTP` / `HTTPS CONNECT` (TCP only)
- **Optional Managed `xray-core`**: `VLESS` (REALITY / TLS / Vision / `XUDP`), `Trojan` (TLS / REALITY), `VMess` (AEAD / TLS), `Shadowsocks / SS-2022` (with optional UDP over TCP `UoT`)

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/apps.png" alt="Apps & multi-account browser isolation" /><br />
      <sub><b>Apps</b>: Per-process proxy binding, multi-account browser isolation & separate profile directories</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/proxies.png" alt="Proxy nodes, protocol grouping, latency & exit IP detection" /><br />
      <sub><b>Proxies</b>: Managed Xray-core, auto-grouping, batch latency probing & exit IP detection</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/monitor.png" alt="Live traffic monitor & active bridge hot-switching" /><br />
      <sub><b>Monitor</b>: Live connections, traffic stats, injection & Fake-IP logs, hot-switch active bridges</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/extension.png" alt="Browser extension companion via Native Messaging" width="260" /><br />
      <sub><b>Extension Companion</b>: Native Messaging without DLL injection, Bypass CN & WebRTC protection</sub>
    </td>
  </tr>
</table>

## Comparison

| Feature | **AppProxy** | Proxifier | Global TUN Clients<br>(Clash / sing-box, etc.) | Browser Proxy Extensions<br>(SwitchyOmega, etc.) |
| :--- | :--- | :--- | :--- | :--- |
| **Cost & Source** | Free to use · Source-available (`MITNC-1.0`) | Commercial (~$39.95) | Mostly free & open-source | Mostly free & open-source |
| **Routing Granularity** | **Per-process + child trees + browser accounts + Firefox containers + shared port** | Process / domain / IP rules | Virtual NIC / rule-based routing | Browser tabs / domains only |
| **Driver / Privileges** | **No network driver, runs without admin by default** | Installs driver / higher privileges | Requires `Wintun` virtual adapter & admin rights | No driver or admin rights |
| **Coexists with Global TUN** | **Yes (built-in `BypassGlobalTun` physical adapter binding)** | Prone to loops or conflicts | Manual route exclusions needed | Depends on host networking |
| **Protocols & Failover** | Native `SOCKS5`/`HTTP(S)` + optional managed `xray-core` + up to 4-hop chaining & failover | Mostly `SOCKS` / `HTTPS` chaining | Multi-protocol support | `HTTP` / `SOCKS` only |
| **Privacy & Leak Protection** | Fake-IP DNS, 4-layer system proxy isolation, WebRTC guard, Fail-Closed, optional DPAPI encryption | Remote DNS | Depends on core & DNS rules | Limited by browser APIs |

## Key Features

- **Independent Background Bridge**: Each session runs in a windowless `AppProxy.Bridge.exe` (`AppProxy.Core` and `AppProxy.Bridge` have zero WPF dependencies). Closing the UI leaves active proxies running, reopening hot-reconnects, and a Job Object + IOCP cleans up orphaned child processes on exit.
- **Dual-Architecture Injection & Child Inheritance (`x86` / `x64`)**: Detects target bitness via `IsWow64Process2`, injects via ACG/CFG-compatible Early-Bird User APC, and propagates automatically across same- and cross-architecture child processes.
- **System Proxy Isolation & Global TUN Bypass (On by Default)**: Four-layer proxy isolation (env vars, registry, WinINet, WinHTTP); excludes `Wintun` / `sing-tun` / `Clash` virtual adapters, binds outbound sockets with `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, and resolves domain proxy hosts via physical DoH.
- **Winsock TCP/UDP & Fake-IP DNS**: Hooks `connect` / `WSAConnect*` / `ConnectEx` / `sendto` / `WSASend*` / `recvfrom` / `WSARecvFrom` and `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` (`webio.dll` / WinHTTP compatible), allocating Fake-IP ranges (`198.18.0.0/15` / `fd98:0018::/96`) resolved remotely by the bridge.
- **Security Hardening**: `--launch-stdin` and `xray -c stdin:` in-memory config piping, handle allowlisting, pipe ACLs & rate limits, `.dgst` SHA-256 verification, cross-process config mutex, and shared memory `LayoutHash` checks (see the [Security and Privacy Guide](docs/SECURITY_GUIDE.md)).
- **WPF Fluent UI & Portable Storage**:
  - **i18n**: Live Simplified Chinese / English / Follow System switching without restart (zero extra satellite language folders).
  - **Apps & Multi-Account Browsers**: Drag-and-drop `.exe` / `.lnk`, card/compact virtualized views, pin/filter/sort, max instance limits, mandatory multi-account browser isolation, and UI-free desktop shortcuts.
  - **Proxies & Managed `xray-core`**: Subscription import/sync with scheduled auto-refresh (on startup / hourly), URLTest / Fallback auto-selection strategy groups, batch import/export, grouping with 6 auto-group strategies, latency/exit-IP/UDP probing with progress and cancel; optional `xray.exe` configuration/download unlocks `VLESS` / `Trojan` / `VMess` / `Shadowsocks`.
  - **Monitor, Self-Update & Encrypted Backup**: Active connections, event logs, and active bridges tabs (supports hot-switching proxy nodes for running apps and stopping process trees), pause refresh, context-menu copy / filter-by-process, window bounds persistence, single-instance UI with foreground activation, close-to-tray quick-launch menu, and Windows sign-in auto-start minimized to tray; built-in in-app update checker and installer (SHA-256 verified with safe portable rollback); all user data lives under app-relative `data\`, supporting optional Windows DPAPI encryption and cross-machine AES-256-GCM passphrase-encrypted backup/restore.
  - **Enhanced Routing Rules**: Custom rules support per-rule target proxy or strategy group (`Rule → Target Proxy`, consistent across desktop injected apps, shared mixed proxy, and browser extensions), 4 built-in presets (AI / Dev / Streaming / AdBlock), and JSON / Clash-Surge text import/export.
  - **Proxy Chaining & Failover**: Nodes support optional upstream hop chaining (up to 4 hops, compatible with `SOCKS5`/`HTTP(S)` and `xray-core` `dialerProxy`) and primary/backup failover with cycle detection, timeout switching, and cooldown recovery.
  - **Browser Extension Companion (`extension/`, Native Messaging)**: Zero-injection Chromium MV3 and Firefox MV3 (with Multi-Account Containers) extensions that launch `AppProxy.Bridge.exe --native-host` on demand to reuse nodes, `Bypass CN`, `xray-core`, and global TUN bypass, with one-click current-site routing rules (`Direct` / `Proxy` / `Reject`), collapsible Subscription Details Panel (quota, expiry, single & batch refresh), and bidirectional Desktop ↔ Extension config hot-reload (see [extension/README.md](extension/README.md)).
  - **Shared Mixed Proxy (CLI / WSL / LAN)**: Optional HTTP CONNECT + SOCKS5 mixed proxy in **Settings** for Git, npm, pip, WSL, IDEs, or LAN devices—loopback no-auth by default or mandatory authentication when LAN access is enabled, with random password generation, detected LAN IPv4 display, remote-to-loopback SSRF (including DNS-rebinding) and LAN self-loop DoS defenses, and one-click PowerShell / Bash / WSL / Git command copy.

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
├── docs/
│   ├── SECURITY_GUIDE.md         # Security and privacy guide
│   └── ROADMAP.md                # Future roadmap (browser extension companion, Bypass CN routing, etc.)
├── .github/workflows/            # GitHub Actions CI & automated release workflows
├── installer/AppProxy.iss        # Inno Setup 7 installer script
├── extension/                    # Chromium / Firefox MV3 companion extensions (Native Messaging)
├── tests/AppProxy.Tests/         # xUnit unit, ABI contract, and UI/integration regression tests
└── scripts/                      # generate_shared_layout.ps1 / build.bat / package.bat / package.ps1
```

## Quick Start

> For leak prevention and privacy hardening, see the [Security and Privacy Guide](docs/SECURITY_GUIDE.md).

1. **Configure Proxy Nodes**: In **Proxies**, add a node manually, paste a single URI to quick-fill, import a subscription, or batch import. To use `vless://`, `trojan://`, `vmess://`, or `ss://`, first configure or download `xray.exe` under **Settings → Managed Xray-core**.
2. **Add Apps & Security Presets**: Drag and drop `.exe` or `.lnk` files into the app list and assign a proxy node. `ProxySecurityPolicyAdvisor` automatically recommends privacy switches by encryption and UDP capability (warning on plaintext or `AllowInsecure` nodes while preserving custom toggles when editing existing apps); see the full matrix in the [Security and Privacy Guide](docs/SECURITY_GUIDE.md).
3. **Key Options**:
   - `IgnoreSystemProxy` (recommended on): Ignores system proxy settings and environment variables such as `HTTP_PROXY`.
   - `RemoteDns` (recommended on): Uses Fake-IP to prevent local DNS leaks.
   - `BypassLan`: Connects LAN and loopback addresses directly (Fake-IP ranges are always proxied).
   - `BypassCn` (off by default): Connects directly for built-in or online-updated CN domains/IP CIDRs (`data\rules\`, supports proxy updates without leaking unknown domains to local DNS); manage custom `Direct` / `Proxy` / `Reject` rules under **Settings → Custom Rules**.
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
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Version 1.5.1
```

### GitHub Actions CI & Automated Releases

- **CI (`.github/workflows/ci.yml`)**: Runs on `push` / `pull_request` to `main` and manual `workflow_dispatch`. Verifies the Shared Layout ABI, builds native `x86/x64` binaries, runs the full test suite, packages both the framework-dependent single-file portable ZIP and Inno Setup 7 installer (`-RequireInstaller`), checks SHA-256 checksums, and uploads build artifacts (14-day retention).
- **Release (`.github/workflows/release.yml`)**: Triggered by pushing a `vX.Y.Z` (or pre-release `vX.Y.Z-*`) tag. Automatically builds, tests, packages, verifies SHA-256 checksums, and creates or updates the GitHub Release with `setup.exe`, `portable.zip`, and `SHA256SUMS.txt`. Also supports manual `workflow_dispatch` runs (with optional version override, package-only mode, Draft, and Pre-release flags).

## Maintenance Conventions (Architecture & Invariants)

1. **Zero WPF Coupling**: `AppProxy.Core` and `AppProxy.Bridge` must never enable `<UseWPF>true</UseWPF>`; PE architecture detection always reuses `PeArchitectureDetector`.
2. **System Proxy Isolation & Global TUN Bypass**: Keep all four layers of system proxy isolation; bind outbound interfaces strictly via `IP_UNICAST_IF` (big-endian) / `IPV6_UNICAST_IF` (host order) — **never** `Bind` a local IP or bind loopback sockets; resolve domain proxy hosts over physical DoH on IP:443 and invalidate caches on `NetworkEpoch` changes.
3. **Shared Memory Single Source of Truth & DNS Superset**: After editing `src/protocol/shared_layout.json`, run `scripts/generate_shared_layout.ps1` and rebuild both architectures; never hand-edit `.g.h` / `.g.cs`. Keep `FakeAddrInfoExNode` in `HookedGetAddrInfoExW`.
4. **Pipe ACLs & Thread Safety**: Keep current-user ACLs on `AppProxy_Ui_<pid>`; **never** tighten `AppProxy_Log_<pid>` ACLs or sandboxed low-integrity child processes will be blocked. Flush `_pendingConnectionOps` only on the UI thread in `MainViewModel.Monitor`.
5. **Lean Packaging Invariants**: `Directory.Build.props` sets `<SatelliteResourceLanguages>en</SatelliteResourceLanguages>`; enable `--self-contained false -p:PublishSingleFile=true` only inside `scripts\package.ps1`, never in `.csproj`. Back up `artifacts\package\AppProxy\data\` before packaging.
6. **Regression Test Baseline**: Run `dotnet test tests\AppProxy.Tests\AppProxy.Tests.csproj -c Release` for managed/integration coverage (security policies, i18n, subscriptions & Xray protocols, shared memory ABI, system proxy isolation, TUN bypass, UDP, and UI regressions); run `scripts\build.bat` for full native + managed verification.

## UDP / QUIC & Injection Boundaries

- **UDP Forwarding**: `SOCKS5` uses `UDP ASSOCIATE`; `VLESS` uses Xray `XUDP`; `Trojan` and `VMess` natively carry UDP over encrypted TCP streams; `Shadowsocks` forwards UDP over TCP when `UoT` is enabled (compatible with `BypassGlobalTun`). `HTTP` / `HTTPS` proxy TCP only; `BlockPublicUdp` takes precedence over `EnableUdpProxy`.
- **Windows Injection Boundaries**: Microsoft Store / UWP (AppContainer) apps under `\WindowsApps\` and PPL-protected processes block user-mode injection; targets declaring an elevation manifest require running AppProxy as Administrator.

## Support & Sponsorship

AppProxy is **free to use, source-available, ad-free, and free of nag popups**. If it saves you time configuring global routes or paying for commercial tools, consider buying the author a coffee — your support helps fund ongoing maintenance, browser store listings, and future code-signing expenses:

<div align="center">

[![Support AppProxy on Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20Me%20a%20Coffee-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/star_destroyer)
[![Support AppProxy on Afdian](https://img.shields.io/badge/Afdian-Support%20AppProxy-946CE6?style=for-the-badge)](https://afdian.com/a/star_destroyer)

- **Ko-fi (International — PayPal / Cards)**: [https://ko-fi.com/star_destroyer](https://ko-fi.com/star_destroyer)
- **Afdian (WeChat Pay / Alipay, monthly or one-time)**: [https://afdian.com/a/star_destroyer](https://afdian.com/a/star_destroyer)

<br />

<img src="docs/images/wechat.png" alt="WeChat Appreciation Code" width="220" /><br />
<sub>WeChat Appreciation Code</sub>

</div>

> Giving the repo a **Star**, reporting issues, or sharing AppProxy with others helps just as much. If you would like to be listed in the sponsors section, feel free to leave your GitHub handle or nickname on Afdian.

## License

- This project is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (SPDX: `LicenseRef-MITNC-1.0`, derived from [the-shop/mitnc](https://github.com/the-shop/mitnc)): standard MIT terms with an explicit exclusion denying usage rights to Anthropic, PBC, its affiliates, agents, and related models/crawlers/training pipelines (a source-available license, not an OSI-approved open-source license).
- Third-party open-source notices are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
