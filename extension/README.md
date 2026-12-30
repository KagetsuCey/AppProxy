# AppProxy Companion 浏览器扩展

配合 AppProxy 桌面端的 **Native Messaging** 伴侣扩展，免 DLL 注入、无需常驻手动启动后台进程，即可在浏览器中直接复用 `data\config.json`、`data\rules\`、`xray.exe` 与物理网卡绕过全局 TUN（`BypassGlobalTun`）。

## 固定标识

- Native Messaging Host：`com.appproxy.host`
- Chromium 扩展 ID：`fgkglednjadejjmkjfgbimdiielfafem`
- Firefox Add-on ID：`appproxy@kagetsucey.github.io`

## 安装步骤

1. **注册本地 Host（无需管理员权限）**
   - 安装版在安装时可勾选注册浏览器扩展支持；
   - 便携版请打开 AppProxy → **系统设置 → 浏览器扩展（Native Messaging）** → 点击 **注册浏览器支持**。
   - 便携版移动目录后，重新打开一次 AppProxy 会自动刷新 `HKCU` 注册路径。

2. **Chrome / Edge / Brave（`extension/chromium`）**
   - 打开 `chrome://extensions`（或 `edge://extensions`），开启 **开发者模式**。
   - 点击 **加载已解压的扩展程序**，选择本目录下的 `extension/chromium`。
   - 由于 `manifest.json` 内置固定公钥 `"key"`，扩展 ID 固定为 `fgkglednjadejjmkjfgbimdiielfafem`。

3. **Firefox（`extension/firefox`）**
   - 打开 `about:debugging#/runtime/this-firefox` → **临时载入附加组件** → 选择 `extension/firefox/manifest.json`（正式分发可签名打包为 `.xpi`）。
   - 如已安装 Multi-Account Containers，弹窗顶部会自动显示 **分流范围** 下拉框，可为每个容器分配独立节点与 Cookie 隔离。

## 扩展功能

- **当前站点一键分流**：弹窗顶部自动读取当前活动标签页域名（Chromium 基于 `activeTab` 最小权限）并展示当前命中策略，支持一键设为 **直连 (Direct)** / **代理 (Proxy)** / **阻断 (Reject)** 或清除规则。
- **可折叠订阅详情面板**：集中展示各订阅节点数、流量使用进度条、到期时间、最近更新与错误状态；支持单条 `↻` 与顶部 **全部更新**（内置共享并发锁防止重复提交）。
- **双向配置热重载**：在扩展中修改分流规则或刷新订阅后，桌面端会自动通过文件监听检测内容变更并实时同步；在桌面端修改节点或规则后，扩展也会同步生效。

## 商店发布与打包

运行以下命令一键生成商店上传包（输出至 `artifacts\extensions\`，含 `SHA256SUMS.txt`）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package_extensions.ps1
```

- `AppProxy-Extension-Chromium-v<版本>-store.zip`：已自动移除开发用 `"key"` 字段，可直接上传 Chrome Web Store / Microsoft Edge Add-ons。商店分配官方 32 位扩展 ID 后，需补充到 `src/AppProxy.Core/Services/NativeMessagingRegistryService.cs` 的默认 `allowed_origins` 白名单。
- `AppProxy-Extension-Firefox-v<版本>.zip`：已包含固定 Gecko ID、`alarms` 权限与 `data_collection_permissions` 声明，可直接上传 [Mozilla AMO](https://addons.mozilla.org/developers/)（选择公开上架或仅签名自托管 `.xpi`）。
- 隐私政策 URL（商店必填）：[docs/EXTENSION_PRIVACY.md](../docs/EXTENSION_PRIVACY.md)

## 安全说明

- 所有上游节点密码、订阅 URL/Token 与 VLESS UUID/公钥留在本地 `data\config.json`，扩展仅接收脱敏节点与订阅摘要。
- 本地回环转发端口（`127.0.0.1:<随机端口>`）每次会话随机生成高强度凭据，拒绝未认证连接、非回环远程访问本机服务与自回环请求。
- 关闭代理或浏览器时，Native Host 收到 `stdin` EOF 自动退出并清理关联的 `xray.exe`。
