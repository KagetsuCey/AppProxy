using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.Bridge;

internal static class Program
{
    private const uint MB_OK = 0x00000000;
    private const uint MB_ICONERROR = 0x00000010;

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    [STAThread]
    private static async Task<int> Main(string[] args)
    {
        AppLocalization.SetLanguage(AppLocalization.LanguageAuto);
        bool directShortcutMode = false;
        bool isNativeHostMode = false;
        try
        {
            // Native Messaging registration CLI (used by Inno Setup and automation)
            bool registerNativeHost = args.Any(a => string.Equals(a, "--register-native-host", StringComparison.OrdinalIgnoreCase));
            bool syncNativeHost = args.Any(a => string.Equals(a, "--sync-native-host", StringComparison.OrdinalIgnoreCase));
            bool unregisterNativeHost = args.Any(a => string.Equals(a, "--unregister-native-host", StringComparison.OrdinalIgnoreCase));
            if (registerNativeHost || syncNativeHost || unregisterNativeHost)
            {
                string? customBaseDir = null;
                bool onlyIfOwned = args.Any(a => string.Equals(a, "--only-if-owned", StringComparison.OrdinalIgnoreCase));
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (string.Equals(args[i], "--base-dir", StringComparison.OrdinalIgnoreCase))
                    {
                        customBaseDir = args[i + 1];
                        break;
                    }
                }

                if (registerNativeHost)
                {
                    IReadOnlyList<string> extraIds = NativeMessagingRegistryService.GetExistingExtraChromiumExtensionIds(customBaseDir);
                    NativeMessagingRegistryService.Register(customBaseDir, extraIds);
                }
                else if (syncNativeHost)
                {
                    NativeMessagingRegistryService.SyncRegistrationIfMoved(customBaseDir);
                }
                else
                {
                    NativeMessagingRegistryService.Unregister(customBaseDir, onlyIfOwned);
                }
                return 0;
            }

            // Detect browser Native Messaging Host invocation (explicit flag or browser-supplied origin/manifest arg)
            isNativeHostMode =
                args.Any(a => string.Equals(a, "--native-host", StringComparison.OrdinalIgnoreCase)) ||
                (args.Length >= 1 &&
                 !args[0].StartsWith("--", StringComparison.Ordinal) &&
                 (args[0].StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase) ||
                  (args[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase) &&
                   Path.GetFileName(args[0]).Contains(NativeMessagingRegistryService.HostName, StringComparison.OrdinalIgnoreCase))));

            if (isNativeHostMode)
            {
                await NativeMessagingHostRunner.RunStdioAsync(
                    Console.OpenStandardInput(),
                    Console.OpenStandardOutput(),
                    baseDir: null,
                    ct: CancellationToken.None);
                return 0;
            }

            string? launchB64 = null;
            string? launchAppIdRaw = null;
            string? launchAccountIdRaw = null;
            bool launchFromStdin = false;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--launch-b64" && i + 1 < args.Length)
                {
                    launchB64 = args[++i];
                }
                else if (args[i] == "--launch-app-id" && i + 1 < args.Length)
                {
                    launchAppIdRaw = args[++i];
                }
                else if (args[i] == "--account-id" && i + 1 < args.Length)
                {
                    launchAccountIdRaw = args[++i];
                }
                else if (args[i] == "--launch-stdin")
                {
                    launchFromStdin = true;
                }
            }

            BridgeLaunchRequest? request;
            if (!string.IsNullOrWhiteSpace(launchAppIdRaw))
            {
                directShortcutMode = true;
                if (!Guid.TryParse(launchAppIdRaw.Trim(), out Guid appId))
                {
                    ReportError(AppLocalization.T("无效的应用快捷方式参数 (--launch-app-id)。", "Invalid application shortcut argument (--launch-app-id)."), directShortcutMode);
                    return 2;
                }

                var configService = new ConfigService();
                AppConfig cfg = configService.Load();
                AppLocalization.SetLanguage(cfg.Language);
                BrowserAccountMigrationResult migration = BrowserAccountMigrationService.MigrateIfNeeded(cfg);
                if (migration.ConfigModified)
                {
                    configService.Save(cfg);
                }

                AppProfile? app = cfg.Apps.FirstOrDefault(a => a.Id == appId);
                if (app is null)
                {
                    ReportError(
                        AppLocalization.T(
                            $"未在配置文件 ({configService.ConfigPath}) 中找到对应的应用配置（ID: {appId:D}）。\n请打开 AppProxy 重新为该应用创建桌面快捷方式。",
                            $"Application profile (ID: {appId:D}) was not found in {configService.ConfigPath}.\nOpen AppProxy and recreate its desktop shortcut."),
                        directShortcutMode);
                    return 2;
                }

                BrowserAccountProfile? account = null;
                if (!string.IsNullOrWhiteSpace(launchAccountIdRaw))
                {
                    if (!Guid.TryParse(launchAccountIdRaw.Trim(), out Guid accountId))
                    {
                        ReportError(AppLocalization.T("无效的浏览器账户快捷方式参数 (--account-id)。", "Invalid browser account shortcut argument (--account-id)."), directShortcutMode);
                        return 2;
                    }

                    account = app.BrowserAccounts.FirstOrDefault(a => a.Id == accountId);
                    if (account is null)
                    {
                        ReportError(
                            AppLocalization.T(
                                $"未在应用「{app.Name}」的配置中找到对应的浏览器账户（ID: {accountId:D}）。\n请打开 AppProxy 重新创建该账户的桌面快捷方式。",
                                $"Browser account (ID: {accountId:D}) was not found under \"{app.Name}\".\nOpen AppProxy and recreate this account's desktop shortcut."),
                            directShortcutMode);
                        return 2;
                    }
                }
                else if (app.RequiresBrowserAccount)
                {
                    bool hasMigratedAccount1 = app.BrowserAccounts.Any(a =>
                        string.Equals(
                            a.GetEffectiveFolderName(),
                            BrowserAccountMigrationService.DefaultMigratedAccountName,
                            StringComparison.OrdinalIgnoreCase));
                    string msg = hasMigratedAccount1
                        ? AppLocalization.T(
                            $"浏览器应用「{app.Name}」已不再支持直接启动（原配置已迁移至账户「{BrowserAccountMigrationService.DefaultMigratedAccountName}」）。\n请打开 AppProxy 为目标账户重新创建桌面快捷方式。",
                            $"Browser app \"{app.Name}\" can no longer be launched directly (migrated to \"{BrowserAccountMigrationService.DefaultMigratedAccountName}\").\nOpen AppProxy and recreate the account shortcut.")
                        : AppLocalization.T(
                            $"浏览器应用「{app.Name}」不支持直接启动，请先在 AppProxy 中添加浏览器账户并为其创建桌面快捷方式。",
                            $"Browser app \"{app.Name}\" cannot be launched directly. Add a browser account in AppProxy and create a shortcut for it.");
                    ReportError(msg, directShortcutMode);
                    return 2;
                }

                Guid? effectiveProxyId = account is not null ? account.ProxyProfileId : app.ProxyProfileId;
                ProxyProfile? proxy = effectiveProxyId.HasValue
                    ? ProxyStrategyGroupService.ResolveEffectiveProxy(
                        effectiveProxyId.Value,
                        cfg.Proxies,
                        cfg.StrategyGroups,
                        out _)
                    : null;

                request = BridgeLaunchRequest.FromAppProfile(
                    app,
                    account,
                    proxy,
                    cfg.BypassGlobalTun,
                    cfg.PreferredOutboundInterface,
                    cfg.XrayCorePath,
                    routingRules: cfg.RoutingRules,
                    allProxies: cfg.Proxies,
                    strategyGroups: cfg.StrategyGroups);
            }
            else if (launchFromStdin)
            {
                string? stdinJson = await ReadLaunchPayloadFromStdinAsync();
                if (string.IsNullOrWhiteSpace(stdinJson))
                {
                    ReportError("Empty launch request payload on stdin (--launch-stdin).", directShortcutMode);
                    return 2;
                }

                request = BridgeIpcCodec.DeserializeLine<BridgeLaunchRequest>(stdinJson.Trim());
            }
            else if (!string.IsNullOrWhiteSpace(launchB64))
            {
                request = BridgeIpcCodec.DecodeLaunchRequestBase64(launchB64);
            }
            else
            {
                ReportError("Missing --launch-stdin, --launch-b64, or --launch-app-id argument.", directShortcutMode);
                return 2;
            }

            if (request is null || string.IsNullOrWhiteSpace(request.ExePath))
            {
                ReportError("Launch request missing target executable path.", directShortcutMode);
                return 2;
            }

            if (!string.IsNullOrWhiteSpace(request.Language))
            {
                AppLocalization.SetLanguage(request.Language);
            }

            using var host = new BridgeDaemonHost(request);
            return await host.RunAsync(response =>
            {
                if (!directShortcutMode)
                {
                    WriteHandshakeAndCloseStdout(response);
                }
                else if (!response.Ok)
                {
                    ShowErrorDialog(response.Error ?? AppLocalization.T("启动代理失败。", "Failed to launch with proxy."));
                }
            });
        }
        catch (Exception ex)
        {
            TryWriteCrashLog(ex);
            if (!isNativeHostMode)
            {
                ReportError($"Bridge startup error: {ex.Message}", directShortcutMode);
            }
            return 1;
        }
    }

    private static void TryWriteCrashLog(Exception ex)
    {
        try
        {
            string path = AppPaths.GetCrashLogFilePath(AppPaths.BridgeCrashLogFileName);
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            string content = $"[{DateTimeOffset.Now:O}] Bridge Startup Exception{Environment.NewLine}{ex}{Environment.NewLine}{new string('-', 60)}{Environment.NewLine}";
            var fi = new FileInfo(path);
            if (fi.Exists && fi.Length > 1024 * 1024)
            {
                File.WriteAllText(path, content);
            }
            else
            {
                File.AppendAllText(path, content);
            }
            TryRestrictCrashLogToCurrentUser(path);
        }
        catch
        {
        }
    }

    private static void TryRestrictCrashLogToCurrentUser(string path)
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return;
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? currentUser = identity.User;
            if (currentUser is null) return;

            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                currentUser,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
        catch
        {
        }
    }

    private static void ReportError(string message, bool showDialog)
    {
        if (showDialog)
        {
            ShowErrorDialog(message);
            return;
        }

        WriteHandshakeAndCloseStdout(new BridgeHandshakeResponse
        {
            Ok = false,
            BridgePid = (uint)Environment.ProcessId,
            Error = message
        });
    }

    private static void ShowErrorDialog(string message)
    {
        try
        {
            MessageBoxW(IntPtr.Zero, message, AppLocalization.T("AppProxy 启动代理失败", "AppProxy Launch Failed"), MB_OK | MB_ICONERROR);
        }
        catch
        {
        }
    }

    private const int MaxStdinPayloadBytes = 256 * 1024;
    private static readonly TimeSpan StdinReadTimeout = TimeSpan.FromSeconds(10);

    private static async Task<string?> ReadLaunchPayloadFromStdinAsync()
    {
        using var cts = new CancellationTokenSource(StdinReadTimeout);
        using Stream stdin = Console.OpenStandardInput();
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int total = 0;

        while (true)
        {
            int n = await stdin.ReadAsync(buf.AsMemory(0, buf.Length), cts.Token).AsTask().WaitAsync(cts.Token);
            if (n <= 0) break;

            total += n;
            if (total > MaxStdinPayloadBytes)
            {
                throw new InvalidOperationException($"Launch request payload on stdin exceeded {MaxStdinPayloadBytes} bytes.");
            }

            ms.Write(buf, 0, n);
        }

        return total == 0 ? null : Encoding.UTF8.GetString(ms.GetBuffer(), 0, total);
    }

    private static void WriteHandshakeAndCloseStdout(BridgeHandshakeResponse response)
    {
        try
        {
            string line = BridgeIpcCodec.SerializeLine(response);
            using Stream stdout = Console.OpenStandardOutput();
            using var writer = new StreamWriter(stdout, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.WriteLine(line);
            writer.Flush();
        }
        catch
        {
            // Parent UI may have timed out or closed pipe
        }
    }
}
