using System.IO;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public static class AppPaths
{
    public const string DataFolderName = "data";
    public const string ConfigFileName = "config.json";
    public const string ProfilesFolderName = "profiles";
    public const string AccountsFolderName = "accounts";
    public const string LogsFolderName = "logs";
    public const string CoresFolderName = "cores";
    public const string RulesFolderName = "rules";
    public const string ExtensionFolderName = "extension";
    public const string NativeFolderName = "native";
    public const string BridgeExecutableName = "AppProxy.Bridge.exe";
    public const string XrayExecutableName = "xray.exe";
    public const string CnDomainsFileName = "cn-domains.txt";
    public const string CnIpv4FileName = "cn-ipv4.txt";
    public const string CnIpv6FileName = "cn-ipv6.txt";
    public const string NativeHostChromiumManifestFileName = "com.appproxy.host.chromium.json";
    public const string NativeHostFirefoxManifestFileName = "com.appproxy.host.firefox.json";
    public const string UiCrashLogFileName = "AppProxy.UI.crash.log";
    public const string BridgeCrashLogFileName = "AppProxy.Bridge.crash.log";

    public static string ResolveBaseDirectory(string? customBaseDir = null)
    {
        string raw = string.IsNullOrWhiteSpace(customBaseDir)
            ? AppContext.BaseDirectory
            : customBaseDir.Trim();
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
    }

    public static string GetDataDirectory(string? customBaseDir = null) =>
        Path.Combine(ResolveBaseDirectory(customBaseDir), DataFolderName);

    public static string GetConfigFilePath(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), ConfigFileName);

    public static string GetProfilesDirectory(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), ProfilesFolderName);

    public static string GetAppProfileDirectory(
        string? appName,
        string? exePath = null,
        string? customBaseDir = null)
    {
        string seedName = !string.IsNullOrWhiteSpace(appName)
            ? appName
            : Path.GetFileNameWithoutExtension(exePath) ?? string.Empty;
        string safeFolder = SanitizeDirectoryName(seedName);
        return Path.Combine(GetProfilesDirectory(customBaseDir), safeFolder);
    }

    public static string GetBrowserAccountProfileDirectory(
        string? appProfileRootName,
        string? exePath,
        string? accountFolderName,
        string? customBaseDir = null)
    {
        string appProfileDir = GetAppProfileDirectory(appProfileRootName, exePath, customBaseDir);
        string safeAccount = SanitizeDirectoryName(accountFolderName);
        return Path.Combine(appProfileDir, AccountsFolderName, safeAccount);
    }

    public static string GetBrowserAccountProfileDirectory(
        AppProfile app,
        BrowserAccountProfile account,
        string? customBaseDir = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(account);
        return GetBrowserAccountProfileDirectory(
            app.GetEffectiveProfileRootName(),
            app.ExePath,
            account.GetEffectiveFolderName(),
            customBaseDir);
    }

    public static string GetLogsDirectory(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), LogsFolderName);

    public static string GetCrashLogFilePath(
        string fileName = UiCrashLogFileName,
        string? customBaseDir = null)
    {
        string safeFileName = string.IsNullOrWhiteSpace(fileName)
            ? UiCrashLogFileName
            : Path.GetFileName(fileName.Trim());
        return Path.Combine(GetLogsDirectory(customBaseDir), safeFileName);
    }

    public static string GetNativeDirectory(string? customBaseDir = null) =>
        Path.Combine(ResolveBaseDirectory(customBaseDir), NativeFolderName);

    public static string GetBridgeExePath(string? customBaseDir = null) =>
        Path.Combine(ResolveBaseDirectory(customBaseDir), BridgeExecutableName);

    public static string GetCoresDirectory(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), CoresFolderName);

    public static string GetRulesDirectory(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), RulesFolderName);

    public static string GetCnDomainsFilePath(string? customBaseDir = null) =>
        Path.Combine(GetRulesDirectory(customBaseDir), CnDomainsFileName);

    public static string GetCnIpv4FilePath(string? customBaseDir = null) =>
        Path.Combine(GetRulesDirectory(customBaseDir), CnIpv4FileName);

    public static string GetCnIpv6FilePath(string? customBaseDir = null) =>
        Path.Combine(GetRulesDirectory(customBaseDir), CnIpv6FileName);

    public static string GetExtensionDirectory(string? customBaseDir = null) =>
        Path.Combine(ResolveBaseDirectory(customBaseDir), ExtensionFolderName);

    public static string GetNativeHostChromiumManifestPath(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), NativeHostChromiumManifestFileName);

    public static string GetNativeHostFirefoxManifestPath(string? customBaseDir = null) =>
        Path.Combine(GetDataDirectory(customBaseDir), NativeHostFirefoxManifestFileName);

    public static string GetDefaultXrayExePath(string? customBaseDir = null) =>
        Path.Combine(GetCoresDirectory(customBaseDir), XrayExecutableName);

    public static string? ResolveXrayExePath(string? configuredPath, string? customBaseDir = null)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            string trimmed = configuredPath.Trim().Trim('"');
            if (!string.IsNullOrWhiteSpace(trimmed))
            {
                string candidate = Path.IsPathRooted(trimmed)
                    ? Path.GetFullPath(trimmed)
                    : Path.GetFullPath(Path.Combine(ResolveBaseDirectory(customBaseDir), trimmed));
                return File.Exists(candidate) ? candidate : null;
            }
        }

        string defaultPath = GetDefaultXrayExePath(customBaseDir);
        return File.Exists(defaultPath) ? defaultPath : null;
    }

    public static string EnsureDataDirectoryExists(string? customBaseDir = null)
    {
        string dataDir = GetDataDirectory(customBaseDir);
        Directory.CreateDirectory(dataDir);
        return dataDir;
    }

    private static readonly HashSet<string> ReservedWindowsNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string SanitizeDirectoryName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "DefaultApp";
        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(name.Length);
        foreach (char c in name.Trim())
        {
            sb.Append(Array.IndexOf(invalid, c) >= 0 ? '_' : c);
        }
        string cleaned = sb.ToString().Trim('.', ' ');
        if (string.IsNullOrEmpty(cleaned)) return "DefaultApp";

        int dotIdx = cleaned.IndexOf('.');
        string stem = dotIdx >= 0 ? cleaned[..dotIdx] : cleaned;
        if (ReservedWindowsNames.Contains(stem))
        {
            cleaned = "_" + cleaned;
        }
        return cleaned;
    }
}
