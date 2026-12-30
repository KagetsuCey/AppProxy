using System.IO;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace AppProxy.Core.Services;

internal interface INativeMessagingRegistryStore
{
    string? GetDefaultValue(string subKey);
    void SetDefaultValue(string subKey, string value);
    void DeleteKeyTree(string subKey);
}

public sealed record NativeMessagingStatus(
    bool IsRegistered,
    bool IsPathCurrent,
    string? RegisteredExePath,
    string CurrentExePath,
    string ChromiumManifestPath,
    string FirefoxManifestPath,
    string ExtensionDirectory,
    string ChromiumExtensionId,
    string FirefoxExtensionId);

/// <summary>
/// Manages Native Messaging host manifests (data\com.appproxy.host.*.json) and HKCU registry keys
/// for Chrome, Edge, Brave, and Firefox without requiring administrator elevation.
/// </summary>
public static class NativeMessagingRegistryService
{
    public const string HostName = "com.appproxy.host";
    public const string DefaultChromiumExtensionId = "fgkglednjadejjmkjfgbimdiielfafem";
    public const string DefaultFirefoxExtensionId = "appproxy@kagetsucey.github.io";

    internal static readonly string[] ChromiumRegistrySubKeys =
    [
        @"Software\Google\Chrome\NativeMessagingHosts\" + HostName,
        @"Software\Microsoft\Edge\NativeMessagingHosts\" + HostName,
        @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\" + HostName,
        @"Software\Chromium\NativeMessagingHosts\" + HostName,
        @"Software\Vivaldi\NativeMessagingHosts\" + HostName
    ];

    internal const string FirefoxRegistrySubKey = @"Software\Mozilla\NativeMessagingHosts\" + HostName;

    internal static readonly string[] FirefoxRegistrySubKeys =
    [
        FirefoxRegistrySubKey,
        @"Software\LibreWolf\NativeMessagingHosts\" + HostName,
        @"Software\Waterfox\NativeMessagingHosts\" + HostName
    ];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public static NativeMessagingStatus GetStatus(string? baseDir = null) =>
        GetStatus(baseDir, WindowsCurrentUserRegistryStore.Instance);

    internal static NativeMessagingStatus GetStatus(string? baseDir, INativeMessagingRegistryStore store)
    {
        string currentExe = NormalizeFullPath(AppPaths.GetBridgeExePath(baseDir));
        string chromiumManifest = AppPaths.GetNativeHostChromiumManifestPath(baseDir);
        string firefoxManifest = AppPaths.GetNativeHostFirefoxManifestPath(baseDir);
        string extDir = AppPaths.GetExtensionDirectory(baseDir);

        string? registeredManifestPath = FindFirstRegisteredManifest(store);
        bool isRegistered = !string.IsNullOrWhiteSpace(registeredManifestPath);
        string? registeredExePath = isRegistered ? TryReadManifestHostPath(registeredManifestPath!) : null;
        bool allChromiumCurrent = ChromiumRegistrySubKeys.All(subKey =>
        {
            string? val = store.GetDefaultValue(subKey);
            return !string.IsNullOrWhiteSpace(val) && PathsEqual(val, chromiumManifest);
        });
        bool firefoxCurrent = FirefoxRegistrySubKeys.All(subKey =>
        {
            string? val = store.GetDefaultValue(subKey);
            return !string.IsNullOrWhiteSpace(val) && PathsEqual(val, firefoxManifest);
        });

        bool isPathCurrent = isRegistered &&
                             allChromiumCurrent &&
                             firefoxCurrent &&
                             AreAllExpectedManifestsPresent(chromiumManifest, firefoxManifest, currentExe);

        return new NativeMessagingStatus(
            isRegistered,
            isPathCurrent,
            registeredExePath,
            currentExe,
            chromiumManifest,
            firefoxManifest,
            extDir,
            DefaultChromiumExtensionId,
            DefaultFirefoxExtensionId);
    }

    public static NativeMessagingStatus Register(
        string? baseDir = null,
        IEnumerable<string>? extraChromiumExtensionIds = null) =>
        Register(baseDir, extraChromiumExtensionIds, WindowsCurrentUserRegistryStore.Instance);

    internal static NativeMessagingStatus Register(
        string? baseDir,
        IEnumerable<string>? extraChromiumExtensionIds,
        INativeMessagingRegistryStore store)
    {
        string dataDir = AppPaths.GetDataDirectory(baseDir);
        Directory.CreateDirectory(dataDir);

        string exePath = NormalizeFullPath(AppPaths.GetBridgeExePath(baseDir));
        string chromiumManifestPath = AppPaths.GetNativeHostChromiumManifestPath(baseDir);
        string firefoxManifestPath = AppPaths.GetNativeHostFirefoxManifestPath(baseDir);

        var allowedOrigins = new List<string> { $"chrome-extension://{DefaultChromiumExtensionId}/" };
        if (extraChromiumExtensionIds is not null)
        {
            foreach (string rawId in extraChromiumExtensionIds)
            {
                string id = (rawId ?? string.Empty).Trim();
                if (id.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase))
                {
                    id = id["chrome-extension://".Length..].TrimEnd('/');
                }
                if (IsValidChromiumExtensionId(id))
                {
                    string origin = $"chrome-extension://{id.ToLowerInvariant()}/";
                    if (!allowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
                    {
                        allowedOrigins.Add(origin);
                    }
                }
            }
        }

        var chromiumManifest = new
        {
            name = HostName,
            description = "AppProxy Native Messaging Host",
            path = exePath,
            type = "stdio",
            allowed_origins = allowedOrigins
        };

        var firefoxManifest = new
        {
            name = HostName,
            description = "AppProxy Native Messaging Host",
            path = exePath,
            type = "stdio",
            allowed_extensions = new[] { DefaultFirefoxExtensionId }
        };

        WriteTextAtomic(chromiumManifestPath, JsonSerializer.Serialize(chromiumManifest, JsonOptions) + "\n");
        WriteTextAtomic(firefoxManifestPath, JsonSerializer.Serialize(firefoxManifest, JsonOptions) + "\n");

        foreach (string subKey in ChromiumRegistrySubKeys)
        {
            store.SetDefaultValue(subKey, chromiumManifestPath);
        }
        foreach (string subKey in FirefoxRegistrySubKeys)
        {
            store.SetDefaultValue(subKey, firefoxManifestPath);
        }

        return GetStatus(baseDir, store);
    }

    public static bool Unregister(string? baseDir = null, bool onlyIfOwnedByBaseDir = false) =>
        Unregister(baseDir, onlyIfOwnedByBaseDir, WindowsCurrentUserRegistryStore.Instance);

    internal static bool Unregister(
        string? baseDir,
        bool onlyIfOwnedByBaseDir,
        INativeMessagingRegistryStore store)
    {
        string currentExe = NormalizeFullPath(AppPaths.GetBridgeExePath(baseDir));
        bool removedAny = false;

        foreach (string subKey in ChromiumRegistrySubKeys.Concat(FirefoxRegistrySubKeys))
        {
            string? manifestPath = store.GetDefaultValue(subKey);
            if (string.IsNullOrWhiteSpace(manifestPath)) continue;

            if (onlyIfOwnedByBaseDir)
            {
                string? registeredExe = TryReadManifestHostPath(manifestPath);
                if (string.IsNullOrWhiteSpace(registeredExe) || !PathsEqual(registeredExe, currentExe))
                {
                    continue;
                }
            }

            store.DeleteKeyTree(subKey);
            removedAny = true;
        }

        if (!onlyIfOwnedByBaseDir || removedAny)
        {
            TryDeleteFile(AppPaths.GetNativeHostChromiumManifestPath(baseDir));
            TryDeleteFile(AppPaths.GetNativeHostFirefoxManifestPath(baseDir));
        }

        return removedAny;
    }

    /// <summary>
    /// Automatically refreshes HKCU Native Messaging registration when a portable AppProxy folder
    /// was moved after the user previously registered browser extension support.
    /// </summary>
    public static IReadOnlyList<string> GetExistingExtraChromiumExtensionIds(string? baseDir = null)
    {
        string manifestPath = AppPaths.GetNativeHostChromiumManifestPath(baseDir);
        if (File.Exists(manifestPath))
        {
            return ReadExtraChromiumExtensionIds(manifestPath);
        }

        try
        {
            string? regManifest = ChromiumRegistrySubKeys
                .Select(WindowsCurrentUserRegistryStore.Instance.GetDefaultValue)
                .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
            return regManifest is not null ? ReadExtraChromiumExtensionIds(regManifest) : [];
        }
        catch
        {
            return [];
        }
    }

    public static bool SyncRegistrationIfMoved(string? baseDir = null) =>
        SyncRegistrationIfMoved(baseDir, WindowsCurrentUserRegistryStore.Instance);

    internal static bool SyncRegistrationIfMoved(string? baseDir, INativeMessagingRegistryStore store)
    {
        NativeMessagingStatus status = GetStatus(baseDir, store);
        if (!status.IsRegistered || status.IsPathCurrent)
        {
            return false;
        }

        string? oldChromiumManifest = ChromiumRegistrySubKeys
            .Select(store.GetDefaultValue)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        List<string> extraIds = oldChromiumManifest is not null
            ? ReadExtraChromiumExtensionIds(oldChromiumManifest)
            : [];

        Register(baseDir, extraIds, store);
        return true;
    }

    private static bool AreAllExpectedManifestsPresent(string chromiumManifest, string firefoxManifest, string expectedExe)
    {
        string? cPath = TryReadManifestHostPath(chromiumManifest);
        string? fPath = TryReadManifestHostPath(firefoxManifest);
        return cPath is not null && fPath is not null &&
               PathsEqual(cPath, expectedExe) &&
               PathsEqual(fPath, expectedExe);
    }

    private static string? FindFirstRegisteredManifest(INativeMessagingRegistryStore store)
    {
        foreach (string subKey in ChromiumRegistrySubKeys)
        {
            string? val = store.GetDefaultValue(subKey);
            if (!string.IsNullOrWhiteSpace(val)) return val;
        }
        foreach (string subKey in FirefoxRegistrySubKeys)
        {
            string? val = store.GetDefaultValue(subKey);
            if (!string.IsNullOrWhiteSpace(val)) return val;
        }
        return null;
    }

    private static string? TryReadManifestHostPath(string manifestPath)
    {
        try
        {
            if (!File.Exists(manifestPath)) return null;
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(manifestPath, Encoding.UTF8));
            if (doc.RootElement.TryGetProperty("path", out JsonElement pathEl) &&
                pathEl.ValueKind == JsonValueKind.String)
            {
                return pathEl.GetString();
            }
        }
        catch
        {
        }
        return null;
    }

    private static List<string> ReadExtraChromiumExtensionIds(string manifestPath)
    {
        var extras = new List<string>();
        try
        {
            if (!File.Exists(manifestPath)) return extras;
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(manifestPath, Encoding.UTF8));
            if (!doc.RootElement.TryGetProperty("allowed_origins", out JsonElement origins) ||
                origins.ValueKind != JsonValueKind.Array)
            {
                return extras;
            }
            foreach (JsonElement item in origins.EnumerateArray())
            {
                string? origin = item.GetString();
                if (string.IsNullOrWhiteSpace(origin)) continue;
                if (!origin.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase)) continue;
                string id = origin["chrome-extension://".Length..].TrimEnd('/');
                if (!string.Equals(id, DefaultChromiumExtensionId, StringComparison.OrdinalIgnoreCase) &&
                    IsValidChromiumExtensionId(id))
                {
                    extras.Add(id);
                }
            }
        }
        catch
        {
        }
        return extras;
    }

    private static bool IsValidChromiumExtensionId(string id)
    {
        if (id.Length != 32) return false;
        foreach (char ch in id)
        {
            if (ch is < 'a' or > 'p' && ch is < 'A' or > 'P')
            {
                return false;
            }
        }
        return true;
    }

    private static string NormalizeFullPath(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch
        {
            return path;
        }
    }

    private static bool PathsEqual(string a, string b) =>
        string.Equals(NormalizeFullPath(a), NormalizeFullPath(b), StringComparison.OrdinalIgnoreCase);

    private static void WriteTextAtomic(string targetPath, string content)
    {
        string tempPath = $"{targetPath}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            ConfigService.TryRestrictFileToCurrentUser(tempPath);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        finally
        {
            TryDeleteFile(tempPath);
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
        }
    }

    private sealed class WindowsCurrentUserRegistryStore : INativeMessagingRegistryStore
    {
        public static readonly WindowsCurrentUserRegistryStore Instance = new();

        public string? GetDefaultValue(string subKey)
        {
            if (!OperatingSystem.IsWindows()) return null;
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
            return key?.GetValue(null) as string;
        }

        public void SetDefaultValue(string subKey, string value)
        {
            if (!OperatingSystem.IsWindows()) return;
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(subKey, writable: true);
            key.SetValue(null, value, RegistryValueKind.String);
        }

        public void DeleteKeyTree(string subKey)
        {
            if (!OperatingSystem.IsWindows()) return;
            Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
        }
    }
}
