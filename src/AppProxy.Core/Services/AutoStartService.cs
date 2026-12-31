using System.IO;
using Microsoft.Win32;

namespace AppProxy.Core.Services;

internal interface IAutoStartRegistryStore
{
    string? GetValue(string valueName);
    void SetValue(string valueName, string value);
    void DeleteValue(string valueName);
}

public sealed record AutoStartStatus(
    bool IsEnabled,
    bool IsPathCurrent,
    string? RegisteredCommand,
    string ExpectedCommand);

/// <summary>
/// Manages per-user Windows auto-start registration under HKCU\...\Run (no admin required)
/// with optional --minimized startup flag and portable path auto-repair.
/// </summary>
public static class AutoStartService
{
    public const string RunRegistrySubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ValueName = "AppProxy";
    public const string MinimizedArg = "--minimized";

    public static AutoStartStatus GetStatus(string? exePath = null, bool startMinimized = true) =>
        GetStatus(exePath, startMinimized, WindowsRunRegistryStore.Instance);

    internal static AutoStartStatus GetStatus(
        string? exePath,
        bool startMinimized,
        IAutoStartRegistryStore store)
    {
        string expected = BuildCommand(ResolveExecutablePath(exePath), startMinimized);
        string? registered = store.GetValue(ValueName);
        bool isEnabled = !string.IsNullOrWhiteSpace(registered);
        bool isPathCurrent = isEnabled && CommandsEqual(registered!, expected);
        return new AutoStartStatus(isEnabled, isPathCurrent, registered, expected);
    }

    public static AutoStartStatus SetEnabled(
        bool enabled,
        string? exePath = null,
        bool startMinimized = true) =>
        SetEnabled(enabled, exePath, startMinimized, WindowsRunRegistryStore.Instance);

    internal static AutoStartStatus SetEnabled(
        bool enabled,
        string? exePath,
        bool startMinimized,
        IAutoStartRegistryStore store)
    {
        if (enabled)
        {
            string cmd = BuildCommand(ResolveExecutablePath(exePath), startMinimized);
            store.SetValue(ValueName, cmd);
        }
        else
        {
            store.DeleteValue(ValueName);
        }
        return GetStatus(exePath, startMinimized, store);
    }

    public static bool SyncPathIfMoved(string? exePath = null, bool startMinimized = true) =>
        SyncPathIfMoved(exePath, startMinimized, WindowsRunRegistryStore.Instance);

    internal static bool SyncPathIfMoved(
        string? exePath,
        bool startMinimized,
        IAutoStartRegistryStore store)
    {
        AutoStartStatus status = GetStatus(exePath, startMinimized, store);
        if (!status.IsEnabled || status.IsPathCurrent)
        {
            return false;
        }
        store.SetValue(ValueName, status.ExpectedCommand);
        return true;
    }

    internal static string BuildCommand(string exePath, bool startMinimized)
    {
        string normalized = Path.GetFullPath(exePath);
        return startMinimized
            ? $"\"{normalized}\" {MinimizedArg}"
            : $"\"{normalized}\"";
    }

    private static bool CommandsEqual(string a, string b) =>
        string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    private static string ResolveExecutablePath(string? exePath)
    {
        if (!string.IsNullOrWhiteSpace(exePath))
        {
            return Path.GetFullPath(exePath.Trim().Trim('"'));
        }
        return Path.GetFullPath(Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "AppProxy.UI.exe"));
    }

    private sealed class WindowsRunRegistryStore : IAutoStartRegistryStore
    {
        public static readonly WindowsRunRegistryStore Instance = new();

        public string? GetValue(string valueName)
        {
            if (!OperatingSystem.IsWindows()) return null;
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunRegistrySubKey, writable: false);
            return key?.GetValue(valueName) as string;
        }

        public void SetValue(string valueName, string value)
        {
            if (!OperatingSystem.IsWindows()) return;
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunRegistrySubKey, writable: true);
            key.SetValue(valueName, value, RegistryValueKind.String);
        }

        public void DeleteValue(string valueName)
        {
            if (!OperatingSystem.IsWindows()) return;
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunRegistrySubKey, writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }
}
