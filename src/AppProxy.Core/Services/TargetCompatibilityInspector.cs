using System.IO;
using System.Security.Principal;
using System.Text;

namespace AppProxy.Core.Services;

public enum TargetCompatibilitySeverity
{
    Ok = 0,
    Warning = 1,
    Blocked = 2
}

public enum TargetCompatibilityKind
{
    Compatible = 0,
    MissingFile = 1,
    StoreAppContainer = 2,
    RequiresElevation = 3,
    ProtectedSystemBinary = 4
}

public sealed record TargetCompatibilityResult(
    TargetCompatibilitySeverity Severity,
    TargetCompatibilityKind Kind,
    string Summary,
    string Detail);

/// <summary>
/// Inspects target executables for known Windows user-mode injection boundaries
/// (UWP/Microsoft Store AppContainer, PPL system binaries, and UAC elevation manifests)
/// and formats structured injector failures into actionable diagnostics.
/// </summary>
public static class TargetCompatibilityInspector
{
    private static readonly HashSet<string> ProtectedSystemBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "csrss.exe",
        "lsass.exe",
        "services.exe",
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "MsMpEng.exe",
        "NisSrv.exe",
        "SecurityHealthService.exe",
        "SgrmBroker.exe",
        "Registry"
    };

    private static readonly byte[] ExecutionLevelNeedle = Encoding.ASCII.GetBytes("requestedExecutionLevel");

    public static TargetCompatibilityResult Inspect(
        string? exePath,
        bool? isCurrentProcessElevatedOverride = null)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return new TargetCompatibilityResult(
                TargetCompatibilitySeverity.Ok,
                TargetCompatibilityKind.Compatible,
                string.Empty,
                string.Empty);
        }

        string trimmed = exePath.Trim();
        string normalized = trimmed.Replace('/', '\\');

        if (normalized.Contains("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase))
        {
            return new TargetCompatibilityResult(
                TargetCompatibilitySeverity.Blocked,
                TargetCompatibilityKind.StoreAppContainer,
                "Microsoft Store / UWP 应用受 AppContainer 沙盒保护，不支持用户态代理注入",
                "Windows Store（WindowsApps）沙盒应用会拦截用户态 DLL 注入。请改用软件官网提供的传统桌面独立安装包（.exe / .msi）版本。");
        }

        string fileName = Path.GetFileName(normalized);
        if (!string.IsNullOrEmpty(fileName) && ProtectedSystemBinaries.Contains(fileName))
        {
            return new TargetCompatibilityResult(
                TargetCompatibilitySeverity.Blocked,
                TargetCompatibilityKind.ProtectedSystemBinary,
                $"系统受保护进程（{fileName}）运行在 PPL 保护级别下，禁止注入",
                "Windows Protected Process Light (PPL) 安全机制会拦截任何用户态注入，请勿将系统安全/核心进程作为代理注入目标。");
        }

        if (!File.Exists(trimmed))
        {
            return new TargetCompatibilityResult(
                TargetCompatibilitySeverity.Warning,
                TargetCompatibilityKind.MissingFile,
                "未找到目标可执行文件",
                $"路径不存在: {trimmed}");
        }

        if (HasElevationManifest(trimmed, out string level))
        {
            bool elevated = isCurrentProcessElevatedOverride ?? IsCurrentProcessElevated();
            if (!elevated)
            {
                return new TargetCompatibilityResult(
                    TargetCompatibilitySeverity.Warning,
                    TargetCompatibilityKind.RequiresElevation,
                    $"目标应用需要管理员权限（{level}）",
                    "当前 AppProxy 未以管理员身份运行，直接启动可能触发 ERROR_ELEVATION_REQUIRED (740) 或无法注入。请右键「以管理员身份运行」AppProxy 后再启动该应用。");
            }
        }

        return new TargetCompatibilityResult(
            TargetCompatibilitySeverity.Ok,
            TargetCompatibilityKind.Compatible,
            string.Empty,
            string.Empty);
    }

    public static string FormatInjectorFailure(
        string? errorCode,
        uint win32Error,
        string? rawError,
        string exePath)
    {
        string trimmedRaw = string.IsNullOrWhiteSpace(rawError) ? "Unknown injection failure" : rawError.Trim();

        if (string.Equals(errorCode, "ELEVATION_REQUIRED", StringComparison.OrdinalIgnoreCase) || win32Error == 740)
        {
            return $"目标应用「{Path.GetFileName(exePath)}」需要管理员权限（Win32 error 740）。请退出后以管理员身份运行 AppProxy，再重新启动该应用。\n\n详细信息: {trimmedRaw}";
        }

        if (string.Equals(errorCode, "PPL_PROTECTED", StringComparison.OrdinalIgnoreCase))
        {
            return $"目标应用「{Path.GetFileName(exePath)}」处于 Windows PPL（Protected Process Light）受保护状态，系统禁止用户态 DLL 注入。\n\n详细信息: {trimmedRaw}";
        }

        if (string.Equals(errorCode, "APPCONTAINER_BLOCKED", StringComparison.OrdinalIgnoreCase))
        {
            return $"目标应用「{Path.GetFileName(exePath)}」运行在 UWP / AppContainer 沙盒中，请改用官网独立桌面安装包版本。\n\n详细信息: {trimmedRaw}";
        }

        if (string.Equals(errorCode, "ACCESS_DENIED", StringComparison.OrdinalIgnoreCase) || win32Error == 5)
        {
            return $"访问目标进程「{Path.GetFileName(exePath)}」被拒绝（Win32 error 5）。目标进程可能启用了更高等级权限、PPL 保护或被安全软件拦截；可尝试以管理员身份运行 AppProxy，或将程序目录加入安全软件白名单。\n\n详细信息: {trimmedRaw}";
        }

        return $"Launch injection failed: {trimmedRaw}";
    }

    public static bool IsCurrentProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static bool HasElevationManifest(string exePath, out string level)
    {
        level = string.Empty;

        string sidecarManifest = exePath + ".manifest";
        if (File.Exists(sidecarManifest))
        {
            try
            {
                string xml = File.ReadAllText(sidecarManifest, Encoding.UTF8);
                if (TryMatchExecutionLevel(xml, out level))
                {
                    return true;
                }
            }
            catch
            {
            }
        }

        try
        {
            const int MaxScanBytes = 16 * 1024 * 1024;
            using var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int toRead = (int)Math.Min(fs.Length, MaxScanBytes);
            if (toRead <= ExecutionLevelNeedle.Length) return false;

            byte[] buffer = new byte[toRead];
            int totalRead = 0;
            while (totalRead < toRead)
            {
                int n = fs.Read(buffer, totalRead, toRead - totalRead);
                if (n <= 0) break;
                totalRead += n;
            }

            ReadOnlySpan<byte> span = buffer.AsSpan(0, totalRead);
            int searchStart = 0;
            while (searchStart < span.Length)
            {
                int idx = span[searchStart..].IndexOf(ExecutionLevelNeedle);
                if (idx < 0) break;

                int absIdx = searchStart + idx;
                int windowLen = Math.Min(160, span.Length - absIdx);
                string snippet = Encoding.ASCII.GetString(span.Slice(absIdx, windowLen));
                if (TryMatchExecutionLevel(snippet, out level))
                {
                    return true;
                }
                searchStart = absIdx + ExecutionLevelNeedle.Length;
            }
        }
        catch
        {
        }

        return false;
    }

    private static bool TryMatchExecutionLevel(string text, out string level)
    {
        if (text.Contains("requireAdministrator", StringComparison.OrdinalIgnoreCase))
        {
            level = "requireAdministrator";
            return true;
        }
        if (text.Contains("highestAvailable", StringComparison.OrdinalIgnoreCase))
        {
            level = "highestAvailable";
            return true;
        }
        level = string.Empty;
        return false;
    }
}
