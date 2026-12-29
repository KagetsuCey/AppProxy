using System.Diagnostics;
using System.IO;
using Xunit;

namespace AppProxy.Tests;

internal static class TestProcessHelper
{
    public const string Csc64Path = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";

    public static bool HasCsc64 => File.Exists(Csc64Path);

    public static string ResolveRepoRoot()
    {
        string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        Assert.True(File.Exists(Path.Combine(root, "AppProxy.sln")), $"Could not locate AppProxy.sln from {AppContext.BaseDirectory}");
        return root;
    }

    public static string? FindBuiltBridgeExePath()
    {
        string local = Path.Combine(AppContext.BaseDirectory, "AppProxy.Bridge.exe");
        if (File.Exists(local)) return local;

        string tfm = Path.GetFileName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string releaseCandidate = Path.Combine(dir.FullName, "src", "AppProxy.UI", "bin", "Release", tfm, "AppProxy.Bridge.exe");
            if (File.Exists(releaseCandidate)) return releaseCandidate;

            string debugCandidate = Path.Combine(dir.FullName, "src", "AppProxy.UI", "bin", "Debug", tfm, "AppProxy.Bridge.exe");
            if (File.Exists(debugCandidate)) return debugCandidate;

            dir = dir.Parent;
        }

        return null;
    }

    public static void CompileCSharpExe(
        string csPath,
        string outExePath,
        string target = "winexe",
        string platform = "x64",
        string[]? extraRefs = null)
    {
        string refsArg = extraRefs is { Length: > 0 }
            ? string.Join(" ", extraRefs.Select(r => $"/r:{r}")) + " "
            : string.Empty;

        var psi = new ProcessStartInfo
        {
            FileName = Csc64Path,
            Arguments = $"/nologo /platform:{platform} /optimize+ /target:{target} {refsArg}/out:\"{outExePath}\" \"{csPath}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start csc.exe.");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        Assert.True(proc.WaitForExit(15000), "csc.exe timed out");
        Assert.True(proc.ExitCode == 0, $"csc.exe failed ({proc.ExitCode}): {stdout}\n{stderr}");
    }

    public static async Task WaitForFileAsync(string path, TimeSpan timeout, bool requireNonEmpty = false)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(path))
            {
                if (!requireNonEmpty)
                {
                    return;
                }

                try
                {
                    if (!string.IsNullOrWhiteSpace(File.ReadAllText(path)))
                    {
                        return;
                    }
                }
                catch
                {
                }
            }

            await Task.Delay(30);
        }

        throw new TimeoutException($"Timed out waiting for file: {path}");
    }

    public static async Task ReadExactAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int read = 0;
        while (read < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(read, buf.Length - read), ct);
            if (n <= 0) throw new EndOfStreamException();
            read += n;
        }
    }

    public static bool IsProcessAlive(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch
        {
            return false;
        }
    }

    public static void KillPidSafe(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            KillProcessTreeSafe(proc, dispose: false);
        }
        catch
        {
        }
    }

    public static void KillProcessTreeSafe(Process proc, bool dispose = true)
    {
        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
            }
        }
        catch
        {
        }
        finally
        {
            if (dispose)
            {
                proc.Dispose();
            }
        }
    }

    public static void DeleteDirSafe(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
        }
    }
}
