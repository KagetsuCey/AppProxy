using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Services;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class AutoStartAndUpdateTests
{
    private sealed class FakeRunStore : IAutoStartRegistryStore
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? GetValue(string valueName) => Values.TryGetValue(valueName, out string? v) ? v : null;
        public void SetValue(string valueName, string value) => Values[valueName] = value;
        public void DeleteValue(string valueName) => Values.Remove(valueName);
    }

    [Fact]
    public void AutoStartService_EnableSyncAndDisable_UseFakeStore()
    {
        var store = new FakeRunStore();
        AutoStartStatus initial = AutoStartService.GetStatus(@"C:\Old\AppProxy.UI.exe", true, store);
        Assert.False(initial.IsEnabled);

        AutoStartStatus enabled = AutoStartService.SetEnabled(true, @"C:\Old\AppProxy.UI.exe", true, store);
        Assert.True(enabled.IsEnabled);
        Assert.True(enabled.IsPathCurrent);
        Assert.Equal("\"C:\\Old\\AppProxy.UI.exe\" --minimized", store.Values[AutoStartService.ValueName]);

        // Simulate portable folder moved
        Assert.True(AutoStartService.SyncPathIfMoved(@"C:\New\AppProxy.UI.exe", true, store));
        Assert.Equal("\"C:\\New\\AppProxy.UI.exe\" --minimized", store.Values[AutoStartService.ValueName]);
        Assert.False(AutoStartService.SyncPathIfMoved(@"C:\New\AppProxy.UI.exe", true, store));

        AutoStartStatus disabled = AutoStartService.SetEnabled(false, @"C:\New\AppProxy.UI.exe", true, store);
        Assert.False(disabled.IsEnabled);
        Assert.DoesNotContain(AutoStartService.ValueName, store.Values.Keys);
    }

    [Fact]
    public void AppUpdateService_CompareVersionsAndParseChecksums()
    {
        Assert.True(AppUpdateService.CompareSemanticVersions("v1.5.0", "v1.4.1") > 0);
        Assert.True(AppUpdateService.CompareSemanticVersions("v1.4.1", "1.4.1") == 0);
        Assert.True(AppUpdateService.CompareSemanticVersions("v2.0.0-beta.1", "v2.0.0") < 0);
        Assert.True(AppUpdateService.CompareSemanticVersions("v25.2.0", "Xray 25.1.30 (Xray, Penetrates Everything.)") > 0);

        const string sampleHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        string sums = $"{sampleHash}  AppProxy-v1.5.0-win-x64-portable.zip\n";
        Assert.True(AppUpdateService.TryParseSha256ForFile(sums, "AppProxy-v1.5.0-win-x64-portable.zip", out string parsed));
        Assert.Equal(sampleHash, parsed);
        Assert.False(AppUpdateService.TryParseSha256ForFile(sums, "other.zip", out _));
    }

    [Fact]
    public async Task AppUpdateService_ChecksReleaseAndEnforcesSha256Verification()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Upd_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        byte[] payload = Encoding.UTF8.GetBytes("mock-portable-zip-bytes");
        string goodHash = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        string badHash = new string('f', 64);

        string releaseJson = JsonSerializer.Serialize(new
        {
            tag_name = "v9.9.9",
            html_url = "https://github.com/KagetsuCey/AppProxy/releases/tag/v9.9.9",
            body = "notes",
            assets = new[]
            {
                new { name = "AppProxy-v9.9.9-win-x64-portable.zip", browser_download_url = $"http://127.0.0.1:{port}/app.zip" },
                new { name = "SHA256SUMS.txt", browser_download_url = $"http://127.0.0.1:{port}/sums-good.txt" }
            }
        });

        Task server = Task.Run(async () =>
        {
            for (int i = 0; i < 5; i++)
            {
                using TcpClient c = await listener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream ns = c.GetStream();
                byte[] buf = new byte[4096];
                int n = await ns.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                byte[] body;
                string contentType = "text/plain";
                if (req.Contains("/release", StringComparison.Ordinal))
                {
                    body = Encoding.UTF8.GetBytes(releaseJson);
                    contentType = "application/json";
                }
                else if (req.Contains("/app.zip", StringComparison.Ordinal))
                {
                    body = payload;
                    contentType = "application/octet-stream";
                }
                else if (req.Contains("/sums-bad.txt", StringComparison.Ordinal))
                {
                    body = Encoding.UTF8.GetBytes($"{badHash}  AppProxy-v9.9.9-win-x64-portable.zip\n");
                }
                else
                {
                    body = Encoding.UTF8.GetBytes($"{goodHash}  AppProxy-v9.9.9-win-x64-portable.zip\n");
                }

                string hdr = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                await ns.WriteAsync(Encoding.ASCII.GetBytes(hdr), cts.Token);
                await ns.WriteAsync(body, cts.Token);
            }
        }, cts.Token);

        try
        {
            AppUpdateCheckResult check = await AppUpdateService.CheckForUpdatesFromApiAsync(
                "v1.4.1", $"http://127.0.0.1:{port}/release", xrayReleaseApiUrl: null, baseDir: tempDir, ct: cts.Token);
            Assert.True(check.IsUpdateAvailable);
            Assert.Equal("v9.9.9", check.LatestVersion);
            Assert.True(check.IsPortableInstall);

            AppUpdateDownloadResult ok = await AppUpdateService.DownloadAndVerifyAssetAsync(
                check.PortableZipUrl!, check.PortableZipName!, check.ChecksumsUrl!, baseDir: tempDir, ct: cts.Token);
            Assert.True(ok.Verified);
            Assert.True(File.Exists(ok.FilePath));

            File.Delete(ok.FilePath);
            InvalidDataException mismatchEx = await Assert.ThrowsAsync<InvalidDataException>(() => AppUpdateService.DownloadAndVerifyAssetAsync(
                check.PortableZipUrl!, check.PortableZipName!, $"http://127.0.0.1:{port}/sums-bad.txt", baseDir: tempDir, ct: cts.Token));
            Assert.Contains("SHA-256", mismatchEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(File.Exists(ok.FilePath));

            await server;
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public Task SettingsPageView_WithAutoStartAndUpdateCard_RendersWithoutBindingErrors() =>
        WpfTestHost.RenderPageAsync(
            () => new SettingsPageView(),
            (_, view, _) => Assert.NotNull(view),
            prefix: "AppProxy_UpdUi_");

    [Fact]
    public void AppUpdateService_RejectsUntrustedHostsAndSanitizesReleaseUrls()
    {
        Assert.Throws<InvalidDataException>(() => AppUpdateService.ValidateUrl("https://evil.example/app.zip", allowLoopback: false));
        Assert.Throws<InvalidDataException>(() => AppUpdateService.ValidateUrl("https://user:pass@github.com/KagetsuCey/AppProxy/releases/latest", allowLoopback: false));
        Assert.Throws<InvalidDataException>(() => AppUpdateService.ValidateUrl("http://github.com/KagetsuCey/AppProxy/releases/latest", allowLoopback: false));
        AppUpdateService.ValidateUrl("https://github.com/KagetsuCey/AppProxy/releases/download/v1.5.0/app.zip", allowLoopback: false);
        AppUpdateService.ValidateUrl("https://objects.githubusercontent.com/some/asset", allowLoopback: false);

        Assert.Equal(AppUpdateService.OfficialReleasesPageUrl, AppUpdateService.SanitizeReleaseUrl("file:///C:/Windows/System32/cmd.exe"));
        Assert.Equal(AppUpdateService.OfficialReleasesPageUrl, AppUpdateService.SanitizeReleaseUrl("https://evil.example/KagetsuCey/AppProxy/releases"));
        Assert.Equal(AppUpdateService.OfficialReleasesPageUrl, AppUpdateService.SanitizeReleaseUrl("https://github.com/other/repo/releases/latest"));
        Assert.Equal(
            "https://github.com/KagetsuCey/AppProxy/releases/tag/v1.5.0",
            AppUpdateService.SanitizeReleaseUrl("https://github.com/KagetsuCey/AppProxy/releases/tag/v1.5.0"));
    }

    [Fact]
    public void AppUpdateService_StagePortableUpdate_StripsTopFolderSkipsDataAndBlocksZipSlip()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Stage_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string goodZip = Path.Combine(tempDir, "good.zip");
            using (ZipArchive arc = ZipFile.Open(goodZip, ZipArchiveMode.Create))
            {
                AddTextEntry(arc, "AppProxy/AppProxy.UI.exe", "new-ui");
                AddTextEntry(arc, "AppProxy/AppProxy.Bridge.exe", "new-bridge");
                AddTextEntry(arc, "AppProxy/native/AppProxy.Hook.x64.dll", "new-hook");
                AddTextEntry(arc, "AppProxy/data/config.json", "SHOULD-NOT-BE-STAGED");
            }

            PortableUpdateStagingResult staged = AppUpdateService.StagePortableUpdateFromZip(goodZip, tempDir);
            Assert.True(File.Exists(Path.Combine(staged.StagingDir, "AppProxy.UI.exe")));
            Assert.True(File.Exists(Path.Combine(staged.StagingDir, "AppProxy.Bridge.exe")));
            Assert.True(File.Exists(Path.Combine(staged.StagingDir, "native", "AppProxy.Hook.x64.dll")));
            Assert.False(File.Exists(Path.Combine(staged.StagingDir, "data", "config.json")));
            Assert.DoesNotContain(staged.RelativeFiles, f => f.StartsWith("data", StringComparison.OrdinalIgnoreCase));

            string evilZip = Path.Combine(tempDir, "evil.zip");
            using (ZipArchive arc = ZipFile.Open(evilZip, ZipArchiveMode.Create))
            {
                AddTextEntry(arc, "../escape.txt", "pwn");
                AddTextEntry(arc, "AppProxy.UI.exe", "ui");
                AddTextEntry(arc, "AppProxy.Bridge.exe", "bridge");
            }
            Assert.Throws<InvalidDataException>(() => AppUpdateService.StagePortableUpdateFromZip(evilZip, tempDir));
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task AppUpdateService_PortableUpdaterScript_ReplacesFilesPreservesDataAndHandlesLockedFiles()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Apply_{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tempDir, "native"));
        Directory.CreateDirectory(Path.Combine(tempDir, "data"));
        try
        {
            string uiPath = Path.Combine(tempDir, "AppProxy.UI.exe");
            string bridgePath = Path.Combine(tempDir, "AppProxy.Bridge.exe");
            string hookPath = Path.Combine(tempDir, "native", "AppProxy.Hook.x64.dll");
            string cfgPath = Path.Combine(tempDir, "data", "config.json");

            File.WriteAllText(uiPath, "old-ui");
            File.WriteAllText(bridgePath, "old-bridge");
            File.WriteAllText(hookPath, "old-hook");
            File.WriteAllText(cfgPath, "USER_CONFIG_KEEP");

            string zipPath = Path.Combine(tempDir, "update.zip");
            using (ZipArchive arc = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                AddTextEntry(arc, "AppProxy/AppProxy.UI.exe", "new-ui");
                AddTextEntry(arc, "AppProxy/AppProxy.Bridge.exe", "new-bridge");
                AddTextEntry(arc, "AppProxy/native/AppProxy.Hook.x64.dll", "new-hook");
                AddTextEntry(arc, "AppProxy/data/config.json", "OVERWRITE_ATTEMPT");
            }

            PortableUpdateStagingResult staged = AppUpdateService.StagePortableUpdateFromZip(zipPath, tempDir);
            PortableUpdaterLaunchInfo info = AppUpdateService.PreparePortableUpdaterScript(
                staged, parentPid: 0, baseDir: tempDir, launchNewExe: false);

            // Simulate a loaded DLL locked against direct delete, yet renameable on same volume.
            using (var locked = new FileStream(hookPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true
                };
                psi.ArgumentList.Add("-NoProfile");
                psi.ArgumentList.Add("-NonInteractive");
                psi.ArgumentList.Add("-ExecutionPolicy");
                psi.ArgumentList.Add("Bypass");
                psi.ArgumentList.Add("-File");
                psi.ArgumentList.Add(info.ScriptPath);
                psi.ArgumentList.Add("-ConfigPath");
                psi.ArgumentList.Add(info.ConfigPath);

                using Process proc = Process.Start(psi)!;
                string stderr = await proc.StandardError.ReadToEndAsync();
                await proc.WaitForExitAsync();
                Assert.True(proc.ExitCode == 0, $"Updater failed with exit code {proc.ExitCode}: {stderr}");
            }

            Assert.Equal("new-ui", File.ReadAllText(uiPath));
            Assert.Equal("new-bridge", File.ReadAllText(bridgePath));
            Assert.Equal("new-hook", File.ReadAllText(hookPath));
            Assert.Equal("USER_CONFIG_KEEP", File.ReadAllText(cfgPath));

            // Verify CleanupStaleUpdateArtifacts removes any renamed .appproxy-old leftovers.
            string staleOld = Path.Combine(tempDir, "native", $"AppProxy.Hook.x64.dll.20261231{AppUpdateService.OldFileSuffix}");
            if (Directory.GetFiles(Path.Combine(tempDir, "native"), "*" + AppUpdateService.OldFileSuffix).Length == 0)
            {
                File.WriteAllText(staleOld, "stale-old");
            }
            AppUpdateService.CleanupStaleUpdateArtifacts(tempDir);
            Assert.Empty(Directory.GetFiles(Path.Combine(tempDir, "native"), "*" + AppUpdateService.OldFileSuffix));
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public async Task PortableUpdaterScript_RollsBackAllFilesIncludingFailingItemOnError()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Rollback_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string uiPath = Path.Combine(tempDir, "AppProxy.UI.exe");
            string bridgePath = Path.Combine(tempDir, "AppProxy.Bridge.exe");
            File.WriteAllText(uiPath, "orig-ui");
            File.WriteAllText(bridgePath, "orig-bridge");

            string zipPath = Path.Combine(tempDir, "update.zip");
            using (ZipArchive arc = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                AddTextEntry(arc, "AppProxy/AppProxy.UI.exe", "new-ui");
                AddTextEntry(arc, "AppProxy/AppProxy.Bridge.exe", "new-bridge");
            }

            PortableUpdateStagingResult staged = AppUpdateService.StagePortableUpdateFromZip(zipPath, tempDir);
            // Delete the second staged file so Move-Item throws AFTER the second destination file is removed.
            File.Delete(Path.Combine(staged.StagingDir, "AppProxy.Bridge.exe"));

            PortableUpdaterLaunchInfo info = AppUpdateService.PreparePortableUpdaterScript(
                staged, parentPid: 0, baseDir: tempDir, launchNewExe: false);

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(info.ScriptPath);
            psi.ArgumentList.Add("-ConfigPath");
            psi.ArgumentList.Add(info.ConfigPath);

            using Process proc = Process.Start(psi)!;
            await proc.WaitForExitAsync();
            Assert.NotEqual(0, proc.ExitCode);

            Assert.Equal("orig-ui", File.ReadAllText(uiPath));
            Assert.Equal("orig-bridge", File.ReadAllText(bridgePath));

            string? err = AppUpdateService.ReadAndClearLastUpdateError(tempDir);
            Assert.False(string.IsNullOrWhiteSpace(err));
            Assert.False(Directory.Exists(info.StagingDir));
            Assert.False(Directory.Exists(info.RollbackDir));
            Assert.False(File.Exists(info.ConfigPath));
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public void AppUpdateService_LaunchInstallerUpdate_RejectsPathOutsideUpdatesDir()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Inst_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            Assert.Throws<InvalidDataException>(() =>
                AppUpdateService.LaunchInstallerUpdate(@"C:\Windows\System32\cmd.exe", tempDir));
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }

    private static void AddTextEntry(ZipArchive arc, string entryName, string content)
    {
        ZipArchiveEntry entry = arc.CreateEntry(entryName);
        using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
        writer.Write(content);
    }
}
