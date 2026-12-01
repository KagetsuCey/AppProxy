using System.Diagnostics;
using System.IO;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class BrowserMultiAccountTests
{
    private const string Csc64Path = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";

    [Fact]
    public void BrowserDetectionAndFolderHelpers_HandleChromiumFirefoxAndUniqueness()
    {
        Assert.True(AppProfile.IsChromiumBrowserExe(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        Assert.True(AppProfile.IsFirefoxBrowserExe(@"C:\Program Files\Mozilla Firefox\firefox.exe"));
        Assert.True(AppProfile.IsSupportedBrowserExe(@"C:\Program Files\Zen Browser\zen.exe"));
        Assert.False(AppProfile.IsSupportedBrowserExe(@"C:\Windows\System32\curl.exe"));

        var firefoxApp = new AppProfile
        {
            Name = "Firefox",
            ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe"
        };
        Assert.True(firefoxApp.GetEffectiveIsolateProfileDir());
        Assert.True(firefoxApp.IsBrowserApp);
        Assert.True(firefoxApp.SupportsBrowserAccounts);

        var acc1 = new BrowserAccountProfile
        {
            Name = "Work / US",
            ProfileFolderName = "Work _ US"
        };
        firefoxApp.BrowserAccounts.Add(acc1);

        Assert.Equal("Work _ US_2", firefoxApp.GenerateUniqueAccountFolderName("Work / US"));
        Assert.Equal("Work _ US", firefoxApp.GenerateUniqueAccountFolderName("Work / US", excludeAccountId: acc1.Id));

        AppProfile cloned = firefoxApp.Clone();
        Assert.Single(cloned.BrowserAccounts);
        Assert.NotSame(firefoxApp.BrowserAccounts[0], cloned.BrowserAccounts[0]);
        Assert.Equal(acc1.Id, cloned.BrowserAccounts[0].Id);
        Assert.Equal("Work _ US", cloned.BrowserAccounts[0].ProfileFolderName);
    }

    [Fact]
    public void GetBrowserAccountProfileDirectory_PreservesRootFolderAcrossDisplayNameChanges()
    {
        string baseDir = @"D:\Portable\AppProxy";
        var app = new AppProfile
        {
            Name = "Edge",
            ExePath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        };
        app.EnsureProfileRootFolderName();

        var account = new BrowserAccountProfile
        {
            Name = "US Account",
            ProfileFolderName = "US_Account"
        };

        string beforeRename = AppPaths.GetBrowserAccountProfileDirectory(app, account, baseDir);
        Assert.Equal(@"D:\Portable\AppProxy\data\profiles\Edge\accounts\US_Account", beforeRename);

        app.Name = "Microsoft Edge Work";
        account.Name = "Renamed Display Name";

        string afterRename = AppPaths.GetBrowserAccountProfileDirectory(app, account, baseDir);
        Assert.Equal(beforeRename, afterRename);
    }

    [Fact]
    public void ConfigService_RoundTripsBrowserAccounts_AndLoadsLegacyJsonCleanly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyMultiAcctCfg_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string configFile = Path.Combine(tempDir, "config.json");

        try
        {
            var service = new ConfigService(configFile);
            var proxyUs = new ProxyProfile { Name = "US Node", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 10801 };
            var proxyJp = new ProxyProfile { Name = "JP Node", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 10802 };

            var chrome = new AppProfile
            {
                Name = "Chrome",
                ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                ProfileRootFolderName = "Chrome",
                ProxyProfileId = proxyUs.Id
            };
            chrome.BrowserAccounts.Add(new BrowserAccountProfile
            {
                Name = "美区主力",
                ProfileFolderName = "US_Main",
                ProxyProfileId = proxyUs.Id,
                ExtraArguments = "--lang=en-US",
                Notes = "us@example.com"
            });
            chrome.BrowserAccounts.Add(new BrowserAccountProfile
            {
                Name = "日区账号",
                ProfileFolderName = "JP_Sub",
                ProxyProfileId = proxyJp.Id
            });

            service.Save(new AppConfig
            {
                Proxies = [proxyUs, proxyJp],
                Apps = [chrome]
            });

            AppConfig loaded = service.Load();
            Assert.Single(loaded.Apps);
            Assert.Equal("Chrome", loaded.Apps[0].ProfileRootFolderName);
            Assert.Equal(2, loaded.Apps[0].BrowserAccounts.Count);
            Assert.Equal("美区主力", loaded.Apps[0].BrowserAccounts[0].Name);
            Assert.Equal("US_Main", loaded.Apps[0].BrowserAccounts[0].ProfileFolderName);
            Assert.Equal(proxyUs.Id, loaded.Apps[0].BrowserAccounts[0].ProxyProfileId);
            Assert.Equal("--lang=en-US", loaded.Apps[0].BrowserAccounts[0].ExtraArguments);
            Assert.Equal("us@example.com", loaded.Apps[0].BrowserAccounts[0].Notes);
            Assert.Equal(proxyJp.Id, loaded.Apps[0].BrowserAccounts[1].ProxyProfileId);

            // Legacy JSON without BrowserAccounts should load with an empty collection
            File.WriteAllText(configFile, """
                {
                  "Proxies": [],
                  "Apps": [
                    {
                      "Name": "Edge",
                      "ExePath": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
                    }
                  ]
                }
                """);

            AppConfig legacyLoaded = service.Load();
            Assert.Single(legacyLoaded.Apps);
            Assert.Empty(legacyLoaded.Apps[0].BrowserAccounts);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void BridgeLaunchRequest_FromAppProfile_BuildsChromiumAndFirefoxAccountArguments()
    {
        string baseDir = @"D:\Portable\AppProxy";
        var proxy = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };

        var chromeApp = new AppProfile
        {
            Name = "Chrome",
            ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Arguments = "--disable-gpu",
            ProfileRootFolderName = "Chrome"
        };
        var chromeAcc = new BrowserAccountProfile
        {
            Name = "Work",
            ProfileFolderName = "Work",
            ProxyProfileId = proxy.Id,
            ExtraArguments = "--lang=en-US"
        };

        BridgeLaunchRequest chromeReq = BridgeLaunchRequest.FromAppProfile(
            chromeApp,
            chromeAcc,
            proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            baseDir: baseDir);

        Assert.Equal("Chrome · Work", chromeReq.AppName);
        Assert.Equal(chromeAcc.Id, chromeReq.AccountId);
        Assert.Equal("Work", chromeReq.AccountName);
        Assert.Equal(1, chromeReq.MaxInstances);
        Assert.True(chromeReq.IsolateProfileDir);
        Assert.Equal(@"D:\Portable\AppProxy\data\profiles\Chrome\accounts\Work", chromeReq.ProfileDirOverride);
        Assert.Equal(
            @"--disable-gpu --lang=en-US --user-data-dir=""D:\Portable\AppProxy\data\profiles\Chrome\accounts\Work""",
            chromeReq.BuildEffectiveArguments(baseDir));

        var firefoxApp = new AppProfile
        {
            Name = "Firefox",
            ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
            ProfileRootFolderName = "Firefox"
        };
        var firefoxAcc = new BrowserAccountProfile
        {
            Name = "JP",
            ProfileFolderName = "JP",
            ProxyProfileId = proxy.Id
        };

        BridgeLaunchRequest ffReq = BridgeLaunchRequest.FromAppProfile(
            firefoxApp,
            firefoxAcc,
            proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            baseDir: baseDir);

        Assert.Equal(
            @"-profile ""D:\Portable\AppProxy\data\profiles\Firefox\accounts\JP"" -no-remote",
            ffReq.BuildEffectiveArguments(baseDir));

        // Preserve user-supplied -profile and -no-remote without duplicating
        ffReq.Arguments = @"-profile ""D:\CustomFF"" --no-remote";
        Assert.Equal(@"-profile ""D:\CustomFF"" --no-remote", ffReq.BuildEffectiveArguments(baseDir));
    }

    [Fact]
    public async Task TryExtractBrowserProfileDirectory_AndMutexIsolation_WorkAcrossChromiumAndFirefox()
    {
        Assert.Equal(
            @"D:\AppProxy\data\profiles\Chrome\accounts\A",
            ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
                @"""C:\Chrome\chrome.exe"" --disable-gpu --user-data-dir=""D:\AppProxy\data\profiles\Chrome\accounts\A"""));

        Assert.Equal(
            @"D:\Profiles\Account B",
            ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
                @"chrome.exe --user-data-dir ""D:\Profiles\Account B"" --no-first-run"));

        Assert.Equal(
            @"D:\FF\Profile1",
            ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
                @"""C:\Program Files\Mozilla Firefox\firefox.exe"" -profile ""D:\FF\Profile1"" -no-remote"));

        Assert.Equal(
            @"D:\FF\Profile2",
            ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
                @"firefox.exe --profile=""D:\FF\Profile2"""));

        Assert.Null(ProcessInstanceCounter.TryExtractBrowserProfileDirectory(@"chrome.exe --incognito"));

        string tempBase = Path.Combine(Path.GetTempPath(), "AppProxyAcctMutex_" + Guid.NewGuid().ToString("N"));
        string exePath = Path.Combine(tempBase, "chrome.exe");
        string profileA = Path.Combine(tempBase, "data", "profiles", "Chrome", "accounts", "A");
        string profileB = Path.Combine(tempBase, "data", "profiles", "Chrome", "accounts", "B");

        try
        {
            using IDisposable? lockA = await ProcessInstanceCounter.AcquireLaunchLockAsync(
                exePath,
                customBaseDir: tempBase,
                timeout: TimeSpan.FromSeconds(2),
                profileDirScope: profileA);
            Assert.NotNull(lockA);

            // Different account profile scope must NOT be blocked by lockA
            using IDisposable? lockB = await ProcessInstanceCounter.AcquireLaunchLockAsync(
                exePath,
                customBaseDir: tempBase,
                timeout: TimeSpan.FromSeconds(2),
                profileDirScope: profileB);
            Assert.NotNull(lockB);

            // Same account profile scope MUST be blocked while lockA is held
            using IDisposable? duplicateA = await ProcessInstanceCounter.AcquireLaunchLockAsync(
                exePath,
                customBaseDir: tempBase,
                timeout: TimeSpan.FromMilliseconds(150),
                profileDirScope: profileA);
            Assert.Null(duplicateA);
        }
        finally
        {
            if (Directory.Exists(tempBase))
            {
                Directory.Delete(tempBase, recursive: true);
            }
        }
    }

    [Fact]
    public async Task LiveProcesses_ProfileScopedInstanceCounting_IsolatesDifferentBrowserAccounts()
    {
        if (!File.Exists(Csc64Path))
        {
            return;
        }

        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxyBrowserAcctScope_" + Guid.NewGuid().ToString("N"));
        string profileA = Path.Combine(tempRoot, "profiles", "Browser", "accounts", "AccA");
        string profileB = Path.Combine(tempRoot, "profiles", "Browser", "accounts", "AccB");
        Directory.CreateDirectory(profileA);
        Directory.CreateDirectory(profileB);

        string csPath = Path.Combine(tempRoot, "DummyBrowser.cs");
        string exePath = Path.Combine(tempRoot, "DummyBrowser.exe");
        string readyFile = Path.Combine(tempRoot, "ready.txt");

        Process? procA = null;
        try
        {
            File.WriteAllText(csPath, BuildDummyBrowserSource(), Encoding.UTF8);
            CompileWithCsc(csPath, exePath);

            procA = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--ready-file \"{readyFile}\" --user-data-dir=\"{profileA}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(procA);

            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            while (!File.Exists(readyFile) && DateTime.UtcNow < deadline)
            {
                await Task.Delay(30);
            }
            Assert.True(File.Exists(readyFile));

            // Global exe count sees 1 running instance, but profileB scope sees 0 and allows launch!
            Assert.Equal(1, ProcessInstanceCounter.CountRunningInstances(exePath));
            Assert.Equal(1, ProcessInstanceCounter.CountRunningInstances(exePath, profileDirScope: profileA));
            Assert.Equal(0, ProcessInstanceCounter.CountRunningInstances(exePath, profileDirScope: profileB));

            InstanceLimitCheckResult checkA = ProcessInstanceCounter.CheckCanLaunch(exePath, 1, "Browser · AccA", profileA);
            Assert.False(checkA.Allowed);
            Assert.Contains("该账户数据目录", checkA.BlockReason);

            InstanceLimitCheckResult checkB = ProcessInstanceCounter.CheckCanLaunch(exePath, 1, "Browser · AccB", profileB);
            Assert.True(checkB.Allowed);
        }
        finally
        {
            if (procA is not null)
            {
                try
                {
                    if (!procA.HasExited)
                    {
                        procA.Kill(entireProcessTree: true);
                        procA.WaitForExit(3000);
                    }
                }
                catch
                {
                }
                procA.Dispose();
            }

            try
            {
                if (Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    [Fact]
    public void CreateBrowserAccountDesktopShortcut_GeneratesShortcutWithAppAndAccountIds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyAcctShortcut_" + Guid.NewGuid().ToString("N"));
        string desktopDir = Path.Combine(tempDir, "Desktop");
        string baseDir = Path.Combine(tempDir, "AppBin");
        Directory.CreateDirectory(desktopDir);
        Directory.CreateDirectory(baseDir);

        try
        {
            string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            var app = new AppProfile
            {
                Id = Guid.Parse("11111111-2222-3333-4444-555555555555"),
                Name = "Chrome",
                ExePath = cmdExe
            };
            var account = new BrowserAccountProfile
            {
                Id = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                Name = "US / Work"
            };

            string shortcutPath = ShortcutResolver.CreateBrowserAccountDesktopShortcut(app, account, desktopDir, baseDir);
            Assert.True(File.Exists(shortcutPath));
            Assert.Equal("Chrome - US _ Work (AppProxy).lnk", Path.GetFileName(shortcutPath));

            var (targetPath, arguments, workDir, iconPath, iconIdx) = ShortcutResolver.InspectShortcutForTest(shortcutPath);
            Assert.Equal(Path.Combine(baseDir, "AppProxy.Bridge.exe"), targetPath, ignoreCase: true);
            Assert.Equal(
                "--launch-app-id 11111111-2222-3333-4444-555555555555 --account-id aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                arguments);
            Assert.Equal(baseDir, workDir, ignoreCase: true);
            Assert.Equal(cmdExe, iconPath, ignoreCase: true);
            Assert.Equal(0, iconIdx);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static string BuildDummyBrowserSource() => """
        using System;
        using System.Diagnostics;
        using System.IO;
        using System.Threading;

        internal static class Program
        {
            private static void Main(string[] args)
            {
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (args[i] == "--ready-file")
                    {
                        File.WriteAllText(args[i + 1], Process.GetCurrentProcess().Id.ToString());
                        break;
                    }
                }
                Thread.Sleep(20000);
            }
        }
        """;

    private static void CompileWithCsc(string csPath, string outExePath)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = Csc64Path,
            Arguments = $"/nologo /platform:x64 /optimize+ /target:winexe /out:\"{outExePath}\" \"{csPath}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        });
        Assert.NotNull(proc);
        string stdout = proc!.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(15000);
        Assert.True(proc.ExitCode == 0, $"csc failed ({proc.ExitCode}): {stdout}\n{stderr}");
    }
}
