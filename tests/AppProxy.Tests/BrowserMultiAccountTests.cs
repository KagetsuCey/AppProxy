using System.Diagnostics;
using System.IO;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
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
    public void BridgeLaunchRequest_PreservesRootFolderAcrossAppRename_AndResolvesUserSuppliedProfileScope()
    {
        string baseDir = @"D:\Portable\AppProxy";
        var proxy = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };

        var chromeApp = new AppProfile
        {
            Name = "Chrome",
            ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ProfileRootFolderName = "Chrome"
        };

        // Rename display name after ProfileRootFolderName has already been locked
        chromeApp.Name = "Chrome Work Renamed";

        // Browsers do not allow direct launch without an account
        Assert.Throws<InvalidOperationException>(() =>
            BridgeLaunchRequest.FromAppProfile(
                chromeApp,
                account: null,
                proxy,
                bypassGlobalTun: true,
                preferredOutboundInterface: null,
                xrayCorePath: null,
                baseDir: baseDir));

        // Non-browser isolated app preserves ProfileRootFolderName across display name renames
        var isolatedApp = new AppProfile
        {
            Name = "MyElectron",
            ExePath = @"C:\Apps\MyElectronApp\my-electron.exe",
            IsolateProfileDir = true,
            ProfileRootFolderName = "MyElectron"
        };
        isolatedApp.Name = "MyElectron Renamed";

        BridgeLaunchRequest defaultReq = BridgeLaunchRequest.FromAppProfile(
            isolatedApp,
            account: null,
            proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            baseDir: baseDir);

        Assert.Equal("MyElectron", defaultReq.ProfileRootFolderName);
        Assert.Equal(@"D:\Portable\AppProxy\data\profiles\MyElectron", defaultReq.ResolveEffectiveProfileDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\profiles\MyElectron\accounts", defaultReq.ResolveExcludedProfileSubtree(baseDir));
        Assert.Null(defaultReq.ResolveInstanceProfileScope(baseDir));

        // Account with user-supplied --user-data-dir in ExtraArguments must scope instance counting to that custom dir
        var customChromeAcc = new BrowserAccountProfile
        {
            Name = "CustomDir",
            ProfileFolderName = "CustomDir",
            ProxyProfileId = proxy.Id,
            ExtraArguments = @"--user-data-dir=""D:\CustomChromeData\User1"""
        };

        BridgeLaunchRequest customChromeReq = BridgeLaunchRequest.FromAppProfile(
            chromeApp,
            customChromeAcc,
            proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            baseDir: baseDir);

        Assert.Equal(@"D:\CustomChromeData\User1", customChromeReq.ResolveInstanceProfileScope(baseDir));
        Assert.Null(customChromeReq.ResolveExcludedProfileSubtree(baseDir));

        // Firefox account with user-supplied -profile in Arguments
        var firefoxApp = new AppProfile
        {
            Name = "Firefox",
            ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
            ProfileRootFolderName = "Firefox"
        };
        var customFfAcc = new BrowserAccountProfile
        {
            Name = "CustomFF",
            ProfileFolderName = "CustomFF",
            ProxyProfileId = proxy.Id,
            ExtraArguments = @"-profile ""D:\CustomFFData\Prof1"""
        };
        BridgeLaunchRequest customFfReq = BridgeLaunchRequest.FromAppProfile(
            firefoxApp,
            customFfAcc,
            proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null,
            baseDir: baseDir);

        Assert.Equal(@"D:\CustomFFData\Prof1", customFfReq.ResolveInstanceProfileScope(baseDir));
    }

    [Fact]
    public void BrowserAccountMigrationService_MigratesLegacyBrowserAndDiskDataToAccount1_Idempotently()
    {
        string tempBase = Path.Combine(Path.GetTempPath(), "AppProxyLegacyMigrate_" + Guid.NewGuid().ToString("N"));
        string legacyDir = Path.Combine(tempBase, "data", "profiles", "Chrome");
        string defaultSubdir = Path.Combine(legacyDir, "Default");
        Directory.CreateDirectory(defaultSubdir);
        File.WriteAllText(Path.Combine(legacyDir, "Local State"), "{\"os_crypt\":true}");
        File.WriteAllText(Path.Combine(defaultSubdir, "Preferences"), "{\"profile\":\"legacy\"}");

        try
        {
            var proxy = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
            var chromeApp = new AppProfile
            {
                Name = "Chrome",
                ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                ProxyProfileId = proxy.Id,
                IsolateProfileDir = null,
                LegacyProfileMigrated = false
            };

            var config = new AppConfig
            {
                Proxies = [proxy],
                Apps = [chromeApp]
            };

            BrowserAccountMigrationResult first = BrowserAccountMigrationService.MigrateIfNeeded(config, tempBase);
            Assert.True(first.ConfigModified);
            Assert.Equal(1, first.MigratedAppsCount);
            Assert.Equal(2, first.MovedEntriesCount);
            Assert.Empty(first.Warnings);

            Assert.True(chromeApp.LegacyProfileMigrated);
            Assert.True(chromeApp.IsolateProfileDir);
            Assert.Null(chromeApp.ProxyProfileId);
            Assert.Equal("Chrome", chromeApp.ProfileRootFolderName);
            BrowserAccountProfile migratedAcc = Assert.Single(chromeApp.BrowserAccounts);
            Assert.Equal("account1", migratedAcc.Name);
            Assert.Equal("account1", migratedAcc.ProfileFolderName);
            Assert.Equal(proxy.Id, migratedAcc.ProxyProfileId);

            string account1Dir = AppPaths.GetBrowserAccountProfileDirectory(chromeApp, migratedAcc, tempBase);
            Assert.True(File.Exists(Path.Combine(account1Dir, "Local State")));
            Assert.True(File.Exists(Path.Combine(account1Dir, "Default", "Preferences")));
            Assert.False(File.Exists(Path.Combine(legacyDir, "Local State")));
            Assert.False(Directory.Exists(defaultSubdir));

            // Re-running migration is a strict no-op
            BrowserAccountMigrationResult second = BrowserAccountMigrationService.MigrateIfNeeded(config, tempBase);
            Assert.False(second.ConfigModified);
            Assert.Equal(0, second.MigratedAppsCount);
            Assert.Equal(0, second.MovedEntriesCount);
            Assert.Single(chromeApp.BrowserAccounts);

            // Deleting account1 and re-running migration must NOT resurrect account1
            chromeApp.BrowserAccounts.Clear();
            BrowserAccountMigrationResult third = BrowserAccountMigrationService.MigrateIfNeeded(config, tempBase);
            Assert.False(third.ConfigModified);
            Assert.Empty(chromeApp.BrowserAccounts);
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
    public void BrowserAccountMigrationService_PreservesExistingAccounts_WhenMigratingRemainingLegacyDiskData()
    {
        string tempBase = Path.Combine(Path.GetTempPath(), "AppProxyMixedMigrate_" + Guid.NewGuid().ToString("N"));
        string legacyDir = Path.Combine(tempBase, "data", "profiles", "Edge");
        string workDir = Path.Combine(legacyDir, "accounts", "Work");
        Directory.CreateDirectory(workDir);
        File.WriteAllText(Path.Combine(workDir, "WorkCookie"), "keep");
        File.WriteAllText(Path.Combine(legacyDir, "Local State"), "legacy-root-state");

        try
        {
            var proxy1 = new ProxyProfile { Name = "US", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1081 };
            var proxy2 = new ProxyProfile { Name = "JP", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1082 };

            var edgeWithLegacyDisk = new AppProfile
            {
                Name = "Edge",
                ExePath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                ProxyProfileId = proxy1.Id,
                ProfileRootFolderName = "Edge",
                LegacyProfileMigrated = false
            };
            edgeWithLegacyDisk.BrowserAccounts.Add(new BrowserAccountProfile
            {
                Name = "Work",
                ProfileFolderName = "Work",
                ProxyProfileId = proxy2.Id
            });

            // Browser that already has accounts and NO legacy disk files should NOT get an empty account1
            var firefoxClean = new AppProfile
            {
                Name = "Firefox",
                ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
                ProxyProfileId = proxy1.Id,
                ProfileRootFolderName = "Firefox",
                LegacyProfileMigrated = false
            };
            firefoxClean.BrowserAccounts.Add(new BrowserAccountProfile
            {
                Name = "Personal",
                ProfileFolderName = "Personal",
                ProxyProfileId = proxy2.Id
            });

            var config = new AppConfig
            {
                Proxies = [proxy1, proxy2],
                Apps = [edgeWithLegacyDisk, firefoxClean]
            };

            BrowserAccountMigrationResult result = BrowserAccountMigrationService.MigrateIfNeeded(config, tempBase);
            Assert.True(result.ConfigModified);
            Assert.Equal(1, result.MigratedAppsCount);
            Assert.Equal(1, result.MovedEntriesCount);

            Assert.Equal(2, edgeWithLegacyDisk.BrowserAccounts.Count);
            Assert.Equal("account1", edgeWithLegacyDisk.BrowserAccounts[0].Name);
            Assert.Equal(proxy1.Id, edgeWithLegacyDisk.BrowserAccounts[0].ProxyProfileId);
            Assert.Equal("Work", edgeWithLegacyDisk.BrowserAccounts[1].Name);
            Assert.Null(edgeWithLegacyDisk.ProxyProfileId);
            Assert.True(File.Exists(Path.Combine(legacyDir, "accounts", "account1", "Local State")));
            Assert.True(File.Exists(Path.Combine(workDir, "WorkCookie")));

            Assert.Single(firefoxClean.BrowserAccounts);
            Assert.Equal("Personal", firefoxClean.BrowserAccounts[0].Name);
            Assert.Null(firefoxClean.ProxyProfileId);
            Assert.True(firefoxClean.LegacyProfileMigrated);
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
    public async Task BrowserApp_RejectsDirectLaunchWithoutAccount_AcrossLauncherAndProtocol()
    {
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyBrowserReject_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string fakeChromeExe = Path.Combine(tempDir, "chrome.exe");
        File.Copy(cmdExe, fakeChromeExe);

        try
        {
            var proxy = new ProxyProfile { Name = "HK", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
            var chromeApp = new AppProfile
            {
                Name = "Chrome",
                ExePath = fakeChromeExe
            };
            Assert.True(chromeApp.RequiresBrowserAccount);
            Assert.False(chromeApp.CanDirectLaunch);
            Assert.True(chromeApp.ShowBrowserAccountsPanel);
            Assert.True(chromeApp.ShowBrowserEmptyAccountPrompt);

            using var launcher = new AppLauncherService();
            var (ok, pid, message) = await launcher.LaunchAppAsync(chromeApp, proxy, account: null);
            Assert.False(ok);
            Assert.Equal(0u, pid);
            Assert.Contains("不支持直接启动", message);
            Assert.Contains("账户", message);

            var firefoxApp = new AppProfile
            {
                Name = "Firefox",
                ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe"
            };
            Assert.Throws<InvalidOperationException>(() =>
                BridgeLaunchRequest.FromAppProfile(
                    firefoxApp,
                    account: null,
                    proxy,
                    bypassGlobalTun: true,
                    preferredOutboundInterface: null,
                    xrayCorePath: null));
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
    public void IsPathUnderDirectory_MatchesNestedPathsAndRejectsSiblingPrefixes()
    {
        string root = ProcessInstanceCounter.NormalizePath(@"D:\Portable\AppProxy\data\profiles\Chrome\accounts");

        Assert.True(ProcessInstanceCounter.IsPathUnderDirectory(
            @"D:\Portable\AppProxy\data\profiles\Chrome\accounts",
            root,
            null));
        Assert.True(ProcessInstanceCounter.IsPathUnderDirectory(
            @"D:\Portable\AppProxy\data\profiles\Chrome\accounts\Work",
            root,
            null));
        Assert.True(ProcessInstanceCounter.IsPathUnderDirectory(
            @"d:\portable\appproxy\data\profiles\chrome\accounts\Work\Sub",
            root,
            null));

        Assert.False(ProcessInstanceCounter.IsPathUnderDirectory(
            @"D:\Portable\AppProxy\data\profiles\Chrome\accounts_backup\Work",
            root,
            null));
        Assert.False(ProcessInstanceCounter.IsPathUnderDirectory(
            @"D:\Portable\AppProxy\data\profiles\Chrome",
            root,
            null));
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
        string defaultProfile = Path.Combine(tempRoot, "profiles", "Browser");
        string accountsRoot = Path.Combine(defaultProfile, "accounts");
        string profileA = Path.Combine(accountsRoot, "AccA");
        string profileB = Path.Combine(accountsRoot, "AccB");
        Directory.CreateDirectory(profileA);
        Directory.CreateDirectory(profileB);

        string csPath = Path.Combine(tempRoot, "DummyBrowser.cs");
        string exePath = Path.Combine(tempRoot, "DummyBrowser.exe");
        string readyFile = Path.Combine(tempRoot, "ready.txt");
        string unproxiedReadyFile = Path.Combine(tempRoot, "ready_unproxied.txt");

        Process? procA = null;
        Process? procUnproxied = null;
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

            // Default app entry excluding accounts subtree ignores AccA and allows launching default entry
            InstanceLimitCheckResult checkDefaultWhileAccARunning = ProcessInstanceCounter.CheckCanLaunch(
                exePath,
                1,
                "Browser",
                profileDirScope: null,
                excludeProfileSubtree: accountsRoot);
            Assert.True(checkDefaultWhileAccARunning.Allowed);
            Assert.Equal(0, checkDefaultWhileAccARunning.RunningCount);

            // An unproxied browser instance (no --user-data-dir flag) MUST still be counted and blocked by default app check
            procUnproxied = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--ready-file \"{unproxiedReadyFile}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(procUnproxied);

            DateTime unproxiedDeadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            while (!File.Exists(unproxiedReadyFile) && DateTime.UtcNow < unproxiedDeadline)
            {
                await Task.Delay(30);
            }
            Assert.True(File.Exists(unproxiedReadyFile));

            InstanceLimitCheckResult checkDefaultWithUnproxied = ProcessInstanceCounter.CheckCanLaunch(
                exePath,
                1,
                "Browser",
                profileDirScope: null,
                excludeProfileSubtree: accountsRoot);
            Assert.False(checkDefaultWithUnproxied.Allowed);
            Assert.Equal(1, checkDefaultWithUnproxied.RunningCount);
        }
        finally
        {
            foreach (Process? p in new[] { procA, procUnproxied })
            {
                if (p is null) continue;
                try
                {
                    if (!p.HasExited)
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(3000);
                    }
                }
                catch
                {
                }
                p.Dispose();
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
