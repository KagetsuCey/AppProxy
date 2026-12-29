using System.IO;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class ConfigServiceTests
{
    [Fact]
    public void DefaultConstructor_UsesAppRelativeDataConfigJson()
    {
        var service = new ConfigService();
        string expected = Path.Combine(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(AppContext.BaseDirectory)),
            "data",
            "config.json");
        Assert.Equal(expected, service.ConfigPath);
    }

    [Fact]
    public void Load_IgnoresLegacyRootConfigJson_InParentBaseDirectory()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyLegacyIgnoreTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            string legacyConfigPath = Path.Combine(tempDir, "config.json");
            File.WriteAllText(legacyConfigPath, """
                {
                  "IsDarkTheme": false,
                  "TestProbeHost": "legacy.example.com",
                  "TestProbePort": 8443,
                  "Proxies": [],
                  "Apps": []
                }
                """);

            string newConfigPath = AppPaths.GetConfigFilePath(tempDir);
            var service = new ConfigService(newConfigPath);
            AppConfig loaded = service.Load();

            Assert.True(loaded.IsDarkTheme);
            Assert.Equal("www.gstatic.com", loaded.TestProbeHost);
            Assert.Equal(80, loaded.TestProbePort);
            Assert.NotEmpty(loaded.Proxies);
            Assert.False(File.Exists(newConfigPath));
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
    public void SaveAndLoad_RoundTripsConfigurationInTargetDirectory()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyTests_" + Guid.NewGuid().ToString("N"));
        string configFile = Path.Combine(tempDir, "config.json");

        try
        {
            var service = new ConfigService(configFile);
            var proxy = new ProxyProfile
            {
                Name = "Test SOCKS5",
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = 10808,
                Username = "u1",
                Password = "p1"
            };
            var app = new AppProfile
            {
                Name = "curl",
                ExePath = @"C:\Windows\System32\curl.exe",
                Arguments = "https://example.com",
                ProxyProfileId = proxy.Id,
                RemoteDns = true,
                BypassLan = true,
                InjectChildren = false
            };

            var cfg = new AppConfig
            {
                IsDarkTheme = false,
                TestProbeHost = "example.org",
                TestProbePort = 443,
                Proxies = new List<ProxyProfile> { proxy },
                Apps = new List<AppProfile> { app }
            };

            service.Save(cfg);
            Assert.True(File.Exists(configFile));

            AppConfig loaded = service.Load();
            Assert.False(loaded.IsDarkTheme);
            Assert.Equal("example.org", loaded.TestProbeHost);
            Assert.Equal(443, loaded.TestProbePort);
            Assert.Single(loaded.Proxies);
            Assert.Equal("Test SOCKS5", loaded.Proxies[0].Name);
            Assert.Equal(10808, loaded.Proxies[0].Port);
            Assert.Single(loaded.Apps);
            Assert.Equal("curl", loaded.Apps[0].Name);
            Assert.Equal(proxy.Id, loaded.Apps[0].ProxyProfileId);
            Assert.False(loaded.Apps[0].InjectChildren);
            Assert.True(loaded.Apps[0].IgnoreSystemProxy);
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
    public void IgnoreSystemProxy_DefaultsToTrueForLegacyJson_AndRoundTripsFalse()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxySysProxyCfgTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string configFile = Path.Combine(tempDir, "config.json");

        try
        {
            // Legacy JSON without IgnoreSystemProxy field
            File.WriteAllText(configFile, """
                {
                  "IsDarkTheme": true,
                  "Proxies": [],
                  "Apps": [
                    {
                      "Name": "LegacyApp",
                      "ExePath": "C:\\Windows\\System32\\curl.exe"
                    }
                  ]
                }
                """);

            var service = new ConfigService(configFile);
            AppConfig loaded = service.Load();
            Assert.Single(loaded.Apps);
            Assert.True(loaded.Apps[0].IgnoreSystemProxy);
            Assert.True(loaded.Apps[0].Clone().IgnoreSystemProxy);

            loaded.Apps[0].IgnoreSystemProxy = false;
            Assert.False(loaded.Apps[0].Clone().IgnoreSystemProxy);

            service.Save(loaded);
            AppConfig reloaded = service.Load();
            Assert.Single(reloaded.Apps);
            Assert.False(reloaded.Apps[0].IgnoreSystemProxy);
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
    public void MaxInstances_DefaultsToOne_ClampsBelowOne_AndRoundTrips()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyMaxInstCfgTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string configFile = Path.Combine(tempDir, "config.json");

        try
        {
            // Legacy JSON without MaxInstances field + JSON with out-of-range value 0
            File.WriteAllText(configFile, """
                {
                  "IsDarkTheme": true,
                  "Proxies": [],
                  "Apps": [
                    {
                      "Name": "LegacyApp",
                      "ExePath": "C:\\Windows\\System32\\curl.exe"
                    },
                    {
                      "Name": "ZeroLimitApp",
                      "ExePath": "C:\\Windows\\System32\\curl.exe",
                      "MaxInstances": 0
                    }
                  ]
                }
                """);

            var service = new ConfigService(configFile);
            AppConfig loaded = service.Load();
            Assert.Equal(2, loaded.Apps.Count);
            Assert.Equal(1, loaded.Apps[0].MaxInstances);
            Assert.Equal(1, loaded.Apps[1].MaxInstances);

            loaded.Apps[0].MaxInstances = -3;
            Assert.Equal(1, loaded.Apps[0].MaxInstances);

            loaded.Apps[0].MaxInstances = 3;
            Assert.Equal(3, loaded.Apps[0].MaxInstances);
            Assert.Equal(3, loaded.Apps[0].Clone().MaxInstances);
            Assert.True(loaded.Apps[0].HasCustomMaxInstances);

            service.Save(loaded);
            AppConfig reloaded = service.Load();
            Assert.Equal(3, reloaded.Apps[0].MaxInstances);
            Assert.Equal(1, reloaded.Apps[1].MaxInstances);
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
    public void ConfigService_Save_AppliesAclBestEffortAndRoundTrips()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_CfgAclTest_" + Guid.NewGuid().ToString("N"));
        string cfgPath = Path.Combine(tempDir, "config.json");
        try
        {
            var svc = new ConfigService(cfgPath);
            var cfg = new AppConfig
            {
                IsDarkTheme = false,
                Proxies = [new ProxyProfile { Name = "Test", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 }]
            };

            svc.Save(cfg);
            Assert.True(File.Exists(cfgPath));

            AppConfig loaded = svc.Load();
            Assert.False(loaded.IsDarkTheme);
            Assert.Single(loaded.Proxies);
            Assert.Equal("Test", loaded.Proxies[0].Name);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempDir);
        }
    }
}
