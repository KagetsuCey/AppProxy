using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Views;
using Xunit;

namespace AppProxy.Tests;

public class ConfigBackupTests
{
    [Fact]
    public void ConfigBackupService_EncryptedRoundTrip_WrongPassAndTamperFailCleanly()
    {
        var proxy = new ProxyProfile
        {
            Name = "Secret-JP",
            Protocol = ProxyProtocol.Socks5,
            Host = "203.0.113.9",
            Port = 1080,
            Username = "alice",
            Password = "super-secret-password"
        };
        var sg = new ProxyStrategyGroup { Name = "Auto-JP", Mode = ProxyStrategyMode.UrlTest, SelectedProxyId = proxy.Id };
        var app = new AppProfile { Name = "Tool", ExePath = @"C:\Tools\tool.exe", ProxyProfileId = sg.Id };
        var sub = new ProxySubscription { Name = "MySub", Url = "https://example.com/sub?token=xyz", UpdateIntervalHours = 12 };
        var rule = new RoutingRule { Type = RoutingRuleType.DomainSuffix, Pattern = "openai.com", Action = RoutingAction.Proxy, TargetProxyId = proxy.Id };

        var source = new AppConfig
        {
            Proxies = [proxy],
            StrategyGroups = [sg],
            Apps = [app],
            Subscriptions = [sub],
            RoutingRules = [rule],
            EncryptCredentialsWithDpapi = true
        };

        // Simulate DPAPI-protected source config (must NOT leak dpapi:v1: into cross-machine backup).
        AppConfig dpapiWrapped = CredentialProtector.CloneWithProtectedCredentials(source);
        ConfigBackupExportResult exported = ConfigBackupService.ExportToJson(dpapiWrapped, "MyStrongPass!123", "v1.5.0");
        Assert.Equal(0, exported.UnprotectedFailureCount);
        Assert.DoesNotContain(CredentialProtector.Prefix, exported.Json, StringComparison.Ordinal);

        ConfigBackupPreview preview = ConfigBackupService.InspectBackupJson(exported.Json);
        Assert.True(preview.IsEncrypted);
        Assert.Equal("v1.5.0", preview.AppVersion);
        Assert.Null(preview.ProxyCount);

        // Correct passphrase restores everything in plaintext.
        AppConfig restored = ConfigBackupService.DecryptAndLoadConfig(exported.Json, "MyStrongPass!123");
        Assert.Single(restored.Proxies);
        Assert.Equal("super-secret-password", restored.Proxies[0].Password);
        Assert.Equal("https://example.com/sub?token=xyz", restored.Subscriptions[0].Url);
        Assert.Single(restored.StrategyGroups);
        Assert.Single(restored.Apps);
        Assert.Single(restored.RoutingRules);
        Assert.Equal(proxy.Id, restored.RoutingRules[0].TargetProxyId);

        // Wrong passphrase throws InvalidDataException.
        Assert.Throws<InvalidDataException>(() => ConfigBackupService.DecryptAndLoadConfig(exported.Json, "WrongPass"));

        // Tampered ciphertext throws InvalidDataException.
        JsonNode root = JsonNode.Parse(exported.Json)!;
        string origCipher = root["ciphertext"]!.GetValue<string>();
        byte[] raw = Convert.FromBase64String(origCipher);
        raw[0] ^= 0xFF;
        root["ciphertext"] = Convert.ToBase64String(raw);
        Assert.Throws<InvalidDataException>(() => ConfigBackupService.DecryptAndLoadConfig(root.ToJsonString(), "MyStrongPass!123"));
    }

    [Fact]
    public void ConfigBackupService_PlaintextRoundTrip_ShowsPreviewCounts()
    {
        var cfg = new AppConfig
        {
            Proxies = [new ProxyProfile { Name = "P1", Protocol = ProxyProtocol.Http, Host = "198.51.100.1", Port = 8080 }],
            RoutingRules = [new RoutingRule { Type = RoutingRuleType.DomainSuffix, Pattern = "example.com", Action = RoutingAction.Direct }]
        };
        ConfigBackupExportResult exported = ConfigBackupService.ExportToJson(cfg, passphrase: null, appVersion: "v1.5.0");
        ConfigBackupPreview preview = ConfigBackupService.InspectBackupJson(exported.Json);
        Assert.False(preview.IsEncrypted);
        Assert.Equal(1, preview.ProxyCount);
        Assert.Equal(1, preview.RoutingRuleCount);

        AppConfig loaded = ConfigBackupService.DecryptAndLoadConfig(exported.Json, null);
        Assert.Single(loaded.Proxies);
        Assert.Single(loaded.RoutingRules);
    }

    [Fact]
    public Task MainViewModel_ApplyRestoredConfig_SupportsMergeReplaceAndCreatesBackup() =>
        WpfTestHost.WithViewModelAsync((vm, cfgSvc) => WpfTestHost.WithBindingTraceGuard(() =>
        {
            var existingProxy = new ProxyProfile { Name = "Local", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
            vm.AddOrUpdateProxy(existingProxy);

            var importedProxy = new ProxyProfile { Name = "Imported", Protocol = ProxyProtocol.Http, Host = "203.0.113.5", Port = 8080 };
            var imported = new AppConfig
            {
                Proxies = [existingProxy.Clone(), importedProxy],
                StrategyGroups = [new ProxyStrategyGroup { Name = "Auto-Imported", Mode = ProxyStrategyMode.UrlTest }],
                RoutingRules = [new RoutingRule { Type = RoutingRuleType.DomainSuffix, Pattern = "openai.com", Action = RoutingAction.Proxy, TargetProxyId = importedProxy.Id }]
            };

            ConfigRestoreStats mergeStats = vm.ApplyRestoredConfig(imported, ConfigRestoreMode.Merge);
            Assert.Equal(1, mergeStats.ProxiesAdded);
            Assert.Equal(2, vm.Proxies.Count);
            Assert.NotNull(mergeStats.PreRestoreBackupPath);
            Assert.True(File.Exists(mergeStats.PreRestoreBackupPath!));

            ConfigRestoreStats replaceStats = vm.ApplyRestoredConfig(new AppConfig { Proxies = [importedProxy.Clone()] }, ConfigRestoreMode.ReplaceAll);
            Assert.Equal(1, replaceStats.ProxiesAdded);
            Assert.Single(vm.Proxies);
            Assert.Equal("Imported", vm.Proxies[0].Name);

            var dlg = new ConfigBackupDialog(vm);
            try
            {
                Assert.NotNull(dlg.FindName("EncryptCheck"));
                Assert.NotNull(dlg.FindName("RestoreBtn"));
            }
            finally { dlg.Close(); }
        }), seedEmptyConfig: true, prefix: "AppProxy_BackupUi_");

    [Fact]
    public void ConfigBackupService_ApplyRestore_IgnoresUntrustedXrayCorePathAndSanitizesUsername()
    {
        var target = new AppConfig
        {
            XrayCorePath = @"C:\Safe\xray.exe"
        };
        var imported = new AppConfig
        {
            XrayCorePath = @"C:\Windows\System32\cmd.exe",
            SharedProxyUsername = "bad:user name\r\n"
        };

        ConfigBackupService.ApplyRestore(target, imported, ConfigRestoreMode.ReplaceAll);
        Assert.Equal(@"C:\Safe\xray.exe", target.XrayCorePath);
        Assert.Equal("badusername", target.SharedProxyUsername);
    }
}
