using System.IO;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class CredentialProtectorTests
{
    [Fact]
    public void ProtectAndTryUnprotect_RoundTrips_IsIdempotent_AndHandlesPlaintextAndTampering()
    {
        const string secret = "s3cr3t:p@ssw0rd!中文";
        string protectedValue = CredentialProtector.Protect(secret);
        Assert.StartsWith(CredentialProtector.Prefix, protectedValue, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, protectedValue, StringComparison.Ordinal);

        // Idempotent when already protected.
        Assert.Equal(protectedValue, CredentialProtector.Protect(protectedValue));

        Assert.True(CredentialProtector.TryUnprotect(protectedValue, out string roundTripped));
        Assert.Equal(secret, roundTripped);

        // Plaintext passthrough for backwards compatibility.
        Assert.True(CredentialProtector.TryUnprotect("plain-value", out string plain));
        Assert.Equal("plain-value", plain);

        // Empty passthrough.
        Assert.Equal(string.Empty, CredentialProtector.Protect(string.Empty));
        Assert.True(CredentialProtector.TryUnprotect(string.Empty, out string empty));
        Assert.Equal(string.Empty, empty);

        // Tampered ciphertext returns false gracefully.
        Assert.False(CredentialProtector.TryUnprotect(CredentialProtector.Prefix + "not-valid-base64!!!", out _));
        Assert.False(CredentialProtector.TryUnprotect(CredentialProtector.Prefix + Convert.ToBase64String([1, 2, 3, 4]), out _));
    }

    [Fact]
    public void ConfigService_DpapiEncryption_ProtectsDiskWithoutMutatingMemory_AndDecryptsOnLoad()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Dpapi_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");
        try
        {
            var svc = new ConfigService(cfgPath);
            var cfg = new AppConfig
            {
                EncryptCredentialsWithDpapi = true,
                SharedProxyPassword = "SharedSecretPassword!",
                Subscriptions =
                [
                    new ProxySubscription { Name = "Sub1", Url = "https://example.com/sub?token=SUPERSECRET" }
                ],
                Proxies =
                [
                    new ProxyProfile
                    {
                        Name = "SocksNode",
                        Protocol = ProxyProtocol.Socks5,
                        Host = "1.2.3.4",
                        Port = 1080,
                        Username = "user1",
                        Password = "MySocksPassword"
                    },
                    new ProxyProfile
                    {
                        Name = "VlessNode",
                        Protocol = ProxyProtocol.Vless,
                        Host = "v.example.com",
                        Port = 443,
                        Vless = new VlessSettings
                        {
                            Uuid = "11111111-2222-3333-4444-555555555555",
                            Security = "reality",
                            PublicKey = "MyRealityPublicKey123",
                            ShortId = "abcd1234"
                        }
                    }
                ]
            };

            svc.Save(cfg);

            // In-memory objects remain plaintext.
            Assert.Equal("MySocksPassword", cfg.Proxies[0].Password);
            Assert.Equal("11111111-2222-3333-4444-555555555555", cfg.Proxies[1].Vless!.Uuid);
            Assert.Equal("https://example.com/sub?token=SUPERSECRET", cfg.Subscriptions[0].Url);
            Assert.Equal("SharedSecretPassword!", cfg.SharedProxyPassword);

            // On-disk JSON contains ciphertext only.
            string rawDiskJson = File.ReadAllText(cfgPath);
            Assert.DoesNotContain("MySocksPassword", rawDiskJson, StringComparison.Ordinal);
            Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", rawDiskJson, StringComparison.Ordinal);
            Assert.DoesNotContain("MyRealityPublicKey123", rawDiskJson, StringComparison.Ordinal);
            Assert.DoesNotContain("SUPERSECRET", rawDiskJson, StringComparison.Ordinal);
            Assert.DoesNotContain("SharedSecretPassword!", rawDiskJson, StringComparison.Ordinal);
            Assert.Contains(CredentialProtector.Prefix, rawDiskJson, StringComparison.Ordinal);

            // Load decrypts seamlessly.
            AppConfig loaded = svc.Load();
            Assert.Equal(0, svc.LastLoadDecryptionFailures);
            Assert.True(loaded.EncryptCredentialsWithDpapi);
            Assert.Equal("MySocksPassword", loaded.Proxies[0].Password);
            Assert.Equal("11111111-2222-3333-4444-555555555555", loaded.Proxies[1].Vless!.Uuid);
            Assert.Equal("MyRealityPublicKey123", loaded.Proxies[1].Vless!.PublicKey);
            Assert.Equal("abcd1234", loaded.Proxies[1].Vless!.ShortId);
            Assert.Equal("https://example.com/sub?token=SUPERSECRET", loaded.Subscriptions[0].Url);
            Assert.Equal("SharedSecretPassword!", loaded.SharedProxyPassword);

            // Disabling encryption re-saves plaintext.
            loaded.EncryptCredentialsWithDpapi = false;
            svc.Save(loaded);
            string plainDiskJson = File.ReadAllText(cfgPath);
            Assert.Contains("MySocksPassword", plainDiskJson, StringComparison.Ordinal);
            Assert.DoesNotContain(CredentialProtector.Prefix, plainDiskJson, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ProxyBatchParser_ExportToJsonWithDpapi_RoundTripsOnSameUser()
    {
        var proxy = new ProxyProfile
        {
            Name = "Exported",
            Protocol = ProxyProtocol.Socks5,
            Host = "2.3.4.5",
            Port = 1080,
            Username = "u",
            Password = "ExportSecretPassword"
        };

        string encryptedJson = ProxyBatchParser.ExportToJson([proxy], encryptCredentials: true);
        Assert.DoesNotContain("ExportSecretPassword", encryptedJson, StringComparison.Ordinal);
        Assert.Contains(CredentialProtector.Prefix, encryptedJson, StringComparison.Ordinal);

        ProxyBatchParseResult parsed = ProxyBatchParser.Parse(encryptedJson);
        Assert.Empty(parsed.Errors);
        Assert.Single(parsed.Proxies);
        Assert.Equal("ExportSecretPassword", parsed.Proxies[0].Password);
    }

    [Fact]
    public Task MainViewModel_ShowsWarningStatusWhenDpapiDecryptionFails() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_DpapiWarn_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                string rawJson = """
                    {
                      "EncryptCredentialsWithDpapi": true,
                      "SharedProxyPassword": "dpapi:v1:invalid-base64!!!",
                      "Proxies": []
                    }
                    """;
                File.WriteAllText(cfgPath, rawJson);

                var svc = new ConfigService(cfgPath);
                using var vm = new AppProxy.UI.ViewModels.MainViewModel(svc, startBridgeDiscovery: false);
                Assert.True(svc.LastLoadDecryptionFailures > 0);
                Assert.True(
                    vm.StatusMessage.Contains("解密", StringComparison.Ordinal) ||
                    vm.StatusMessage.Contains("decrypted", StringComparison.OrdinalIgnoreCase),
                    $"Unexpected status message: {vm.StatusMessage}");
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });

    [Fact]
    public void ConfigService_PreservesUndecryptableDpapiBlobsAcrossSaveAndCreatesBackup()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_DpapiKeep_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string cfgPath = Path.Combine(tempDir, "config.json");
        try
        {
            const string badBlob = "dpapi:v1:invalid-base64!!!";
            Guid proxyId = Guid.NewGuid();
            string rawJson = $$"""
                {
                  "EncryptCredentialsWithDpapi": true,
                  "SharedProxyPassword": "{{badBlob}}",
                  "Proxies": [
                    {
                      "Id": "{{proxyId}}",
                      "Name": "P1",
                      "Protocol": "Socks5",
                      "Host": "127.0.0.1",
                      "Port": 1080,
                      "Password": "{{badBlob}}"
                    }
                  ]
                }
                """;
            File.WriteAllText(cfgPath, rawJson);

            var svc = new ConfigService(cfgPath);
            AppConfig loaded = svc.Load();
            Assert.Equal(2, svc.LastLoadDecryptionFailures);
            Assert.Equal(string.Empty, loaded.SharedProxyPassword);
            Assert.Equal(string.Empty, loaded.Proxies[0].Password);

            // Simulate closing the window and saving window bounds without touching credentials.
            loaded.WindowWidth = 1280;
            svc.Save(loaded);

            Assert.True(File.Exists(cfgPath + ".dpapi-backup"));
            string savedJson = File.ReadAllText(cfgPath);
            Assert.Contains($"\"SharedProxyPassword\": \"{badBlob}\"", savedJson, StringComparison.Ordinal);
            Assert.Contains($"\"Password\": \"{badBlob}\"", savedJson, StringComparison.Ordinal);

            // Replacing one credential clears only that preserved blob.
            loaded.SharedProxyPassword = "new-plain-password";
            svc.Save(loaded);
            string updatedJson = File.ReadAllText(cfgPath);
            Assert.DoesNotContain($"\"SharedProxyPassword\": \"{badBlob}\"", updatedJson, StringComparison.Ordinal);
            Assert.Contains($"\"Password\": \"{badBlob}\"", updatedJson, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
