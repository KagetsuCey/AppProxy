using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed class ConfigService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _configPath;
    private readonly string _mutexName;
    private readonly object _fileLock = new();
    private Dictionary<string, string> _preservedFailedBlobs = new(StringComparer.Ordinal);

    public string ConfigPath => _configPath;
    public int LastLoadDecryptionFailures { get; private set; }

    public ConfigService(string? customPath = null)
    {
        _configPath = !string.IsNullOrWhiteSpace(customPath)
            ? customPath
            : AppPaths.GetConfigFilePath();

        string normalized = Path.GetFullPath(_configPath).ToUpperInvariant();
        string hashHex = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
        _mutexName = $@"Local\AppProxy_Cfg_{hashHex}";
    }

    private T WithFileMutex<T>(Func<T> action)
    {
        lock (_fileLock)
        {
            using var mutex = new Mutex(initiallyOwned: false, _mutexName);
            bool acquired = false;
            try
            {
                try
                {
                    acquired = mutex.WaitOne(TimeSpan.FromSeconds(5));
                }
                catch (AbandonedMutexException)
                {
                    acquired = true;
                }

                if (!acquired)
                {
                    throw new TimeoutException($"Timed out waiting for configuration file lock: {_configPath}");
                }

                return action();
            }
            finally
            {
                if (acquired)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                }
            }
        }
    }

    public AppConfig Load()
    {
        return WithFileMutex(() =>
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    if (!File.Exists(_configPath))
                    {
                        return CreateDefaultConfig();
                    }

                    string json = File.ReadAllText(_configPath);
                    var cfg = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                    if (cfg is null)
                    {
                        LastLoadDecryptionFailures = 0;
                        return CreateDefaultConfig();
                    }

                    var failedBlobs = new Dictionary<string, string>(StringComparer.Ordinal);
                    LastLoadDecryptionFailures = CredentialProtector.UnprotectConfigInPlace(cfg, failedBlobs);
                    _preservedFailedBlobs = failedBlobs;
                    return cfg;
                }
                catch (JsonException)
                {
                    TryBackupCorruptConfig();
                    return CreateDefaultConfig();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt < 2)
                    {
                        Thread.Sleep(40);
                        continue;
                    }
                    throw;
                }
            }

            return CreateDefaultConfig();
        });
    }

    private void TryBackupCorruptConfig()
    {
        try
        {
            if (File.Exists(_configPath) && new FileInfo(_configPath).Length > 0)
            {
                string corruptPath = _configPath + ".corrupt";
                File.Copy(_configPath, corruptPath, overwrite: true);
                TryRestrictFileToCurrentUser(corruptPath);
            }
        }
        catch
        {
        }
    }

    public void Save(AppConfig config)
    {
        WithFileMutex(() =>
        {
            string? dir = Path.GetDirectoryName(_configPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            if (_preservedFailedBlobs.Count > 0 && File.Exists(_configPath))
            {
                try
                {
                    string backupPath = _configPath + ".dpapi-backup";
                    if (!File.Exists(backupPath))
                    {
                        File.Copy(_configPath, backupPath, overwrite: false);
                        TryRestrictFileToCurrentUser(backupPath);
                    }
                }
                catch
                {
                }
            }

            AppConfig toPersist = config.EncryptCredentialsWithDpapi
                ? CredentialProtector.CloneWithProtectedCredentials(config)
                : (_preservedFailedBlobs.Count > 0 ? CredentialProtector.CloneConfig(config) : config);
            if (_preservedFailedBlobs.Count > 0)
            {
                CredentialProtector.RestorePreservedFailedBlobs(toPersist, _preservedFailedBlobs);
            }
            string json = JsonSerializer.Serialize(toPersist, JsonOptions);
            string tempPath = $"{_configPath}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllText(tempPath, json);
                TryRestrictFileToCurrentUser(tempPath);
                File.Move(tempPath, _configPath, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }

            return true;
        });
    }

    public string? TryComputeFileHash()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (!File.Exists(_configPath))
                {
                    return null;
                }

                using var fs = new FileStream(
                    _configPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                return Convert.ToHexString(SHA256.HashData(fs));
            }
            catch (IOException) when (attempt < 2)
            {
                Thread.Sleep(25);
            }
            catch
            {
                return null;
            }
        }
        return null;
    }

    public static void TryRestrictFileToCurrentUser(string path)
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return;
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? currentUser = identity.User;
            if (currentUser is null) return;

            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                currentUser,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
        catch
        {
            // Best-effort hardening: never break saves on non-NTFS volumes or restricted environments.
        }
    }

    private static AppConfig CreateDefaultConfig() => new()
    {
        IsDarkTheme = true,
        Proxies = new List<ProxyProfile>
        {
            new()
            {
                Name = "Local SOCKS5 (1080)",
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = 1080
            },
            new()
            {
                Name = "Local HTTP (7890)",
                Protocol = ProxyProtocol.Http,
                Host = "127.0.0.1",
                Port = 7890
            }
        }
    };
}
