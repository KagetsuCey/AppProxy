using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public enum ConfigRestoreMode
{
    Merge,
    ReplaceAll
}

public sealed record ConfigBackupPreview(
    int FormatVersion,
    DateTime ExportedAtUtc,
    string AppVersion,
    bool IsEncrypted,
    int? ProxyCount,
    int? AppCount,
    int? SubscriptionCount,
    int? RoutingRuleCount,
    int? StrategyGroupCount);

public sealed record ConfigBackupExportResult(
    string Json,
    int UnprotectedFailureCount);

public sealed record ConfigRestoreStats(
    int ProxiesAdded,
    int AppsAdded,
    int SubscriptionsAdded,
    int RulesAdded,
    int StrategyGroupsAdded,
    string? PreRestoreBackupPath);

/// <summary>
/// Cross-machine full configuration backup and restore service using AES-256-GCM + PBKDF2-SHA256
/// (600,000 iterations) so credentials never remain tied to a single Windows user's DPAPI key.
/// </summary>
public static class ConfigBackupService
{
    public const string FormatIdentifier = "AppProxy.ConfigBackup";
    public const int CurrentVersion = 1;
    public const int Pbkdf2Iterations = 600_000;
    public const int MaxBackupBytes = 16 * 1024 * 1024;
    private static readonly byte[] AadBytes = Encoding.UTF8.GetBytes("AppProxy.ConfigBackup.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class BackupEnvelope
    {
        [JsonPropertyName("format")]
        public string Format { get; set; } = FormatIdentifier;

        [JsonPropertyName("version")]
        public int Version { get; set; } = CurrentVersion;

        [JsonPropertyName("exportedAtUtc")]
        public DateTime ExportedAtUtc { get; set; } = DateTime.UtcNow;

        [JsonPropertyName("appVersion")]
        public string AppVersion { get; set; } = string.Empty;

        [JsonPropertyName("encrypted")]
        public bool Encrypted { get; set; }

        [JsonPropertyName("kdf")]
        public string? Kdf { get; set; }

        [JsonPropertyName("iterations")]
        public int? Iterations { get; set; }

        [JsonPropertyName("salt")]
        public string? Salt { get; set; }

        [JsonPropertyName("nonce")]
        public string? Nonce { get; set; }

        [JsonPropertyName("tag")]
        public string? Tag { get; set; }

        [JsonPropertyName("ciphertext")]
        public string? Ciphertext { get; set; }

        [JsonPropertyName("config")]
        public AppConfig? Config { get; set; }
    }

    public static ConfigBackupExportResult ExportToJson(
        AppConfig config,
        string? passphrase,
        string appVersion = "")
    {
        ArgumentNullException.ThrowIfNull(config);

        AppConfig clone = CredentialProtector.CloneConfig(config);
        int failedUnprotect = CredentialProtector.UnprotectConfigInPlace(clone);
        clone.EncryptCredentialsWithDpapi = false;

        var envelope = new BackupEnvelope
        {
            Format = FormatIdentifier,
            Version = CurrentVersion,
            ExportedAtUtc = DateTime.UtcNow,
            AppVersion = appVersion ?? string.Empty
        };

        if (string.IsNullOrEmpty(passphrase))
        {
            envelope.Encrypted = false;
            envelope.Config = clone;
            return new ConfigBackupExportResult(JsonSerializer.Serialize(envelope, JsonOptions), failedUnprotect);
        }

        byte[] plainBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(clone, JsonOptions));
        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] key = new byte[32];
        byte[] cipher = new byte[plainBytes.Length];
        byte[] tag = new byte[16];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, key, Pbkdf2Iterations, HashAlgorithmName.SHA256);
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plainBytes, cipher, tag, AadBytes);

            envelope.Encrypted = true;
            envelope.Kdf = "PBKDF2-SHA256";
            envelope.Iterations = Pbkdf2Iterations;
            envelope.Salt = Convert.ToBase64String(salt);
            envelope.Nonce = Convert.ToBase64String(nonce);
            envelope.Tag = Convert.ToBase64String(tag);
            envelope.Ciphertext = Convert.ToBase64String(cipher);
            return new ConfigBackupExportResult(JsonSerializer.Serialize(envelope, JsonOptions), failedUnprotect);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
            CryptographicOperations.ZeroMemory(passBytes);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static ConfigBackupPreview InspectBackupJson(string json)
    {
        BackupEnvelope env = ParseAndValidateEnvelope(json);
        return new ConfigBackupPreview(
            FormatVersion: env.Version,
            ExportedAtUtc: env.ExportedAtUtc,
            AppVersion: env.AppVersion ?? string.Empty,
            IsEncrypted: env.Encrypted,
            ProxyCount: env.Encrypted ? null : env.Config?.Proxies?.Count ?? 0,
            AppCount: env.Encrypted ? null : env.Config?.Apps?.Count ?? 0,
            SubscriptionCount: env.Encrypted ? null : env.Config?.Subscriptions?.Count ?? 0,
            RoutingRuleCount: env.Encrypted ? null : env.Config?.RoutingRules?.Count ?? 0,
            StrategyGroupCount: env.Encrypted ? null : env.Config?.StrategyGroups?.Count ?? 0);
    }

    public static AppConfig DecryptAndLoadConfig(string json, string? passphrase)
    {
        BackupEnvelope env = ParseAndValidateEnvelope(json);
        if (!env.Encrypted)
        {
            if (env.Config is null)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "备份文件缺少配置数据。",
                    "Backup file is missing configuration data."));
            }
            CredentialProtector.UnprotectConfigInPlace(env.Config);
            return env.Config;
        }

        if (string.IsNullOrEmpty(passphrase))
        {
            throw new InvalidDataException(AppLocalization.T(
                "此备份已加密，请输入解密口令。",
                "This backup is encrypted. Please enter the passphrase."));
        }

        if (string.IsNullOrEmpty(env.Salt) ||
            string.IsNullOrEmpty(env.Nonce) ||
            string.IsNullOrEmpty(env.Tag) ||
            string.IsNullOrEmpty(env.Ciphertext))
        {
            throw new InvalidDataException(AppLocalization.T(
                "加密备份字段不完整或已损坏。",
                "Encrypted backup envelope is incomplete or corrupted."));
        }

        int iterations = env.Iterations ?? Pbkdf2Iterations;
        if (iterations < 100_000 || iterations > 5_000_000)
        {
            throw new InvalidDataException(AppLocalization.T(
                "备份加密迭代参数超出安全范围。",
                "Backup KDF iteration count is out of supported range."));
        }

        byte[] salt, nonce, tag, cipher;
        try
        {
            salt = Convert.FromBase64String(env.Salt);
            nonce = Convert.FromBase64String(env.Nonce);
            tag = Convert.FromBase64String(env.Tag);
            cipher = Convert.FromBase64String(env.Ciphertext);
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException(AppLocalization.T(
                "加密备份 Base64 数据损坏。",
                "Encrypted backup data is corrupted."), ex);
        }

        if (salt.Length < 16 || nonce.Length != 12 || tag.Length != 16)
        {
            throw new InvalidDataException(AppLocalization.T(
                "加密备份参数长度无效。",
                "Encrypted backup parameters have invalid length."));
        }

        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
        byte[] key = new byte[32];
        byte[] plain = new byte[cipher.Length];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, key, iterations, HashAlgorithmName.SHA256);
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, cipher, tag, plain, AadBytes);
            string cfgJson = Encoding.UTF8.GetString(plain);
            AppConfig cfg = JsonSerializer.Deserialize<AppConfig>(cfgJson, JsonOptions)
                ?? throw new InvalidDataException(AppLocalization.T(
                    "解密后的配置数据为空。",
                    "Decrypted configuration payload is empty."));
            CredentialProtector.UnprotectConfigInPlace(cfg);
            return cfg;
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException(AppLocalization.T(
                "备份口令错误或文件已被篡改/损坏。",
                "Incorrect backup passphrase or corrupted/tampered backup file."), ex);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(AppLocalization.T(
                "解密后的配置 JSON 格式无效。",
                "Decrypted configuration JSON is invalid."), ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passBytes);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static ConfigRestoreStats ApplyRestore(
        AppConfig target,
        AppConfig imported,
        ConfigRestoreMode mode,
        string? preRestoreBackupPath = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(imported);

        target.Proxies ??= [];
        target.Subscriptions ??= [];
        target.StrategyGroups ??= [];
        target.Apps ??= [];
        target.RoutingRules ??= [];

        int proxiesAdded = 0, appsAdded = 0, subsAdded = 0, rulesAdded = 0, groupsAdded = 0;

        if (mode == ConfigRestoreMode.ReplaceAll)
        {
            string? localXray = target.XrayCorePath;
            bool localDpapi = target.EncryptCredentialsWithDpapi;

            target.Proxies = (imported.Proxies ?? []).Select(p => p.Clone()).ToList();
            target.Subscriptions = (imported.Subscriptions ?? []).Select(s => s.Clone()).ToList();
            target.StrategyGroups = (imported.StrategyGroups ?? []).Select(g => g.Clone()).ToList();
            target.Apps = (imported.Apps ?? []).Select(a => a.Clone()).ToList();
            target.RoutingRules = (imported.RoutingRules ?? []).Select(r => r.Clone()).ToList();

            target.TestProbeHost = string.IsNullOrWhiteSpace(imported.TestProbeHost) ? target.TestProbeHost : imported.TestProbeHost;
            target.TestProbePort = imported.TestProbePort is > 0 and <= 65535 ? imported.TestProbePort : target.TestProbePort;
            target.BypassGlobalTun = imported.BypassGlobalTun;
            target.SharedProxyPort = imported.SharedProxyPort is >= 1024 and <= 65535 ? imported.SharedProxyPort : target.SharedProxyPort;
            target.SharedProxyNodeId = imported.SharedProxyNodeId;
            target.SharedProxyBypassCn = imported.SharedProxyBypassCn;
            target.SharedProxyAllowLan = imported.SharedProxyAllowLan;
            target.SharedProxyRequireAuth = imported.SharedProxyRequireAuth;
            target.SharedProxyUsername = SanitizeUsername(imported.SharedProxyUsername);
            target.SharedProxyPassword = imported.SharedProxyPassword ?? string.Empty;
            target.SharedProxyAutoStart = imported.SharedProxyAutoStart;
            target.MinimizeToTrayOnClose = imported.MinimizeToTrayOnClose;
            target.XrayDownloadProxyId = imported.XrayDownloadProxyId;
            target.RulesDownloadProxyId = imported.RulesDownloadProxyId;
            target.UpdateCheckProxyId = imported.UpdateCheckProxyId;
            target.EncryptCredentialsWithDpapi = localDpapi;
            // Never accept an executable path from a cross-machine backup file.
            target.XrayCorePath = localXray;

            SanitizeRestoredReferences(target);

            proxiesAdded = target.Proxies.Count;
            subsAdded = target.Subscriptions.Count;
            groupsAdded = target.StrategyGroups.Count;
            appsAdded = target.Apps.Count;
            rulesAdded = target.RoutingRules.Count;
        }
        else
        {
            var proxyIds = target.Proxies.Select(p => p.Id).ToHashSet();
            foreach (ProxyProfile p in imported.Proxies ?? [])
            {
                if (p is not null && proxyIds.Add(p.Id))
                {
                    target.Proxies.Add(p.Clone());
                    proxiesAdded++;
                }
            }

            var subIds = target.Subscriptions.Select(s => s.Id).ToHashSet();
            foreach (ProxySubscription s in imported.Subscriptions ?? [])
            {
                if (s is not null && subIds.Add(s.Id))
                {
                    target.Subscriptions.Add(s.Clone());
                    subsAdded++;
                }
            }

            var groupIds = target.StrategyGroups.Select(g => g.Id).ToHashSet();
            foreach (ProxyStrategyGroup g in imported.StrategyGroups ?? [])
            {
                if (g is not null && groupIds.Add(g.Id))
                {
                    target.StrategyGroups.Add(g.Clone());
                    groupsAdded++;
                }
            }

            var appIds = target.Apps.Select(a => a.Id).ToHashSet();
            foreach (AppProfile a in imported.Apps ?? [])
            {
                if (a is not null && appIds.Add(a.Id))
                {
                    target.Apps.Add(a.Clone());
                    appsAdded++;
                }
            }

            var ruleIds = target.RoutingRules.Select(r => r.Id).ToHashSet();
            var ruleKeys = target.RoutingRules
                .Select(r => (r.Type, Pattern: r.Pattern.Trim().ToLowerInvariant()))
                .ToHashSet();
            foreach (RoutingRule r in imported.RoutingRules ?? [])
            {
                if (r is null) continue;
                var key = (r.Type, r.Pattern.Trim().ToLowerInvariant());
                if (ruleIds.Add(r.Id) && ruleKeys.Add(key))
                {
                    target.RoutingRules.Add(r.Clone());
                    rulesAdded++;
                }
            }

            SanitizeRestoredReferences(target);
        }

        return new ConfigRestoreStats(
            proxiesAdded,
            appsAdded,
            subsAdded,
            rulesAdded,
            groupsAdded,
            preRestoreBackupPath);
    }

    private static void SanitizeRestoredReferences(AppConfig target)
    {
        if (string.IsNullOrWhiteSpace(target.TestProbeHost) ||
            target.TestProbeHost.Trim().Length > 253 ||
            target.TestProbeHost.Trim().Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            target.TestProbeHost = "www.gstatic.com";
        }
        else
        {
            target.TestProbeHost = target.TestProbeHost.Trim();
        }

        target.Proxies = target.Proxies.Where(p => p is not null).ToList();
        target.Subscriptions = target.Subscriptions.Where(s => s is not null).ToList();
        target.StrategyGroups = target.StrategyGroups.Where(g => g is not null).ToList();
        target.Apps = target.Apps.Where(a => a is not null).ToList();

        var sanitizedRules = new List<RoutingRule>(target.RoutingRules.Count);
        foreach (RoutingRule? r in target.RoutingRules)
        {
            if (r is null || !RoutingRule.ValidatePattern(r.Type, r.Pattern, out string normalized, out _))
            {
                continue;
            }
            r.Pattern = normalized;
            if (r.Action != RoutingAction.Proxy)
            {
                r.TargetProxyId = null;
                r.TargetProxyName = string.Empty;
            }
            sanitizedRules.Add(r);
        }
        target.RoutingRules = sanitizedRules;

        var validProxyIds = target.Proxies.Select(p => p.Id).ToHashSet();
        var validGroupIds = target.StrategyGroups.Select(g => g.Id).ToHashSet();

        foreach (ProxyProfile p in target.Proxies)
        {
            if (p.UpstreamProxyId is Guid uid && !validProxyIds.Contains(uid))
            {
                p.UpstreamProxyId = null;
            }
            if (p.FailoverProxyId is Guid fid && !validProxyIds.Contains(fid))
            {
                p.FailoverProxyId = null;
            }
        }

        foreach (ProxySubscription s in target.Subscriptions)
        {
            if (s.FetchProxyId is Guid sid && !validProxyIds.Contains(sid))
            {
                s.FetchProxyId = null;
            }
        }

        foreach (AppProfile a in target.Apps)
        {
            if (a.ProxyProfileId is Guid pid && !validProxyIds.Contains(pid) && !validGroupIds.Contains(pid))
            {
                a.ProxyProfileId = null;
            }
            if (a.BrowserAccounts is not null)
            {
                foreach (BrowserAccountProfile acc in a.BrowserAccounts)
                {
                    if (acc?.ProxyProfileId is Guid apid && !validProxyIds.Contains(apid) && !validGroupIds.Contains(apid))
                    {
                        acc.ProxyProfileId = null;
                    }
                }
            }
        }

        foreach (RoutingRule r in target.RoutingRules)
        {
            if (r.TargetProxyId is Guid tid && !validProxyIds.Contains(tid) && !validGroupIds.Contains(tid))
            {
                r.TargetProxyId = null;
                r.TargetProxyName = string.Empty;
            }
        }

        if (target.SharedProxyNodeId is Guid sharedId && !validProxyIds.Contains(sharedId) && !validGroupIds.Contains(sharedId))
        {
            target.SharedProxyNodeId = null;
        }
        if (target.XrayDownloadProxyId is Guid xrayId && !validProxyIds.Contains(xrayId) && !validGroupIds.Contains(xrayId))
        {
            target.XrayDownloadProxyId = null;
        }
        if (target.RulesDownloadProxyId is Guid rulesId && !validProxyIds.Contains(rulesId) && !validGroupIds.Contains(rulesId))
        {
            target.RulesDownloadProxyId = null;
        }
        if (target.UpdateCheckProxyId is Guid updId && !validProxyIds.Contains(updId) && !validGroupIds.Contains(updId))
        {
            target.UpdateCheckProxyId = null;
        }

        foreach (ProxyStrategyGroup sg in target.StrategyGroups)
        {
            if (sg.SelectedProxyId is Guid selId && !validProxyIds.Contains(selId))
            {
                sg.SelectedProxyId = null;
            }
        }
        ProxyStrategyGroupService.SyncGroupActiveNames(target.StrategyGroups, target.Proxies);
    }

    private static string SanitizeUsername(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var sb = new StringBuilder(raw.Length);
        foreach (char ch in raw.Trim())
        {
            if (ch >= 0x21 && ch <= 0x7E && ch != ':')
            {
                sb.Append(ch);
            }
        }
        return sb.ToString();
    }

    private static BackupEnvelope ParseAndValidateEnvelope(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new InvalidDataException(AppLocalization.T("备份文件为空。", "Backup file is empty."));
        }
        if (Encoding.UTF8.GetByteCount(json) > MaxBackupBytes)
        {
            throw new InvalidDataException(AppLocalization.T("备份文件体积超出安全上限。", "Backup file exceeds safety size limit."));
        }

        BackupEnvelope? env;
        try
        {
            env = JsonSerializer.Deserialize<BackupEnvelope>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(AppLocalization.T("备份文件 JSON 格式无效。", "Invalid backup JSON format."), ex);
        }

        if (env is null || !string.Equals(env.Format, FormatIdentifier, StringComparison.Ordinal))
        {
            throw new InvalidDataException(AppLocalization.T(
                "不是有效的 AppProxy 完整配置备份文件。",
                "Not a valid AppProxy configuration backup file."));
        }
        if (env.Version != CurrentVersion)
        {
            throw new InvalidDataException(AppLocalization.T(
                $"不支持的备份格式版本: v{env.Version}",
                $"Unsupported backup format version: v{env.Version}"));
        }
        return env;
    }
}
