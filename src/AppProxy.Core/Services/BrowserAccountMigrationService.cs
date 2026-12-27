using System.IO;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record BrowserAccountMigrationResult(
    bool ConfigModified,
    int MigratedAppsCount,
    int MovedEntriesCount,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Migrates legacy browser app profiles (direct app-level proxy binding and root-level
/// browser data directory) into the account-based model (<c>account1</c>).
/// </summary>
public static class BrowserAccountMigrationService
{
    public const string DefaultMigratedAccountName = "account1";

    public static BrowserAccountMigrationResult MigrateIfNeeded(AppConfig config, string? customBaseDir = null)
    {
        ArgumentNullException.ThrowIfNull(config);

        bool configModified = false;
        int migratedAppsCount = 0;
        int movedEntriesCount = 0;
        var warnings = new List<string>();

        foreach (AppProfile app in config.Apps)
        {
            if (!app.IsBrowserApp)
            {
                continue;
            }

            string legacyProfileDir = AppPaths.GetAppProfileDirectory(
                app.GetEffectiveProfileRootName(),
                app.ExePath,
                customBaseDir);
            List<string> legacyEntries = GetLegacyEntries(legacyProfileDir);
            bool hasLegacyDiskData = legacyEntries.Count > 0;

            if (!app.LegacyProfileMigrated)
            {
                string beforeRoot = app.ProfileRootFolderName ?? string.Empty;
                string ensuredRoot = app.EnsureProfileRootFolderName();
                if (!string.Equals(beforeRoot, ensuredRoot, StringComparison.Ordinal))
                {
                    configModified = true;
                }

                if (app.IsolateProfileDir != true)
                {
                    app.IsolateProfileDir = true;
                    configModified = true;
                }

                if (app.BrowserAccounts.Count == 0 || hasLegacyDiskData)
                {
                    string folderName = app.GenerateUniqueAccountFolderName(DefaultMigratedAccountName);
                    bool hasNameCollision = app.BrowserAccounts.Any(a =>
                        string.Equals(a.Name?.Trim(), DefaultMigratedAccountName, StringComparison.OrdinalIgnoreCase));
                    string displayName = hasNameCollision ? folderName : DefaultMigratedAccountName;

                    var migratedAccount = new BrowserAccountProfile
                    {
                        Name = displayName,
                        ProfileFolderName = folderName,
                        ProxyProfileId = app.ProxyProfileId
                    };
                    app.BrowserAccounts.Insert(0, migratedAccount);

                    if (hasLegacyDiskData)
                    {
                        string targetDir = AppPaths.GetBrowserAccountProfileDirectory(app, migratedAccount, customBaseDir);
                        movedEntriesCount += MoveLegacyEntries(legacyEntries, targetDir, warnings);
                    }

                    app.ProxyProfileId = null;
                    migratedAppsCount++;
                    configModified = true;
                }
                else if (app.ProxyProfileId is not null)
                {
                    app.ProxyProfileId = null;
                    configModified = true;
                }

                app.LegacyProfileMigrated = true;
                configModified = true;
            }
            else
            {
                if (app.ProxyProfileId is not null)
                {
                    app.ProxyProfileId = null;
                    configModified = true;
                }

                if (app.IsolateProfileDir != true)
                {
                    app.IsolateProfileDir = true;
                    configModified = true;
                }

                if (hasLegacyDiskData)
                {
                    BrowserAccountProfile? existingAccount1 = app.BrowserAccounts.FirstOrDefault(a =>
                        string.Equals(a.GetEffectiveFolderName(), DefaultMigratedAccountName, StringComparison.OrdinalIgnoreCase));
                    if (existingAccount1 is not null)
                    {
                        string targetDir = AppPaths.GetBrowserAccountProfileDirectory(app, existingAccount1, customBaseDir);
                        movedEntriesCount += MoveLegacyEntries(legacyEntries, targetDir, warnings);
                    }
                }
            }
        }

        return new BrowserAccountMigrationResult(
            configModified,
            migratedAppsCount,
            movedEntriesCount,
            warnings);
    }

    private static List<string> GetLegacyEntries(string legacyProfileDir)
    {
        if (!Directory.Exists(legacyProfileDir))
        {
            return [];
        }

        try
        {
            return Directory.EnumerateFileSystemEntries(legacyProfileDir)
                .Where(entry => !string.Equals(
                    Path.GetFileName(entry),
                    AppPaths.AccountsFolderName,
                    StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static int MoveLegacyEntries(
        IReadOnlyList<string> legacyEntries,
        string targetDir,
        List<string> warnings)
    {
        try
        {
            Directory.CreateDirectory(targetDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warnings.Add(AppLocalization.T($"无法创建迁移目标目录 {targetDir}: {ex.Message}", $"Could not create migration folder {targetDir}: {ex.Message}"));
            return 0;
        }

        int moved = 0;
        foreach (string sourceEntry in legacyEntries)
        {
            string entryName = Path.GetFileName(sourceEntry);
            if (string.IsNullOrEmpty(entryName))
            {
                continue;
            }

            string destinationEntry = Path.Combine(targetDir, entryName);
            try
            {
                if (Directory.Exists(sourceEntry))
                {
                    if (!Directory.Exists(destinationEntry) && !File.Exists(destinationEntry))
                    {
                        Directory.Move(sourceEntry, destinationEntry);
                        moved++;
                    }
                }
                else if (File.Exists(sourceEntry))
                {
                    if (!File.Exists(destinationEntry) && !Directory.Exists(destinationEntry))
                    {
                        File.Move(sourceEntry, destinationEntry);
                        moved++;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add(AppLocalization.T($"未能移动 {sourceEntry} -> {destinationEntry}: {ex.Message}", $"Could not move {sourceEntry} -> {destinationEntry}: {ex.Message}"));
            }
        }

        return moved;
    }
}
