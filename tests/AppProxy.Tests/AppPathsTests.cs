using System.IO;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class AppPathsTests
{
    [Fact]
    public void DataAndSubdirectories_ResolveUnderRelativeDataFolder()
    {
        string baseDir = @"D:\Portable\AppProxy\";

        Assert.Equal(@"D:\Portable\AppProxy", AppPaths.ResolveBaseDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data", AppPaths.GetDataDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\config.json", AppPaths.GetConfigFilePath(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\profiles", AppPaths.GetProfilesDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\logs", AppPaths.GetLogsDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\logs\AppProxy.UI.crash.log", AppPaths.GetCrashLogFilePath(AppPaths.UiCrashLogFileName, baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\data\logs\AppProxy.Bridge.crash.log", AppPaths.GetCrashLogFilePath(AppPaths.BridgeCrashLogFileName, baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\native", AppPaths.GetNativeDirectory(baseDir));
        Assert.Equal(@"D:\Portable\AppProxy\AppProxy.Bridge.exe", AppPaths.GetBridgeExePath(baseDir));
    }

    [Fact]
    public void GetAppProfileDirectory_SanitizesInvalidCharactersAndHandlesEmptyNames()
    {
        string baseDir = @"D:\Portable\AppProxy";

        Assert.Equal(
            @"D:\Portable\AppProxy\data\profiles\Edge _ Work",
            AppPaths.GetAppProfileDirectory("Edge / Work", null, baseDir));

        Assert.Equal(
            @"D:\Portable\AppProxy\data\profiles\msedge",
            AppPaths.GetAppProfileDirectory("   ", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", baseDir));

        Assert.Equal(
            @"D:\Portable\AppProxy\data\profiles\DefaultApp",
            AppPaths.GetAppProfileDirectory("...", null, baseDir));
    }

    [Fact]
    public void EnsureDataDirectoryExists_CreatesDataFolderInBaseDirectory()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyPathsTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            string dataDir = AppPaths.EnsureDataDirectoryExists(tempDir);
            Assert.Equal(Path.Combine(tempDir, "data"), dataDir);
            Assert.True(Directory.Exists(dataDir));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData("CON", "_CON")]
    [InlineData("nul", "_nul")]
    [InlineData("COM1", "_COM1")]
    [InlineData("LPT9", "_LPT9")]
    [InlineData("con.txt", "_con.txt")]
    [InlineData("AUX.profile", "_AUX.profile")]
    [InlineData("Chrome", "Chrome")]
    [InlineData("CONSOLE", "CONSOLE")]
    [InlineData("MyApp_01", "MyApp_01")]
    public void AppPaths_SanitizeDirectoryName_EscapesReservedWindowsNames(string input, string expected)
    {
        Assert.Equal(expected, AppPaths.SanitizeDirectoryName(input));
    }
}
