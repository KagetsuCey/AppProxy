using System.IO;
using System.Reflection;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class ShortcutResolverTests
{
    [Fact]
    public void ResolveInputPath_DirectExe_ReturnsNormalizedTarget()
    {
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        ResolvedAppTarget resolved = ShortcutResolver.ResolveInputPath(cmdExe);

        Assert.True(resolved.Ok);
        Assert.Equal("cmd", resolved.DisplayName);
        Assert.Equal(cmdExe, resolved.TargetExePath);
        Assert.Equal(string.Empty, resolved.Arguments);
        Assert.Equal(Environment.SystemDirectory, resolved.WorkingDirectory);
    }

    [Fact]
    public void ResolveLnkShortcut_ExtractsTargetArgumentsWorkingDirAndFriendlyName()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyShortcutTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            string customWorkDir = Path.GetTempPath().TrimEnd('\\');
            string lnkPath = Path.Combine(tempDir, "My Custom Terminal.lnk");

            ShortcutResolver.CreateShortcutForTest(
                lnkPath,
                cmdExe,
                arguments: "/k echo hello",
                workingDirectory: customWorkDir);

            ResolvedAppTarget resolved = ShortcutResolver.ResolveInputPath(lnkPath);

            Assert.True(resolved.Ok, resolved.Error);
            Assert.Equal("My Custom Terminal", resolved.DisplayName);
            Assert.Equal(cmdExe, resolved.TargetExePath, ignoreCase: true);
            Assert.Equal("/k echo hello", resolved.Arguments);
            Assert.Equal(customWorkDir, resolved.WorkingDirectory, ignoreCase: true);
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
    public void ResolveLnkShortcut_SquirrelUpdateExe_ResolvesActualAppExecutable()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxySquirrelTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            string updateExe = Path.Combine(tempDir, "Update.exe");
            File.WriteAllBytes(updateExe, new byte[] { 0x4D, 0x5A });

            string appVersionDir = Path.Combine(tempDir, "app-1.2.3");
            Directory.CreateDirectory(appVersionDir);
            string realAppExe = Path.Combine(appVersionDir, "DemoElectron.exe");
            File.WriteAllBytes(realAppExe, new byte[] { 0x4D, 0x5A });

            string lnkPath = Path.Combine(tempDir, "DemoElectron.lnk");
            ShortcutResolver.CreateShortcutForTest(
                lnkPath,
                updateExe,
                arguments: "--processStart DemoElectron.exe --process-start-args \"--proxy-test\"",
                workingDirectory: tempDir);

            ResolvedAppTarget resolved = ShortcutResolver.ResolveInputPath(lnkPath);

            Assert.True(resolved.Ok, resolved.Error);
            Assert.Equal("DemoElectron", resolved.DisplayName);
            Assert.Equal(realAppExe, resolved.TargetExePath, ignoreCase: true);
            Assert.Equal("--proxy-test", resolved.Arguments);
            Assert.Equal(appVersionDir, resolved.WorkingDirectory, ignoreCase: true);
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
    public void ResolveInputPath_NonExecutableFileOrShortcutToTxt_ReturnsFailure()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyShortcutInvalid_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            string txtFile = Path.Combine(tempDir, "readme.txt");
            File.WriteAllText(txtFile, "hello");

            ResolvedAppTarget directTxt = ShortcutResolver.ResolveInputPath(txtFile);
            Assert.False(directTxt.Ok);

            string lnkToTxt = Path.Combine(tempDir, "Readme Shortcut.lnk");
            ShortcutResolver.CreateShortcutForTest(lnkToTxt, txtFile);

            ResolvedAppTarget shortcutTxt = ShortcutResolver.ResolveInputPath(lnkToTxt);
            Assert.False(shortcutTxt.Ok);
            Assert.Contains(".exe", shortcutTxt.Error ?? string.Empty);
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
    public void CreateAppDesktopShortcut_GeneratesShortcutPointingToBridgeWithAppId()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxyDesktopShortcut_" + Guid.NewGuid().ToString("N"));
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
                Name = "Edge / Browser",
                ExePath = cmdExe
            };

            string shortcutPath = ShortcutResolver.CreateAppDesktopShortcut(app, desktopDir, baseDir);
            Assert.True(File.Exists(shortcutPath));
            Assert.Equal("Edge _ Browser (AppProxy).lnk", Path.GetFileName(shortcutPath));

            var (targetPath, arguments, workDir, iconPath, iconIdx) = ShortcutResolver.InspectShortcutForTest(shortcutPath);
            Assert.Equal(Path.Combine(baseDir, "AppProxy.Bridge.exe"), targetPath, ignoreCase: true);
            Assert.Equal("--launch-app-id 11111111-2222-3333-4444-555555555555", arguments);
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

    [Theory]
    [InlineData(@"..\..\evil.exe")]
    [InlineData(@"..\app-1.0\evil.exe")]
    [InlineData(@"sub\evil.exe")]
    [InlineData(@"sub/evil.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    public void ShortcutResolver_TryResolveSquirrelTarget_RejectsTraversalAndRootedExeNames(string maliciousExeName)
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxy_SquirrelTest_" + Guid.NewGuid().ToString("N"));
        string appDir = Path.Combine(tempRoot, "app-1.0.0");
        try
        {
            Directory.CreateDirectory(appDir);
            string updateExe = Path.Combine(tempRoot, "Update.exe");
            File.WriteAllText(updateExe, string.Empty);

            string subExe = Path.Combine(appDir, "sub", "evil.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(subExe)!);
            File.WriteAllText(subExe, string.Empty);
            string goodExe = Path.Combine(appDir, "valid.exe");
            File.WriteAllText(goodExe, string.Empty);

            MethodInfo? method = typeof(ShortcutResolver).GetMethod(
                "TryResolveSquirrelTarget",
                BindingFlags.NonPublic | BindingFlags.Static);
            Assert.NotNull(method);

            object[] args = [updateExe, $"--processStart \"{maliciousExeName}\"", tempRoot];
            method!.Invoke(null, args);

            Assert.Equal(updateExe, (string)args[0]);
            Assert.Contains(maliciousExeName, (string)args[1]);

            object[] okArgs = [updateExe, "--processStart \"valid.exe\" --process-start-args \"--flag\"", tempRoot];
            method.Invoke(null, okArgs);
            Assert.Equal(goodExe, (string)okArgs[0]);
            Assert.Equal("--flag", (string)okArgs[1]);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempRoot);
        }
    }

    [Fact]
    public void ShortcutResolver_SquirrelVersionSort_PrefersApp1_10OverApp1_9()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxy_SqVerTest_" + Guid.NewGuid().ToString("N"));
        string app19 = Path.Combine(tempRoot, "app-1.9.0");
        string app110 = Path.Combine(tempRoot, "app-1.10.0");
        try
        {
            Directory.CreateDirectory(app19);
            Directory.CreateDirectory(app110);
            string updateExe = Path.Combine(tempRoot, "Update.exe");
            File.WriteAllText(updateExe, string.Empty);
            string exe19 = Path.Combine(app19, "App.exe");
            string exe110 = Path.Combine(app110, "App.exe");
            File.WriteAllText(exe19, string.Empty);
            File.WriteAllText(exe110, string.Empty);

            MethodInfo? method = typeof(ShortcutResolver).GetMethod(
                "TryResolveSquirrelTarget",
                BindingFlags.NonPublic | BindingFlags.Static);
            Assert.NotNull(method);

            object[] args = [updateExe, "--process-start-args --foo --processStart \"App.exe\"", tempRoot];
            method!.Invoke(null, args);

            Assert.Equal(exe110, (string)args[0]);
            Assert.Equal("--foo", (string)args[1]);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(tempRoot);
        }
    }
}
