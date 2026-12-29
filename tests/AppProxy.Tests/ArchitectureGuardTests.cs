using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class ArchitectureGuardTests
{
    private static string ResolveRepoRoot() => TestProcessHelper.ResolveRepoRoot();

    private static string ReadExpectedAppProxyVersion(string repoRoot)
    {
        string? envVersion = Environment.GetEnvironmentVariable("APPPROXY_EXPECTED_VERSION");
        if (!string.IsNullOrWhiteSpace(envVersion))
        {
            string trimmed = envVersion.Trim();
            Assert.True(Version.TryParse(trimmed, out _), $"Invalid APPPROXY_EXPECTED_VERSION: '{trimmed}'");
            return trimmed;
        }

        string propsPath = Path.Combine(repoRoot, "Directory.Build.props");
        XDocument doc = XDocument.Load(propsPath);
        string? ver = doc.Descendants("AppProxyVersion").Select(e => e.Value.Trim()).FirstOrDefault(v => !string.IsNullOrEmpty(v));
        Assert.False(string.IsNullOrWhiteSpace(ver));
        return ver!;
    }

    [Theory]
    [InlineData("src\\AppProxy.Core\\AppProxy.Core.csproj")]
    [InlineData("src\\AppProxy.Bridge\\AppProxy.Bridge.csproj")]
    public void CoreAndBridgeCsproj_DoNotEnableWpfOrReferenceUi(string relativeCsprojPath)
    {
        string repoRoot = ResolveRepoRoot();
        string fullPath = Path.Combine(repoRoot, relativeCsprojPath);
        XDocument doc = XDocument.Load(fullPath);

        bool usesWpf = doc.Descendants("UseWPF").Any(e => string.Equals(e.Value.Trim(), "true", StringComparison.OrdinalIgnoreCase));
        Assert.False(usesWpf, $"{relativeCsprojPath} must never enable <UseWPF>true</UseWPF>.");

        bool refsWpfUi = doc.Descendants("PackageReference")
            .Any(e => string.Equals((string?)e.Attribute("Include"), "WPF-UI", StringComparison.OrdinalIgnoreCase));
        Assert.False(refsWpfUi, $"{relativeCsprojPath} must not reference WPF-UI.");

        bool refsUiProject = doc.Descendants("ProjectReference")
            .Any(e => ((string?)e.Attribute("Include") ?? string.Empty).Contains("AppProxy.UI", StringComparison.OrdinalIgnoreCase));
        Assert.False(refsUiProject, $"{relativeCsprojPath} must not reference AppProxy.UI.");
    }

    [Fact]
    public void NativeBinaries_AllFourExistAndMatchDirectoryBuildPropsVersion()
    {
        string repoRoot = ResolveRepoRoot();
        string expectedBaseVersion = ReadExpectedAppProxyVersion(repoRoot);
        Version expected = Version.Parse(expectedBaseVersion);

        (string RelativePath, string ExpectedOriginalFilename)[] targets =
        [
            ("artifacts\\bin\\x64\\Release\\AppProxy.Hook.x64.dll", "AppProxy.Hook.x64.dll"),
            ("artifacts\\bin\\Win32\\Release\\AppProxy.Hook.x86.dll", "AppProxy.Hook.x86.dll"),
            ("artifacts\\bin\\x64\\Release\\AppProxy.Injector.x64.exe", "AppProxy.Injector.x64.exe"),
            ("artifacts\\bin\\Win32\\Release\\AppProxy.Injector.x86.exe", "AppProxy.Injector.x86.exe")
        ];

        foreach ((string relPath, string expectedOrig) in targets)
        {
            string fullPath = Path.Combine(repoRoot, relPath);
            Assert.True(File.Exists(fullPath), $"Missing native Release binary: {fullPath}");

            FileVersionInfo vi = FileVersionInfo.GetVersionInfo(fullPath);
            Assert.Equal("AppProxy", vi.ProductName);
            Assert.Equal(expectedOrig, vi.OriginalFilename);
            Assert.Equal(expected.Major, vi.FileMajorPart);
            Assert.Equal(expected.Minor, vi.FileMinorPart);
            Assert.Equal(Math.Max(0, expected.Build), vi.FileBuildPart);
        }
    }

    [Fact]
    public void NamedPipeSecurity_EnforcesUserAclForUiPipe_AndLeavesNativeLogPipeSandboxAccessible()
    {
        string repoRoot = ResolveRepoRoot();

        string uiTelemetryPath = Path.Combine(repoRoot, "src", "AppProxy.Bridge", "BridgeUiTelemetryServer.cs");
        string uiTelemetrySource = File.ReadAllText(uiTelemetryPath);
        Assert.Contains("NamedPipeServerStreamAcl.Create", uiTelemetrySource, StringComparison.Ordinal);
        Assert.Contains("new PipeSecurity()", uiTelemetrySource, StringComparison.Ordinal);

        string nativeLogPath = Path.Combine(repoRoot, "src", "AppProxy.Bridge", "NativeLogPipeReceiver.cs");
        string nativeLogSource = File.ReadAllText(nativeLogPath);
        Assert.Contains(nameof(SharedLayoutConstants.NativeLogPipePrefix), nativeLogSource, StringComparison.Ordinal);
        Assert.DoesNotContain("PipeSecurity", nativeLogSource, StringComparison.Ordinal);
        Assert.DoesNotContain("NamedPipeServerStreamAcl", nativeLogSource, StringComparison.Ordinal);
    }

    [Fact]
    public void SharedMemoryService_DoesNotUseHardcodedRawByteOffsets()
    {
        string repoRoot = ResolveRepoRoot();
        string shmPath = Path.Combine(repoRoot, "src", "AppProxy.Core", "Services", "SharedMemoryService.cs");
        string shmSource = File.ReadAllText(shmPath);

        Assert.DoesNotMatch(new Regex(@"_view\.(ReadUInt16|ReadUInt32|ReadUInt64|ReadByte|ReadArray|WriteArray)\s*\("), shmSource);
        Assert.DoesNotMatch(new Regex(@"_view\.Write\s*\(\s*\d+\s*,"), shmSource);
        Assert.Contains("NativeSharedHeader", shmSource, StringComparison.Ordinal);
        Assert.Contains("NativeSessionEntry", shmSource, StringComparison.Ordinal);
        Assert.Contains("NativeFakeIpEntry", shmSource, StringComparison.Ordinal);
        Assert.Contains("NativeNatEntry", shmSource, StringComparison.Ordinal);
    }

    [Fact]
    public void UiStructure_MainWindowRemainsShell_AndPeInspectorReusesCoreDetector()
    {
        string repoRoot = ResolveRepoRoot();

        string mainWindowXamlPath = Path.Combine(repoRoot, "src", "AppProxy.UI", "Views", "MainWindow.xaml");
        int mainWindowLines = File.ReadAllLines(mainWindowXamlPath).Length;
        Assert.True(mainWindowLines < 600, $"MainWindow.xaml should stay a lightweight shell (< 600 lines), actual: {mainWindowLines}");

        string peInspectorPath = Path.Combine(repoRoot, "src", "AppProxy.UI", "Services", "PeInspector.cs");
        string peInspectorSource = File.ReadAllText(peInspectorPath);
        Assert.Contains(nameof(PeArchitectureDetector), peInspectorSource, StringComparison.Ordinal);
    }

    [Fact]
    public void PackagingConfiguration_UsesFrameworkDependentSingleFileAndSuppressesSatelliteLanguages()
    {
        string repoRoot = ResolveRepoRoot();

        string propsPath = Path.Combine(repoRoot, "Directory.Build.props");
        XDocument propsDoc = XDocument.Load(propsPath);
        string? satelliteLangs = propsDoc.Descendants("SatelliteResourceLanguages")
            .Select(e => e.Value.Trim())
            .FirstOrDefault(v => !string.IsNullOrEmpty(v));
        Assert.Equal("en", satelliteLangs);

        string packageScriptPath = Path.Combine(repoRoot, "scripts", "package.ps1");
        string packageScript = File.ReadAllText(packageScriptPath);
        Assert.Contains("--self-contained false", packageScript, StringComparison.Ordinal);
        Assert.Contains("-p:PublishSingleFile=true", packageScript, StringComparison.Ordinal);
        Assert.DoesNotContain("--self-contained true", packageScript, StringComparison.Ordinal);
        Assert.DoesNotContain("\"coreclr.dll\"", packageScript, StringComparison.Ordinal);
    }

    [Fact]
    public void LicenseAndReadme_UseMitnc10WithExpectedCopyright()
    {
        string repoRoot = ResolveRepoRoot();

        string licenseText = File.ReadAllText(Path.Combine(repoRoot, "LICENSE"));
        Assert.Contains("MIT + NO CLAUDE License (MITNC-1.0)", licenseText, StringComparison.Ordinal);
        Assert.Contains("SPDX-License-Identifier: LicenseRef-MITNC-1.0", licenseText, StringComparison.Ordinal);
        Assert.Contains("Copyright (c) 2026 Cey (AppProxy Contributors)", licenseText, StringComparison.Ordinal);

        string readmeText = File.ReadAllText(Path.Combine(repoRoot, "README.md"));
        Assert.Contains("MITNC-1.0", readmeText, StringComparison.Ordinal);
        Assert.Contains("LicenseRef-MITNC-1.0", readmeText, StringComparison.Ordinal);
    }
}
