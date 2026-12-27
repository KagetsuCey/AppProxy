using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Xml.Linq;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class LocalizationTests
{
    private static string ResolveRepoRoot()
    {
        string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        Assert.True(File.Exists(Path.Combine(root, "AppProxy.sln")));
        return root;
    }

    [Fact]
    public void AllUiXaml_ExceptZhDictionary_ContainNoHardcodedChinese()
    {
        string repoRoot = ResolveRepoRoot();
        string uiRoot = Path.Combine(repoRoot, "src", "AppProxy.UI");
        var cjk = new Regex(@"[\u4e00-\u9fff]", RegexOptions.Compiled);
        var commentRegex = new Regex(@"<!--.*?-->", RegexOptions.Compiled | RegexOptions.Singleline);
        var violations = new List<string>();

        foreach (string xamlFile in Directory.GetFiles(uiRoot, "*.xaml", SearchOption.AllDirectories))
        {
            if (string.Equals(Path.GetFileName(xamlFile), "Strings.zh-CN.xaml", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string rel = Path.GetRelativePath(repoRoot, xamlFile);
            string content = commentRegex.Replace(File.ReadAllText(xamlFile), m => new string('\n', m.Value.Count(c => c == '\n')));
            string[] lines = content.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                if ((line.Contains("x:Key=\"Str_Settings_LanguageTitle\"", StringComparison.Ordinal) ||
                     line.Contains("x:Key=\"Str_Nav_SwitchLang\"", StringComparison.Ordinal)) &&
                    string.Equals(Path.GetFileName(xamlFile), "Strings.en-US.xaml", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (cjk.IsMatch(line))
                {
                    violations.Add($"{rel}:{i + 1}: {line.Trim()}");
                }
            }
        }

        Assert.True(violations.Count == 0, "Hardcoded Chinese found in XAML:\n" + string.Join("\n", violations));
    }

    [Fact]
    public void StringDictionaries_HaveIdenticalNonEmptyKeys_AndCoverAllXamlReferences()
    {
        string repoRoot = ResolveRepoRoot();
        string themesDir = Path.Combine(repoRoot, "src", "AppProxy.UI", "Themes");
        var zhKeys = ReadResourceDictionaryStrings(Path.Combine(themesDir, "Strings.zh-CN.xaml"));
        var enKeys = ReadResourceDictionaryStrings(Path.Combine(themesDir, "Strings.en-US.xaml"));

        Assert.NotEmpty(zhKeys);
        Assert.Equal(
            zhKeys.Keys.OrderBy(k => k, StringComparer.Ordinal),
            enKeys.Keys.OrderBy(k => k, StringComparer.Ordinal));
        Assert.All(zhKeys, kv => Assert.False(string.IsNullOrWhiteSpace(kv.Value), $"Empty zh-CN value for {kv.Key}"));
        Assert.All(enKeys, kv => Assert.False(string.IsNullOrWhiteSpace(kv.Value), $"Empty en-US value for {kv.Key}"));

        var refRegex = new Regex(@"\{DynamicResource\s+(Str_[A-Za-z0-9_]+)\}", RegexOptions.Compiled);
        string uiRoot = Path.Combine(repoRoot, "src", "AppProxy.UI");
        foreach (string xamlFile in Directory.GetFiles(uiRoot, "*.xaml", SearchOption.AllDirectories))
        {
            string content = File.ReadAllText(xamlFile);
            foreach (Match match in refRegex.Matches(content))
            {
                string key = match.Groups[1].Value;
                Assert.True(zhKeys.ContainsKey(key), $"Missing '{key}' in Strings.zh-CN.xaml (referenced in {Path.GetFileName(xamlFile)})");
                Assert.True(enKeys.ContainsKey(key), $"Missing '{key}' in Strings.en-US.xaml (referenced in {Path.GetFileName(xamlFile)})");
            }
        }
    }

    [Fact]
    public void AppLocalization_ResolvesAutoAndExplicitLanguages()
    {
        Assert.Equal("zh-CN", AppLocalization.ResolveEffectiveLanguage("Auto", new CultureInfo("zh-CN")));
        Assert.Equal("zh-CN", AppLocalization.ResolveEffectiveLanguage("Auto", new CultureInfo("zh-TW")));
        Assert.Equal("en-US", AppLocalization.ResolveEffectiveLanguage("Auto", new CultureInfo("en-US")));
        Assert.Equal("en-US", AppLocalization.ResolveEffectiveLanguage("Auto", new CultureInfo("ja-JP")));
        Assert.Equal("en-US", AppLocalization.ResolveEffectiveLanguage("en-US", new CultureInfo("zh-CN")));
        Assert.Equal("zh-CN", AppLocalization.ResolveEffectiveLanguage("zh-CN", new CultureInfo("en-US")));
        Assert.Equal("Auto", AppLocalization.NormalizeLanguageSetting("unknown"));
    }

    [Fact]
    public Task LiveLanguageSwitch_UpdatesResourcesViewModelMenusAndPersists() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_I18n_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var vm = new MainViewModel(new ConfigService(cfgPath));
                var sampleProxy = new ProxyProfile
                {
                    Name = "Sample",
                    Protocol = ProxyProtocol.Socks5,
                    Host = "127.0.0.1",
                    Port = 1080,
                    UdpBadgeText = "仅 TCP",
                    ExitDetectError = "未配置 Xray-core"
                };
                var sampleBrowserApp = new AppProfile
                {
                    Name = "Chrome",
                    ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe"
                };
                vm.Proxies.Add(sampleProxy);
                vm.Apps.Add(sampleBrowserApp);
                vm.AppLanguage = AppLocalization.LanguageEnUs;

                Assert.True(AppLocalization.IsEnglish);
                Assert.Equal("Apps", Application.Current.Resources["Str_Nav_Apps"]);
                Assert.Equal("Direct", vm.ProxyChoices[0].DisplayName);
                Assert.Equal("All Groups", vm.ProxyGroupFilterChoices[0].DisplayName);
                Assert.Equal("Direct / System Default", vm.XrayDownloadProxyChoices[0].DisplayName);
                Assert.Equal("Follow System (Auto)", vm.LanguageChoices[0].DisplayName);
                Assert.Contains("Auto-detect Physical NIC", vm.OutboundInterfaceChoices[0].DisplayName);
                Assert.Contains("Manage SOCKS5", vm.ProxyPageSubtitle);

                // Verify persistence
                Assert.Equal("en-US", new ConfigService(cfgPath).Load().Language);

                // Verify views & English action menu render cleanly
                var settings = new SettingsPageView { DataContext = vm };
                Assert.IsType<ComboBox>(settings.FindName("LanguageSelector"));
                MeasureArrange(settings, 960, 720);

                var proxiesPage = new ProxiesPageView { DataContext = vm };
                MeasureArrange(proxiesPage, 960, 720);
                var menu = new ContextMenu();
                proxiesPage.PopulateProxyActionsMenu(menu, vm, sampleProxy);
                Assert.Contains(menu.Items.OfType<MenuItem>(), m => Equals(m.Header, "Test Latency"));
                Assert.Contains(menu.Items.OfType<MenuItem>(), m => Equals(m.Header, "Detect Exit IP"));

                var monitorPage = new MonitorPageView { DataContext = vm };
                MeasureArrange(monitorPage, 960, 720);

                var appsPage = new AppsPageView { DataContext = vm };
                MeasureArrange(appsPage, 960, 720);

                var subDlg = new ProxySubscriptionsDialog(vm);
                try
                {
                    subDlg.Measure(new Size(760, 660));
                    subDlg.Arrange(new Rect(0, 0, 760, 660));
                    subDlg.UpdateLayout();
                }
                finally { subDlg.Close(); }

                // Verify all 6 remaining dialogs render cleanly in English
                var appDlg = new AppEditDialog(null, vm.Proxies);
                try
                {
                    appDlg.Measure(new Size(560, 760));
                    appDlg.Arrange(new Rect(0, 0, 560, 760));
                    appDlg.UpdateLayout();
                    Assert.Equal("Configure Application", appDlg.Title);
                    var proxyCombo = Assert.IsType<ComboBox>(appDlg.FindName("ProxyCombo"));
                    Assert.Contains("Direct", proxyCombo.Items[0]!.ToString());
                    var applyBtn = Assert.IsType<Wpf.Ui.Controls.Button>(appDlg.FindName("ApplyRecommendedPolicyBtn"));
                    Assert.Equal("Apply Recommended", applyBtn.Content);
                }
                finally { appDlg.Close(); }

                var accDlg = new BrowserAccountEditDialog(sampleBrowserApp, null, vm.Proxies);
                try
                {
                    accDlg.Measure(new Size(540, 590));
                    accDlg.Arrange(new Rect(0, 0, 540, 590));
                    accDlg.UpdateLayout();
                    Assert.Equal("Browser Isolated Account", accDlg.Title);
                    var headerText = Assert.IsType<TextBlock>(accDlg.FindName("HeaderTitleText"));
                    Assert.Contains("Add Isolated Account", headerText.Text);
                }
                finally { accDlg.Close(); }

                var proxyDlg = new ProxyEditDialog(sampleProxy, isCloneMode: true, xrayAvailable: true);
                try
                {
                    proxyDlg.Measure(new Size(560, 680));
                    proxyDlg.Arrange(new Rect(0, 0, 560, 680));
                    proxyDlg.UpdateLayout();
                    Assert.Equal("Clone Proxy Node", proxyDlg.Title);
                }
                finally { proxyDlg.Close(); }

                var importDlg = new ProxyBatchImportDialog(vm.Proxies, xrayAvailable: true);
                try
                {
                    importDlg.Measure(new Size(700, 700));
                    importDlg.Arrange(new Rect(0, 0, 700, 700));
                    importDlg.UpdateLayout();
                    Assert.Equal("Batch Import Proxy Nodes", importDlg.Title);
                    var importSummary = Assert.IsType<TextBlock>(importDlg.FindName("SummaryTextBlock"));
                    Assert.Contains("Paste or open", importSummary.Text);
                }
                finally { importDlg.Close(); }

                var exportDlg = new ProxyBatchExportDialog(vm.Proxies.ToList());
                try
                {
                    exportDlg.Measure(new Size(860, 640));
                    exportDlg.Arrange(new Rect(0, 0, 860, 640));
                    exportDlg.UpdateLayout();
                    Assert.Equal("Export Proxy Nodes", exportDlg.Title);
                    var exportSummary = Assert.IsType<TextBlock>(exportDlg.FindName("SummaryTextBlock"));
                    Assert.Equal($"Selected {vm.Proxies.Count} / {vm.Proxies.Count} nodes", exportSummary.Text);
                }
                finally { exportDlg.Close(); }

                var groupDlg = new ProxyGroupInputDialog("New Group", "Enter group name");
                try
                {
                    groupDlg.Measure(new Size(420, 200));
                    groupDlg.Arrange(new Rect(0, 0, 420, 200));
                    groupDlg.UpdateLayout();
                    Assert.Equal("New Group", groupDlg.Title);
                }
                finally { groupDlg.Close(); }

                // Verify Core models, services, and ViewModel KPIs in English contain no Chinese
                var cjk = new Regex(@"[\u4e00-\u9fff]");
                Assert.Equal("Ungrouped", ProxyProfile.UngroupedDisplayName);
                Assert.Equal("HK (Copy)", ProxyProfile.BuildDuplicateName("HK"));
                Assert.Equal("Japan (JP)", ProxyAutoGrouper.InferGroupName(new ProxyProfile { Name = "Tokyo", Host = "n.example.com" }, ProxyAutoGroupStrategy.Region));
                Assert.Equal("Low Latency (≤120ms)", ProxyAutoGrouper.InferGroupName(new ProxyProfile { LastLatencyMs = 42, LastTestStatus = "OK" }, ProxyAutoGroupStrategy.Latency));
                Assert.Equal("TCP Only", ProxyAutoGrouper.InferGroupName(new ProxyProfile { UdpTestState = "Unsupported" }, ProxyAutoGroupStrategy.Udp));
                Assert.Equal("IP Subnet 198.51.100.x", ProxyAutoGrouper.InferGroupName(new ProxyProfile { Host = "198.51.100.42" }, ProxyAutoGroupStrategy.Domain));

                sampleBrowserApp.BrowserAccounts.Add(new BrowserAccountProfile { Name = "Work" });
                Assert.Equal("1 account", sampleBrowserApp.BrowserAccountCountDisplay);
                Assert.Equal("Max 1 inst.", sampleBrowserApp.MaxInstancesDisplay);
                Assert.DoesNotMatch(cjk, sampleBrowserApp.CompactPolicyTooltip);

                Assert.Equal("Export", vm.ExportProxyButtonText);
                Assert.DoesNotMatch(cjk, vm.AppsCountDisplayText);
                Assert.DoesNotMatch(cjk, vm.ProxiesCountDisplayText);
                Assert.DoesNotMatch(cjk, vm.BridgeStatusText);
                Assert.DoesNotMatch(cjk, vm.ProxyLatencySummaryText);
                Assert.DoesNotMatch(cjk, vm.ProxyProtocolBreakdownText);

                Assert.False(ProxyBatchParser.TryParseSingle("bad-line", ProxyProtocol.Socks5, false, out _, out string parseErr, out _));
                Assert.DoesNotMatch(cjk, parseErr);
                Assert.DoesNotMatch(cjk, TargetCompatibilityInspector.Inspect(@"C:\NonExistent\foo.exe").Summary);

                var ungroupedConv = new AppProxy.UI.Converters.IsUngroupedGroupNameConverter();
                Assert.Equal(true, ungroupedConv.Convert("Ungrouped", typeof(bool), null, CultureInfo.InvariantCulture));
                Assert.Equal(false, ungroupedConv.Convert("未分组", typeof(bool), null, CultureInfo.InvariantCulture));
                Assert.Equal(false, ungroupedConv.Convert("Asia", typeof(bool), null, CultureInfo.InvariantCulture));

                // Verify live-refreshed app/proxy tokens, exit API lang, and Bridge IPC language
                Assert.Equal("No accounts", sampleBrowserApp.BoundProxyName);
                Assert.Equal("TCP Only", sampleProxy.UdpBadgeText);
                Assert.Equal("Xray-core not configured", sampleProxy.ExitDetectError);
                Assert.Contains(ProxyExitIpDetector.GetDefaultEndpoints(), e => e.Source == "ip-api" && e.Path.Contains("lang=en"));
                var nonBrowserApp = new AppProfile { Name = "Tool", ExePath = @"C:\Tools\tool.exe" };
                Assert.Equal("en-US", BridgeLaunchRequest.FromAppProfile(nonBrowserApp, null, sampleProxy, true, null, null).Language);

                // Switch back to zh-CN
                vm.AppLanguage = AppLocalization.LanguageZhCn;
                Assert.False(AppLocalization.IsEnglish);
                Assert.Equal("应用管理", Application.Current.Resources["Str_Nav_Apps"]);
                Assert.Equal("直连 (Direct)", vm.ProxyChoices[0].DisplayName);
                Assert.Equal("全部分组", vm.ProxyGroupFilterChoices[0].DisplayName);
                Assert.Equal("1 个账户", sampleBrowserApp.BoundProxyName);
                Assert.Equal("仅 TCP", sampleProxy.UdpBadgeText);
                Assert.Equal("未配置 Xray-core", sampleProxy.ExitDetectError);
                Assert.Contains(ProxyExitIpDetector.GetDefaultEndpoints(), e => e.Source == "ip-api" && e.Path.Contains("lang=zh-CN"));
            }
            finally
            {
                UiLocalizationManager.ApplyLanguage(AppLocalization.LanguageZhCn);
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });

    private static void MeasureArrange(FrameworkElement element, double width, double height)
    {
        var window = new Window { Width = width, Height = height, Content = element };
        try
        {
            element.Measure(new Size(width, height));
            element.Arrange(new Rect(0, 0, width, height));
            element.UpdateLayout();
            Assert.True(element.ActualWidth > 0);
        }
        finally
        {
            window.Close();
        }
    }

    private static Dictionary<string, string> ReadResourceDictionaryStrings(string path)
    {
        XDocument doc = XDocument.Load(path);
        XNamespace xNs = "http://schemas.microsoft.com/winfx/2006/xaml";
        XNamespace sysNs = "clr-namespace:System;assembly=mscorlib";
        return doc.Root!.Elements(sysNs + "String")
            .ToDictionary(
                el => (string)el.Attribute(xNs + "Key")!,
                el => el.Value,
                StringComparer.Ordinal);
    }
}
