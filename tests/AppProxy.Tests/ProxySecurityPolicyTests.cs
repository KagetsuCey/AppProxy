using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using Xunit;
using Button = Wpf.Ui.Controls.Button;
using ToggleSwitch = Wpf.Ui.Controls.ToggleSwitch;

namespace AppProxy.Tests;

public class ProxySecurityPolicyTests
{
    [Fact]
    public void Recommend_CoversAllProtocolTypesAndLoopbackDistinction()
    {
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.Recommend(CreateProxy(ProxyProtocol.Vless)));

        foreach (string host in new[] { "127.0.0.1", "localhost", "::1", "[::1]" })
        {
            AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Info,
                ProxySecurityPolicyAdvisor.Recommend(CreateProxy(ProxyProtocol.Socks5, host)));
        }

        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(CreateProxy(ProxyProtocol.Socks5)));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Info,
            ProxySecurityPolicyAdvisor.Recommend(CreateProxy(ProxyProtocol.Https)));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(CreateProxy(ProxyProtocol.Http)));
        AssertPreset((false, true, true, true, false, false), ProxySecuritySeverity.Neutral,
            ProxySecurityPolicyAdvisor.Recommend(null));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.RecommendForBrowser());

        // Plaintext / unencrypted Xray protocol nodes must warn and block public UDP
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vless,
                Host = "vl.example.com",
                Port = 443,
                Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "none" }
            }));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Trojan,
                Host = "tr.example.com",
                Port = 443,
                Trojan = new TrojanSettings { Password = "pw", Security = "none" }
            }));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vmess,
                Host = "vm.example.com",
                Port = 443,
                Vmess = new VmessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "none", Cipher = "none" }
            }));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vmess,
                Host = "vm.example.com",
                Port = 443,
                Vmess = new VmessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "none", Cipher = "zero" }
            }));
        AssertPreset((true, true, true, true, false, true), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Shadowsocks,
                Host = "ss.example.com",
                Port = 8388,
                Shadowsocks = new ShadowsocksSettings { Method = "none", Uot = true }
            }));

        // TLS with allowInsecure must downgrade severity to Warning while preserving encrypted UDP
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vless,
                Host = "vl.example.com",
                Port = 443,
                Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "tls", AllowInsecure = true }
            }));
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Trojan,
                Host = "tr.example.com",
                Port = 443,
                Trojan = new TrojanSettings { Password = "pw", Security = "tls", AllowInsecure = true }
            }));
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Warning,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vmess,
                Host = "vm.example.com",
                Port = 443,
                Vmess = new VmessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "tls", AllowInsecure = true }
            }));

        // Properly encrypted Xray configurations remain Safe
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vless,
                Host = "vl.example.com",
                Port = 443,
                Vless = new VlessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "reality", PublicKey = "PBK", Sni = "example.com" }
            }));
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Trojan,
                Host = "tr.example.com",
                Port = 443,
                Trojan = new TrojanSettings { Password = "pw", Security = "tls" }
            }));
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Vmess,
                Host = "vm.example.com",
                Port = 443,
                Vmess = new VmessSettings { Uuid = "11111111-2222-3333-4444-555555555555", Security = "none", Cipher = "auto" }
            }));
        AssertPreset((true, true, true, true, true, false), ProxySecuritySeverity.Safe,
            ProxySecurityPolicyAdvisor.Recommend(new ProxyProfile
            {
                Protocol = ProxyProtocol.Shadowsocks,
                Host = "ss.example.com",
                Port = 8388,
                Shadowsocks = new ShadowsocksSettings { Method = "2022-blake3-aes-128-gcm", Password = "pw", Uot = true }
            }));
    }

    [Fact]
    public async Task MainViewModel_QuickProxySwitchAndBrowserDefaults_ApplySecurityPresets()
    {
        await WpfTestHost.RunAsync(() =>
        {
            var directory = Directory.CreateTempSubdirectory("AppProxySecurityTests_");
            try
            {
                string browserPath = Path.Combine(directory.FullName, "msedge.exe");
                string regularPath = Path.Combine(directory.FullName, "regular.exe");
                File.WriteAllText(browserPath, "");
                File.WriteAllText(regularPath, "");

                var vless = CreateProxy(ProxyProtocol.Vless);
                var remoteSocks = CreateProxy(ProxyProtocol.Socks5);
                var loopbackSocks = CreateProxy(ProxyProtocol.Socks5, "127.0.0.1");
                var http = CreateProxy(ProxyProtocol.Http);
                var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
                service.Save(new AppConfig
                {
                    Proxies = [vless, remoteSocks, loopbackSocks, http],
                    Apps = [new AppProfile { Name = "Quick switch test" }]
                });

                using var vm = new MainViewModel(service);
                var app = Assert.Single(vm.Apps);
                foreach (var proxy in new ProxyProfile?[] { vless, remoteSocks, loopbackSocks, http, null })
                {
                    string previousStatus = vm.StatusMessage;
                    app.ProxyProfileId = proxy?.Id;
                    vm.OnAppQuickProxyChanged(app);

                    var preset = ProxySecurityPolicyAdvisor.Recommend(proxy);
                    AssertAppPolicy(app, preset);
                    Assert.NotEqual(previousStatus, vm.StatusMessage);
                    Assert.Contains(app.BoundProxyName, vm.StatusMessage);
                    Assert.Contains(preset.ShortSummary, vm.StatusMessage);
                }

                vm.AddQuickAppFromPath(browserPath);
                var browserApp = Assert.Single(vm.Apps, candidate => candidate.ExePath == browserPath);
                Assert.Null(browserApp.ProxyProfileId);
                AssertAppPolicy(browserApp, ProxySecurityPolicyAdvisor.RecommendForBrowser());

                vm.AddQuickAppFromPath(regularPath);
                var regularApp = Assert.Single(vm.Apps, candidate => candidate.ExePath == regularPath);
                Assert.Equal(vless.Id, regularApp.ProxyProfileId);
                AssertAppPolicy(regularApp, ProxySecurityPolicyAdvisor.Recommend(vless));

                var account = new BrowserAccountProfile { Name = "Test browser account" };
                browserApp.BrowserAccounts.Add(account);
                browserApp.BlockPublicUdp = false;
                foreach (var proxy in new[] { remoteSocks, http })
                {
                    account.ProxyProfileId = proxy.Id;
                    vm.OnBrowserAccountProxySelectionChanged(browserApp, account);

                    Assert.False(browserApp.BlockPublicUdp);
                    Assert.Contains(proxy.Name, vm.StatusMessage);
                    Assert.Contains("严格阻断公网 UDP", vm.StatusMessage);
                }
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        });
    }

    [Fact]
    public async Task AppEditDialog_ProxySelection_AutoAppliesSecurityPresetsAndPreservesExistingOnEdit()
    {
        await WpfTestHost.RunAsync(() =>
        {
            var vless = CreateProxy(ProxyProtocol.Vless);
            var remoteSocks = CreateProxy(ProxyProtocol.Socks5);
            var loopbackSocks = CreateProxy(ProxyProtocol.Socks5, "127.0.0.1");
            var https = CreateProxy(ProxyProtocol.Https);
            var http = CreateProxy(ProxyProtocol.Http);
            ProxyProfile[] proxies = [vless, remoteSocks, loopbackSocks, https, http];

            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);
            try
            {
                var dialog = new AppEditDialog(null, proxies);
                try
                {
                    var combo = Assert.IsType<ComboBox>(dialog.FindName("ProxyCombo"));
                    AssertAutoApplied(dialog, ProxySecurityPolicyAdvisor.Recommend(null));
                    foreach (var proxy in proxies)
                    {
                        combo.SelectedValue = proxy.Id;
                        Assert.Equal(proxy.Id, Assert.IsType<Guid>(combo.SelectedValue));
                        AssertAutoApplied(dialog, ProxySecurityPolicyAdvisor.Recommend(proxy));
                    }

                    combo.SelectedIndex = 0;
                    Assert.Null(combo.SelectedValue);
                    AssertAutoApplied(dialog, ProxySecurityPolicyAdvisor.Recommend(null));
                }
                finally
                {
                    dialog.Close();
                }

                var existing = new AppProfile
                {
                    ProxyProfileId = remoteSocks.Id,
                    EnableUdpProxy = true,
                    BlockPublicUdp = false
                };
                var editDialog = new AppEditDialog(existing, proxies);
                try
                {
                    var combo = Assert.IsType<ComboBox>(editDialog.FindName("ProxyCombo"));
                    var applyButton = Assert.IsType<Button>(editDialog.FindName("ApplyRecommendedPolicyBtn"));
                    Assert.Equal(remoteSocks.Id, Assert.IsType<Guid>(combo.SelectedValue));
                    Assert.True(ReadToggle(editDialog, "EnableUdpProxyToggle"));
                    Assert.False(ReadToggle(editDialog, "BlockPublicUdpToggle"));
                    Assert.Equal(Visibility.Visible, applyButton.Visibility);

                    combo.SelectedValue = http.Id;
                    Assert.Equal(http.Id, Assert.IsType<Guid>(combo.SelectedValue));
                    AssertAutoApplied(editDialog, ProxySecurityPolicyAdvisor.Recommend(http));
                }
                finally
                {
                    editDialog.Close();
                }

                listener.Flush();
                Assert.Empty(traceOutput.ToString());
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
            }
        });
    }

    private static ProxyProfile CreateProxy(ProxyProtocol protocol, string host = "198.51.100.10") => new()
    {
        Name = $"Test {protocol} {host}",
        Protocol = protocol,
        Host = host,
        Port = 1080
    };

    private static void AssertPreset(
        (bool RemoteDns, bool BypassLan, bool InjectChildren, bool IgnoreSystemProxy, bool EnableUdpProxy, bool BlockPublicUdp) expected,
        ProxySecuritySeverity severity,
        ProxySecurityPolicyPreset preset)
    {
        Assert.Equal(expected, PolicyValues(preset));
        Assert.Equal(severity, preset.Severity);
    }

    private static void AssertAppPolicy(AppProfile app, ProxySecurityPolicyPreset preset) =>
        Assert.Equal(PolicyValues(preset), (app.RemoteDns, app.BypassLan, app.InjectChildren,
            app.IgnoreSystemProxy, app.EnableUdpProxy, app.BlockPublicUdp));

    private static void AssertAutoApplied(AppEditDialog dialog, ProxySecurityPolicyPreset preset)
    {
        Assert.Equal(PolicyValues(preset), (
            ReadToggle(dialog, "RemoteDnsToggle"),
            ReadToggle(dialog, "BypassLanToggle"),
            ReadToggle(dialog, "InjectChildrenToggle"),
            ReadToggle(dialog, "IgnoreSystemProxyToggle"),
            ReadToggle(dialog, "EnableUdpProxyToggle"),
            ReadToggle(dialog, "BlockPublicUdpToggle")));
        Assert.Equal($"已自动勾选安全隐私配置 · {preset.Title}",
            Assert.IsType<TextBlock>(dialog.FindName("ProxySecurityTitleText")).Text);
        Assert.Equal(Visibility.Collapsed,
            Assert.IsType<Button>(dialog.FindName("ApplyRecommendedPolicyBtn")).Visibility);
    }

    private static bool ReadToggle(AppEditDialog dialog, string name) =>
        Assert.IsType<ToggleSwitch>(dialog.FindName(name)).IsChecked == true;

    private static (bool, bool, bool, bool, bool, bool) PolicyValues(ProxySecurityPolicyPreset preset) =>
        (preset.RemoteDns, preset.BypassLan, preset.InjectChildren, preset.IgnoreSystemProxy,
            preset.EnableUdpProxy, preset.BlockPublicUdp);
}
