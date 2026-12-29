using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class ProxyEditDialog : FluentWindow
{
    private readonly bool _xrayAvailable;
    private readonly bool _allowXrayOptions;
    private readonly List<ProxyProfile> _availableProxies;
    private string _streamHeaderType = "none";
    private string _ssPlugin = string.Empty;

    public ProxyProfile ResultProxy { get; private set; }

    public ProxyEditDialog(
        ProxyProfile? existing,
        bool isCloneMode = false,
        bool xrayAvailable = false,
        IEnumerable<string>? existingGroups = null,
        IEnumerable<ProxyProfile>? availableProxies = null)
    {
        _xrayAvailable = xrayAvailable;
        _availableProxies = availableProxies?.Where(p => p is not null).ToList() ?? [];
        InitializeComponent();
        GroupCombo.ItemsSource = existingGroups;

        ResultProxy = existing?.Clone() ?? new ProxyProfile();

        var upstreamChoices = new List<ProxyChoiceItem>
        {
            ProxyChoiceItem.CreateDirect(AppLocalization.T("无 (直连目标节点)", "None (Direct to Node)"))
        };
        var failoverChoices = new List<ProxyChoiceItem>
        {
            ProxyChoiceItem.CreateDirect(AppLocalization.T("无 (不启用故障转移)", "None (No Failover)"))
        };
        foreach (ProxyProfile candidate in _availableProxies)
        {
            if (candidate.Id == ResultProxy.Id) continue;
            string label = $"{candidate.Name} ({candidate.ProtocolDisplay} {candidate.EndpointDisplay})";
            upstreamChoices.Add(ProxyChoiceItem.CreateForProxy(candidate, label));
            failoverChoices.Add(ProxyChoiceItem.CreateForProxy(candidate, label));
        }
        UpstreamProxyCombo.ItemsSource = upstreamChoices;
        FailoverProxyCombo.ItemsSource = failoverChoices;
        UpstreamProxyCombo.SelectedValue = ResultProxy.UpstreamProxyId;
        if (UpstreamProxyCombo.SelectedItem is null) UpstreamProxyCombo.SelectedIndex = 0;
        FailoverProxyCombo.SelectedValue = ResultProxy.FailoverProxyId;
        if (FailoverProxyCombo.SelectedItem is null) FailoverProxyCombo.SelectedIndex = 0;
        FailoverTimeoutBox.Text = ResultProxy.FailoverTimeoutSeconds.ToString();

        _allowXrayOptions = _xrayAvailable || ResultProxy.RequiresXrayCore;
        if (!_allowXrayOptions)
        {
            ProtocolCombo.Items.Remove(VlessProtocolItem);
            ProtocolCombo.Items.Remove(TrojanProtocolItem);
            ProtocolCombo.Items.Remove(VmessProtocolItem);
            ProtocolCombo.Items.Remove(ShadowsocksProtocolItem);
            QuickFillHintText.Text = AppLocalization.T(
                "支持 socks5:// · http(s):// · host:port:user:pass · user:pass@host:port · 单节点 JSON（配置 Xray-core 后解锁 vless/trojan/vmess/ss）",
                "Supports socks5:// · http(s):// · host:port:user:pass · user:pass@host:port · Single-node JSON (configure Xray-core to unlock vless/trojan/vmess/ss)");
        }
        else
        {
            BannerSubtitleText.Text = AppLocalization.T(
                "支持 SOCKS5、HTTP(S) 与 Xray-core（VLESS / Trojan / VMess / Shadowsocks）隧道转发",
                "Supports SOCKS5, HTTP(S), and Xray-core (VLESS / Trojan / VMess / Shadowsocks) tunnels");
            QuickFillHintText.Text = AppLocalization.T(
                "支持 socks5:// · http(s):// · vless:// · trojan:// · vmess:// · ss:// · host:port:user:pass · 单节点 JSON",
                "Supports socks5:// · http(s):// · vless:// · trojan:// · vmess:// · ss:// · host:port:user:pass · Single-node JSON");
        }

        if (ResultProxy.RequiresXrayCore && !_xrayAvailable)
        {
            XrayMissingWarningBorder.Visibility = Visibility.Visible;
        }

        if (isCloneMode)
        {
            Title = AppLocalization.T("克隆代理节点", "Clone Proxy Node");
            DialogTitleBar.Title = AppLocalization.T("克隆代理节点", "Clone Proxy Node");
            BannerTitleText.Text = AppLocalization.T("基于已有节点克隆新配置", "Create a new node cloned from an existing one");
        }

        PopulateFieldsFromProfile(ResultProxy);
        DataObject.AddPastingHandler(QuickLinkBox, OnQuickLinkPasting);

        if (isCloneMode)
        {
            Loaded += (_, _) =>
            {
                NameBox.Focus();
                NameBox.SelectAll();
            };
        }
    }

    private void PopulateFieldsFromProfile(ProxyProfile profile, bool preserveGroupIfEmpty = false)
    {
        NameBox.Text = profile.Name;
        if (!preserveGroupIfEmpty || profile.HasGroupName) GroupCombo.Text = profile.GroupName;
        HostBox.Text = profile.Host;
        PortBox.Text = profile.Port.ToString();
        UsernameBox.Text = profile.Username;
        PasswordInput.Password = profile.Password;

        VlessSettings v = profile.Vless ?? new VlessSettings();
        TrojanSettings t = profile.Trojan ?? new TrojanSettings();
        VmessSettings vm = profile.Vmess ?? new VmessSettings();
        ShadowsocksSettings ss = profile.Shadowsocks ?? new ShadowsocksSettings();

        VlessUuidBox.Text = v.Uuid;
        VlessEncryptionBox.Text = string.IsNullOrWhiteSpace(v.Encryption) ? "none" : v.Encryption;
        VlessFlowCombo.Text = v.Flow;

        TrojanPasswordInput.Password = t.Password;
        TrojanFlowCombo.Text = t.Flow;

        VmessUuidBox.Text = vm.Uuid;
        VmessAlterIdBox.Text = vm.AlterId.ToString();
        VmessCipherCombo.Text = string.IsNullOrWhiteSpace(vm.Cipher) ? "auto" : vm.Cipher;

        SsMethodCombo.Text = string.IsNullOrWhiteSpace(ss.Method) ? "aes-256-gcm" : ss.Method;
        SsPasswordInput.Password = ss.Password;
        SsUotCheck.IsChecked = ss.Uot;
        _ssPlugin = ss.Plugin;

        switch (profile.Protocol)
        {
            case ProxyProtocol.Trojan:
                _streamHeaderType = string.IsNullOrWhiteSpace(t.HeaderType) ? "none" : t.HeaderType;
                SelectComboByTag(VlessNetworkCombo, t.NormalizedNetwork, "tcp");
                SelectComboByTag(VlessSecurityCombo, t.NormalizedSecurity, "tls");
                VlessSniBox.Text = t.Sni;
                VlessFingerprintCombo.Text = string.IsNullOrWhiteSpace(t.Fingerprint) ? "chrome" : t.Fingerprint;
                VlessPublicKeyBox.Text = t.PublicKey;
                VlessShortIdBox.Text = t.ShortId;
                VlessSpiderXBox.Text = t.SpiderX;
                VlessAlpnBox.Text = t.Alpn;
                VlessAllowInsecureCheck.IsChecked = t.AllowInsecure;
                VlessPathBox.Text = t.Path;
                VlessHostHeaderBox.Text = t.HostHeader;
                VlessServiceNameBox.Text = t.ServiceName;
                VlessModeBox.Text = t.Mode;
                break;
            case ProxyProtocol.Vmess:
                _streamHeaderType = string.IsNullOrWhiteSpace(vm.HeaderType) ? "none" : vm.HeaderType;
                SelectComboByTag(VlessNetworkCombo, vm.NormalizedNetwork, "tcp");
                SelectComboByTag(VlessSecurityCombo, vm.NormalizedSecurity, "none");
                VlessSniBox.Text = vm.Sni;
                VlessFingerprintCombo.Text = vm.Fingerprint;
                VlessPublicKeyBox.Text = string.Empty;
                VlessShortIdBox.Text = string.Empty;
                VlessSpiderXBox.Text = string.Empty;
                VlessAlpnBox.Text = vm.Alpn;
                VlessAllowInsecureCheck.IsChecked = vm.AllowInsecure;
                VlessPathBox.Text = vm.Path;
                VlessHostHeaderBox.Text = vm.HostHeader;
                VlessServiceNameBox.Text = vm.ServiceName;
                VlessModeBox.Text = vm.Mode;
                break;
            default:
                _streamHeaderType = string.IsNullOrWhiteSpace(v.HeaderType) ? "none" : v.HeaderType;
                SelectComboByTag(VlessNetworkCombo, v.NormalizedNetwork, "tcp");
                SelectComboByTag(VlessSecurityCombo, v.NormalizedSecurity, "reality");
                VlessSniBox.Text = v.Sni;
                VlessFingerprintCombo.Text = string.IsNullOrWhiteSpace(v.Fingerprint) ? "chrome" : v.Fingerprint;
                VlessPublicKeyBox.Text = v.PublicKey;
                VlessShortIdBox.Text = v.ShortId;
                VlessSpiderXBox.Text = v.SpiderX;
                VlessAlpnBox.Text = v.Alpn;
                VlessAllowInsecureCheck.IsChecked = v.AllowInsecure;
                VlessPathBox.Text = v.Path;
                VlessHostHeaderBox.Text = v.HostHeader;
                VlessServiceNameBox.Text = v.ServiceName;
                VlessModeBox.Text = v.Mode;
                break;
        }

        SelectComboByTag(ProtocolCombo, profile.Protocol.ToString(), "Socks5");
        UpdateProtocolPanels();
    }

    private static void SelectComboByTag(ComboBox combo, string tag, string fallbackTag)
    {
        foreach (object? itemObj in combo.Items)
        {
            if (itemObj is ComboBoxItem item &&
                string.Equals(item.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedItem = item;
                return;
            }
        }

        foreach (object? itemObj in combo.Items)
        {
            if (itemObj is ComboBoxItem item &&
                string.Equals(item.Tag?.ToString(), fallbackTag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedItem = item;
                return;
            }
        }

        if (combo.Items.Count > 0)
        {
            combo.SelectedIndex = 0;
        }
    }

    private void OnProtocolSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsInitialized) return;
        string protoTag = (ProtocolCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Socks5";
        if (string.Equals(protoTag, "Vmess", StringComparison.OrdinalIgnoreCase))
        {
            string curSec = ((VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "none").ToLowerInvariant();
            if (curSec == "reality")
            {
                SelectComboByTag(VlessSecurityCombo, "none", "none");
            }
        }
        else if (string.Equals(protoTag, "Trojan", StringComparison.OrdinalIgnoreCase))
        {
            string curSec = ((VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tls").ToLowerInvariant();
            if (curSec == "reality" && string.IsNullOrWhiteSpace(VlessPublicKeyBox.Text))
            {
                SelectComboByTag(VlessSecurityCombo, "tls", "tls");
            }
        }
        UpdateProtocolPanels();
    }

    private void OnVlessOptionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsInitialized) return;
        UpdateProtocolPanels();
    }

    private void UpdateProtocolPanels()
    {
        if (ProtocolCombo is null || StandardAuthPanel is null || VlessSettingsPanel is null || ShadowsocksSettingsPanel is null) return;

        string protoTag = (ProtocolCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Socks5";
        bool isVless = string.Equals(protoTag, "Vless", StringComparison.OrdinalIgnoreCase);
        bool isTrojan = string.Equals(protoTag, "Trojan", StringComparison.OrdinalIgnoreCase);
        bool isVmess = string.Equals(protoTag, "Vmess", StringComparison.OrdinalIgnoreCase);
        bool isSs = string.Equals(protoTag, "Shadowsocks", StringComparison.OrdinalIgnoreCase);
        bool isXrayStream = isVless || isTrojan || isVmess;

        StandardAuthPanel.Visibility = isXrayStream || isSs ? Visibility.Collapsed : Visibility.Visible;
        VlessSettingsPanel.Visibility = isXrayStream ? Visibility.Visible : Visibility.Collapsed;
        ShadowsocksSettingsPanel.Visibility = isSs ? Visibility.Visible : Visibility.Collapsed;

        if (!isXrayStream) return;

        XrayPanelHeaderText.Text = isTrojan
            ? AppLocalization.T("Trojan / 传输安全参数", "Trojan / Transport & Security")
            : isVmess
                ? AppLocalization.T("VMess / 传输安全参数", "VMess / Transport & Security")
                : AppLocalization.T("VLESS / 传输安全参数", "VLESS / Transport & Security");

        VlessIdentityPanel.Visibility = isVless ? Visibility.Visible : Visibility.Collapsed;
        VlessFlowEncryptionRow.Visibility = isVless ? Visibility.Visible : Visibility.Collapsed;
        TrojanIdentityPanel.Visibility = isTrojan ? Visibility.Visible : Visibility.Collapsed;
        VmessIdentityPanel.Visibility = isVmess ? Visibility.Visible : Visibility.Collapsed;
        SecurityRealityItem.Visibility = isVmess ? Visibility.Collapsed : Visibility.Visible;

        string secTag = ((VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "none").ToLowerInvariant();
        if (isVmess && secTag == "reality")
        {
            secTag = "none";
        }
        string netTag = ((VlessNetworkCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tcp").ToLowerInvariant();

        VlessTlsCommonPanel.Visibility = secTag is "reality" or "tls" ? Visibility.Visible : Visibility.Collapsed;
        VlessRealityPanel.Visibility = !isVmess && secTag == "reality" ? Visibility.Visible : Visibility.Collapsed;
        VlessTlsExtraPanel.Visibility = secTag == "tls" ? Visibility.Visible : Visibility.Collapsed;
        VlessTransportExtraPanel.Visibility = netTag != "tcp" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnQuickLinkPasting(object sender, DataObjectPastingEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            ApplyQuickLinkText(QuickLinkBox.Text, fromAutoPaste: true);
        }, DispatcherPriority.Background);
    }

    private void OnQuickLinkKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            ApplyQuickLinkText(QuickLinkBox.Text, fromAutoPaste: false);
        }
    }

    private void OnParseQuickLinkClick(object sender, RoutedEventArgs e)
    {
        ApplyQuickLinkText(QuickLinkBox.Text, fromAutoPaste: false);
    }

    private void OnPasteQuickLinkClick(object sender, RoutedEventArgs e)
    {
        if (!ClipboardHelper.TryGetText(out string raw, out string? error))
        {
            ShowQuickFillFeedback(AppLocalization.T($"读取剪贴板失败: {error}", $"Failed to read clipboard: {error}"), isError: true);
            return;
        }

        string trimmed = raw.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            ShowQuickFillFeedback(AppLocalization.T("剪贴板中没有文本内容，请先复制代理链接。", "Clipboard has no text. Copy a proxy link first."), isError: true);
            return;
        }

        QuickLinkBox.Text = trimmed;
        ApplyQuickLinkText(trimmed, fromAutoPaste: false);
    }

    private void ApplyQuickLinkText(string raw, bool fromAutoPaste)
    {
        string trimmed = (raw ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            if (!fromAutoPaste)
            {
                ShowQuickFillFeedback(AppLocalization.T("请先粘贴或输入单个代理链接。", "Paste or enter a single proxy link first."), isError: true);
            }
            else if (QuickFillFeedbackBorder is not null)
            {
                QuickFillFeedbackBorder.Visibility = Visibility.Collapsed;
            }
            return;
        }

        string tag = (ProtocolCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Socks5";
        ProxyProtocol defaultProtocol = Enum.TryParse<ProxyProtocol>(tag, out var proto) && !IsXrayProtocol(proto)
            ? proto
            : ProxyProtocol.Socks5;

        if (!ProxyBatchParser.TryParseSingle(
                trimmed,
                defaultProtocol,
                _allowXrayOptions,
                out ProxyProfile? parsed,
                out string error,
                out int totalCount) ||
            parsed is null)
        {
            ShowQuickFillFeedback(error, isError: true);
            return;
        }

        PopulateFieldsFromProfile(parsed, preserveGroupIfEmpty: true);

        string okMsg = totalCount > 1
            ? AppLocalization.T(
                $"✓ 已解析第 1 条链接并填充（{parsed.ProtocolDisplay} · {parsed.Host}:{parsed.Port}）；共检测到 {totalCount} 条，多节点请使用「批量导入」",
                $"✓ Parsed link #1 ({parsed.ProtocolDisplay} · {parsed.Host}:{parsed.Port}); detected {totalCount} total — use Batch Import for multiple nodes")
            : AppLocalization.T(
                $"✓ 已自动填充: {parsed.ProtocolDisplay} · {parsed.Name} ({parsed.Host}:{parsed.Port})",
                $"✓ Auto-filled: {parsed.ProtocolDisplay} · {parsed.Name} ({parsed.Host}:{parsed.Port})");
        ShowQuickFillFeedback(okMsg, isError: false);
    }

    private void ShowQuickFillFeedback(string message, bool isError)
    {
        QuickFillFeedbackText.Text = message;
        QuickFillFeedbackBorder.Background = (TryFindResource(isError ? "SemanticErrorBgBrush" : "SemanticSuccessBgBrush") as Brush)
            ?? (isError ? Brushes.MistyRose : Brushes.Honeydew);
        QuickFillFeedbackBorder.BorderBrush = (TryFindResource(isError ? "SemanticErrorBorderBrush" : "SemanticSuccessBorderBrush") as Brush)
            ?? (isError ? Brushes.IndianRed : Brushes.MediumSeaGreen);
        QuickFillFeedbackText.Foreground = (TryFindResource(isError ? "SemanticErrorBrush" : "SemanticSuccessBrush") as Brush)
            ?? (isError ? Brushes.Crimson : Brushes.SeaGreen);
        QuickFillFeedbackBorder.Visibility = Visibility.Visible;
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        string host = HostBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("请输入代理服务器地址。", "Please enter the proxy server address."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
            return;
        }

        if (!int.TryParse(PortBox.Text.Trim(), out int port) || port < 1 || port > 65535)
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("请输入有效的端口号 (1 - 65535)。", "Please enter a valid port number (1 - 65535)."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
            return;
        }

        string tag = (ProtocolCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Socks5";
        ProxyProtocol newProto = Enum.TryParse<ProxyProtocol>(tag, out var proto) ? proto : ProxyProtocol.Socks5;

        VlessSettings? newVless = null;
        TrojanSettings? newTrojan = null;
        VmessSettings? newVmess = null;
        ShadowsocksSettings? newSs = null;

        if (newProto == ProxyProtocol.Vless)
        {
            newVless = new VlessSettings
            {
                Uuid = VlessUuidBox.Text.Trim(),
                Encryption = string.IsNullOrWhiteSpace(VlessEncryptionBox.Text) ? "none" : VlessEncryptionBox.Text.Trim(),
                Flow = VlessFlowCombo.Text?.Trim() ?? string.Empty,
                Network = (VlessNetworkCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tcp",
                HeaderType = _streamHeaderType,
                Security = (VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "reality",
                Sni = VlessSniBox.Text.Trim(),
                Fingerprint = VlessFingerprintCombo.Text?.Trim() ?? string.Empty,
                PublicKey = VlessPublicKeyBox.Text.Trim(),
                ShortId = VlessShortIdBox.Text.Trim(),
                SpiderX = VlessSpiderXBox.Text.Trim(),
                Alpn = VlessAlpnBox.Text.Trim(),
                AllowInsecure = VlessAllowInsecureCheck.IsChecked == true,
                Path = VlessPathBox.Text.Trim(),
                HostHeader = VlessHostHeaderBox.Text.Trim(),
                ServiceName = VlessServiceNameBox.Text.Trim(),
                Mode = VlessModeBox.Text.Trim()
            };

            if (!newVless.Validate(out string vlessErr))
            {
                System.Windows.MessageBox.Show(this, vlessErr, AppLocalization.T("VLESS 参数校验失败", "VLESS Validation Failed"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
                return;
            }
        }
        else if (newProto == ProxyProtocol.Trojan)
        {
            newTrojan = new TrojanSettings
            {
                Password = TrojanPasswordInput.Password ?? string.Empty,
                Flow = TrojanFlowCombo.Text?.Trim() ?? string.Empty,
                Network = (VlessNetworkCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tcp",
                HeaderType = _streamHeaderType,
                Security = (VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tls",
                Sni = VlessSniBox.Text.Trim(),
                Fingerprint = VlessFingerprintCombo.Text?.Trim() ?? string.Empty,
                PublicKey = VlessPublicKeyBox.Text.Trim(),
                ShortId = VlessShortIdBox.Text.Trim(),
                SpiderX = VlessSpiderXBox.Text.Trim(),
                Alpn = VlessAlpnBox.Text.Trim(),
                AllowInsecure = VlessAllowInsecureCheck.IsChecked == true,
                Path = VlessPathBox.Text.Trim(),
                HostHeader = VlessHostHeaderBox.Text.Trim(),
                ServiceName = VlessServiceNameBox.Text.Trim(),
                Mode = VlessModeBox.Text.Trim()
            };

            if (!newTrojan.Validate(out string trojanErr))
            {
                System.Windows.MessageBox.Show(this, trojanErr, AppLocalization.T("Trojan 参数校验失败", "Trojan Validation Failed"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
                return;
            }
        }
        else if (newProto == ProxyProtocol.Vmess)
        {
            if (!int.TryParse(string.IsNullOrWhiteSpace(VmessAlterIdBox.Text) ? "0" : VmessAlterIdBox.Text.Trim(), out int alterId) || alterId < 0)
            {
                System.Windows.MessageBox.Show(this, AppLocalization.T("AlterId (aid) 必须为非负整数。", "AlterId (aid) must be a non-negative integer."), AppLocalization.T("VMess 参数校验失败", "VMess Validation Failed"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
                return;
            }

            string vmessSec = (VlessSecurityCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "none";
            if (string.Equals(vmessSec, "reality", StringComparison.OrdinalIgnoreCase)) vmessSec = "none";

            newVmess = new VmessSettings
            {
                Uuid = VmessUuidBox.Text.Trim(),
                AlterId = alterId,
                Cipher = string.IsNullOrWhiteSpace(VmessCipherCombo.Text) ? "auto" : VmessCipherCombo.Text.Trim(),
                Network = (VlessNetworkCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "tcp",
                HeaderType = _streamHeaderType,
                Security = vmessSec,
                Sni = VlessSniBox.Text.Trim(),
                Fingerprint = VlessFingerprintCombo.Text?.Trim() ?? string.Empty,
                Alpn = VlessAlpnBox.Text.Trim(),
                AllowInsecure = VlessAllowInsecureCheck.IsChecked == true,
                Path = VlessPathBox.Text.Trim(),
                HostHeader = VlessHostHeaderBox.Text.Trim(),
                ServiceName = VlessServiceNameBox.Text.Trim(),
                Mode = VlessModeBox.Text.Trim()
            };

            if (!newVmess.Validate(out string vmessErr))
            {
                System.Windows.MessageBox.Show(this, vmessErr, AppLocalization.T("VMess 参数校验失败", "VMess Validation Failed"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
                return;
            }
        }
        else if (newProto == ProxyProtocol.Shadowsocks)
        {
            newSs = new ShadowsocksSettings
            {
                Method = string.IsNullOrWhiteSpace(SsMethodCombo.Text) ? "aes-256-gcm" : SsMethodCombo.Text.Trim().ToLowerInvariant(),
                Password = SsPasswordInput.Password ?? string.Empty,
                Uot = SsUotCheck.IsChecked == true,
                UotVersion = 2,
                Plugin = _ssPlugin
            };

            if (!newSs.Validate(out string ssErr))
            {
                System.Windows.MessageBox.Show(this, ssErr, AppLocalization.T("Shadowsocks 参数校验失败", "Shadowsocks Validation Failed"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
                return;
            }
        }

        bool endpointChanged =
            ResultProxy.Protocol != newProto ||
            !string.Equals(ResultProxy.Host, host, StringComparison.OrdinalIgnoreCase) ||
            ResultProxy.Port != port ||
            (newProto == ProxyProtocol.Vless && (
                !string.Equals(ResultProxy.Vless?.Uuid, newVless?.Uuid, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(ResultProxy.Vless?.PublicKey, newVless?.PublicKey, StringComparison.Ordinal) ||
                !string.Equals(ResultProxy.Vless?.Sni, newVless?.Sni, StringComparison.OrdinalIgnoreCase))) ||
            (newProto == ProxyProtocol.Trojan && (
                !string.Equals(ResultProxy.Trojan?.Password, newTrojan?.Password, StringComparison.Ordinal) ||
                !string.Equals(ResultProxy.Trojan?.PublicKey, newTrojan?.PublicKey, StringComparison.Ordinal) ||
                !string.Equals(ResultProxy.Trojan?.Sni, newTrojan?.Sni, StringComparison.OrdinalIgnoreCase))) ||
            (newProto == ProxyProtocol.Vmess && (
                !string.Equals(ResultProxy.Vmess?.Uuid, newVmess?.Uuid, StringComparison.OrdinalIgnoreCase) ||
                ResultProxy.Vmess?.AlterId != newVmess?.AlterId ||
                !string.Equals(ResultProxy.Vmess?.Sni, newVmess?.Sni, StringComparison.OrdinalIgnoreCase))) ||
            (newProto == ProxyProtocol.Shadowsocks && (
                !string.Equals(ResultProxy.Shadowsocks?.Method, newSs?.Method, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(ResultProxy.Shadowsocks?.Password, newSs?.Password, StringComparison.Ordinal)));

        ResultProxy.Protocol = newProto;
        ResultProxy.Host = host;
        ResultProxy.Port = port;
        ResultProxy.Name = string.IsNullOrWhiteSpace(NameBox.Text) ? $"{ResultProxy.ProtocolDisplay} {host}:{port}" : NameBox.Text.Trim();
        ResultProxy.GroupName = ProxyAutoGrouper.NormalizeGroupName(GroupCombo.Text);

        if (IsXrayProtocol(newProto))
        {
            ResultProxy.Username = string.Empty;
            ResultProxy.Password = string.Empty;
            ResultProxy.Vless = newVless;
            ResultProxy.Trojan = newTrojan;
            ResultProxy.Vmess = newVmess;
            ResultProxy.Shadowsocks = newSs;
        }
        else
        {
            ResultProxy.Username = UsernameBox.Text.Trim();
            ResultProxy.Password = PasswordInput.Password ?? string.Empty;
            ResultProxy.Vless = null;
            ResultProxy.Trojan = null;
            ResultProxy.Vmess = null;
            ResultProxy.Shadowsocks = null;
        }

        if (endpointChanged)
        {
            ResultProxy.ExitIp = string.Empty;
            ResultProxy.ExitCountryCode = string.Empty;
            ResultProxy.ExitLocation = string.Empty;
            ResultProxy.ExitIsp = string.Empty;
            ResultProxy.ExitDetectError = string.Empty;
            ResultProxy.IsExitIpCopied = false;
        }

        Guid? selectedUpstreamId = (UpstreamProxyCombo.SelectedItem as ProxyChoiceItem)?.NullableId;
        Guid? selectedFailoverId = (FailoverProxyCombo.SelectedItem as ProxyChoiceItem)?.NullableId;
        int failoverTimeout = int.TryParse(FailoverTimeoutBox.Text.Trim(), out int parsedTimeout)
            ? Math.Clamp(parsedTimeout, 1, 60)
            : 5;

        Guid? prevUpstream = ResultProxy.UpstreamProxyId;
        Guid? prevFailover = ResultProxy.FailoverProxyId;
        int prevTimeout = ResultProxy.FailoverTimeoutSeconds;

        ResultProxy.UpstreamProxyId = selectedUpstreamId;
        ResultProxy.FailoverProxyId = selectedFailoverId;
        ResultProxy.FailoverTimeoutSeconds = failoverTimeout;

        if (!ProxyChainResolver.ValidateReferences(ResultProxy, _availableProxies, out string chainErr))
        {
            ResultProxy.UpstreamProxyId = prevUpstream;
            ResultProxy.FailoverProxyId = prevFailover;
            ResultProxy.FailoverTimeoutSeconds = prevTimeout;
            System.Windows.MessageBox.Show(this, chainErr, AppLocalization.T("链式/故障转移配置无效", "Invalid Chain / Failover"), System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            return;
        }

        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private static bool IsXrayProtocol(ProxyProtocol protocol) =>
        protocol is ProxyProtocol.Vless or ProxyProtocol.Trojan or ProxyProtocol.Vmess or ProxyProtocol.Shadowsocks;
}
