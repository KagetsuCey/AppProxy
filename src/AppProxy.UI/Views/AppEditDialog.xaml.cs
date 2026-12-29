using System.IO;
using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using Microsoft.Win32;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class AppEditDialog : FluentWindow
{
    private readonly bool _isEditMode;
    private readonly Dictionary<Guid, ProxyProfile> _proxiesById;
    private bool _isInitializing = true;
    private bool _autoAppliedCurrentProxy;
    private bool _browserPolicyApplied;
    private bool _isolateToggledByUser;

    public AppProfile ResultApp { get; private set; }

    public AppEditDialog(AppProfile? existing, IEnumerable<ProxyProfile> proxies)
    {
        InitializeComponent();

        _isEditMode = existing is not null;
        ResultApp = existing?.Clone() ?? new AppProfile();
        _isolateToggledByUser = _isEditMode;

        var choices = new List<ProxyChoiceItem> { ProxyChoiceItem.CreateDirect(AppLocalization.T("直连 (Direct - 不走代理)", "Direct (No Proxy)")) };
        _proxiesById = new Dictionary<Guid, ProxyProfile>();
        foreach (var proxy in proxies)
        {
            _proxiesById.TryAdd(proxy.Id, proxy);
            choices.Add(ProxyChoiceItem.CreateForProxy(proxy, $"{proxy.Name} ({proxy.ProtocolDisplay} {proxy.EndpointDisplay})"));
        }
        ProxyCombo.ItemsSource = choices;

        NameBox.Text = ResultApp.Name;
        ExePathBox.Text = ResultApp.ExePath;
        ExePathBox.TextChanged += (_, _) => UpdateBrowserModeUi();
        ArgsBox.Text = ResultApp.Arguments;
        WorkDirBox.Text = ResultApp.WorkingDirectory;
        ProxyCombo.SelectedValue = ResultApp.ProxyProfileId;
        if (ProxyCombo.SelectedItem is null)
        {
            ProxyCombo.SelectedIndex = 0;
        }

        RemoteDnsToggle.IsChecked = ResultApp.RemoteDns;
        BypassLanToggle.IsChecked = ResultApp.BypassLan;
        BypassCnToggle.IsChecked = ResultApp.BypassCn;
        InjectChildrenToggle.IsChecked = ResultApp.InjectChildren;
        IgnoreSystemProxyToggle.IsChecked = ResultApp.IgnoreSystemProxy;
        EnableUdpProxyToggle.IsChecked = ResultApp.EnableUdpProxy;
        BlockPublicUdpToggle.IsChecked = ResultApp.BlockPublicUdp;
        IsolateProfileToggle.IsChecked = ResultApp.GetEffectiveIsolateProfileDir();
        MaxInstancesBox.Text = ResultApp.MaxInstances.ToString();
        _isInitializing = false;

        if (!_isEditMode)
        {
            if (AppProfile.IsSupportedBrowserExe(ExePathBox.Text.Trim()))
            {
                ApplyPresetToToggles(ProxySecurityPolicyAdvisor.RecommendForBrowser());
                _browserPolicyApplied = true;
            }
            else
            {
                ApplyPresetToToggles(ProxySecurityPolicyAdvisor.Recommend(GetSelectedProxy()));
                _autoAppliedCurrentProxy = true;
            }
        }

        UpdateStepperButtonState();
        UpdateBrowserModeUi();
        UpdateProxySecurityBanner();
    }

    private void UpdateBrowserModeUi()
    {
        if (!IsInitialized || AppProxySection is null)
        {
            return;
        }

        string exePath = ExePathBox.Text.Trim();
        bool isBrowser = AppProfile.IsSupportedBrowserExe(exePath);
        AppProxySection.Visibility = isBrowser ? Visibility.Collapsed : Visibility.Visible;
        BrowserAccountHintBanner.Visibility = isBrowser ? Visibility.Visible : Visibility.Collapsed;
        IsolateProfileSection.Visibility = isBrowser ? Visibility.Collapsed : Visibility.Visible;
        MaxInstancesSection.Visibility = isBrowser ? Visibility.Collapsed : Visibility.Visible;
        if (!_isEditMode && isBrowser && !_browserPolicyApplied)
        {
            ApplyPresetToToggles(ProxySecurityPolicyAdvisor.RecommendForBrowser());
            _browserPolicyApplied = true;
            UpdateProxySecurityBanner();
        }

        UpdateCompatibilityBanner(exePath);
    }

    private ProxyProfile? GetSelectedProxy() =>
        (ProxyCombo.SelectedItem as ProxyChoiceItem)?.NullableId is Guid id && _proxiesById.TryGetValue(id, out var proxy)
            ? proxy
            : null;

    private void ApplyPresetToToggles(ProxySecurityPolicyPreset preset)
    {
        RemoteDnsToggle.IsChecked = preset.RemoteDns;
        BypassLanToggle.IsChecked = preset.BypassLan;
        InjectChildrenToggle.IsChecked = preset.InjectChildren;
        IgnoreSystemProxyToggle.IsChecked = preset.IgnoreSystemProxy;
        EnableUdpProxyToggle.IsChecked = preset.EnableUdpProxy;
        BlockPublicUdpToggle.IsChecked = preset.BlockPublicUdp;
    }

    private bool TogglesMatchPreset(ProxySecurityPolicyPreset preset) =>
        (RemoteDnsToggle.IsChecked == true) == preset.RemoteDns &&
        (BypassLanToggle.IsChecked == true) == preset.BypassLan &&
        (InjectChildrenToggle.IsChecked == true) == preset.InjectChildren &&
        (IgnoreSystemProxyToggle.IsChecked == true) == preset.IgnoreSystemProxy &&
        (EnableUdpProxyToggle.IsChecked == true) == preset.EnableUdpProxy &&
        (BlockPublicUdpToggle.IsChecked == true) == preset.BlockPublicUdp;

    private void OnProxySelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_isInitializing || !IsInitialized) return;

        ApplyRecommendedProxyPolicy();
    }

    private void OnApplyRecommendedPolicyClick(object sender, RoutedEventArgs e) => ApplyRecommendedProxyPolicy();

    private void ApplyRecommendedProxyPolicy()
    {
        ApplyPresetToToggles(ProxySecurityPolicyAdvisor.Recommend(GetSelectedProxy()));
        _autoAppliedCurrentProxy = true;
        UpdateProxySecurityBanner();
    }

    private void OnPolicyToggleChanged(object sender, RoutedEventArgs e)
    {
        _autoAppliedCurrentProxy = false;
        UpdateProxySecurityBanner();
    }

    private void UpdateProxySecurityBanner()
    {
        if (ProxySecurityBanner is null || ProxySecurityTitleText is null || ProxySecurityDetailText is null ||
            ApplyRecommendedPolicyBtn is null) return;

        ProxySecurityPolicyPreset preset = ProxySecurityPolicyAdvisor.Recommend(GetSelectedProxy());
        bool matches = TogglesMatchPreset(preset);
        var (bgKey, borderKey, fgKey) = preset.Severity switch
        {
            ProxySecuritySeverity.Safe => ("SemanticSuccessBgBrush", "SemanticSuccessBorderBrush", "SemanticSuccessBrush"),
            ProxySecuritySeverity.Info => ("SemanticInfoBgBrush", "SemanticInfoBorderBrush", "SemanticInfoBrush"),
            ProxySecuritySeverity.Warning => ("SemanticWarningBgBrush", "SemanticWarningBorderBrush", "SemanticWarningBrush"),
            _ => ("SemanticNeutralBgBrush", "SemanticNeutralBorderBrush", "TextFillColorPrimaryBrush")
        };

        if (TryFindResource(bgKey) is System.Windows.Media.Brush bg) ProxySecurityBanner.Background = bg;
        if (TryFindResource(borderKey) is System.Windows.Media.Brush border) ProxySecurityBanner.BorderBrush = border;
        if (TryFindResource(fgKey) is System.Windows.Media.Brush fg) ProxySecurityTitleText.Foreground = fg;

        ProxySecurityTitleText.Text = (matches, _autoAppliedCurrentProxy) switch
        {
            (true, true) => AppLocalization.T($"已自动勾选安全隐私配置 · {preset.Title}", $"Auto-applied security preset · {preset.Title}"),
            (true, false) => AppLocalization.T($"当前配置符合推荐 · {preset.Title}", $"Matches recommended preset · {preset.Title}"),
            _ => AppLocalization.T($"推荐安全配置 · {preset.Title}（当前已自定义）", $"Recommended preset · {preset.Title} (Customized)")
        };
        ProxySecurityDetailText.Text = preset.Detail;
        ApplyRecommendedPolicyBtn.Visibility = matches ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateCompatibilityBanner(string exePath)
    {
        if (CompatibilityBanner is null) return;

        TargetCompatibilityResult compat = TargetCompatibilityInspector.Inspect(exePath);
        if (compat.Severity == TargetCompatibilitySeverity.Ok)
        {
            CompatibilityBanner.Visibility = Visibility.Collapsed;
            return;
        }

        bool isBlocked = compat.Severity == TargetCompatibilitySeverity.Blocked;
        string bgKey = isBlocked ? "SemanticErrorBgBrush" : "SemanticWarningBgBrush";
        string borderKey = isBlocked ? "SemanticErrorBorderBrush" : "SemanticWarningBorderBrush";
        string fgKey = isBlocked ? "SemanticErrorBrush" : "SemanticWarningBrush";

        if (TryFindResource(bgKey) is System.Windows.Media.Brush bg) CompatibilityBanner.Background = bg;
        if (TryFindResource(borderKey) is System.Windows.Media.Brush border) CompatibilityBanner.BorderBrush = border;
        if (TryFindResource(fgKey) is System.Windows.Media.Brush fg) CompatibilityTitleText.Foreground = fg;

        CompatibilityTitleText.Text = compat.Summary;
        CompatibilityDetailText.Text = compat.Detail;
        CompatibilityBanner.Visibility = Visibility.Visible;
    }

    private void OnDecrementMaxInstances(object sender, RoutedEventArgs e)
    {
        int current = int.TryParse(MaxInstancesBox.Text.Trim(), out int parsed) ? parsed : 1;
        int next = Math.Max(1, current - 1);
        MaxInstancesBox.Text = next.ToString();
        UpdateStepperButtonState();
    }

    private void OnIncrementMaxInstances(object sender, RoutedEventArgs e)
    {
        int current = int.TryParse(MaxInstancesBox.Text.Trim(), out int parsed) ? Math.Max(1, parsed) : 1;
        int next = current < int.MaxValue ? current + 1 : int.MaxValue;
        MaxInstancesBox.Text = next.ToString();
        UpdateStepperButtonState();
    }

    private void OnMaxInstancesTextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        UpdateStepperButtonState();
    }

    private void UpdateStepperButtonState()
    {
        if (!IsInitialized || DecrementMaxInstancesBtn is null || MaxInstancesBox is null)
        {
            return;
        }

        DecrementMaxInstancesBtn.IsEnabled =
            int.TryParse(MaxInstancesBox.Text.Trim(), out int parsed) && parsed > 1;
    }

    private void OnIsolateProfileClick(object sender, RoutedEventArgs e)
    {
        _isolateToggledByUser = true;
    }

    private void OnBrowseExe(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = AppLocalization.T(
                "应用程序与快捷方式 (*.exe;*.lnk)|*.exe;*.lnk|可执行文件 (*.exe)|*.exe|快捷方式 (*.lnk)|*.lnk|所有文件 (*.*)|*.*",
                "Apps & Shortcuts (*.exe;*.lnk)|*.exe;*.lnk|Executables (*.exe)|*.exe|Shortcuts (*.lnk)|*.lnk|All Files (*.*)|*.*"),
            Title = AppLocalization.T("选择要注入代理的应用程序或快捷方式", "Select an application or shortcut to proxy"),
            DereferenceLinks = false
        };
        if (dlg.ShowDialog(this) == true)
        {
            var resolved = ShortcutResolver.ResolveInputPath(dlg.FileName);
            if (!resolved.Ok)
            {
                System.Windows.MessageBox.Show(
                    this,
                    resolved.Error ?? AppLocalization.T("无法解析所选文件。", "Unable to resolve the selected file."),
                    AppLocalization.T("提示", "Notice"),
                    System.Windows.MessageBoxButton.OK,
                    System.Windows.MessageBoxImage.Warning);
                return;
            }

            ExePathBox.Text = resolved.TargetExePath;
            if (string.IsNullOrWhiteSpace(NameBox.Text))
            {
                NameBox.Text = resolved.DisplayName;
            }
            if (!string.IsNullOrWhiteSpace(resolved.Arguments) && string.IsNullOrWhiteSpace(ArgsBox.Text))
            {
                ArgsBox.Text = resolved.Arguments;
            }
            if (string.IsNullOrWhiteSpace(WorkDirBox.Text))
            {
                WorkDirBox.Text = resolved.WorkingDirectory;
            }
            if (!_isolateToggledByUser)
            {
                IsolateProfileToggle.IsChecked = AppProfile.IsSupportedBrowserExe(resolved.TargetExePath);
            }
        }
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        string exePath = ExePathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(exePath))
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("请填写或选择可执行文件路径。", "Please enter or select an executable path."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
            return;
        }

        bool isBrowser = AppProfile.IsSupportedBrowserExe(exePath);
        int maxInstances = 1;
        if (!isBrowser && (!int.TryParse(MaxInstancesBox.Text.Trim(), out maxInstances) || maxInstances < 1))
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("最大运行实例数必须为不小于 1 的整数。", "Max concurrent instances must be an integer >= 1."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
            MaxInstancesBox.Focus();
            return;
        }

        ResultApp.Name = string.IsNullOrWhiteSpace(NameBox.Text)
            ? Path.GetFileNameWithoutExtension(exePath)
            : NameBox.Text.Trim();
        ResultApp.ExePath = exePath;
        ResultApp.Arguments = ArgsBox.Text.Trim();
        ResultApp.WorkingDirectory = WorkDirBox.Text.Trim();
        ResultApp.ProxyProfileId = isBrowser ? null : (ProxyCombo.SelectedItem as ProxyChoiceItem)?.NullableId;
        ResultApp.RemoteDns = RemoteDnsToggle.IsChecked == true;
        ResultApp.BypassLan = BypassLanToggle.IsChecked == true;
        ResultApp.BypassCn = BypassCnToggle.IsChecked == true;
        ResultApp.InjectChildren = InjectChildrenToggle.IsChecked == true;
        ResultApp.IgnoreSystemProxy = IgnoreSystemProxyToggle.IsChecked == true;
        ResultApp.EnableUdpProxy = EnableUdpProxyToggle.IsChecked == true;
        ResultApp.BlockPublicUdp = BlockPublicUdpToggle.IsChecked == true;
        ResultApp.MaxInstances = maxInstances;
        ResultApp.IsolateProfileDir = isBrowser || IsolateProfileToggle.IsChecked == true;
        if (isBrowser)
        {
            ResultApp.EnsureProfileRootFolderName();
            if (!_isEditMode)
            {
                ResultApp.LegacyProfileMigrated = true;
            }
        }

        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
