using System.IO;
using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using Microsoft.Win32;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class AppEditDialog : FluentWindow
{
    private sealed record ProxyChoice(Guid? Id, string DisplayName);
    private readonly bool _isEditMode;
    private bool _isolateToggledByUser;

    public AppProfile ResultApp { get; private set; }

    public AppEditDialog(AppProfile? existing, IEnumerable<ProxyProfile> proxies)
    {
        InitializeComponent();

        _isEditMode = existing is not null;
        ResultApp = existing?.Clone() ?? new AppProfile();
        _isolateToggledByUser = _isEditMode;

        var choices = new List<ProxyChoice> { new(null, "直连 (Direct - 不走代理)") };
        choices.AddRange(proxies.Select(p => new ProxyChoice(p.Id, $"{p.Name} ({p.ProtocolDisplay} {p.EndpointDisplay})")));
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
        InjectChildrenToggle.IsChecked = ResultApp.InjectChildren;
        IgnoreSystemProxyToggle.IsChecked = ResultApp.IgnoreSystemProxy;
        EnableUdpProxyToggle.IsChecked = ResultApp.EnableUdpProxy;
        BlockPublicUdpToggle.IsChecked = ResultApp.BlockPublicUdp;
        IsolateProfileToggle.IsChecked = ResultApp.GetEffectiveIsolateProfileDir();
        MaxInstancesBox.Text = ResultApp.MaxInstances.ToString();
        UpdateStepperButtonState();
        UpdateBrowserModeUi();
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
        UpdateCompatibilityBanner(exePath);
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
            Filter = "应用程序与快捷方式 (*.exe;*.lnk)|*.exe;*.lnk|可执行文件 (*.exe)|*.exe|快捷方式 (*.lnk)|*.lnk|所有文件 (*.*)|*.*",
            Title = "选择要注入代理的应用程序或快捷方式",
            DereferenceLinks = false
        };
        if (dlg.ShowDialog(this) == true)
        {
            var resolved = ShortcutResolver.ResolveInputPath(dlg.FileName);
            if (!resolved.Ok)
            {
                System.Windows.MessageBox.Show(
                    this,
                    resolved.Error ?? "无法解析所选文件。",
                    "提示",
                    System.Windows.MessageBoxButton.OK,
                    MessageBoxImage.Warning);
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
            System.Windows.MessageBox.Show(this, "请填写或选择可执行文件路径。", "提示", System.Windows.MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        bool isBrowser = AppProfile.IsSupportedBrowserExe(exePath);
        int maxInstances = 1;
        if (!isBrowser && (!int.TryParse(MaxInstancesBox.Text.Trim(), out maxInstances) || maxInstances < 1))
        {
            System.Windows.MessageBox.Show(this, "最大运行实例数必须为不小于 1 的整数。", "提示", System.Windows.MessageBoxButton.OK, MessageBoxImage.Information);
            MaxInstancesBox.Focus();
            return;
        }

        ResultApp.Name = string.IsNullOrWhiteSpace(NameBox.Text)
            ? Path.GetFileNameWithoutExtension(exePath)
            : NameBox.Text.Trim();
        ResultApp.ExePath = exePath;
        ResultApp.Arguments = ArgsBox.Text.Trim();
        ResultApp.WorkingDirectory = WorkDirBox.Text.Trim();
        ResultApp.ProxyProfileId = isBrowser ? null : (ProxyCombo.SelectedItem as ProxyChoice)?.Id;
        ResultApp.RemoteDns = RemoteDnsToggle.IsChecked == true;
        ResultApp.BypassLan = BypassLanToggle.IsChecked == true;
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
