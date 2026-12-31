using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AppProxy.Core.Services;

namespace AppProxy.UI.Views.Pages;

public partial class SettingsPageView : UserControl
{
    public SettingsPageView()
    {
        InitializeComponent();
        DataObject.AddPastingHandler(SharedProxyPortBox, OnPortPasting);
        DataObject.AddPastingHandler(TestProbePortBox, OnPortPasting);
    }

    private void OnPortPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Space)
        {
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Enter)
        {
            if (ReferenceEquals(sender, SharedProxyPortBox))
            {
                CommitSharedProxyPort();
            }
            else if (ReferenceEquals(sender, TestProbePortBox))
            {
                CommitTestProbePort();
            }
        }
    }

    private void OnPortPreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        if (string.IsNullOrEmpty(e.Text)) return;
        foreach (char c in e.Text)
        {
            if (c < '0' || c > '9')
            {
                e.Handled = true;
                return;
            }
        }
    }

    private void OnPortPasting(object sender, DataObjectPastingEventArgs e)
    {
        if (!e.DataObject.GetDataPresent(typeof(string)))
        {
            e.CancelCommand();
            return;
        }

        string text = e.DataObject.GetData(typeof(string)) as string ?? string.Empty;
        if (text.Length == 0 || text.Any(c => c < '0' || c > '9'))
        {
            e.CancelCommand();
        }
    }

    private void OnSharedProxyPortLostFocus(object sender, RoutedEventArgs e) => CommitSharedProxyPort();

    private void CommitSharedProxyPort()
    {
        var vm = DataContext as AppProxy.UI.ViewModels.MainViewModel;
        string raw = SharedProxyPortBox.Text?.Trim() ?? string.Empty;
        int value;
        if (int.TryParse(raw, out int parsed))
        {
            value = Math.Clamp(parsed, 1024, 65535);
        }
        else
        {
            value = vm is not null && vm.SharedProxyPort is >= 1024 and <= 65535
                ? vm.SharedProxyPort
                : 10808;
        }
        if (vm is not null && vm.SharedProxyPort != value)
        {
            vm.SharedProxyPort = value;
        }
        if (!string.Equals(SharedProxyPortBox.Text, value.ToString(), StringComparison.Ordinal))
        {
            SharedProxyPortBox.Text = value.ToString();
        }
    }

    private void OnTestProbePortLostFocus(object sender, RoutedEventArgs e) => CommitTestProbePort();

    private void CommitTestProbePort()
    {
        var vm = DataContext as AppProxy.UI.ViewModels.MainViewModel;
        string raw = TestProbePortBox.Text?.Trim() ?? string.Empty;
        int value;
        if (int.TryParse(raw, out int parsed))
        {
            value = Math.Clamp(parsed, 1, 65535);
        }
        else
        {
            value = vm is not null && vm.TestProbePort is >= 1 and <= 65535
                ? vm.TestProbePort
                : 80;
        }
        if (vm is not null && vm.TestProbePort != value)
        {
            vm.TestProbePort = value;
        }
        if (!string.Equals(TestProbePortBox.Text, value.ToString(), StringComparison.Ordinal))
        {
            TestProbePortBox.Text = value.ToString();
        }
    }

    private void OnBrowseXrayCoreClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = AppLocalization.T("选择 Xray-core 可执行文件 (xray.exe)", "Select Xray-core executable (xray.exe)"),
            Filter = AppLocalization.T(
                "xray.exe|xray.exe|可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*",
                "xray.exe|xray.exe|Executables (*.exe)|*.exe|All Files (*.*)|*.*")
        };
        Window? owner = Window.GetWindow(this);
        bool? picked = owner is not null ? dlg.ShowDialog(owner) : dlg.ShowDialog();
        if (picked == true)
        {
            App.ViewModel.XrayCorePath = dlg.FileName;
        }
    }

    private void OnManageRoutingRulesClick(object sender, RoutedEventArgs e)
    {
        var vm = DataContext as AppProxy.UI.ViewModels.MainViewModel ?? App.ViewModel;
        var dlg = new RoutingRulesDialog(vm)
        {
            Owner = Window.GetWindow(this)
        };
        dlg.ShowDialog();
    }

    private void OnOpenConfigBackupClick(object sender, RoutedEventArgs e)
    {
        var vm = DataContext as AppProxy.UI.ViewModels.MainViewModel ?? App.ViewModel;
        var dlg = new ConfigBackupDialog(vm)
        {
            Owner = Window.GetWindow(this)
        };
        dlg.ShowDialog();
    }
}
