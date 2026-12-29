using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Services;

namespace AppProxy.UI.Views.Pages;

public partial class SettingsPageView : UserControl
{
    public SettingsPageView()
    {
        InitializeComponent();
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
}
