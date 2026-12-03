using System.Windows;
using System.Windows.Controls;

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
            Title = "选择 Xray-core 可执行文件 (xray.exe)",
            Filter = "xray.exe|xray.exe|可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*"
        };
        Window? owner = Window.GetWindow(this);
        bool? picked = owner is not null ? dlg.ShowDialog(owner) : dlg.ShowDialog();
        if (picked == true)
        {
            App.ViewModel.XrayCorePath = dlg.FileName;
        }
    }
}
