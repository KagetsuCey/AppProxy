using System.Windows;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class MainWindow : FluentWindow
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = App.ViewModel;
    }

    private void OnOpenMonitorClick(object sender, RoutedEventArgs e)
    {
        App.ViewModel.SelectedNavIndex = 2;
    }
}
