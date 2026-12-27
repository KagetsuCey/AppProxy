using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class ProxyGroupInputDialog : FluentWindow
{
    public string GroupName { get; private set; } = string.Empty;

    public ProxyGroupInputDialog(
        string title,
        string prompt,
        string initialValue = "",
        IEnumerable<string>? existingGroups = null)
    {
        InitializeComponent();
        Title = title;
        PromptTextBlock.Text = prompt;
        GroupCombo.ItemsSource = existingGroups;
        GroupCombo.Text = initialValue;
        Loaded += (_, _) => GroupCombo.Focus();
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        string groupName = ProxyAutoGrouper.NormalizeGroupName(GroupCombo.Text);
        if (groupName.Length == 0)
        {
            ValidationTextBlock.Text = AppLocalization.T(
                $"请输入分组名称，且名称不能为「{ProxyProfile.UngroupedDisplayName}」。",
                $"Please enter a group name (cannot be \"{ProxyProfile.UngroupedDisplayName}\").");
            ValidationTextBlock.Visibility = Visibility.Visible;
            GroupCombo.Focus();
            return;
        }

        GroupName = groupName;
        DialogResult = true;
    }
}
