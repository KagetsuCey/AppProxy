using System.Collections.Specialized;
using System.Windows;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class ProxySubscriptionsDialog : FluentWindow
{
    private readonly MainViewModel _viewModel;
    private ProxySubscription? _editing;

    public ProxySubscriptionsDialog(MainViewModel viewModel)
    {
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        InitializeComponent();

        GroupCombo.ItemsSource = _viewModel.GetExistingProxyGroupNames();
        FetchProxyCombo.ItemsSource = _viewModel.XrayDownloadProxyChoices;
        FetchProxyCombo.SelectedValue = Guid.Empty;
        SubscriptionsListView.ItemsSource = _viewModel.Subscriptions;
        _viewModel.Subscriptions.CollectionChanged += OnSubscriptionsChanged;
        Closed += (_, _) => _viewModel.Subscriptions.CollectionChanged -= OnSubscriptionsChanged;
        UpdateEmptyState();
    }

    private void OnSubscriptionsChanged(object? sender, NotifyCollectionChangedEventArgs e) => UpdateEmptyState();

    private void UpdateEmptyState()
    {
        int count = _viewModel.Subscriptions.Count;
        CountText.Text = count > 0 ? $"({count})" : string.Empty;
        EmptyStateText.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
        RefreshAllButton.IsEnabled = count > 0;
    }

    private void OnPasteUrlClick(object sender, RoutedEventArgs e)
    {
        if (ClipboardHelper.TryGetText(out string text, out string? error) && !string.IsNullOrWhiteSpace(text))
        {
            UrlBox.Text = text.Trim();
            FeedbackBorder.Visibility = Visibility.Collapsed;
        }
        else
        {
            ShowFeedback(error ?? "剪贴板为空。", isError: true);
        }
    }

    private async void OnSubmitSubscriptionClick(object sender, RoutedEventArgs e)
    {
        string url = UrlBox.Text.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https"))
        {
            ShowFeedback("请输入有效的 http:// 或 https:// 订阅链接。", isError: true);
            return;
        }

        Guid? fetchProxyId = FetchProxyCombo.SelectedValue is Guid id && id != Guid.Empty ? id : null;
        string groupName = ProxyAutoGrouper.NormalizeGroupName(GroupCombo.Text);
        bool autoGroup = AutoGroupCheckBox.IsChecked == true;
        string name = NameBox.Text.Trim();

        ProxySubscription target = _editing ?? new ProxySubscription();
        target.Url = url;
        target.Name = name;
        target.GroupName = groupName;
        target.AutoGroupNodes = autoGroup;
        target.FetchProxyId = fetchProxyId;

        SetBusy(true, $"正在拉取订阅 {uri.Host}...");
        try
        {
            var (ok, summary) = await _viewModel.AddOrUpdateAndFetchSubscriptionAsync(target);
            ShowFeedback(summary, isError: !ok);
            if (ok)
            {
                ResetForm();
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnRefreshSubscriptionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxySubscription sub) return;

        SetBusy(true, $"正在更新订阅「{sub.Name}」...");
        try
        {
            var (ok, summary) = await _viewModel.AddOrUpdateAndFetchSubscriptionAsync(sub);
            ShowFeedback(summary, isError: !ok);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnRefreshAllClick(object sender, RoutedEventArgs e)
    {
        SetBusy(true, "正在更新全部订阅...");
        try
        {
            string summary = await _viewModel.RefreshAllSubscriptionsAsync();
            ShowFeedback(summary, isError: summary.Contains("失败"));
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void OnEditSubscriptionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxySubscription sub) return;
        _editing = sub;
        FormHeaderText.Text = $"编辑订阅：{sub.Name}";
        UrlBox.Text = sub.Url;
        NameBox.Text = sub.Name;
        GroupCombo.Text = sub.GroupName;
        AutoGroupCheckBox.IsChecked = sub.AutoGroupNodes;
        FetchProxyCombo.SelectedValue = sub.FetchProxyId ?? Guid.Empty;
        SubmitButton.Content = "保存并更新";
        CancelEditButton.Visibility = Visibility.Visible;
        FeedbackBorder.Visibility = Visibility.Collapsed;
    }

    private void OnCancelEditClick(object sender, RoutedEventArgs e) => ResetForm();

    private void OnDeleteSubscriptionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxySubscription sub) return;
        System.Windows.MessageBoxResult result = System.Windows.MessageBox.Show(
            this,
            $"是否同时删除订阅「{sub.Name}」导入的节点？\n选择“是”删除订阅及关联节点；选择“否”仅删除订阅并保留节点；选择“取消”放弃操作。",
            "删除订阅",
            System.Windows.MessageBoxButton.YesNoCancel,
            MessageBoxImage.Question);

        if (result == System.Windows.MessageBoxResult.Cancel) return;
        if (ReferenceEquals(_editing, sub)) ResetForm();
        _viewModel.DeleteSubscription(sub, removeNodes: result == System.Windows.MessageBoxResult.Yes);
        ShowFeedback($"已删除订阅「{sub.Name}」", isError: false);
    }

    private void ResetForm()
    {
        _editing = null;
        FormHeaderText.Text = "添加订阅链接";
        UrlBox.Clear();
        NameBox.Clear();
        GroupCombo.Text = string.Empty;
        AutoGroupCheckBox.IsChecked = true;
        FetchProxyCombo.SelectedValue = Guid.Empty;
        SubmitButton.Content = "添加并拉取订阅";
        CancelEditButton.Visibility = Visibility.Collapsed;
        GroupCombo.ItemsSource = _viewModel.GetExistingProxyGroupNames();
    }

    private void SetBusy(bool busy, string? statusText = null)
    {
        SubmitButton.IsEnabled = !busy;
        RefreshAllButton.IsEnabled = !busy && _viewModel.Subscriptions.Count > 0;
        if (busy && !string.IsNullOrEmpty(statusText))
        {
            ShowFeedback(statusText, isError: false);
        }
    }

    private void ShowFeedback(string message, bool isError)
    {
        FeedbackText.Text = message;
        FeedbackBorder.Background = (TryFindResource(isError ? "SemanticErrorBgBrush" : "SemanticInfoBgBrush") as Brush)
            ?? (isError ? Brushes.MistyRose : Brushes.AliceBlue);
        FeedbackBorder.BorderBrush = (TryFindResource(isError ? "SemanticErrorBorderBrush" : "SemanticInfoBorderBrush") as Brush)
            ?? (isError ? Brushes.IndianRed : Brushes.SteelBlue);
        FeedbackText.Foreground = (TryFindResource(isError ? "SemanticErrorBrush" : "SemanticInfoBrush") as Brush)
            ?? (isError ? Brushes.Crimson : Brushes.RoyalBlue);
        FeedbackBorder.Visibility = Visibility.Visible;
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
