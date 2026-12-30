using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.Win32;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class ProxyBatchExportDialog : FluentWindow
{
    private sealed partial class ExportNodeItem : ObservableObject
    {
        public ExportNodeItem(ProxyProfile profile, bool isFilteredMatch, bool isChecked)
        {
            Profile = profile;
            IsFilteredMatch = isFilteredMatch;
            _isChecked = isChecked;
        }

        public ProxyProfile Profile { get; }
        public bool IsFilteredMatch { get; }

        [ObservableProperty]
        private bool _isChecked;

        public string Name => Profile.Name;
        public string ProtocolDisplay => Profile.ProtocolDisplay;
        public string EndpointDisplay => Profile.EndpointDisplay;

        public string SecondaryTag
        {
            get
            {
                if (!string.IsNullOrWhiteSpace(Profile.ExitCountryCode))
                {
                    return Profile.ExitCountryCode.Trim();
                }

                if (Profile.LastLatencyMs.HasValue)
                {
                    return $"{Profile.LastLatencyMs.Value}ms";
                }

                return string.Empty;
            }
        }
    }

    private readonly ObservableCollection<ExportNodeItem> _allItems = new();
    private readonly ICollectionView _itemsView;
    private readonly bool _showFilterOption;
    private bool _suppressRefresh;

    public string? LastStatusMessage { get; private set; }

    public ProxyBatchExportDialog(
        IReadOnlyList<ProxyProfile> allProxies,
        IReadOnlyList<ProxyProfile>? filteredProxies = null,
        bool isFiltered = false,
        IReadOnlyCollection<Guid>? preselectedIds = null,
        bool defaultEncryptCredentials = false)
    {
        IReadOnlyList<ProxyProfile> safeAll = allProxies ?? [];
        var filteredSet = (filteredProxies ?? safeAll).Select(p => p.Id).ToHashSet();
        bool hasPreselection = preselectedIds is { Count: > 0 };
        var preselectedSet = hasPreselection ? preselectedIds!.ToHashSet() : null;
        _showFilterOption = isFiltered && filteredSet.Count > 0 && filteredSet.Count < safeAll.Count;

        foreach (ProxyProfile proxy in safeAll)
        {
            bool inFiltered = filteredSet.Contains(proxy.Id);
            bool initialChecked = hasPreselection
                ? preselectedSet!.Contains(proxy.Id)
                : (!_showFilterOption || inFiltered);

            var item = new ExportNodeItem(proxy, inFiltered, initialChecked);
            item.PropertyChanged += OnExportItemPropertyChanged;
            _allItems.Add(item);
        }

        InitializeComponent();

        _itemsView = CollectionViewSource.GetDefaultView(_allItems);
        _itemsView.Filter = FilterExportItem;
        NodeChecklistControl.ItemsSource = _itemsView;

        if (_showFilterOption)
        {
            SelectFilteredOnlyButton.Visibility = Visibility.Visible;
        }
        if (EncryptCredentialsCheck is not null)
        {
            EncryptCredentialsCheck.IsChecked = defaultEncryptCredentials;
        }
        if (defaultEncryptCredentials && FormatCombo is not null)
        {
            foreach (object obj in FormatCombo.Items)
            {
                if (obj is ComboBoxItem cbi &&
                    string.Equals(cbi.Tag?.ToString(), "Json", StringComparison.OrdinalIgnoreCase))
                {
                    FormatCombo.SelectedItem = cbi;
                    break;
                }
            }
        }

        RefreshOutput();
    }

    private bool IsJsonMode =>
        string.Equals((FormatCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString(), "Json", StringComparison.OrdinalIgnoreCase);

    private List<ProxyProfile> SelectedProxies =>
        _allItems.Where(i => i.IsChecked).Select(i => i.Profile).ToList();

    private bool FilterExportItem(object obj)
    {
        if (obj is not ExportNodeItem item) return false;
        string query = NodeFilterBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(query)) return true;

        ProxyProfile p = item.Profile;
        return p.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               (p.GroupName?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false) ||
               p.EffectiveGroupName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.Host.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.EndpointDisplay.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.ProtocolDisplay.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.ExitIp.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.ExitLocation.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               p.ExitCountryCode.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private void OnExportItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_suppressRefresh) return;
        if (e.PropertyName == nameof(ExportNodeItem.IsChecked))
        {
            RefreshOutput();
        }
    }

    private void OnOptionChanged(object sender, RoutedEventArgs e)
    {
        RefreshOutput();
    }

    private void OnNodeFilterChanged(object sender, TextChangedEventArgs e)
    {
        _itemsView.Refresh();
    }

    private void OnSelectAllClick(object sender, RoutedEventArgs e)
    {
        SetVisibleSelection(_ => true);
    }

    private void OnInvertSelectionClick(object sender, RoutedEventArgs e)
    {
        SetVisibleSelection(item => !item.IsChecked);
    }

    private void OnClearSelectionClick(object sender, RoutedEventArgs e)
    {
        SetVisibleSelection(_ => false);
    }

    private void OnSelectFilteredOnlyClick(object sender, RoutedEventArgs e)
    {
        _suppressRefresh = true;
        try
        {
            foreach (ExportNodeItem item in _allItems)
            {
                item.IsChecked = item.IsFilteredMatch;
            }
        }
        finally
        {
            _suppressRefresh = false;
        }
        RefreshOutput();
    }

    private void SetVisibleSelection(Func<ExportNodeItem, bool> selector)
    {
        _suppressRefresh = true;
        try
        {
            foreach (ExportNodeItem item in _itemsView.Cast<ExportNodeItem>())
            {
                item.IsChecked = selector(item);
            }
        }
        finally
        {
            _suppressRefresh = false;
        }
        RefreshOutput();
    }

    private void RefreshOutput()
    {
        if (!IsInitialized || OutputTextBox is null || FormatCombo is null || SummaryTextBlock is null)
        {
            return;
        }

        List<ProxyProfile> target = SelectedProxies;
        int checkedCount = target.Count;
        bool hasSelection = checkedCount > 0;

        bool isJson = IsJsonMode;
        if (EncryptCredentialsCheck is not null)
        {
            EncryptCredentialsCheck.Visibility = isJson ? Visibility.Visible : Visibility.Collapsed;
        }

        if (!hasSelection)
        {
            OutputTextBox.Text = string.Empty;
        }
        else if (isJson)
        {
            try
            {
                OutputTextBox.Text = ProxyBatchParser.ExportToJson(target, EncryptCredentialsCheck?.IsChecked == true);
            }
            catch (Exception ex)
            {
                OutputTextBox.Text = AppLocalization.T($"导出失败: {ex.Message}", $"Export failed: {ex.Message}");
            }
        }
        else
        {
            OutputTextBox.Text = ProxyBatchParser.ExportToUriLines(target);
        }

        SummaryTextBlock.Text = AppLocalization.T(
            $"已选 {checkedCount} / {_allItems.Count} 个节点",
            $"Selected {checkedCount} / {_allItems.Count} nodes");
        PreviewFormatBadgeText.Text = IsJsonMode
            ? AppLocalization.T("JSON 配置", "JSON Config")
            : AppLocalization.T("URI 列表", "URI List");
        PreviewCountText.Text = AppLocalization.T($"{checkedCount} 项", $"{checkedCount} items");
        CopyButton.Content = hasSelection
            ? AppLocalization.T($"复制到剪贴板 ({checkedCount})", $"Copy to Clipboard ({checkedCount})")
            : AppLocalization.T("复制到剪贴板", "Copy to Clipboard");
        CopyButton.IsEnabled = hasSelection;
        SaveFileButton.IsEnabled = hasSelection;
        EmptySelectionHintText.Visibility = hasSelection ? Visibility.Collapsed : Visibility.Visible;

        if (FeedbackBorder is not null)
        {
            FeedbackBorder.Visibility = Visibility.Collapsed;
        }
    }

    private void OnCopyClipboardClick(object sender, RoutedEventArgs e)
    {
        List<ProxyProfile> selected = SelectedProxies;
        if (selected.Count == 0) return;

        string content = OutputTextBox.Text ?? string.Empty;
        string formatLabel = IsJsonMode ? "JSON" : "URI";

        if (ClipboardHelper.TrySetText(content, out string? error))
        {
            string msg = AppLocalization.T(
                $"已复制 {selected.Count} 个代理节点 ({formatLabel}) 到剪贴板",
                $"Copied {selected.Count} proxy node(s) ({formatLabel}) to clipboard");
            LastStatusMessage = msg;
            ShowFeedback(msg, isError: false);
        }
        else
        {
            string msg = AppLocalization.T($"复制到剪贴板失败: {error}", $"Failed to copy to clipboard: {error}");
            LastStatusMessage = msg;
            ShowFeedback(msg, isError: true);
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    $"未能写入系统剪贴板（{error}）。\n\n您可以在右侧预览框中全选 (Ctrl+A) 后手动复制 (Ctrl+C)，或点击“保存为文件”。",
                    $"Could not write to clipboard ({error}).\n\nSelect all (Ctrl+A) and copy (Ctrl+C) from the preview box, or click \"Save to File\"."),
                AppLocalization.T("导出代理节点", "Export Proxy Nodes"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Warning);
        }
    }

    private void OnSaveFileClick(object sender, RoutedEventArgs e)
    {
        List<ProxyProfile> selected = SelectedProxies;
        if (selected.Count == 0) return;

        bool isJson = IsJsonMode;
        string ext = isJson ? ".json" : ".txt";
        var dlg = new SaveFileDialog
        {
            Title = AppLocalization.T("保存导出的代理节点", "Save Exported Proxy Nodes"),
            Filter = isJson
                ? AppLocalization.T("JSON 配置文件 (*.json)|*.json|所有文件 (*.*)|*.*", "JSON Config (*.json)|*.json|All Files (*.*)|*.*")
                : AppLocalization.T("代理 URI 文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*", "Proxy URI Text (*.txt)|*.txt|All Files (*.*)|*.*"),
            DefaultExt = ext,
            FileName = $"appproxy-proxies-{DateTime.Now:yyyyMMdd}{ext}"
        };

        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            File.WriteAllText(dlg.FileName, OutputTextBox.Text ?? string.Empty, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            string msg = AppLocalization.T(
                $"已保存 {selected.Count} 个代理节点到 {Path.GetFileName(dlg.FileName)}",
                $"Saved {selected.Count} proxy node(s) to {Path.GetFileName(dlg.FileName)}");
            LastStatusMessage = msg;
            ShowFeedback(msg, isError: false);
        }
        catch (Exception ex)
        {
            string msg = AppLocalization.T($"保存导出文件失败: {ex.Message}", $"Failed to save export file: {ex.Message}");
            LastStatusMessage = msg;
            ShowFeedback(msg, isError: true);
            System.Windows.MessageBox.Show(
                this,
                msg,
                AppLocalization.T("导出代理节点", "Export Proxy Nodes"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Warning);
        }
    }

    private void ShowFeedback(string message, bool isError)
    {
        FeedbackTextBlock.Text = message;
        FeedbackBorder.Background = (TryFindResource(isError ? "SemanticErrorBgBrush" : "SemanticSuccessBgBrush") as Brush)
            ?? (isError ? Brushes.MistyRose : Brushes.Honeydew);
        FeedbackBorder.BorderBrush = (TryFindResource(isError ? "SemanticErrorBorderBrush" : "SemanticSuccessBorderBrush") as Brush)
            ?? (isError ? Brushes.IndianRed : Brushes.MediumSeaGreen);
        FeedbackTextBlock.Foreground = (TryFindResource(isError ? "SemanticErrorBrush" : "SemanticSuccessBrush") as Brush)
            ?? (isError ? Brushes.Crimson : Brushes.SeaGreen);
        FeedbackBorder.Visibility = Visibility.Visible;
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
