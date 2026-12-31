using System.Collections.Specialized;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public sealed record StrategyModeChoice(ProxyStrategyMode Value, string DisplayName);
public sealed record StrategyScopeChoice(string Value, string DisplayName);

public partial class StrategyGroupsDialog : FluentWindow
{
    private readonly MainViewModel _vm;
    private Guid? _editingId;
    private bool _isBusy;

    public StrategyGroupsDialog(MainViewModel viewModel)
    {
        _vm = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        InitializeComponent();

        ModeCombo.ItemsSource = new StrategyModeChoice[]
        {
            new(ProxyStrategyMode.UrlTest, AppLocalization.T("自动优选 (URLTest)", "Auto (URLTest)")),
            new(ProxyStrategyMode.Fallback, AppLocalization.T("故障转移 (Fallback)", "Fallback"))
        };
        ModeCombo.SelectedIndex = 0;

        RefreshScopeChoices();
        GroupsListView.ItemsSource = _vm.StrategyGroups;
        _vm.StrategyGroups.CollectionChanged += OnGroupsChanged;
        Closed += (_, _) => _vm.StrategyGroups.CollectionChanged -= OnGroupsChanged;
        UpdateEmptyState();
        UpdateToleranceVisibility();
    }

    private void RefreshScopeChoices()
    {
        var choices = new List<StrategyScopeChoice>
        {
            new(string.Empty, AppLocalization.T("全部节点", "All Nodes"))
        };
        foreach (string g in _vm.GetExistingProxyGroupNames())
        {
            if (!string.IsNullOrWhiteSpace(g))
            {
                choices.Add(new StrategyScopeChoice(g, g));
            }
        }
        if (_vm.Proxies.Any(p => !p.HasGroupName))
        {
            choices.Add(new StrategyScopeChoice(ProxyProfile.UngroupedDisplayNameZh, ProxyProfile.UngroupedDisplayName));
        }
        ScopeCombo.ItemsSource = choices;
        ScopeCombo.SelectedValue = string.Empty;
    }

    private void OnGroupsChanged(object? sender, NotifyCollectionChangedEventArgs e) => UpdateEmptyState();

    private void UpdateEmptyState()
    {
        int count = _vm.StrategyGroups.Count;
        EmptyStateText.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ProbeAllBtn.IsEnabled = count > 0 && !_isBusy;
    }

    private void UpdateToleranceVisibility()
    {
        if (TolerancePanel is null) return;
        ProxyStrategyMode mode = ModeCombo.SelectedValue is ProxyStrategyMode m ? m : ProxyStrategyMode.UrlTest;
        TolerancePanel.IsEnabled = mode == ProxyStrategyMode.UrlTest;
    }

    private void OnModeChanged(object sender, SelectionChangedEventArgs e) => UpdateToleranceVisibility();

    private void ResetForm()
    {
        _editingId = null;
        NameBox.Clear();
        ModeCombo.SelectedIndex = 0;
        ScopeCombo.SelectedValue = string.Empty;
        IntervalBox.Text = "15";
        ToleranceBox.Text = "50";
        FormHeaderText.Text = TryFindResource("Str_DlgStrat_FormAdd") as string ?? "Add Strategy Group";
        CancelEditBtn.Visibility = Visibility.Collapsed;
        UpdateToleranceVisibility();
    }

    private void OnSubmitClick(object sender, RoutedEventArgs e)
    {
        string name = NameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("请输入策略组名称。", "Enter a strategy group name."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                MessageBoxImage.Warning);
            NameBox.Focus();
            return;
        }

        if (!int.TryParse(IntervalBox.Text.Trim(), out int intervalMin) || intervalMin < 0 || intervalMin > 1440)
        {
            intervalMin = 15;
        }
        if (!int.TryParse(ToleranceBox.Text.Trim(), out int toleranceMs) || toleranceMs < 0 || toleranceMs > 2000)
        {
            toleranceMs = 50;
        }

        ProxyStrategyMode mode = ModeCombo.SelectedValue is ProxyStrategyMode m ? m : ProxyStrategyMode.UrlTest;
        string scope = ScopeCombo.SelectedValue as string ?? string.Empty;

        ProxyStrategyGroup? existing = _editingId.HasValue
            ? _vm.StrategyGroups.FirstOrDefault(g => g.Id == _editingId.Value)
            : null;
        var model = existing?.Clone() ?? new ProxyStrategyGroup();
        model.Name = name;
        model.Mode = mode;
        model.GroupFilter = scope;
        model.ProbeIntervalMinutes = intervalMin;
        model.ToleranceMs = toleranceMs;

        _vm.AddOrUpdateStrategyGroup(model);
        ResetForm();
        UpdateEmptyState();
    }

    private void OnEditGroupClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyStrategyGroup group) return;
        _editingId = group.Id;
        NameBox.Text = group.Name;
        ModeCombo.SelectedValue = group.Mode;
        ScopeCombo.SelectedValue = group.GroupFilter ?? string.Empty;
        IntervalBox.Text = group.ProbeIntervalMinutes.ToString();
        ToleranceBox.Text = group.ToleranceMs.ToString();
        FormHeaderText.Text = TryFindResource("Str_DlgStrat_FormEdit") as string ?? "Edit Strategy Group";
        CancelEditBtn.Visibility = Visibility.Visible;
        UpdateToleranceVisibility();
        NameBox.Focus();
    }

    private void OnCancelEditClick(object sender, RoutedEventArgs e) => ResetForm();

    private void OnDeleteGroupClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProxyStrategyGroup group) return;
        if (_editingId == group.Id) ResetForm();
        _vm.DeleteStrategyGroup(group);
        UpdateEmptyState();
    }

    private async void OnProbeGroupClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        if ((sender as FrameworkElement)?.DataContext is not ProxyStrategyGroup group) return;
        _isBusy = true;
        UpdateEmptyState();
        try
        {
            await _vm.ProbeStrategyGroupAsync(group);
        }
        finally
        {
            _isBusy = false;
            UpdateEmptyState();
        }
    }

    private async void OnProbeAllClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        _isBusy = true;
        UpdateEmptyState();
        try
        {
            await _vm.ProbeAllStrategyGroupsAsync();
        }
        finally
        {
            _isBusy = false;
            UpdateEmptyState();
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
