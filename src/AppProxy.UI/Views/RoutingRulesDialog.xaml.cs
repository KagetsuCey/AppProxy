using System.Windows;
using System.Windows.Input;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public sealed record RuleEnumChoice<T>(T Value, string DisplayName);

public partial class RoutingRulesDialog : FluentWindow
{
    private readonly MainViewModel _vm;
    private Guid? _editingRuleId;

    public RoutingRulesDialog(MainViewModel viewModel)
    {
        _vm = viewModel;
        InitializeComponent();

        RuleTypeCombo.ItemsSource = new[]
        {
            new RuleEnumChoice<RoutingRuleType>(RoutingRuleType.DomainSuffix, AppLocalization.T("域名后缀", "Domain Suffix")),
            new RuleEnumChoice<RoutingRuleType>(RoutingRuleType.DomainExact, AppLocalization.T("精确域名", "Exact Domain")),
            new RuleEnumChoice<RoutingRuleType>(RoutingRuleType.DomainKeyword, AppLocalization.T("域名关键字", "Domain Keyword")),
            new RuleEnumChoice<RoutingRuleType>(RoutingRuleType.IpCidr, "IP / CIDR")
        };
        RuleTypeCombo.SelectedIndex = 0;

        RuleActionCombo.ItemsSource = new[]
        {
            new RuleEnumChoice<RoutingAction>(RoutingAction.Direct, AppLocalization.T("直连 (Direct)", "Direct")),
            new RuleEnumChoice<RoutingAction>(RoutingAction.Proxy, AppLocalization.T("代理 (Proxy)", "Proxy")),
            new RuleEnumChoice<RoutingAction>(RoutingAction.Reject, AppLocalization.T("阻断 (Reject)", "Reject"))
        };
        RuleActionCombo.SelectedIndex = 0;

        RulesListView.ItemsSource = _vm.RoutingRules;
        _vm.RoutingRules.CollectionChanged += OnRoutingRulesCollectionChanged;
        Closed += (_, _) => _vm.RoutingRules.CollectionChanged -= OnRoutingRulesCollectionChanged;
        UpdateEmptyState();
    }

    private void OnRoutingRulesCollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e) =>
        UpdateEmptyState();

    private void UpdateEmptyState()
    {
        if (EmptyStateText is not null)
        {
            EmptyStateText.Visibility = _vm.RoutingRules.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private void ResetForm()
    {
        _editingRuleId = null;
        PatternBox.Text = string.Empty;
        CommentBox.Text = string.Empty;
        RuleTypeCombo.SelectedIndex = 0;
        RuleActionCombo.SelectedIndex = 0;
        FormHeaderText.Text = TryFindResource("Str_DlgRules_FormAdd") as string ?? "Add Routing Rule";
        SubmitRuleBtn.Content = TryFindResource("Str_DlgRules_AddBtn") as string ?? "Add";
        CancelEditBtn.Visibility = Visibility.Collapsed;
    }

    private void OnSubmitRuleClick(object sender, RoutedEventArgs e)
    {
        RoutingRuleType type = RuleTypeCombo.SelectedValue is RoutingRuleType t ? t : RoutingRuleType.DomainSuffix;
        RoutingAction action = RuleActionCombo.SelectedValue is RoutingAction a ? a : RoutingAction.Direct;

        if (!RoutingRule.ValidatePattern(type, PatternBox.Text, out string normalized, out string error))
        {
            System.Windows.MessageBox.Show(
                this,
                error,
                AppLocalization.T("规则格式无效", "Invalid Rule"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Warning);
            PatternBox.Focus();
            return;
        }

        bool enabled = true;
        if (_editingRuleId is Guid editId)
        {
            RoutingRule? existing = _vm.RoutingRules.FirstOrDefault(r => r.Id == editId);
            if (existing is not null)
            {
                enabled = existing.Enabled;
            }
        }

        var rule = new RoutingRule
        {
            Id = _editingRuleId ?? Guid.NewGuid(),
            Enabled = enabled,
            Type = type,
            Pattern = normalized,
            Action = action,
            Comment = CommentBox.Text?.Trim() ?? string.Empty
        };

        _vm.AddOrUpdateRoutingRule(rule);
        ResetForm();
        UpdateEmptyState();
    }

    private void OnEditRuleClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not RoutingRule rule) return;
        _editingRuleId = rule.Id;
        RuleTypeCombo.SelectedValue = rule.Type;
        RuleActionCombo.SelectedValue = rule.Action;
        PatternBox.Text = rule.Pattern;
        CommentBox.Text = rule.Comment;
        FormHeaderText.Text = TryFindResource("Str_DlgRules_FormEdit") as string ?? "Edit Routing Rule";
        SubmitRuleBtn.Content = TryFindResource("Str_DlgRules_SaveBtn") as string ?? "Save";
        CancelEditBtn.Visibility = Visibility.Visible;
        PatternBox.Focus();
    }

    private void OnCancelEditClick(object sender, RoutedEventArgs e) => ResetForm();

    private void OnDeleteRuleClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not RoutingRule rule) return;
        if (_editingRuleId == rule.Id) ResetForm();
        _vm.DeleteRoutingRule(rule);
        UpdateEmptyState();
    }

    private void OnMoveUpClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not RoutingRule rule) return;
        _vm.MoveRoutingRule(rule, -1);
    }

    private void OnMoveDownClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not RoutingRule rule) return;
        _vm.MoveRoutingRule(rule, +1);
    }

    private void OnRuleEnabledToggled(object sender, RoutedEventArgs e) => _vm.SaveRoutingRules();

    private void OnTestInputKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            RunRuleTest();
            e.Handled = true;
        }
    }

    private void OnRunRuleTestClick(object sender, RoutedEventArgs e) => RunRuleTest();

    private void RunRuleTest()
    {
        string input = TestInputBox.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(input))
        {
            TestResultText.Visibility = Visibility.Collapsed;
            return;
        }

        bool bypassCn = SimulateBypassCnCheck.IsChecked == true;
        TrafficRouter router = TrafficRouter.Create(bypassLan: true, bypassCn: bypassCn, customRules: _vm.RoutingRules);
        RouteDecision decision = router.Evaluate(input, targetIp: null, isFakeIpDomain: false, hasProxy: true);

        string label = decision.Action switch
        {
            RoutingAction.Reject => AppLocalization.T("阻断 (Reject)", "Reject"),
            RoutingAction.Direct => decision.Reason switch
            {
                "LAN" => AppLocalization.T("直连 (局域网/回环)", "Direct (LAN)"),
                "CN" => AppLocalization.T("直连 (命中 Bypass CN)", "Direct (Bypass CN)"),
                "Rule" => AppLocalization.T("直连 (命中自定义规则)", "Direct (Custom Rule)"),
                _ => AppLocalization.T("直连 (Direct)", "Direct")
            },
            _ => decision.Reason == "Rule"
                ? AppLocalization.T("走代理 (命中自定义规则)", "Proxy (Custom Rule)")
                : AppLocalization.T("走代理 (默认)", "Proxy (Default)")
        };

        string fgKey = decision.Action switch
        {
            RoutingAction.Reject => "SemanticErrorBrush",
            RoutingAction.Direct => "SemanticSuccessBrush",
            _ => "SemanticInfoBrush"
        };
        if (TryFindResource(fgKey) is System.Windows.Media.Brush fg)
        {
            TestResultText.Foreground = fg;
        }
        TestResultText.Text = $"{input}  →  {label}";
        TestResultText.Visibility = Visibility.Visible;
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
