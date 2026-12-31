using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Microsoft.Win32;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public sealed record RuleEnumChoice<T>(T Value, string DisplayName);
public sealed record RuleProxyChoice(Guid Id, string DisplayName);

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

        var proxyChoices = new List<RuleProxyChoice>
        {
            new(Guid.Empty, TryFindResource("Str_DlgRules_DefaultProxy") as string ?? AppLocalization.T("默认节点（跟随应用/扩展）", "Default (App / Extension)"))
        };
        foreach (ProxyStrategyGroup sg in _vm.StrategyGroups)
        {
            proxyChoices.Add(new RuleProxyChoice(sg.Id, $"⚡ {sg.Name} [{sg.ProtocolDisplay}]"));
        }
        foreach (ProxyProfile p in _vm.Proxies)
        {
            string label = string.IsNullOrWhiteSpace(p.Name) ? p.EndpointDisplay : p.Name;
            proxyChoices.Add(new RuleProxyChoice(p.Id, $"{label} ({p.ProtocolDisplay})"));
        }
        TargetProxyCombo.ItemsSource = proxyChoices;
        TargetProxyCombo.SelectedValue = Guid.Empty;
        UpdateTargetProxyComboState();

        PresetCombo.ItemsSource = RoutingRulePresetService.GetPresets();
        PresetCombo.SelectedIndex = 0;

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

    private void UpdateTargetProxyComboState()
    {
        if (TargetProxyCombo is null) return;
        RoutingAction action = RuleActionCombo.SelectedValue is RoutingAction a ? a : RoutingAction.Direct;
        TargetProxyCombo.IsEnabled = action == RoutingAction.Proxy;
    }

    private void OnRuleActionSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        UpdateTargetProxyComboState();

    private void ResetForm()
    {
        _editingRuleId = null;
        PatternBox.Text = string.Empty;
        CommentBox.Text = string.Empty;
        RuleTypeCombo.SelectedIndex = 0;
        RuleActionCombo.SelectedIndex = 0;
        TargetProxyCombo.SelectedValue = Guid.Empty;
        UpdateTargetProxyComboState();
        FormHeaderText.Text = TryFindResource("Str_DlgRules_FormAdd") as string ?? "Add Routing Rule";
        SubmitRuleBtn.Content = TryFindResource("Str_DlgRules_AddBtn") as string ?? "Add";
        CancelEditBtn.Visibility = Visibility.Collapsed;
    }

    private void OnSubmitRuleClick(object sender, RoutedEventArgs e)
    {
        RoutingRuleType type = RuleTypeCombo.SelectedValue is RoutingRuleType t ? t : RoutingRuleType.DomainSuffix;
        RoutingAction action = RuleActionCombo.SelectedValue is RoutingAction a ? a : RoutingAction.Direct;
        Guid selectedProxyId = TargetProxyCombo.SelectedValue is Guid g ? g : Guid.Empty;
        Guid? targetProxyId = action == RoutingAction.Proxy && selectedProxyId != Guid.Empty
            ? selectedProxyId
            : null;
        string targetProxyName = targetProxyId is Guid tid
            ? ResolveTargetProxyDisplayName(tid)
            : string.Empty;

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
            TargetProxyId = targetProxyId,
            TargetProxyName = targetProxyName,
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
        TargetProxyCombo.SelectedValue = rule.Action == RoutingAction.Proxy && rule.TargetProxyId.HasValue
            ? rule.TargetProxyId.Value
            : Guid.Empty;
        UpdateTargetProxyComboState();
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
            _ => decision.TargetProxyId is Guid tid
                ? AppLocalization.T(
                    $"走代理 → {ResolveTargetProxyDisplayName(tid, tid.ToString("D"))} (命中自定义规则)",
                    $"Proxy → {ResolveTargetProxyDisplayName(tid, tid.ToString("D"))} (Custom Rule)")
                : decision.Reason == "Rule"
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

    private string ResolveTargetProxyDisplayName(Guid id, string fallback = "")
    {
        ProxyProfile? proxy = _vm.Proxies.FirstOrDefault(p => p.Id == id);
        if (proxy is not null) return proxy.Name ?? fallback;
        ProxyStrategyGroup? group = _vm.StrategyGroups.FirstOrDefault(g => g.Id == id);
        if (group is not null) return $"⚡ {group.Name}";
        return fallback;
    }

    private void OnApplyPresetClick(object sender, RoutedEventArgs e)
    {
        if (PresetCombo.SelectedItem is not RoutingRulePreset preset) return;
        Guid selectedProxyId = TargetProxyCombo.SelectedValue is Guid g ? g : Guid.Empty;
        Guid? targetId = preset.DefaultAction == RoutingAction.Proxy && selectedProxyId != Guid.Empty
            ? selectedProxyId
            : null;
        string? targetName = targetId is Guid tid
            ? ResolveTargetProxyDisplayName(tid)
            : null;

        List<RoutingRule> rules = RoutingRulePresetService.MaterializePreset(preset, targetId, targetName);
        var (added, skipped) = _vm.ImportRoutingRules(rules);
        UpdateEmptyState();
        System.Windows.MessageBox.Show(
            this,
            AppLocalization.T(
                $"已应用预设「{preset.DisplayName}」：新增 {added} 条，跳过重复 {skipped} 条。",
                $"Applied preset \"{preset.DisplayName}\": added {added}, skipped {skipped} duplicate(s)."),
            AppLocalization.T("应用预设", "Preset Applied"),
            System.Windows.MessageBoxButton.OK,
            System.Windows.MessageBoxImage.Information);
    }

    private void OnImportRulesClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = AppLocalization.T("导入分流规则", "Import Routing Rules"),
            Filter = AppLocalization.T(
                "规则文件 (*.json;*.txt;*.list)|*.json;*.txt;*.list|所有文件 (*.*)|*.*",
                "Rule Files (*.json;*.txt;*.list)|*.json;*.txt;*.list|All Files (*.*)|*.*")
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            var fi = new FileInfo(dialog.FileName);
            if (fi.Length > 4L * 1024 * 1024)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "规则文件体积超出安全上限（最大 4 MB）。",
                    "Rules file exceeds safety size limit (max 4 MB)."));
            }
            string content = File.ReadAllText(dialog.FileName);
            var (parsed, parseSkipped) = RoutingRulePresetService.ImportRules(
                content,
                _vm.Proxies.ToList(),
                _vm.StrategyGroups.ToList());
            var (added, dupSkipped) = _vm.ImportRoutingRules(parsed);
            UpdateEmptyState();
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    $"导入完成：新增 {added} 条，跳过无效 {parseSkipped} 条，跳过重复 {dupSkipped} 条。",
                    $"Import complete: added {added}, invalid {parseSkipped}, duplicate {dupSkipped}."),
                AppLocalization.T("导入分流规则", "Import Complete"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                this,
                ex.Message,
                AppLocalization.T("导入失败", "Import Failed"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Error);
        }
    }

    private void OnExportRulesClick(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = AppLocalization.T("导出分流规则", "Export Routing Rules"),
            Filter = AppLocalization.T("JSON 文件 (*.json)|*.json", "JSON File (*.json)|*.json"),
            FileName = "appproxy-routing-rules.json"
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            Dictionary<Guid, string> proxyNames = _vm.Proxies
                .GroupBy(p => p.Id)
                .ToDictionary(g => g.Key, g => g.First().Name ?? string.Empty);
            foreach (ProxyStrategyGroup sg in _vm.StrategyGroups)
            {
                proxyNames.TryAdd(sg.Id, sg.Name ?? string.Empty);
            }
            string json = RoutingRulePresetService.ExportToJson(_vm.RoutingRules, proxyNames);
            File.WriteAllText(dialog.FileName, json);
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    $"已导出 {_vm.RoutingRules.Count} 条规则到：\n{dialog.FileName}",
                    $"Exported {_vm.RoutingRules.Count} rule(s) to:\n{dialog.FileName}"),
                AppLocalization.T("导出成功", "Export Complete"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                this,
                ex.Message,
                AppLocalization.T("导出失败", "Export Failed"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Error);
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
