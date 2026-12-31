using System.IO;
using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Microsoft.Win32;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class ConfigBackupDialog : FluentWindow
{
    private readonly MainViewModel _vm;
    private string? _selectedJson;
    private ConfigBackupPreview? _selectedPreview;

    public ConfigBackupDialog(MainViewModel viewModel)
    {
        _vm = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        InitializeComponent();
        RefreshCurrentCounts();
    }

    private void RefreshCurrentCounts()
    {
        CurrentCountsText.Text = AppLocalization.T(
            $"当前包含：节点 {_vm.Proxies.Count} · 应用 {_vm.Apps.Count} · 订阅 {_vm.Subscriptions.Count} · 规则 {_vm.RoutingRules.Count} · 策略组 {_vm.StrategyGroups.Count}",
            $"Current config: {_vm.Proxies.Count} nodes · {_vm.Apps.Count} apps · {_vm.Subscriptions.Count} subs · {_vm.RoutingRules.Count} rules · {_vm.StrategyGroups.Count} strategy groups");
    }

    private void OnEncryptToggleChanged(object sender, RoutedEventArgs e)
    {
        if (ExportPassPanel is not null)
        {
            ExportPassPanel.IsEnabled = EncryptCheck.IsChecked == true;
        }
    }

    private void OnExportClick(object sender, RoutedEventArgs e)
    {
        bool encrypt = EncryptCheck.IsChecked == true;
        string? passphrase = null;
        if (encrypt)
        {
            passphrase = ExportPassBox.Password;
            if (string.IsNullOrEmpty(passphrase))
            {
                System.Windows.MessageBox.Show(
                    this,
                    AppLocalization.T("请输入用于 AES-256-GCM 加密的迁移口令。", "Please enter a passphrase for AES-256-GCM encryption."),
                    AppLocalization.T("提示", "Notice"),
                    System.Windows.MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }
            if (!string.Equals(passphrase, ExportConfirmPassBox.Password, StringComparison.Ordinal))
            {
                System.Windows.MessageBox.Show(
                    this,
                    AppLocalization.T("两次输入的口令不一致。", "Passphrases do not match."),
                    AppLocalization.T("提示", "Notice"),
                    System.Windows.MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }
        }
        else
        {
            var warn = System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    "明文备份会包含代理密码与订阅链接等敏感信息，是否继续导出？",
                    "Plaintext backup contains proxy passwords and subscription URLs. Continue?"),
                AppLocalization.T("安全提示", "Security Warning"),
                System.Windows.MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (warn != System.Windows.MessageBoxResult.Yes) return;
        }

        var dlg = new SaveFileDialog
        {
            Title = AppLocalization.T("导出完整配置备份", "Export Full Configuration Backup"),
            Filter = AppLocalization.T("AppProxy 备份 (*.json)|*.json", "AppProxy Backup (*.json)|*.json"),
            FileName = $"appproxy-backup-{DateTime.Now:yyyyMMdd}.json"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            AppConfig snapshot = _vm.BuildCurrentConfigSnapshot();
            ConfigBackupExportResult result = ConfigBackupService.ExportToJson(snapshot, passphrase, _vm.AppVersionDisplay);
            string tempPath = $"{dlg.FileName}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllText(tempPath, result.Json);
                ConfigService.TryRestrictFileToCurrentUser(tempPath);
                File.Move(tempPath, dlg.FileName, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }

            string msg = result.UnprotectedFailureCount > 0
                ? AppLocalization.T(
                    $"已导出至：{dlg.FileName}\n注意：有 {result.UnprotectedFailureCount} 项旧 DPAPI 凭据未能解密。",
                    $"Exported to: {dlg.FileName}\nNote: {result.UnprotectedFailureCount} DPAPI credential(s) could not be decrypted.")
                : AppLocalization.T($"已成功导出完整配置备份：\n{dlg.FileName}", $"Successfully exported backup:\n{dlg.FileName}");
            System.Windows.MessageBox.Show(this, msg, AppLocalization.T("导出成功", "Export Complete"), System.Windows.MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, AppLocalization.T("导出失败", "Export Failed"), System.Windows.MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnBrowseRestoreFileClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = AppLocalization.T("选择 AppProxy 备份文件", "Select AppProxy Backup File"),
            Filter = AppLocalization.T("AppProxy 备份 (*.json)|*.json|所有文件 (*.*)|*.*", "AppProxy Backup (*.json)|*.json|All Files (*.*)|*.*")
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            var fi = new FileInfo(dlg.FileName);
            if (fi.Length > ConfigBackupService.MaxBackupBytes)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "备份文件体积超出安全上限（最大 16 MB）。",
                    "Backup file exceeds safety size limit (max 16 MB)."));
            }
            string json = File.ReadAllText(dlg.FileName);
            ConfigBackupPreview preview = ConfigBackupService.InspectBackupJson(json);
            _selectedJson = json;
            _selectedPreview = preview;
            RestorePathBox.Text = dlg.FileName;

            DateTime localTime = DateTime.SpecifyKind(preview.ExportedAtUtc, DateTimeKind.Utc).ToLocalTime();
            PreviewText.Text = preview.IsEncrypted
                ? AppLocalization.T(
                    $"已识别加密备份 (AES-256-GCM) · 导出时间 {localTime:yyyy-MM-dd HH:mm} · 版本 {preview.AppVersion}",
                    $"Encrypted backup (AES-256-GCM) · Exported {localTime:yyyy-MM-dd HH:mm} · Version {preview.AppVersion}")
                : AppLocalization.T(
                    $"已识别明文备份 · 节点 {preview.ProxyCount} · 应用 {preview.AppCount} · 订阅 {preview.SubscriptionCount} · 规则 {preview.RoutingRuleCount} · 策略组 {preview.StrategyGroupCount}",
                    $"Plaintext backup · {preview.ProxyCount} nodes · {preview.AppCount} apps · {preview.SubscriptionCount} subs · {preview.RoutingRuleCount} rules · {preview.StrategyGroupCount} groups");
            PreviewText.Visibility = Visibility.Visible;
            RestorePassPanel.Visibility = preview.IsEncrypted ? Visibility.Visible : Visibility.Collapsed;
            RestoreBtn.IsEnabled = true;
        }
        catch (Exception ex)
        {
            _selectedJson = null;
            _selectedPreview = null;
            RestoreBtn.IsEnabled = false;
            PreviewText.Visibility = Visibility.Collapsed;
            RestorePassPanel.Visibility = Visibility.Collapsed;
            System.Windows.MessageBox.Show(this, ex.Message, AppLocalization.T("读取失败", "Invalid Backup"), System.Windows.MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnRestoreClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_selectedJson) || _selectedPreview is null) return;

        ConfigRestoreMode mode = ModeReplaceRadio.IsChecked == true
            ? ConfigRestoreMode.ReplaceAll
            : ConfigRestoreMode.Merge;
        if (mode == ConfigRestoreMode.ReplaceAll)
        {
            var confirm = System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    "完整覆盖将替换现有节点、应用、订阅、规则与策略组（恢复前会自动生成 .pre-restore-*.bak 备份）。是否继续？",
                    "Replace All will overwrite existing nodes, apps, subscriptions, rules, and strategy groups (an automatic .pre-restore-*.bak backup is saved first). Continue?"),
                AppLocalization.T("确认覆盖", "Confirm Replace"),
                System.Windows.MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm != System.Windows.MessageBoxResult.Yes) return;
        }

        try
        {
            AppConfig imported = ConfigBackupService.DecryptAndLoadConfig(
                _selectedJson,
                _selectedPreview.IsEncrypted ? RestorePassBox.Password : null);
            ConfigRestoreStats stats = _vm.ApplyRestoredConfig(imported, mode);
            RefreshCurrentCounts();
            string bakNote = !string.IsNullOrEmpty(stats.PreRestoreBackupPath)
                ? AppLocalization.T($"\n恢复前备份已保存：{stats.PreRestoreBackupPath}", $"\nPre-restore backup: {stats.PreRestoreBackupPath}")
                : string.Empty;
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T(
                    $"配置恢复完成：节点 {stats.ProxiesAdded} / 应用 {stats.AppsAdded} / 订阅 {stats.SubscriptionsAdded} / 规则 {stats.RulesAdded} / 策略组 {stats.StrategyGroupsAdded}{bakNote}",
                    $"Restore complete: {stats.ProxiesAdded} nodes / {stats.AppsAdded} apps / {stats.SubscriptionsAdded} subs / {stats.RulesAdded} rules / {stats.StrategyGroupsAdded} groups{bakNote}"),
                AppLocalization.T("恢复成功", "Restore Complete"),
                System.Windows.MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, AppLocalization.T("恢复失败", "Restore Failed"), System.Windows.MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
