using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Wpf.Ui.Controls;

namespace AppProxy.UI.Views;

public partial class BrowserAccountEditDialog : FluentWindow
{
    private sealed record ProxyChoice(Guid Id, string DisplayName);

    private readonly AppProfile _ownerApp;
    private readonly bool _isEditMode;
    private bool _folderEditedManually;
    private bool _isUpdatingFolderText;

    public BrowserAccountProfile ResultAccount { get; private set; }

    public BrowserAccountEditDialog(
        AppProfile ownerApp,
        BrowserAccountProfile? existing,
        IEnumerable<ProxyProfile> proxies)
    {
        InitializeComponent();

        _ownerApp = ownerApp ?? throw new ArgumentNullException(nameof(ownerApp));
        _isEditMode = existing is not null;
        Guid? inheritedProxyId = ownerApp.ProxyProfileId
            ?? ownerApp.BrowserAccounts.FirstOrDefault(a => a.ProxyProfileId.HasValue)?.ProxyProfileId;
        ResultAccount = existing?.Clone() ?? new BrowserAccountProfile
        {
            ProxyProfileId = inheritedProxyId
        };

        string appTitle = string.IsNullOrWhiteSpace(ownerApp.Name)
            ? System.IO.Path.GetFileNameWithoutExtension(ownerApp.ExePath)
            : ownerApp.Name;
        HeaderTitleText.Text = _isEditMode
            ? AppLocalization.T($"{appTitle} · 编辑账户", $"{appTitle} · Edit Account")
            : AppLocalization.T($"{appTitle} · 添加独立账户", $"{appTitle} · Add Isolated Account");

        var choices = new List<ProxyChoice> { new(Guid.Empty, AppLocalization.T("直连 (Direct - 不走代理)", "Direct (No Proxy)")) };
        choices.AddRange(proxies.Select(p => new ProxyChoice(p.Id, $"{p.Name} ({p.ProtocolDisplay} {p.EndpointDisplay})")));
        ProxyCombo.ItemsSource = choices;

        Guid targetProxyId = ResultAccount.ProxyProfileId ?? Guid.Empty;
        ProxyCombo.SelectedValue = targetProxyId;
        if (ProxyCombo.SelectedItem is null)
        {
            ProxyCombo.SelectedIndex = 0;
        }

        NameBox.Text = ResultAccount.Name;
        ExtraArgsBox.Text = ResultAccount.ExtraArguments;
        NotesBox.Text = ResultAccount.Notes;

        _isUpdatingFolderText = true;
        try
        {
            if (_isEditMode)
            {
                ProfileFolderBox.Text = ResultAccount.GetEffectiveFolderName();
                ProfileFolderBox.IsReadOnly = true;
                ProfileFolderHintText.Text = AppLocalization.T(
                    "为避免修改名称导致已有登录状态与 Cookie 丢失，已创建账户的数据目录名保持固定。",
                    "The profile folder name is locked after creation to preserve existing cookies and logins.");
            }
            else
            {
                string initialFolder = !string.IsNullOrWhiteSpace(ResultAccount.ProfileFolderName)
                    ? ResultAccount.ProfileFolderName
                    : _ownerApp.GenerateUniqueAccountFolderName("Account");
                ProfileFolderBox.Text = initialFolder;
                ProfileFolderHintText.Text = AppLocalization.T(
                    "默认随账户名称自动生成并保证唯一；保存后将作为独立数据目录。",
                    "Auto-generated from account name and guaranteed unique; becomes an isolated profile directory on save.");
            }
        }
        finally
        {
            _isUpdatingFolderText = false;
        }

        UpdateProfilePathPreview();
    }

    private void OnNameTextChanged(object sender, TextChangedEventArgs e)
    {
        if (_isEditMode || _folderEditedManually || !IsInitialized)
        {
            return;
        }

        string seed = string.IsNullOrWhiteSpace(NameBox.Text) ? "Account" : NameBox.Text;
        string uniqueFolder = _ownerApp.GenerateUniqueAccountFolderName(seed, ResultAccount.Id);
        _isUpdatingFolderText = true;
        try
        {
            ProfileFolderBox.Text = uniqueFolder;
        }
        finally
        {
            _isUpdatingFolderText = false;
        }

        UpdateProfilePathPreview();
    }

    private void OnProfileFolderTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isUpdatingFolderText && !_isEditMode)
        {
            _folderEditedManually = !string.IsNullOrWhiteSpace(ProfileFolderBox.Text);
        }

        UpdateProfilePathPreview();
    }

    private void UpdateProfilePathPreview()
    {
        if (ProfilePathPreviewText is null || ProfileFolderBox is null)
        {
            return;
        }

        string folder = AppPaths.SanitizeDirectoryName(ProfileFolderBox.Text);
        string fullPath = AppPaths.GetBrowserAccountProfileDirectory(
            _ownerApp.GetEffectiveProfileRootName(),
            _ownerApp.ExePath,
            folder);
        ProfilePathPreviewText.Text = AppLocalization.T($"数据目录: {fullPath}", $"Profile Folder: {fullPath}");
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        string accountName = NameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(accountName))
        {
            System.Windows.MessageBox.Show(
                this,
                AppLocalization.T("请填写账户名称。", "Please enter an account name."),
                AppLocalization.T("提示", "Notice"),
                System.Windows.MessageBoxButton.OK,
                System.Windows.MessageBoxImage.Information);
            NameBox.Focus();
            return;
        }

        string folderName = _isEditMode
            ? ResultAccount.GetEffectiveFolderName()
            : _ownerApp.GenerateUniqueAccountFolderName(
                string.IsNullOrWhiteSpace(ProfileFolderBox.Text) ? accountName : ProfileFolderBox.Text,
                ResultAccount.Id);

        ResultAccount.Name = accountName;
        ResultAccount.ProfileFolderName = folderName;
        Guid selectedId = (ProxyCombo.SelectedItem as ProxyChoice)?.Id ?? Guid.Empty;
        ResultAccount.ProxyProfileId = selectedId == Guid.Empty ? null : selectedId;
        ResultAccount.ExtraArguments = ExtraArgsBox.Text.Trim();
        ResultAccount.Notes = NotesBox.Text.Trim();

        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
