using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Windows;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppProxy.UI.ViewModels;

public partial class MainViewModel
{
    private CancellationTokenSource? _xrayDownloadCts;
    private CancellationTokenSource? _cnRulesDownloadCts;
    private readonly SharedProxyHostService _sharedProxyService = new();
    private BrowserProxyCounters? _lastSharedProxyCounters;
    private string _lastSharedProxyRunningKey = string.Empty;
    private long _xrayRefreshGeneration;

    [ObservableProperty]
    private bool _bypassGlobalTun = true;

    [ObservableProperty]
    private string _preferredOutboundInterface = string.Empty;

    [ObservableProperty]
    private string _outboundNetworkSummary = string.Empty;

    [ObservableProperty]
    private string _outboundStatusLevel = "Ok";

    [ObservableProperty]
    private string _outboundHeadline = AppLocalization.T("物理出口自动探测中...", "Detecting physical outbound NIC...");

    [ObservableProperty]
    private string _outboundShortStatus = AppLocalization.T("自动探测", "Auto-detect");

    [ObservableProperty]
    private string _outboundTunBadgeText = AppLocalization.T("当前未检测到活跃 TUN", "No active TUN detected");

    [ObservableProperty]
    private bool _hasActiveTun;

    [ObservableProperty]
    private string _xrayCorePath = string.Empty;

    [ObservableProperty]
    private bool _isXrayCoreAvailable;

    [ObservableProperty]
    private string _xrayCoreState = "Unconfigured";

    [ObservableProperty]
    private string _xrayCoreVersionShort = AppLocalization.T("未配置", "Not configured");

    [ObservableProperty]
    private string _xrayCoreBadgeText = AppLocalization.T("未配置", "Not configured");

    [ObservableProperty]
    private string _xrayCoreHeadline = AppLocalization.T(
        "未配置 Xray-core（仅开放原生 SOCKS5 / HTTP / HTTPS）",
        "Xray-core not configured (native SOCKS5 / HTTP / HTTPS only)");

    [ObservableProperty]
    private string _xrayCoreDetailText = string.Empty;

    [ObservableProperty]
    private string _xrayCoreStatusText = AppLocalization.T(
        "未配置 Xray-core（仅开放原生 SOCKS5 / HTTP / HTTPS）",
        "Xray-core not configured (native SOCKS5 / HTTP / HTTPS only)");

    [ObservableProperty]
    private bool _isDownloadingXray;

    [ObservableProperty]
    private Guid _xrayDownloadProxyId = Guid.Empty;

    [ObservableProperty]
    private string _xrayDownloadStatusText = string.Empty;

    [ObservableProperty]
    private double _xrayDownloadProgressPercent;

    [ObservableProperty]
    private Guid _rulesDownloadProxyId = Guid.Empty;

    [ObservableProperty]
    private bool _isDownloadingCnRules;

    [ObservableProperty]
    private double _cnRulesDownloadProgressPercent;

    [ObservableProperty]
    private string _cnRulesDownloadStatusText = string.Empty;

    [ObservableProperty]
    private string _cnRulesState = "Baseline";

    [ObservableProperty]
    private string _cnRulesBadgeText = string.Empty;

    [ObservableProperty]
    private string _cnRulesHeadline = string.Empty;

    [ObservableProperty]
    private string _cnRulesDetailText = string.Empty;

    [ObservableProperty]
    private string _nativeHostState = "NotRegistered";

    [ObservableProperty]
    private bool _isNativeHostRegistered;

    [ObservableProperty]
    private bool _isNativeHostPathCurrent;

    [ObservableProperty]
    private string _nativeHostBadgeText = string.Empty;

    [ObservableProperty]
    private string _nativeHostHeadline = string.Empty;

    [ObservableProperty]
    private string _nativeHostDetailText = string.Empty;

    [ObservableProperty]
    private bool _isSharedProxyRunning;

    [ObservableProperty]
    private string _sharedProxyState = "Stopped";

    [ObservableProperty]
    private string _sharedProxyBadgeText = string.Empty;

    [ObservableProperty]
    private string _sharedProxyHeadline = string.Empty;

    [ObservableProperty]
    private string _sharedProxyDetailText = string.Empty;

    [ObservableProperty]
    private bool _sharedProxyAutoStart;

    [ObservableProperty]
    private int _sharedProxyPort = 10808;

    [ObservableProperty]
    private Guid _sharedProxyNodeId = Guid.Empty;

    [ObservableProperty]
    private bool _sharedProxyBypassCn;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSharedProxyAuthFields))]
    private bool _sharedProxyAllowLan;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSharedProxyAuthFields))]
    private bool _sharedProxyRequireAuth;

    [ObservableProperty]
    private string _sharedProxyUsername = string.Empty;

    [ObservableProperty]
    private string _sharedProxyPassword = string.Empty;

    [ObservableProperty]
    private bool _minimizeToTrayOnClose = true;

    [ObservableProperty]
    private bool _autoStartWithWindows;

    [ObservableProperty]
    private Guid _updateCheckProxyId = Guid.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateBusy))]
    private bool _isCheckingUpdates;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateBusy))]
    private bool _isDownloadingUpdate;

    [ObservableProperty]
    private double _updateDownloadProgressPercent;

    [ObservableProperty]
    private string _updateCheckState = "Idle";

    [ObservableProperty]
    private string _updateBadgeText = string.Empty;

    [ObservableProperty]
    private string _updateHeadline = string.Empty;

    [ObservableProperty]
    private string _updateDetailText = string.Empty;

    [ObservableProperty]
    private bool _hasAvailableUpdate;

    [ObservableProperty]
    private string _lastDownloadedUpdatePath = string.Empty;

    [ObservableProperty]
    private bool _hasDownloadedUpdate;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateBusy))]
    private bool _isApplyingUpdate;

    public bool IsUpdateBusy => IsCheckingUpdates || IsDownloadingUpdate || IsApplyingUpdate;

    private AppUpdateCheckResult? _lastUpdateResult;
    private string _lastDownloadedSha256 = string.Empty;
    private string _lastDownloadedVersionTag = string.Empty;
    private bool _lastDownloadIsPortable;
    private string _lastUpdateRollbackError = string.Empty;

    partial void OnUpdateCheckProxyIdChanged(Guid value)
    {
        if (!_isInitializing) SaveConfiguration();
    }

    partial void OnAutoStartWithWindowsChanged(bool value)
    {
        if (_isInitializing || !ShouldAutoSyncNativeMessagingRegistration()) return;
        try
        {
            AutoStartService.SetEnabled(value);
            StatusMessage = value
                ? AppLocalization.T("已开启开机自启（启动后自动最小化至托盘）", "Enabled auto-start on Windows sign-in (starts minimized to tray)")
                : AppLocalization.T("已关闭开机自启", "Disabled auto-start on Windows sign-in");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"更新开机自启失败: {ex.Message}", $"Failed to update auto-start: {ex.Message}");
        }
    }

    [ObservableProperty]
    private bool _encryptCredentialsWithDpapi;

    partial void OnMinimizeToTrayOnCloseChanged(bool value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
        }
    }

    partial void OnEncryptCredentialsWithDpapiChanged(bool value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            StatusMessage = value
                ? AppLocalization.T("已启用 DPAPI 凭据加密并重新保存配置文件（仅本机当前 Windows 用户可解密）", "Enabled DPAPI credential encryption and re-saved config (CurrentUser scope)")
                : AppLocalization.T("已关闭 DPAPI 凭据加密并以明文重新保存配置文件（便于跨设备迁移）", "Disabled DPAPI credential encryption and re-saved config in plaintext");
        }
    }

    public bool ShowSharedProxyAuthFields => SharedProxyAllowLan || SharedProxyRequireAuth;

    partial void OnSharedProxyAutoStartChanged(bool value)
    {
        if (!_isInitializing) SaveConfiguration();
    }

    partial void OnSharedProxyPortChanged(int value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyNodeIdChanged(Guid value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyBypassCnChanged(bool value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyAllowLanChanged(bool value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyRequireAuthChanged(bool value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyUsernameChanged(string value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnSharedProxyPasswordChanged(string value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnRulesDownloadProxyIdChanged(Guid value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
        }
    }

    partial void OnBypassGlobalTunChanged(bool value)
    {
        UpdateOutboundNetworkSummary();
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnPreferredOutboundInterfaceChanged(string value)
    {
        UpdateOutboundNetworkSummary();
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    partial void OnXrayCorePathChanged(string value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
            _ = RefreshXrayCoreStatusAsync();
        }
    }

    partial void OnXrayDownloadProxyIdChanged(Guid value)
    {
        if (!_isInitializing)
        {
            SaveConfiguration();
        }
    }

    [RelayCommand]
    private void CopyConfigFilePath()
    {
        if (ClipboardHelper.TrySetText(ConfigFilePath, out _))
        {
            StatusMessage = AppLocalization.T("已复制配置文件路径到剪贴板", "Copied config file path to clipboard");
        }
        else
        {
            StatusMessage = AppLocalization.T("复制配置文件路径失败", "Failed to copy config file path");
        }
    }

    [RelayCommand]
    private void OpenDataDirectory()
    {
        try
        {
            string dataDir = AppPaths.EnsureDataDirectoryExists();
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = false
            };
            psi.ArgumentList.Add(dataDir);
            Process.Start(psi);
            StatusMessage = AppLocalization.T($"已打开数据目录: {dataDir}", $"Opened data folder: {dataDir}");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"打开数据目录失败: {ex.Message}", $"Failed to open data folder: {ex.Message}");
        }
    }

    [RelayCommand]
    private void RefreshOutboundInterfaces()
    {
        PhysicalNetworkSelector.InvalidateCache();
        RefreshOutboundInterfacesCore();
        StatusMessage = AppLocalization.T("已刷新可用出口网卡列表", "Refreshed outbound network interfaces");
    }

    private void OnPhysicalNetworkChanged()
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null) return;
        _ = dispatcher.BeginInvoke(() => RefreshOutboundInterfacesCore());
    }

    private void RefreshOutboundInterfacesCore()
    {
        string currentPreferred = PreferredOutboundInterface ?? string.Empty;
        bool wasInit = _isInitializing;
        _isInitializing = true;
        try
        {
            OutboundInterfaceChoices.Clear();
            OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(
                string.Empty,
                AppLocalization.T("自动探测物理网卡 (推荐)", "Auto-detect Physical NIC (Recommended)")));

            IReadOnlyList<OutboundInterfaceInfo> all = PhysicalNetworkSelector.GetSelectableInterfaces();
            foreach (OutboundInterfaceInfo nic in all)
            {
                string tag = nic.IsVirtualOrTun
                    ? AppLocalization.T(" [虚拟/TUN]", " [Virtual/TUN]")
                    : string.Empty;
                OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(nic.Id, $"{nic.DisplaySummary}{tag}"));
            }

            if (!string.IsNullOrEmpty(currentPreferred) &&
                !OutboundInterfaceChoices.Any(c => string.Equals(c.Id, currentPreferred, StringComparison.OrdinalIgnoreCase)))
            {
                OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(
                    currentPreferred,
                    AppLocalization.T("已保存网卡 (当前离线，自动故障转移)", "Saved NIC (offline, auto failover)")));
            }

            PreferredOutboundInterface = currentPreferred;
        }
        finally
        {
            _isInitializing = wasInit;
        }

        UpdateOutboundNetworkSummary();
    }

    private void UpdateOutboundNetworkSummary()
    {
        IReadOnlyList<string> activeTuns = PhysicalNetworkSelector.GetActiveTunAdapterNames();
        HasActiveTun = activeTuns.Count > 0;
        OutboundTunBadgeText = HasActiveTun
            ? AppLocalization.T($"检测到活跃 TUN: {string.Join(", ", activeTuns)}", $"Active TUN detected: {string.Join(", ", activeTuns)}")
            : AppLocalization.T("当前未检测到活跃 TUN", "No active TUN detected");
        string tunNote = $" · {OutboundTunBadgeText}";

        if (!BypassGlobalTun)
        {
            OutboundStatusLevel = "Disabled";
            OutboundShortStatus = AppLocalization.T("已关闭绕过", "Bypass Off");
            OutboundHeadline = AppLocalization.T(
                "已关闭全局 TUN 隔离，出站流量遵循系统默认路由",
                "Global TUN bypass disabled; outbound follows system routing");
            OutboundNetworkSummary = $"{OutboundHeadline}{tunNote}";
            return;
        }

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        OutboundInterfaceInfo? selected = PhysicalNetworkSelector.ResolveBestOutboundInterface(preferredNic);
        if (selected is null)
        {
            OutboundStatusLevel = "Warning";
            OutboundShortStatus = AppLocalization.T("默认路由回退", "Default Route");
            OutboundHeadline = AppLocalization.T(
                "暂未检测到可用物理出口网卡，将使用系统默认路由",
                "No physical outbound NIC detected; falling back to default route");
            OutboundNetworkSummary = $"{OutboundHeadline}{tunNote}";
        }
        else if (!string.IsNullOrEmpty(preferredNic) &&
                 !string.Equals(selected.Id, preferredNic, StringComparison.OrdinalIgnoreCase))
        {
            OutboundStatusLevel = "Warning";
            OutboundShortStatus = AppLocalization.T("已故障转移", "Failover");
            OutboundHeadline = AppLocalization.T(
                $"指定网卡离线，已自动故障转移至: {selected.DisplaySummary}",
                $"Preferred NIC offline; failed over to: {selected.DisplaySummary}");
            OutboundNetworkSummary = $"{OutboundHeadline}{tunNote}";
        }
        else
        {
            OutboundStatusLevel = "Ok";
            OutboundShortStatus = AppLocalization.T("物理网卡直连", "Physical NIC");
            OutboundHeadline = AppLocalization.T(
                $"当前物理出口: {selected.DisplaySummary}",
                $"Active physical NIC: {selected.DisplaySummary}");
            OutboundNetworkSummary = $"{OutboundHeadline}{tunNote}";
        }
    }

    internal static string ExtractShortXrayVersion(string? versionLine)
    {
        if (string.IsNullOrWhiteSpace(versionLine)) return string.Empty;
        string[] tokens = versionLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        foreach (string token in tokens)
        {
            string trimmed = token.TrimStart('v', 'V');
            if (trimmed.Length >= 3 && char.IsDigit(trimmed[0]) && trimmed.Contains('.'))
            {
                return $"v{trimmed}";
            }
        }
        return string.Empty;
    }

    [RelayCommand]
    private async Task RefreshXrayCoreStatusAsync()
    {
        long gen = Interlocked.Increment(ref _xrayRefreshGeneration);
        try
        {
            string defaultPath = AppPaths.GetDefaultXrayExePath();
            string? resolved = XrayCoreManager.ResolveXrayPath(XrayCorePath);
            if (resolved is null)
            {
                IsXrayCoreAvailable = false;
                if (string.IsNullOrWhiteSpace(XrayCorePath))
                {
                    XrayCoreState = "Unconfigured";
                    XrayCoreVersionShort = AppLocalization.T("未配置", "Not Set");
                    XrayCoreBadgeText = AppLocalization.T("未配置", "Not Set");
                    XrayCoreHeadline = AppLocalization.T(
                        "未配置 Xray-core 内核（当前仅开放原生 SOCKS5 / HTTP / HTTPS）",
                        "Xray-core not configured (native SOCKS5 / HTTP / HTTPS only)");
                    XrayCoreDetailText = AppLocalization.T(
                        $"默认内核路径: {defaultPath}（点击上方「一键下载」或浏览指定 xray.exe 后可解锁 VLESS / REALITY / Trojan / VMess / Shadowsocks）",
                        $"Default path: {defaultPath} (download or browse xray.exe to unlock VLESS / Trojan / VMess / Shadowsocks)");
                    XrayCoreStatusText = XrayCoreHeadline;
                }
                else
                {
                    XrayCoreState = "Error";
                    XrayCoreVersionShort = AppLocalization.T("路径无效", "Invalid");
                    XrayCoreBadgeText = AppLocalization.T("路径无效", "Invalid");
                    XrayCoreHeadline = AppLocalization.T(
                        "指定的 xray.exe 路径不存在（当前仅开放原生 SOCKS5 / HTTP / HTTPS）",
                        "Specified xray.exe path does not exist (native SOCKS5 / HTTP / HTTPS only)");
                    XrayCoreDetailText = AppLocalization.T($"当前配置路径: {XrayCorePath}", $"Configured path: {XrayCorePath}");
                    XrayCoreStatusText = XrayCoreHeadline;
                }
                RefreshXrayDownloadProxyChoices();
                return;
            }

            string? version = await XrayCoreManager.DetectVersionAsync(resolved);
            if (gen != Interlocked.Read(ref _xrayRefreshGeneration)) return;
            if (!string.IsNullOrWhiteSpace(version))
            {
                string shortVer = ExtractShortXrayVersion(version);
                IsXrayCoreAvailable = true;
                XrayCoreState = "Ready";
                XrayCoreVersionShort = string.IsNullOrEmpty(shortVer) ? AppLocalization.T("已就绪", "Ready") : shortVer;
                XrayCoreBadgeText = string.IsNullOrEmpty(shortVer)
                    ? AppLocalization.T("✓ 已就绪", "✓ Ready")
                    : AppLocalization.T($"✓ 已就绪 · {shortVer}", $"✓ Ready · {shortVer}");
                XrayCoreHeadline = AppLocalization.T($"Xray-core 内核已就绪 · {version}", $"Xray-core ready · {version}");
                XrayCoreDetailText = AppLocalization.T($"路径: {resolved}", $"Path: {resolved}");
                XrayCoreStatusText = AppLocalization.T($"已就绪 · {version} ({resolved})", $"Ready · {version} ({resolved})");
            }
            else
            {
                IsXrayCoreAvailable = false;
                XrayCoreState = "Error";
                XrayCoreVersionShort = AppLocalization.T("运行异常", "Error");
                XrayCoreBadgeText = AppLocalization.T("校验失败", "Failed");
                XrayCoreHeadline = AppLocalization.T(
                    "无法识别或执行 xray.exe（请检查文件完整性）",
                    "Failed to execute or identify xray.exe (check file integrity)");
                XrayCoreDetailText = AppLocalization.T($"目标路径: {resolved}", $"Target path: {resolved}");
                XrayCoreStatusText = XrayCoreHeadline;
            }
            RefreshXrayDownloadProxyChoices();
        }
        catch
        {
        }
    }

    [RelayCommand]
    private async Task DownloadXrayCoreAsync()
    {
        if (IsDownloadingXray) return;

        ProxyProfile? selectedProxy = XrayDownloadProxyId == Guid.Empty
            ? null
            : ProxyStrategyGroupService.ResolveEffectiveProxy(XrayDownloadProxyId, Proxies.ToList(), StrategyGroups.ToList(), out _);
        IsDownloadingXray = true;
        XrayDownloadProgressPercent = 0;
        XrayDownloadStatusText = selectedProxy is null
            ? AppLocalization.T("正在准备下载 Xray-core...", "Preparing to download Xray-core...")
            : AppLocalization.T($"正在通过代理「{selectedProxy.Name}」准备下载 Xray-core...", $"Preparing to download Xray-core via \"{selectedProxy.Name}\"...");
        _xrayDownloadCts = new CancellationTokenSource();

        var progress = new Progress<XrayDownloadProgress>(p =>
        {
            if (p.TotalBytes is > 0)
            {
                double pct = Math.Clamp((double)p.BytesReceived * 100.0 / p.TotalBytes.Value, 0, 100);
                XrayDownloadProgressPercent = pct;
                double mbDown = p.BytesReceived / (1024.0 * 1024.0);
                double mbTotal = p.TotalBytes.Value / (1024.0 * 1024.0);
                XrayDownloadStatusText = $"{p.Stage} {mbDown:F1} / {mbTotal:F1} MB ({pct:F0}%)";
            }
            else
            {
                XrayDownloadStatusText = p.Stage;
            }
        });

        try
        {
            XrayDownloadResult res = await XrayCoreManager.DownloadLatestAsync(
                progress: progress,
                ct: _xrayDownloadCts.Token,
                downloadProxy: selectedProxy,
                bypassGlobalTun: BypassGlobalTun,
                preferredOutboundInterface: string.IsNullOrWhiteSpace(PreferredOutboundInterface) ? null : PreferredOutboundInterface,
                existingXrayCorePath: XrayCorePath);

            _isInitializing = true;
            try
            {
                XrayCorePath = string.Empty;
            }
            finally
            {
                _isInitializing = false;
            }

            SaveConfiguration();
            await RefreshXrayCoreStatusAsync();
            XrayDownloadProgressPercent = 100;
            XrayDownloadStatusText = res.ReplacedWhileInUse
                ? AppLocalization.T(
                    $"下载并验证成功: {res.DetectedVersion}（检测到旧版内核正在运行，已完成无感热替换；已有连接不受影响，新建连接生效）",
                    $"Downloaded and verified: {res.DetectedVersion} (in-use core safely hot-swapped; existing sessions keep running, new launches use the new version)")
                : AppLocalization.T($"下载并验证成功: {res.DetectedVersion}", $"Downloaded and verified: {res.DetectedVersion}");
            StatusMessage = res.ReplacedWhileInUse
                ? AppLocalization.T(
                    $"Xray-core 更新完成 ({res.VersionTag})，旧版内核已安全重命名替换",
                    $"Xray-core updated ({res.VersionTag}); in-use binary safely hot-swapped")
                : AppLocalization.T($"Xray-core 下载完成 ({res.VersionTag})", $"Xray-core downloaded ({res.VersionTag})");
        }
        catch (OperationCanceledException)
        {
            XrayDownloadStatusText = AppLocalization.T("已取消下载 Xray-core", "Xray-core download canceled");
            StatusMessage = AppLocalization.T("已取消下载 Xray-core", "Xray-core download canceled");
        }
        catch (Exception ex)
        {
            string err = AppLocalization.T($"下载 Xray-core 失败: {ex.Message}", $"Xray-core download failed: {ex.Message}");
            XrayDownloadStatusText = err;
            StatusMessage = err;
            System.Windows.MessageBox.Show(
                AppLocalization.T(
                    $"{err}\n\n如无法直连 GitHub，可在上方「下载代理」中选择已有节点后重试，也可手动下载 Xray-windows-64.zip，解压 xray.exe 后在上方浏览指定路径或放入 data\\cores\\xray.exe。",
                    $"{err}\n\nIf GitHub is unreachable directly, pick an existing proxy under \"Download Proxy\" above and retry, or manually extract xray.exe from Xray-windows-64.zip into data\\cores\\xray.exe."),
                AppLocalization.T("Xray-core 下载失败", "Xray-core Download Failed"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
        finally
        {
            _xrayDownloadCts?.Dispose();
            _xrayDownloadCts = null;
            IsDownloadingXray = false;
        }
    }

    public async Task ImportXrayCoreFromFileAsync(string sourcePath)
    {
        if (string.IsNullOrWhiteSpace(sourcePath) || IsDownloadingXray) return;

        IsDownloadingXray = true;
        XrayDownloadProgressPercent = 0;
        XrayDownloadStatusText = AppLocalization.T(
            @"正在校验并导入 Xray-core 到 data\cores\...",
            @"Validating and importing Xray-core into data\cores\...");
        _xrayDownloadCts = new CancellationTokenSource();
        try
        {
            XrayDownloadResult res = await XrayCoreManager.ImportLocalAsync(sourcePath, ct: _xrayDownloadCts.Token);

            _isInitializing = true;
            try
            {
                XrayCorePath = string.Empty;
            }
            finally
            {
                _isInitializing = false;
            }

            SaveConfiguration();
            await RefreshXrayCoreStatusAsync();
            XrayDownloadProgressPercent = 100;
            XrayDownloadStatusText = res.ReplacedWhileInUse
                ? AppLocalization.T(
                    $@"已导入 data\cores\xray.exe: {res.DetectedVersion}（检测到旧版内核正在运行，已完成无感热替换；已有连接不受影响，新建连接生效）",
                    $@"Imported to data\cores\xray.exe: {res.DetectedVersion} (in-use core safely hot-swapped; existing sessions keep running, new launches use the new version)")
                : AppLocalization.T(
                    $@"已导入 data\cores\xray.exe: {res.DetectedVersion}",
                    $@"Imported to data\cores\xray.exe: {res.DetectedVersion}");
            StatusMessage = res.ReplacedWhileInUse
                ? AppLocalization.T(
                    @"Xray-core 已导入 data\cores\，旧版内核已安全重命名替换",
                    @"Xray-core imported into data\cores\; in-use binary safely hot-swapped")
                : AppLocalization.T(
                    $@"Xray-core 已导入 data\cores\xray.exe ({res.DetectedVersion})",
                    $@"Xray-core imported into data\cores\xray.exe ({res.DetectedVersion})");
        }
        catch (OperationCanceledException)
        {
            XrayDownloadStatusText = AppLocalization.T("已取消导入 Xray-core", "Xray-core import canceled");
            StatusMessage = XrayDownloadStatusText;
        }
        catch (Exception ex)
        {
            string err = AppLocalization.T($"导入 Xray-core 失败: {ex.Message}", $"Failed to import Xray-core: {ex.Message}");
            XrayDownloadStatusText = err;
            StatusMessage = err;
            System.Windows.MessageBox.Show(
                Application.Current?.MainWindow,
                AppLocalization.T(
                    $"{err}\n\n原有内核文件已保留不变。",
                    $"{err}\n\nThe existing Xray-core binary was left unchanged."),
                AppLocalization.T("Xray-core 导入失败", "Xray-core Import Failed"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
        finally
        {
            _xrayDownloadCts?.Dispose();
            _xrayDownloadCts = null;
            IsDownloadingXray = false;
        }
    }

    [RelayCommand]
    private void CancelDownloadXrayCore()
    {
        try
        {
            _xrayDownloadCts?.Cancel();
        }
        catch
        {
        }
    }

    [RelayCommand]
    private void ClearXrayCorePath()
    {
        XrayCorePath = string.Empty;
        StatusMessage = AppLocalization.T("已清除自定义 Xray-core 路径", "Cleared custom Xray-core path");
    }

    [RelayCommand]
    private void OpenXrayCoreDirectory()
    {
        try
        {
            string? resolved = XrayCoreManager.ResolveXrayPath(XrayCorePath);
            string targetDir = resolved is not null
                ? (Path.GetDirectoryName(resolved) ?? AppPaths.GetCoresDirectory())
                : AppPaths.GetCoresDirectory();
            Directory.CreateDirectory(targetDir);
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = false
            };
            psi.ArgumentList.Add(targetDir);
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"打开 Xray-core 目录失败: {ex.Message}", $"Failed to open Xray-core folder: {ex.Message}");
        }
    }

    [RelayCommand]
    private void RefreshCnRulesStatus()
    {
        CnRulesStatus status = CnRulesManager.GetStatus();
        int customCount = RoutingRules.Count;
        int enabledCustomCount = RoutingRules.Count(r => r.Enabled);

        if (status.IsUsingDownloadedRules)
        {
            CnRulesState = "Ready";
            CnRulesBadgeText = AppLocalization.T("✓ 已更新规则库", "✓ Updated Rules");
            string updatedText = status.LastWriteUtc.HasValue
                ? status.LastWriteUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : AppLocalization.T("未知", "Unknown");
            CnRulesHeadline = AppLocalization.T(
                $"已加载在线 CN 规则 · 更新于 {updatedText}",
                $"Loaded online CN rules · Updated {updatedText}");
        }
        else
        {
            CnRulesState = "Baseline";
            CnRulesBadgeText = AppLocalization.T("内置精简基线", "Built-in Baseline");
            CnRulesHeadline = AppLocalization.T(
                "当前使用内置精简国内规则基线（建议点击上方「更新国内规则」获取完整规则库）",
                "Using built-in CN baseline (update online for full coverage)");
        }

        CnRulesDetailText = AppLocalization.T(
            $"域名: {status.DomainCount} · IPv4 CIDR: {status.Ipv4CidrCount} · IPv6 CIDR: {status.Ipv6CidrCount} · 自定义规则: {enabledCustomCount}/{customCount} 启用 · 目录: {status.RulesDirectory}",
            $"Domains: {status.DomainCount} · IPv4 CIDR: {status.Ipv4CidrCount} · IPv6 CIDR: {status.Ipv6CidrCount} · Custom rules: {enabledCustomCount}/{customCount} enabled · Dir: {status.RulesDirectory}");
    }

    [RelayCommand]
    private async Task DownloadCnRulesAsync()
    {
        if (IsDownloadingCnRules) return;

        ProxyProfile? selectedProxy = RulesDownloadProxyId == Guid.Empty
            ? null
            : ProxyStrategyGroupService.ResolveEffectiveProxy(RulesDownloadProxyId, Proxies.ToList(), StrategyGroups.ToList(), out _);
        IsDownloadingCnRules = true;
        CnRulesDownloadProgressPercent = 0;
        CnRulesDownloadStatusText = selectedProxy is null
            ? AppLocalization.T("正在准备更新国内规则库...", "Preparing to update CN rules...")
            : AppLocalization.T($"正在通过代理「{selectedProxy.Name}」准备更新国内规则库...", $"Preparing to update CN rules via \"{selectedProxy.Name}\"...");
        _cnRulesDownloadCts = new CancellationTokenSource();

        var progress = new Progress<CnRulesDownloadProgress>(p =>
        {
            CnRulesDownloadProgressPercent = Math.Clamp(p.Percent, 0, 100);
            CnRulesDownloadStatusText = p.Stage;
        });

        try
        {
            CnRulesDownloadResult result = await CnRulesManager.DownloadRulesAsync(
                progress: progress,
                ct: _cnRulesDownloadCts.Token,
                downloadProxy: selectedProxy,
                bypassGlobalTun: BypassGlobalTun,
                preferredOutboundInterface: string.IsNullOrWhiteSpace(PreferredOutboundInterface) ? null : PreferredOutboundInterface,
                existingXrayCorePath: XrayCorePath);

            _config.CnRulesLastUpdatedUtc = result.UpdatedUtc;
            SaveConfiguration();
            RefreshCnRulesStatus();
            SyncSharedProxyRoutingIfRunning();
            CnRulesDownloadProgressPercent = 100;
            string okMsg = AppLocalization.T(
                $"国内规则库更新成功（域名 {result.DomainCount} 条，IPv4 {result.Ipv4CidrCount} 条，IPv6 {result.Ipv6CidrCount} 条）",
                $"CN rules updated ({result.DomainCount} domains, {result.Ipv4CidrCount} IPv4, {result.Ipv6CidrCount} IPv6 CIDRs)");
            CnRulesDownloadStatusText = okMsg;
            StatusMessage = okMsg;
        }
        catch (OperationCanceledException)
        {
            CnRulesDownloadStatusText = AppLocalization.T("已取消更新国内规则库", "CN rules update canceled");
            StatusMessage = CnRulesDownloadStatusText;
        }
        catch (Exception ex)
        {
            string err = AppLocalization.T($"更新国内规则库失败: {ex.Message}", $"CN rules update failed: {ex.Message}");
            CnRulesDownloadStatusText = err;
            StatusMessage = err;
            System.Windows.MessageBox.Show(
                AppLocalization.T(
                    $"{err}\n\n如无法直连 GitHub，可在上方「规则更新代理」中选择已有节点后重试。",
                    $"{err}\n\nIf GitHub is unreachable directly, choose a proxy under \"Rules Update Proxy\" and retry."),
                AppLocalization.T("规则更新失败", "Rules Update Failed"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
        finally
        {
            _cnRulesDownloadCts?.Dispose();
            _cnRulesDownloadCts = null;
            IsDownloadingCnRules = false;
        }
    }

    [RelayCommand]
    private void CancelDownloadCnRules()
    {
        try
        {
            _cnRulesDownloadCts?.Cancel();
        }
        catch
        {
        }
    }

    [RelayCommand]
    private void OpenRulesDirectory()
    {
        try
        {
            string rulesDir = AppPaths.GetRulesDirectory();
            Directory.CreateDirectory(rulesDir);
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = false
            };
            psi.ArgumentList.Add(rulesDir);
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"打开规则目录失败: {ex.Message}", $"Failed to open rules folder: {ex.Message}");
        }
    }

    public void SyncRoutingRuleProxyNames()
    {
        Dictionary<Guid, string> lookup = Proxies
            .GroupBy(p => p.Id)
            .ToDictionary(g => g.Key, g => g.First().Name ?? string.Empty);
        foreach (ProxyStrategyGroup sg in StrategyGroups)
        {
            lookup.TryAdd(sg.Id, $"⚡ {sg.Name}");
        }

        foreach (RoutingRule rule in RoutingRules)
        {
            if (rule.Action == RoutingAction.Proxy &&
                rule.TargetProxyId is Guid tid &&
                lookup.TryGetValue(tid, out string? name))
            {
                rule.TargetProxyName = name;
            }
            else if (rule.TargetProxyId is not null || !string.IsNullOrEmpty(rule.TargetProxyName))
            {
                rule.TargetProxyName = string.Empty;
            }
        }
    }

    public (int Added, int Skipped) ImportRoutingRules(IEnumerable<RoutingRule> incoming)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        var existingKeys = RoutingRules
            .Select(r => (r.Type, Pattern: r.Pattern.Trim().ToLowerInvariant()))
            .ToHashSet();

        int added = 0;
        int skipped = 0;
        foreach (RoutingRule rule in incoming)
        {
            if (rule is null || !RoutingRule.ValidatePattern(rule.Type, rule.Pattern, out string normalized, out _))
            {
                skipped++;
                continue;
            }

            var key = (rule.Type, normalized.ToLowerInvariant());
            if (!existingKeys.Add(key))
            {
                skipped++;
                continue;
            }

            RoutingRule clone = rule.Clone();
            clone.Pattern = normalized;
            if (clone.Action != RoutingAction.Proxy)
            {
                clone.TargetProxyId = null;
                clone.TargetProxyName = string.Empty;
            }
            RoutingRules.Add(clone);
            added++;
        }

        if (added > 0)
        {
            SyncRoutingRuleProxyNames();
            SaveRoutingRules();
        }

        return (added, skipped);
    }

    public void AddOrUpdateRoutingRule(RoutingRule edited)
    {
        ArgumentNullException.ThrowIfNull(edited);
        if (edited.Action != RoutingAction.Proxy)
        {
            edited.TargetProxyId = null;
            edited.TargetProxyName = string.Empty;
        }
        RoutingRule? existing = RoutingRules.FirstOrDefault(r => r.Id == edited.Id);
        if (existing is not null)
        {
            int idx = RoutingRules.IndexOf(existing);
            RoutingRules[idx] = edited;
        }
        else
        {
            RoutingRules.Add(edited);
        }

        SyncRoutingRuleProxyNames();
        SaveRoutingRules();
        StatusMessage = AppLocalization.T($"已保存分流规则: {edited.Pattern}", $"Saved routing rule: {edited.Pattern}");
    }

    public void DeleteRoutingRule(RoutingRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (RoutingRules.Remove(rule))
        {
            SaveRoutingRules();
            StatusMessage = AppLocalization.T($"已删除分流规则: {rule.Pattern}", $"Deleted routing rule: {rule.Pattern}");
        }
    }

    public void MoveRoutingRule(RoutingRule rule, int delta)
    {
        ArgumentNullException.ThrowIfNull(rule);
        int index = RoutingRules.IndexOf(rule);
        if (index < 0) return;
        int target = index + delta;
        if (target < 0 || target >= RoutingRules.Count) return;
        RoutingRules.Move(index, target);
        SaveRoutingRules();
    }

    public void SaveRoutingRules()
    {
        RefreshCnRulesStatus();
        if (!_isInitializing)
        {
            SaveConfiguration();
            SyncSharedProxyRoutingIfRunning();
        }
    }

    [RelayCommand]
    private void RefreshNativeHostStatus()
    {
        try
        {
            NativeMessagingStatus status = NativeMessagingRegistryService.GetStatus();
            IsNativeHostRegistered = status.IsRegistered;
            IsNativeHostPathCurrent = status.IsPathCurrent;

            if (status.IsRegistered && status.IsPathCurrent)
            {
                NativeHostState = "Ready";
                NativeHostBadgeText = AppLocalization.T("✓ 已注册", "✓ Registered");
                NativeHostHeadline = AppLocalization.T(
                    "已向 Chrome / Edge / Brave / Firefox 注册 Native Messaging Host",
                    "Native Messaging Host registered for Chrome / Edge / Brave / Firefox");
            }
            else if (status.IsRegistered)
            {
                NativeHostState = "Stale";
                NativeHostBadgeText = AppLocalization.T("路径已过期", "Path Outdated");
                NativeHostHeadline = AppLocalization.T(
                    $"当前注册路径指向其他或已移动目录（{status.RegisteredExePath ?? "未知"}），建议点击「更新注册路径」",
                    $"Registered path points elsewhere ({status.RegisteredExePath ?? "unknown"}). Click \"Refresh Path\" to update.");
            }
            else
            {
                NativeHostState = "NotRegistered";
                NativeHostBadgeText = AppLocalization.T("未注册", "Not Registered");
                NativeHostHeadline = AppLocalization.T(
                    "尚未注册浏览器扩展支持（点击上方按钮写入当前用户注册表 HKCU，无需管理员权限）",
                    "Browser extension host is not registered yet (writes to HKCU without elevation).");
            }

            NativeHostDetailText = AppLocalization.T(
                $"Host: {NativeMessagingRegistryService.HostName} · Chromium ID: {status.ChromiumExtensionId} · Firefox ID: {status.FirefoxExtensionId} · 扩展目录: {status.ExtensionDirectory}",
                $"Host: {NativeMessagingRegistryService.HostName} · Chromium ID: {status.ChromiumExtensionId} · Firefox ID: {status.FirefoxExtensionId} · Dir: {status.ExtensionDirectory}");
        }
        catch (Exception ex)
        {
            IsNativeHostRegistered = false;
            IsNativeHostPathCurrent = false;
            NativeHostState = "NotRegistered";
            NativeHostBadgeText = AppLocalization.T("状态未知", "Unknown");
            NativeHostHeadline = AppLocalization.T($"检测注册状态失败: {ex.Message}", $"Failed to inspect registration: {ex.Message}");
            NativeHostDetailText = string.Empty;
        }
    }

    [RelayCommand]
    private void RegisterNativeHost()
    {
        try
        {
            IReadOnlyList<string> extraIds = NativeMessagingRegistryService.GetExistingExtraChromiumExtensionIds();
            NativeMessagingRegistryService.Register(extraChromiumExtensionIds: extraIds);
            RefreshNativeHostStatus();
            StatusMessage = AppLocalization.T(
                "已注册浏览器扩展 Native Messaging Host (HKCU)",
                "Registered browser extension Native Messaging Host (HKCU)");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T(
                $"注册浏览器扩展支持失败: {ex.Message}",
                $"Failed to register browser extension host: {ex.Message}");
        }
    }

    [RelayCommand]
    private void UnregisterNativeHost()
    {
        try
        {
            NativeMessagingRegistryService.Unregister();
            RefreshNativeHostStatus();
            StatusMessage = AppLocalization.T(
                "已移除浏览器扩展 Native Messaging Host 注册",
                "Removed browser extension Native Messaging Host registration");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T(
                $"取消注册失败: {ex.Message}",
                $"Failed to unregister browser extension host: {ex.Message}");
        }
    }

    [RelayCommand]
    private void OpenExtensionDirectory()
    {
        try
        {
            string extDir = AppPaths.GetExtensionDirectory();
            if (!Directory.Exists(extDir))
            {
                StatusMessage = AppLocalization.T(
                    $"未找到扩展目录: {extDir}",
                    $"Extension folder not found: {extDir}");
                return;
            }
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = false
            };
            psi.ArgumentList.Add(extDir);
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T(
                $"打开扩展目录失败: {ex.Message}",
                $"Failed to open extension folder: {ex.Message}");
        }
    }

    [RelayCommand]
    private void CopyChromiumExtensionId()
    {
        try
        {
            Clipboard.SetText(NativeMessagingRegistryService.DefaultChromiumExtensionId);
            StatusMessage = AppLocalization.T(
                $"已复制 Chromium 扩展 ID: {NativeMessagingRegistryService.DefaultChromiumExtensionId}",
                $"Copied Chromium extension ID: {NativeMessagingRegistryService.DefaultChromiumExtensionId}");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"复制失败: {ex.Message}", $"Copy failed: {ex.Message}");
        }
    }

    private SharedProxySettings BuildSharedProxySettings() => new(
        Port: SharedProxyPort,
        ProxyNodeId: SharedProxyNodeId == Guid.Empty ? null : SharedProxyNodeId,
        BypassCn: SharedProxyBypassCn,
        AllowLan: SharedProxyAllowLan,
        RequireAuth: SharedProxyRequireAuth,
        Username: SharedProxyUsername,
        Password: SharedProxyPassword);

    [RelayCommand]
    private void ToggleSharedProxy()
    {
        if (IsSharedProxyRunning)
        {
            _sharedProxyService.Stop();
            IsSharedProxyRunning = false;
            RefreshSharedProxyDisplayText();
            StatusMessage = AppLocalization.T("已停止共享混合代理服务", "Shared mixed proxy stopped");
            return;
        }

        StartSharedProxyCore(showErrorInStatus: true);
    }

    private void SyncEffectiveSharedProxyCredentialsIfGenerated()
    {
        if (!_sharedProxyService.EffectiveRequireAuth) return;

        bool userChanged = string.IsNullOrWhiteSpace(SharedProxyUsername) ||
                           !string.Equals(SharedProxyUsername.Trim(), _sharedProxyService.EffectiveUsername, StringComparison.Ordinal);
        bool passChanged = string.IsNullOrWhiteSpace(SharedProxyPassword) ||
                           !string.Equals(SharedProxyPassword, _sharedProxyService.EffectivePassword, StringComparison.Ordinal);
        if (!userChanged && !passChanged) return;

        bool prevInit = _isInitializing;
        _isInitializing = true;
        try
        {
            SharedProxyUsername = _sharedProxyService.EffectiveUsername;
            SharedProxyPassword = _sharedProxyService.EffectivePassword;
        }
        finally
        {
            _isInitializing = prevInit;
        }
        SaveConfiguration();
    }

    [RelayCommand]
    private void GenerateSharedProxyPassword()
    {
        string nextPass = RandomNumberGenerator.GetHexString(16);
        bool prevInit = _isInitializing;
        _isInitializing = true;
        try
        {
            if (string.IsNullOrWhiteSpace(SharedProxyUsername))
            {
                SharedProxyUsername = "appproxy";
            }
            SharedProxyPassword = nextPass;
        }
        finally
        {
            _isInitializing = prevInit;
        }

        SaveConfiguration();
        SyncSharedProxyRoutingIfRunning();
        StatusMessage = AppLocalization.T("已生成新的随机共享代理密码", "Generated new random shared proxy password");
    }

    internal void StartSharedProxyCore(bool showErrorInStatus)
    {
        try
        {
            _config.Proxies = Proxies.ToList();
            _config.StrategyGroups = StrategyGroups.ToList();
            _config.RoutingRules = RoutingRules.ToList();
            _config.BypassGlobalTun = BypassGlobalTun;
            _config.PreferredOutboundInterface = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;
            _config.XrayCorePath = string.IsNullOrWhiteSpace(XrayCorePath) ? null : XrayCorePath.Trim();

            _sharedProxyService.Start(BuildSharedProxySettings(), _config);
            SyncEffectiveSharedProxyCredentialsIfGenerated();

            IsSharedProxyRunning = true;
            RefreshSharedProxyDisplayText(force: true);
            if (showErrorInStatus)
            {
                StatusMessage = AppLocalization.T(
                    $"共享混合代理已启动: {_sharedProxyService.ListenAddress}:{_sharedProxyService.ListeningPort}",
                    $"Shared mixed proxy started: {_sharedProxyService.ListenAddress}:{_sharedProxyService.ListeningPort}");
            }
        }
        catch (Exception ex)
        {
            IsSharedProxyRunning = false;
            _lastSharedProxyCounters = null;
            _lastSharedProxyRunningKey = string.Empty;
            SharedProxyState = "Error";
            SharedProxyBadgeText = AppLocalization.T("启动失败", "Error");
            SharedProxyHeadline = AppLocalization.T($"共享代理启动失败: {ex.Message}", $"Shared proxy failed to start: {ex.Message}");
            SharedProxyDetailText = string.Empty;
            if (showErrorInStatus)
            {
                StatusMessage = SharedProxyHeadline;
            }
        }
    }

    private void SyncSharedProxyRoutingIfRunning()
    {
        if (!IsSharedProxyRunning) return;
        try
        {
            _config.Proxies = Proxies.ToList();
            _config.StrategyGroups = StrategyGroups.ToList();
            _config.RoutingRules = RoutingRules.ToList();
            _config.BypassGlobalTun = BypassGlobalTun;
            _config.PreferredOutboundInterface = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;
            _config.XrayCorePath = string.IsNullOrWhiteSpace(XrayCorePath) ? null : XrayCorePath.Trim();

            _sharedProxyService.UpdateRouting(BuildSharedProxySettings(), _config);
            SyncEffectiveSharedProxyCredentialsIfGenerated();
            RefreshSharedProxyDisplayText(force: true);
        }
        catch (Exception ex)
        {
            IsSharedProxyRunning = _sharedProxyService.IsRunning;
            SharedProxyState = "Error";
            SharedProxyBadgeText = AppLocalization.T("更新异常", "Error");
            SharedProxyHeadline = AppLocalization.T($"更新共享代理失败: {ex.Message}", $"Shared proxy update failed: {ex.Message}");
        }
    }

    private void RefreshSharedProxyDisplayText(bool force = false)
    {
        if (IsSharedProxyRunning && _sharedProxyService.IsRunning)
        {
            BrowserProxyCounters? counters = _sharedProxyService.GetCounters();
            string stateKey = $"{_sharedProxyService.ListenAddress}:{_sharedProxyService.ListeningPort}:{_sharedProxyService.EffectiveRequireAuth}";
            if (!force && stateKey == _lastSharedProxyRunningKey && counters == _lastSharedProxyCounters)
            {
                return;
            }

            _lastSharedProxyRunningKey = stateKey;
            _lastSharedProxyCounters = counters;

            bool isLoopback = IPAddress.IsLoopback(_sharedProxyService.ListenAddress);
            string bindHost = isLoopback ? "127.0.0.1" : "0.0.0.0";
            string authTag = _sharedProxyService.EffectiveRequireAuth
                ? AppLocalization.T("已开启认证", "Auth On")
                : AppLocalization.T("仅本机免认证", "Loopback No-Auth");
            string lanHint = string.Empty;
            if (!isLoopback)
            {
                IPAddress? lanIp = PhysicalNetworkSelector
                    .ResolveOutboundCandidates(PreferredOutboundInterface)
                    .FirstOrDefault(i => i.IPv4Address is not null)?.IPv4Address;
                if (lanIp is not null)
                {
                    lanHint = $" · LAN {lanIp}:{_sharedProxyService.ListeningPort}";
                }
            }
            string statsSummary = counters is not { } c
                ? string.Empty
                : AppLocalization.T(
                    $" · 活跃 {c.ActiveConnections} / 代理 {c.ProxyCount} / 直连 {c.DirectCount} / 阻断 {c.RejectedCount}",
                    $" · Active {c.ActiveConnections} / Proxy {c.ProxyCount} / Direct {c.DirectCount} / Reject {c.RejectedCount}");

            SharedProxyState = "Running";
            SharedProxyBadgeText = AppLocalization.T("✓ 运行中", "✓ Running");
            SharedProxyHeadline = AppLocalization.T(
                $"混合代理监听中 · {bindHost}:{_sharedProxyService.ListeningPort}（HTTP CONNECT + SOCKS5）",
                $"Listening · {bindHost}:{_sharedProxyService.ListeningPort} (HTTP CONNECT + SOCKS5)");
            SharedProxyDetailText = $"{authTag}{lanHint}{statsSummary}";
        }
        else if (SharedProxyState != "Error")
        {
            _lastSharedProxyCounters = null;
            _lastSharedProxyRunningKey = string.Empty;
            SharedProxyState = "Stopped";
            SharedProxyBadgeText = AppLocalization.T("未启动", "Stopped");
            SharedProxyHeadline = AppLocalization.T(
                "尚未启动（开启后可供 Git / npm / pip / WSL / IDE 或局域网设备复用）",
                "Stopped (start to share with Git, npm, pip, WSL, IDEs, or LAN devices)");
            SharedProxyDetailText = AppLocalization.T(
                $"计划端口: 127.0.0.1:{SharedProxyPort}",
                $"Configured port: 127.0.0.1:{SharedProxyPort}");
        }
    }

    [RelayCommand]
    private void CopySharedProxyCommand(string? shellKind)
    {
        try
        {
            int port = IsSharedProxyRunning ? _sharedProxyService.ListeningPort : SharedProxyPort;
            bool reqAuth = IsSharedProxyRunning ? _sharedProxyService.EffectiveRequireAuth : (SharedProxyAllowLan || SharedProxyRequireAuth);
            string user = IsSharedProxyRunning ? _sharedProxyService.EffectiveUsername : SharedProxyUsername;
            string pass = IsSharedProxyRunning ? _sharedProxyService.EffectivePassword : SharedProxyPassword;
            string cmd = SharedProxyHostService.BuildCliCommand(shellKind ?? "powershell", port, reqAuth, user, pass);
            Clipboard.SetText(cmd);
            StatusMessage = AppLocalization.T("已复制代理环境变量命令", "Copied proxy command to clipboard");
        }
        catch (Exception ex)
        {
            StatusMessage = AppLocalization.T($"复制失败: {ex.Message}", $"Copy failed: {ex.Message}");
        }
    }

    public void RefreshAutoStartStatus()
    {
        bool prevInit = _isInitializing;
        _isInitializing = true;
        try
        {
            AutoStartWithWindows = AutoStartService.GetStatus().IsEnabled;
        }
        catch
        {
            AutoStartWithWindows = false;
        }
        finally
        {
            _isInitializing = prevInit;
        }
    }

    private void RefreshUpdateDisplayText()
    {
        if (_lastUpdateResult is null)
        {
            UpdateCheckState = !string.IsNullOrWhiteSpace(_lastUpdateRollbackError) ? "Error" : "Idle";
            UpdateBadgeText = !string.IsNullOrWhiteSpace(_lastUpdateRollbackError)
                ? AppLocalization.T("更新已回滚", "Rolled Back")
                : AppVersionDisplay;
            UpdateHeadline = !string.IsNullOrWhiteSpace(_lastUpdateRollbackError)
                ? AppLocalization.T("上次应用内更新失败并已自动回滚", "Last in-app update failed and was rolled back")
                : AppLocalization.T(
                    $"当前版本：{AppVersionDisplay}（点击“检查更新”查询 GitHub 最新 Release）",
                    $"Current version: {AppVersionDisplay} (click Check Updates for the latest GitHub Release)");
            UpdateDetailText = _lastUpdateRollbackError;
            HasAvailableUpdate = false;
            return;
        }

        AppUpdateCheckResult res = _lastUpdateResult;
        HasAvailableUpdate = res.IsUpdateAvailable;
        if (res.IsUpdateAvailable)
        {
            UpdateCheckState = "UpdateAvailable";
            UpdateBadgeText = res.LatestVersion;
            UpdateHeadline = AppLocalization.T(
                $"发现新版本 {res.LatestVersion}（当前 {res.CurrentVersion}）",
                $"New version {res.LatestVersion} available (current {res.CurrentVersion})");
        }
        else
        {
            UpdateCheckState = "UpToDate";
            UpdateBadgeText = AppLocalization.T("✓ 最新", "✓ Latest");
            UpdateHeadline = AppLocalization.T(
                $"当前已是最新版本（{res.CurrentVersion}）",
                $"You are on the latest version ({res.CurrentVersion})");
        }

        var details = new List<string>();
        if (res.IsXrayUpdateAvailable && !string.IsNullOrWhiteSpace(res.LatestXrayTag))
        {
            details.Add(AppLocalization.T(
                $"检测到 Xray-core 新版本 {res.LatestXrayTag}（可在上方一键更新）",
                $"Xray-core {res.LatestXrayTag} is available (update above)"));
        }
        if (res.IsPortableInstall && res.RunningBridgeCount > 0)
        {
            details.Add(AppLocalization.T(
                $"提示：当前有 {res.RunningBridgeCount} 个运行中的 AppProxy.Bridge.exe，覆盖便携版前请先彻底退出。",
                $"Notice: {res.RunningBridgeCount} AppProxy.Bridge.exe process(es) running; exit them before overwriting portable files."));
        }
        if (!string.IsNullOrWhiteSpace(LastDownloadedUpdatePath) && File.Exists(LastDownloadedUpdatePath))
        {
            details.Add(AppLocalization.T(
                $"已校验下载：{LastDownloadedUpdatePath}",
                $"Verified download: {LastDownloadedUpdatePath}"));
        }
        UpdateDetailText = string.Join("\n", details);
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsUpdateBusy) return;
        IsCheckingUpdates = true;
        UpdateHeadline = AppLocalization.T("正在检查 GitHub Release 最新版本...", "Checking GitHub Releases...");
        try
        {
            ProxyProfile? proxy = UpdateCheckProxyId != Guid.Empty
                ? ProxyStrategyGroupService.ResolveEffectiveProxy(UpdateCheckProxyId, Proxies.ToList(), StrategyGroups.ToList(), out _)
                : null;
            string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;
            _lastUpdateResult = await AppUpdateService.CheckForUpdatesAsync(
                AppVersionDisplay,
                proxy: proxy,
                bypassGlobalTun: BypassGlobalTun,
                preferredOutboundInterface: preferredNic,
                existingXrayCorePath: XrayCorePath);
            if (!_lastUpdateResult.IsUpdateAvailable ||
                (!string.IsNullOrEmpty(_lastDownloadedVersionTag) &&
                 !string.Equals(_lastDownloadedVersionTag, _lastUpdateResult.LatestVersion, StringComparison.OrdinalIgnoreCase)))
            {
                HasDownloadedUpdate = false;
                LastDownloadedUpdatePath = string.Empty;
                _lastDownloadedSha256 = string.Empty;
                _lastDownloadedVersionTag = string.Empty;
            }
            RefreshUpdateDisplayText();
            StatusMessage = UpdateHeadline;
        }
        catch (Exception ex)
        {
            UpdateCheckState = "Error";
            UpdateBadgeText = AppLocalization.T("检查失败", "Error");
            UpdateHeadline = AppLocalization.T($"检查更新失败：{ex.Message}", $"Update check failed: {ex.Message}");
            StatusMessage = UpdateHeadline;
        }
        finally
        {
            IsCheckingUpdates = false;
        }
    }

    [RelayCommand]
    private async Task DownloadAndVerifyUpdateAsync()
    {
        if (_lastUpdateResult is null || IsUpdateBusy) return;
        AppUpdateCheckResult res = _lastUpdateResult;
        string? assetUrl = res.IsPortableInstall ? res.PortableZipUrl : res.SetupExeUrl;
        string? assetName = res.IsPortableInstall ? res.PortableZipName : res.SetupExeName;
        if (string.IsNullOrWhiteSpace(assetUrl) || string.IsNullOrWhiteSpace(assetName))
        {
            StatusMessage = AppLocalization.T("未在 Release 中找到匹配的更新包资源。", "No matching asset found in the release.");
            return;
        }
        if (string.IsNullOrWhiteSpace(res.ChecksumsUrl))
        {
            StatusMessage = AppLocalization.T("Release 缺少 SHA256SUMS.txt 校验文件，已拒绝下载。", "Release is missing SHA256SUMS.txt; download refused.");
            return;
        }

        IsDownloadingUpdate = true;
        UpdateDownloadProgressPercent = 0;
        try
        {
            ProxyProfile? proxy = UpdateCheckProxyId != Guid.Empty
                ? ProxyStrategyGroupService.ResolveEffectiveProxy(UpdateCheckProxyId, Proxies.ToList(), StrategyGroups.ToList(), out _)
                : null;
            string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;
            var progress = new Progress<XrayDownloadProgress>(p =>
            {
                if (p.TotalBytes is > 0)
                {
                    double pct = Math.Clamp((double)p.BytesReceived * 100.0 / p.TotalBytes.Value, 0, 100);
                    UpdateDownloadProgressPercent = pct;
                    UpdateHeadline = $"{p.Stage} ({pct:F0}%)";
                }
                else
                {
                    UpdateHeadline = p.Stage;
                }
            });
            AppUpdateDownloadResult dl = await AppUpdateService.DownloadAndVerifyAssetAsync(
                assetUrl,
                assetName,
                res.ChecksumsUrl,
                proxy: proxy,
                bypassGlobalTun: BypassGlobalTun,
                preferredOutboundInterface: preferredNic,
                existingXrayCorePath: XrayCorePath,
                progress: progress);
            UpdateDownloadProgressPercent = 100;
            LastDownloadedUpdatePath = dl.FilePath;
            _lastDownloadedSha256 = dl.ActualSha256;
            _lastDownloadedVersionTag = res.LatestVersion;
            _lastDownloadIsPortable = res.IsPortableInstall;
            HasDownloadedUpdate = true;
            RefreshUpdateDisplayText();
            StatusMessage = AppLocalization.T(
                $"更新包下载并校验 SHA-256 通过：{Path.GetFileName(dl.FilePath)}",
                $"Downloaded and verified SHA-256: {Path.GetFileName(dl.FilePath)}");
        }
        catch (Exception ex)
        {
            UpdateCheckState = "Error";
            UpdateHeadline = AppLocalization.T($"下载更新失败：{ex.Message}", $"Update download failed: {ex.Message}");
            StatusMessage = UpdateHeadline;
        }
        finally
        {
            IsDownloadingUpdate = false;
        }
    }

    [RelayCommand]
    private async Task ApplyDownloadedUpdateAsync()
    {
        if (IsUpdateBusy || string.IsNullOrWhiteSpace(LastDownloadedUpdatePath) || !File.Exists(LastDownloadedUpdatePath))
        {
            return;
        }

        IsApplyingUpdate = true;
        try
        {
            bool shaOk = await AppUpdateService.VerifyFileSha256Async(LastDownloadedUpdatePath, _lastDownloadedSha256);
            if (!shaOk)
            {
                HasDownloadedUpdate = false;
                throw new InvalidDataException(AppLocalization.T(
                    "本地更新包 SHA-256 二次校验失败（文件可能被修改或损坏），请重新下载。",
                    "Local update package failed SHA-256 re-verification; please re-download."));
            }

            int runningBridges = AppUpdateService.CountRunningBridgeProcesses();
            string bridgeNotice = runningBridges > 0
                ? AppLocalization.T(
                    $"\n\n注意：检测到 {runningBridges} 个运行中的 AppProxy.Bridge.exe（被注入应用或浏览器扩展连接中）。升级会保留 data\\ 配置并使用同卷重命名策略，但仍建议升级后重启相关应用以同步新内核。",
                    $"\n\nNotice: {runningBridges} AppProxy.Bridge.exe process(es) are running. Your data\\ config is preserved and locked files will be renamed on the same volume, though restarting those apps afterward is recommended.")
                : string.Empty;

            string confirmMsg = _lastDownloadIsPortable
                ? AppLocalization.T(
                    $"即将退出 AppProxy，使用已校验的便携版更新包覆盖程序文件并自动重启（data\\ 用户数据将完整保留）。{bridgeNotice}\n\n是否立即更新？",
                    $"AppProxy will exit, apply the verified portable update (keeping data\\ untouched), and restart automatically.{bridgeNotice}\n\nProceed now?")
                : AppLocalization.T(
                    $"即将启动已校验的安装程序并退出当前 AppProxy，完成后将自动重启新版。{bridgeNotice}\n\n是否立即更新？",
                    $"AppProxy will launch the verified installer and exit so the upgrade can complete.{bridgeNotice}\n\nProceed now?");

            var answer = System.Windows.MessageBox.Show(
                Application.Current?.MainWindow,
                confirmMsg,
                AppLocalization.T("安装并重启", "Install & Restart"),
                System.Windows.MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (answer != System.Windows.MessageBoxResult.Yes)
            {
                return;
            }

            if (_lastDownloadIsPortable)
            {
                if (!AppUpdateService.CanWriteToDirectory())
                {
                    throw new UnauthorizedAccessException(AppLocalization.T(
                        "当前程序目录不可写（例如位于 Program Files），请以管理员身份运行或点击“打开下载目录”手动覆盖。",
                        "Application directory is not writable. Run as administrator or open downloads to update manually."));
                }

                UpdateHeadline = AppLocalization.T("正在解压便携版更新包并准备替换...", "Staging portable update...");
                PortableUpdateStagingResult staging = AppUpdateService.StagePortableUpdateFromZip(LastDownloadedUpdatePath);
                PortableUpdaterLaunchInfo updater = AppUpdateService.PreparePortableUpdaterScript(staging, Environment.ProcessId);
                SaveConfiguration();
                _sharedProxyService.Stop();
                AppUpdateService.LaunchPreparedPortableUpdater(updater);
            }
            else
            {
                SaveConfiguration();
                _sharedProxyService.Stop();
                AppUpdateService.LaunchInstallerUpdate(LastDownloadedUpdatePath);
            }

            ExitApplicationRequested?.Invoke();
        }
        catch (Exception ex)
        {
            UpdateCheckState = "Error";
            UpdateHeadline = AppLocalization.T($"应用更新失败：{ex.Message}", $"Failed to apply update: {ex.Message}");
            StatusMessage = UpdateHeadline;
            System.Windows.MessageBox.Show(
                Application.Current?.MainWindow,
                ex.Message,
                AppLocalization.T("应用更新失败", "Update Failed"),
                System.Windows.MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        finally
        {
            IsApplyingUpdate = false;
        }
    }

    [RelayCommand]
    private void OpenUpdateReleasePage()
    {
        string url = AppUpdateService.SanitizeReleaseUrl(_lastUpdateResult?.ReleaseUrl);
        try
        {
            Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
    }

    [RelayCommand]
    private void OpenDownloadedUpdateFolder()
    {
        try
        {
            string dir = Path.Combine(AppPaths.GetDataDirectory(), AppUpdateService.UpdatesFolderName);
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
        }
    }

    public AppConfig BuildCurrentConfigSnapshot()
    {
        _config.Proxies = Proxies.ToList();
        _config.Subscriptions = Subscriptions.ToList();
        _config.StrategyGroups = StrategyGroups.ToList();
        _config.Apps = Apps.ToList();
        _config.RoutingRules = RoutingRules.ToList();
        _config.SharedProxyAutoStart = SharedProxyAutoStart;
        _config.SharedProxyPort = SharedProxyPort;
        _config.SharedProxyNodeId = SharedProxyNodeId == Guid.Empty ? null : SharedProxyNodeId;
        _config.SharedProxyBypassCn = SharedProxyBypassCn;
        _config.SharedProxyAllowLan = SharedProxyAllowLan;
        _config.SharedProxyRequireAuth = SharedProxyRequireAuth;
        _config.SharedProxyUsername = SharedProxyUsername;
        _config.SharedProxyPassword = SharedProxyPassword;
        _config.MinimizeToTrayOnClose = MinimizeToTrayOnClose;
        _config.EncryptCredentialsWithDpapi = EncryptCredentialsWithDpapi;
        _config.XrayCorePath = string.IsNullOrWhiteSpace(XrayCorePath) ? null : XrayCorePath.Trim();
        _config.XrayDownloadProxyId = XrayDownloadProxyId == Guid.Empty ? null : XrayDownloadProxyId;
        _config.RulesDownloadProxyId = RulesDownloadProxyId == Guid.Empty ? null : RulesDownloadProxyId;
        _config.UpdateCheckProxyId = UpdateCheckProxyId == Guid.Empty ? null : UpdateCheckProxyId;
        return CredentialProtector.CloneConfig(_config);
    }

    public ConfigRestoreStats ApplyRestoredConfig(AppConfig imported, ConfigRestoreMode mode)
    {
        ArgumentNullException.ThrowIfNull(imported);
        string? backupPath = null;
        if (File.Exists(_configService.ConfigPath))
        {
            try
            {
                backupPath = $"{_configService.ConfigPath}.pre-restore-{DateTime.Now:yyyyMMddHHmmss}.bak";
                File.Copy(_configService.ConfigPath, backupPath, overwrite: true);
                ConfigService.TryRestrictFileToCurrentUser(backupPath);
            }
            catch
            {
                backupPath = null;
            }
        }

        AppConfig working = BuildCurrentConfigSnapshot();
        ConfigRestoreStats stats = ConfigBackupService.ApplyRestore(working, imported, mode, backupPath);

        bool prevInit = _isInitializing;
        _isInitializing = true;
        _suppressProxyCollectionRefresh = true;
        try
        {
            Proxies.Clear();
            foreach (ProxyProfile p in working.Proxies) Proxies.Add(p);

            Subscriptions.Clear();
            foreach (ProxySubscription s in working.Subscriptions) Subscriptions.Add(s);

            StrategyGroups.Clear();
            foreach (ProxyStrategyGroup g in working.StrategyGroups) StrategyGroups.Add(g);

            RoutingRules.Clear();
            foreach (RoutingRule r in working.RoutingRules) RoutingRules.Add(r);

            Apps.Clear();
            foreach (AppProfile a in working.Apps)
            {
                HydrateAppMetadata(a);
                Apps.Add(a);
            }

            if (mode == ConfigRestoreMode.ReplaceAll)
            {
                TestProbeHost = working.TestProbeHost;
                TestProbePort = working.TestProbePort;
                BypassGlobalTun = working.BypassGlobalTun;
                SharedProxyAutoStart = working.SharedProxyAutoStart;
                SharedProxyPort = working.SharedProxyPort;
                SharedProxyNodeId = working.SharedProxyNodeId ?? Guid.Empty;
                SharedProxyBypassCn = working.SharedProxyBypassCn;
                SharedProxyAllowLan = working.SharedProxyAllowLan;
                SharedProxyRequireAuth = working.SharedProxyRequireAuth;
                SharedProxyUsername = working.SharedProxyUsername;
                SharedProxyPassword = working.SharedProxyPassword;
                MinimizeToTrayOnClose = working.MinimizeToTrayOnClose;
                XrayCorePath = working.XrayCorePath ?? string.Empty;
                XrayDownloadProxyId = working.XrayDownloadProxyId ?? Guid.Empty;
                RulesDownloadProxyId = working.RulesDownloadProxyId ?? Guid.Empty;
                UpdateCheckProxyId = working.UpdateCheckProxyId ?? Guid.Empty;
            }

            ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
            _isInitializing = prevInit;
        }

        RefreshProxyChoices();
        RefreshProxyViewAfterCollectionChange();
        foreach (AppProfile app in Apps) SyncAppBoundProxyName(app);
        ApplyAppFilterAndSort();
        SaveConfiguration();
        SyncSharedProxyRoutingIfRunning();

        StatusMessage = AppLocalization.T(
            $"已恢复配置：节点 {stats.ProxiesAdded} / 应用 {stats.AppsAdded} / 订阅 {stats.SubscriptionsAdded} / 规则 {stats.RulesAdded} / 策略组 {stats.StrategyGroupsAdded}",
            $"Restored config: {stats.ProxiesAdded} nodes / {stats.AppsAdded} apps / {stats.SubscriptionsAdded} subs / {stats.RulesAdded} rules / {stats.StrategyGroupsAdded} groups");
        return stats;
    }
}
