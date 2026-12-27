using System.Diagnostics;
using System.IO;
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

    [ObservableProperty]
    private bool _bypassGlobalTun = true;

    [ObservableProperty]
    private string _preferredOutboundInterface = string.Empty;

    [ObservableProperty]
    private string _outboundNetworkSummary = string.Empty;

    [ObservableProperty]
    private string _outboundStatusLevel = "Ok";

    [ObservableProperty]
    private string _outboundHeadline = "物理出口自动探测中...";

    [ObservableProperty]
    private string _outboundShortStatus = "自动探测";

    [ObservableProperty]
    private string _outboundTunBadgeText = "当前未检测到活跃 TUN";

    [ObservableProperty]
    private bool _hasActiveTun;

    [ObservableProperty]
    private string _xrayCorePath = string.Empty;

    [ObservableProperty]
    private bool _isXrayCoreAvailable;

    [ObservableProperty]
    private string _xrayCoreState = "Unconfigured";

    [ObservableProperty]
    private string _xrayCoreVersionShort = "未配置";

    [ObservableProperty]
    private string _xrayCoreBadgeText = "未配置";

    [ObservableProperty]
    private string _xrayCoreHeadline = "未配置 Xray-core（仅开放原生 SOCKS5 / HTTP / HTTPS）";

    [ObservableProperty]
    private string _xrayCoreDetailText = string.Empty;

    [ObservableProperty]
    private string _xrayCoreStatusText = "未配置 Xray-core（仅开放原生 SOCKS5 / HTTP / HTTPS）";

    [ObservableProperty]
    private bool _isDownloadingXray;

    [ObservableProperty]
    private Guid _xrayDownloadProxyId = Guid.Empty;

    [ObservableProperty]
    private string _xrayDownloadStatusText = string.Empty;

    [ObservableProperty]
    private double _xrayDownloadProgressPercent;

    partial void OnBypassGlobalTunChanged(bool value)
    {
        UpdateOutboundNetworkSummary();
        if (!_isInitializing)
        {
            SaveConfiguration();
        }
    }

    partial void OnPreferredOutboundInterfaceChanged(string value)
    {
        UpdateOutboundNetworkSummary();
        if (!_isInitializing)
        {
            SaveConfiguration();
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
            StatusMessage = "已复制配置文件路径到剪贴板";
        }
        else
        {
            StatusMessage = "复制配置文件路径失败";
        }
    }

    [RelayCommand]
    private void OpenDataDirectory()
    {
        try
        {
            string dataDir = AppPaths.EnsureDataDirectoryExists();
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{dataDir}\"",
                UseShellExecute = true
            });
            StatusMessage = $"已打开数据目录: {dataDir}";
        }
        catch (Exception ex)
        {
            StatusMessage = $"打开数据目录失败: {ex.Message}";
        }
    }

    [RelayCommand]
    private void RefreshOutboundInterfaces()
    {
        PhysicalNetworkSelector.InvalidateCache();
        RefreshOutboundInterfacesCore();
        StatusMessage = "已刷新可用出口网卡列表";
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
            OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(string.Empty, "自动探测物理网卡 (推荐)"));

            IReadOnlyList<OutboundInterfaceInfo> all = PhysicalNetworkSelector.GetSelectableInterfaces();
            foreach (OutboundInterfaceInfo nic in all)
            {
                string tag = nic.IsVirtualOrTun ? " [虚拟/TUN]" : string.Empty;
                OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(nic.Id, $"{nic.DisplaySummary}{tag}"));
            }

            if (!string.IsNullOrEmpty(currentPreferred) &&
                !OutboundInterfaceChoices.Any(c => string.Equals(c.Id, currentPreferred, StringComparison.OrdinalIgnoreCase)))
            {
                OutboundInterfaceChoices.Add(new OutboundInterfaceChoice(currentPreferred, $"已保存网卡 (当前离线，自动故障转移)"));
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
            ? $"检测到活跃 TUN: {string.Join(", ", activeTuns)}"
            : "当前未检测到活跃 TUN";
        string tunNote = $" · {OutboundTunBadgeText}";

        if (!BypassGlobalTun)
        {
            OutboundStatusLevel = "Disabled";
            OutboundShortStatus = "已关闭绕过";
            OutboundHeadline = "已关闭全局 TUN 隔离，出站流量遵循系统默认路由";
            OutboundNetworkSummary = $"已关闭 TUN 绕过，出站流量遵循系统默认路由{tunNote}";
            return;
        }

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        OutboundInterfaceInfo? selected = PhysicalNetworkSelector.ResolveBestOutboundInterface(preferredNic);
        if (selected is null)
        {
            OutboundStatusLevel = "Warning";
            OutboundShortStatus = "默认路由回退";
            OutboundHeadline = "暂未检测到可用物理出口网卡，将使用系统默认路由";
            OutboundNetworkSummary = $"{OutboundHeadline}{tunNote}";
        }
        else if (!string.IsNullOrEmpty(preferredNic) &&
                 !string.Equals(selected.Id, preferredNic, StringComparison.OrdinalIgnoreCase))
        {
            OutboundStatusLevel = "Warning";
            OutboundShortStatus = "已故障转移";
            OutboundHeadline = $"指定网卡离线，已自动故障转移至: {selected.DisplaySummary}";
            OutboundNetworkSummary = $"指定网卡当前离线，已自动故障转移至: {selected.DisplaySummary}{tunNote}";
        }
        else
        {
            OutboundStatusLevel = "Ok";
            OutboundShortStatus = "物理网卡直连";
            OutboundHeadline = $"当前物理出口: {selected.DisplaySummary}";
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
        string defaultPath = AppPaths.GetDefaultXrayExePath();
        string? resolved = XrayCoreManager.ResolveXrayPath(XrayCorePath);
        if (resolved is null)
        {
            IsXrayCoreAvailable = false;
            if (string.IsNullOrWhiteSpace(XrayCorePath))
            {
                XrayCoreState = "Unconfigured";
                XrayCoreVersionShort = "未配置";
                XrayCoreBadgeText = "未配置";
                XrayCoreHeadline = "未配置 Xray-core 内核（当前仅开放原生 SOCKS5 / HTTP / HTTPS）";
                XrayCoreDetailText = $"默认内核路径: {defaultPath}（点击上方「一键下载」或浏览指定 xray.exe 后可解锁 VLESS / REALITY / Trojan / VMess / Shadowsocks）";
                XrayCoreStatusText = $"未检测到 Xray-core（默认路径 {defaultPath} 不存在），当前仅开放原生 SOCKS5 / HTTP / HTTPS";
            }
            else
            {
                XrayCoreState = "Error";
                XrayCoreVersionShort = "路径无效";
                XrayCoreBadgeText = "路径无效";
                XrayCoreHeadline = "指定的 xray.exe 路径不存在（当前仅开放原生 SOCKS5 / HTTP / HTTPS）";
                XrayCoreDetailText = $"当前配置路径: {XrayCorePath}";
                XrayCoreStatusText = $"指定路径不存在 xray.exe: {XrayCorePath}，当前仅开放原生 SOCKS5 / HTTP / HTTPS";
            }
            RefreshXrayDownloadProxyChoices();
            return;
        }

        string? version = await XrayCoreManager.DetectVersionAsync(resolved);
        if (!string.IsNullOrWhiteSpace(version))
        {
            string shortVer = ExtractShortXrayVersion(version);
            IsXrayCoreAvailable = true;
            XrayCoreState = "Ready";
            XrayCoreVersionShort = string.IsNullOrEmpty(shortVer) ? "已就绪" : shortVer;
            XrayCoreBadgeText = string.IsNullOrEmpty(shortVer) ? "✓ 已就绪" : $"✓ 已就绪 · {shortVer}";
            XrayCoreHeadline = $"Xray-core 内核已就绪 · {version}";
            XrayCoreDetailText = $"路径: {resolved}";
            XrayCoreStatusText = $"已就绪 · {version} ({resolved})";
        }
        else
        {
            IsXrayCoreAvailable = false;
            XrayCoreState = "Error";
            XrayCoreVersionShort = "运行异常";
            XrayCoreBadgeText = "校验失败";
            XrayCoreHeadline = "无法识别或执行 xray.exe（请检查文件完整性）";
            XrayCoreDetailText = $"目标路径: {resolved}";
            XrayCoreStatusText = $"无法识别或运行 xray.exe: {resolved}";
        }
        RefreshXrayDownloadProxyChoices();
    }

    [RelayCommand]
    private async Task DownloadXrayCoreAsync()
    {
        if (IsDownloadingXray) return;

        ProxyProfile? selectedProxy = XrayDownloadProxyId == Guid.Empty
            ? null
            : Proxies.FirstOrDefault(p => p.Id == XrayDownloadProxyId);
        IsDownloadingXray = true;
        XrayDownloadProgressPercent = 0;
        XrayDownloadStatusText = selectedProxy is null
            ? "正在准备下载 Xray-core..."
            : $"正在通过代理「{selectedProxy.Name}」准备下载 Xray-core...";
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
            XrayDownloadStatusText = $"下载并验证成功: {res.DetectedVersion}";
            StatusMessage = $"Xray-core 下载完成 ({res.VersionTag})";
        }
        catch (OperationCanceledException)
        {
            XrayDownloadStatusText = "已取消下载 Xray-core";
            StatusMessage = "已取消下载 Xray-core";
        }
        catch (Exception ex)
        {
            string err = $"下载 Xray-core 失败: {ex.Message}";
            XrayDownloadStatusText = err;
            StatusMessage = err;
            System.Windows.MessageBox.Show(
                $"{err}\n\n如无法直连 GitHub，可在上方「下载代理」中选择已有节点后重试，也可手动下载 Xray-windows-64.zip，解压 xray.exe 后在上方浏览指定路径或放入 data\\cores\\xray.exe。",
                "Xray-core 下载失败",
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
        StatusMessage = "已清除自定义 Xray-core 路径";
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
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{targetDir}\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            StatusMessage = $"打开 Xray-core 目录失败: {ex.Message}";
        }
    }
}
