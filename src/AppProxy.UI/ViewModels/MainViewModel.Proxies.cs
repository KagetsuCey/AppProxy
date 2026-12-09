using System.Collections;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppProxy.UI.ViewModels;

public partial class MainViewModel
{
    private readonly Dictionary<Guid, int> _exitIpCopyVersions = new();
    private bool _suppressProxyCollectionRefresh;
    private bool _isSyncingSelectionState;

    public bool IsRefreshingProxyChoices { get; private set; }

    [ObservableProperty]
    private string _proxySearchText = string.Empty;

    [ObservableProperty]
    private string _proxyProtocolFilter = "All";

    [ObservableProperty]
    private string _proxySortMode = "Default";

    [ObservableProperty]
    private int _filteredProxyCount;

    [ObservableProperty]
    private bool _hasActiveProxyFilter;

    [ObservableProperty]
    private bool _showProxyFilterEmptyState;

    [ObservableProperty]
    private int _selectedProxyCount;

    [ObservableProperty]
    private bool _hasSelectedProxies;

    [ObservableProperty]
    private string _exportProxyButtonText = "导出";

    [ObservableProperty]
    private bool _areAllVisibleProxiesSelected;

    [ObservableProperty]
    private int _availableProxyCount;

    [ObservableProperty]
    private int _testedProxyCount;

    [ObservableProperty]
    private int _exitDetectedProxyCount;

    [ObservableProperty]
    private int _udpAvailableProxyCount;

    [ObservableProperty]
    private int _udpTestedProxyCount;

    [ObservableProperty]
    private string _proxyUdpSummaryText = "点击卡片出口徽章可快速复制 IP";

    [ObservableProperty]
    private string _proxyLatencySummaryText = "尚未测速";

    [ObservableProperty]
    private string _proxyProtocolBreakdownText = "暂无节点";

    [ObservableProperty]
    private string _proxyCountDisplayText = string.Empty;

    [ObservableProperty]
    private string _proxyPageSubtitle = "管理 SOCKS5 / HTTP / HTTPS 上游代理节点，测试延迟与 UDP/XUDP、识别出口 IP 并支持勾选导出";

    partial void OnProxySearchTextChanged(string value) => ApplyProxyFilterAndSort();
    partial void OnProxyProtocolFilterChanged(string value) => ApplyProxyFilterAndSort();
    partial void OnProxySortModeChanged(string value) => ApplyProxyFilterAndSort();
    partial void OnIsXrayCoreAvailableChanged(bool value)
    {
        UpdateProxyPageSubtitle();
        RefreshXrayDownloadProxyChoices();
    }

    partial void OnAreAllVisibleProxiesSelectedChanged(bool value)
    {
        if (_isSyncingSelectionState) return;

        _isSyncingSelectionState = true;
        try
        {
            foreach (ProxyProfile proxy in FilteredProxies.Cast<ProxyProfile>().ToList())
            {
                proxy.IsSelected = value;
            }
        }
        finally
        {
            _isSyncingSelectionState = false;
        }

        RefreshProxyStatsAndSelection();
    }

    private bool FilterProxyPredicate(object obj)
    {
        if (obj is not ProxyProfile proxy) return false;

        if (!string.Equals(ProxyProtocolFilter, "All", StringComparison.OrdinalIgnoreCase))
        {
            if (!Enum.TryParse<ProxyProtocol>(ProxyProtocolFilter, ignoreCase: true, out var requiredProto) ||
                proxy.Protocol != requiredProto)
            {
                return false;
            }
        }

        if (string.IsNullOrWhiteSpace(ProxySearchText)) return true;
        return proxy.Name.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.Host.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.EndpointDisplay.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ProtocolDisplay.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.SecurityBadgeText.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               (proxy.Vless?.Sni.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ?? false) ||
               proxy.ExitIp.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitLocation.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitCountryCode.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitIsp.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.UdpBadgeText.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase);
    }

    private void OnProxiesCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.OldItems is not null)
        {
            foreach (ProxyProfile oldItem in e.OldItems.OfType<ProxyProfile>())
            {
                oldItem.PropertyChanged -= OnProxyItemPropertyChanged;
            }
        }

        if (e.NewItems is not null)
        {
            foreach (ProxyProfile newItem in e.NewItems.OfType<ProxyProfile>())
            {
                newItem.PropertyChanged += OnProxyItemPropertyChanged;
            }
        }

        if (!_suppressProxyCollectionRefresh)
        {
            RefreshProxyChoices();
            RefreshProxyStatsAndSelection();
        }
    }

    public void RefreshProxyChoices()
    {
        IsRefreshingProxyChoices = true;
        try
        {
            var desired = new List<(Guid Id, string DisplayName)>(Proxies.Count + 1)
            {
                (Guid.Empty, "直连 (Direct)")
            };
            var desiredIds = new HashSet<Guid> { Guid.Empty };

            foreach (ProxyProfile proxy in Proxies)
            {
                if (desiredIds.Add(proxy.Id))
                {
                    desired.Add((proxy.Id, proxy.Name));
                }
            }

            SyncProxyChoices(ProxyChoices, desired, desiredIds);
        }
        finally
        {
            IsRefreshingProxyChoices = false;
        }

        RefreshXrayDownloadProxyChoices();
    }

    public void RefreshXrayDownloadProxyChoices()
    {
        bool allowVless = IsXrayCoreAvailable ||
            (_isInitializing && XrayCoreManager.ResolveXrayPath(XrayCorePath) is not null);
        var desired = new List<(Guid Id, string DisplayName)>(Proxies.Count + 1)
        {
            (Guid.Empty, "直连 / 系统默认")
        };
        var desiredIds = new HashSet<Guid> { Guid.Empty };

        foreach (ProxyProfile proxy in Proxies)
        {
            if ((proxy.RequiresXrayCore && !allowVless) || !desiredIds.Add(proxy.Id)) continue;

            string name = string.IsNullOrWhiteSpace(proxy.Name) ? proxy.EndpointDisplay : proxy.Name;
            desired.Add((proxy.Id, $"{name} ({proxy.ProtocolDisplay})"));
        }

        if (!desiredIds.Contains(XrayDownloadProxyId))
        {
            XrayDownloadProxyId = Guid.Empty;
        }

        SyncProxyChoices(XrayDownloadProxyChoices, desired, desiredIds);
    }

    private static void SyncProxyChoices(
        ObservableCollection<ProxyChoiceItem> choices,
        List<(Guid Id, string DisplayName)> desired,
        HashSet<Guid> desiredIds)
    {
        for (int i = choices.Count - 1; i >= 0; i--)
        {
            if (!desiredIds.Contains(choices[i].Id))
            {
                choices.RemoveAt(i);
            }
        }

        for (int targetIdx = 0; targetIdx < desired.Count; targetIdx++)
        {
            (Guid id, string displayName) = desired[targetIdx];
            int currentIdx = targetIdx;
            while (currentIdx < choices.Count && choices[currentIdx].Id != id)
            {
                currentIdx++;
            }

            if (currentIdx == choices.Count)
            {
                choices.Insert(targetIdx, new ProxyChoiceItem(id, displayName));
                continue;
            }

            if (currentIdx != targetIdx)
            {
                choices.Move(currentIdx, targetIdx);
            }

            choices[targetIdx].DisplayName = displayName;
        }
    }

    private void OnProxyItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ProxyProfile.IsSelected) && _isSyncingSelectionState)
        {
            return;
        }

        if (e.PropertyName is not (
            nameof(ProxyProfile.IsSelected) or
            nameof(ProxyProfile.LastLatencyMs) or
            nameof(ProxyProfile.LastTestStatus) or
            nameof(ProxyProfile.IsTesting) or
            nameof(ProxyProfile.ExitIp) or
            nameof(ProxyProfile.IsTestingUdp) or
            nameof(ProxyProfile.UdpTestState) or
            nameof(ProxyProfile.IsUdpAvailable) or
            nameof(ProxyProfile.Protocol)))
        {
            return;
        }

        Dispatcher? dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is not null && !dispatcher.CheckAccess())
        {
            _ = dispatcher.BeginInvoke(() => RefreshProxyStatsAndSelection());
            return;
        }

        RefreshProxyStatsAndSelection();
    }

    private void ApplyProxyFilterAndSort()
    {
        if (FilteredProxies is ListCollectionView lcv)
        {
            lcv.CustomSort = ProxySortMode switch
            {
                "Latency" => ProxyLatencyComparer.Instance,
                "Name" => ProxyNameComparer.Instance,
                _ => null
            };
        }

        FilteredProxies.Refresh();
        RefreshProxyStatsAndSelection();
    }

    private void UpdateProxyPageSubtitle()
    {
        ProxyPageSubtitle = IsXrayCoreAvailable
            ? "管理 SOCKS5 / HTTP / HTTPS / VLESS 上游代理节点，测试延迟与 UDP/XUDP、识别出口 IP 并支持勾选导出"
            : "管理 SOCKS5 / HTTP / HTTPS 上游代理节点，测试延迟与 UDP/XUDP、识别出口 IP 并支持勾选导出";
    }

    private void RefreshProxyStatsAndSelection()
    {
        var all = Proxies.ToList();
        int total = all.Count;

        var visible = FilteredProxies.Cast<ProxyProfile>().ToList();
        int visibleCount = visible.Count;

        bool activeFilter = !string.IsNullOrWhiteSpace(ProxySearchText) ||
                            !string.Equals(ProxyProtocolFilter, "All", StringComparison.OrdinalIgnoreCase);

        FilteredProxyCount = visibleCount;
        HasActiveProxyFilter = activeFilter;
        ProxyCountDisplayText = total == 0
            ? string.Empty
            : activeFilter && visibleCount != total
                ? $"显示 {visibleCount} / {total} 个"
                : $"共 {total} 个节点";
        ShowProxyFilterEmptyState = total > 0 && visibleCount == 0;

        int selectedCount = all.Count(p => p.IsSelected);
        SelectedProxyCount = selectedCount;
        HasSelectedProxies = selectedCount > 0;

        ExportProxyButtonText = selectedCount > 0
            ? $"导出 ({selectedCount})"
            : activeFilter && visibleCount != total
                ? $"导出筛选 ({visibleCount})"
                : "导出";

        bool allVisibleSelected = visibleCount > 0 && visible.All(p => p.IsSelected);
        if (AreAllVisibleProxiesSelected != allVisibleSelected)
        {
            _isSyncingSelectionState = true;
            try
            {
                AreAllVisibleProxiesSelected = allVisibleSelected;
            }
            finally
            {
                _isSyncingSelectionState = false;
            }
        }

        int available = all.Count(p => p.LastLatencyMs.HasValue);
        int tested = all.Count(p =>
            p.LastLatencyMs.HasValue ||
            !string.Equals(p.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase));
        int exitDetected = all.Count(p => !string.IsNullOrWhiteSpace(p.ExitIp));
        int udpAvailable = all.Count(p => p.IsUdpAvailable);
        int udpTested = all.Count(p => p.HasUdpTestInfo && !p.IsTestingUdp);

        AvailableProxyCount = available;
        TestedProxyCount = tested;
        ExitDetectedProxyCount = exitDetected;
        UdpAvailableProxyCount = udpAvailable;
        UdpTestedProxyCount = udpTested;
        ProxyUdpSummaryText = udpTested > 0
            ? $"UDP/XUDP 检测: {udpAvailable} / {udpTested} 可用"
            : "点击卡片出口徽章可快速复制 IP";

        if (total == 0)
        {
            ProxyLatencySummaryText = "暂无节点";
            ProxyProtocolBreakdownText = "暂无节点";
        }
        else
        {
            if (tested == 0)
            {
                ProxyLatencySummaryText = "尚未测速";
            }
            else if (available == 0)
            {
                ProxyLatencySummaryText = $"0 / {total} 可用";
            }
            else
            {
                int minMs = all.Where(p => p.LastLatencyMs.HasValue).Min(p => p.LastLatencyMs!.Value);
                ProxyLatencySummaryText = $"{available} / {total} 可用 · 最快 {minMs} ms";
            }

            var protoCounts = new List<string>(4);
            void AppendProtoCount(ProxyProtocol proto, string label)
            {
                int cnt = all.Count(p => p.Protocol == proto);
                if (cnt > 0) protoCounts.Add($"{label} {cnt}");
            }

            AppendProtoCount(ProxyProtocol.Socks5, "SOCKS5");
            AppendProtoCount(ProxyProtocol.Http, "HTTP");
            AppendProtoCount(ProxyProtocol.Https, "HTTPS");
            AppendProtoCount(ProxyProtocol.Vless, "VLESS");
            ProxyProtocolBreakdownText = protoCounts.Count > 0 ? string.Join(" · ", protoCounts) : "暂无节点";
        }
    }

    private sealed class ProxyLatencyComparer : IComparer
    {
        public static readonly ProxyLatencyComparer Instance = new();

        public int Compare(object? x, object? y)
        {
            if (x is not ProxyProfile a || y is not ProxyProfile b) return 0;

            if (a.LastLatencyMs.HasValue && b.LastLatencyMs.HasValue)
            {
                int msCmp = a.LastLatencyMs.Value.CompareTo(b.LastLatencyMs.Value);
                return msCmp != 0 ? msCmp : string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
            }

            if (a.LastLatencyMs.HasValue != b.LastLatencyMs.HasValue)
            {
                return a.LastLatencyMs.HasValue ? -1 : 1;
            }

            int rankA = string.Equals(a.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase) ? 1 : 2;
            int rankB = string.Equals(b.LastTestStatus, "Untested", StringComparison.OrdinalIgnoreCase) ? 1 : 2;
            if (rankA != rankB) return rankA.CompareTo(rankB);

            return string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
        }
    }

    private sealed class ProxyNameComparer : IComparer
    {
        public static readonly ProxyNameComparer Instance = new();

        public int Compare(object? x, object? y)
        {
            if (x is not ProxyProfile a || y is not ProxyProfile b) return 0;
            int nameCmp = string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
            return nameCmp != 0 ? nameCmp : string.Compare(a.EndpointDisplay, b.EndpointDisplay, StringComparison.OrdinalIgnoreCase);
        }
    }

    public ProxyProfile CreateClonedProxyDraft(ProxyProfile source)
    {
        ArgumentNullException.ThrowIfNull(source);
        return source.CreateDuplicate(Proxies.Select(p => p.Name));
    }

    public void AddOrUpdateProxy(ProxyProfile edited, int? insertAfterIndex = null)
    {
        _suppressProxyCollectionRefresh = true;
        try
        {
            var existing = Proxies.FirstOrDefault(p => p.Id == edited.Id);
            if (existing is not null)
            {
                edited.IsSelected = existing.IsSelected;
                int idx = Proxies.IndexOf(existing);
                Proxies[idx] = edited;
            }
            else if (insertAfterIndex.HasValue && insertAfterIndex.Value >= 0 && insertAfterIndex.Value < Proxies.Count)
            {
                Proxies.Insert(insertAfterIndex.Value + 1, edited);
            }
            else
            {
                Proxies.Add(edited);
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        foreach (var app in Apps)
        {
            SyncAppBoundProxyName(app);
        }
        RefreshProxyChoices();
        RefreshProxyStatsAndSelection();
        SaveConfiguration();
        StatusMessage = $"Saved proxy: {edited.Name}";
    }

    public (int Added, int Skipped) ImportProxies(IEnumerable<ProxyProfile> incoming, bool skipDuplicates = true)
    {
        ArgumentNullException.ThrowIfNull(incoming);

        var existingKeys = new HashSet<string>(
            Proxies.Select(ProxyBatchParser.BuildDedupeKey),
            StringComparer.Ordinal);
        var existingNames = new HashSet<string>(
            Proxies.Select(p => p.Name).Where(n => !string.IsNullOrWhiteSpace(n)),
            StringComparer.OrdinalIgnoreCase);

        int added = 0;
        int skipped = 0;

        _suppressProxyCollectionRefresh = true;
        try
        {
            foreach (ProxyProfile candidate in incoming)
            {
                string key = ProxyBatchParser.BuildDedupeKey(candidate);
                if (skipDuplicates && !existingKeys.Add(key))
                {
                    skipped++;
                    continue;
                }

                var toAdd = new ProxyProfile
                {
                    Id = Guid.NewGuid(),
                    Protocol = candidate.Protocol,
                    Host = candidate.Host.Trim(),
                    Port = candidate.Port,
                    Username = candidate.Username.Trim(),
                    Password = candidate.Password,
                    Vless = candidate.Protocol == ProxyProtocol.Vless ? candidate.Vless?.Clone() : null
                };

                string desiredName = string.IsNullOrWhiteSpace(candidate.Name)
                    ? $"{toAdd.ProtocolDisplay} {toAdd.Host}:{toAdd.Port}"
                    : candidate.Name.Trim();

                if (!existingNames.Add(desiredName))
                {
                    desiredName = ProxyProfile.BuildDuplicateName(desiredName, existingNames);
                    existingNames.Add(desiredName);
                }
                toAdd.Name = desiredName;

                Proxies.Add(toAdd);
                added++;
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        if (added > 0)
        {
            RefreshProxyChoices();
            RefreshProxyStatsAndSelection();
            SaveConfiguration();
        }

        StatusMessage = skipped > 0
            ? $"已批量导入 {added} 个代理节点（跳过 {skipped} 个重复节点）"
            : $"已批量导入 {added} 个代理节点";
        return (added, skipped);
    }

    [RelayCommand]
    private void ExportProxiesToClipboard()
    {
        if (Proxies.Count == 0)
        {
            StatusMessage = "暂无可导出的代理节点";
            return;
        }

        string uriText = ProxyBatchParser.ExportToUriLines(Proxies);
        if (ClipboardHelper.TrySetText(uriText, out string? error))
        {
            StatusMessage = $"已导出 {Proxies.Count} 个代理节点 URI 到剪贴板";
        }
        else
        {
            StatusMessage = $"导出代理节点失败: {error}";
        }
    }

    [RelayCommand]
    public void CopyProxyExitIp(ProxyProfile? proxy)
    {
        if (proxy is null || string.IsNullOrWhiteSpace(proxy.ExitIp)) return;
        string ip = proxy.ExitIp.Trim();
        if (ClipboardHelper.TrySetText(ip, out string? error))
        {
            StatusMessage = $"已复制出口 IP: {ip}";
            TriggerExitIpCopiedFeedback(proxy);
        }
        else
        {
            string msg = $"复制出口 IP 失败: {error}";
            StatusMessage = msg;
            System.Windows.MessageBox.Show(
                $"未能写入系统剪贴板（{error}）。\n\n出口 IP：{ip}",
                "复制出口 IP",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void TriggerExitIpCopiedFeedback(ProxyProfile proxy)
    {
        int nextVersion = _exitIpCopyVersions.TryGetValue(proxy.Id, out int current)
            ? current + 1
            : 1;
        _exitIpCopyVersions[proxy.Id] = nextVersion;
        proxy.IsExitIpCopied = true;
        _ = ResetExitIpCopiedAfterDelayAsync(proxy, nextVersion);
    }

    private async Task ResetExitIpCopiedAfterDelayAsync(ProxyProfile proxy, int version)
    {
        await Task.Delay(1800);
        void ResetIfCurrent()
        {
            if (_exitIpCopyVersions.TryGetValue(proxy.Id, out int current) && current == version)
            {
                proxy.IsExitIpCopied = false;
            }
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is not null && !dispatcher.CheckAccess())
        {
            await dispatcher.InvokeAsync(ResetIfCurrent);
        }
        else
        {
            ResetIfCurrent();
        }
    }

    [RelayCommand]
    private async Task DetectProxyExitIpAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsDetectingExitIp) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(
            proxy,
            BypassGlobalTun,
            preferredNic,
            xrayCorePath: XrayCorePath);
        if (info is not null)
        {
            SaveConfiguration();
            if (HasActiveProxyFilter)
            {
                FilteredProxies.Refresh();
            }
            RefreshProxyStatsAndSelection();
            StatusMessage = $"{proxy.Name} 落地出口: {proxy.ExitBadgeText}";
        }
        else
        {
            StatusMessage = $"{proxy.Name} 出口检测失败: {proxy.ExitDetectError}";
        }
    }

    [RelayCommand]
    private Task DetectAllProxiesExitIpAsync() =>
        DetectProxyExitIpBatchAsync(Proxies.ToList(), "全部");

    [RelayCommand]
    private Task DetectSelectedProxiesExitIpAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : DetectProxyExitIpBatchAsync(selected, "选中");
    }

    private async Task DetectProxyExitIpBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        using var gate = new SemaphoreSlim(4, 4);
        int succeeded = 0;

        XraySidecarSession? batchSidecar = null;
        try
        {
            var vlessProxies = list.Where(p => p.RequiresXrayCore && !p.IsDetectingExitIp).ToList();
            string? xrayExe = XrayCoreManager.ResolveXrayPath(XrayCorePath);
            if (vlessProxies.Count > 1 && xrayExe is not null)
            {
                try
                {
                    batchSidecar = await XraySidecarSession.StartBatchAsync(
                        xrayExe,
                        vlessProxies,
                        BypassGlobalTun,
                        preferredNic,
                        CancellationToken.None);
                }
                catch
                {
                    batchSidecar = null;
                }
            }

            var tasks = list.Select(async proxy =>
            {
                if (proxy.IsDetectingExitIp) return;
                await gate.WaitAsync();
                try
                {
                    ProxyProfile? transportOverride = batchSidecar?.GetLocalSocksProfile(proxy.Id);
                    ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(
                        proxy,
                        BypassGlobalTun,
                        preferredNic,
                        xrayCorePath: XrayCorePath,
                        resolvedTransportOverride: transportOverride);
                    if (info is not null)
                    {
                        Interlocked.Increment(ref succeeded);
                    }
                }
                finally
                {
                    gate.Release();
                }
            });

            await Task.WhenAll(tasks);
        }
        finally
        {
            batchSidecar?.Dispose();
        }

        if (succeeded > 0)
        {
            SaveConfiguration();
            if (HasActiveProxyFilter)
            {
                FilteredProxies.Refresh();
            }
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = $"{scopeLabel}出口检测完成: {succeeded}/{list.Count} 个节点成功识别";
    }

    [RelayCommand]
    private async Task TestProxyUdpAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsTestingUdp) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        ProxyUdpTestResult result = await ProxyUdpTester.TestUdpAsync(
            proxy, BypassGlobalTun, preferredNic, xrayCorePath: XrayCorePath);

        if (HasActiveProxyFilter)
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();

        StatusMessage = result switch
        {
            { Supported: true } => $"{proxy.Name} UDP 检测: {proxy.UdpBadgeText}",
            { ProtocolUnsupported: true } => $"{proxy.Name}: 仅支持 TCP（不支持 UDP）",
            _ => $"{proxy.Name} UDP 检测失败: {result.ErrorMessage ?? proxy.UdpBadgeText}"
        };
    }

    [RelayCommand]
    private Task TestAllProxiesUdpAsync() => TestProxyUdpBatchAsync(Proxies.ToList(), "全部");

    [RelayCommand]
    private Task TestSelectedProxiesUdpAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : TestProxyUdpBatchAsync(selected, "选中");
    }

    private async Task TestProxyUdpBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        using var gate = new SemaphoreSlim(4, 4);
        int succeeded = 0;

        XraySidecarSession? batchSidecar = null;
        try
        {
            var vlessProxies = list.Where(p => p.RequiresXrayCore && !p.IsTestingUdp).ToList();
            if (vlessProxies.Count > 1 && XrayCoreManager.ResolveXrayPath(XrayCorePath) is string xrayExe)
            {
                try
                {
                    batchSidecar = await XraySidecarSession.StartBatchAsync(
                        xrayExe, vlessProxies, BypassGlobalTun, preferredNic, CancellationToken.None, enableUdp: true);
                }
                catch
                {
                    // Let the individual tests retry Xray startup and report node-level failures.
                }
            }

            var tasks = list.Select(async proxy =>
            {
                if (proxy.IsTestingUdp) return;
                await gate.WaitAsync();
                try
                {
                    if (proxy.IsTestingUdp) return;
                    ProxyUdpTestResult result = await ProxyUdpTester.TestUdpAsync(
                        proxy, BypassGlobalTun, preferredNic, xrayCorePath: XrayCorePath,
                        resolvedTransportOverride: batchSidecar?.GetLocalSocksProfile(proxy.Id));
                    if (result.Supported)
                    {
                        Interlocked.Increment(ref succeeded);
                    }
                }
                finally
                {
                    gate.Release();
                }
            });

            await Task.WhenAll(tasks);
        }
        finally
        {
            batchSidecar?.Dispose();
        }

        if (HasActiveProxyFilter)
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = $"{scopeLabel} UDP/XUDP 检测完成: {succeeded}/{list.Count} 个节点支持";
    }

    public List<ProxyProfile> GetSelectedProxies() =>
        Proxies.Where(p => p.IsSelected).ToList();

    public List<Guid> GetSelectedProxyIds() =>
        Proxies.Where(p => p.IsSelected).Select(p => p.Id).ToList();

    [RelayCommand]
    private void ClearProxySelection()
    {
        _isSyncingSelectionState = true;
        try
        {
            foreach (ProxyProfile proxy in Proxies)
            {
                proxy.IsSelected = false;
            }
        }
        finally
        {
            _isSyncingSelectionState = false;
        }
        RefreshProxyStatsAndSelection();
    }

    [RelayCommand]
    private void ResetProxyFilters()
    {
        ProxySearchText = string.Empty;
        ProxyProtocolFilter = "All";
        ProxySortMode = "Default";
    }

    [RelayCommand]
    private void CopySingleProxyUri(ProxyProfile? proxy)
    {
        if (proxy is null) return;
        string uri = ProxyBatchParser.ExportSingleUri(proxy);
        if (ClipboardHelper.TrySetText(uri, out string? error))
        {
            StatusMessage = $"已复制节点链接: {proxy.Name}";
        }
        else
        {
            StatusMessage = $"复制节点链接失败: {error}";
            System.Windows.MessageBox.Show(
                $"未能写入系统剪贴板（{error}）。",
                "复制节点链接",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    public int DeleteSelectedProxies()
    {
        var selected = GetSelectedProxies();
        if (selected.Count == 0) return 0;

        var removedIds = selected.Select(p => p.Id).ToHashSet();
        _suppressProxyCollectionRefresh = true;
        try
        {
            foreach (ProxyProfile proxy in selected)
            {
                proxy.IsSelected = false;
                Proxies.Remove(proxy);
            }

            foreach (AppProfile app in Apps)
            {
                bool changed = false;
                if (app.ProxyProfileId.HasValue && removedIds.Contains(app.ProxyProfileId.Value))
                {
                    app.ProxyProfileId = null;
                    changed = true;
                }
                foreach (BrowserAccountProfile account in app.BrowserAccounts)
                {
                    if (account.ProxyProfileId.HasValue && removedIds.Contains(account.ProxyProfileId.Value))
                    {
                        account.ProxyProfileId = null;
                        changed = true;
                    }
                }
                if (changed)
                {
                    SyncAppBoundProxyName(app);
                }
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        RefreshProxyChoices();
        SaveConfiguration();
        RefreshProxyStatsAndSelection();
        StatusMessage = $"已删除 {selected.Count} 个选中代理节点";
        return selected.Count;
    }

    [RelayCommand]
    private void DeleteProxy(ProxyProfile? proxy)
    {
        if (proxy is null) return;
        _suppressProxyCollectionRefresh = true;
        try
        {
            Proxies.Remove(proxy);
            foreach (var app in Apps)
            {
                bool changed = false;
                if (app.ProxyProfileId == proxy.Id)
                {
                    app.ProxyProfileId = null;
                    changed = true;
                }
                foreach (BrowserAccountProfile account in app.BrowserAccounts)
                {
                    if (account.ProxyProfileId == proxy.Id)
                    {
                        account.ProxyProfileId = null;
                        changed = true;
                    }
                }
                if (changed)
                {
                    SyncAppBoundProxyName(app);
                }
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        RefreshProxyChoices();
        SaveConfiguration();
        RefreshProxyStatsAndSelection();
        StatusMessage = $"Removed proxy: {proxy.Name}";
    }

    [RelayCommand]
    private async Task TestProxyAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsTesting) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        await ProxyTester.TestProxyAsync(
            proxy,
            TestProbeHost,
            TestProbePort,
            default,
            BypassGlobalTun,
            preferredNic,
            XrayCorePath);
        if (string.Equals(ProxySortMode, "Latency", StringComparison.Ordinal))
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = $"Tested {proxy.Name}: {proxy.LatencyDisplay}";
    }

    [RelayCommand]
    private Task TestAllProxiesAsync() =>
        TestProxyBatchAsync(Proxies.ToList(), "全部");

    [RelayCommand]
    private Task TestSelectedProxiesAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : TestProxyBatchAsync(selected, "选中");
    }

    private async Task TestProxyBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        XraySidecarSession? batchSidecar = null;
        try
        {
            var vlessProxies = list.Where(p => p.RequiresXrayCore && !p.IsTesting).ToList();
            string? xrayExe = XrayCoreManager.ResolveXrayPath(XrayCorePath);
            if (vlessProxies.Count > 1 && xrayExe is not null)
            {
                try
                {
                    batchSidecar = await XraySidecarSession.StartBatchAsync(
                        xrayExe,
                        vlessProxies,
                        BypassGlobalTun,
                        preferredNic,
                        CancellationToken.None);
                }
                catch
                {
                    batchSidecar = null;
                }
            }

            var tasks = list.Select(p => ProxyTester.TestProxyAsync(
                p,
                TestProbeHost,
                TestProbePort,
                default,
                BypassGlobalTun,
                preferredNic,
                XrayCorePath,
                batchSidecar?.GetLocalSocksProfile(p.Id)));
            await Task.WhenAll(tasks);
        }
        finally
        {
            batchSidecar?.Dispose();
        }

        if (string.Equals(ProxySortMode, "Latency", StringComparison.Ordinal))
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = $"已完成{scopeLabel} {list.Count} 个代理节点测速";
    }
}
