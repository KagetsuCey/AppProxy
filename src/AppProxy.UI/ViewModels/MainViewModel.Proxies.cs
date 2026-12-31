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
    private readonly HashSet<string> _collapsedProxyGroups = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<ProxyProfile> _observedProxies = new();
    private bool _isSyncingGroupFilter;
    private int _batchStatsRefreshQueued;

    public event EventHandler? ProxyGroupExpansionChanged;

    [ObservableProperty]
    private string _proxyGroupFilter = "All";

    [ObservableProperty]
    private bool _isProxiesGroupedView;

    [ObservableProperty]
    private string _proxyAutoGroupRule = "Smart";

    [ObservableProperty]
    private int _proxyGroupCount;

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
    private string _exportProxyButtonText = AppLocalization.T("导出", "Export");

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
    private string _proxyUdpSummaryText = AppLocalization.T("点击卡片出口徽章可快速复制 IP", "Click exit IP badge to copy");

    [ObservableProperty]
    private string _proxyLatencySummaryText = AppLocalization.T("尚未测速", "Untested");

    [ObservableProperty]
    private string _proxyProtocolBreakdownText = AppLocalization.T("暂无节点", "No nodes");

    [ObservableProperty]
    private string _proxyCountDisplayText = string.Empty;

    [ObservableProperty]
    private string _proxyPageSubtitle = AppLocalization.T(
        "管理 SOCKS5 / HTTP / HTTPS 上游节点与分组，支持延迟/UDP 检测、出口识别及批量导入导出",
        "Manage SOCKS5 / HTTP / HTTPS upstream nodes and groups with latency, UDP, exit IP checks, and batch import/export");

    [ObservableProperty]
    private string _proxiesCountDisplayText = AppLocalization.T("0 个节点", "0 nodes");

    [ObservableProperty]
    private string _filteredProxiesCountDisplayText = AppLocalization.T("当前筛选显示 0 个", "Showing 0");

    [ObservableProperty]
    private string _exitDetectedProxiesDisplayText = AppLocalization.T("0 个已识别", "0 detected");

    public string TestProbeHostDisplayText => AppLocalization.T($"探测目标: {TestProbeHost}", $"Probe: {TestProbeHost}");

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowProxiesOverviewStrip))]
    private bool _isProxiesOverviewCollapsed;

    public bool ShowProxiesOverviewStrip => Proxies.Count > 0 && !IsProxiesOverviewCollapsed;

    partial void OnIsProxiesOverviewCollapsedChanged(bool value)
    {
        if (!_isInitializing) SaveConfiguration();
    }

    [RelayCommand]
    private void ToggleProxiesOverview() => IsProxiesOverviewCollapsed = !IsProxiesOverviewCollapsed;

    private CancellationTokenSource? _proxyBatchCts;
    private long _proxyBatchGeneration;

    [ObservableProperty]
    private bool _isProxyBatchRunning;

    [ObservableProperty]
    private string _proxyBatchProgressText = string.Empty;

    [ObservableProperty]
    private double _proxyBatchProgressPercent;

    [RelayCommand]
    public void CancelProxyBatch()
    {
        try { _proxyBatchCts?.Cancel(); } catch (ObjectDisposedException) { }
    }

    private (CancellationTokenSource Cts, long Generation) BeginProxyBatch(string labelZh, string labelEn, int total)
    {
        CancelProxyBatch();
        var cts = new CancellationTokenSource();
        long gen = Interlocked.Increment(ref _proxyBatchGeneration);
        _proxyBatchCts = cts;
        IsProxyBatchRunning = true;
        ProxyBatchProgressPercent = 0;
        ProxyBatchProgressText = AppLocalization.T($"{labelZh} 0 / {total}", $"{labelEn} 0 / {total}");
        return (cts, gen);
    }

    private void ReportProxyBatchStep(long generation, string labelZh, string labelEn, int completed, int total)
    {
        if (Volatile.Read(ref _proxyBatchGeneration) != generation) return;
        double pct = total > 0 ? Math.Min(100, completed * 100.0 / total) : 0;
        void Apply()
        {
            if (Volatile.Read(ref _proxyBatchGeneration) != generation) return;
            ProxyBatchProgressPercent = pct;
            ProxyBatchProgressText = AppLocalization.T($"{labelZh} {completed} / {total}", $"{labelEn} {completed} / {total}");
        }

        if (Application.Current?.Dispatcher is { } dispatcher && !dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(Apply);
        }
        else
        {
            Apply();
        }
    }

    private void EndProxyBatch(CancellationTokenSource cts, long generation)
    {
        if (Volatile.Read(ref _proxyBatchGeneration) == generation && ReferenceEquals(_proxyBatchCts, cts))
        {
            _proxyBatchCts = null;
            IsProxyBatchRunning = false;
            ProxyBatchProgressPercent = 0;
            ProxyBatchProgressText = string.Empty;
            Interlocked.Exchange(ref _batchStatsRefreshQueued, 0);
            if (_pendingConfigReloadAfterBatch)
            {
                _pendingConfigReloadAfterBatch = false;
                ReloadExternalConfigChanges();
            }
        }
        cts.Dispose();
    }

    [ObservableProperty]
    private string _proxyViewMode = "Card";

    [ObservableProperty]
    private bool _isCompactProxiesView;

    [ObservableProperty]
    private bool _isCardProxiesView = true;

    private static string NormalizeProxyViewMode(string? mode) =>
        string.Equals(mode, "Compact", StringComparison.OrdinalIgnoreCase) ? "Compact" : "Card";

    partial void OnProxyViewModeChanged(string value)
    {
        string normalized = NormalizeProxyViewMode(value);
        if (value != normalized)
        {
            ProxyViewMode = normalized;
            return;
        }

        IsCompactProxiesView = normalized == "Compact";
        IsCardProxiesView = !IsCompactProxiesView;
        if (!_isInitializing) SaveConfiguration();
    }

    [RelayCommand]
    private void SetProxiesViewMode(string? mode) => ProxyViewMode = NormalizeProxyViewMode(mode);

    partial void OnProxySearchTextChanged(string value) => ApplyProxyFilterAndSort();
    partial void OnProxyProtocolFilterChanged(string value) => ApplyProxyFilterAndSort();
    partial void OnProxySortModeChanged(string value) => ApplyProxyFilterAndSort();

    partial void OnProxyGroupFilterChanged(string value)
    {
        if (!_isSyncingGroupFilter) ApplyProxyFilterAndSort();
    }

    partial void OnIsProxiesGroupedViewChanged(bool value)
    {
        if (_isInitializing || _suppressProxyCollectionRefresh) return;
        ApplyProxyFilterAndSort();
        SaveConfiguration();
    }
    partial void OnIsXrayCoreAvailableChanged(bool value)
    {
        UpdateProxyPageSubtitle();
        RefreshXrayDownloadProxyChoices();
        SyncRoutingRuleProxyNames();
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

        if (!string.Equals(ProxyGroupFilter, "All", StringComparison.OrdinalIgnoreCase))
        {
            string groupName = ProxyAutoGrouper.NormalizeGroupName(proxy.GroupName);
            bool matchesGroup = string.Equals(ProxyGroupFilter, "Ungrouped", StringComparison.OrdinalIgnoreCase)
                ? groupName.Length == 0
                : groupName.Length > 0 && string.Equals(GetNamedGroupFilterKey(groupName),
                    ProxyGroupFilter, StringComparison.OrdinalIgnoreCase);
            if (!matchesGroup) return false;
        }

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
               (proxy.GroupName?.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ?? false) ||
               proxy.EffectiveGroupName.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.Host.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.EndpointDisplay.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ProtocolDisplay.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.SecurityBadgeText.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               (proxy.GetSniForRegionInference()?.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (proxy.Shadowsocks?.Method.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (proxy.Protocol == ProxyProtocol.Shadowsocks && "shadowsocks".Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase)) ||
               proxy.ExitIp.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitLocation.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitCountryCode.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.ExitIsp.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase) ||
               proxy.UdpBadgeText.Contains(ProxySearchText, StringComparison.OrdinalIgnoreCase);
    }

    private void OnProxiesCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action == NotifyCollectionChangedAction.Reset)
        {
            foreach (ProxyProfile oldItem in _observedProxies)
            {
                oldItem.PropertyChanged -= OnProxyItemPropertyChanged;
            }
            _observedProxies.Clear();
            foreach (ProxyProfile proxy in Proxies) ObserveProxy(proxy);
        }
        else if (e.Action != NotifyCollectionChangedAction.Move)
        {
            if (e.OldItems is not null)
            {
                foreach (ProxyProfile oldItem in e.OldItems.OfType<ProxyProfile>())
                {
                    if (!Proxies.Contains(oldItem) && _observedProxies.Remove(oldItem))
                    {
                        oldItem.PropertyChanged -= OnProxyItemPropertyChanged;
                    }
                }
            }
            if (e.NewItems is not null)
            {
                foreach (ProxyProfile newItem in e.NewItems.OfType<ProxyProfile>()) ObserveProxy(newItem);
            }
        }

        if (!_suppressProxyCollectionRefresh)
        {
            RefreshProxyChoices();
            RefreshProxyViewAfterCollectionChange();
        }
    }

    private void ObserveProxy(ProxyProfile proxy)
    {
        if (_observedProxies.Add(proxy)) proxy.PropertyChanged += OnProxyItemPropertyChanged;
    }

    private void RefreshProxyViewAfterCollectionChange()
    {
        string previousFilter = ProxyGroupFilter;
        RefreshProxyGroupFilterChoices();
        if (IsProxiesGroupedView || previousFilter != ProxyGroupFilter)
        {
            ApplyProxyFilterAndSort();
        }
        else
        {
            RefreshProxyStatsAndSelection();
        }
    }

    private static string GetNamedGroupFilterKey(string groupName) => $"group:{groupName.Trim()}";

    private void RefreshProxyGroupFilterChoices() => RefreshProxyGroupFilterChoices(ProxyGroupFilter);

    private void RefreshProxyGroupFilterChoices(string? selectedKey)
    {
        var groupCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int ungroupedCount = 0;
        foreach (ProxyProfile proxy in Proxies)
        {
            string group = ProxyAutoGrouper.NormalizeGroupName(proxy.GroupName);
            if (group.Length == 0)
            {
                ungroupedCount++;
            }
            else
            {
                groupCounts[group] = groupCounts.GetValueOrDefault(group) + 1;
            }
        }

        var desired = new List<(string Key, string DisplayName)> { ("All", AppLocalization.T("全部分组", "All Groups")) };
        foreach (string group in groupCounts.Keys.OrderBy(g => g, StringComparer.CurrentCultureIgnoreCase))
        {
            desired.Add((GetNamedGroupFilterKey(group), $"{group} ({groupCounts[group]})"));
        }
        if (ungroupedCount > 0 && groupCounts.Count > 0)
        {
            desired.Add(("Ungrouped", AppLocalization.T($"未分组 ({ungroupedCount})", $"Ungrouped ({ungroupedCount})")));
        }

        var desiredKeys = desired.Select(choice => choice.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        _isSyncingGroupFilter = true;
        try
        {
            for (int i = 0; i < desired.Count; i++)
            {
                (string key, string displayName) = desired[i];
                int current = i;
                while (current < ProxyGroupFilterChoices.Count && ProxyGroupFilterChoices[current].Key != key)
                {
                    current++;
                }
                if (current == ProxyGroupFilterChoices.Count)
                {
                    ProxyGroupFilterChoices.Insert(i, new ProxyGroupFilterItem(key, displayName));
                }
                else
                {
                    if (current != i) ProxyGroupFilterChoices.Move(current, i);
                    ProxyGroupFilterChoices[i].DisplayName = displayName;
                }
            }

            for (int i = ProxyGroupFilterChoices.Count - 1; i >= desired.Count; i--)
            {
                ProxyGroupFilterChoices.RemoveAt(i);
            }

            ProxyGroupCount = groupCounts.Count;
            ProxyGroupFilter = selectedKey is not null && desiredKeys.TryGetValue(selectedKey, out string? keyToKeep)
                ? keyToKeep
                : "All";
        }
        finally
        {
            _isSyncingGroupFilter = false;
        }
    }

    public void RefreshProxyChoices()
    {
        IsRefreshingProxyChoices = true;
        try
        {
            var desired = new List<(Guid Id, string DisplayName, ProxyProfile? Proxy)>(Proxies.Count + StrategyGroups.Count + 1)
            {
                (Guid.Empty, AppLocalization.T("直连 (Direct)", "Direct"), null)
            };
            var desiredIds = new HashSet<Guid> { Guid.Empty };

            ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
            foreach (ProxyStrategyGroup sg in StrategyGroups)
            {
                if (desiredIds.Add(sg.Id))
                {
                    string label = string.IsNullOrWhiteSpace(sg.ActiveProxyName)
                        ? $"⚡ {sg.Name} [{sg.ProtocolDisplay}]"
                        : $"⚡ {sg.Name} ({sg.ActiveProxyName})";
                    desired.Add((sg.Id, label, null));
                }
            }

            foreach (ProxyProfile proxy in Proxies)
            {
                if (desiredIds.Add(proxy.Id))
                {
                    desired.Add((proxy.Id, proxy.Name, proxy));
                }
            }

            SyncProxyChoices(ProxyChoices, desired, desiredIds);
        }
        finally
        {
            IsRefreshingProxyChoices = false;
        }

        RefreshXrayDownloadProxyChoices();
        SyncRoutingRuleProxyNames();
    }

    public void RefreshXrayDownloadProxyChoices()
    {
        bool allowVless = IsXrayCoreAvailable ||
            (_isInitializing && XrayCoreManager.ResolveXrayPath(XrayCorePath) is not null);
        var desired = new List<(Guid Id, string DisplayName, ProxyProfile? Proxy)>(Proxies.Count + 1)
        {
            (Guid.Empty, AppLocalization.T("直连 / 系统默认", "Direct / System Default"), null)
        };
        var desiredIds = new HashSet<Guid> { Guid.Empty };

        foreach (ProxyProfile proxy in Proxies)
        {
            if ((proxy.RequiresXrayCore && !allowVless) || !desiredIds.Add(proxy.Id)) continue;

            string name = string.IsNullOrWhiteSpace(proxy.Name) ? proxy.EndpointDisplay : proxy.Name;
            desired.Add((proxy.Id, $"{name} ({proxy.ProtocolDisplay})", proxy));
        }

        if (!desiredIds.Contains(XrayDownloadProxyId))
        {
            XrayDownloadProxyId = Guid.Empty;
        }
        if (!desiredIds.Contains(RulesDownloadProxyId))
        {
            RulesDownloadProxyId = Guid.Empty;
        }
        if (!desiredIds.Contains(UpdateCheckProxyId))
        {
            UpdateCheckProxyId = Guid.Empty;
        }

        SyncProxyChoices(XrayDownloadProxyChoices, desired, desiredIds);
    }

    private static void SyncProxyChoices(
        ObservableCollection<ProxyChoiceItem> choices,
        List<(Guid Id, string DisplayName, ProxyProfile? Proxy)> desired,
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
            (Guid id, string displayName, ProxyProfile? proxy) = desired[targetIdx];
            int currentIdx = targetIdx;
            while (currentIdx < choices.Count && choices[currentIdx].Id != id)
            {
                currentIdx++;
            }

            if (currentIdx == choices.Count)
            {
                choices.Insert(targetIdx, new ProxyChoiceItem(id, displayName, proxy));
                continue;
            }

            if (currentIdx != targetIdx)
            {
                choices.Move(currentIdx, targetIdx);
            }

            choices[targetIdx].UpdateFrom(displayName, proxy);
        }
    }

    private void OnProxyItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ProxyProfile.GroupName))
        {
            if (_suppressProxyCollectionRefresh) return;
            RefreshProxyGroupFilterChoices();
            ApplyProxyFilterAndSort();
            return;
        }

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
        if (IsProxyBatchRunning && e.PropertyName != nameof(ProxyProfile.IsSelected))
        {
            if (Interlocked.Exchange(ref _batchStatsRefreshQueued, 1) == 0)
            {
                if (dispatcher is not null)
                {
                    try
                    {
                        _ = dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
                        {
                            Interlocked.Exchange(ref _batchStatsRefreshQueued, 0);
                            RefreshProxyStatsAndSelection();
                        });
                    }
                    catch
                    {
                        Interlocked.Exchange(ref _batchStatsRefreshQueued, 0);
                    }
                }
                else
                {
                    Interlocked.Exchange(ref _batchStatsRefreshQueued, 0);
                }
            }
            return;
        }

        if (dispatcher is not null && !dispatcher.CheckAccess())
        {
            _ = dispatcher.BeginInvoke(() => RefreshProxyStatsAndSelection());
            return;
        }

        RefreshProxyStatsAndSelection();
    }

    private void ApplyProxyFilterAndSort()
    {
        using (FilteredProxies.DeferRefresh())
        {
            var groups = FilteredProxies.GroupDescriptions;
            if (groups is not null)
            {
                if (!IsProxiesGroupedView)
                {
                    groups.Clear();
                }
                else if (groups.Count != 1 ||
                         groups[0] is not PropertyGroupDescription { PropertyName: nameof(ProxyProfile.EffectiveGroupName) })
                {
                    groups.Clear();
                    groups.Add(new PropertyGroupDescription(nameof(ProxyProfile.EffectiveGroupName))
                    {
                        StringComparison = StringComparison.OrdinalIgnoreCase
                    });
                }
            }

            if (FilteredProxies is ListCollectionView lcv)
            {
                IComparer? secondarySort = ProxySortMode switch
                {
                    "Latency" => ProxyLatencyComparer.Instance,
                    "Name" => ProxyNameComparer.Instance,
                    _ => null
                };
                lcv.CustomSort = IsProxiesGroupedView
                    ? new ProxyGroupAwareComparer(secondarySort, Proxies)
                    : secondarySort;
            }
        }

        RefreshProxyStatsAndSelection();
    }

    private void UpdateProxyPageSubtitle()
    {
        ProxyPageSubtitle = IsXrayCoreAvailable
            ? AppLocalization.T(
                "管理 SOCKS5 / HTTP / HTTPS / VLESS / Trojan / VMess / SS 上游节点与分组，支持延迟/UDP 检测、出口识别及批量导入导出",
                "Manage SOCKS5 / HTTP / HTTPS / VLESS / Trojan / VMess / SS nodes, groups, latency/UDP checks, exit IP, and subscriptions")
            : AppLocalization.T(
                "管理 SOCKS5 / HTTP / HTTPS 上游节点与分组，支持延迟/UDP 检测、出口识别及批量导入导出",
                "Manage SOCKS5 / HTTP / HTTPS nodes, groups, latency/UDP checks, exit IP, and subscriptions");
    }

    private void RefreshProxyStatsAndSelection()
    {
        var all = Proxies.ToList();
        int total = all.Count;

        var visible = FilteredProxies.Cast<ProxyProfile>().ToList();
        int visibleCount = visible.Count;

        bool activeFilter = !string.IsNullOrWhiteSpace(ProxySearchText) ||
                            !string.Equals(ProxyProtocolFilter, "All", StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(ProxyGroupFilter, "All", StringComparison.OrdinalIgnoreCase);

        FilteredProxyCount = visibleCount;
        HasActiveProxyFilter = activeFilter;
        ProxiesCountDisplayText = AppLocalization.T($"{total} 个节点", $"{total} nodes");
        FilteredProxiesCountDisplayText = AppLocalization.T($"当前筛选显示 {visibleCount} 个", $"Showing {visibleCount} filtered");
        ProxyCountDisplayText = total == 0
            ? string.Empty
            : activeFilter && visibleCount != total
                ? AppLocalization.T($"显示 {visibleCount} / {total} 个", $"{visibleCount} / {total} shown")
                : AppLocalization.T($"共 {total} 个节点", $"{total} nodes");
        ShowProxyFilterEmptyState = total > 0 && visibleCount == 0;
        OnPropertyChanged(nameof(ShowProxiesOverviewStrip));

        int selectedCount = all.Count(p => p.IsSelected);
        SelectedProxyCount = selectedCount;
        HasSelectedProxies = selectedCount > 0;

        ExportProxyButtonText = selectedCount > 0
            ? AppLocalization.T($"导出 ({selectedCount})", $"Export ({selectedCount})")
            : activeFilter && visibleCount != total
                ? AppLocalization.T($"导出筛选 ({visibleCount})", $"Export ({visibleCount})")
                : AppLocalization.T("导出", "Export");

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
        ExitDetectedProxiesDisplayText = AppLocalization.T($"{exitDetected} 个已识别", $"{exitDetected} detected");
        UdpAvailableProxyCount = udpAvailable;
        UdpTestedProxyCount = udpTested;
        ProxyUdpSummaryText = udpTested > 0
            ? AppLocalization.T($"UDP/XUDP 检测: {udpAvailable} / {udpTested} 可用", $"UDP/XUDP: {udpAvailable} / {udpTested} ok")
            : AppLocalization.T("点击卡片出口徽章可快速复制 IP", "Click exit badge to copy IP");

        if (total == 0)
        {
            ProxyLatencySummaryText = AppLocalization.T("暂无节点", "No nodes");
            ProxyProtocolBreakdownText = AppLocalization.T("暂无节点", "No nodes");
        }
        else
        {
            if (tested == 0)
            {
                ProxyLatencySummaryText = AppLocalization.T("尚未测速", "Untested");
            }
            else if (available == 0)
            {
                ProxyLatencySummaryText = AppLocalization.T($"0 / {total} 可用", $"0 / {total} ok");
            }
            else
            {
                int minMs = all.Where(p => p.LastLatencyMs.HasValue).Min(p => p.LastLatencyMs!.Value);
                ProxyLatencySummaryText = AppLocalization.T(
                    $"{available} / {total} 可用 · 最快 {minMs} ms",
                    $"{available} / {total} ok · best {minMs} ms");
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
            AppendProtoCount(ProxyProtocol.Trojan, "TROJAN");
            AppendProtoCount(ProxyProtocol.Vmess, "VMESS");
            AppendProtoCount(ProxyProtocol.Shadowsocks, "SS");
            ProxyProtocolBreakdownText = protoCounts.Count > 0 ? string.Join(" · ", protoCounts) : AppLocalization.T("暂无节点", "No nodes");
        }
    }

    private sealed class ProxyGroupAwareComparer : IComparer
    {
        private readonly IComparer? _secondarySort;
        private readonly Dictionary<ProxyProfile, int> _originalOrder = new();

        public ProxyGroupAwareComparer(IComparer? secondarySort, IEnumerable<ProxyProfile> proxies)
        {
            _secondarySort = secondarySort;
            int index = 0;
            foreach (ProxyProfile proxy in proxies)
            {
                _originalOrder.TryAdd(proxy, index++);
            }
        }

        public int Compare(object? x, object? y)
        {
            if (x is not ProxyProfile a || y is not ProxyProfile b) return 0;
            if (a.HasGroupName != b.HasGroupName) return a.HasGroupName ? -1 : 1;

            int groupOrder = StringComparer.CurrentCultureIgnoreCase.Compare(a.EffectiveGroupName, b.EffectiveGroupName);
            if (groupOrder != 0) return groupOrder;

            return _secondarySort?.Compare(a, b) ??
                _originalOrder.GetValueOrDefault(a, int.MaxValue)
                    .CompareTo(_originalOrder.GetValueOrDefault(b, int.MaxValue));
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
        RefreshProxyViewAfterCollectionChange();
        SyncSharedProxyRoutingIfRunning();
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
                    Id = candidate.Id != Guid.Empty ? candidate.Id : Guid.NewGuid(),
                    Protocol = candidate.Protocol,
                    GroupName = ProxyAutoGrouper.NormalizeGroupName(candidate.GroupName),
                    Host = candidate.Host.Trim(),
                    Port = candidate.Port,
                    Username = candidate.RequiresXrayCore ? string.Empty : candidate.Username.Trim(),
                    Password = candidate.RequiresXrayCore ? string.Empty : candidate.Password,
                    Vless = candidate.Protocol == ProxyProtocol.Vless ? candidate.Vless?.Clone() : null,
                    Trojan = candidate.Protocol == ProxyProtocol.Trojan ? candidate.Trojan?.Clone() : null,
                    Vmess = candidate.Protocol == ProxyProtocol.Vmess ? candidate.Vmess?.Clone() : null,
                    Shadowsocks = candidate.Protocol == ProxyProtocol.Shadowsocks ? candidate.Shadowsocks?.Clone() : null,
                    UpstreamProxyId = candidate.UpstreamProxyId,
                    FailoverProxyId = candidate.FailoverProxyId,
                    FailoverTimeoutSeconds = candidate.FailoverTimeoutSeconds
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
            RefreshProxyViewAfterCollectionChange();
            SaveConfiguration();
        }

        StatusMessage = skipped > 0
            ? AppLocalization.T($"已批量导入 {added} 个代理节点（跳过 {skipped} 个重复节点）", $"Imported {added} proxy node(s) ({skipped} duplicate(s) skipped)")
            : AppLocalization.T($"已批量导入 {added} 个代理节点", $"Imported {added} proxy node(s)");
        return (added, skipped);
    }

    [RelayCommand]
    private void ExportProxiesToClipboard()
    {
        if (Proxies.Count == 0)
        {
            StatusMessage = AppLocalization.T("暂无可导出的代理节点", "No proxy nodes available to export");
            return;
        }

        string uriText = ProxyBatchParser.ExportToUriLines(Proxies);
        if (ClipboardHelper.TrySetText(uriText, out string? error))
        {
            StatusMessage = AppLocalization.T($"已导出 {Proxies.Count} 个代理节点 URI 到剪贴板", $"Exported {Proxies.Count} proxy URI(s) to clipboard");
        }
        else
        {
            StatusMessage = AppLocalization.T($"导出代理节点失败: {error}", $"Failed to export proxies: {error}");
        }
    }

    [RelayCommand]
    public void CopyProxyExitIp(ProxyProfile? proxy)
    {
        if (proxy is null || string.IsNullOrWhiteSpace(proxy.ExitIp)) return;
        string ip = proxy.ExitIp.Trim();
        if (ClipboardHelper.TrySetText(ip, out string? error))
        {
            StatusMessage = AppLocalization.T($"已复制出口 IP: {ip}", $"Copied exit IP: {ip}");
            TriggerExitIpCopiedFeedback(proxy);
        }
        else
        {
            string msg = AppLocalization.T($"复制出口 IP 失败: {error}", $"Failed to copy exit IP: {error}");
            StatusMessage = msg;
            System.Windows.MessageBox.Show(
                AppLocalization.T($"未能写入系统剪贴板（{error}）。\n\n出口 IP：{ip}", $"Could not write to clipboard ({error}).\n\nExit IP: {ip}"),
                AppLocalization.T("复制出口 IP", "Copy Exit IP"),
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
        try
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
        catch
        {
        }
    }

    private IReadOnlyList<ProxyProfile>? ResolveUpstreamHopsSnapshot(
        ProxyProfile proxy,
        IReadOnlyDictionary<Guid, ProxyProfile>? lookupOverride = null)
    {
        IReadOnlyDictionary<Guid, ProxyProfile> lookup = lookupOverride ?? ProxyChainResolver.BuildLookup(Proxies);
        IReadOnlyList<ProxyProfile> chain = ProxyChainResolver.ResolveUpstreamChain(proxy, lookup, out _);
        return chain.Count > 1
            ? chain.Take(chain.Count - 1).Select(p => p.Clone()).ToList()
            : null;
    }

    [RelayCommand]
    private async Task DetectProxyExitIpAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsDetectingExitIp) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        IReadOnlyList<ProxyProfile>? upstreamHops = ResolveUpstreamHopsSnapshot(proxy);
        ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(
            proxy,
            BypassGlobalTun,
            preferredNic,
            xrayCorePath: XrayCorePath,
            upstreamHops: upstreamHops);
        if (info is not null)
        {
            SaveConfiguration();
            if (HasActiveProxyFilter)
            {
                FilteredProxies.Refresh();
            }
            RefreshProxyStatsAndSelection();
            StatusMessage = AppLocalization.T($"{proxy.Name} 落地出口: {proxy.ExitBadgeText}", $"{proxy.Name} exit: {proxy.ExitBadgeText}");
        }
        else
        {
            StatusMessage = AppLocalization.T($"{proxy.Name} 出口检测失败: {proxy.ExitDetectError}", $"{proxy.Name} exit check failed: {proxy.ExitDetectError}");
        }
    }

    [RelayCommand]
    private Task DetectAllProxiesExitIpAsync() =>
        DetectProxyExitIpBatchAsync(Proxies.ToList(), AppLocalization.T("全部", "all"));

    [RelayCommand]
    private Task DetectSelectedProxiesExitIpAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : DetectProxyExitIpBatchAsync(selected, AppLocalization.T("选中", "selected"));
    }

    private async Task DetectProxyExitIpBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        using var gate = new SemaphoreSlim(4, 4);
        int succeeded = 0;
        int completed = 0;
        bool canceled = false;
        var (batchCts, batchGen) = BeginProxyBatch("正在检测出口", "Checking exits", list.Count);
        CancellationToken ct = batchCts.Token;

        XraySidecarSession? batchSidecar = null;
        IReadOnlyDictionary<Guid, ProxyProfile> chainLookup = ProxyChainResolver.BuildLookup(Proxies);
        var upstreamByProxyId = new Dictionary<Guid, IReadOnlyList<ProxyProfile>>();
        foreach (ProxyProfile item in list)
        {
            IReadOnlyList<ProxyProfile>? hops = ResolveUpstreamHopsSnapshot(item, chainLookup);
            if (hops is { Count: > 0 })
            {
                upstreamByProxyId[item.Id] = hops;
            }
        }
        try
        {
            var vlessProxies = list.Where(p =>
                !p.IsDetectingExitIp &&
                ProxyChainResolver.RequiresXrayCore(p, upstreamByProxyId.GetValueOrDefault(p.Id)) &&
                (!p.RequiresXrayCore || p.ValidateXraySettings(out _)) &&
                (upstreamByProxyId.GetValueOrDefault(p.Id)?.All(h => !h.RequiresXrayCore || h.ValidateXraySettings(out _)) ?? true)).ToList();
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
                        ct,
                        enableUdp: false,
                        upstreamChainsByProxyId: upstreamByProxyId.Count > 0 ? upstreamByProxyId : null);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    canceled = true;
                }
                catch
                {
                    batchSidecar = null;
                }
            }

            if (!canceled)
            {
                var tasks = list.Select(async proxy =>
                {
                    if (proxy.IsDetectingExitIp || ct.IsCancellationRequested)
                    {
                        ReportProxyBatchStep(batchGen, "正在检测出口", "Checking exits", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        await gate.WaitAsync(ct);
                    }
                    catch (OperationCanceledException)
                    {
                        ReportProxyBatchStep(batchGen, "正在检测出口", "Checking exits", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        ProxyProfile? transportOverride = batchSidecar?.GetLocalSocksProfile(proxy.Id);
                        ProxyExitIpInfo? info = await ProxyExitIpDetector.DetectAsync(
                            proxy,
                            BypassGlobalTun,
                            preferredNic,
                            ct: ct,
                            xrayCorePath: XrayCorePath,
                            resolvedTransportOverride: transportOverride,
                            upstreamHops: upstreamByProxyId.GetValueOrDefault(proxy.Id));
                        if (info is not null)
                        {
                            Interlocked.Increment(ref succeeded);
                        }
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                    }
                    finally
                    {
                        ReportProxyBatchStep(batchGen, "正在检测出口", "Checking exits", Interlocked.Increment(ref completed), list.Count);
                        gate.Release();
                    }
                });

                await Task.WhenAll(tasks);
            }
            canceled = canceled || ct.IsCancellationRequested;
        }
        finally
        {
            batchSidecar?.Dispose();
            EndProxyBatch(batchCts, batchGen);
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
        StatusMessage = canceled
            ? AppLocalization.T(
                $"已取消{scopeLabel}出口检测（已完成 {succeeded}/{list.Count}）",
                $"Exit check canceled ({scopeLabel}: {succeeded}/{list.Count} detected)")
            : AppLocalization.T(
                $"{scopeLabel}出口检测完成: {succeeded}/{list.Count} 个节点成功识别",
                $"Exit check complete ({scopeLabel}): {succeeded}/{list.Count} detected");
    }

    [RelayCommand]
    private async Task TestProxyUdpAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsTestingUdp) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        IReadOnlyList<ProxyProfile>? upstreamHops = ResolveUpstreamHopsSnapshot(proxy);
        ProxyUdpTestResult result = await ProxyUdpTester.TestUdpAsync(
            proxy, BypassGlobalTun, preferredNic, xrayCorePath: XrayCorePath, upstreamHops: upstreamHops);

        if (HasActiveProxyFilter)
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();

        StatusMessage = result switch
        {
            { Supported: true } => AppLocalization.T($"{proxy.Name} UDP 检测: {proxy.UdpBadgeText}", $"{proxy.Name} UDP test: {proxy.UdpBadgeText}"),
            { ProtocolUnsupported: true } => AppLocalization.T($"{proxy.Name}: 仅支持 TCP（不支持 UDP）", $"{proxy.Name}: TCP only (UDP unsupported)"),
            _ => AppLocalization.T($"{proxy.Name} UDP 检测失败: {result.ErrorMessage ?? proxy.UdpBadgeText}", $"{proxy.Name} UDP test failed: {result.ErrorMessage ?? proxy.UdpBadgeText}")
        };
    }

    [RelayCommand]
    private Task TestAllProxiesUdpAsync() => TestProxyUdpBatchAsync(Proxies.ToList(), AppLocalization.T("全部", "all"));

    [RelayCommand]
    private Task TestSelectedProxiesUdpAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : TestProxyUdpBatchAsync(selected, AppLocalization.T("选中", "selected"));
    }

    private async Task TestProxyUdpBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        using var gate = new SemaphoreSlim(4, 4);
        int succeeded = 0;
        int completed = 0;
        bool canceled = false;
        var (batchCts, batchGen) = BeginProxyBatch("正在检测 UDP", "Testing UDP", list.Count);
        CancellationToken ct = batchCts.Token;

        XraySidecarSession? batchSidecar = null;
        try
        {
            var vlessProxies = list.Where(p => p.RequiresXrayCore && !p.IsTestingUdp && ResolveUpstreamHopsSnapshot(p) is not { Count: > 0 } && p.ValidateXraySettings(out _)).ToList();
            if (vlessProxies.Count > 1 && XrayCoreManager.ResolveXrayPath(XrayCorePath) is string xrayExe)
            {
                try
                {
                    batchSidecar = await XraySidecarSession.StartBatchAsync(
                        xrayExe, vlessProxies, BypassGlobalTun, preferredNic, ct, enableUdp: true);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    canceled = true;
                }
                catch
                {
                    // Let the individual tests retry Xray startup and report node-level failures.
                }
            }

            if (!canceled)
            {
                var tasks = list.Select(async proxy =>
                {
                    if (proxy.IsTestingUdp || ct.IsCancellationRequested)
                    {
                        ReportProxyBatchStep(batchGen, "正在检测 UDP", "Testing UDP", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        await gate.WaitAsync(ct);
                    }
                    catch (OperationCanceledException)
                    {
                        ReportProxyBatchStep(batchGen, "正在检测 UDP", "Testing UDP", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        if (proxy.IsTestingUdp) return;
                        IReadOnlyList<ProxyProfile>? upstreamHops = ResolveUpstreamHopsSnapshot(proxy);
                        ProxyUdpTestResult result = await ProxyUdpTester.TestUdpAsync(
                            proxy, BypassGlobalTun, preferredNic, ct: ct, xrayCorePath: XrayCorePath,
                            resolvedTransportOverride: upstreamHops is { Count: > 0 } ? null : batchSidecar?.GetLocalSocksProfile(proxy.Id),
                            upstreamHops: upstreamHops);
                        if (result.Supported)
                        {
                            Interlocked.Increment(ref succeeded);
                        }
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                    }
                    finally
                    {
                        ReportProxyBatchStep(batchGen, "正在检测 UDP", "Testing UDP", Interlocked.Increment(ref completed), list.Count);
                        gate.Release();
                    }
                });

                await Task.WhenAll(tasks);
            }
            canceled = canceled || ct.IsCancellationRequested;
        }
        finally
        {
            batchSidecar?.Dispose();
            EndProxyBatch(batchCts, batchGen);
        }

        if (HasActiveProxyFilter)
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = canceled
            ? AppLocalization.T(
                $"已取消{scopeLabel} UDP/XUDP 检测（{succeeded}/{list.Count} 支持）",
                $"UDP/XUDP test canceled ({scopeLabel}: {succeeded}/{list.Count} supported)")
            : AppLocalization.T(
                $"{scopeLabel} UDP/XUDP 检测完成: {succeeded}/{list.Count} 个节点支持",
                $"UDP/XUDP test complete ({scopeLabel}): {succeeded}/{list.Count} supported");
    }

    public List<ProxyProfile> GetSelectedProxies() =>
        Proxies.Where(p => p.IsSelected).ToList();

    public List<Guid> GetSelectedProxyIds() =>
        Proxies.Where(p => p.IsSelected).Select(p => p.Id).ToList();

    public IReadOnlyList<string> GetExistingProxyGroupNames() =>
        Proxies.Select(p => ProxyAutoGrouper.NormalizeGroupName(p.GroupName))
            .Where(group => group.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(group => group, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();

    public bool IsProxyGroupCollapsed(string? groupName) =>
        _collapsedProxyGroups.Contains(GetEffectiveGroupName(groupName));

    public void SetProxyGroupCollapsed(string? groupName, bool isCollapsed, bool persist = true)
    {
        string effectiveName = GetEffectiveGroupName(groupName);
        bool changed = isCollapsed
            ? _collapsedProxyGroups.Add(effectiveName)
            : _collapsedProxyGroups.Remove(effectiveName);
        if (!changed) return;

        ProxyGroupExpansionChanged?.Invoke(this, EventArgs.Empty);
        if (persist) SaveConfiguration();
    }

    private static string GetEffectiveGroupName(string? groupName)
    {
        string normalized = ProxyAutoGrouper.NormalizeGroupName(groupName);
        return normalized.Length > 0 ? normalized : ProxyProfile.UngroupedDisplayName;
    }

    [RelayCommand]
    private void ToggleProxyGroupedView() => IsProxiesGroupedView = !IsProxiesGroupedView;

    [RelayCommand]
    private void ExpandAllProxyGroups()
    {
        if (_collapsedProxyGroups.Count == 0) return;

        _collapsedProxyGroups.Clear();
        ProxyGroupExpansionChanged?.Invoke(this, EventArgs.Empty);
        SaveConfiguration();
    }

    [RelayCommand]
    private void CollapseAllProxyGroups()
    {
        _collapsedProxyGroups.UnionWith(Proxies.Select(p => p.EffectiveGroupName));
        ProxyGroupExpansionChanged?.Invoke(this, EventArgs.Empty);
        SaveConfiguration();
    }

    public ProxyAutoGroupResult AutoGroupProxies(
        ProxyAutoGroupStrategy strategy,
        bool onlyUngrouped = false,
        IEnumerable<ProxyProfile>? targetProxies = null)
    {
        ProxyProfile[] targets = (targetProxies ?? Proxies).Distinct().ToArray();
        ProxyAutoGroupResult result;
        _suppressProxyCollectionRefresh = true;
        try
        {
            result = ProxyAutoGrouper.ApplyAutoGrouping(targets, strategy, onlyUngrouped);
            ProxyAutoGroupRule = strategy.ToString();
            if (Proxies.Any(p => p.HasGroupName)) IsProxiesGroupedView = true;
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        RefreshProxyGroupFilterChoices();
        ApplyProxyFilterAndSort();
        SaveConfiguration();
        StatusMessage = AppLocalization.T(
            $"自动分组完成，已更新 {result.UpdatedCount} 个节点，保留 {result.SkippedCustomCount} 个已有分组节点",
            $"Auto-grouping complete: updated {result.UpdatedCount}, kept {result.SkippedCustomCount} already grouped");
        return result;
    }

    public int AssignGroupToProxies(IEnumerable<ProxyProfile> proxies, string? groupName)
    {
        string normalized = ProxyAutoGrouper.NormalizeGroupName(groupName);
        int changed = UpdateProxyGroupNames(proxies, normalized);
        if (changed == 0) return 0;

        FinishProxyGroupChange(
            ProxyGroupFilter,
            AppLocalization.T(
                $"已将 {changed} 个节点移至「{GetEffectiveGroupName(normalized)}」",
                $"Moved {changed} node(s) to \"{GetEffectiveGroupName(normalized)}\""));
        return changed;
    }

    public int RenameProxyGroup(string oldGroupName, string newGroupName)
    {
        string oldName = ProxyAutoGrouper.NormalizeGroupName(oldGroupName);
        string newName = ProxyAutoGrouper.NormalizeGroupName(newGroupName);
        if (oldName.Length == 0 || newName.Length == 0) return 0;

        int changed = UpdateProxyGroupNames(GetProxiesInNamedGroup(oldName), newName);
        if (changed == 0) return 0;

        bool expansionChanged = _collapsedProxyGroups.Remove(oldName);
        if (expansionChanged) _collapsedProxyGroups.Add(newName);

        string filterKey = string.Equals(ProxyGroupFilter, GetNamedGroupFilterKey(oldName), StringComparison.OrdinalIgnoreCase)
            ? GetNamedGroupFilterKey(newName)
            : ProxyGroupFilter;
        FinishProxyGroupChange(
            filterKey,
            AppLocalization.T($"已将分组「{oldName}」重命名为「{newName}」", $"Renamed group \"{oldName}\" to \"{newName}\""),
            expansionChanged);
        return changed;
    }

    public int UngroupProxyGroup(string groupName)
    {
        string normalized = ProxyAutoGrouper.NormalizeGroupName(groupName);
        if (normalized.Length == 0) return 0;

        int changed = UpdateProxyGroupNames(GetProxiesInNamedGroup(normalized), string.Empty);
        if (changed == 0) return 0;

        bool expansionChanged = _collapsedProxyGroups.Remove(normalized);
        FinishProxyGroupChange(
            ProxyGroupFilter,
            AppLocalization.T($"已取消「{normalized}」中 {changed} 个节点的分组", $"Ungrouped {changed} node(s) from \"{normalized}\""),
            expansionChanged);
        return changed;
    }

    public int ClearAllProxyGroups()
    {
        int changed = UpdateProxyGroupNames(Proxies, string.Empty);
        bool expansionChanged = _collapsedProxyGroups.Count > 0;
        if (changed == 0 && !expansionChanged) return 0;

        _collapsedProxyGroups.Clear();
        FinishProxyGroupChange(
            "All",
            AppLocalization.T($"已清除 {changed} 个节点的分组", $"Cleared group from {changed} node(s)"),
            expansionChanged);
        return changed;
    }

    private IEnumerable<ProxyProfile> GetProxiesInNamedGroup(string groupName) =>
        Proxies.Where(p => string.Equals(p.EffectiveGroupName, groupName, StringComparison.OrdinalIgnoreCase));

    private int UpdateProxyGroupNames(IEnumerable<ProxyProfile> proxies, string groupName)
    {
        ProxyProfile[] targets = proxies.Where(p => !string.Equals(p.GroupName, groupName, StringComparison.Ordinal))
            .Distinct()
            .ToArray();
        _suppressProxyCollectionRefresh = true;
        try
        {
            foreach (ProxyProfile proxy in targets) proxy.GroupName = groupName;
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }
        return targets.Length;
    }

    private void FinishProxyGroupChange(string filterKey, string status, bool expansionChanged = false)
    {
        RefreshProxyGroupFilterChoices(filterKey);
        ApplyProxyFilterAndSort();
        if (expansionChanged) ProxyGroupExpansionChanged?.Invoke(this, EventArgs.Empty);
        SaveConfiguration();
        StatusMessage = status;
    }

    private List<ProxyProfile> GetVisibleProxiesInGroup(string? groupName)
    {
        string effectiveName = GetEffectiveGroupName(groupName);
        return FilteredProxies.Cast<ProxyProfile>()
            .Where(p => string.Equals(p.EffectiveGroupName, effectiveName, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    public void ToggleGroupSelection(string groupName)
    {
        var visible = GetVisibleProxiesInGroup(groupName);
        bool select = visible.Any(p => !p.IsSelected);
        _isSyncingSelectionState = true;
        try
        {
            foreach (ProxyProfile proxy in visible) proxy.IsSelected = select;
        }
        finally
        {
            _isSyncingSelectionState = false;
        }
        RefreshProxyStatsAndSelection();
    }

    [RelayCommand]
    private Task TestGroupProxiesAsync(string? groupName) =>
        TestProxyBatchAsync(
            GetVisibleProxiesInGroup(groupName),
            AppLocalization.T($"「{GetEffectiveGroupName(groupName)}」分组", $"group \"{GetEffectiveGroupName(groupName)}\""));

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
        ProxyGroupFilter = "All";
        ProxySortMode = "Default";
    }

    [RelayCommand]
    private void CopySingleProxyUri(ProxyProfile? proxy)
    {
        if (proxy is null) return;
        string uri = ProxyBatchParser.ExportSingleUri(proxy);
        if (ClipboardHelper.TrySetText(uri, out string? error))
        {
            StatusMessage = AppLocalization.T($"已复制节点链接: {proxy.Name}", $"Copied node URI: {proxy.Name}");
        }
        else
        {
            StatusMessage = AppLocalization.T($"复制节点链接失败: {error}", $"Failed to copy node URI: {error}");
            System.Windows.MessageBox.Show(
                AppLocalization.T($"未能写入系统剪贴板（{error}）。", $"Could not write to clipboard ({error})."),
                AppLocalization.T("复制节点链接", "Copy Node URI"),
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
            if (SharedProxyNodeId != Guid.Empty && removedIds.Contains(SharedProxyNodeId))
            {
                SharedProxyNodeId = Guid.Empty;
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        RefreshProxyChoices();
        RefreshProxyViewAfterCollectionChange();
        SyncSharedProxyRoutingIfRunning();
        SaveConfiguration();
        StatusMessage = AppLocalization.T($"已删除 {selected.Count} 个选中代理节点", $"Deleted {selected.Count} selected proxy node(s)");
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
            if (SharedProxyNodeId == proxy.Id)
            {
                SharedProxyNodeId = Guid.Empty;
            }
            foreach (RoutingRule rule in RoutingRules)
            {
                if (rule.TargetProxyId == proxy.Id)
                {
                    rule.TargetProxyId = null;
                    rule.TargetProxyName = string.Empty;
                }
            }
            foreach (ProxyStrategyGroup sg in StrategyGroups)
            {
                if (sg.SelectedProxyId == proxy.Id)
                {
                    sg.SelectedProxyId = null;
                }
            }
            ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        RefreshProxyChoices();
        RefreshProxyViewAfterCollectionChange();
        SyncSharedProxyRoutingIfRunning();
        SaveConfiguration();
        StatusMessage = $"Removed proxy: {proxy.Name}";
    }

    [RelayCommand]
    private async Task TestProxyAsync(ProxyProfile? proxy)
    {
        if (proxy is null || proxy.IsTesting) return;
        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        IReadOnlyList<ProxyProfile>? upstreamHops = ResolveUpstreamHopsSnapshot(proxy);
        await ProxyTester.TestProxyAsync(
            proxy,
            TestProbeHost,
            TestProbePort,
            default,
            BypassGlobalTun,
            preferredNic,
            XrayCorePath,
            upstreamHops: upstreamHops);
        if (string.Equals(ProxySortMode, "Latency", StringComparison.Ordinal))
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = $"Tested {proxy.Name}: {proxy.LatencyDisplay}";
    }

    [RelayCommand]
    private Task TestAllProxiesAsync() =>
        TestProxyBatchAsync(Proxies.ToList(), AppLocalization.T("全部", "all"));

    [RelayCommand]
    private Task TestSelectedProxiesAsync()
    {
        var selected = GetSelectedProxies();
        return selected.Count == 0
            ? Task.CompletedTask
            : TestProxyBatchAsync(selected, AppLocalization.T("选中", "selected"));
    }

    private async Task TestProxyBatchAsync(IReadOnlyList<ProxyProfile> list, string scopeLabel)
    {
        if (list.Count == 0) return;

        string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
            ? null
            : PreferredOutboundInterface;
        using var gate = new SemaphoreSlim(16, 16);
        using var singleXrayGate = new SemaphoreSlim(4, 4);
        int completed = 0;
        bool canceled = false;
        var (batchCts, batchGen) = BeginProxyBatch("正在测速", "Testing latency", list.Count);
        CancellationToken ct = batchCts.Token;

        XraySidecarSession? batchSidecar = null;
        IReadOnlyDictionary<Guid, ProxyProfile> chainLookup = ProxyChainResolver.BuildLookup(Proxies);
        var upstreamByProxyId = new Dictionary<Guid, IReadOnlyList<ProxyProfile>>();
        foreach (ProxyProfile item in list)
        {
            IReadOnlyList<ProxyProfile>? hops = ResolveUpstreamHopsSnapshot(item, chainLookup);
            if (hops is { Count: > 0 })
            {
                upstreamByProxyId[item.Id] = hops;
            }
        }
        try
        {
            var vlessProxies = list.Where(p =>
                !p.IsTesting &&
                ProxyChainResolver.RequiresXrayCore(p, upstreamByProxyId.GetValueOrDefault(p.Id)) &&
                (!p.RequiresXrayCore || p.ValidateXraySettings(out _)) &&
                (upstreamByProxyId.GetValueOrDefault(p.Id)?.All(h => !h.RequiresXrayCore || h.ValidateXraySettings(out _)) ?? true)).ToList();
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
                        ct,
                        enableUdp: false,
                        upstreamChainsByProxyId: upstreamByProxyId.Count > 0 ? upstreamByProxyId : null);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    canceled = true;
                }
                catch
                {
                    batchSidecar = null;
                }
            }

            if (!canceled)
            {
                var tasks = list.Select(async p =>
                {
                    if (p.IsTesting || ct.IsCancellationRequested)
                    {
                        ReportProxyBatchStep(batchGen, "正在测速", "Testing latency", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        await gate.WaitAsync(ct);
                    }
                    catch (OperationCanceledException)
                    {
                        ReportProxyBatchStep(batchGen, "正在测速", "Testing latency", Interlocked.Increment(ref completed), list.Count);
                        return;
                    }
                    try
                    {
                        if (!p.IsTesting && !ct.IsCancellationRequested)
                        {
                            ProxyProfile? transportOverride = batchSidecar?.GetLocalSocksProfile(p.Id);
                            IReadOnlyList<ProxyProfile>? hops = upstreamByProxyId.GetValueOrDefault(p.Id);
                            bool needsFallbackXrayGate = ProxyChainResolver.RequiresXrayCore(p, hops) && transportOverride is null;
                            if (needsFallbackXrayGate)
                            {
                                await singleXrayGate.WaitAsync(ct);
                            }
                            try
                            {
                                await ProxyTester.TestProxyAsync(
                                    p,
                                    TestProbeHost,
                                    TestProbePort,
                                    ct,
                                    BypassGlobalTun,
                                    preferredNic,
                                    XrayCorePath,
                                    transportOverride,
                                    hops);
                            }
                            finally
                            {
                                if (needsFallbackXrayGate)
                                {
                                    singleXrayGate.Release();
                                }
                            }
                        }
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                    }
                    finally
                    {
                        ReportProxyBatchStep(batchGen, "正在测速", "Testing latency", Interlocked.Increment(ref completed), list.Count);
                        gate.Release();
                    }
                });
                await Task.WhenAll(tasks);
            }
            canceled = canceled || ct.IsCancellationRequested;
        }
        finally
        {
            batchSidecar?.Dispose();
            EndProxyBatch(batchCts, batchGen);
        }

        if (string.Equals(ProxySortMode, "Latency", StringComparison.Ordinal))
        {
            FilteredProxies.Refresh();
        }
        RefreshProxyStatsAndSelection();
        StatusMessage = canceled
            ? AppLocalization.T(
                $"已取消{scopeLabel}测速",
                $"Latency test canceled ({scopeLabel})")
            : AppLocalization.T(
                $"已完成{scopeLabel} {list.Count} 个代理节点测速",
                $"Latency test complete ({scopeLabel}): {list.Count} node(s)");
    }

    private int CleanupRemovedProxyReferences()
    {
        var validIds = Proxies.Select(p => p.Id).ToHashSet();
        var validGroupIds = StrategyGroups.Select(g => g.Id).ToHashSet();
        int clearedAppBindings = 0;

        foreach (AppProfile app in Apps)
        {
            if (app.ProxyProfileId is Guid pid && !validIds.Contains(pid) && !validGroupIds.Contains(pid))
            {
                app.ProxyProfileId = null;
                clearedAppBindings++;
            }

            foreach (BrowserAccountProfile account in app.BrowserAccounts)
            {
                if (account.ProxyProfileId is Guid apid && !validIds.Contains(apid) && !validGroupIds.Contains(apid))
                {
                    account.ProxyProfileId = null;
                    clearedAppBindings++;
                }
            }
        }

        foreach (ProxyProfile p in Proxies)
        {
            if (p.UpstreamProxyId is Guid uid && !validIds.Contains(uid))
            {
                p.UpstreamProxyId = null;
            }
            if (p.FailoverProxyId is Guid fid && !validIds.Contains(fid))
            {
                p.FailoverProxyId = null;
            }
        }

        foreach (ProxySubscription sub in Subscriptions)
        {
            if (sub.FetchProxyId is Guid sid && !validIds.Contains(sid))
            {
                sub.FetchProxyId = null;
            }
        }

        if (SharedProxyNodeId != Guid.Empty && !validIds.Contains(SharedProxyNodeId) && !validGroupIds.Contains(SharedProxyNodeId))
        {
            SharedProxyNodeId = Guid.Empty;
        }

        foreach (RoutingRule rule in RoutingRules)
        {
            if (rule.TargetProxyId is Guid tid && !validIds.Contains(tid) && !validGroupIds.Contains(tid))
            {
                rule.TargetProxyId = null;
                rule.TargetProxyName = string.Empty;
            }
        }

        foreach (ProxyStrategyGroup sg in StrategyGroups)
        {
            if (sg.SelectedProxyId is Guid selId && !validIds.Contains(selId))
            {
                sg.SelectedProxyId = null;
            }
        }
        ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);

        return clearedAppBindings;
    }

    public SubscriptionMergeStats ApplySubscriptionNodes(
        ProxySubscription subscription,
        SubscriptionFetchResult fetchResult) =>
        ApplySubscriptionNodes(subscription, fetchResult, out _);

    internal SubscriptionMergeStats ApplySubscriptionNodes(
        ProxySubscription subscription,
        SubscriptionFetchResult fetchResult,
        out int clearedBindings)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentNullException.ThrowIfNull(fetchResult);

        if (!Subscriptions.Contains(subscription))
        {
            Subscriptions.Add(subscription);
        }

        SubscriptionMergeStats stats;
        _suppressProxyCollectionRefresh = true;
        try
        {
            stats = ProxySubscriptionService.MergeIntoProxyList(Proxies, subscription, fetchResult);
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        clearedBindings = CleanupRemovedProxyReferences();
        RefreshProxyChoices();
        foreach (AppProfile app in Apps)
        {
            SyncAppBoundProxyName(app);
        }
        RefreshProxyViewAfterCollectionChange();
        SyncSharedProxyRoutingIfRunning();
        SaveConfiguration();
        return stats;
    }

    public async Task<(bool Ok, string Summary)> AddOrUpdateAndFetchSubscriptionAsync(
        ProxySubscription subscription,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(subscription);

        if (!Subscriptions.Contains(subscription))
        {
            Subscriptions.Add(subscription);
        }

        subscription.IsUpdating = true;
        subscription.LastError = string.Empty;
        try
        {
            ProxyProfile? fetchProxy = subscription.FetchProxyId.HasValue
                ? Proxies.FirstOrDefault(p => p.Id == subscription.FetchProxyId.Value)
                : null;
            string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;

            SubscriptionFetchResult result = await ProxySubscriptionService.FetchAsync(
                subscription.Url,
                allowXrayProtocols: IsXrayCoreAvailable,
                fetchProxy: fetchProxy,
                bypassGlobalTun: BypassGlobalTun,
                preferredOutboundInterface: preferredNic,
                xrayCorePath: XrayCorePath,
                ct: ct);

            SubscriptionMergeStats stats = ApplySubscriptionNodes(subscription, result, out int clearedBindings);

            string summary = AppLocalization.T(
                $"订阅「{subscription.Name}」更新成功：新增 {stats.Added}，更新 {stats.Updated}，移除 {stats.Removed}",
                $"Subscription \"{subscription.Name}\" updated: +{stats.Added} added, ~{stats.Updated} updated, -{stats.Removed} removed");
            if (clearedBindings > 0)
            {
                summary += AppLocalization.T(
                    $"；{clearedBindings} 个应用/账户绑定的已下线节点已重置为直连",
                    $"; {clearedBindings} app/account binding(s) to removed nodes reset to Direct");
            }
            string unsupportedSummary = ProxySubscriptionService.FormatUnsupportedSummary(result.UnsupportedProtocols);
            if (!string.IsNullOrEmpty(unsupportedSummary))
            {
                summary += AppLocalization.T(
                    $"；已跳过暂不支持协议: {unsupportedSummary}",
                    $"; skipped unsupported: {unsupportedSummary}");
            }

            int xraySkipped = result.Errors.Count - result.UnsupportedProtocols.Values.Sum();
            if (xraySkipped > 0 && !IsXrayCoreAvailable)
            {
                summary += AppLocalization.T(
                    $"；另有 {xraySkipped} 个节点需配置 Xray-core",
                    $"; {xraySkipped} node(s) require Xray-core");
            }

            StatusMessage = summary;
            return (true, summary);
        }
        catch (Exception ex)
        {
            subscription.LastError = ex.Message;
            SaveConfiguration();
            string errMsg = AppLocalization.T($"订阅「{subscription.Name}」更新失败: {ex.Message}", $"Subscription \"{subscription.Name}\" update failed: {ex.Message}");
            StatusMessage = errMsg;
            return (false, errMsg);
        }
        finally
        {
            subscription.IsUpdating = false;
        }
    }

    public async Task<string> RefreshAllSubscriptionsAsync(CancellationToken ct = default)
    {
        if (Subscriptions.Count == 0)
        {
            return AppLocalization.T("暂无已保存的订阅", "No saved subscriptions");
        }

        int ok = 0;
        int fail = 0;
        foreach (ProxySubscription sub in Subscriptions.ToList())
        {
            if (ct.IsCancellationRequested) break;
            var (success, _) = await AddOrUpdateAndFetchSubscriptionAsync(sub, ct);
            if (success) ok++; else fail++;
        }

        string msg = fail == 0
            ? AppLocalization.T($"已更新全部 {ok} 个订阅", $"Updated all {ok} subscription(s)")
            : AppLocalization.T($"订阅更新完成：成功 {ok} 个，失败 {fail} 个", $"Subscriptions updated: {ok} succeeded, {fail} failed");
        StatusMessage = msg;
        return msg;
    }

    public void DeleteSubscription(ProxySubscription subscription, bool removeNodes)
    {
        ArgumentNullException.ThrowIfNull(subscription);

        Subscriptions.Remove(subscription);
        _suppressProxyCollectionRefresh = true;
        try
        {
            for (int i = Proxies.Count - 1; i >= 0; i--)
            {
                ProxyProfile p = Proxies[i];
                if (p.SubscriptionId != subscription.Id) continue;
                if (removeNodes)
                {
                    Proxies.RemoveAt(i);
                }
                else
                {
                    p.SubscriptionId = null;
                }
            }
        }
        finally
        {
            _suppressProxyCollectionRefresh = false;
        }

        if (removeNodes)
        {
            CleanupRemovedProxyReferences();
        }
        RefreshProxyChoices();
        foreach (AppProfile app in Apps)
        {
            SyncAppBoundProxyName(app);
        }
        RefreshProxyViewAfterCollectionChange();
        SyncSharedProxyRoutingIfRunning();
        SaveConfiguration();
        StatusMessage = removeNodes
            ? AppLocalization.T($"已删除订阅「{subscription.Name}」及其关联节点", $"Deleted subscription \"{subscription.Name}\" and its nodes")
            : AppLocalization.T($"已删除订阅「{subscription.Name}」（已保留节点）", $"Deleted subscription \"{subscription.Name}\" (nodes kept)");
    }

    public void AddOrUpdateStrategyGroup(ProxyStrategyGroup edited)
    {
        ArgumentNullException.ThrowIfNull(edited);
        ProxyStrategyGroup? existing = StrategyGroups.FirstOrDefault(g => g.Id == edited.Id);
        if (existing is not null)
        {
            int idx = StrategyGroups.IndexOf(existing);
            StrategyGroups[idx] = edited;
        }
        else
        {
            StrategyGroups.Add(edited);
        }

        ProxyStrategyGroupService.SyncGroupActiveNames(StrategyGroups, Proxies);
        RefreshProxyChoices();
        foreach (AppProfile app in Apps) SyncAppBoundProxyName(app);
        SaveConfiguration();
        SyncSharedProxyRoutingIfRunning();
        StatusMessage = AppLocalization.T($"已保存策略组: {edited.Name}", $"Saved strategy group: {edited.Name}");
    }

    public void DeleteStrategyGroup(ProxyStrategyGroup group)
    {
        ArgumentNullException.ThrowIfNull(group);
        if (!StrategyGroups.Remove(group)) return;

        CleanupRemovedProxyReferences();
        foreach (AppProfile app in Apps) SyncAppBoundProxyName(app);
        RefreshProxyChoices();
        SaveConfiguration();
        SyncSharedProxyRoutingIfRunning();
        StatusMessage = AppLocalization.T($"已删除策略组: {group.Name}", $"Deleted strategy group: {group.Name}");
    }

    public async Task<StrategyProbeResult> ProbeStrategyGroupAsync(
        ProxyStrategyGroup group,
        CancellationToken ct = default,
        Func<ProxyProfile, CancellationToken, Task<int?>>? customProbeAsync = null)
    {
        ArgumentNullException.ThrowIfNull(group);
        group.IsProbing = true;
        try
        {
            string? preferredNic = string.IsNullOrWhiteSpace(PreferredOutboundInterface)
                ? null
                : PreferredOutboundInterface;
            StrategyProbeResult result = await ProxyStrategyGroupService.ProbeAndSelectAsync(
                group,
                Proxies.ToList(),
                TestProbeHost,
                TestProbePort,
                BypassGlobalTun,
                preferredNic,
                XrayCorePath,
                ct,
                customProbeAsync);

            RefreshProxyChoices();
            foreach (AppProfile app in Apps) SyncAppBoundProxyName(app);
            SaveConfiguration();
            if (result.Changed)
            {
                SyncSharedProxyRoutingIfRunning();
            }
            StatusMessage = AppLocalization.T(
                $"策略组「{group.Name}」: {result.Summary}",
                $"Strategy group \"{group.Name}\": {result.Summary}");
            return result;
        }
        finally
        {
            group.IsProbing = false;
        }
    }

    public async Task<string> ProbeAllStrategyGroupsAsync(CancellationToken ct = default)
    {
        if (StrategyGroups.Count == 0)
        {
            return AppLocalization.T("暂无策略组", "No strategy groups");
        }

        int probed = 0;
        foreach (ProxyStrategyGroup group in StrategyGroups.ToList())
        {
            if (ct.IsCancellationRequested) break;
            if (group.IsProbing) continue;
            await ProbeStrategyGroupAsync(group, ct);
            probed++;
        }
        string msg = AppLocalization.T($"已完成 {probed} 个策略组优选", $"Probed {probed} strategy group(s)");
        StatusMessage = msg;
        return msg;
    }

    private void StartBackgroundScheduler()
    {
        _startupSchedulerTimer?.Stop();
        _startupSchedulerTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(6)
        };
        _startupSchedulerTimer.Tick += async (_, _) =>
        {
            _startupSchedulerTimer?.Stop();
            await RunScheduledAutoUpdatesAsync(isStartup: true);
        };
        _startupSchedulerTimer.Start();

        _schedulerTimer?.Stop();
        _schedulerTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMinutes(5)
        };
        _schedulerTimer.Tick += async (_, _) => await RunScheduledAutoUpdatesAsync(isStartup: false);
        _schedulerTimer.Start();
    }

    internal async Task RunScheduledAutoUpdatesAsync(bool isStartup, CancellationToken ct = default)
    {
        if (Interlocked.CompareExchange(ref _scheduledWorkRunning, 1, 0) != 0)
        {
            return;
        }

        try
        {
            DateTime nowUtc = DateTime.UtcNow;
            var dueSubs = Subscriptions
                .Where(s => !s.IsUpdating && s.IsDueForAutoUpdate(nowUtc, isStartup))
                .ToList();
            foreach (ProxySubscription sub in dueSubs)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    await AddOrUpdateAndFetchSubscriptionAsync(sub, ct);
                }
                catch
                {
                }
            }

            nowUtc = DateTime.UtcNow;
            var dueGroups = StrategyGroups
                .Where(g => !g.IsProbing && g.IsDueForProbe(nowUtc))
                .ToList();
            foreach (ProxyStrategyGroup group in dueGroups)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    await ProbeStrategyGroupAsync(group, ct);
                }
                catch
                {
                }
            }
        }
        finally
        {
            Interlocked.Exchange(ref _scheduledWorkRunning, 0);
        }
    }
}
