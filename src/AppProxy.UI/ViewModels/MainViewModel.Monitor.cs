using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppProxy.UI.ViewModels;

public sealed partial class ActiveBridgeItem : ObservableObject
{
    public uint BridgePid { get; init; }

    [ObservableProperty]
    private uint _targetPid;

    [ObservableProperty]
    private string _appName = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAccountName))]
    private string? _accountName;

    public bool HasAccountName => !string.IsNullOrWhiteSpace(AccountName);

    [ObservableProperty]
    private string _endpointDisplay = string.Empty;

    [ObservableProperty]
    private int _activeConnections;

    [ObservableProperty]
    private Guid? _currentProxyId;

    [ObservableProperty]
    private string _currentProxyName = "Direct";

    [ObservableProperty]
    private Guid _selectedProxyId;

    [ObservableProperty]
    private bool _isSwitching;

    public bool IsSyncingSelection { get; set; }

    public string BridgeMetaDisplay =>
        AppLocalization.T(
            $"Bridge #{BridgePid} · 目标 PID {TargetPid} · {EndpointDisplay}",
            $"Bridge #{BridgePid} · PID {TargetPid} · {EndpointDisplay}");

    public string ActiveConnsDisplay =>
        AppLocalization.T($"{ActiveConnections} 连接", $"{ActiveConnections} conns");

    public void UpdateFrom(BridgeStatusDto dto)
    {
        uint prevTargetPid = TargetPid;
        string prevEndpoint = EndpointDisplay;
        int prevActive = ActiveConnections;

        TargetPid = dto.TargetPid;
        AppName = dto.AppName;
        AccountName = dto.AccountName;
        EndpointDisplay = dto.PortV6 != 0
            ? $"127.0.0.1:{dto.PortV4} | [::1]:{dto.PortV6}"
            : $"127.0.0.1:{dto.PortV4}";
        ActiveConnections = dto.ActiveConnections;
        CurrentProxyId = dto.CurrentProxyId;
        CurrentProxyName = string.IsNullOrWhiteSpace(dto.CurrentProxyName) ? "Direct" : dto.CurrentProxyName;

        if (!IsSwitching)
        {
            IsSyncingSelection = true;
            try
            {
                SelectedProxyId = dto.CurrentProxyId ?? Guid.Empty;
            }
            finally
            {
                IsSyncingSelection = false;
            }
        }

        if (TargetPid != prevTargetPid || !string.Equals(EndpointDisplay, prevEndpoint, StringComparison.Ordinal))
        {
            OnPropertyChanged(nameof(BridgeMetaDisplay));
        }
        if (ActiveConnections != prevActive)
        {
            OnPropertyChanged(nameof(ActiveConnsDisplay));
        }
    }
}

public partial class MainViewModel
{
    public ObservableCollection<ActiveBridgeItem> ActiveBridgeItems { get; } = new();
    private readonly record struct ConnectionQueueItem(BridgeConnectionDto? Upsert, uint DisconnectBridgePid)
    {
        public bool IsDisconnect => Upsert is null;
        public static ConnectionQueueItem ForUpsert(BridgeConnectionDto dto) => new(dto, 0);
        public static ConnectionQueueItem ForDisconnect(uint bridgePid) => new(null, bridgePid);
    }

    private readonly ConcurrentQueue<ConnectionQueueItem> _pendingConnectionOps = new();
    private readonly ConcurrentQueue<ProcessEventRecord> _pendingEvents = new();
    // _connectionIndex and Connections must only be mutated on the UI thread via ProcessPendingConnectionOpsBatch / ClearConnections.
    private readonly Dictionary<(uint BridgePid, long Id), ConnectionRecord> _connectionIndex = new();
    private int _bridgeSummaryDirty;

    [ObservableProperty]
    private int _selectedMonitorTabIndex;

    [ObservableProperty]
    private string _connectionSearchText = string.Empty;

    [ObservableProperty]
    private string _connectionStatusFilter = "All";

    [ObservableProperty]
    private string _eventCategoryFilter = "All";

    [ObservableProperty]
    private bool _hasActiveMonitorFilter;

    [ObservableProperty]
    private bool _isMonitorPaused;

    [ObservableProperty]
    private bool _showConnectionsFilterEmptyState;

    [ObservableProperty]
    private bool _showEventsFilterEmptyState;

    partial void OnIsMonitorPausedChanged(bool value)
    {
        if (!value)
        {
            FlushMonitorQueues();
        }
    }

    [RelayCommand]
    private void ToggleMonitorPaused() => IsMonitorPaused = !IsMonitorPaused;

    [ObservableProperty]
    private string _bridgeStatusText = AppLocalization.T("独立后台桥接就绪 (按需随应用启动)", "Bridge ready (starts on demand per app)");

    [ObservableProperty]
    private int _activeBridgesCount;

    [ObservableProperty]
    private bool _hasActiveBridges;

    [ObservableProperty]
    private int _activeConnectionsCount;

    [ObservableProperty]
    private string _totalBytesUpFormatted = "0 B";

    [ObservableProperty]
    private string _totalBytesDownFormatted = "0 B";

    public string ConnectionsTotalDisplayText =>
        AppLocalization.T($"累计记录 {Connections.Count} 条", $"{Connections.Count} total records");

    private void RefreshMonitorLocalizedTexts() => OnPropertyChanged(nameof(ConnectionsTotalDisplayText));

    partial void OnConnectionSearchTextChanged(string value) => ApplyMonitorFilters();
    partial void OnConnectionStatusFilterChanged(string value) => ApplyMonitorFilters();
    partial void OnEventCategoryFilterChanged(string value) => ApplyMonitorFilters();

    private void RefreshBridgeSummary()
    {
        var bridges = _launcher.ActiveBridges;
        int totalActive = bridges.Sum(b => b.ActiveConnections);
        ActiveBridgesCount = bridges.Count;
        HasActiveBridges = bridges.Count > 0;
        ActiveConnectionsCount = totalActive;

        var runningAccountIds = new HashSet<Guid>();
        foreach (BridgeStatusDto bridge in bridges)
        {
            if (bridge.Alive && bridge.AccountId.HasValue)
            {
                runningAccountIds.Add(bridge.AccountId.Value);
            }
        }

        foreach (AppProfile app in Apps)
        {
            foreach (BrowserAccountProfile account in app.BrowserAccounts)
            {
                account.IsRunning = runningAccountIds.Contains(account.Id);
            }
        }

        SyncActiveBridgeItems(bridges);

        if (bridges.Count == 0)
        {
            BridgeStatusText = AppLocalization.T(
                "独立后台桥接就绪 (按需随应用启动)",
                "Standalone bridge ready (starts on demand)");
        }
        else if (bridges.Count == 1)
        {
            var b = bridges.First();
            string endpoint = b.PortV6 != 0
                ? $"127.0.0.1:{b.PortV4} | [::1]:{b.PortV6}"
                : $"127.0.0.1:{b.PortV4}";
            BridgeStatusText = AppLocalization.T(
                $"后台桥接 #{b.BridgePid} ({b.AppName}) · {endpoint}",
                $"Bridge #{b.BridgePid} ({b.AppName}) · {endpoint}");
        }
        else
        {
            BridgeStatusText = AppLocalization.T(
                $"后台桥接运行中: {bridges.Count} 个独立实例",
                $"Bridges running: {bridges.Count} instances");
        }
        OnPropertyChanged(nameof(ConnectionsTotalDisplayText));
    }

    private void RefreshTrafficTotals()
    {
        long totalUp = 0;
        long totalDown = 0;
        foreach (var conn in Connections)
        {
            totalUp += conn.BytesUp;
            totalDown += conn.BytesDown;
        }
        TotalBytesUpFormatted = ConnectionRecord.FormatBytes(totalUp);
        TotalBytesDownFormatted = ConnectionRecord.FormatBytes(totalDown);
    }

    private void MarkBridgeConnectionsClosed(uint bridgePid)
    {
        foreach (var kv in _connectionIndex)
        {
            if (kv.Key.BridgePid == bridgePid &&
                (kv.Value.RawStatus == "Connecting" || kv.Value.RawStatus == "Active"))
            {
                kv.Value.UpdateState("Closed");
            }
        }
    }

    private bool FilterConnectionPredicate(object obj)
    {
        if (obj is not ConnectionRecord conn) return false;

        if (!string.Equals(ConnectionStatusFilter, "All", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(conn.Status, ConnectionStatusFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(ConnectionSearchText)) return true;
        return conn.ProcessName.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.TargetDisplay.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.FakeIp.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.ProxyName.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.Protocol.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.Status.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               conn.ErrorMessage.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterProcessEventPredicate(object obj)
    {
        if (obj is not ProcessEventRecord ev) return false;

        if (!string.Equals(EventCategoryFilter, "All", StringComparison.OrdinalIgnoreCase))
        {
            bool categoryMatch = EventCategoryFilter switch
            {
                "Injection" => ev.EventType is "Launched" or "Injected" or "HookInit" or "ChildSpawned",
                "Network" => ev.EventType is "ConnectRedirect" or "NetworkChanged" or "XrayCore" or "UdpBlocked" or "ProxyFailover" or "ProxySwitched",
                "Dns" => ev.EventType is "DnsResolved" or "DnsFakeIp",
                "Issue" => ev.EventType is "Warning" or "JobCleanup" or "Error" or "BridgeTerminated" or "BridgeExited",
                _ => true
            };
            if (!categoryMatch) return false;
        }

        if (string.IsNullOrWhiteSpace(ConnectionSearchText)) return true;
        return ev.EventType.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               ev.ProcessName.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               ev.Arch.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               ev.Message.Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase) ||
               ev.Pid.ToString().Contains(ConnectionSearchText, StringComparison.OrdinalIgnoreCase);
    }

    private void ApplyMonitorFilters()
    {
        HasActiveMonitorFilter =
            !string.IsNullOrWhiteSpace(ConnectionSearchText) ||
            !string.Equals(ConnectionStatusFilter, "All", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(EventCategoryFilter, "All", StringComparison.OrdinalIgnoreCase);
        FilteredConnections.Refresh();
        FilteredProcessEvents.Refresh();
        RefreshMonitorEmptyStates();
    }

    private void RefreshMonitorEmptyStates()
    {
        ShowConnectionsFilterEmptyState = Connections.Count > 0 && FilteredConnections.IsEmpty;
        ShowEventsFilterEmptyState = ProcessEvents.Count > 0 && FilteredProcessEvents.IsEmpty;
    }

    [RelayCommand]
    private void ResetMonitorFilters()
    {
        ConnectionSearchText = string.Empty;
        ConnectionStatusFilter = "All";
        EventCategoryFilter = "All";
    }

    internal void EnqueueConnectionUpsert(BridgeConnectionDto dto) =>
        _pendingConnectionOps.Enqueue(ConnectionQueueItem.ForUpsert(dto));

    internal void EnqueueBridgeDisconnect(uint bridgePid)
    {
        _pendingConnectionOps.Enqueue(ConnectionQueueItem.ForDisconnect(bridgePid));
        Volatile.Write(ref _bridgeSummaryDirty, 1);
    }

    internal int ProcessPendingConnectionOpsBatch(int maxItems = 128)
    {
        int processed = 0;
        while (processed < maxItems && _pendingConnectionOps.TryDequeue(out var item))
        {
            if (item.IsDisconnect)
            {
                MarkBridgeConnectionsClosed(item.DisconnectBridgePid);
            }
            else
            {
                BridgeConnectionDto dto = item.Upsert!;
                var key = (dto.BridgePid, dto.Id);
                if (_connectionIndex.TryGetValue(key, out var existing))
                {
                    existing.ApplySnapshot(dto.Status, dto.LatencyMs, dto.BytesUp, dto.BytesDown, dto.ErrorMessage, dto.ProxyName, dto.Protocol);
                    existing.SyncToUi();
                }
                else
                {
                    var rec = dto.ToRecord();
                    rec.SyncToUi();
                    _connectionIndex[key] = rec;
                    Connections.Insert(0, rec);
                }
            }
            processed++;
        }

        while (Connections.Count > 2000)
        {
            var last = Connections[^1];
            _connectionIndex.Remove((last.BridgePid, last.Id));
            Connections.RemoveAt(Connections.Count - 1);
        }

        return processed;
    }

    private void OnFlushTimerTick(object? sender, EventArgs e)
    {
        if (IsMonitorPaused)
        {
            int toTrim = _pendingConnectionOps.Count - 4000;
            if (toTrim > 0)
            {
                var preservedDisconnects = new List<uint>();
                for (int i = 0; i < toTrim && _pendingConnectionOps.TryDequeue(out var dropped); i++)
                {
                    if (dropped.IsDisconnect)
                    {
                        preservedDisconnects.Add(dropped.DisconnectBridgePid);
                    }
                }
                foreach (uint pid in preservedDisconnects)
                {
                    _pendingConnectionOps.Enqueue(ConnectionQueueItem.ForDisconnect(pid));
                }
            }
            while (_pendingEvents.Count > 4000 && _pendingEvents.TryDequeue(out _)) { }
            if (Interlocked.Exchange(ref _bridgeSummaryDirty, 0) != 0)
            {
                RefreshBridgeSummary();
            }
            return;
        }

        bool hasConnOps = !_pendingConnectionOps.IsEmpty;
        bool hasEvents = !_pendingEvents.IsEmpty;
        bool summaryDirty = Interlocked.Exchange(ref _bridgeSummaryDirty, 0) != 0;
        if (IsSharedProxyRunning)
        {
            RefreshSharedProxyDisplayText(force: false);
        }
        if (!hasConnOps && !hasEvents && !summaryDirty)
        {
            return;
        }

        FlushMonitorQueues(hasConnOps, hasEvents, summaryDirty);
    }

    private void FlushMonitorQueues(bool hasConnOps = true, bool hasEvents = true, bool summaryDirty = true)
    {
        if (hasConnOps)
        {
            ProcessPendingConnectionOpsBatch(128);
            RefreshTrafficTotals();
        }

        if (hasEvents)
        {
            int evAdded = 0;
            while (evAdded < 64 && _pendingEvents.TryDequeue(out var ev))
            {
                ProcessEvents.Insert(0, ev);
                evAdded++;
            }
            while (ProcessEvents.Count > 2000)
            {
                ProcessEvents.RemoveAt(ProcessEvents.Count - 1);
            }
        }

        if (hasConnOps || hasEvents)
        {
            RefreshMonitorEmptyStates();
        }

        if (summaryDirty || hasConnOps)
        {
            RefreshBridgeSummary();
        }
    }

    [RelayCommand]
    private void ClearConnections()
    {
        while (_pendingConnectionOps.TryDequeue(out _)) { }
        _connectionIndex.Clear();
        Connections.Clear();
        RefreshTrafficTotals();
        RefreshMonitorEmptyStates();
        OnPropertyChanged(nameof(ConnectionsTotalDisplayText));
    }

    private void SyncActiveBridgeItems(IReadOnlyCollection<BridgeStatusDto> bridges)
    {
        var liveIds = new HashSet<uint>(bridges.Select(b => b.BridgePid));
        for (int i = ActiveBridgeItems.Count - 1; i >= 0; i--)
        {
            if (!liveIds.Contains(ActiveBridgeItems[i].BridgePid))
            {
                ActiveBridgeItems.RemoveAt(i);
            }
        }

        foreach (BridgeStatusDto dto in bridges.OrderBy(b => b.BridgePid))
        {
            ActiveBridgeItem? existing = ActiveBridgeItems.FirstOrDefault(x => x.BridgePid == dto.BridgePid);
            if (existing is not null)
            {
                existing.UpdateFrom(dto);
            }
            else
            {
                var item = new ActiveBridgeItem { BridgePid = dto.BridgePid };
                item.UpdateFrom(dto);
                ActiveBridgeItems.Add(item);
            }
        }
    }

    public async Task SwitchActiveBridgeProxyAsync(ActiveBridgeItem item, Guid targetProxyId)
    {
        if (item is null || item.IsSyncingSelection || item.IsSwitching) return;
        Guid previousId = item.CurrentProxyId ?? Guid.Empty;
        if (targetProxyId == previousId) return;

        ProxyStrategyGroup? matchedGroup = null;
        ProxyProfile? newProxy = targetProxyId == Guid.Empty
            ? null
            : ProxyStrategyGroupService.ResolveEffectiveProxy(
                targetProxyId, Proxies.ToList(), StrategyGroups.ToList(), out matchedGroup);

        if (targetProxyId != Guid.Empty && newProxy is null)
        {
            item.IsSyncingSelection = true;
            try
            {
                item.SelectedProxyId = previousId;
            }
            finally
            {
                item.IsSyncingSelection = false;
            }
            StatusMessage = AppLocalization.T(
                "未找到所选代理节点，已取消热切换以防止意外直连。",
                "Selected proxy node was not found; hot-switch aborted to prevent accidental direct leak.");
            return;
        }

        item.IsSwitching = true;
        try
        {
            IReadOnlyList<ProxyProfile>? overrideCandidates = matchedGroup is not null
                ? ProxyStrategyGroupService.ResolveOrderedFailoverCandidates(matchedGroup, Proxies.ToList())
                : null;
            var (ok, msg) = await _launcher.SwitchBridgeProxyAsync(
                item.BridgePid,
                newProxy,
                Proxies,
                XrayCorePath,
                overrideCandidates: overrideCandidates,
                overrideProxyId: matchedGroup?.Id ?? newProxy?.Id);
            if (ok)
            {
                item.CurrentProxyId = matchedGroup?.Id ?? newProxy?.Id;
                item.CurrentProxyName = matchedGroup is not null ? $"⚡ {matchedGroup.Name}" : (newProxy?.Name ?? "Direct");
                StatusMessage = msg;
            }
            else
            {
                item.IsSyncingSelection = true;
                try
                {
                    item.SelectedProxyId = previousId;
                }
                finally
                {
                    item.IsSyncingSelection = false;
                }
                StatusMessage = AppLocalization.T($"热切换节点失败: {msg}", $"Failed to switch proxy: {msg}");
            }
        }
        finally
        {
            item.IsSwitching = false;
        }
    }

    [RelayCommand]
    private async Task TerminateActiveBridgeAsync(ActiveBridgeItem? item)
    {
        if (item is null) return;
        var (ok, msg) = await _launcher.TerminateBridgeAsync(item.BridgePid);
        StatusMessage = ok
            ? AppLocalization.T($"已停止桥接 #{item.BridgePid} ({item.AppName})", $"Stopped bridge #{item.BridgePid} ({item.AppName})")
            : AppLocalization.T($"停止桥接失败: {msg}", $"Failed to stop bridge: {msg}");
    }

    [RelayCommand]
    private void OpenActiveBridgesTab()
    {
        SelectedMonitorTabIndex = 2;
    }

    [RelayCommand]
    private void ClearProcessEvents()
    {
        ProcessEvents.Clear();
        RefreshMonitorEmptyStates();
    }
}
