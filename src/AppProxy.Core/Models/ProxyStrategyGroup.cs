using System.Text.Json.Serialization;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

public enum ProxyStrategyMode
{
    UrlTest,
    Fallback
}

/// <summary>
/// Persisted virtual proxy node that dynamically selects a concrete node from a group
/// using URLTest (lowest latency with hysteresis tolerance) or Fallback (first reachable).
/// </summary>
public sealed partial class ProxyStrategyGroup : ObservableObject
{
    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    private string _name = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ModeDisplay))]
    [NotifyPropertyChangedFor(nameof(ProtocolDisplay))]
    private ProxyStrategyMode _mode = ProxyStrategyMode.UrlTest;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ScopeDisplay))]
    private string _groupFilter = string.Empty;

    private int _probeIntervalMinutes = 15;

    public int ProbeIntervalMinutes
    {
        get => _probeIntervalMinutes is >= 0 and <= 1440 ? _probeIntervalMinutes : 15;
        set
        {
            int clamped = Math.Clamp(value, 0, 1440);
            if (SetProperty(ref _probeIntervalMinutes, clamped))
            {
                OnPropertyChanged(nameof(IntervalDisplay));
            }
        }
    }

    private int _toleranceMs = 50;

    public int ToleranceMs
    {
        get => _toleranceMs is >= 0 and <= 2000 ? _toleranceMs : 50;
        set => SetProperty(ref _toleranceMs, Math.Clamp(value, 0, 2000));
    }

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(StatusDisplay))]
    private Guid? _selectedProxyId;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(StatusDisplay))]
    private DateTime? _lastProbedUtc;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(StatusDisplay))]
    private int? _lastLatencyMs;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusDisplay))]
    private string _lastSummary = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private bool _isProbing;

    [ObservableProperty]
    [property: JsonIgnore]
    [NotifyPropertyChangedFor(nameof(StatusDisplay))]
    private string _activeProxyName = string.Empty;

    [JsonIgnore]
    public string ModeDisplay => Mode == ProxyStrategyMode.UrlTest
        ? AppLocalization.T("自动优选 (URLTest)", "Auto (URLTest)")
        : AppLocalization.T("故障转移 (Fallback)", "Fallback");

    [JsonIgnore]
    public string ProtocolDisplay => Mode == ProxyStrategyMode.UrlTest ? "AUTO" : "FALLBACK";

    [JsonIgnore]
    public string ScopeDisplay => string.IsNullOrWhiteSpace(GroupFilter)
        ? AppLocalization.T("全部节点", "All Nodes")
        : ProxyProfile.IsUngroupedName(GroupFilter)
            ? ProxyProfile.UngroupedDisplayName
            : GroupFilter.Trim();

    [JsonIgnore]
    public string IntervalDisplay => ProbeIntervalMinutes <= 0
        ? AppLocalization.T("仅手动", "Manual")
        : AppLocalization.T($"每 {ProbeIntervalMinutes} 分钟", $"Every {ProbeIntervalMinutes}m");

    [JsonIgnore]
    public string StatusDisplay
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(ActiveProxyName))
            {
                return LastLatencyMs.HasValue
                    ? $"{ActiveProxyName} ({LastLatencyMs.Value} ms)"
                    : ActiveProxyName;
            }
            if (!string.IsNullOrWhiteSpace(LastSummary))
            {
                return LastSummary;
            }
            return AppLocalization.T("待优选", "Not probed");
        }
    }

    public bool IsDueForProbe(DateTime utcNow)
    {
        if (ProbeIntervalMinutes <= 0)
        {
            return false;
        }
        if (!LastProbedUtc.HasValue)
        {
            return true;
        }
        DateTime lastUtc = DateTime.SpecifyKind(LastProbedUtc.Value, DateTimeKind.Utc);
        return (utcNow - lastUtc) >= TimeSpan.FromMinutes(ProbeIntervalMinutes);
    }

    public void NotifyLocalizationChanged()
    {
        OnPropertyChanged(nameof(ModeDisplay));
        OnPropertyChanged(nameof(ScopeDisplay));
        OnPropertyChanged(nameof(IntervalDisplay));
        OnPropertyChanged(nameof(StatusDisplay));
    }

    public ProxyStrategyGroup Clone() => new()
    {
        Id = Id,
        Name = Name,
        Mode = Mode,
        GroupFilter = GroupFilter,
        ProbeIntervalMinutes = ProbeIntervalMinutes,
        ToleranceMs = ToleranceMs,
        SelectedProxyId = SelectedProxyId,
        LastProbedUtc = LastProbedUtc,
        LastLatencyMs = LastLatencyMs,
        LastSummary = LastSummary,
        ActiveProxyName = ActiveProxyName
    };
}
