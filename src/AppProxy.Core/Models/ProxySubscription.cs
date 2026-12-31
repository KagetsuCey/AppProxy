using System.Text.Json.Serialization;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

/// <summary>
/// Persisted proxy subscription entry with traffic/expiry metadata from HTTP response headers.
/// </summary>
public sealed partial class ProxySubscription : ObservableObject
{
    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    private string _name = string.Empty;

    [ObservableProperty]
    private string _url = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasGroupName))]
    private string _groupName = string.Empty;

    [ObservableProperty]
    private bool _autoGroupNodes;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private Guid? _fetchProxyId;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(LastUpdatedDisplay))]
    private DateTime? _lastUpdatedUtc;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LastUpdatedDisplay))]
    private int _lastNodeCount;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LastUpdatedDisplay))]
    private int _lastUnsupportedCount;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasTrafficInfo))]
    [NotifyPropertyChangedFor(nameof(TrafficSummaryText))]
    private long? _uploadBytes;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasTrafficInfo))]
    [NotifyPropertyChangedFor(nameof(TrafficSummaryText))]
    private long? _downloadBytes;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasTrafficInfo))]
    [NotifyPropertyChangedFor(nameof(TrafficSummaryText))]
    private long? _totalBytes;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasTrafficInfo))]
    [NotifyPropertyChangedFor(nameof(TrafficSummaryText))]
    private long? _expireUnixSeconds;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [NotifyPropertyChangedFor(nameof(HasAutoUpdate))]
    [NotifyPropertyChangedFor(nameof(AutoUpdateDisplay))]
    private int? _updateIntervalHours;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string _lastError = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private bool _isUpdating;

    [JsonIgnore]
    public bool HasGroupName => !string.IsNullOrWhiteSpace(GroupName);

    [JsonIgnore]
    public bool HasAutoUpdate => UpdateIntervalHours.HasValue;

    [JsonIgnore]
    public string AutoUpdateDisplay => UpdateIntervalHours switch
    {
        null => string.Empty,
        0 => AppLocalization.T("启动时更新", "On startup"),
        int h when h > 0 && h % 24 == 0 => AppLocalization.T($"每 {h / 24} 天", $"Every {h / 24}d"),
        int h when h > 0 => AppLocalization.T($"每 {h} 小时", $"Every {h}h"),
        _ => string.Empty
    };

    public bool IsDueForAutoUpdate(DateTime utcNow, bool isStartup)
    {
        if (!UpdateIntervalHours.HasValue || string.IsNullOrWhiteSpace(Url))
        {
            return false;
        }

        int interval = UpdateIntervalHours.Value;
        if (interval == 0)
        {
            return isStartup;
        }
        if (interval < 0)
        {
            return false;
        }
        if (!LastUpdatedUtc.HasValue)
        {
            return true;
        }

        DateTime lastUtc = DateTime.SpecifyKind(LastUpdatedUtc.Value, DateTimeKind.Utc);
        return (utcNow - lastUtc) >= TimeSpan.FromHours(interval);
    }

    [JsonIgnore]
    public bool HasError => !string.IsNullOrWhiteSpace(LastError);

    [JsonIgnore]
    public bool HasTrafficInfo => TotalBytes is > 0 || ExpireUnixSeconds is > 0;

    [JsonIgnore]
    public string TrafficSummaryText
    {
        get
        {
            var parts = new List<string>(2);
            if (TotalBytes is > 0)
            {
                long used = Math.Max(0, (UploadBytes ?? 0) + (DownloadBytes ?? 0));
                parts.Add(AppLocalization.T(
                    $"已用 {FormatBytes(used)} / {FormatBytes(TotalBytes.Value)}",
                    $"Used {FormatBytes(used)} / {FormatBytes(TotalBytes.Value)}"));
            }
            if (ExpireUnixSeconds is > 0)
            {
                try
                {
                    DateTime localExpire = DateTimeOffset.FromUnixTimeSeconds(ExpireUnixSeconds.Value).LocalDateTime;
                    parts.Add(AppLocalization.T(
                        $"到期 {localExpire:yyyy-MM-dd}",
                        $"Expires {localExpire:yyyy-MM-dd}"));
                }
                catch
                {
                }
            }
            return string.Join(" · ", parts);
        }
    }

    [JsonIgnore]
    public string LastUpdatedDisplay
    {
        get
        {
            if (!LastUpdatedUtc.HasValue)
            {
                return AppLocalization.T("尚未更新", "Never updated");
            }

            DateTime local = DateTime.SpecifyKind(LastUpdatedUtc.Value, DateTimeKind.Utc).ToLocalTime();
            string text = AppLocalization.T(
                $"{local:MM-dd HH:mm} · {LastNodeCount} 个节点",
                $"{local:MM-dd HH:mm} · {LastNodeCount} nodes");
            if (LastUnsupportedCount > 0)
            {
                text += AppLocalization.T(
                    $"（跳过 {LastUnsupportedCount} 个不支持）",
                    $" ({LastUnsupportedCount} unsupported skipped)");
            }
            return text;
        }
    }

    public ProxySubscription Clone() => new()
    {
        Id = Id,
        Name = Name,
        Url = Url,
        GroupName = GroupName,
        AutoGroupNodes = AutoGroupNodes,
        FetchProxyId = FetchProxyId,
        LastUpdatedUtc = LastUpdatedUtc,
        LastNodeCount = LastNodeCount,
        LastUnsupportedCount = LastUnsupportedCount,
        UploadBytes = UploadBytes,
        DownloadBytes = DownloadBytes,
        TotalBytes = TotalBytes,
        ExpireUnixSeconds = ExpireUnixSeconds,
        UpdateIntervalHours = UpdateIntervalHours,
        LastError = LastError
    };

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        string[] units = ["KB", "MB", "GB", "TB"];
        double value = bytes;
        int unitIdx = -1;
        while (value >= 1024 && unitIdx < units.Length - 1)
        {
            value /= 1024;
            unitIdx++;
        }
        return value >= 100 ? $"{value:F0} {units[unitIdx]}" : $"{value:F1} {units[unitIdx]}";
    }
}
