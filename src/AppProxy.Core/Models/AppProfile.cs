using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.IO;
using System.Text.Json.Serialization;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

public partial class AppProfile : ObservableObject
{
    private static readonly HashSet<string> ChromiumBrowserExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "msedge.exe",
        "chrome.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "chromium.exe"
    };

    private static readonly HashSet<string> FirefoxBrowserExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "firefox.exe",
        "librewolf.exe",
        "waterfox.exe",
        "floorp.exe",
        "zen.exe"
    };

    public AppProfile()
    {
        _browserAccounts.CollectionChanged += OnBrowserAccountsCollectionChanged;
    }

    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    private string _name = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(
        nameof(EffectiveIsolateProfileDir),
        nameof(IsBrowserApp),
        nameof(SupportsBrowserAccounts),
        nameof(RequiresBrowserAccount),
        nameof(CanDirectLaunch),
        nameof(ShowBrowserAccountsPanel),
        nameof(ShowBrowserEmptyAccountPrompt))]
    private string _exePath = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasArguments))]
    private string _arguments = string.Empty;

    [ObservableProperty]
    private string _workingDirectory = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProxySelectionId))]
    private Guid? _proxyProfileId;

    [ObservableProperty]
    private bool _remoteDns = true;

    [ObservableProperty]
    private bool _bypassLan = true;

    [ObservableProperty]
    private bool _injectChildren = true;

    [ObservableProperty]
    private bool _ignoreSystemProxy = true;

    [ObservableProperty]
    private bool _blockPublicUdp;

    private int _maxInstances = 1;

    public int MaxInstances
    {
        get => _maxInstances < 1 ? 1 : _maxInstances;
        set
        {
            int clamped = value < 1 ? 1 : value;
            if (SetProperty(ref _maxInstances, clamped))
            {
                OnPropertyChanged(nameof(MaxInstancesDisplay));
                OnPropertyChanged(nameof(HasCustomMaxInstances));
            }
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveIsolateProfileDir), nameof(SupportsBrowserAccounts))]
    private bool? _isolateProfileDir;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private string? _profileRootFolderName;

    [ObservableProperty]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    private bool _legacyProfileMigrated;

    private ObservableCollection<BrowserAccountProfile> _browserAccounts = new();

    public ObservableCollection<BrowserAccountProfile> BrowserAccounts
    {
        get => _browserAccounts;
        set
        {
            ObservableCollection<BrowserAccountProfile> next = value ?? new ObservableCollection<BrowserAccountProfile>();
            if (ReferenceEquals(_browserAccounts, next)) return;

            _browserAccounts.CollectionChanged -= OnBrowserAccountsCollectionChanged;
            _browserAccounts = next;
            _browserAccounts.CollectionChanged += OnBrowserAccountsCollectionChanged;
            OnPropertyChanged();
            NotifyBrowserAccountsChanged();
        }
    }

    [ObservableProperty]
    private string _detectedArch = "x64";

    [ObservableProperty]
    [property: JsonIgnore]
    private object? _icon;

    [ObservableProperty]
    [property: JsonIgnore]
    private string _boundProxyName = "Direct";

    private void OnBrowserAccountsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) =>
        NotifyBrowserAccountsChanged();

    private void NotifyBrowserAccountsChanged()
    {
        OnPropertyChanged(nameof(HasBrowserAccounts));
        OnPropertyChanged(nameof(BrowserAccountCount));
        OnPropertyChanged(nameof(BrowserAccountCountDisplay));
        OnPropertyChanged(nameof(SupportsBrowserAccounts));
        OnPropertyChanged(nameof(ShowBrowserAccountsPanel));
        OnPropertyChanged(nameof(ShowBrowserEmptyAccountPrompt));
    }

    public static bool IsChromiumBrowserExe(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string fileName = Path.GetFileName(exePath);
        return !string.IsNullOrEmpty(fileName) && ChromiumBrowserExes.Contains(fileName);
    }

    public static bool IsFirefoxBrowserExe(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string fileName = Path.GetFileName(exePath);
        return !string.IsNullOrEmpty(fileName) && FirefoxBrowserExes.Contains(fileName);
    }

    public static bool IsSupportedBrowserExe(string? exePath) =>
        IsChromiumBrowserExe(exePath) || IsFirefoxBrowserExe(exePath);

    public bool GetEffectiveIsolateProfileDir() =>
        IsolateProfileDir ?? IsSupportedBrowserExe(ExePath);

    public string GetEffectiveProfileRootName()
    {
        if (!string.IsNullOrWhiteSpace(ProfileRootFolderName))
        {
            return ProfileRootFolderName;
        }
        if (!string.IsNullOrWhiteSpace(Name))
        {
            return Name;
        }
        return Path.GetFileNameWithoutExtension(ExePath) ?? string.Empty;
    }

    public string EnsureProfileRootFolderName()
    {
        if (string.IsNullOrWhiteSpace(ProfileRootFolderName))
        {
            ProfileRootFolderName = AppPaths.SanitizeDirectoryName(GetEffectiveProfileRootName());
        }
        return ProfileRootFolderName;
    }

    public string GenerateUniqueAccountFolderName(string? desiredName, Guid? excludeAccountId = null)
    {
        string baseFolder = AppPaths.SanitizeDirectoryName(desiredName);
        var used = new HashSet<string>(
            BrowserAccounts
                .Where(a => !excludeAccountId.HasValue || a.Id != excludeAccountId.Value)
                .Select(a => a.GetEffectiveFolderName()),
            StringComparer.OrdinalIgnoreCase);

        if (!used.Contains(baseFolder))
        {
            return baseFolder;
        }

        int suffix = 2;
        while (true)
        {
            string candidate = $"{baseFolder}_{suffix}";
            if (!used.Contains(candidate))
            {
                return candidate;
            }
            suffix++;
        }
    }

    [JsonIgnore]
    public Guid ProxySelectionId
    {
        get => ProxyProfileId ?? Guid.Empty;
        set => ProxyProfileId = value == Guid.Empty ? null : value;
    }

    [JsonIgnore]
    public bool EffectiveIsolateProfileDir => GetEffectiveIsolateProfileDir();

    [JsonIgnore]
    public bool IsBrowserApp => IsSupportedBrowserExe(ExePath);

    [JsonIgnore]
    public bool RequiresBrowserAccount => IsBrowserApp;

    [JsonIgnore]
    public bool CanDirectLaunch => !RequiresBrowserAccount;

    [JsonIgnore]
    public bool SupportsBrowserAccounts => IsBrowserApp || EffectiveIsolateProfileDir || BrowserAccounts.Count > 0;

    [JsonIgnore]
    public bool HasBrowserAccounts => BrowserAccounts.Count > 0;

    [JsonIgnore]
    public bool ShowBrowserAccountsPanel => HasBrowserAccounts || RequiresBrowserAccount;

    [JsonIgnore]
    public bool ShowBrowserEmptyAccountPrompt => RequiresBrowserAccount && !HasBrowserAccounts;

    [JsonIgnore]
    public int BrowserAccountCount => BrowserAccounts.Count;

    [JsonIgnore]
    public string BrowserAccountCountDisplay => $"{BrowserAccounts.Count} 个账户";

    [JsonIgnore]
    public bool HasArguments => !string.IsNullOrWhiteSpace(Arguments);

    [JsonIgnore]
    public bool HasCustomMaxInstances => MaxInstances > 1;

    [JsonIgnore]
    public string MaxInstancesDisplay => $"上限 {MaxInstances} 实例";

    public AppProfile Clone()
    {
        var copy = new AppProfile
        {
            Id = Id,
            Name = Name,
            ExePath = ExePath,
            Arguments = Arguments,
            WorkingDirectory = WorkingDirectory,
            ProxyProfileId = ProxyProfileId,
            RemoteDns = RemoteDns,
            BypassLan = BypassLan,
            InjectChildren = InjectChildren,
            IgnoreSystemProxy = IgnoreSystemProxy,
            BlockPublicUdp = BlockPublicUdp,
            MaxInstances = MaxInstances,
            IsolateProfileDir = IsolateProfileDir,
            ProfileRootFolderName = ProfileRootFolderName,
            LegacyProfileMigrated = LegacyProfileMigrated,
            DetectedArch = DetectedArch,
            Icon = Icon,
            BoundProxyName = BoundProxyName
        };

        foreach (BrowserAccountProfile account in BrowserAccounts)
        {
            copy.BrowserAccounts.Add(account.Clone());
        }

        return copy;
    }
}
