using System.Text.Json.Serialization;
using AppProxy.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.Core.Models;

/// <summary>
/// Represents an isolated browser account/profile under a browser <see cref="AppProfile"/>,
/// with its own data directory and optional bound proxy node.
/// </summary>
public partial class BrowserAccountProfile : ObservableObject
{
    [ObservableProperty]
    private Guid _id = Guid.NewGuid();

    [ObservableProperty]
    private string _name = string.Empty;

    [ObservableProperty]
    private string _profileFolderName = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProxySelectionId), nameof(IsDirect))]
    private Guid? _proxyProfileId;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExtraArguments))]
    private string _extraArguments = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNotes))]
    private string _notes = string.Empty;

    [ObservableProperty]
    [property: JsonIgnore]
    private string _boundProxyName = "Direct";

    [ObservableProperty]
    [property: JsonIgnore]
    private bool _isRunning;

    [JsonIgnore]
    public Guid ProxySelectionId
    {
        get => ProxyProfileId ?? Guid.Empty;
        set => ProxyProfileId = value == Guid.Empty ? null : value;
    }

    [JsonIgnore]
    public bool IsDirect => ProxyProfileId is null;

    [JsonIgnore]
    public bool HasExtraArguments => !string.IsNullOrWhiteSpace(ExtraArguments);

    [JsonIgnore]
    public bool HasNotes => !string.IsNullOrWhiteSpace(Notes);

    public string GetEffectiveFolderName()
    {
        string seed = !string.IsNullOrWhiteSpace(ProfileFolderName)
            ? ProfileFolderName
            : (!string.IsNullOrWhiteSpace(Name) ? Name : Id.ToString("N")[..8]);
        return AppPaths.SanitizeDirectoryName(seed);
    }

    public BrowserAccountProfile Clone() => new()
    {
        Id = Id,
        Name = Name,
        ProfileFolderName = ProfileFolderName,
        ProxyProfileId = ProxyProfileId,
        ExtraArguments = ExtraArguments,
        Notes = Notes,
        BoundProxyName = BoundProxyName,
        IsRunning = IsRunning
    };
}
