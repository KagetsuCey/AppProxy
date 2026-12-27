using System.Globalization;
using System.Windows;
using AppProxy.Core.Services;

namespace AppProxy.UI.Services;

/// <summary>
/// Manages hot-swapping compiled WPF string ResourceDictionaries (zh-CN / en-US).
/// </summary>
public static class UiLocalizationManager
{
    private const string DictionaryMarker = "Themes/Strings.";

    public static string ApplyLanguage(string? setting, CultureInfo? uiCulture = null)
    {
        string effective = AppLocalization.SetLanguage(setting, uiCulture);
        ApplyDictionary(effective);
        return effective;
    }

    private static void ApplyDictionary(string effectiveLanguage)
    {
        Application? app = Application.Current;
        if (app is null) return;

        var targetUri = new Uri(
            $"pack://application:,,,/AppProxy.UI;component/Themes/Strings.{effectiveLanguage}.xaml",
            UriKind.Absolute);

        var dictionaries = app.Resources.MergedDictionaries;
        ResourceDictionary? existing = null;
        int existingIndex = -1;
        for (int i = 0; i < dictionaries.Count; i++)
        {
            string? source = dictionaries[i].Source?.OriginalString;
            if (!string.IsNullOrEmpty(source) &&
                source.Contains(DictionaryMarker, StringComparison.OrdinalIgnoreCase))
            {
                existing = dictionaries[i];
                existingIndex = i;
                break;
            }
        }

        if (existing?.Source is { } currentSource &&
            string.Equals(currentSource.OriginalString, targetUri.OriginalString, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var replacement = new ResourceDictionary { Source = targetUri };
        if (existingIndex >= 0)
        {
            dictionaries[existingIndex] = replacement;
        }
        else
        {
            dictionaries.Add(replacement);
        }
    }

    public static string GetString(string key, string fallback) =>
        Application.Current?.TryFindResource(key) as string ?? fallback;
}
