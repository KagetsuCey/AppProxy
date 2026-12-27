using System.Globalization;

namespace AppProxy.Core.Services;

/// <summary>
/// Centralized runtime language state and lightweight bilingual formatter (no WPF dependency).
/// </summary>
public static class AppLocalization
{
    public const string LanguageAuto = "Auto";
    public const string LanguageZhCn = "zh-CN";
    public const string LanguageEnUs = "en-US";

    private static string _currentLanguage = LanguageZhCn;

    internal static CultureInfo? TestCultureOverride { get; set; }

    public static string CurrentLanguage => _currentLanguage;

    public static bool IsEnglish =>
        string.Equals(_currentLanguage, LanguageEnUs, StringComparison.OrdinalIgnoreCase);

    public static event Action<string>? LanguageChanged;

    public static string NormalizeLanguageSetting(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return LanguageAuto;
        string v = value.Trim().Replace('_', '-').ToLowerInvariant();
        if (v is "zh" or "zh-cn" or "zh-hans" or "zh-sg") return LanguageZhCn;
        if (v is "en" or "en-us" or "en-gb") return LanguageEnUs;
        return LanguageAuto;
    }

    public static string ResolveEffectiveLanguage(string? setting, CultureInfo? uiCulture = null)
    {
        string normalized = NormalizeLanguageSetting(setting);
        if (normalized != LanguageAuto) return normalized;

        CultureInfo culture = uiCulture ?? TestCultureOverride ?? CultureInfo.CurrentUICulture;
        return string.Equals(culture.TwoLetterISOLanguageName, "zh", StringComparison.OrdinalIgnoreCase)
            ? LanguageZhCn
            : LanguageEnUs;
    }

    public static string SetLanguage(string? setting, CultureInfo? uiCulture = null)
    {
        string effective = ResolveEffectiveLanguage(setting, uiCulture);
        if (!string.Equals(_currentLanguage, effective, StringComparison.OrdinalIgnoreCase))
        {
            _currentLanguage = effective;
            LanguageChanged?.Invoke(effective);
        }
        return effective;
    }

    public static string T(string zh, string en) => IsEnglish ? en : zh;
}
