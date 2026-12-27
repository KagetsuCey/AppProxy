using System.Globalization;
using System.Windows.Data;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.UI.Converters;

public sealed class IsUngroupedGroupNameConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value as string, ProxyProfile.UngroupedDisplayName, StringComparison.Ordinal);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class ProxyGroupCountConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is int count
            ? AppLocalization.T($"{count} 个节点", count == 1 ? "1 node" : $"{count} nodes")
            : string.Empty;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
