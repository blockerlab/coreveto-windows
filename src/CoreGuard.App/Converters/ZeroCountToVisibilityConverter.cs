using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace CoreGuard.App.Converters;

/// <summary>
/// Shows an empty-state placeholder when a collection Count == 0, and collapses it otherwise.
/// </summary>
public sealed class ZeroCountToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is int count && count == 0 ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
