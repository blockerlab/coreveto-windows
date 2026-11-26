using System.Globalization;
using System.Windows.Data;

namespace CoreGuard.App.Converters;

/// <summary>
/// Formats UTC DateTimeOffset values into the user's local timezone for display in Pending Changes and Audit Logs.
/// </summary>
public sealed class LocalDateTimeConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is DateTimeOffset dto)
        {
            var fmt = parameter as string ?? "g";
            return dto.ToLocalTime().ToString(fmt, culture);
        }

        return value?.ToString() ?? string.Empty;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
