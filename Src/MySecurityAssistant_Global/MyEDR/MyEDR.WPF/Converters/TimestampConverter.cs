using System;
using System.Globalization;
using System.Windows.Data;

namespace MyEDR.WPF.Converters;

public sealed class TimestampConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is ulong ms && ms > 0)
        {
            var dt = DateTimeOffset.FromUnixTimeMilliseconds((long)ms).ToLocalTime();
            return dt.ToString("HH:mm:ss");
        }
        return "--:--:--";
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotImplementedException();
    }
}
