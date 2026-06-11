using System;
using System.Globalization;
using System.Windows.Data;

namespace MyEDR.WPF.Converters;

public sealed class BoolToStatusConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool isRunning && isRunning)
            return "Backend actif";

        return "Backend arrêté";
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}