using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using MyEDR.Core.Models;

namespace MyEDR.WPF.Converters;

public sealed class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not AlertSeverity severity)
            return Brushes.Gray;

        return severity switch
        {
            AlertSeverity.Critical => Brushes.IndianRed,
            AlertSeverity.High => Brushes.OrangeRed,
            AlertSeverity.Medium => Brushes.Goldenrod,
            AlertSeverity.Low => Brushes.LightGreen,
            _ => Brushes.Gray
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

