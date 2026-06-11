using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using MyEDR.Core.Models;

namespace MyEDR.WPF.Converters;

public sealed class SeverityToBgConverter : IValueConverter
{
    public static readonly SeverityToBgConverter Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is AlertSeverity severity)
        {
            return severity switch
            {
                AlertSeverity.Critical => new SolidColorBrush(Color.FromArgb(0x44, 0xDA, 0x36, 0x33)),
                AlertSeverity.High => new SolidColorBrush(Color.FromArgb(0x44, 0xD2, 0x99, 0x22)),
                AlertSeverity.Medium => new SolidColorBrush(Color.FromArgb(0x33, 0x1F, 0x6F, 0xEB)),
                AlertSeverity.Low => new SolidColorBrush(Color.FromArgb(0x33, 0x23, 0x86, 0x36)),
                _ => new SolidColorBrush(Colors.Transparent)
            };
        }
        return new SolidColorBrush(Colors.Transparent);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

public sealed class SeverityToFgConverter : IValueConverter
{
    public static readonly SeverityToFgConverter Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is AlertSeverity severity)
        {
            return severity switch
            {
                AlertSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xF8, 0x51, 0x49)),
                AlertSeverity.High => new SolidColorBrush(Color.FromRgb(0xD2, 0x99, 0x22)),
                AlertSeverity.Medium => new SolidColorBrush(Color.FromRgb(0x58, 0xA6, 0xFF)),
                AlertSeverity.Low => new SolidColorBrush(Color.FromRgb(0x3F, 0xB9, 0x50)),
                _ => new SolidColorBrush(Color.FromRgb(0x8B, 0x94, 0x9E))
            };
        }
        return new SolidColorBrush(Color.FromRgb(0x8B, 0x94, 0x9E));
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}
