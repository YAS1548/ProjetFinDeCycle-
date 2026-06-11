using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using MyEDR.Core.Models;

namespace MyEDR.WPF.Converters;

public sealed class EventColorConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is EventTypeDto type)
        {
            return type switch
            {
                EventTypeDto.ProcessCreate => new SolidColorBrush(Color.FromRgb(34, 197, 94)), // Vert
                EventTypeDto.ProcessTerminate => new SolidColorBrush(Color.FromRgb(239, 68, 68)), // Rouge
                EventTypeDto.NetworkConnect => new SolidColorBrush(Color.FromRgb(59, 130, 246)), // Bleu
                EventTypeDto.NetworkTraffic => new SolidColorBrush(Color.FromRgb(96, 165, 250)), // Bleu clair
                EventTypeDto.RegistryModify => new SolidColorBrush(Color.FromRgb(245, 158, 11)), // Orange
                _ => new SolidColorBrush(Color.FromRgb(148, 163, 184)) // Gris
            };
        }
        return Brushes.Transparent;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotImplementedException();
}
