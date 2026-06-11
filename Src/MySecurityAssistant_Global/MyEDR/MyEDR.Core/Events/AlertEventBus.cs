using MyEDR.Core.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace MyEDR.Core.Events;

public static class AlertEventBus
{
    public static event Action<Alert>? OnNewAlert;

    public static void Publish(Alert alert)
    {
        OnNewAlert?.Invoke(alert);
    }
}