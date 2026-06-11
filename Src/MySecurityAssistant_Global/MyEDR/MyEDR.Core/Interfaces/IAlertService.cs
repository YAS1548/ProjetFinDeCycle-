using MyEDR.Core.Models;

namespace MyEDR.Core.Interfaces;

public interface IAlertService
{
    Task<List<Alert>> GetRecentAlertsAsync(int count, CancellationToken cancellationToken = default);
    Task<List<Alert>> GetAlertsBySeverityAsync(AlertSeverity severity, int count, CancellationToken cancellationToken = default);
}

