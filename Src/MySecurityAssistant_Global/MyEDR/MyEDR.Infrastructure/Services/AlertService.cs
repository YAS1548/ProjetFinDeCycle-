using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.Infrastructure.Services;

public sealed class AlertService : IAlertService
{
    private readonly IBackendBridge _backend;

    public AlertService(IBackendBridge backend)
    {
        _backend = backend;
    }

    public Task<List<Alert>> GetRecentAlertsAsync(int count, CancellationToken cancellationToken = default)
    {
        return _backend.GetRecentAlertsAsync(count, cancellationToken);
    }

    public async Task<List<Alert>> GetAlertsBySeverityAsync(
        AlertSeverity severity,
        int count,
        CancellationToken cancellationToken = default)
    {
        // Fetch a bit more then filter, so we still get `count` items.
        var candidates = await _backend.GetRecentAlertsAsync(count * 5, cancellationToken);
        return candidates
            .Where(a => a.Severity == severity)
            .Take(count)
            .ToList();
    }
}

