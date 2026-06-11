// AlertPollingService.cs
using MyEDR.Core.Events;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.Infrastructure.Services;

public sealed class AlertPollingService : IDisposable
{
    private readonly IBackendBridge _bridge;
    private readonly PeriodicTimer _timer;
    private readonly Task _pollingTask;
    private readonly CancellationTokenSource _cts = new();
    private readonly HashSet<string> _seenIds = new();  // évite les doublons

    public AlertPollingService(IBackendBridge bridge, int intervalSeconds = 3)
    {
        _bridge = bridge;
        _timer = new PeriodicTimer(TimeSpan.FromSeconds(intervalSeconds));
        _pollingTask = PollAsync(_cts.Token);
    }

    private async Task PollAsync(CancellationToken ct)
    {
        while (await _timer.WaitForNextTickAsync(ct))
        {
            try
            {
                var alerts = await _bridge.GetRecentAlertsAsync(50, ct);

                foreach (var alert in alerts)
                {
                    // Publier uniquement les alertes pas encore vues
                    if (_seenIds.Add(alert.Id))
                    {
                        System.Diagnostics.Debug.WriteLine($"[POLL] Nouvelle alerte : {alert.RuleName}");
                        AlertEventBus.Publish(alert);
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[POLL] Erreur : {ex.Message}");
            }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _timer.Dispose();
    }
}