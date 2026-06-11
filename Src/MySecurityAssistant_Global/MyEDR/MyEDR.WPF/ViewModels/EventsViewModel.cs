using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.WPF.ViewModels;

public enum EventFilterMode
{
    All,
    Process,
    Network
}

public sealed partial class EventsViewModel : ObservableObject, IDisposable
{
    private readonly IBackendBridge _backend;
    private readonly DispatcherTimer _refreshTimer;
    private readonly List<SecurityEventDto> _rawEvents = new();

    private readonly HashSet<string> _knownKeys = new();

    public ObservableCollection<SecurityEventDto> FilteredEvents { get; } = new();

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string _statusText = "Prêt.";
    [ObservableProperty] private EventFilterMode _filterMode = EventFilterMode.All;

    // 🔍 DIAGNOSTIC : info visible dans la UI pour trancher côté backend/frontend
    [ObservableProperty] private string _debugInfo = "Diag: (en attente)";

    public EventsViewModel(IBackendBridge backend)
    {
        _backend = backend;

        _refreshTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _refreshTimer.Tick += async (s, e) => await LoadAsync();
        _refreshTimer.Start();
    }

    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        if (IsLoading) return;

        IsLoading = true;
        var sw = Stopwatch.StartNew();

        try
        {
            var events = await _backend.GetRecentEventsAsync(200, cancellationToken);
            sw.Stop();

            _rawEvents.Clear();
            _rawEvents.AddRange(events);

            ApplyFilter();

            // 🔍 Calcul du LAG backend : âge du plus récent événement reçu
            var now = DateTimeOffset.UtcNow;
            string lagStr = "--";
            string newestStr = "--";

            if (events.Count > 0)
            {
                // Backend renvoie newest-first → events[0] est le plus récent
                var newestMs = events.Max(e => e.TimestampMs);
                var newestDt = DateTimeOffset.FromUnixTimeMilliseconds((long)newestMs);
                var lag = now - newestDt;
                lagStr = $"{lag.TotalSeconds:F1}s";
                newestStr = newestDt.ToLocalTime().ToString("HH:mm:ss");
            }

            DebugInfo =
                $"Diag: {events.Count} evts | plus récent: {newestStr} | " +
                $"lag backend: {lagStr} | IPC: {sw.ElapsedMilliseconds}ms | " +
                $"now: {DateTime.Now:HH:mm:ss}";

            // Même info dans la console VS (Debug → Windows → Output)
            Debug.WriteLine($"[EVENTS] {DebugInfo}");

            StatusText = events.Count == 0
                ? "En attente d'événements du backend..."
                : $"{FilteredEvents.Count} événement(s) affichés (Mode: {FilterMode}).";
        }
        catch (Exception ex)
        {
            DebugInfo = $"Diag: ERREUR {ex.GetType().Name}: {ex.Message}";
            Debug.WriteLine($"[EVENTS] {DebugInfo}");
            StatusText = $"Erreur : {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    public void ApplyFilter()
    {
        IEnumerable<SecurityEventDto> filtered = _rawEvents;

        if (FilterMode == EventFilterMode.Process)
        {
            filtered = _rawEvents.Where(e =>
                e.Type == EventTypeDto.ProcessCreate ||
                e.Type == EventTypeDto.ProcessTerminate);
        }
        else if (FilterMode == EventFilterMode.Network)
        {
            filtered = _rawEvents.Where(e =>
                e.Type == EventTypeDto.NetworkConnect ||
                e.Type == EventTypeDto.NetworkTraffic);
        }

        var filteredList = filtered.ToList();
        var newKeys = new HashSet<string>(filteredList.Select(KeyOf));

        for (int i = FilteredEvents.Count - 1; i >= 0; i--)
        {
            if (!newKeys.Contains(KeyOf(FilteredEvents[i])))
                FilteredEvents.RemoveAt(i);
        }

        int insertIndex = 0;
        foreach (var ev in filteredList)
        {
            var k = KeyOf(ev);
            if (_knownKeys.Contains(k)) continue;

            FilteredEvents.Insert(insertIndex++, ev);
            _knownKeys.Add(k);
        }

        _knownKeys.IntersectWith(newKeys);
    }

    private static string KeyOf(SecurityEventDto ev)
        => $"{ev.TimestampMs}|{ev.Type}|{ev.Pid}|{ev.ProcessName}|{ev.Details}";

    partial void OnFilterModeChanged(EventFilterMode value)
    {
        _knownKeys.Clear();
        FilteredEvents.Clear();
        ApplyFilter();
    }

    public void Dispose()
    {
        _refreshTimer.Stop();
    }
}