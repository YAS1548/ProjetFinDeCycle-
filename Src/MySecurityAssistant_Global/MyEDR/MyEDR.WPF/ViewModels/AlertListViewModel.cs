using System;
using System.Collections.ObjectModel;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;
using MyEDR.Core.Events;

namespace MyEDR.WPF.ViewModels;

public sealed partial class AlertListViewModel : ObservableObject
{
    private readonly IAlertService _alertService;

    public ObservableCollection<Alert> Alerts { get; } = new();

    [ObservableProperty]
    private Alert? _selectedAlert;

    [ObservableProperty]
    private bool _isLoading;

    [ObservableProperty]
    private string _statusText = "Prêt.";

    public AlertListViewModel(IAlertService alertService)
    {
        _alertService = alertService;
    }

    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        IsLoading = true;
        StatusText = "Chargement des alertes…";

        try
        {
            var alerts = await _alertService.GetRecentAlertsAsync(50, cancellationToken);
            System.Diagnostics.Debug.WriteLine($"[LOAD] {alerts.Count()} alertes reçues");
            Alerts.Clear();

            foreach (var alert in alerts)
            {
                Alerts.Add(alert);
             
            }

         


            foreach (var alert in alerts)
            {
                System.Diagnostics.Debug.WriteLine($"[BUS] Publish : {alert.RuleName}");
                AlertEventBus.Publish(alert);
            }


            StatusText = $"{Alerts.Count} alerte(s) chargée(s).";
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[LOAD] ERREUR : {ex.Message}");
            StatusText = $"Erreur : {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    [RelayCommand]
    private async Task RefreshAsync()
        => await LoadAsync();
}