using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using CommunityToolkit.Mvvm.Input;
using MyEDR.Core.Interfaces;
using MyEDR.WPF.Views;

namespace MyEDR.WPF.ViewModels;

public class MainViewModel : BaseViewModel
{
    public ChatBotViewModel ChatBotViewModel { get; }

    private readonly IBackendBridge _backend;
   // private readonly Window _mainWindow;
    private bool _isBackendRunning;
    private string _statusMessage = "En attente...";
    private object _currentView = null!;

    public AlertListViewModel AlertListViewModel { get; }
    public GraphViewModel GraphViewModel { get; }
    public EventsViewModel EventsViewModel { get; }

    public MainViewModel(
        IBackendBridge backend,
        AlertListViewModel alertListViewModel,
        GraphViewModel graphViewModel,
        EventsViewModel eventsViewModel,
        ChatBotViewModel chatBotViewModel)
    {
        ChatBotViewModel = chatBotViewModel;
        _backend = backend;
        AlertListViewModel = alertListViewModel;
        GraphViewModel = graphViewModel;
        EventsViewModel = eventsViewModel;

        // Récupérer la fenêtre principale
      //  _mainWindow = Application.Current.MainWindow;

        // COMMANDES NAVIGATION
        NavigateToDashboardCommand = new RelayCommand(() =>
        {
            CurrentView = new DashboardView(_backend);
        });

        NavigateToChatCommand = new RelayCommand(() =>
        {
            var panel = new ChatBotPanel();
            panel.DataContext = ChatBotViewModel;  // ← fix principal
            CurrentView = panel;
            // CurrentView = new ChatBotPanel();
        });

        NavigateToProcessesCommand = new RelayCommand(() =>
        {
            EventsViewModel.FilterMode = EventFilterMode.Process;
            var view = new EventsView();
            view.DataContext = EventsViewModel;
            CurrentView = view;
        });

        NavigateToNetworkCommand = new RelayCommand(() =>
        {
            EventsViewModel.FilterMode = EventFilterMode.Network;
            var view = new EventsView();
            view.DataContext = EventsViewModel;
            CurrentView = view;
        });

        NavigateToLogsCommand = new RelayCommand(() =>
        {
            EventsViewModel.FilterMode = EventFilterMode.All;
            var view = new EventsView();
            view.DataContext = EventsViewModel;
            CurrentView = view;
        });

        NavigateToGraphCommand = new RelayCommand(() =>
        {
            var view = new GraphView();
            view.DataContext = GraphViewModel;
            CurrentView = view;
        });

        // COMMANDES DE CONTRÔLE DE FENÊTRE
     //   MinimizeWindowCommand = new RelayCommand(MinimizeWindow);
      //  MaximizeWindowCommand = new RelayCommand(MaximizeWindow);
      //  CloseWindowCommand = new RelayCommand(CloseWindow);

        // VIEW PAR DÉFAUT
        CurrentView = new DashboardView(_backend);

        StartBackendCommand = new AsyncRelayCommand(StartBackendAsync, () => !IsBackendRunning);
        StopBackendCommand = new AsyncRelayCommand(StopBackendAsync, () => IsBackendRunning);
        RefreshCommand = new AsyncRelayCommand(RefreshAllAsync, () => IsBackendRunning);

        _ = StartBackendAsync();
    }

    public object CurrentView
    {
        get => _currentView;
        set => SetProperty(ref _currentView, value);
    }

    public bool IsBackendRunning
    {
        get => _isBackendRunning;
        set
        {
            if (SetProperty(ref _isBackendRunning, value))
            {
                (StartBackendCommand as AsyncRelayCommand)?.NotifyCanExecuteChanged();
                (StopBackendCommand as AsyncRelayCommand)?.NotifyCanExecuteChanged();
                (RefreshCommand as AsyncRelayCommand)?.NotifyCanExecuteChanged();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    // Commandes de navigation
    public ICommand NavigateToDashboardCommand { get; }
    public ICommand NavigateToChatCommand { get; }
    public ICommand NavigateToProcessesCommand { get; }
    public ICommand NavigateToNetworkCommand { get; }
    public ICommand NavigateToLogsCommand { get; }
    public ICommand NavigateToGraphCommand { get; }

    // Commandes de contrôle de fenêtre
    //public ICommand MinimizeWindowCommand { get; }
    //public ICommand MaximizeWindowCommand { get; }
   // public ICommand CloseWindowCommand { get; }

    // Commandes backend
    public ICommand StartBackendCommand { get; }
    public ICommand StopBackendCommand { get; }
    public ICommand RefreshCommand { get; }

    // ============================================//
    // 🪟 MÉTHODES DE CONTRÔLE DE FENÊTRE          //
    // ============================================//

    /// <summary>
    /// Permet de déplacer la fenêtre (DragMove)
    /// </summary>
   /* public void DragWindow()
    {
        _mainWindow.DragMove();
    }*/

   /* private void MinimizeWindow()
    {
        _mainWindow.WindowState = WindowState.Minimized;
    }

    private void MaximizeWindow()
    {
        _mainWindow.WindowState = _mainWindow.WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void CloseWindow()
    {
        _mainWindow.Close();
    }
   */
    // ============================================//
    // 🔧 MÉTHODES BACKEND                         //
    // ============================================//

    private async Task StartBackendAsync()
    {
        try
        {
            StatusMessage = "Démarrage du backend...";
            await _backend.StartBackendAsync();
            IsBackendRunning = true;
            StatusMessage = "Backend démarré";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Erreur : {ex.Message}";
            IsBackendRunning = false;
        }
    }

    private async Task StopBackendAsync()
    {
        try
        {
            StatusMessage = "Arrêt du backend...";
            await _backend.StopBackendAsync();
            IsBackendRunning = false;
            StatusMessage = "Backend arrêté.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Erreur : {ex.Message}";
        }
    }

    private async Task RefreshAllAsync()
    {
        try
        {
            await Task.WhenAll(
                AlertListViewModel.LoadAsync(),
                GraphViewModel.LoadAsync(),
                EventsViewModel.LoadAsync());
            StatusMessage = $"Mis à jour : {DateTime.Now:HH:mm:ss}";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Erreur rafraîchissement : {ex.Message}";
        }
    }
}