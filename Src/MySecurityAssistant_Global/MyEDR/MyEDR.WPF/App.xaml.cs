using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using MyEDR.Core.Interfaces;
using MyEDR.Infrastructure.Services;
using MyEDR.WPF.ViewModels;

namespace MyEDR.WPF;

public partial class App : Application
{
    private ServiceProvider? _serviceProvider;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var services = new ServiceCollection();
        ConfigureServices(services);
        _serviceProvider = services.BuildServiceProvider();

        // Force la création du ChatBotViewModel AVANT que MainViewModel
        // appelle StartBackendAsync → RefreshAllAsync → LoadAsync → Publish
        _serviceProvider.GetRequiredService<ChatBotViewModel>();
        _serviceProvider.GetRequiredService<AlertPollingService>();

        var mainWindow = new MainWindow(
     _serviceProvider.GetRequiredService<MainViewModel>(),
     _serviceProvider.GetRequiredService<IBackendBridge>()
 );

        mainWindow.Show();
    }

    private void ConfigureServices(IServiceCollection services)
    {
        // ═══════════════════════════════════════════════════════
        // Infrastructure - Backend
        // ═══════════════════════════════════════════════════════

        // Utilise NamedPipeBackendBridge pour communiquer avec le backend C++
        services.AddSingleton<IBackendBridge, NamedPipeBackendBridge>();

        // ═══════════════════════════════════════════════════════
        // Infrastructure - Services
        // ═══════════════════════════════════════════════════════
        services.AddSingleton<AlertPollingService>();
        services.AddSingleton<IAlertService, AlertService>();
        services.AddSingleton<IGraphService, GraphService>();
        services.AddSingleton<TimelineService>();

        services.AddSingleton<ScenarioLoader>(sp =>
        {
            var loader = new ScenarioLoader();

            System.Diagnostics.Debug.WriteLine($"[SCENARIO] Répertoire courant : {System.IO.Directory.GetCurrentDirectory()}");
            System.Diagnostics.Debug.WriteLine($"[SCENARIO] Chemin testé : {System.IO.Path.GetFullPath("chatbot_recommendations.json")}");

            bool ok = loader.Load("chatbot_recommendations.json");
            System.Diagnostics.Debug.WriteLine($"[SCENARIO] Chargé : {ok}");
            return loader;
        });


        /*services.AddSingleton<ScenarioLoader>(sp =>
        {
            var loader = new ScenarioLoader();
            // chemin vers ton JSON — adapte si nécessaire
            loader.Load("chatbot_recommendations.json");
            return loader;
        });*/

        services.AddSingleton<ChatBotViewModel>();
        services.AddSingleton<MainViewModel>();
        services.AddSingleton<AlertListViewModel>();
        services.AddSingleton<GraphViewModel>();
        services.AddSingleton<EventsViewModel>();
        // ═══════════════════════════════════════════════════════
        // ViewModels
        // ═══════════════════════════════════════════════════════
        services.AddSingleton<ChatBotViewModel>();  // ← singleton important
        services.AddSingleton<MainViewModel>();
        services.AddSingleton<AlertListViewModel>();
        services.AddSingleton<GraphViewModel>();
        services.AddSingleton<EventsViewModel>();
    
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _serviceProvider?.GetService<AlertPollingService>()?.Dispose(); // nettoyage
        _serviceProvider?.Dispose();
        base.OnExit(e);
    }
}
