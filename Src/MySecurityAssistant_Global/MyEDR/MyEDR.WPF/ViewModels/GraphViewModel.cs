using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.WPF.ViewModels;

public sealed partial class GraphViewModel : ObservableObject, IDisposable
{
    private readonly IGraphService _graphService;
    private readonly IBackendBridge _backend;        //  pour la persistence
    private readonly DispatcherTimer _refreshTimer;
    private int _loadCounter = 0;
    // ═════════════════════════════════════════════════════════════════
    // PARAMÈTRES DE FILTRAGE
    // ═════════════════════════════════════════════════════════════════

    /// <summary>Nombre max de nœuds affichés. Au-delà ça devient illisible.</summary>
    private const int MAX_NODES = 50;

    /// <summary>Nombre max d'arêtes affichées (proportionnel aux nœuds).</summary>
    private const int MAX_EDGES = 80;

    /// <summary>
    /// Process système Windows hyper-bruyants à masquer du graphe par défaut.
    /// Ils créent des centaines de nœuds sans intérêt analytique.
    /// </summary>
    private static readonly HashSet<string> NoiseProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "conhost.exe", "RuntimeBroker.exe", "dllhost.exe",
        "csrss.exe", "wininit.exe", "smss.exe", "fontdrvhost.exe",
        "dwm.exe", "lsass.exe", "services.exe", "winlogon.exe",
        "SearchIndexer.exe", "SearchProtocolHost.exe", "SearchFilterHost.exe",
        "audiodg.exe", "spoolsv.exe", "WmiPrvSE.exe", "WUDFHost.exe",
        "sihost.exe", "taskhostw.exe", "ctfmon.exe", "ShellExperienceHost.exe",
    };

    public ObservableCollection<Node> Nodes { get; } = new();
    public ObservableCollection<Edge> Edges { get; } = new();

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string _statusText = "Prêt.";
    [ObservableProperty] private int _nodeCount;
    [ObservableProperty] private int _edgeCount;
    [ObservableProperty] private int _securityScore = 100;
    [ObservableProperty] private string _securityStatus = "Protégé";
    [ObservableProperty] private bool _isPersisting;   // pour désactiver les boutons pendant l'op

    // Toggle exposable à la UI : si l'utilisateur veut tout voir
    [ObservableProperty] private bool _hideNoise = true;

    // ═════════════════════════════════════════════════════════════════
    // COMMANDES PERSISTENCE — bindables depuis GraphView.xaml
    // ═════════════════════════════════════════════════════════════════
    public IAsyncRelayCommand SaveStateCommand { get; }
    public IAsyncRelayCommand LoadStateCommand { get; }

    public GraphViewModel(IGraphService graphService, IBackendBridge backend)
    {
        _graphService = graphService;
        _backend = backend;

        SaveStateCommand = new AsyncRelayCommand(SaveStateAsync, () => !IsPersisting);
        LoadStateCommand = new AsyncRelayCommand(LoadStateAsync, () => !IsPersisting);

        _refreshTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(5)
        };
        _refreshTimer.Tick += async (_, _) =>
        {
            if (Interlocked.Exchange(ref _loadCounter, 1) == 1)
                return;  // déjà en cours → on skip
            try
            {
                await LoadAsync();
            }
            finally
            {
                Interlocked.Exchange(ref _loadCounter, 0);
            }
        };
        _refreshTimer.Start();
    }

    // Notifie les boutons quand IsPersisting change (généré par CommunityToolkit)
    partial void OnIsPersistingChanged(bool value)
    {
        SaveStateCommand.NotifyCanExecuteChanged();
        LoadStateCommand.NotifyCanExecuteChanged();
    }

    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        if (IsLoading) return;
        IsLoading = true;

        try
        {
            var snapshot = await _graphService.GetGraphSnapshotAsync(cancellationToken);
            var stats = await _graphService.GetGraphStatsAsync(cancellationToken);

            SecurityScore = stats.SecurityScore;
            SecurityStatus = stats.SecurityStatus;

            // ═════════════════════════════════════════════════════════
            // FILTRAGE & LIMITATION
            // ═════════════════════════════════════════════════════════

            IEnumerable<Node> filteredNodes = snapshot.Nodes ?? new List<Node>();

            if (HideNoise)
            {
                filteredNodes = filteredNodes.Where(n =>
                    !NoiseProcesses.Contains(n.Name ?? string.Empty));
            }

            // Tri : les plus récents d'abord, puis on coupe à MAX_NODES
            var topNodes = filteredNodes
                .OrderByDescending(n => n.LastSeen)
                .Take(MAX_NODES)
                .ToList();

            var keptIds = new HashSet<string>(topNodes.Select(n => n.Id));

            // Ne garde que les arêtes dont LES DEUX extrémités sont gardées
            var topEdges = (snapshot.Edges ?? new List<Edge>())
                .Where(e => keptIds.Contains(e.From) && keptIds.Contains(e.To))
                .Take(MAX_EDGES)
                .ToList();

            // Update incrémental — pas de Clear/Refill = pas de flicker
            MergeInto(Nodes, topNodes, n => n.Id);
            MergeInto(Edges, topEdges, e => $"{e.From}|{e.To}|{e.Action}");

            NodeCount = Nodes.Count;
            EdgeCount = Edges.Count;

            int total = snapshot.Nodes?.Count ?? 0;
            StatusText = NodeCount == 0
                ? "En attente de données du backend..."
                : $"{NodeCount}/{total} nœuds affichés (top récents) · {EdgeCount} arêtes.";

            Debug.WriteLine($"[GRAPH-VM] Loaded {NodeCount}/{total} nodes, {EdgeCount} edges");
        }
        catch (Exception ex)
        {
            StatusText = $"Erreur : {ex.Message}";
            Debug.WriteLine($"[GRAPH-VM] Erreur: {ex.Message}");
        }
        finally
        {
            IsLoading = false;
        }
    }

    private static void MergeInto<T>(
        ObservableCollection<T> target,
        IEnumerable<T> source,
        Func<T, string> keyFn)
    {
        var sourceList = source.ToList();
        var newKeys = new HashSet<string>(sourceList.Select(keyFn));

        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (!newKeys.Contains(keyFn(target[i])))
                target.RemoveAt(i);
        }

        var existingKeys = new HashSet<string>(target.Select(keyFn));
        foreach (var item in sourceList)
        {
            if (!existingKeys.Contains(keyFn(item)))
                target.Add(item);
        }
    }

    // ═════════════════════════════════════════════════════════════════
    // PERSISTENCE — Save / Load du graphe
    // ═════════════════════════════════════════════════════════════════

    private async Task SaveStateAsync()
    {
        var dlg = new SaveFileDialog
        {
            Title = "Sauvegarder l'état du graphe",
            Filter = "MyEDR snapshot|*.bin|Tous fichiers|*.*",
            FileName = $"snapshot_{DateTime.Now:yyyyMMdd_HHmmss}.bin",
            AddExtension = true,
            DefaultExt = ".bin"
        };

        if (dlg.ShowDialog() != true)
        {
            StatusText = "Sauvegarde annulée.";
            return;
        }

        // Le backend ajoute lui-même ".graph.bin" et ".meta.json".
        // On lui passe donc le chemin SANS extension.
        string basePath = System.IO.Path.Combine(
            System.IO.Path.GetDirectoryName(dlg.FileName) ?? "",
            System.IO.Path.GetFileNameWithoutExtension(dlg.FileName));

        IsPersisting = true;
        StatusText = "💾 Sauvegarde en cours...";
        try
        {
            bool ok = await _backend.SaveStateAsync(basePath);
            StatusText = ok
                ? $"✅ Sauvegardé : {System.IO.Path.GetFileName(basePath)}.graph.bin"
                : "❌ Échec de la sauvegarde.";
        }
        catch (Exception ex)
        {
            StatusText = $"Erreur sauvegarde : {ex.Message}";
        }
        finally
        {
            IsPersisting = false;
        }
    }

    private async Task LoadStateAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Charger un état du graphe",
            Filter = "MyEDR snapshot|*.bin|Tous fichiers|*.*"
        };

        if (dlg.ShowDialog() != true)
        {
            StatusText = "Chargement annulé.";
            return;
        }

        // Reconstituer le chemin de base (sans extension)
        string selected = dlg.FileName;
        string basePath;
        if (selected.EndsWith(".graph.bin", StringComparison.OrdinalIgnoreCase))
            basePath = selected.Substring(0, selected.Length - ".graph.bin".Length);
        else
            basePath = System.IO.Path.Combine(
                System.IO.Path.GetDirectoryName(selected) ?? "",
                System.IO.Path.GetFileNameWithoutExtension(selected));

        IsPersisting = true;
        StatusText = "📂 Chargement en cours...";
        try
        {
            bool ok = await _backend.LoadStateAsync(basePath);
            if (ok)
            {
                StatusText = "✅ État restauré, mise à jour de l'affichage...";
                // Force un reload immédiat pour refléter le nouvel état
                await LoadAsync();
            }
            else
            {
                StatusText = "❌ Échec du chargement.";
            }
        }
        catch (Exception ex)
        {
            StatusText = $"Erreur chargement : {ex.Message}";
        }
        finally
        {
            IsPersisting = false;
        }
    }

    public void Dispose()
    {
        _refreshTimer.Stop();
    }
}