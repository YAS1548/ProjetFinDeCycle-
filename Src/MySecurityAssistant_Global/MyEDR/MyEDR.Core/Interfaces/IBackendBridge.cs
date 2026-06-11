using MyEDR.Core.Models;

namespace MyEDR.Core.Interfaces;

public interface IBackendBridge
{
    Task StartBackendAsync(CancellationToken cancellationToken = default);
    Task StopBackendAsync(CancellationToken cancellationToken = default);

    Task<List<Alert>> GetRecentAlertsAsync(int count, CancellationToken cancellationToken = default);
    Task<List<ResponseAction>> GetRecentResponsesAsync(int count, CancellationToken cancellationToken = default);
    Task<GraphSnapshot> GetGraphSnapshotAsync(CancellationToken cancellationToken = default);
    Task<List<SecurityEventDto>> GetRecentEventsAsync(int count, CancellationToken cancellationToken = default);

    //  Récupérer les statistiques
    Task<GraphStats> GetGraphStatsAsync(CancellationToken cancellationToken = default);

    // Récupérer l'arbre de processus
    Task<ProcessTree> GetProcessTreeAsync(string rootGuid, int maxDepth = 10, CancellationToken cancellationToken = default);

   

    /// <summary>
    /// Sauvegarde l'état complet du graphe de corrélation (nœuds + arêtes + métriques).
    /// Côté backend, deux fichiers sont créés : {filepath}.graph.bin (binaire) et {filepath}.meta.json.
    /// </summary>
    /// <param name="filepath">Chemin de base SANS extension (ex: "C:\\snapshots\\snap1").</param>
    Task<bool> SaveStateAsync(string filepath, CancellationToken cancellationToken = default);

    /// <summary>
    /// Restaure l'état du graphe à partir d'une sauvegarde précédente.
    /// </summary>
    /// <param name="filepath">Même chemin de base utilisé lors de SaveStateAsync.</param>
    Task<bool> LoadStateAsync(string filepath, CancellationToken cancellationToken = default);

    /// <summary>
    /// Sauvegarde incrémentale : n'écrit que les nœuds/arêtes modifiés depuis sinceTimestamp.
    /// </summary>
    Task<bool> IncrementalBackupAsync(string backupPath, ulong sinceTimestamp, CancellationToken cancellationToken = default);

    /// <summary>
    /// Restaure le graphe à un instant donné depuis une sauvegarde incrémentale.
    /// </summary>
    Task<bool> RestoreFromBackupAsync(string backupPath, ulong timestamp, CancellationToken cancellationToken = default);
}