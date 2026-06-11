namespace MyEDR.Core.Models;

/// <summary>
/// Statistiques globales du graphe de corrélation.
/// Contient à la fois les données techniques (pour debug/expert)
/// et les données simplifiées (pour l'utilisateur final).
/// </summary>
public sealed class GraphStats
{
    // ═══════════════════════════════════════════════════════
    // DONNÉES TECHNIQUES (pour backend/mode expert)
    // ═══════════════════════════════════════════════════════

    public int TotalNodes { get; set; }
    public int TotalEdges { get; set; }

    public int ProcessNodes { get; set; }
    public int NetworkNodes { get; set; }
    public int FileNodes { get; set; }
    public int RegistryNodes { get; set; }

    public long EventsProcessed { get; set; }
    public int AlertsGenerated { get; set; }
    public int ActiveAlerts { get; set; }
    public int AlertsLastHour { get; set; }
    public int CriticalThreats { get; set; }
    public int UnresolvedAlerts { get; set; }
    public int SuspiciousProcesses { get; set; }
    public int UnusualPorts { get; set; }
    
    
    
   

    // ═══════════════════════════════════════════════════════
    // DONNÉES UTILISATEUR (pour dashboard principal)
    // ═══════════════════════════════════════════════════════

    /// <summary>
    /// Score de sécurité global (0-100).
    /// 100 = Aucune menace, 0 = Critique.
    /// </summary>
    public int SecurityScore { get; set; } = 100;

    /// <summary>
    /// Statut en texte : "Protégé", "Attention", "Critique".
    /// </summary>
    public string SecurityStatus { get; set; } = "Protégé";

    /// <summary>
    /// Nombre de menaces bloquées aujourd'hui.
    /// </summary>
    public int ThreatsBlockedToday { get; set; }

    public DateTime LastUpdated { get; set; } = DateTime.UtcNow;
}