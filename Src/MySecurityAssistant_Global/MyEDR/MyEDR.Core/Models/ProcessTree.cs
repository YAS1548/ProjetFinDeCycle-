namespace MyEDR.Core.Models;

/// <summary>
/// Arbre de processus (parent → enfants) pour visualiser les chaînes d'exécution.
/// </summary>
public sealed class ProcessTree
{
    public string ProcessGuid { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public uint Pid { get; set; }
    public string ParentGuid { get; set; } = string.Empty;

    /// <summary>
    /// Liste des processus enfants.
    /// </summary>
    public List<ProcessTree> Children { get; set; } = new();

    /// <summary>
    /// Profondeur dans l'arbre (0 = racine).
    /// </summary>
    public int Depth { get; set; }

    public List<string> Tags { get; set; } = new();
}