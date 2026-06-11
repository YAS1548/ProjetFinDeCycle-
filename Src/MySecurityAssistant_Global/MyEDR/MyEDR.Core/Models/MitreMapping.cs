namespace MyEDR.Core.Models;

/// <summary>
/// Correspondance MITRE ATT&CK pour enrichir les alertes.
/// </summary>
public sealed class MitreMapping
{
    public string TacticId { get; set; } = string.Empty;
    public string TacticName { get; set; } = string.Empty;

    public string TechniqueId { get; set; } = string.Empty;
    public string TechniqueName { get; set; } = string.Empty;

    public string? SubTechniqueId { get; set; }

    public string Description { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
}

/// <summary>
/// Dictionnaire des techniques MITRE les plus courantes.
/// </summary>
public static class MitreMappings
{
    public static readonly Dictionary<string, MitreMapping> CommonMappings = new()
    {
        ["T1059"] = new MitreMapping
        {
            TacticId = "TA0002",
            TacticName = "Execution",
            TechniqueId = "T1059",
            TechniqueName = "Command and Scripting Interpreter",
            Description = "Les attaquants abusent des interpréteurs de commandes (cmd, PowerShell).",
            Url = "https://attack.mitre.org/techniques/T1059/"
        },

        ["T1055"] = new MitreMapping
        {
            TacticId = "TA0005",
            TacticName = "Defense Evasion",
            TechniqueId = "T1055",
            TechniqueName = "Process Injection",
            Description = "Les attaquants injectent du code dans d'autres processus pour se cacher.",
            Url = "https://attack.mitre.org/techniques/T1055/"
        },

        ["T1071"] = new MitreMapping
        {
            TacticId = "TA0011",
            TacticName = "Command and Control",
            TechniqueId = "T1071",
            TechniqueName = "Application Layer Protocol",
            Description = "Communication avec un serveur C2 via HTTP/HTTPS.",
            Url = "https://attack.mitre.org/techniques/T1071/"
        }
    };
}