namespace MyEDR.Core.Models;

public enum AlertSeverity
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

public sealed class Alert
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    //public string RuleId { get; set; } = string.Empty;  //id de rule : R001
    public string RuleName { get; set; } = string.Empty; //NOM DE PATTERN
    public string Description { get; set; } = string.Empty;
    public AlertSeverity Severity { get; set; } = AlertSeverity.Low;

    public string MitreTactic { get; set; } = string.Empty;
    public string MitreTechnique { get; set; } = string.Empty;


    public double FinalScore { get; set; }
    public double RuleScore { get; set; }
    public double PatternScore { get; set; }
    public double MlScore { get; set; }


    public double Score { get; set; }  // Gardé pour compatibilité
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    public string ProcessGuid { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = new();

    // ========== CHAMP AJOUTÉ ==========
    public List<string> Sources { get; set; } = new();
    public string RuleId { get; set; } = string.Empty;
    public Dictionary<string, object> Metrics { get; set; } = new();
    // ==================================
}