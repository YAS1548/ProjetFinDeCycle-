namespace MyEDR.Core.Models;

public sealed class ResponseAction
{
    public string Id { get; set; } = string.Empty;
    public string AlertId { get; set; } = string.Empty;
    public string TriggerGuid { get; set; } = string.Empty;
    public string SelectedRootGuid { get; set; } = string.Empty;
    public List<string> TargetGuids { get; set; } = new();
    public List<int> TargetPids { get; set; } = new();
    public string Strategy { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public double FinalScore { get; set; }
    public double KillChainProgression { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public bool DryRun { get; set; }
    public bool Success { get; set; }
}
