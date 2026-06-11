namespace MyEDR.Core.Models;

public sealed class Edge
{
    public string From { get; set; } = string.Empty;
    public string To { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public double Confidence { get; set; }
}

