namespace MyEDR.Core.Models;

using System.Text.Json.Serialization;
public enum NodeType
{
    Process = 0,
    Network = 1,
    File = 2,
    Registry = 3
}

public sealed class Node
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public NodeType Type { get; set; } = NodeType.Process;
    public string Name { get; set; } = string.Empty;
    public int Pid { get; set; }
    public DateTime FirstSeen { get; set; } = DateTime.UtcNow;
    public DateTime LastSeen { get; set; } = DateTime.UtcNow;
    public Dictionary<string, double> Metrics { get; set; } = new(); 
    public int Connections { get; set; }
    [JsonPropertyName("process_guid")]
    public string ProcessGuid { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = new();
}

