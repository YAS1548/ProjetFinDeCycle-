namespace MyEDR.Core.Models;

public sealed class GraphSnapshot
{
    public List<Node> Nodes { get; set; } = new();
    public List<Edge> Edges { get; set; } = new();
    public bool Truncated { get; set; } = false;
}

