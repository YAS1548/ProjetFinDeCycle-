namespace MyEDR.Core.Models;

public sealed class BehavioralFeatures
{
    public double GraphCentrality { get; set; }
    public double BetweennessCentrality { get; set; }
    public double ClusteringCoefficient { get; set; }
    public double EventBurstScore { get; set; }
    public double PeriodicityScore { get; set; }
    public double TimeAnomalyScore { get; set; }
    public double KillChainProgression { get; set; }
    public double FileEntropyChange { get; set; }
    public double NetworkDiversity { get; set; }
    public double RegistryTamperingScore { get; set; }
}

