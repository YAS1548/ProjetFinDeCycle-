using MyEDR.Core.Models;

namespace MyEDR.Core.Interfaces;

public interface IGraphService
{
    Task<GraphSnapshot> GetGraphSnapshotAsync(CancellationToken cancellationToken = default);
    Task<GraphStats> GetGraphStatsAsync(CancellationToken cancellationToken = default);
    Task<GraphSnapshot> GetFullGraphSnapshotAsync(CancellationToken cancellationToken = default);
}