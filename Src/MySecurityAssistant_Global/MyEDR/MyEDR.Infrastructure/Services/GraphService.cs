using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.Infrastructure.Services;

public sealed class GraphService : IGraphService
{
    private readonly IBackendBridge _backend;

    public GraphService(IBackendBridge backend)
    {
        _backend = backend;
    }
    public Task<GraphStats> GetGraphStatsAsync(CancellationToken cancellationToken = default)
    {
        return _backend.GetGraphStatsAsync(cancellationToken);
    }

    public Task<GraphSnapshot> GetGraphSnapshotAsync(CancellationToken cancellationToken = default)
    {
        return _backend.GetGraphSnapshotAsync(cancellationToken);
    }
    public async Task<GraphSnapshot> GetFullGraphSnapshotAsync(CancellationToken cancellationToken = default)
    {
        
        return await _backend.GetGraphSnapshotAsync(cancellationToken);
    }
}