using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.Infrastructure.Services;

public sealed class NamedPipeBackendBridge : IBackendBridge, IDisposable
{
    private readonly string _pipeName;
    private readonly string _serverName;

 
    private readonly SemaphoreSlim _cacheLock = new SemaphoreSlim(1, 1);
    private NamedPipeClientStream? _persistentClient;
    private readonly SemaphoreSlim _lock = new SemaphoreSlim(1, 1);
    private bool _disposed = false;
    private System.Diagnostics.Process? _backendProcess;

    private bool _isStopping = false;
    private GraphStats? _cachedStats;
    private List<Alert>? _cachedAlerts;
    private List<ResponseAction>? _cachedResponses;
    private GraphSnapshot? _cachedSnapshot;
    private DateTime _lastStatsCacheUpdate = DateTime.MinValue;
    private DateTime _lastAlertsCacheUpdate = DateTime.MinValue;
    private DateTime _lastResponsesCacheUpdate = DateTime.MinValue;
    private DateTime _lastSnapshotCacheUpdate = DateTime.MinValue;
    private readonly TimeSpan _cacheExpiry = TimeSpan.FromMilliseconds(1000);  
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter(), new TolerantDateTimeConverter() },
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Skip
    };

    public NamedPipeBackendBridge(string pipeName = "MyEDR.Backend", string serverName = ".")
    {
        _pipeName = pipeName;
        _serverName = serverName;
    }

    // ═══════════════════════════════════════════════════════════════
    // GARANTIT UNE CONNEXION PERSISTANTE (thread-safe)
    // ═══════════════════════════════════════════════════════════════
    private async Task EnsureConnectedAsync(CancellationToken ct)
    {
        if (_persistentClient != null && _persistentClient.IsConnected)
            return;

        await _lock.WaitAsync(ct);
        try
        {
            if (_persistentClient != null && _persistentClient.IsConnected)
                return;

            _persistentClient?.Dispose();
            _persistentClient = null;

            var client = new NamedPipeClientStream(
                _serverName, _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

            await client.ConnectAsync(3000, ct);
            client.ReadMode = PipeTransmissionMode.Byte;
            _persistentClient = client;

            Console.WriteLine($"[IPC] (Re)connecté à {DateTime.Now:HH:mm:ss}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] Échec connexion: {ex.Message}");
            throw;
        }
        finally
        {
            _lock.Release();
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // ENVOI AVEC RETRY AUTO ET RECONNEXION
    // ═══════════════════════════════════════════════════════════════
    private async Task<IpcEnvelope> SendAsync(object request, CancellationToken cancellationToken)
    {
        const int maxRetries = 2;
        Exception? lastException = null;

        // Timeout global de 5 secondes
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(5000);

        for (int attempt = 0; attempt < maxRetries; attempt++)
        {
            try
            {
                await EnsureConnectedAsync(cts.Token);

                var json = JsonSerializer.Serialize(request, JsonOptions);
                var payload = Encoding.UTF8.GetBytes(json);

                await _lock.WaitAsync(cts.Token);
                try
                {
                    if (_persistentClient == null || !_persistentClient.IsConnected)
                        throw new InvalidOperationException("Connexion invalide");

                    await WriteFrameAsync(_persistentClient, payload, cts.Token);
                    var responseBytes = await ReadFrameAsync(_persistentClient, cts.Token);
                    var responseJson = Encoding.UTF8.GetString(responseBytes);

                    return JsonSerializer.Deserialize<IpcEnvelope>(responseJson, JsonOptions)
                           ?? new IpcEnvelope { Ok = false, Error = "invalid response" };
                }
                finally
                {
                    _lock.Release();
                }
            }
            catch (Exception ex) when (attempt < maxRetries - 1)
            {
                lastException = ex;
                _persistentClient?.Dispose();
                _persistentClient = null;
                await Task.Delay(100 * (attempt + 1), cts.Token);
            }
        }

        throw new InvalidOperationException($"Impossible de communiquer avec le backend après {maxRetries} tentatives", lastException);
    }

    // ═══════════════════════════════════════════════════════════════
    // START / STOP
    // ═══════════════════════════════════════════════════════════════

    public async Task StartBackendAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            _ = await SendAsync(new { cmd = "health" }, cancellationToken);
            Console.WriteLine("[IPC] Backend déjà en fonctionnement");
            return;
        }
        catch { }

        string exeName = "Backend_Core.exe";
        string currentDir = AppDomain.CurrentDomain.BaseDirectory;

        // Chemins relatifs (pas de hardcode)
        string[] paths =
        {
        // Chemin principal : remonter 5 niveaux depuis net8.0-windows/
        Path.GetFullPath(Path.Combine(currentDir, "..", "..", "..", "..", "..", "x64", "Debug", exeName)),
        
        // Fallback : même dossier que l'EXE
        Path.Combine(currentDir, exeName),
        
        // Fallback : dossier parent
        Path.Combine(currentDir, "..", exeName),
        
        // Fallback : remonter 2 niveaux
        Path.Combine(currentDir, "..", "..", exeName)
    };

        string? foundPath = null;
        foreach (var p in paths)
        {
            if (File.Exists(p))
            {
                foundPath = p;
                // Console.WriteLine($"[IPC] Backend trouvé: {foundPath}");
                break;
            }
        }

        if (foundPath == null)
            throw new InvalidOperationException("Le backend MyEDR est introuvable.");

        var startInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = foundPath,
            Arguments = "--console",
            //Arguments = "--hidden",
            UseShellExecute = true,
            Verb = "runas",
            //WindowStyle = System.Diagnostics.ProcessWindowStyle.Minimized
            WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden
        };

        _backendProcess = System.Diagnostics.Process.Start(startInfo);
        Console.WriteLine($"[IPC] Backend lancé depuis {foundPath}");

        for (int i = 0; i < 10; i++)
        {
            await Task.Delay(500, cancellationToken);
            try
            {
                _ = await SendAsync(new { cmd = "health" }, cancellationToken);
                Console.WriteLine("[IPC] Backend prêt !");
                return;
            }
            catch { }
        }

        throw new InvalidOperationException("Le backend n'a pas répondu dans les délais.");
    }

    public async Task StopBackendAsync(CancellationToken cancellationToken = default)
    {
        if (_isStopping)
            return;

        _isStopping = true;

        try
        {
            Console.WriteLine("[IPC] Arrêt backend demandé");

            // 1. envoyer shutdown IPC
            try
            {
                await SendAsync(new { cmd = "shutdown" }, cancellationToken);
                Console.WriteLine("[IPC] Shutdown envoyé");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[IPC] Shutdown IPC failed: {ex.Message}");
            }

            // 2. attendre fermeture propre
            if (_backendProcess != null)
            {
                bool exited = await Task.Run(() =>
                    _backendProcess.WaitForExit(5000),
                    cancellationToken);

                // 3. force kill si bloqué
                if (!exited)
                {
                    Console.WriteLine("[IPC] Backend ne répond pas -> Kill");

                    try
                    {
                        _backendProcess.Kill(true);
                        _backendProcess.WaitForExit(3000);
                    }
                    catch { }
                }
            }

            Console.WriteLine("[IPC] Backend arrêté");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] StopBackendAsync error: {ex.Message}");
        }
        finally
        {
            try
            {
                _persistentClient?.Dispose();
                _persistentClient = null;
            }
            catch { }
        }
    }
    public async Task<List<Alert>> GetRecentAlertsAsync(int count, CancellationToken cancellationToken = default)
    {
        // Fast path (pas de lock)
        if (_cachedAlerts != null && DateTime.UtcNow - _lastAlertsCacheUpdate < _cacheExpiry)
            return _cachedAlerts.Take(count).ToList();

        await _cacheLock.WaitAsync(cancellationToken);
        try
        {
            // Double-check sous lock
            if (_cachedAlerts != null && DateTime.UtcNow - _lastAlertsCacheUpdate < _cacheExpiry)
                return _cachedAlerts.Take(count).ToList();

            var envelope = await SendAsync(new { cmd = "get_recent_alerts", count }, cancellationToken);
            if (!envelope.Ok || envelope.Data.ValueKind == JsonValueKind.Undefined || envelope.Data.ValueKind == JsonValueKind.Null)
                return _cachedAlerts ?? new List<Alert>();

            var alerts = JsonSerializer.Deserialize<List<Alert>>(envelope.Data.GetRawText(), JsonOptions) ?? new List<Alert>();
            _cachedAlerts = alerts;
            _lastAlertsCacheUpdate = DateTime.UtcNow;
            return alerts;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    public async Task<List<ResponseAction>> GetRecentResponsesAsync(int count, CancellationToken cancellationToken = default)
    {
        if (_cachedResponses != null && DateTime.UtcNow - _lastResponsesCacheUpdate < _cacheExpiry)
            return _cachedResponses.Take(count).ToList();

        await _cacheLock.WaitAsync(cancellationToken);
        try
        {
            if (_cachedResponses != null && DateTime.UtcNow - _lastResponsesCacheUpdate < _cacheExpiry)
                return _cachedResponses.Take(count).ToList();

            var envelope = await SendAsync(new { cmd = "get_recent_responses", count }, cancellationToken);
            if (!envelope.Ok || envelope.Data.ValueKind == JsonValueKind.Undefined || envelope.Data.ValueKind == JsonValueKind.Null)
                return _cachedResponses ?? new List<ResponseAction>();

            var responses = JsonSerializer.Deserialize<List<ResponseAction>>(envelope.Data.GetRawText(), JsonOptions)
                            ?? new List<ResponseAction>();
            _cachedResponses = responses;
            _lastResponsesCacheUpdate = DateTime.UtcNow;
            return responses;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    public async Task<GraphSnapshot> GetGraphSnapshotAsync(CancellationToken cancellationToken = default)
    {
        // Fast path (pas de lock)
        if (_cachedSnapshot != null && DateTime.UtcNow - _lastSnapshotCacheUpdate < _cacheExpiry)
            return _cachedSnapshot;

        await _cacheLock.WaitAsync(cancellationToken);
        try
        {
            // Double-check sous lock
            if (_cachedSnapshot != null && DateTime.UtcNow - _lastSnapshotCacheUpdate < _cacheExpiry)
                return _cachedSnapshot;

            var envelope = await SendAsync(new { cmd = "get_graph_snapshot" }, cancellationToken);
            if (!envelope.Ok || envelope.Data.ValueKind == JsonValueKind.Undefined || envelope.Data.ValueKind == JsonValueKind.Null)
                return _cachedSnapshot ?? new GraphSnapshot();

            var snapshot = JsonSerializer.Deserialize<GraphSnapshot>(envelope.Data.GetRawText(), JsonOptions) ?? new GraphSnapshot();
            _cachedSnapshot = snapshot;
            _lastSnapshotCacheUpdate = DateTime.UtcNow;
            return snapshot;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    public async Task<GraphStats> GetGraphStatsAsync(CancellationToken cancellationToken = default)
    {
        // Fast path (pas de lock)
        if (_cachedStats != null && DateTime.UtcNow - _lastStatsCacheUpdate < _cacheExpiry)
            return _cachedStats;

        await _cacheLock.WaitAsync(cancellationToken);
        try
        {
            // Double-check sous lock
            if (_cachedStats != null && DateTime.UtcNow - _lastStatsCacheUpdate < _cacheExpiry)
                return _cachedStats;

            var envelope = await SendAsync(new { cmd = "get_graph_stats" }, cancellationToken);
            if (!envelope.Ok || envelope.Data.ValueKind == JsonValueKind.Undefined || envelope.Data.ValueKind == JsonValueKind.Null)
                return _cachedStats ?? new GraphStats();

            var stats = JsonSerializer.Deserialize<GraphStats>(envelope.Data.GetRawText(), JsonOptions) ?? new GraphStats();
            _cachedStats = stats;
            _lastStatsCacheUpdate = DateTime.UtcNow;
            return stats;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    public async Task<List<SecurityEventDto>> GetRecentEventsAsync(int count, CancellationToken cancellationToken = default)
    {
        try
        {
            var envelope = await SendAsync(new { cmd = "get_recent_events", count }, cancellationToken);

            if (!envelope.Ok ||
                envelope.Data.ValueKind == JsonValueKind.Undefined ||
                envelope.Data.ValueKind == JsonValueKind.Null)
                return new List<SecurityEventDto>();

            return JsonSerializer.Deserialize<List<SecurityEventDto>>(envelope.Data.GetRawText(), JsonOptions)
                   ?? new List<SecurityEventDto>();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] GetRecentEventsAsync error: {ex.Message}");
            return new List<SecurityEventDto>();
        }
    }

    public async Task<ProcessTree> GetProcessTreeAsync(
        string rootGuid,
        int maxDepth = 10,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var envelope = await SendAsync(
                new { cmd = "get_process_tree", root_guid = rootGuid, max_depth = maxDepth },
                cancellationToken);

            if (!envelope.Ok ||
                envelope.Data.ValueKind == JsonValueKind.Undefined ||
                envelope.Data.ValueKind == JsonValueKind.Null)
                return new ProcessTree();

            return JsonSerializer.Deserialize<ProcessTree>(envelope.Data.GetRawText(), JsonOptions)
                   ?? new ProcessTree();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] GetProcessTreeAsync error: {ex.Message}");
            return new ProcessTree();
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // PERSISTENCE — sauvegarde / restauration
    // ═══════════════════════════════════════════════════════════════

    public async Task<bool> SaveStateAsync(string filepath, CancellationToken cancellationToken = default)
    {
        try
        {
            Console.WriteLine($"[IPC] SaveStateAsync sending: filepath={filepath}");
          
            var envelope = await SendAsync(new { cmd = "save_state", filepath }, cancellationToken);
            Console.WriteLine($"[IPC] SaveStateAsync received: Ok={envelope.Ok}, Error={envelope.Error}");
            if (!envelope.Ok)
            {
                Console.WriteLine($"[IPC] SaveStateAsync échec: {envelope.Error}");
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] SaveStateAsync error: {ex.Message}");
            return false;
        }
    }

    public async Task<bool> LoadStateAsync(string filepath, CancellationToken cancellationToken = default)
    {
        try
        {
            var envelope = await SendAsync(new { cmd = "load_state", filepath }, cancellationToken);
            if (!envelope.Ok)
            {
                Console.WriteLine($"[IPC] LoadStateAsync échec: {envelope.Error}");
                return false;
            }

            // Le graphe vient de changer côté backend → on invalide le cache
            // pour que les prochains GetGraphSnapshot/GetGraphStats relisent.
            await InvalidateCacheAsync(cancellationToken);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] LoadStateAsync error: {ex.Message}");
            return false;
        }
    }

    public async Task<bool> IncrementalBackupAsync(
        string backupPath,
        ulong sinceTimestamp,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var envelope = await SendAsync(
                new { cmd = "incremental_backup", backup_path = backupPath, since_timestamp = sinceTimestamp },
                cancellationToken);

            if (!envelope.Ok)
            {
                Console.WriteLine($"[IPC] IncrementalBackupAsync échec: {envelope.Error}");
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] IncrementalBackupAsync error: {ex.Message}");
            return false;
        }
    }

    public async Task<bool> RestoreFromBackupAsync(
        string backupPath,
        ulong timestamp,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var envelope = await SendAsync(
                new { cmd = "restore_from_backup", backup_path = backupPath, timestamp },
                cancellationToken);

            if (!envelope.Ok)
            {
                Console.WriteLine($"[IPC] RestoreFromBackupAsync échec: {envelope.Error}");
                return false;
            }

            await InvalidateCacheAsync(cancellationToken);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[IPC] RestoreFromBackupAsync error: {ex.Message}");
            return false;
        }
    }

    // Force la prochaine lecture à passer par le pipe (utile après load/restore)
    private async Task InvalidateCacheAsync(CancellationToken ct)
    {
        await _cacheLock.WaitAsync(ct);
        try
        {
            _cachedSnapshot = null;
            _cachedStats = null;
            _cachedAlerts = null;
            _cachedResponses = null;
            _lastSnapshotCacheUpdate = DateTime.MinValue;
            _lastStatsCacheUpdate = DateTime.MinValue;
            _lastAlertsCacheUpdate = DateTime.MinValue;
            _lastResponsesCacheUpdate = DateTime.MinValue;
        }
        finally
        {
            _cacheLock.Release();
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // FRAMING — longueur 4 octets little-endian + payload UTF-8
    // ═══════════════════════════════════════════════════════════════

    private static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken ct)
    {
        var lenBytes = BitConverter.GetBytes((uint)payload.Length);
        if (!BitConverter.IsLittleEndian)
            Array.Reverse(lenBytes);

        await stream.WriteAsync(lenBytes, 0, lenBytes.Length, ct);
        await stream.WriteAsync(payload, 0, payload.Length, ct);
        await stream.FlushAsync(ct);
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        var lenBytes = await ReadExactAsync(stream, 4, ct);
        if (!BitConverter.IsLittleEndian)
            Array.Reverse(lenBytes);

        var len = BitConverter.ToUInt32(lenBytes, 0);
        if (len == 0 || len > 8 * 1024 * 1024)
            throw new InvalidOperationException($"Invalid IPC frame length: {len}");

        return await ReadExactAsync(stream, (int)len, ct);
    }

    private static async Task<byte[]> ReadExactAsync(Stream stream, int size, CancellationToken ct)
    {
        var buffer = new byte[size];
        var readTotal = 0;

        while (readTotal < size)
        {
            var read = await stream.ReadAsync(buffer, readTotal, size - readTotal, ct);
            if (read == 0)
                throw new EndOfStreamException("Backend fermé prématurément pendant la lecture");
            readTotal += read;
        }

        return buffer;
    }


    private sealed class IpcEnvelope
    {
        public bool Ok { get; set; }
        public string? Error { get; set; }
        public JsonElement Data { get; set; }
    }

   
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _persistentClient?.Dispose();
        _lock?.Dispose();
    }
}