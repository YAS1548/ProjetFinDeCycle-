/*using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;

namespace MyEDR.Infrastructure.Services;

public sealed class MockBackendBridge : IBackendBridge
{
    private readonly object _lock = new();
    private readonly Random _random = new();

    private bool _running;
    private List<Alert> _alerts = new();
    private List<Node> _nodes = new();
    private List<Edge> _edges = new();

    private static readonly string[] RuleNames =
    [
        "Suspicious Process Spawn",
        "Registry Tampering Detected",
        "Network Beaconing Pattern",
        "Privilege Escalation Attempt",
        "Unusual File Write",
        "LOLBIN Behavior Detected"
    ];

    public Task StartBackendAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_running)
                return Task.CompletedTask;

            _running = true;
            SeedGraph();
            SeedAlerts();
        }

        return Task.CompletedTask;
    }

    public Task StopBackendAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _running = false;
            _alerts.Clear();
        }

        return Task.CompletedTask;
    }

    public Task<List<Alert>> GetRecentAlertsAsync(int count, CancellationToken cancellationToken = default)
    {
        if (count <= 0)
            return Task.FromResult(new List<Alert>());

        lock (_lock)
        {
            EnsureRunning();
            GenerateMoreAlerts();

            var now = DateTime.UtcNow;
            foreach (var a in _alerts)
            {
                if (now - a.Timestamp > TimeSpan.FromMinutes(30))
                    a.Timestamp = a.Timestamp; // keep stable
            }

            var ordered = _alerts
                .OrderByDescending(a => a.Timestamp)
                .Take(count)
                .ToList();

            return Task.FromResult(ordered);
        }
    }

    public Task<GraphSnapshot> GetGraphSnapshotAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            EnsureRunning();

            // Update LastSeen to simulate activity.
            var now = DateTime.UtcNow;
            foreach (var node in _nodes)
                node.LastSeen = now;

            // Shallow copy is fine for UI snapshot.
            var snapshot = new GraphSnapshot
            {
                Nodes = _nodes.ToList(),
                Edges = _edges.ToList()
            };

            return Task.FromResult(snapshot);
        }
    }

    public Task<List<SecurityEventDto>> GetRecentEventsAsync(int count, CancellationToken cancellationToken = default)
    {
        // Mock backend currently doesn't simulate raw events.
        return Task.FromResult(new List<SecurityEventDto>());
    }

    private void EnsureRunning()
    {
        if (!_running)
            throw new InvalidOperationException("Backend n'est pas démarré.");
    }

    private void SeedGraph()
    {
        _nodes = new List<Node>();
        _edges = new List<Edge>();

        // Create a small fixed graph to visualize.
        for (var i = 0; i < 12; i++)
        {
            var type = (i % 4) switch
            {
                0 => NodeType.Process,
                1 => NodeType.Network,
                2 => NodeType.File,
                _ => NodeType.Registry
            };

            _nodes.Add(new Node
            {
                Id = Guid.NewGuid().ToString("N"),
                Type = type,
                Name = type switch
                {
                    NodeType.Process => $"process_{i}.exe",
                    NodeType.Network => $"10.0.0.{i}:80",
                    NodeType.File => $@"C:\temp\file_{i}.bin",
                    NodeType.Registry => $@"HKCU\\Software\\Key_{i}",
                    _ => $"node_{i}"
                },
                FirstSeen = DateTime.UtcNow.AddMinutes(-15),
                LastSeen = DateTime.UtcNow
            });
        }

        for (var i = 0; i < 22; i++)
        {
            var from = _nodes[_random.Next(_nodes.Count)];
            var to = _nodes[_random.Next(_nodes.Count)];
            if (from.Id == to.Id)
                continue;

            _edges.Add(new Edge
            {
                From = from.Id,
                To = to.Id,
                Action = _random.Next(0, 2) == 0 ? "CONNECTS_TO" : "CREATES",
                Timestamp = DateTime.UtcNow,
                Confidence = Math.Round(_random.NextDouble(), 2)
            });
        }
    }

    private void SeedAlerts()
    {
        _alerts = new List<Alert>();

        for (var i = 0; i < 25; i++)
            _alerts.Add(CreateRandomAlert());
    }

    private void GenerateMoreAlerts()
    {
        var toAdd = _random.Next(0, 3); // 0..2
        for (var i = 0; i < toAdd; i++)
            _alerts.Add(CreateRandomAlert());
    }

    private Alert CreateRandomAlert()
    {
        var severityRoll = _random.Next(100);
        var severity = severityRoll switch
        {
            < 55 => AlertSeverity.Low,
            < 75 => AlertSeverity.Medium,
            < 93 => AlertSeverity.High,
            _ => AlertSeverity.Critical
        };

        var rule = RuleNames[_random.Next(RuleNames.Length)];
        var procGuid = Guid.NewGuid().ToString("N");

        var score = severity switch
        {
            AlertSeverity.Low => Math.Round(_random.NextDouble() * 0.35, 2),
            AlertSeverity.Medium => Math.Round(0.3 + _random.NextDouble() * 0.4, 2),
            AlertSeverity.High => Math.Round(0.6 + _random.NextDouble() * 0.35, 2),
            _ => Math.Round(0.85 + _random.NextDouble() * 0.15, 2)
        };

        return new Alert
        {
            Id = Guid.NewGuid().ToString("N"),
            RuleName = rule,
            Description = "Événement détecté avec une corrélation comportementale anormale.",
            Severity = severity,
            MitreTactic = severity == AlertSeverity.Critical ? "Execution" : "Defense Evasion",
            MitreTechnique = "T1059 - Command and Scripting Interpreter",
            Score = score,
            Timestamp = DateTime.UtcNow.AddSeconds(-_random.Next(0, 120)),
            ProcessGuid = procGuid,
            Tags = new List<string>
            {
                severity.ToString().ToUpperInvariant(),
                "mock"
            }
        };
    }

    public Task<GraphStats> GetGraphStatsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            EnsureRunning();

            // Calculer les statistiques depuis les données mockées
            var stats = new GraphStats
            {
                TotalNodes = _nodes.Count,
                TotalEdges = _edges.Count,

                ProcessNodes = _nodes.Count(n => n.Type == NodeType.Process),
                NetworkNodes = _nodes.Count(n => n.Type == NodeType.Network),
                FileNodes = _nodes.Count(n => n.Type == NodeType.File),
                RegistryNodes = _nodes.Count(n => n.Type == NodeType.Registry),

                EventsProcessed = 1523,  // Mock
                AlertsGenerated = _alerts.Count,

                // Calculer le score de sécurité (simpliste pour le mock)
                SecurityScore = CalculateSecurityScore(_alerts),
                SecurityStatus = GetSecurityStatus(_alerts),
                ThreatsBlockedToday = _alerts.Count(a => a.Severity >= AlertSeverity.Medium),

                LastUpdated = DateTime.UtcNow
            };

            return Task.FromResult(stats);
        }
    }

    public Task<ProcessTree> GetProcessTreeAsync(
        string rootGuid,
        int maxDepth = 10,
        CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            EnsureRunning();

            // Pour le mock, on crée un arbre simple
            var tree = new ProcessTree
            {
                ProcessGuid = rootGuid,
                ProcessName = "explorer.exe",
                Pid = 1234,
                Depth = 0,
                Children = new List<ProcessTree>
            {
                new ProcessTree
                {
                    ProcessGuid = Guid.NewGuid().ToString("N"),
                    ProcessName = "cmd.exe",
                    Pid = 5678,
                    ParentGuid = rootGuid,
                    Depth = 1,
                    Children = new List<ProcessTree>
                    {
                        new ProcessTree
                        {
                            ProcessGuid = Guid.NewGuid().ToString("N"),
                            ProcessName = "powershell.exe",
                            Pid = 9101,
                            ParentGuid = "parent-cmd",
                            Depth = 2,
                            Tags = new List<string> { "suspicious" }
                        }
                    }
                },
                new ProcessTree
                {
                    ProcessGuid = Guid.NewGuid().ToString("N"),
                    ProcessName = "notepad.exe",
                    Pid = 1112,
                    ParentGuid = rootGuid,
                    Depth = 1
                }
            }
            };

            return Task.FromResult(tree);
        }
    }

    // Méthodes helper pour le calcul du score
    private static int CalculateSecurityScore(List<Alert> alerts)
    {
        int score = 100;

        foreach (var alert in alerts)
        {
            score -= alert.Severity switch
            {
                AlertSeverity.Critical => 15,
                AlertSeverity.High => 8,
                AlertSeverity.Medium => 3,
                AlertSeverity.Low => 1,
                _ => 0
            };
        }

        return Math.Max(0, score);
    }

    private static string GetSecurityStatus(List<Alert> alerts)
    {
        var score = CalculateSecurityScore(alerts);

        return score switch
        {
            >= 80 => "Protégé",
            >= 50 => "Attention",
            _ => "Critique"
        };
    }
}
*/
