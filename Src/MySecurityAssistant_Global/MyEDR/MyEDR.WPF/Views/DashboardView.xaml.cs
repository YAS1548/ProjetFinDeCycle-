using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Windows.Controls;
using System.Windows.Media;
using LiveChartsCore;
using LiveChartsCore.SkiaSharpView;
using LiveChartsCore.SkiaSharpView.Painting;
using MyEDR.Core.Interfaces;
using MyEDR.Core.Models;
using SkiaSharp;

namespace MyEDR.WPF.Views;

public partial class DashboardView : UserControl
{
    private readonly IBackendBridge? _backend;
    private Timer? _refreshTimer;
    private bool _isLoading = false;

    public DashboardView() : this(null) { }

    public DashboardView(IBackendBridge? backend)
    {
        InitializeComponent();
        _backend = backend;
        SetupSeverityPieChart();

        if (_backend != null)
        {
            ShowLoadingState();
            _ = LoadFromBackendAsync();
            StartAutoRefresh();
        }
        else
        {
            LoadAlerts();
            LoadProcesses();
        }
    }

    private void StartAutoRefresh()
    {
        _refreshTimer = new Timer(async _ =>
        {
            if (!_isLoading && _backend != null)
            {
                _isLoading = true;
                await Dispatcher.InvokeAsync(async () =>
                {
                    try
                    {
                        await LoadFromBackendAsync();
                    }
                    catch (Exception ex)
                    {
                        System.Diagnostics.Debug.WriteLine($"[AutoRefresh] Error: {ex.Message}");
                    }
                });
                _isLoading = false;
            }
        }, null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
    }

    public void StopAutoRefresh()
    {
        _refreshTimer?.Dispose();
        _refreshTimer = null;
    }

    private void ShowLoadingState()
    {
        TxtActiveAlerts.Text = "...";
        TxtCriticalThreats.Text = "...";
        TxtMonitoredProcesses.Text = "...";
        TxtNetworkConnections.Text = "...";
        AlertList.ItemsSource = null;
        ProcessListView.ItemsSource = null;
    }
    private async System.Threading.Tasks.Task LoadFromBackendAsync()
    {
        await System.Threading.Tasks.Task.Delay(500);
        try
        {
            // --- Alertes récentes ---
            // --- Alertes récentes ---
            var alerts = await _backend!.GetRecentAlertsAsync(5);
            var responses = await _backend.GetRecentResponsesAsync(100);
            var responseByAlertId = responses
                .Where(r => !string.IsNullOrWhiteSpace(r.AlertId))
                .GroupBy(r => r.AlertId)
                .ToDictionary(
                    g => g.Key,
                    g => g.OrderByDescending(r => r.Timestamp).First());

            if (alerts.Count == 0)
            {
                // Afficher "Aucune alerte" au lieu de liste vide
                Dispatcher.Invoke(() =>
                {
                    AlertList.ItemsSource = new ObservableCollection<AlertItem>
        {
            new AlertItem("Aucune alerte détectée", "Faible", "")
        };
                });
            }
            else
            {
                var alertItems = alerts.Select(a => new AlertItem(
                    a.RuleName,
                    a.Severity switch
                    {
                        AlertSeverity.Critical => "Critique",
                        AlertSeverity.High => "Haute",
                        AlertSeverity.Medium => "Moyenne",
                        _ => "Faible"
                    },
                    FormatTimeAgo(a.Timestamp),
                    a.MitreTactic ?? "N/A",
                    a.MitreTechnique ?? "N/A",
                    a.RuleId ?? "N/A",
                    a.Sources,
                    responseByAlertId.GetValueOrDefault(a.Id)
                )).ToList();

                Dispatcher.Invoke(() => AlertList.ItemsSource = alertItems);
            }
            // --- Stats pour les cartes métriques ---
            var stats = await _backend.GetGraphStatsAsync();

            Dispatcher.Invoke(() =>
            {
                // Cartes chiffres
                TxtActiveAlerts.Text = stats.AlertsGenerated.ToString();
                TxtCriticalThreats.Text = stats.ThreatsBlockedToday.ToString();
                TxtMonitoredProcesses.Text = stats.ProcessNodes.ToString();
                TxtNetworkConnections.Text = stats.NetworkNodes.ToString();
                TxtAlertsLastHour.Text = $"↑ +{stats.AlertsLastHour} dernière heure";
                TxtUnresolvedAlerts.Text = $"{stats.UnresolvedAlerts} non résolues";
                TxtSuspiciousProcesses.Text = $"{stats.SuspiciousProcesses} suspects";
                TxtUnusualPorts.Text = $"{stats.UnusualPorts} ports inhabituels";
                // Gauge score sécurité
                SecurityGauge.Score = stats.SecurityScore;
            });

            // --- Processus suspects : croiser snapshot + alertes ---
            var snapshot = await _backend.GetGraphSnapshotAsync();
            
            var alertsForRanking = await _backend.GetRecentAlertsAsync(500);

            // 1) Compter les alertes PAR process (pondérées par sévérité)
            //    Critical=15, High=8, Medium=3, Low=1 (même barème que le backend)
            var threatScoreByProcess = alertsForRanking
                .Where(a => !string.IsNullOrEmpty(a.ProcessGuid))
                .GroupBy(a => a.ProcessGuid)
                .ToDictionary(
                    g => g.Key,
                    g => g.Sum(a => a.Severity switch
                    {
                        AlertSeverity.Critical => 15,
                        AlertSeverity.High => 8,
                        AlertSeverity.Medium => 3,
                        AlertSeverity.Low => 1,
                        _ => 0
                    })
                );

            // 2) Récupérer aussi le pire niveau d'alerte pour chaque process
            var worstSeverityByProcess = alertsForRanking
                .Where(a => !string.IsNullOrEmpty(a.ProcessGuid))
                .GroupBy(a => a.ProcessGuid)
                .ToDictionary(
                    g => g.Key,
                    g => g.Max(a => (int)a.Severity)
                );

            // 3) Pour chaque process node, calculer son score (max entre
            //    behavioral_score et score normalisé issu des alertes)
            var ranked = snapshot.Nodes
                .Where(n => n.Type == NodeType.Process)
                .Select(n =>
                {
                    double behavioral = n.Metrics?.GetValueOrDefault("behavioral_score", 0) ?? 0;

                    // Score depuis les alertes : on considère que 30 points
                    // d'alertes pondérées = 1.0 (saturation à 1.0)
                    int alertPoints = threatScoreByProcess.GetValueOrDefault(n.Id, 0);
                    double alertScore = Math.Min(1.0, alertPoints / 30.0);

                    double finalScore = Math.Max(behavioral, alertScore);

                    // Sévérité : la pire entre l'alerte la plus haute et le score
                    string severity;
                    if (worstSeverityByProcess.TryGetValue(n.Id, out int worst))
                    {
                        severity = worst switch
                        {
                            (int)AlertSeverity.Critical => "Critique",
                            (int)AlertSeverity.High => "Haute",
                            (int)AlertSeverity.Medium => "Moyenne",
                            _ => "Faible"
                        };
                    }
                    else
                    {
                        severity = finalScore >= 0.80 ? "Critique" :
                                   finalScore >= 0.60 ? "Haute" :
                                   finalScore >= 0.40 ? "Moyenne" : "Faible";
                    }

                    int connections = (int)(n.Metrics?.GetValueOrDefault("network_connections", 0) ?? 0);

                    return new
                    {
                        Node = n,
                        Score = finalScore,
                        Severity = severity,
                        Connections = connections,
                        AlertCount = alertPoints  // sert à ordonner
                    };
                })
                .OrderByDescending(x => x.AlertCount)        // ← Priorité aux process avec alertes
                .ThenByDescending(x => x.Score)
                .Take(5)
                .ToList();

            if (ranked.Count == 0 || ranked.All(r => r.Score == 0 && r.AlertCount == 0))
            {
                Dispatcher.Invoke(() =>
                {
                    ProcessListView.ItemsSource = new ObservableCollection<ProcessItem>
                    {
                        new ProcessItem("Aucun processus suspect", 0, 0, "Faible", 0)
                    };
                });
            }
            else
            {
                var processItems = ranked.Select(r => new ProcessItem(
                    r.Node.Name,
                    r.Node.Pid,
                    r.Score,
                    r.Severity,
                    r.Connections
                )).ToList();

                Dispatcher.Invoke(() => ProcessListView.ItemsSource = processItems);
            }

            // --- Donut sévérité depuis les alertes (100% RÉEL) ---
            var allAlerts = await _backend.GetRecentAlertsAsync(200);
            int total = Math.Max(allAlerts.Count, 1);

            double pctCritical = Math.Round(allAlerts.Count(a => a.Severity == AlertSeverity.Critical) * 100.0 / total, 1);
            double pctHigh = Math.Round(allAlerts.Count(a => a.Severity == AlertSeverity.High) * 100.0 / total, 1);
            double pctMedium = Math.Round(allAlerts.Count(a => a.Severity == AlertSeverity.Medium) * 100.0 / total, 1);
            double pctLow = Math.Round(allAlerts.Count(a => a.Severity == AlertSeverity.Low) * 100.0 / total, 1);

            Dispatcher.Invoke(() => UpdatePieChart(pctCritical, pctHigh, pctMedium, pctLow));
        }
        catch (Exception ex)
        {
            Dispatcher.Invoke(() =>
            {
                TxtActiveAlerts.Text = "ERR";
                TxtCriticalThreats.Text = ex.Message;
            });
        }
    }

    private void UpdatePieChart(double critical, double high, double medium, double low)
    {
        SeverityPieChart.Series = new ISeries[]
        {
        new PieSeries<double> { Name = "Critique", Values = new[] { critical },
            Fill = new SolidColorPaint(new SKColor(0xF8, 0x51, 0x49)), Stroke = null, InnerRadius = 60 },
        new PieSeries<double> { Name = "Haute",    Values = new[] { high },
            Fill = new SolidColorPaint(new SKColor(0xD2, 0x99, 0x22)), Stroke = null, InnerRadius = 60 },
        new PieSeries<double> { Name = "Moyenne",  Values = new[] { medium },
            Fill = new SolidColorPaint(new SKColor(0x58, 0xA6, 0xFF)), Stroke = null, InnerRadius = 60 },
        new PieSeries<double> { Name = "Faible",   Values = new[] { low },
            Fill = new SolidColorPaint(new SKColor(0x3F, 0xB9, 0x50)), Stroke = null, InnerRadius = 60 },
        };

        // 🔧 FIX : mettre à jour les 4 cartes de pourcentage en dessous du donut.
        // Avant, les valeurs étaient codées en dur dans le XAML donc figées.
        TxtPctCritical.Text = $"{critical:F0}%";
        TxtPctHigh.Text = $"{high:F0}%";
        TxtPctMedium.Text = $"{medium:F0}%";
        TxtPctLow.Text = $"{low:F0}%";
    }

    private static string FormatTimeAgo(DateTime ts)
    {
        var diff = DateTime.UtcNow - ts;
        if (diff.TotalMinutes < 1) return "à l'instant";
        if (diff.TotalMinutes < 60) return $"il y a {(int)diff.TotalMinutes} min";
        if (diff.TotalHours < 24) return $"il y a {(int)diff.TotalHours} h";
        return $"il y a {(int)diff.TotalDays} j";
    }

    // ═══════════════════════════════════════════════════════
    // Donut — Répartition par sévérité (valeurs mock initiales) (APRES NDIR  LES VRAI VALEUR)
    // ═══════════════════════════════════════════════════════
    private void SetupSeverityPieChart()
    {
        UpdatePieChart(15, 25, 35, 25);
        SeverityPieChart.LegendPosition = LiveChartsCore.Measure.LegendPosition.Hidden;
    }

    // ═══════════════════════════════════════════════════════
    // Fallback mock
    // ═══════════════════════════════════════════════════════
    private void LoadAlerts()
    {
        AlertList.ItemsSource = new ObservableCollection<AlertItem>
        {
            new("Processus suspect détecté",      "Critique", "il y a 5 min"),
            new("Anomalie réseau sur port 4444",   "Haute",    "il y a 12 min"),
            new("Accès registre non autorisé",     "Moyenne",  "il y a 23 min"),
            new("Connexion sortante inhabituelle", "Haute",    "il y a 31 min"),
            new("Modification fichier système",    "Critique", "il y a 45 min"),
        };
    }

    private void LoadProcesses()
    {
        ProcessListView.ItemsSource = new ObservableCollection<ProcessItem>
        {
            new("powershell.exe", 4821, 0.87, "Critique", 14),
            new("cmd.exe",        3102, 0.72, "Haute",      8),
            new("svchost.exe",    1204, 0.65, "Haute",     23),
            new("rundll32.exe",   5567, 0.58, "Moyenne",    3),
            new("explorer.exe",   2048, 0.31, "Faible",    45),
        };
    }

    private void SecurityGauge_Loaded(object sender, System.Windows.RoutedEventArgs e)
    {

    }

    private void SecurityGauge_Loaded_1(object sender, System.Windows.RoutedEventArgs e)
    {

    }
}

// ═══════════════════════════════════════════════════════
// Modèles de données
// ═══════════════════════════════════════════════════════

public class AlertItem
{
    public string Name { get; }
    public string Severity { get; }
    public string TimeAgo { get; }
    public string MitreTactic { get; }      // ← AJOUTÉ
    public string MitreTechnique { get; }   // ← AJOUTÉ
    public string RuleId { get; }           // ← AJOUTÉ
    public SolidColorBrush SeverityColor { get; }
    public SolidColorBrush SeverityBg { get; }
    public System.Collections.Generic.IEnumerable<string>? Sources { get; }
    public string ResponseState { get; }
    public string ResponseDetails { get; }
    public string ResponseTargets { get; }
    public SolidColorBrush ResponseColor { get; }
    public SolidColorBrush ResponseBg { get; }

    // Constructeur pour les mocks (3 paramètres)
    public AlertItem(string name, string severity, string timeAgo)
        : this(name, severity, timeAgo, "N/A", "N/A", "N/A", null, null)
    {
    }

    // Constructeur complet (7 paramètres)
    public AlertItem(string name, string severity, string timeAgo,
                     string mitreTactic, string mitreTechnique, string ruleId,
                     List<string>? sources,
                     ResponseAction? response = null)
    {
        Name = name;
        Severity = severity;
        TimeAgo = timeAgo;
        MitreTactic = mitreTactic;
        MitreTechnique = mitreTechnique;
        RuleId = ruleId;
        Sources = sources;
        var (fg, bg) = GetSeverityColors(severity);
        SeverityColor = new SolidColorBrush(fg);
        SeverityBg = new SolidColorBrush(bg);

        var responsePresentation = GetResponsePresentation(response);
        ResponseState = responsePresentation.state;
        ResponseDetails = responsePresentation.details;
        ResponseTargets = responsePresentation.targets;
        ResponseColor = new SolidColorBrush(responsePresentation.fg);
        ResponseBg = new SolidColorBrush(responsePresentation.bg);
    }

    private static (Color fg, Color bg) GetSeverityColors(string severity) => severity switch
    {
        "Critique" => (Color.FromRgb(0xF8, 0x51, 0x49), Color.FromArgb(0x33, 0xDA, 0x36, 0x33)),
        "Haute" => (Color.FromRgb(0xD2, 0x99, 0x22), Color.FromArgb(0x33, 0xD2, 0x99, 0x22)),
        "Moyenne" => (Color.FromRgb(0x58, 0xA6, 0xFF), Color.FromArgb(0x22, 0x1F, 0x6F, 0xEB)),
        "Faible" => (Color.FromRgb(0x3F, 0xB9, 0x50), Color.FromArgb(0x22, 0x23, 0x86, 0x36)),
        _ => (Color.FromRgb(0x8B, 0x94, 0x9E), Color.FromArgb(0x22, 0x8B, 0x94, 0x9E))
    };

    private static (string state, string details, string targets, Color fg, Color bg) GetResponsePresentation(ResponseAction? response)
    {
        if (response == null)
        {
            return ("Aucune réponse", "Le frontend n'a pas reçu d'action de réponse pour cette alerte.", string.Empty,
                Color.FromRgb(0x8B, 0x94, 0x9E), Color.FromArgb(0x22, 0x8B, 0x94, 0x9E));
        }

        var targets = BuildTargetSummary(response);
        if (response.Success && response.DryRun)
        {
            return ("Dry-run", response.Message ?? string.Empty, targets,
                Color.FromRgb(0x58, 0xA6, 0xFF), Color.FromArgb(0x22, 0x1F, 0x6F, 0xEB));
        }

        if (response.Success)
        {
            return ("Terminé", response.Message ?? string.Empty, targets,
                Color.FromRgb(0x3F, 0xB9, 0x50), Color.FromArgb(0x22, 0x23, 0x86, 0x36));
        }

        var lowerMessage = response.Message?.ToLowerInvariant() ?? string.Empty;
        if (lowerMessage.Contains("protected") || lowerMessage.Contains("whitelist"))
        {
            return ("Whitelist", response.Message ?? string.Empty, targets,
                Color.FromRgb(0xD2, 0x99, 0x22), Color.FromArgb(0x33, 0xD2, 0x99, 0x22));
        }

        return ("Aucune action", response.Message ?? string.Empty, targets,
            Color.FromRgb(0x8B, 0x94, 0x9E), Color.FromArgb(0x22, 0x8B, 0x94, 0x9E));
    }

    private static string BuildTargetSummary(ResponseAction response)
    {
        if (response.TargetPids != null && response.TargetPids.Count > 0)
        {
            return "PID " + string.Join(", ", response.TargetPids);
        }

        if (response.TargetGuids != null && response.TargetGuids.Count > 0)
        {
            return $"{response.TargetGuids.Count} processus ciblé(s)";
        }

        if (!string.IsNullOrWhiteSpace(response.SelectedRootGuid))
        {
            return "Racine: " + response.SelectedRootGuid;
        }

        return string.Empty;
    }
}

public class ProcessItem
{
    public string ProcessName { get; }
    public int Pid { get; }
    public double Score { get; }
    public string Severity { get; }
    public int Connections { get; }
    public string ScoreText { get; }
    public double ScoreBarWidth { get; }
    public SolidColorBrush SeverityColor { get; }
    public SolidColorBrush SeverityBg { get; }

    public ProcessItem(string processName, int pid, double score, string severity, int connections)
    {
        ProcessName = processName; Pid = pid; Score = score;
        Severity = severity; Connections = connections;
        ScoreText = score.ToString("F2");
        ScoreBarWidth = score * 150;
        var (fg, bg) = GetSeverityColors(severity);
        SeverityColor = new SolidColorBrush(fg);
        SeverityBg = new SolidColorBrush(bg);
    }

    private static (Color fg, Color bg) GetSeverityColors(string severity) => severity switch
    {
        "Critique" => (Color.FromRgb(0xF8, 0x51, 0x49), Color.FromArgb(0x33, 0xDA, 0x36, 0x33)),
        "Haute" => (Color.FromRgb(0xD2, 0x99, 0x22), Color.FromArgb(0x33, 0xD2, 0x99, 0x22)),
        "Moyenne" => (Color.FromRgb(0x58, 0xA6, 0xFF), Color.FromArgb(0x22, 0x1F, 0x6F, 0xEB)),
        "Faible" => (Color.FromRgb(0x3F, 0xB9, 0x50), Color.FromArgb(0x22, 0x23, 0x86, 0x36)),
        _ => (Color.FromRgb(0x8B, 0x94, 0x9E), Color.FromArgb(0x22, 0x8B, 0x94, 0x9E))
    };
}
