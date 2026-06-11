using MyEDR.Core.Models;
using MyEDR.Core.Events;

using MyEDR.Infrastructure.Services;
using MyEDR.WPF.Helpers;
using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using MyEDR.Core.Interfaces;
using System.Text.Json;

namespace MyEDR.WPF.ViewModels
{
    public class ChatBotViewModel : INotifyPropertyChanged
    {
        private readonly ChatBotEngine _engine = new ChatBotEngine();
        private readonly ScenarioLoader _scenarioLoader;
        private readonly IGraphService _graphService;
        private readonly TimelineService _timeline = new();
        private ScenarioItem? _currentScenario;
        private Alert? _currentAlert;
        private string _currentAlertGuid = "";
        private bool _hasActiveAlert = false;
        private bool _currentIsML = false;
        private bool _currentIsRule = false;
        private static readonly TimeSpan DuplicateAlertWindow = TimeSpan.FromSeconds(60);//spam de la meme alerte
        private readonly Dictionary<string, DateTime> _recentAlertNotifications = new();
        private readonly List<AlertChatContext> _alertContexts = new();
        private int _selectedAlertIndex = -1;
        private bool _isAlertListSelectionPending = false;

        private sealed class AlertChatContext
        {
            public Alert Alert { get; init; } = new();
            public ScenarioItem? Scenario { get; init; }
            public string AlertGuid { get; init; } = "";
            public bool IsML { get; init; }
            public bool IsRule { get; init; }
        }

        private bool _showTimelineButton = false;
        public bool ShowTimelineButton
        {
            get => _showTimelineButton;
            set { _showTimelineButton = value; OnPropertyChanged(); }
        }

        public ObservableCollection<ChatMessage> Messages { get; } = new();

        private string _inputText = string.Empty;
        public string InputText
        {
            get => _inputText;
            set
            {
                _inputText = value;
                OnPropertyChanged();
                SendCommand.RaiseCanExecuteChanged();
            }
        }

        public RelayCommand SendCommand { get; }
        public RelayCommand TestAlertCommand { get; }
        public RelayCommand TimelineCommand { get; }
        public RelayCommand RecommendationsCommand { get; }
        public RelayCommand ReferencesCommand { get; }
        public ChatBotViewModel(ScenarioLoader scenarioLoader, IGraphService graphService)
        {
            _scenarioLoader = scenarioLoader;
            _graphService = graphService;

            RecommendationsCommand = new RelayCommand(ShowRecommendations);
            ReferencesCommand = new RelayCommand(ShowReferences);

            AlertEventBus.OnNewAlert += HandleNewAlert;

            SendCommand = new RelayCommand(Send, () => !string.IsNullOrWhiteSpace(InputText));
            TestAlertCommand = new RelayCommand(SimulateFakeAlert);
            TimelineCommand = new RelayCommand(async () => await ShowTimelineAsync());

            Messages.Add(new ChatMessage
            {
                Role = "assistant",
                Content = "Bonjour ! Je suis l'assistant du dashboard EDR."
            });
        }

        private void SimulateFakeAlert()
        {
            System.Diagnostics.Debug.WriteLine("[SIMULATE] SimulateFakeAlert appelé");
            var fakeAlert = new Alert
            {
                Id = "FUSED_TEST_001",
                RuleId = "MAL020",
                RuleName = "Malware: NetWire RAT",
                Severity = AlertSeverity.Medium,
                Description = "Test simulation",
                MitreTactic = "",
                MitreTechnique = ""
            };
            System.Diagnostics.Debug.WriteLine("[SIMULATE] Avant Publish");
            AlertEventBus.Publish(fakeAlert);
            System.Diagnostics.Debug.WriteLine("[SIMULATE] Après Publish");
        }

        private void HandleNewAlert(Alert alert)
        {
            Application.Current.Dispatcher.Invoke(() =>
            {
                var dedupKey = BuildAlertDedupKey(alert);
                var now = DateTime.UtcNow;

                if (_recentAlertNotifications.TryGetValue(dedupKey, out var lastSeen) &&
                    now - lastSeen < DuplicateAlertWindow)
                {
                    System.Diagnostics.Debug.WriteLine($"[CHATBOT] Duplicate alert ignored: {dedupKey}");
                    return;
                }

                _recentAlertNotifications[dedupKey] = now;
                foreach (var key in _recentAlertNotifications
                             .Where(x => now - x.Value > DuplicateAlertWindow)
                             .Select(x => x.Key)
                             .ToList())
                {
                    _recentAlertNotifications.Remove(key);
                }

                _currentAlertGuid = alert.ProcessGuid.Trim('{', '}');
                _currentAlert = alert;
                _hasActiveAlert = true;
                bool isRule = !string.IsNullOrEmpty(alert.RuleId);
                bool isML = !isRule && (string.IsNullOrEmpty(alert.RuleName)
                                             || alert.RuleName == "ML Detection"
                                             || alert.RuleName.StartsWith("ML"));
                _currentIsRule = isRule;
                _currentIsML = isML;
                bool isPattern = !isRule && !isML;

                string source = isRule ? $"📏 Règle ID  : {alert.RuleId} "
                              : isPattern ? $"🔍 Pattern   : {alert.RuleName}"
                              : "🤖 Détection : ML (Machine Learning)";

                string lookupKey = isRule ? alert.RuleId
                                 : isPattern ? alert.RuleName
                                 : "";

                var scenario = string.IsNullOrEmpty(lookupKey)
                    ? null
                    : _scenarioLoader.Get(lookupKey);
                System.Diagnostics.Debug.WriteLine($"[CHATBOT] isRule={isRule} isPattern={isPattern} isML={isML}");
                System.Diagnostics.Debug.WriteLine($"[CHATBOT] lookupKey = '{lookupKey}'");
                System.Diagnostics.Debug.WriteLine($"[CHATBOT] scenario = {scenario != null}");

                _currentScenario = (scenario != null && scenario.Questions.Count > 0)
                    ? scenario
                    : null;

                var context = new AlertChatContext
                {
                    Alert = alert,
                    Scenario = _currentScenario,
                    AlertGuid = _currentAlertGuid,
                    IsML = _currentIsML,
                    IsRule = _currentIsRule
                };
                _alertContexts.Add(context);
                _selectedAlertIndex = _alertContexts.Count - 1;

                var sb = new StringBuilder();
                sb.AppendLine($"🚨 Nouvelle alerte détectée #{_alertContexts.Count}");
                sb.AppendLine("━━━━━━━━━━━━━━━━━━━━━━━━");
                sb.AppendLine($"🆔 ID Alerte : {alert.Id}");
                sb.AppendLine(source);

                if (isRule && !string.IsNullOrEmpty(alert.RuleName))
                    sb.AppendLine($"🎯 Rule name   : {alert.RuleName}");
                sb.AppendLine($"⚠️ Sévérité  : {alert.Severity.ToString().ToUpper()}");

                if (!string.IsNullOrEmpty(alert.MitreTactic))
                    sb.AppendLine($"🎯 Tactic    : {alert.MitreTactic}");
                if (!string.IsNullOrEmpty(alert.MitreTechnique))
                    sb.AppendLine($"🔧 Technique : {alert.MitreTechnique}");

                sb.AppendLine();
                sb.AppendLine($"📌 {(scenario?.Message ?? alert.Description)}");
                sb.AppendLine();
                sb.AppendLine($"Cette alerte est maintenant sélectionnée. Pour revenir à une ancienne alerte, tapez : alerte 1, alerte 2, etc.");

                Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });

                if (isML)
                {
                    var ml = new StringBuilder();
                    ml.AppendLine("🤖 Recommandations ML standard :");
                    ml.AppendLine("─────────────────────────────────────");
                    ml.AppendLine("1. Activer le pare-feu Windows et bloquer les connexions sortantes non autorisées.");
                    ml.AppendLine("2. Isoler la machine du réseau si le score ML dépasse 0.85.");
                    ml.AppendLine("3. Désactiver le compte utilisateur concerné temporairement.");
                    ml.AppendLine("4. Vérifier si le score ML est isolé ou corrélé à d'autres alertes.");
                    ml.AppendLine("5. Bloquer l'exécutable suspect via AppLocker ou WDAC.");
                    ml.AppendLine("─────────────────────────────────────");
                    ml.AppendLine($"📊 Score ML : {alert.MlScore:F2}");

                    Messages.Add(new ChatMessage { Role = "assistant", Content = ml.ToString() });
                    return;
                }

                if (_currentScenario != null && _currentScenario.Questions.Count > 0)
                {
                    var qsb = new StringBuilder();
                    qsb.AppendLine("💬 Questions disponibles pour cette alerte :");
                    qsb.AppendLine("─────────────────────────────────────");
                    for (int i = 0; i < _currentScenario.Questions.Count; i++)
                        qsb.AppendLine($"{i + 1}. {_currentScenario.Questions[i].Question}");
                    qsb.AppendLine("─────────────────────────────────────");
                    qsb.AppendLine("Tapez le numéro ou la question pour obtenir une réponse.");

                    Messages.Add(new ChatMessage { Role = "assistant", Content = qsb.ToString() });
                }


            });
        }

        private void ApplyAlertContext(AlertChatContext context, int index)
        {
            _selectedAlertIndex = index;
            _currentAlert = context.Alert;
            _currentAlertGuid = context.AlertGuid;
            _currentScenario = context.Scenario;
            _hasActiveAlert = true;
            _currentIsML = context.IsML;
            _currentIsRule = context.IsRule;
        }

        private bool TrySelectAlertFromInput(string userText)
        {
            var text = userText.Trim();

            if (text.Equals("alertes", StringComparison.OrdinalIgnoreCase) ||
                text.Equals("liste alertes", StringComparison.OrdinalIgnoreCase))
            {
                ShowKnownAlerts();
                return true;
            }

            if (_isAlertListSelectionPending && int.TryParse(text, out var selectedAlertNumber))
            {
                SelectAlertByNumber(selectedAlertNumber);
                return true;
            }

            var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 &&
                parts[0].Equals("alerte", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(parts[1], out var alertNumber))
            {
                SelectAlertByNumber(alertNumber);
                return true;
            }

            return false;
        }

        private void SelectAlertByNumber(int alertNumber)
        {
            _isAlertListSelectionPending = false;

            var index = alertNumber - 1;
            if (index < 0 || index >= _alertContexts.Count)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = $"⚠️ Alerte #{alertNumber} introuvable. Tapez \"alertes\" pour voir les alertes disponibles."
                });
                return;
            }

            var context = _alertContexts[index];
            ApplyAlertContext(context, index);

            ShowSelectedAlertContext(context, alertNumber);
        }

        private void ShowSelectedAlertContext(AlertChatContext context, int alertNumber)
        {
            var alert = context.Alert;
            var scenario = context.Scenario;
            var isPattern = !context.IsRule && !context.IsML;

            string source = context.IsRule ? $"📏 Règle ID  : {alert.RuleId} "
                          : isPattern ? $"🔍 Pattern   : {alert.RuleName}"
                          : "🤖 Détection : ML (Machine Learning)";

            var sb = new StringBuilder();
            sb.AppendLine($"🚨 Alerte sélectionnée #{alertNumber}");
            sb.AppendLine("━━━━━━━━━━━━━━━━━━━━━━━━");
            sb.AppendLine($"🆔 ID Alerte : {alert.Id}");
            sb.AppendLine(source);

            if (context.IsRule && !string.IsNullOrEmpty(alert.RuleName))
                sb.AppendLine($"🎯 Rule name   : {alert.RuleName}");
            sb.AppendLine($"⚠️ Sévérité  : {alert.Severity.ToString().ToUpper()}");

            if (!string.IsNullOrEmpty(alert.MitreTactic))
                sb.AppendLine($"🎯 Tactic    : {alert.MitreTactic}");
            if (!string.IsNullOrEmpty(alert.MitreTechnique))
                sb.AppendLine($"🔧 Technique : {alert.MitreTechnique}");

            sb.AppendLine();
            sb.AppendLine($"📌 {(scenario?.Message ?? alert.Description)}");

            Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });

            if (context.IsML)
            {
                var ml = new StringBuilder();
                ml.AppendLine("🤖 Recommandations ML standard :");
                ml.AppendLine("─────────────────────────────────────");
                ml.AppendLine("1. Activer le pare-feu Windows et bloquer les connexions sortantes non autorisées.");
                ml.AppendLine("2. Isoler la machine du réseau si le score ML dépasse 0.85.");
                ml.AppendLine("3. Désactiver le compte utilisateur concerné temporairement.");
                ml.AppendLine("4. Vérifier si le score ML est isolé ou corrélé à d'autres alertes.");
                ml.AppendLine("5. Bloquer l'exécutable suspect via AppLocker ou WDAC.");
                ml.AppendLine("─────────────────────────────────────");
                ml.AppendLine($"📊 Score ML : {alert.MlScore:F2}");

                Messages.Add(new ChatMessage { Role = "assistant", Content = ml.ToString() });
                return;
            }

            if (scenario != null && scenario.Questions.Count > 0)
            {
                var qsb = new StringBuilder();
                qsb.AppendLine("💬 Questions disponibles pour cette alerte :");
                qsb.AppendLine("─────────────────────────────────────");
                for (int i = 0; i < scenario.Questions.Count; i++)
                    qsb.AppendLine($"{i + 1}. {scenario.Questions[i].Question}");
                qsb.AppendLine("─────────────────────────────────────");
                qsb.AppendLine("Tapez le numéro ou la question pour obtenir une réponse.");

                Messages.Add(new ChatMessage { Role = "assistant", Content = qsb.ToString() });
            }
        }

        private void ShowKnownAlerts()
        {
            if (_alertContexts.Count == 0)
            {
                _isAlertListSelectionPending = false;
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune alerte reçue pour le moment."
                });
                return;
            }

            var sb = new StringBuilder();
            sb.AppendLine("📌 Alertes disponibles :");
            sb.AppendLine("─────────────────────────────────────");

            for (int i = 0; i < _alertContexts.Count; i++)
            {
                var marker = i == _selectedAlertIndex ? " ← sélectionnée" : "";
                sb.AppendLine($"{i + 1}. {BuildAlertTitle(_alertContexts[i].Alert)}{marker}");
            }

            sb.AppendLine("─────────────────────────────────────");
            sb.AppendLine("Tapez le numéro ou \"alerte N\" pour travailler sur une alerte précise.");

            _isAlertListSelectionPending = true;

            Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });
        }

        private static string BuildAlertTitle(Alert alert)
        {
            var name = !string.IsNullOrWhiteSpace(alert.RuleName)
                ? alert.RuleName
                : !string.IsNullOrWhiteSpace(alert.RuleId)
                    ? alert.RuleId
                    : "Alerte";

            return $"{name} | {alert.Severity.ToString().ToUpper()} | {alert.Timestamp:HH:mm:ss}";
        }

        private static string BuildAlertDedupKey(Alert alert)
        {
            string Normalize(string? value) =>
                string.IsNullOrWhiteSpace(value)
                    ? ""
                    : value.Trim().Trim('{', '}').ToUpperInvariant();

            var cause = !string.IsNullOrWhiteSpace(alert.RuleId)
                ? alert.RuleId
                : !string.IsNullOrWhiteSpace(alert.RuleName)
                    ? alert.RuleName
                    : alert.Description;

            return string.Join("|",
                Normalize(cause),
                Normalize(alert.RuleName),
                Normalize(alert.MitreTactic),
                Normalize(alert.MitreTechnique),
                Normalize(alert.ProcessGuid));
        }

        private static string ResolveAlertProcessName(GraphSnapshot snapshot, Alert? alert, string processGuid)
        {
            if (!string.IsNullOrWhiteSpace(alert?.ProcessName))
                return alert.ProcessName;

            if (snapshot?.Nodes == null)
                return "processus inconnu";

            string Normalize(string? value) =>
                string.IsNullOrWhiteSpace(value)
                    ? ""
                    : value.Trim().Trim('{', '}');

            var alertGuid = Normalize(alert?.ProcessGuid);
            if (string.IsNullOrWhiteSpace(alertGuid))
                alertGuid = Normalize(processGuid);

            if (string.IsNullOrWhiteSpace(alertGuid))
                return "processus inconnu";

            // Chercher le vrai processus responsable avec ProcessGuid ou Id, avec/sans accolades.
            var node = snapshot.Nodes.FirstOrDefault(n =>
                string.Equals(Normalize(n.ProcessGuid), alertGuid, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(Normalize(n.Id), alertGuid, StringComparison.OrdinalIgnoreCase));

            if (node == null)
                return $"processus {alertGuid[..Math.Min(8, alertGuid.Length)]}...";

            if (!string.IsNullOrWhiteSpace(node.Name))
                return node.Name;

            return $"processus {alertGuid[..Math.Min(8, alertGuid.Length)]}...";
        }

        // ── Send ──────────────────────────────────────────────────────
        private void Send()
        {
            var userText = InputText.Trim();
            InputText = string.Empty;

            Messages.Add(new ChatMessage { Role = "user", Content = userText });

            if (TrySelectAlertFromInput(userText))
                return;

            if (_currentScenario != null && _currentScenario.Questions.Count > 0)
            {
                if (int.TryParse(userText, out int idx) &&
                    idx >= 1 && idx <= _currentScenario.Questions.Count)
                {
                    var qa = _currentScenario.Questions[idx - 1];
                    Messages.Add(new ChatMessage
                    {
                        Role = "assistant",
                        Content = $"❓ {qa.Question}\n\n💡 {qa.Answer}"
                    });
                    return;
                }

                var match = _currentScenario.Questions
                    .FirstOrDefault(q =>
                        q.Question.Contains(userText, StringComparison.OrdinalIgnoreCase) ||
                        userText.Contains(q.Question.Split(' ').First(),
                            StringComparison.OrdinalIgnoreCase));

                if (match != null)
                {
                    Messages.Add(new ChatMessage
                    {
                        Role = "assistant",
                        Content = $"❓ {match.Question}\n\n💡 {match.Answer}"
                    });
                    return;
                }
            }

            var reply = _engine.GetResponse(userText);
            Messages.Add(new ChatMessage { Role = "assistant", Content = reply });
        }

        // ── ShowTimelineAsync ─────────────────────────────────────────
        private async Task ShowTimelineAsync()
        {
            Messages.Add(new ChatMessage
            {
                Role = "user",
                Content = "Comment l'attaque s'est-elle déroulée étape par étape ?"
            });
            if (!_hasActiveAlert)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune alerte active. La timeline s'affichera lors de la prochaine alerte."
                });
                return;
            }



            try
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "🔍 Reconstruction de la chaîne d'attaque en cours..."
                });

                var snapshot = await _graphService.GetFullGraphSnapshotAsync();
                System.Diagnostics.Debug.WriteLine($"[TIMELINE] snapshot nodes = {snapshot?.Nodes?.Count ?? 0}");
                System.Diagnostics.Debug.WriteLine($"[TIMELINE] snapshot edges = {snapshot?.Edges?.Count ?? 0}");
                System.Diagnostics.Debug.WriteLine($"[TIMELINE] processGuid = '{_currentAlertGuid}'");
                var steps = _timeline.BuildTimelineFromEdges(snapshot, _currentAlertGuid);
                System.Diagnostics.Debug.WriteLine($"[TIMELINE] steps count = {steps.Count}");

                if (steps.Count == 0)
                {
                    var processName = ResolveAlertProcessName(snapshot, _currentAlert, _currentAlertGuid);
                    string msg;

                    if (_currentIsML)
                        msg = $"ℹ️ Cette alerte a été déclenchée par le processus **{processName}**.\n" +
                              "Aucune chaîne complète n’a été trouvée dans le graphe.\n" +
                              "Cette alerte est de type **ML** : elle est basée sur un score comportemental global.";
                    else if (_currentIsRule)
                        msg = $"ℹ️ Cette alerte a été déclenchée par le processus **{processName}**.\n" +
                              "Aucune chaîne complète n’a été trouvée dans le graphe.\n" +
                              "Cette alerte est de type **Règle** : elle peut correspondre à un événement isolé.";
                    else
                        msg = $"ℹ️ Cette alerte a été déclenchée par le processus **{processName}**.\n" +
                              "Aucune chaîne complète n’a été trouvée dans le graphe.\n" +
                              "Le processus concerné n'a pas de relations suspectes enregistrées dans le graphe.";

                    Messages.Add(new ChatMessage { Role = "assistant", Content = msg });
                    return;
                }

                var sb = new StringBuilder();
                sb.AppendLine("📊 Chaîne d'attaque reconstruite :");
                sb.AppendLine("─────────────────────────────────────");
                bool alertMarked = false;
                foreach (var step in steps)
                {
                    // Afficher l'étiquette "ALERTE" avant la première étape après
                    if (step.IsAlert && !alertMarked)
                    {
                        sb.AppendLine("🚨 ──────── ALERTE DÉCLENCHÉE ──────── 🚨");
                        alertMarked = true;
                    }

                    sb.AppendLine($"{step.StepNumber}. {step.From} → [{step.Action}] → {step.To}");
                    sb.AppendLine($"   🕐 {step.Timestamp:HH:mm:ss}");
                }
                sb.AppendLine("─────────────────────────────────────");

                Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });
            }
            catch (Exception ex)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = $"❌ Erreur timeline : {ex.Message}"
                });
            }
        }

        // ── ShowRecommendations─────────────────────────────────────────
        private void ShowRecommendations()
        {
            Messages.Add(new ChatMessage
            {
                Role = "user",
                Content = "Quelles sont les recommandations pour cette alerte ?"
            });
            if (!_hasActiveAlert)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune alerte active. Les recommandations s'afficheront lors de la prochaine alerte."
                });
                return;
            }
            if (_currentScenario == null || _currentScenario.Recommendations.Count == 0)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune recommandation disponible pour cette alerte."
                });
                return;
            }



            var sb = new StringBuilder();
            sb.AppendLine("📋 Recommandations :");
            sb.AppendLine("─────────────────────────────────────");
            for (int i = 0; i < _currentScenario.Recommendations.Count; i++)
                sb.AppendLine($"{i + 1}. {_currentScenario.Recommendations[i]}");
            sb.AppendLine("─────────────────────────────────────");
            sb.AppendLine($"🎯 Action prioritaire : {_currentScenario.Priority_Action}");

            Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });
        }
        // ── ShowReferences─────────────────────────────────────────
        private void ShowReferences()
        {
            Messages.Add(new ChatMessage
            {
                Role = "user",
                Content = "Quelles sont les references pour cette alerte ?"
            });
            if (!_hasActiveAlert)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune alerte active. Les références s'afficheront lors de la prochaine alerte."
                });
                return;
            }
            if (_currentScenario == null || _currentScenario.References.Count == 0)
            {
                Messages.Add(new ChatMessage
                {
                    Role = "assistant",
                    Content = "⚠️ Aucune reference disponible pour cette alerte."
                });
                return;
            }



            var sb = new StringBuilder();
            sb.AppendLine("📋 References :");
            sb.AppendLine("─────────────────────────────────────");
            for (int i = 0; i < _currentScenario.References.Count; i++)
                sb.AppendLine($"{i + 1}. {_currentScenario.References[i]}");

            Messages.Add(new ChatMessage { Role = "assistant", Content = sb.ToString() });
        }

        public event PropertyChangedEventHandler PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}