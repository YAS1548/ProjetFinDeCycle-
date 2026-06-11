using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace MyEDR.Infrastructure.Services
{
    public class ChatBotEngine
    {
        // Structure d'une règle : mots-clés déclencheurs + réponse associée
        private readonly List<(string[] Keywords, string Response)> _rules = new()
        {
            // ── Salutations ──────────────────────────────────────────────
            (
                new[] { "bonjour", "salut", "hello", "bonsoir", "hi", "salam" },
                "Bonjour ! Je suis l'assistant du dashboard EDR.\n" +
                "Je peux vous aider sur : les alertes, les processus suspects,\n" +
                "le réseau, les logs, ou l'utilisation du dashboard.\n" +
                "Posez-moi votre question !"
            ),

            // ── Aide générale ─────────────────────────────────────────────
            (
                new[] { "aide", "help", "comment", "utiliser", "fonctionner", "quoi faire" },
                "Le dashboard EDR est composé de plusieurs modules :\n\n" +
                "• Alertes    → liste des menaces détectées en temps réel\n" +
                "• Processus  → surveillance de tous les processus actifs\n" +
                "• Réseau     → connexions entrantes et sortantes\n" +
                "• Logs       → historique complet des événements\n" +
                "• Rapports   → export des incidents\n\n" +
                "Demandez-moi des détails sur n'importe quel module !"
            ),

            // ── Alertes ───────────────────────────────────────────────────
            (
                new[] { "alerte", "alert", "alertes", "menace", "danger", "critique" },
                "Les alertes sont classées en 4 niveaux de gravité :\n\n" +
                "• LOW      → comportement inhabituel, surveillance requise\n" +
                "• MEDIUM   → activité suspecte confirmée\n" +
                "• HIGH     → attaque probable, action recommandée\n" +
                "• CRITICAL → compromission active, agir immédiatement\n\n" +
                "Pour voir les alertes actives : onglet 'Dashboard' dans le menu gauche."
            ),

            // ── Processus suspects ────────────────────────────────────────
            (
                new[] { "processus", "process", "suspect", "pid", "executable", ".exe" },
                "L'EDR surveille tous les processus en cours d'exécution.\n\n" +
                "Un processus est marqué suspect si il :\n" +
                "• Injecte du code dans un autre processus\n" +
                "• Accède à des zones mémoire protégées\n" +
                "• Crée des sous-processus anormaux\n" +
                "• Tente de désactiver l'antivirus\n\n" +
                "Consultez l'onglet 'Processus' pour voir la liste complète."
            ),

            // ── Injection DLL ─────────────────────────────────────────────
            (
                new[] { "dll", "injection", "inject", "loadlibrary", "createremotethread" },
                "L'injection de DLL est une technique d'attaque très courante.\n\n" +
                "Comment ça fonctionne :\n" +
                "1. L'attaquant appelle CreateRemoteThread() dans un autre processus\n" +
                "2. Il force le chargement d'une DLL malveillante via LoadLibrary()\n" +
                "3. La DLL s'exécute dans le contexte du processus cible\n\n" +
                "Détection EDR : surveillance de tous les appels\n" +
                "CreateRemoteThread() et LoadLibrary() → alerte CRITICAL immédiate."
            ),

            // ── Ransomware ────────────────────────────────────────────────
            (
                new[] { "ransomware", "chiffrement", "encrypt", "fichier", "rançon", "wannacry" },
                "Détection ransomware dans l'EDR :\n\n" +
                "Indicateurs surveillés :\n" +
                "• Modification massive de fichiers en peu de temps\n" +
                "• Renommage de fichiers avec extensions inconnues\n" +
                "• Accès simultané à un grand nombre de fichiers\n" +
                "• Création de fichiers README ou DECRYPT dans les dossiers\n\n" +
                "Seuil d'alerte : 20 fichiers modifiés en moins de 5 secondes\n" +
                "→ alerte CRITICAL + tentative de blocage du processus."
            ),

            // ── Réseau ────────────────────────────────────────────────────
            (
                new[] { "réseau", "reseau", "network", "connexion", "ip", "port", "firewall", "dns" },
                "Le module réseau surveille toutes les connexions TCP/UDP.\n\n" +
                "Ce qui est détecté :\n" +
                "• Connexions vers des IPs blacklistées (C2 servers)\n" +
                "• Ports inhabituels utilisés par des processus connus\n" +
                "• Exfiltration de données (volume anormal sortant)\n" +
                "• Scans de ports internes\n\n" +
                "Consultez l'onglet 'Réseau' pour voir toutes les connexions actives."
            ),

            // ── Logs ──────────────────────────────────────────────────────
            (
                new[] { "log", "logs", "historique", "événement", "evenement", "journal" },
                "Les logs EDR enregistrent tous les événements système.\n\n" +
                "Types d'événements journalisés :\n" +
                "• Création / terminaison de processus\n" +
                "• Modifications du registre Windows\n" +
                "• Accès aux fichiers sensibles\n" +
                "• Tentatives d'élévation de privilèges\n" +
                "• Connexions réseau entrantes et sortantes\n\n" +
                "Les logs sont exportables en CSV depuis l'onglet 'Rapports'."
            ),

            // ── Faux positif ──────────────────────────────────────────────
            (
                new[] { "faux positif", "false positive", "erreur", "normal", "whitelist", "exception" },
                "Pour gérer un faux positif :\n\n" +
                "1. Cliquez sur l'alerte dans la liste\n" +
                "2. Cliquez sur le bouton 'Marquer comme sûr'\n" +
                "3. Choisissez la portée : processus, chemin, ou hash\n" +
                "4. L'EDR mémorise l'exception et ne la re-signalera plus\n\n" +
                "Note : les exceptions sont éditables dans Paramètres → Whitelist."
            ),

            // ── Élévation de privilèges ───────────────────────────────────
            (
                new[] { "privilège", "privilege", "admin", "uac", "élévation", "elevation", "root" },
                "Détection d'élévation de privilèges :\n\n" +
                "L'EDR surveille les tentatives de bypass UAC, notamment :\n" +
                "• Utilisation de tokens d'accès volés\n" +
                "• Exploitation de services en SYSTEM\n" +
                "• Modification de clés de registre sensibles (Run, RunOnce)\n\n" +
                "Toute élévation non initiée par l'utilisateur → alerte HIGH."
            ),

            // ── Rapport / Export ──────────────────────────────────────────
            (
                new[] { "rapport", "report", "export", "pdf", "csv", "exporter" },
                "Génération de rapports dans l'EDR :\n\n" +
                "Formats disponibles : PDF, CSV, JSON\n\n" +
                "Types de rapports :\n" +
                "• Rapport d'incidents (alertes sur une période)\n" +
                "• Rapport de processus (activité des exécutables)\n" +
                "• Rapport réseau (connexions et transferts)\n\n" +
                "Accès : onglet 'Rapports' → choisir la période → Exporter."
            ),

            // ── Merci ─────────────────────────────────────────────────────
            (
                new[] { "merci", "thanks", "parfait", "super", "ok", "compris" },
                "De rien ! N'hésitez pas à poser d'autres questions sur l'EDR."
            ),
        };

        /// <summary>
        /// Cherche une règle correspondant au message et retourne la réponse.
        /// </summary>
        public string GetResponse(string userInput)
        {
            if (string.IsNullOrWhiteSpace(userInput))
                return "Veuillez saisir une question.";

            var input = userInput.ToLower().Trim();

            // Parcourir toutes les règles et retourner la première correspondance
            foreach (var (keywords, response) in _rules)
            {
                if (keywords.Any(keyword => input.Contains(keyword)))
                    return response;
            }

            // Aucune règle ne correspond → réponse par défaut
            return "Je n'ai pas trouvé de réponse à cette question.\n\n" +
                   "Essayez des mots-clés comme :\n" +
                   "alerte, processus, réseau, injection, ransomware,\n" +
                   "logs, rapport, privilège, faux positif, aide.";
        }
    }
}
