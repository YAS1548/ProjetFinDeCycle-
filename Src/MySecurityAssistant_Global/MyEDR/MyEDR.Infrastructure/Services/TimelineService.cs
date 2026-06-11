using MyEDR.Core.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace MyEDR.Infrastructure.Services
{
    public class TimelineStep
    {
        public int StepNumber { get; set; }
        public string From { get; set; } = "";
        public string Action { get; set; } = "";
        public string To { get; set; } = "";
        public DateTime Timestamp { get; set; }
        public bool IsAlert { get; set; } = false;
    }
    public class TimelineService
    {
        public List<TimelineStep> BuildTimelineFromEdges(GraphSnapshot snapshot, string processGuid)
        {
            if (snapshot?.Edges == null) return new();

            string NormalizeId(string value) => value.Trim().Trim('{', '}');

            void AddIdVariants(HashSet<string> ids, string? value)
            {
                if (string.IsNullOrWhiteSpace(value))
                    return;

                var clean = NormalizeId(value);
                if (string.IsNullOrWhiteSpace(clean))
                    return;

                ids.Add(clean);
                ids.Add($"{{{clean}}}");
            }

            var alertCandidateIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddIdVariants(alertCandidateIds, processGuid);

            // 1. Chercher le node de l'alerte avec ProcessGuid ou Id, avec/sans accolades.
            var matchingNode = snapshot.Nodes?
                .FirstOrDefault(n =>
                {
                    var nodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    AddIdVariants(nodeIds, n.ProcessGuid);
                    AddIdVariants(nodeIds, n.Id);
                    return nodeIds.Overlaps(alertCandidateIds);
                });

            System.Diagnostics.Debug.WriteLine($"[TIMELINE] matchingNode = {matchingNode?.Id} Name={matchingNode?.Name}");

            if (matchingNode == null)
            {
                System.Diagnostics.Debug.WriteLine($"[TIMELINE] no matching node found");
                return new();
            }

            // 2. Construire tous les formats que le backend peut utiliser dans les edges.
            var candidateIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddIdVariants(candidateIds, matchingNode.Id);
            AddIdVariants(candidateIds, matchingNode.ProcessGuid);
            AddIdVariants(candidateIds, processGuid);

            System.Diagnostics.Debug.WriteLine($"[TIMELINE] candidate ids = {string.Join(", ", candidateIds)}");

            var fromCount = snapshot.Edges.Count(e => candidateIds.Contains(e.From));
            var toCount = snapshot.Edges.Count(e => candidateIds.Contains(e.To));
            System.Diagnostics.Debug.WriteLine($"[TIMELINE] edges From={fromCount} To={toCount}");

            foreach (var e in snapshot.Edges.Take(3))
                System.Diagnostics.Debug.WriteLine($"[EDGE] From='{e.From}' To='{e.To}'");

            // 3. Construire le lookup pour afficher des noms lisibles au lieu de GUID bruts.
            var nodeLookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            void AddLookup(string? value, string displayName)
            {
                if (string.IsNullOrWhiteSpace(value))
                    return;

                var clean = NormalizeId(value);
                if (string.IsNullOrWhiteSpace(clean))
                    return;

                nodeLookup[value] = displayName;
                nodeLookup[clean] = displayName;
                nodeLookup[$"{{{clean}}}"] = displayName;
            }

            foreach (var n in snapshot.Nodes ?? new List<Node>())
            {
                var displayName = !string.IsNullOrWhiteSpace(n.Name) ? n.Name : n.Id;
                AddLookup(n.Id, displayName);
                AddLookup(n.ProcessGuid, displayName);
            }

            string FormatEndpoint(string value)
            {
                if (nodeLookup.TryGetValue(value, out var displayName))
                    return displayName;

                var clean = NormalizeId(value);
                if (Guid.TryParse(clean, out _))
                    return $"entité inconnue ({clean[..Math.Min(8, clean.Length)]}...)";

                return value;
            }

            // 4. Chercher les edges avant et apres avec tous les formats possibles.
            var before = snapshot.Edges
                .Where(e => candidateIds.Contains(e.To))
                .OrderByDescending(e => e.Timestamp)
                .Take(2)
                .OrderBy(e => e.Timestamp)
                .ToList();

            var after = snapshot.Edges
                .Where(e => candidateIds.Contains(e.From))
                .OrderBy(e => e.Timestamp)
                .Take(3)
                .ToList();

            System.Diagnostics.Debug.WriteLine($"[TIMELINE] before={before.Count} after={after.Count}");

            var combined = before.Concat(after).ToList();

            if (combined.Count == 0) return new();

            return combined.Select((e, i) => new TimelineStep
            {
                StepNumber = i + 1,
                From = FormatEndpoint(e.From),
                Action = e.Action,
                To = FormatEndpoint(e.To),
                Timestamp = e.Timestamp,
                IsAlert = after.Contains(e)
            }).ToList();
        }


    }
}