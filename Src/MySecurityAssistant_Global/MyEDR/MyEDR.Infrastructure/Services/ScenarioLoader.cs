using System.Text.Json;

namespace MyEDR.Infrastructure.Services;

public class ScenarioQA
{
    public string Question { get; set; } = "";
    public string Answer { get; set; } = "";
}

public class ScenarioItem
{
    public string Name { get; set; } = "";
    public string Message { get; set; } = "";
    public string Priority_Action { get; set; } = "";
    public List<string> Recommendations { get; set; } = new();
    public List<string> References { get; set; } = new();
    public List<ScenarioQA> Questions { get; set; } = new();
}

public class ScenarioLoader
{
    private readonly Dictionary<string, ScenarioItem> _scenarios = new();

    public bool Load(string jsonPath)
    {
        try
        {
            var json = File.ReadAllText(jsonPath);
            var doc = JsonDocument.Parse(json);
            var scenarios = doc.RootElement.GetProperty("scenarios");

            foreach (var item in scenarios.EnumerateObject())
            {
                System.Diagnostics.Debug.WriteLine($"[LOADER] Chargé : '{item.Name}'");
                var val = item.Value;
                var s = new ScenarioItem
                {
                    Name = item.Name,
                    Message = val.TryGetProperty("message", out var m) ? m.GetString() ?? "" : "",
                    Priority_Action = val.TryGetProperty("priority_action", out var pa) ? pa.GetString() ?? "" : "",
                };

                if (val.TryGetProperty("recommendations", out var recs))
                    foreach (var r in recs.EnumerateArray())
                        s.Recommendations.Add(r.GetString() ?? "");

                if (val.TryGetProperty("references", out var refs))
                    foreach (var r in refs.EnumerateArray())
                        s.References.Add(r.GetString() ?? "");

                if (val.TryGetProperty("questions", out var qs))
                {
                    foreach (var q in qs.EnumerateArray())
                    {
                        s.Questions.Add(new ScenarioQA
                        {
                            Question = q.TryGetProperty("question", out var qt) ? qt.GetString() ?? "" : "",
                            Answer = q.TryGetProperty("answer", out var at) ? at.GetString() ?? "" : "",
                        });
                    }
                }

                _scenarios[item.Name] = s;
            }
            System.Diagnostics.Debug.WriteLine($"[LOADER] Total chargé : {_scenarios.Count}");
            return true;

        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[SCENARIO] Erreur chargement : {ex.Message}");
            return false;
        }
    }

    public ScenarioItem? Get(string ruleName)
        => _scenarios.TryGetValue(ruleName, out var s) ? s : null;
}