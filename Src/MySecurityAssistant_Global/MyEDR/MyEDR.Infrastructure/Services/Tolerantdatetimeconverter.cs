using System;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MyEDR.Infrastructure.Services;

/// <summary>
/// Converter DateTime tolérant : gère les cas où le backend envoie "" ou null
/// au lieu d'une date valide (cas des nœuds avec timestamp non initialisé).
/// Sans ce converter, System.Text.Json lève une exception qui casse la
/// désérialisation du graphe entier → 0 nœud côté UI.
/// </summary>
public sealed class TolerantDateTimeConverter : JsonConverter<DateTime>
{
    public override DateTime Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return DateTime.MinValue;

        if (reader.TokenType == JsonTokenType.String)
        {
            var s = reader.GetString();
            if (string.IsNullOrWhiteSpace(s))
                return DateTime.MinValue;

            // RoundtripKind respecte le 'Z' ISO-8601 envoyé par le backend
            // (ex: "2026-04-25T13:42:00.123Z") en tant que UTC.
            
            if (DateTime.TryParse(
                    s,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind,
                    out var dt))
                return dt;

            // Fallback : si le 'Z' final manque, on essaie de l'imposer en UTC.
            if (DateTime.TryParse(
                    s,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out dt))
                return dt;

            return DateTime.MinValue;
        }

        // Fallback si le backend envoie un epoch en ms
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt64(out var ms))
            return DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime;

        return DateTime.MinValue;
    }

    public override void Write(Utf8JsonWriter writer, DateTime value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));
    }
}