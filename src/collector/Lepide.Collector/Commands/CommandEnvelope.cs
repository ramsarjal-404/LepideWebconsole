using System.Globalization;
using System.Text.Json.Nodes;

namespace Lepide.Collector.Commands;

/// <summary>A command as the server signed it (core-collection.md §9.3): exactly ten fields.</summary>
public sealed record CommandEnvelope(Guid Id, string Kind, Guid TenantId, Guid? DataSourceId, Guid CollectorId, DateTimeOffset IssuedAt, DateTimeOffset NotAfter,
    JsonObject Payload, string KeyId, string Signature)
{
    public static readonly string[] SignedFields = ["id", "kind", "tenantId", "dataSourceId", "collectorId", "issuedAt", "notAfter", "payload", "keyId"];

    /// <summary>Reads an envelope; false when a field is missing or has the wrong shape.</summary>
    public static bool TryParse(JsonObject raw, out CommandEnvelope? envelope)
    {
        envelope = null;
        try
        {
            if (!TryGuid(raw["id"], out var id) || !TryGuid(raw["tenantId"], out var tenant) || !TryGuid(raw["collectorId"], out var collector)
                || raw["kind"]?.GetValue<string>() is not { Length: > 0 } kind || raw["keyId"]?.GetValue<string>() is not { } keyId
                || raw["signature"]?.GetValue<string>() is not { } signature || raw["payload"] is not JsonObject payload
                || !TryTime(raw["issuedAt"], out var issuedAt) || !TryTime(raw["notAfter"], out var notAfter))
            {
                return false;
            }

            Guid? source = null;
            if (raw["dataSourceId"] is { } sourceNode)
            {
                if (!TryGuid(sourceNode, out var parsed))
                {
                    return false;
                }

                source = parsed;
            }

            envelope = new CommandEnvelope(id, kind, tenant, source, collector, issuedAt, notAfter, payload, keyId, signature);
            return true;
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static bool TryGuid(JsonNode? node, out Guid value)
    {
        value = default;
        return node is JsonValue v && v.TryGetValue<string>(out var text) && Guid.TryParse(text, out value);
    }

    private static bool TryTime(JsonNode? node, out DateTimeOffset value)
    {
        value = default;
        return node is JsonValue v && v.TryGetValue<string>(out var text)
            && DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);
    }
}

/// <summary>What the collector answers to <c>POST /commands/{id}/result</c>: <c>completed</c>, <c>failed</c> or <c>refused</c> (§9.3).</summary>
public sealed record CommandOutcome(string Status, JsonNode? Result = null, string? Reason = null)
{
    public static CommandOutcome Refused(string reason) => new("refused", null, reason);
}

/// <summary>A handler that ends in a failure it can describe: the result carries <c>{ "reason" }</c>.</summary>
public sealed class CommandFailedException(string reason) : Exception(reason);
