using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lepide.Infrastructure.Audit;

/// <summary>
/// The one serialiser that produces the text an audit entry's hash covers (core.md §9.4). It writes JSON by RFC 8785 (JSON
/// Canonicalization Scheme): object members sorted by UTF-16 code units, numbers in the ECMAScript form, strings with minimal escaping.
/// Nothing else may build the canonical text.
/// </summary>
public static class AuditCanonicalWriter
{
    /// <summary>The canonical text of one entry: a JSON array of its fields in the fixed order of §9.4.</summary>
    public static string Write(AuditRecord entry)
    {
        var array = new JsonArray(
            JsonValue.Create(entry.Seq),
            JsonValue.Create(FormatTime(entry.OccurredAt)),
            JsonValue.Create(entry.ActorKind),
            entry.ActorId is { } a ? JsonValue.Create(a.ToString("D")) : null,
            JsonValue.Create(entry.ActorName),
            JsonValue.Create(entry.Action),
            entry.TargetKind is null ? null : JsonValue.Create(entry.TargetKind),
            entry.TargetId is null ? null : JsonValue.Create(entry.TargetId),
            entry.TargetName is null ? null : JsonValue.Create(entry.TargetName),
            JsonValue.Create(entry.Outcome),
            JsonValue.Create(entry.Summary),
            entry.Details?.DeepClone(),
            entry.Ip is null ? null : JsonValue.Create(entry.Ip),
            entry.CorrelationId is null ? null : JsonValue.Create(entry.CorrelationId));
        return Canonicalize(array);
    }

    /// <summary>RFC 3339 UTC to microseconds, the form of §9.4.</summary>
    public static string FormatTime(DateTimeOffset time) =>
        time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    /// <summary>Microsecond precision, as PostgreSQL stores <c>timestamptz</c>; applied before an entry is written so text and column agree.</summary>
    public static DateTimeOffset TruncateToMicroseconds(DateTimeOffset time) =>
        new(time.UtcTicks - (time.UtcTicks % 10), TimeSpan.Zero);

    public static string Canonicalize(JsonNode? node)
    {
        var builder = new StringBuilder();
        Write(builder, node);
        return builder.ToString();
    }

    public static string Canonicalize(string json) => Canonicalize(JsonNode.Parse(json));

    private static void Write(StringBuilder builder, JsonNode? node)
    {
        switch (node)
        {
            case null:
                builder.Append("null");
                break;
            case JsonObject obj:
                builder.Append('{');
                var first = true;
                foreach (var (key, value) in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
                {
                    if (!first)
                    {
                        builder.Append(',');
                    }

                    first = false;
                    WriteString(builder, key);
                    builder.Append(':');
                    Write(builder, value);
                }

                builder.Append('}');
                break;
            case JsonArray array:
                builder.Append('[');
                for (var i = 0; i < array.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }

                    Write(builder, array[i]);
                }

                builder.Append(']');
                break;
            case JsonValue value:
                WriteValue(builder, value);
                break;
        }
    }

    private static void WriteValue(StringBuilder builder, JsonValue value)
    {
        // Every kind of JsonValue (JsonElement-backed, serializer-built or made from a CLR value) can give its JsonElement this way;
        // GetValue<object>() cannot, for the serializer's own node types.
        var element = value.TryGetValue<JsonElement>(out var e) ? e : JsonSerializer.SerializeToElement(value);

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                WriteString(builder, element.GetString()!);
                break;
            case JsonValueKind.Number:
                builder.Append(FormatNumber(element.GetDouble()));
                break;
            case JsonValueKind.True:
                builder.Append("true");
                break;
            case JsonValueKind.False:
                builder.Append("false");
                break;
            case JsonValueKind.Null:
                builder.Append("null");
                break;
            default:
                Write(builder, JsonNode.Parse(element.GetRawText()));
                break;
        }
    }

    private static void WriteString(StringBuilder builder, string text)
    {
        builder.Append('"');
        foreach (var c in text)
        {
            switch (c)
            {
                case '"': builder.Append("\\\""); break;
                case '\\': builder.Append("\\\\"); break;
                case '\b': builder.Append("\\b"); break;
                case '\f': builder.Append("\\f"); break;
                case '\n': builder.Append("\\n"); break;
                case '\r': builder.Append("\\r"); break;
                case '\t': builder.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        builder.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        builder.Append(c);
                    }

                    break;
            }
        }

        builder.Append('"');
    }

    /// <summary>ECMAScript Number.prototype.toString for a finite double (RFC 8785 §3.2.2.3).</summary>
    public static string FormatNumber(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            throw new ArgumentException("JSON has no form for NaN or infinity.", nameof(value));
        }

        if (value == 0)
        {
            return "0";
        }

        var negative = value < 0;
        // "R" gives the shortest text that round-trips: digits and a decimal exponent.
        var shortest = Math.Abs(value).ToString("R", CultureInfo.InvariantCulture);
        var (digits, exponent) = Decompose(shortest);

        // n is the position of the decimal point relative to the digit string (ECMAScript's n): value = 0.d1d2... × 10^n.
        var k = digits.Length;
        var n = exponent + 1;
        var sb = new StringBuilder();
        if (negative)
        {
            sb.Append('-');
        }

        if (k <= n && n <= 21)
        {
            sb.Append(digits).Append('0', n - k);
        }
        else if (0 < n && n <= 21)
        {
            sb.Append(digits, 0, n).Append('.').Append(digits, n, k - n);
        }
        else if (-6 < n && n <= 0)
        {
            sb.Append("0.").Append('0', -n).Append(digits);
        }
        else
        {
            var e = n - 1;
            sb.Append(digits[0]);
            if (k > 1)
            {
                sb.Append('.').Append(digits, 1, k - 1);
            }

            sb.Append('e').Append(e >= 0 ? "+" : "-").Append(Math.Abs(e).ToString(CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    /// <summary>Splits .NET's round-trip text into significant digits (no leading or trailing zeros) and the exponent of the first digit.</summary>
    private static (string Digits, int Exponent) Decompose(string text)
    {
        var exponent = 0;
        var e = text.IndexOfAny(['E', 'e']);
        if (e >= 0)
        {
            exponent = int.Parse(text[(e + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            text = text[..e];
        }

        var dot = text.IndexOf('.', StringComparison.Ordinal);
        var intPart = dot >= 0 ? text[..dot] : text;
        var fracPart = dot >= 0 ? text[(dot + 1)..] : "";
        var all = intPart + fracPart;
        // Exponent of the first character of "all".
        var firstExponent = intPart.Length - 1 + exponent;
        var leading = 0;
        while (leading < all.Length - 1 && all[leading] == '0')
        {
            leading++;
        }

        var digits = all[leading..].TrimEnd('0');
        if (digits.Length == 0)
        {
            digits = "0";
        }

        return (digits, firstExponent - leading);
    }
}

/// <summary>The fields of one audit entry, as hashed. Times are UTC with microsecond precision.</summary>
public sealed record AuditRecord(
    long Seq,
    DateTimeOffset OccurredAt,
    string ActorKind,
    Guid? ActorId,
    string ActorName,
    string Action,
    string? TargetKind,
    string? TargetId,
    string? TargetName,
    string Outcome,
    string Summary,
    JsonNode? Details,
    string? Ip,
    string? CorrelationId);
