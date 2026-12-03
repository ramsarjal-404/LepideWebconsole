using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>A staged batch opened for normalisation: its header and each record line exactly as received, as bytes.</summary>
public sealed record BatchPayload(BatchHeader Header, IReadOnlyList<byte[]> Lines)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Decompresses and splits a batch. Null when the gzip or the header line cannot be read (the batch is then stuck).</summary>
    public static BatchPayload? Open(byte[] payload)
    {
        byte[] body;
        try
        {
            using var gzip = new GZipStream(new MemoryStream(payload), CompressionMode.Decompress);
            using var output = new MemoryStream();
            gzip.CopyTo(output);
            body = output.ToArray();
        }
        catch (Exception e) when (e is InvalidDataException or IOException)
        {
            return null;
        }

        var lines = new List<byte[]>();
        var start = 0;
        for (var i = 0; i <= body.Length; i++)
        {
            if (i == body.Length || body[i] == (byte)'\n')
            {
                var end = i > start && body[i - 1] == (byte)'\r' ? i - 1 : i;
                if (end > start)
                {
                    lines.Add(body[start..end]);
                }

                start = i + 1;
            }
        }

        if (lines.Count == 0)
        {
            return null;
        }

        try
        {
            var header = JsonSerializer.Deserialize<BatchHeader>(StrictUtf8.GetString(lines[0]), JsonSerializerOptions.Web);
            return header is null ? null : new BatchPayload(header, lines.Skip(1).ToList());
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads one record line. Null when it is not valid UTF-8, holds a NUL byte (raw or <c>\u0000</c> in a string), or is not a JSON object
    /// of the record's shape: such a record is <c>schema_invalid</c> at Core, because PostgreSQL text cannot hold it (§9.7.3).
    /// </summary>
    public static T? Read<T>(byte[] line) where T : class
    {
        if (Array.IndexOf(line, (byte)0) >= 0)
        {
            return null;
        }

        try
        {
            var node = JsonNode.Parse(StrictUtf8.GetString(line));
            if (node is not JsonObject || HoldsNul(node))
            {
                return null;
            }

            return node.Deserialize<T>(JsonSerializerOptions.Web);
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    private static bool HoldsNul(JsonNode? node) => node switch
    {
        JsonObject o => o.Any(p => p.Key.Contains('\0') || HoldsNul(p.Value)),
        JsonArray a => a.Any(HoldsNul),
        JsonValue v => v.TryGetValue<string>(out var s) && s.Contains('\0'),
        _ => false,
    };
}
