using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;

namespace Lepide.Collector.Readers;

/// <summary>One domain controller's Security log, read in record-ID order.</summary>
public interface ISecurityLogSource
{
    Task<long> LastRecordIdAsync(CancellationToken ct);

    /// <summary>Up to <paramref name="max"/> records after <paramref name="afterRecordId"/>, oldest first; empty when there is nothing new.</summary>
    Task<IReadOnlyList<SecurityRecord>> ReadAsync(long afterRecordId, int max, CancellationToken ct);
}

/// <summary>
/// core-collection.md §9.8.4 and §9.4: reads 500 records at a time and hands the mapper one whole minute together with the previous minute and a
/// 5-second read-ahead. A minute is processed only when the log has passed it by 5 seconds. The minute and the last record ID are kept with the rows
/// they produced, so a restart continues where the acknowledged data ends. A jump in record IDs is reported as <c>events_missed</c>.
/// </summary>
public sealed class SecurityLogReader(Guid source, string controller, ISecurityLogSource log, SecurityEventMapper mapper, StreamBuffer buffer, TimeProvider time)
{
    public const int ReadSize = 500;
    private static readonly TimeSpan ReadAhead = TimeSpan.FromSeconds(5);
    private readonly List<SecurityRecord> _pending = [];
    private readonly string _key = $"sec:{source}:{controller}";
    private long _lastRead;
    private DateTimeOffset? _lastMinute;
    private bool _loaded;

    /// <summary>Reads what is new and processes every minute that is complete. Returns the number of minutes processed.</summary>
    public async Task<int> StepAsync(CancellationToken ct)
    {
        if (!_loaded)
        {
            await LoadAsync(ct);
        }

        while (await log.ReadAsync(_lastRead, ReadSize, ct) is { Count: > 0 } records)
        {
            if (_lastRead > 0 && records[0].RecordId > _lastRead + 1)
            {
                buffer.AppendRows(source, "health", [Missed(_lastRead + 1, records[0].RecordId - 1).ToJsonString()], "{}", time.GetUtcNow());
            }

            _pending.AddRange(records);
            _lastRead = records[^1].RecordId;
        }

        var now = time.GetUtcNow();
        var newest = _pending.Count == 0 ? (DateTimeOffset?)null : _pending.Max(r => r.TimeCreated);
        var processed = 0;
        for (var minute = _lastMinute!.Value.AddMinutes(1); minute <= Floor(now); minute = minute.AddMinutes(1))
        {
            var end = minute.AddMinutes(1) + ReadAhead;
            if (now < end && !(newest >= end))
            {
                break;
            }

            var window = _pending.Where(r => r.TimeCreated >= minute.AddMinutes(-1) && r.TimeCreated < end).ToList();
            var payloads = mapper.Map(window, minute).Events.Select(e => e.ToJsonString()).ToList();
            var recordId = _pending.Where(r => Floor(r.TimeCreated) == minute).Select(r => r.RecordId).DefaultIfEmpty(0).Max();
            var position = new JsonObject
            {
                ["logs"] = new JsonObject { [controller] = new JsonObject { ["minute"] = minute.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"), ["recordId"] = recordId } },
            }.ToJsonString();
            var local = new JsonObject { ["minute"] = minute.ToString("O"), ["recordId"] = Math.Max(recordId, _lastReadUpTo(minute)) }.ToJsonString();
            if (payloads.Count > 0)
            {
                buffer.AppendRows(source, "events", payloads, position, now, (_key, local));
            }
            else
            {
                buffer.SetLocalPosition(_key, local);
            }

            _lastMinute = minute;
            _pending.RemoveAll(r => r.TimeCreated < minute);
            processed++;
        }

        return processed;
    }

    private long _lastReadUpTo(DateTimeOffset minute) => _pending.Where(r => r.TimeCreated < minute.AddMinutes(1)).Select(r => r.RecordId).DefaultIfEmpty(0).Max();

    private async Task LoadAsync(CancellationToken ct)
    {
        if (buffer.GetLocalPosition(_key) is { } text && JsonNode.Parse(text) is JsonObject state)
        {
            _lastMinute = DateTimeOffset.Parse(state["minute"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
            _lastRead = state["recordId"]!.GetValue<long>();
        }
        else
        {
            // First start: the newest minute is the first one read; older records are not collected.
            _lastRead = await log.LastRecordIdAsync(ct);
            _lastMinute = Floor(time.GetUtcNow()).AddMinutes(-1);
        }

        _loaded = true;
    }

    private JsonObject Missed(long from, long to) => new()
    {
        ["kind"] = "events_missed", ["state"] = "notice", ["severity"] = "warning",
        ["detail"] = $"{controller}: records {from} to {to} were no longer in the Security log.",
        ["observedAt"] = time.GetUtcNow().ToString("O"), ["gapFrom"] = from, ["gapTo"] = to,
    };

    private static DateTimeOffset Floor(DateTimeOffset value) => new(value.UtcDateTime.Ticks - value.UtcDateTime.Ticks % TimeSpan.TicksPerMinute, TimeSpan.Zero);
}
