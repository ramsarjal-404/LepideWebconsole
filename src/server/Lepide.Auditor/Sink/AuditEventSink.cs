using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Auditing;
using Lepide.Contracts.Collection;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Npgsql;
using NpgsqlTypes;

namespace Lepide.Auditor.Sink;

/// <summary>
/// Auditor's audit-event sink (auditor.md §9.1). Works in the caller's open tenant transaction: every outcome is decided per record, the
/// stored rows, the batch row and the outbox event commit or roll back with the caller's batch.
/// </summary>
public sealed class AuditEventSink(TenantSession session, ISettings settings, IDataSourceDirectory sources, TimeProvider time) : IAuditEventSink
{
    public const string RetentionMonthsKey = "core.retention.audit_events_months";
    public const string BatchRecordedEvent = "auditor.audit_events.batch_recorded.v1";
    private const int MaxText = 4_000;

    public async Task<IReadOnlyList<AuditEventOutcome>> AppendAsync(IReadOnlyList<AuditEventRecord> records, CancellationToken ct)
    {
        if (session.Transaction is null)
        {
            throw new InvalidOperationException("IAuditEventSink.AppendAsync runs inside the caller's tenant transaction.");
        }

        var outcomes = new AuditEventOutcome?[records.Count];
        if (records.Count == 0)
        {
            return [];
        }

        // The batch's source is the first record's; a record naming another source, or one this tenant does not have, is refused.
        var batchSource = records[0].DataSourceId;
        var known = await sources.GetManyAsync([batchSource], ct);
        known.TryGetValue(batchSource, out var source);

        var now = time.GetUtcNow();
        var months = await settings.GetAsync<int>(RetentionMonthsKey, ct);
        var monthStart = new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var cutoff = monthStart.AddMonths(-months);
        var aheadLimit = now.AddMonths(1);

        for (var i = 0; i < records.Count; i++)
        {
            var r = records[i];
            outcomes[i] = Check(r, batchSource, source, cutoff, aheadLimit);
        }

        // Lockouts logged on several controllers are one event: the first stored within 30 seconds wins (§3.3, core-collection.md §9.8.4 rule 8).
        var accepted = new List<int>();
        for (var i = 0; i < records.Count; i++)
        {
            if (outcomes[i] is not null)
            {
                continue;
            }

            if (records[i] is { Category: "logon", Operation: "lockout" } lockout && await LockoutStoredAsync(lockout, records, accepted, ct))
            {
                outcomes[i] = AuditEventOutcome.Duplicate;
                continue;
            }

            accepted.Add(i);
        }

        if (accepted.Count > 0)
        {
            foreach (var month in accepted.Select(i => MonthOf(records[i].OccurredAt)).Distinct())
            {
                await session.ExecuteAsync("select auditor.ensure_partition($1::date)", ct, month);
            }

            var inserted = await InsertAsync(records, accepted, source!.Kind, now, ct);
            foreach (var i in accepted)
            {
                outcomes[i] = inserted.ContainsKey(i) ? AuditEventOutcome.Stored : AuditEventOutcome.Duplicate;
            }

            if (inserted.Count > 0)
            {
                await RecordBatchAsync(records, inserted, outcomes!, source.Kind, now, ct);
            }
        }

        return outcomes!;
    }

    private static AuditEventOutcome? Check(AuditEventRecord r, Guid batchSource, DataSourceInfo? source, DateTimeOffset cutoff, DateTimeOffset aheadLimit)
    {
        if (r.DataSourceId == Guid.Empty)
        {
            return AuditEventOutcome.Invalid("missing_field", "dataSourceId");
        }

        if (r.DataSourceId != batchSource || source is null)
        {
            return AuditEventOutcome.Invalid("unknown_data_source", "dataSourceId");
        }

        if (string.IsNullOrEmpty(r.Category))
        {
            return AuditEventOutcome.Invalid("missing_field", "category");
        }

        if (!AuditVocabulary.Operations.TryGetValue(r.Category, out var operations))
        {
            return AuditEventOutcome.Invalid("unknown_category", "category");
        }

        if (string.IsNullOrEmpty(r.Operation))
        {
            return AuditEventOutcome.Invalid("missing_field", "operation");
        }

        if (!operations.Contains(r.Operation))
        {
            return AuditEventOutcome.Invalid("unknown_operation", "operation");
        }

        if (string.IsNullOrEmpty(r.DedupeKey))
        {
            return AuditEventOutcome.Invalid("missing_field", "dedupeKey");
        }

        if (r.OccurredAt == default)
        {
            return AuditEventOutcome.Invalid("missing_field", "occurredAt");
        }

        if (r.Outcome is not ("success" or "failure"))
        {
            return AuditEventOutcome.Invalid("invalid_content", "outcome");
        }

        foreach (var (field, value) in TextFields(r))
        {
            if (value is not null && (value.Length > MaxText || value.Contains('\0', StringComparison.Ordinal)))
            {
                return AuditEventOutcome.Invalid("invalid_content", field);
            }
        }

        if (r.OccurredAt >= aheadLimit)
        {
            // Core quarantines these before calling the sink (time_in_future); one that arrives anyway is refused, never stored.
            return AuditEventOutcome.Invalid("invalid_content", "occurredAt");
        }

        return r.OccurredAt < cutoff ? AuditEventOutcome.OlderThanRetention : null;
    }

    private static IEnumerable<(string, string?)> TextFields(AuditEventRecord r) =>
    [
        ("dedupeKey", r.DedupeKey), ("actorName", r.ActorName), ("targetKind", r.TargetKind), ("targetPath", r.TargetPath),
        ("targetClass", r.TargetClass), ("whereHost", r.WhereHost), ("fromHost", r.FromHost), ("fromIp", r.FromIp),
        ("sourceEventId", r.SourceEventId),
    ];

    private static DateOnly MonthOf(DateTimeOffset t) => new(t.UtcDateTime.Year, t.UtcDateTime.Month, 1);

    private async Task<bool> LockoutStoredAsync(AuditEventRecord lockout, IReadOnlyList<AuditEventRecord> records, List<int> accepted, CancellationToken ct)
    {
        var account = lockout.ActorIdentityId?.ToString() ?? lockout.ActorName ?? "";
        await session.ExecuteAsync("select pg_advisory_xact_lock(hashtextextended($1, 0))", ct, $"auditor.lockout|{lockout.DataSourceId}|{account}");

        if (accepted.Any(j => records[j] is { Category: "logon", Operation: "lockout" } other && SameAccount(other, lockout) &&
                              (other.OccurredAt - lockout.OccurredAt).Duration() <= TimeSpan.FromSeconds(30)))
        {
            return true;
        }

        return await session.ScalarAsync<bool>(
            """
            select exists (select 1 from auditor.audit_events
                           where data_source_id = $1 and category = 'logon' and operation = 'lockout'
                             and (actor_identity_id = $2 or ($2 is null and actor_identity_id is null and actor_name = $3))
                             and occurred_at between $4 - interval '30 seconds' and $4 + interval '30 seconds')
            """,
            ct, lockout.DataSourceId, (object?)lockout.ActorIdentityId ?? DBNull.Value, lockout.ActorName, lockout.OccurredAt);
    }

    private static bool SameAccount(AuditEventRecord a, AuditEventRecord b) =>
        a.ActorIdentityId is { } id ? id == b.ActorIdentityId : b.ActorIdentityId is null && a.ActorName == b.ActorName;

    /// <summary>Inserts the accepted records in one statement with on-conflict-do-nothing; returns the indexes actually inserted.</summary>
    private async Task<Dictionary<int, Guid>> InsertAsync(IReadOnlyList<AuditEventRecord> records, List<int> accepted, string sourceKind, DateTimeOffset now, CancellationToken ct)
    {
        var ids = accepted.Select(_ => Guid.CreateVersion7(now)).ToArray();
        var rows = accepted.Select(i => records[i]).ToList();

        await using var command = await session.CommandAsync(
            """
            insert into auditor.audit_events
                (id, data_source_id, source_kind, occurred_at, received_at, category, operation, actor_identity_id, actor_name, target_kind,
                 target_resource_id, target_identity_id, target_path, target_class, what, where_host, from_host, from_ip, outcome,
                 source_event_id, dedupe_key, time_suspect)
            select t.id, t.source, $3, t.occurred, $4, t.category, t.operation, t.actor, t.actor_name, t.target_kind,
                   t.target_resource, t.target_identity, t.target_path, t.target_class, t.what::jsonb, t.where_host, t.from_host, t.from_ip,
                   t.outcome, t.source_event_id, t.dedupe_key, t.occurred > $4
            from unnest($1::uuid[], $2::uuid[], $5::timestamptz[], $6::text[], $7::text[], $8::uuid[], $9::text[], $10::text[], $11::uuid[],
                        $12::uuid[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[],
                        $21::text[])
                 as t(id, source, occurred, category, operation, actor, actor_name, target_kind, target_resource, target_identity,
                      target_path, target_class, what, where_host, from_host, from_ip, outcome, source_event_id, dedupe_key)
            on conflict (data_source_id, dedupe_key, occurred_at) do nothing
            returning id
            """,
            ct);

        void Add<T>(NpgsqlDbType type, IEnumerable<T> values) =>
            command.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Array | type, Value = values.ToArray() });

        Add(NpgsqlDbType.Uuid, ids);
        Add(NpgsqlDbType.Uuid, rows.Select(r => r.DataSourceId));
        command.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = sourceKind });
        command.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.TimestampTz, Value = now });
        Add(NpgsqlDbType.TimestampTz, rows.Select(r => r.OccurredAt));
        Add(NpgsqlDbType.Text, rows.Select(r => r.Category));
        Add(NpgsqlDbType.Text, rows.Select(r => r.Operation));
        Add(NpgsqlDbType.Uuid, rows.Select(r => r.ActorIdentityId));
        Add(NpgsqlDbType.Text, rows.Select(r => r.ActorName));
        Add(NpgsqlDbType.Text, rows.Select(r => r.TargetKind));
        Add(NpgsqlDbType.Uuid, rows.Select(r => r.TargetResourceId));
        Add(NpgsqlDbType.Uuid, rows.Select(r => r.TargetIdentityId));
        Add(NpgsqlDbType.Text, rows.Select(r => r.TargetPath));
        Add(NpgsqlDbType.Text, rows.Select(r => r.TargetClass));
        Add(NpgsqlDbType.Text, rows.Select(What));
        Add(NpgsqlDbType.Text, rows.Select(r => r.WhereHost));
        Add(NpgsqlDbType.Text, rows.Select(r => r.FromHost));
        Add(NpgsqlDbType.Text, rows.Select(r => r.FromIp));
        Add(NpgsqlDbType.Text, rows.Select(r => r.Outcome));
        Add(NpgsqlDbType.Text, rows.Select(r => r.SourceEventId));
        Add(NpgsqlDbType.Text, rows.Select(r => r.DedupeKey));

        var insertedIds = new HashSet<Guid>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                insertedIds.Add(reader.GetGuid(0));
            }
        }

        var inserted = new Dictionary<int, Guid>();
        for (var k = 0; k < accepted.Count; k++)
        {
            if (insertedIds.Contains(ids[k]))
            {
                inserted[accepted[k]] = ids[k];
            }
        }

        return inserted;
    }

    /// <summary>The stored <c>what</c> document: always the four keys of auditor.md §3.2.</summary>
    internal static string What(AuditEventRecord r)
    {
        var derived = new JsonObject();
        if (r.MemberIdentityId is { } member && r.Operation is "add_member" or "remove_member")
        {
            derived["memberIdentityId"] = member.ToString();
        }

        var what = new JsonObject
        {
            ["changes"] = new JsonArray(r.Changes.Select(c => (JsonNode)new JsonObject { ["attribute"] = c.Attribute, ["old"] = c.Old, ["new"] = c.New }).ToArray()),
            ["extra"] = r.Extra?.DeepClone() ?? new JsonObject(),
            ["derived"] = derived,
            ["sourceRecords"] = new JsonArray(r.SourceRecords.Select(s => (JsonNode)JsonValue.Create(s)!).ToArray()),
        };
        return what.ToJsonString();
    }

    private async Task RecordBatchAsync(IReadOnlyList<AuditEventRecord> records, Dictionary<int, Guid> inserted, AuditEventOutcome[] outcomes, string sourceKind,
        DateTimeOffset now, CancellationToken ct)
    {
        var rows = inserted.Keys.Select(i => records[i]).ToList();
        var source = rows[0].DataSourceId;
        var categories = rows.Select(r => r.Category).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        var from = rows.Min(r => r.OccurredAt);
        var to = rows.Max(r => r.OccurredAt);
        var batchRef = Guid.CreateVersion7(now);

        await session.ExecuteAsync(
            """
            insert into auditor.event_batches (id, data_source_id, source_kind, received_at, inserted_count, duplicate_count, too_old_count,
                                               invalid_count, categories, occurred_from, occurred_to)
            values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            """,
            ct, batchRef, source, sourceKind, now, inserted.Count,
            outcomes.Count(o => o.Status == "duplicate"), outcomes.Count(o => o.Status == "older_than_retention"),
            outcomes.Count(o => o.Status == "invalid"), categories, from, to);

        await session.ExecuteAsync(
            """
            insert into auditor.source_coverage (data_source_id, source_kind, events_from, activity_from, last_event_at, audited)
            values ($1, $2, $3, $3, $4, true)
            on conflict (data_source_id) do update set
                events_from = coalesce(auditor.source_coverage.events_from, excluded.events_from),
                activity_from = coalesce(auditor.source_coverage.activity_from, excluded.activity_from),
                last_event_at = greatest(auditor.source_coverage.last_event_at, excluded.last_event_at),
                audited = true, updated_at = now()
            """,
            ct, source, sourceKind, from, to);

        foreach (var r in rows.Where(r => r.Category == "logon" && r.ActorIdentityId is not null && r.Operation is "logon" or "logon_failed" or "lockout"))
        {
            var column = r.Operation switch { "logon" => "last_logon_at", "logon_failed" => "last_failed_logon_at", _ => "last_lockout_at" };
            await session.ExecuteAsync(
                $"""
                insert into auditor.account_activity (identity_id, data_source_id, {column}, last_logon_from)
                values ($1, $2, $3, case when $5 then $4 end)
                on conflict (identity_id) do update set
                    {column} = greatest(auditor.account_activity.{column}, excluded.{column}),
                    last_logon_from = case when $5 and (auditor.account_activity.last_logon_at is null or auditor.account_activity.last_logon_at < $3)
                                           then $4 else auditor.account_activity.last_logon_from end,
                    updated_at = now()
                """,
                ct, r.ActorIdentityId, r.DataSourceId, r.OccurredAt, r.FromHost ?? r.FromIp, r.Operation == "logon");
        }

        session.Publish(BatchRecordedEvent, new
        {
            batchRef,
            dataSourceId = source,
            sourceKind,
            categories,
            count = inserted.Count,
            firstId = inserted.Values.Min(),
            lastId = inserted.Values.Max(),
            occurredFrom = from,
            occurredTo = to,
        }, "audit_event_batch", batchRef.ToString());
    }
}
