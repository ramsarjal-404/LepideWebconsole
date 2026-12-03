using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Collection.V1;
using Lepide.Infrastructure.Data;
using Microsoft.Extensions.Logging;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// <c>core.ingestion.normalise_state</c> (core-collection.md §9.7.3, §7): the state lane of one source. Streams in priority order
/// identities, resources, memberships, then by sequence; within a stream it never passes over a missing sequence, waiting up to 10 minutes
/// for it. A record that fails its schema, or a batch that fails three times (1, 5, 15 minutes), makes the batch <c>rejected</c> with its
/// payload kept, and raises <c>ingestion_failed</c>; state can always be read again from the source.
/// </summary>
public sealed class NormaliseStateJob(TenantSession session, SourceHealth health, IdentityResolver identities, ScanRuns scans, TimeProvider time,
    ILogger<NormaliseStateJob> logger) : IngestionLane(session, health, time, logger)
{
    /// <summary>The streams this lane processes, in priority order. <c>permissions</c> joins with the file-server connector (M3).</summary>
    public static readonly string[] Streams = ["identities", "resources", "memberships"];

    public static readonly TimeSpan GapWait = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan[] Retry = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15)];
    private static readonly string[] IdentityKinds = ["user", "group", "service_account", "computer", "application", "guest"];
    private static readonly string[] ResourceKinds = ["file", "folder", "share", "site", "library", "mailbox", "team", "channel", "drive", "ou", "gpo", "domain", "container"];

    public override string Type => CollectorProtocolEndpoints.NormaliseStateJob;

    protected override string Lane => "state";

    /// <summary>The first stream, in priority order, whose next sequence is ready: the one after the last done, or any after waiting 10 minutes.</summary>
    protected override async Task<StagedBatch?> NextAsync(Guid sourceId, DateTimeOffset now, CancellationToken ct)
    {
        foreach (var stream in Streams)
        {
            await using var command = await Session.CommandAsync(
                """
                select b.batch_id, b.stream, b.sequence, b.attempts, b.scan_run_id, b.received_at,
                       (select max(d.sequence) from core.ingestion_batches d where d.data_source_id = $1 and d.stream = $2 and d.status <> 'staged')
                from core.ingestion_batches b
                where b.data_source_id = $1 and b.stream = $2 and b.status = 'staged' and b.stuck_reason is null
                  and (b.next_attempt_at is null or b.next_attempt_at <= $3)
                order by b.sequence
                limit 1
                """, ct, sourceId, stream, now);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                continue;
            }

            var batch = new StagedBatch(reader.GetGuid(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt32(3), reader.IsDBNull(4) ? null : reader.GetGuid(4),
                reader.GetFieldValue<DateTimeOffset>(5));
            var lastDone = reader.IsDBNull(6) ? (long?)null : reader.GetInt64(6);
            if (lastDone is null || batch.Sequence == lastDone + 1 || batch.ReceivedAt + GapWait <= now)
            {
                return batch;
            }
        }

        return null;
    }

    protected override async Task<JsonObject> ProcessAsync(Guid sourceId, StagedBatch batch, BatchPayload payload, CancellationToken ct)
    {
        var now = Time.GetUtcNow();
        var lastDone = await Session.ScalarAsync<long?>(
            "select max(sequence) from core.ingestion_batches where data_source_id = $1 and stream = $2 and status <> 'staged'", ct, sourceId, batch.Stream);
        if (lastDone is { } last && batch.Sequence > last + 1)
        {
            await Health.RaiseAsync(sourceId, "ingestion_failed", "error",
                $"Batch {last + 1} of stream {batch.Stream} did not arrive. A full scan will read the source again.", "server",
                new JsonObject { ["stream"] = batch.Stream, ["missingFrom"] = last + 1, ["missingTo"] = batch.Sequence - 1 }, $"gap:{batch.Stream}", ct: ct);
        }

        var publish = !await scans.IsBaselineAsync(batch.ScanRunId, ct);
        var context = new StateContext(sourceId, batch, publish, now);
        var invalid = batch.Stream switch
        {
            "identities" => await IdentitiesAsync(context, payload, ct),
            "resources" => await ResourcesAsync(context, payload, ct),
            "memberships" => await MembershipsAsync(context, payload, ct),
            _ => (int?)null,
        };

        if (invalid is { } ordinal)
        {
            // A state record that fails its schema rejects the whole batch: the lane rolls back what it already changed.
            throw new StateRecordInvalidException(ordinal);
        }

        await Closure.RebuildAsync(Session, context.ChangedGroups, ct);
        await Session.ExecuteAsync("update core.ingestion_batches set status = 'processed', processed_at = $2, error = null where batch_id = $1", ct,
            batch.BatchId, now);
        await Session.ExecuteAsync("delete from core.ingestion_batch_payloads where batch_id = $1", ct, batch.BatchId);
        await scans.TryCloseAsync(sourceId, ct);
        return new JsonObject { ["status"] = "processed", ["records"] = payload.Lines.Count, ["changed"] = context.Changed };
    }

    /// <summary>
    /// Retried at 1, 5 and 15 minutes; then, or at once for a record that fails its schema, the batch becomes <c>rejected</c> with its payload
    /// kept, and <c>ingestion_failed</c> is raised. A rejected batch counts as done, so the lane continues with the next.
    /// </summary>
    protected override async Task FailedAsync(Guid sourceId, StagedBatch batch, Exception error, DateTimeOffset now, CancellationToken ct)
    {
        var attempts = batch.Attempts + 1;
        var detail = JsonSerializer.Serialize(error is StateRecordInvalidException invalid
            ? new { category = "schema_invalid", message = $"Record {invalid.Ordinal} does not match the {batch.Stream} schema.", at = now }
            : new { category = error.GetType().Name, message = Describe(error), at = now });
        if (error is StateRecordInvalidException || attempts > Retry.Length)
        {
            await Session.ExecuteAsync("update core.ingestion_batches set status = 'rejected', attempts = $2, error = $3::jsonb, processed_at = $4 where batch_id = $1",
                ct, batch.BatchId, attempts, detail, now);
            await Health.RaiseAsync(sourceId, "ingestion_failed", "error",
                $"Batch {batch.Sequence} of stream {batch.Stream} was rejected. A full scan will read the source again.", "server",
                new JsonObject { ["batchId"] = batch.BatchId.ToString(), ["stream"] = batch.Stream }, batch.BatchId.ToString(), ct: ct);
            await scans.TryCloseAsync(sourceId, ct);
            return;
        }

        await Session.ExecuteAsync("update core.ingestion_batches set attempts = $2, next_attempt_at = $3, error = $4::jsonb where batch_id = $1", ct,
            batch.BatchId, attempts, now + Retry[attempts - 1], detail);
    }

    private sealed class StateContext(Guid sourceId, StagedBatch batch, bool publish, DateTimeOffset now)
    {
        public Guid SourceId { get; } = sourceId;

        public StagedBatch Batch { get; } = batch;

        public bool Publish { get; } = publish;

        public DateTimeOffset Now { get; } = now;

        public HashSet<Guid> ChangedGroups { get; } = [];

        public int Changed { get; set; }
    }

    private sealed class StateRecordInvalidException(int ordinal) : Exception($"State record {ordinal} is invalid.")
    {
        public int Ordinal { get; } = ordinal;
    }

    // ----- identities -----

    private async Task<int?> IdentitiesAsync(StateContext c, BatchPayload payload, CancellationToken ct)
    {
        var gone = new List<Guid>();
        for (var i = 0; i < payload.Lines.Count; i++)
        {
            var r = BatchPayload.Read<IdentityRecordV1>(payload.Lines[i]);
            if (r is null || string.IsNullOrEmpty(r.SourceKey) || r.Op is not ("upsert" or "delete")
                || (r.Op == "upsert" && (string.IsNullOrEmpty(r.Name) || r.Kind is null || !IdentityKinds.Contains(r.Kind))))
            {
                return i + 1;
            }

            var seen = r.ObservedAt ?? c.Now;
            if (r.Op == "delete")
            {
                var id = await Session.ScalarAsync<Guid?>(
                    "update core.identities set deleted_at = $3 where data_source_id = $1 and source_key = $2 and deleted_at is null returning id", ct,
                    c.SourceId, r.SourceKey, seen);
                if (id is { } deleted)
                {
                    gone.Add(deleted);
                    c.Changed++;
                    if (c.Publish)
                    {
                        Session.Publish("core.identity.deleted.v1", new { identityId = deleted, dataSourceId = c.SourceId, kind = r.Kind, changed = Array.Empty<string>() },
                            "identity", deleted.ToString());
                    }
                }

                continue;
            }

            await UpsertIdentityAsync(c, r, seen, ct);
        }

        await Closure.RemoveIdentitiesAsync(Session, gone, c.Now, ct);
        return null;
    }

    private async Task UpsertIdentityAsync(StateContext c, IdentityRecordV1 r, DateTimeOffset seen, CancellationToken ct)
    {
        var attributes = r.Attributes?.DeepClone().AsObject() ?? [];
        var kind = r.Kind!;

        // A domain's Domain Users (RID 513) is a broad principal of the directory (§9.7.3 step 4).
        if (kind == "group" && r.Sid is { } sid513 && sid513.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && sid513.EndsWith("-513", StringComparison.Ordinal))
        {
            kind = "well_known";
            attributes["broad"] = true;
        }

        var existing = await IdentityRowAsync("data_source_id = $1 and source_key = $2", ct, c.SourceId, r.SourceKey!);
        if (existing is null && !string.IsNullOrEmpty(r.Sid))
        {
            // Take-over: the placeholder for this SID becomes the real identity, so its ID, its edges and the audit events naming it stay.
            existing = await IdentityRowAsync("sid = $1 and kind in ('unresolved', 'well_known') and data_source_id is null", ct, r.Sid);
        }
        else if (existing is not null && !string.IsNullOrEmpty(r.Sid))
        {
            // A real row and a placeholder both exist: the placeholder's edges move to the real row and the placeholder goes.
            var placeholder = await Session.ScalarAsync<Guid?>(
                "select id from core.identities where sid = $1 and kind in ('unresolved', 'well_known') and data_source_id is null and id <> $2", ct, r.Sid, existing.Id);
            if (placeholder is { } p)
            {
                await Session.ExecuteAsync("update core.edges set from_id = $2 where from_id = $1 and valid_to is null", ct, p, existing.Id);
                await Session.ExecuteAsync("update core.edges set to_id = $2 where to_id = $1 and valid_to is null", ct, p, existing.Id);
                await Session.ExecuteAsync("delete from core.identities where id = $1", ct, p);
                c.ChangedGroups.Add(existing.Id);
            }
        }

        var values = new object?[]
        {
            c.SourceId, r.SourceKey, kind, r.Sid, r.Name, r.DisplayName, r.Upn, r.Email, r.DistinguishedName, r.Enabled, r.LastLogonAt, r.PasswordLastSetAt,
            attributes.ToJsonString(), seen,
        };
        if (existing is null)
        {
            var id = Guid.CreateVersion7();
            await Session.ExecuteAsync(
                """
                insert into core.identities (data_source_id, source_key, kind, sid, name, display_name, upn, email, distinguished_name, enabled,
                                             last_logon_at, password_last_set_at, attributes, first_seen_at, last_seen_at, id)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $14, $15)
                """, ct, [.. values, id]);
            c.Changed++;
            if (c.Publish)
            {
                Session.Publish("core.identity.created.v1", new { identityId = id, dataSourceId = c.SourceId, kind, changed = Array.Empty<string>() }, "identity", id.ToString());
            }

            return;
        }

        var changed = existing.Changes(kind, r);
        await Session.ExecuteAsync(
            """
            update core.identities set data_source_id = $1, source_key = $2, kind = $3, sid = $4, name = $5, display_name = $6, upn = $7, email = $8,
                distinguished_name = $9, enabled = $10, last_logon_at = greatest(last_logon_at, $11), password_last_set_at = $12,
                attributes = $13::jsonb, last_seen_at = greatest(last_seen_at, $14), deleted_at = null
            where id = $15
            """, ct, [.. values, existing.Id]);
        if (changed.Count > 0)
        {
            c.Changed++;
            if (c.Publish)
            {
                Session.Publish("core.identity.changed.v1", new { identityId = existing.Id, dataSourceId = c.SourceId, kind, changed }, "identity", existing.Id.ToString());
            }
        }
    }

    private sealed record IdentityRow(Guid Id, string Kind, string? Sid, string Name, string? DisplayName, string? Upn, string? Email, string? Dn, bool? Enabled,
        bool Deleted)
    {
        public List<string> Changes(string kind, IdentityRecordV1 r)
        {
            var changed = new List<string>();
            void Check(string name, object? a, object? b)
            {
                if (!Equals(a, b))
                {
                    changed.Add(name);
                }
            }

            Check("kind", Kind, kind);
            Check("sid", Sid, r.Sid);
            Check("name", Name, r.Name);
            Check("displayName", DisplayName, r.DisplayName);
            Check("upn", Upn, r.Upn);
            Check("email", Email, r.Email);
            Check("distinguishedName", Dn, r.DistinguishedName);
            Check("enabled", Enabled, r.Enabled);
            Check("deleted", Deleted, false);
            return changed;
        }
    }

    private async Task<IdentityRow?> IdentityRowAsync(string where, CancellationToken ct, params object?[] values)
    {
        await using var command = await Session.CommandAsync(
            $"select id, kind, sid, name, display_name, upn, email, distinguished_name, enabled, deleted_at is not null from core.identities where {where} limit 1",
            ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        string? S(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
        return new IdentityRow(reader.GetGuid(0), reader.GetString(1), S(2), reader.GetString(3), S(4), S(5), S(6), S(7),
            reader.IsDBNull(8) ? null : reader.GetBoolean(8), reader.GetBoolean(9));
    }

    // ----- resources -----

    private async Task<int?> ResourcesAsync(StateContext c, BatchPayload payload, CancellationToken ct)
    {
        for (var i = 0; i < payload.Lines.Count; i++)
        {
            var r = BatchPayload.Read<ResourceRecordV1>(payload.Lines[i]);
            if (r is null || string.IsNullOrEmpty(r.SourceKey) || r.Op is not ("upsert" or "delete")
                || (r.Op == "upsert" && (string.IsNullOrEmpty(r.Path) || string.IsNullOrEmpty(r.Name) || r.Kind is null || !ResourceKinds.Contains(r.Kind))))
            {
                return i + 1;
            }

            var seen = r.ObservedAt ?? c.Now;
            if (r.Op == "delete")
            {
                c.Changed += await Session.ExecuteAsync(
                    "update core.resources set deleted_at = $3 where data_source_id = $1 and source_key = $2 and deleted_at is null", ct, c.SourceId, r.SourceKey, seen);
                continue;
            }

            // Parents arrive before children; a child whose parent is unknown stays without one until the parent arrives.
            var parent = string.IsNullOrEmpty(r.ParentKey)
                ? null
                : await Session.ScalarAsync<Guid?>("select id from core.resources where data_source_id = $1 and source_key = $2", ct, c.SourceId, r.ParentKey);
            var owner = string.IsNullOrEmpty(r.OwnerSid) ? null : await identities.ResolveAsync(c.SourceId, null, r.OwnerSid, seen, ct);
            var id = Guid.CreateVersion7();
            await Session.ExecuteAsync(
                """
                insert into core.resources (id, data_source_id, source_key, kind, parent_id, path, name, owner_identity_id, size_bytes, modified_at, attributes,
                                            first_seen_at, last_seen_at)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $12)
                on conflict (data_source_id, source_key) do update set kind = excluded.kind, parent_id = coalesce(excluded.parent_id, core.resources.parent_id),
                    path = excluded.path, name = excluded.name, owner_identity_id = excluded.owner_identity_id, size_bytes = excluded.size_bytes,
                    modified_at = excluded.modified_at, attributes = excluded.attributes, last_seen_at = greatest(core.resources.last_seen_at, excluded.last_seen_at),
                    deleted_at = null
                """, ct, id, c.SourceId, r.SourceKey, r.Kind, parent, r.Path, r.Name, owner, r.SizeBytes, r.ModifiedAt, WithParentKey(r).ToJsonString(), seen);

            // Children that arrived before this parent are attached now.
            await Session.ExecuteAsync(
                """
                update core.resources c set parent_id = p.id from core.resources p
                where p.data_source_id = $1 and p.source_key = $2 and c.data_source_id = $1 and c.parent_id is null
                  and c.attributes ->> 'parentKey' = $2
                """, ct, c.SourceId, r.SourceKey);
            c.Changed++;
        }

        return null;
    }

    /// <summary>The record's attributes, with <c>parentKey</c> kept so a child that arrived before its parent is attached when the parent arrives.</summary>
    private static JsonObject WithParentKey(ResourceRecordV1 r)
    {
        var attributes = r.Attributes?.DeepClone().AsObject() ?? [];
        if (!string.IsNullOrEmpty(r.ParentKey))
        {
            attributes["parentKey"] = r.ParentKey;
        }

        return attributes;
    }

    // ----- memberships -----

    private async Task<int?> MembershipsAsync(StateContext c, BatchPayload payload, CancellationToken ct)
    {
        for (var i = 0; i < payload.Lines.Count; i++)
        {
            var r = BatchPayload.Read<MembershipRecordV1>(payload.Lines[i]);
            if (r is null || string.IsNullOrEmpty(r.GroupKey) || r.Op is not ("add" or "remove" or "replace")
                || (r.Op == "replace" ? r.Members is null : r.Member is null))
            {
                return i + 1;
            }

            var seen = r.ObservedAt ?? c.Now;
            var group = await identities.ByKeyAsync(c.SourceId, r.GroupKey, ct)
                        ?? await identities.StubAsync(c.SourceId, r.GroupKey, "group", null, r.GroupKey, seen, ct);
            var properties = new JsonObject { ["origin"] = "directory", ["primary"] = r.Primary ?? false };

            if (r.Op == "replace")
            {
                var wanted = new HashSet<Guid>();
                foreach (var m in r.Members!)
                {
                    if (await identities.ResolveAsync(c.SourceId, m.SourceKey, m.Sid, seen, ct) is { } member)
                    {
                        wanted.Add(member);
                    }
                }

                var current = new List<Guid>();
                await using (var command = await Session.CommandAsync(
                    "select from_id from core.edges where kind = 'member_of' and to_id = $1 and valid_to is null", ct, group))
                await using (var reader = await command.ExecuteReaderAsync(ct))
                {
                    while (await reader.ReadAsync(ct))
                    {
                        current.Add(reader.GetGuid(0));
                    }
                }

                foreach (var gone in current.Where(m => !wanted.Contains(m)))
                {
                    await RemoveEdgeAsync(c, gone, group, seen, ct);
                }

                foreach (var added in wanted.Where(m => !current.Contains(m)))
                {
                    await AddEdgeAsync(c, added, group, properties, seen, ct);
                }

                continue;
            }

            var memberId = await identities.ResolveAsync(c.SourceId, r.Member!.SourceKey, r.Member.Sid, seen, ct);
            if (memberId is null)
            {
                return i + 1;
            }

            if (r.Op == "add")
            {
                await AddEdgeAsync(c, memberId.Value, group, properties, seen, ct);
            }
            else
            {
                await RemoveEdgeAsync(c, memberId.Value, group, seen, ct);
            }
        }

        return null;
    }

    private async Task AddEdgeAsync(StateContext c, Guid member, Guid group, JsonObject properties, DateTimeOffset at, CancellationToken ct)
    {
        var inserted = await Session.ExecuteAsync(
            """
            insert into core.edges (id, kind, from_kind, from_id, to_kind, to_id, properties, valid_from)
            values ($1, 'member_of', 'identity', $2, 'identity', $3, $4::jsonb, $5)
            on conflict do nothing
            """, ct, Guid.CreateVersion7(), member, group, properties.ToJsonString(), at);
        if (inserted == 0)
        {
            return;
        }

        c.Changed++;
        c.ChangedGroups.Add(group);
        PublishMembership(c, "added", member, group, properties, at);
    }

    private async Task RemoveEdgeAsync(StateContext c, Guid member, Guid group, DateTimeOffset at, CancellationToken ct)
    {
        var properties = await Session.ScalarAsync<string>(
            "update core.edges set valid_to = $3 where kind = 'member_of' and from_id = $1 and to_id = $2 and valid_to is null returning properties::text", ct,
            member, group, at);
        if (properties is null)
        {
            return;
        }

        c.Changed++;
        c.ChangedGroups.Add(group);
        PublishMembership(c, "removed", member, group, JsonNode.Parse(properties)!.AsObject(), at);
    }

    private void PublishMembership(StateContext c, string change, Guid member, Guid group, JsonObject properties, DateTimeOffset at)
    {
        if (!c.Publish)
        {
            return;
        }

        Session.Publish("core.permission.changed.v1", new
        {
            dataSourceId = c.SourceId,
            edgeKind = "member_of",
            change,
            fromKind = "identity",
            fromId = member,
            groupId = group,
            properties,
            cause = c.Batch.ScanRunId is null ? "incremental" : "scan",
            occurredAt = at,
            scanRunId = c.Batch.ScanRunId,
        }, "identity", group.ToString());
    }
}
