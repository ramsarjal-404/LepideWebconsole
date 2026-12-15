using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Collection.V1;
using Lepide.Infrastructure.Data;
using Microsoft.Extensions.Logging;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// <c>core.ingestion.normalise_state</c> (core-collection.md §9.7.3, §7): the state lane of one source. Streams in priority order
/// identities, resources, memberships, permissions, then by sequence; within a stream it never passes over a missing sequence, waiting up to 10 minutes
/// for it. A record that fails its schema, or a batch that fails three times (1, 5, 15 minutes), makes the batch <c>rejected</c> with its
/// payload kept, and raises <c>ingestion_failed</c>; state can always be read again from the source.
/// </summary>
public sealed class NormaliseStateJob(TenantSession session, SourceHealth health, IdentityResolver identities, ScanRuns scans, Graph.BroadClasses broadClasses,
    TimeProvider time, ILogger<NormaliseStateJob> logger) : IngestionLane(session, health, time, logger)
{
    /// <summary>The streams this lane processes, in priority order.</summary>
    public static readonly string[] Streams = ["identities", "resources", "memberships", "permissions"];

    public static readonly TimeSpan GapWait = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan[] Retry = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15)];
    private static readonly string[] IdentityKinds = ["user", "group", "service_account", "computer", "application", "guest"];
    private static readonly string[] ResourceKinds = ["file", "folder", "share", "site", "library", "mailbox", "team", "channel", "drive", "ou", "gpo", "domain", "container"];
    private static readonly string[] PermissionSources = ["acl", "share", "link", "role"];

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
        var kind = await Session.ScalarAsync<string>("select kind from core.data_sources where id = $1", ct, sourceId);
        var context = new StateContext(sourceId, kind ?? "", batch, publish, now);
        var invalid = batch.Stream switch
        {
            "identities" => await IdentitiesAsync(context, payload, ct),
            "resources" => await ResourcesAsync(context, payload, ct),
            "memberships" => await MembershipsAsync(context, payload, ct),
            "permissions" => await PermissionsAsync(context, payload, ct),
            _ => (int?)null,
        };

        if (invalid is { } ordinal)
        {
            // A state record that fails its schema rejects the whole batch: the lane rolls back what it already changed.
            throw new StateRecordInvalidException(ordinal);
        }

        await Closure.RebuildAsync(Session, context.ChangedGroups, ct);
        await GraphAsync(context, ct);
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

    private sealed class StateContext(Guid sourceId, string sourceKind, StagedBatch batch, bool publish, DateTimeOffset now)
    {
        public Guid SourceId { get; } = sourceId;

        /// <summary>The source's kind: a file server's groups are local, so their memberships carry <c>origin = local</c>.</summary>
        public string SourceKind { get; } = sourceKind;

        public StagedBatch Batch { get; } = batch;

        public bool Publish { get; } = publish;

        public DateTimeOffset Now { get; } = now;

        public HashSet<Guid> ChangedGroups { get; } = [];

        /// <summary>Identities whose broad class may have changed: upserted ones and both ends of a changed membership.</summary>
        public HashSet<Guid> ChangedMembers { get; } = [];

        /// <summary>Resources whose entries or root changed, and resources moved to another parent.</summary>
        public HashSet<Guid> ChangedPermissions { get; } = [];

        public HashSet<Guid> Moved { get; } = [];

        public short Priority => Batch.ScanRunId is null ? Graph.EffectiveAccessQueue.Change : Graph.EffectiveAccessQueue.Scan;

        public int Changed { get; set; }
    }

    private sealed class StateRecordInvalidException(int ordinal) : Exception($"State record {ordinal} is invalid.")
    {
        public int Ordinal { get; } = ordinal;
    }

    /// <summary>
    /// Keeps effective access current (§9.14.5): broad classes for the identities the batch touched, then the roots to recompute. A member
    /// of a changed membership that is itself a group takes its own members with it.
    /// </summary>
    private async Task GraphAsync(StateContext c, CancellationToken ct)
    {
        var now = c.Now;
        if (c.ChangedMembers.Count > 0 || c.ChangedGroups.Count > 0)
        {
            var members = c.ChangedMembers.ToHashSet();
            if (members.Count > 0)
            {
                await using var command = await Session.CommandAsync("select member_id from core.nested_membership where group_id = any($1::uuid[])", ct, members.ToArray());
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    members.Add(reader.GetGuid(0));
                }
            }

            var created = await broadClasses.RefreshAsync(members, c.ChangedGroups, now, ct);
            await Graph.EffectiveAccessQueue.EnqueueRootsNamingAsync(Session, [.. created], Graph.EffectiveAccessQueue.Change, now, ct);
            await Graph.EffectiveAccessQueue.EnqueueRootsNamingAsync(Session, c.ChangedGroups, Graph.EffectiveAccessQueue.Change, now, ct);
        }

        await Graph.EffectiveAccessQueue.EnqueueWithRootsBelowAsync(Session, c.ChangedPermissions, c.Priority, now, ct);
        await Graph.EffectiveAccessQueue.EnqueueWithRootsBelowAsync(Session, c.Moved, Graph.EffectiveAccessQueue.Change, now, ct, sharesOnly: false);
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

        // A deleted identity's rows are removed, not recomputed (§9.14.5).
        if (gone.Count > 0)
        {
            await Session.ExecuteAsync("delete from core.effective_access where identity_id = any($1::uuid[])", ct, gone.ToArray());
        }

        return null;
    }

    private async Task UpsertIdentityAsync(StateContext c, IdentityRecordV1 r, DateTimeOffset seen, CancellationToken ct)
    {
        var attributes = r.Attributes?.DeepClone().AsObject() ?? [];
        var kind = r.Kind!;

        // A domain's Domain Users (RID 513) is a broad principal of the directory (§9.7.3 step 4). A machine's local group with RID 513 ("None")
        // is not: it names one server's local users.
        var local = attributes["local"] is JsonValue l && l.TryGetValue<bool>(out var isLocal) && isLocal;

        // Each server's BUILTIN\Users is a broad principal like Everyone (§9.14.4 step 3).
        if (r.Sid is { } broadSid && IdentityResolver.BroadSids.Contains(broadSid))
        {
            attributes["broad"] = true;
        }

        if (!local && kind == "group" && r.Sid is { } sid513 && sid513.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && sid513.EndsWith("-513", StringComparison.Ordinal))
        {
            kind = "well_known";
            attributes["broad"] = true;
        }

        // A SID that is the same on every machine (BUILTIN\Administrators, BUILTIN\Users) names a different group in each server or domain, so
        // a real row with one never takes over, or replaces, the tenant's one well-known row for it.
        var takesOver = !string.IsNullOrEmpty(r.Sid) && !IdentityResolver.IsWellKnown(r.Sid);
        var existing = await IdentityRowAsync("data_source_id = $1 and source_key = $2", ct, c.SourceId, r.SourceKey!);
        if (existing is null && takesOver)
        {
            // Take-over: the placeholder for this SID becomes the real identity, so its ID, its edges and the audit events naming it stay.
            existing = await IdentityRowAsync("sid = $1 and kind in ('unresolved', 'well_known') and data_source_id is null", ct, r.Sid);
        }
        else if (existing is not null && takesOver)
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
            c.ChangedMembers.Add(id);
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
                attributes = $13::jsonb || case when attributes ? 'broadByThreshold' then '{"broad": true, "broadByThreshold": true}'::jsonb else '{}'::jsonb end,
                last_seen_at = greatest(last_seen_at, $14), deleted_at = null
            where id = $15
            """, ct, [.. values, existing.Id]);
        c.ChangedMembers.Add(existing.Id);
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
            var oldPath = await Session.ScalarAsync<string>("select path from core.resources where data_source_id = $1 and source_key = $2", ct, c.SourceId, r.SourceKey);
            var oldParent = await Session.ScalarAsync<Guid?>("select parent_id from core.resources where data_source_id = $1 and source_key = $2", ct, c.SourceId, r.SourceKey);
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

            // Moved to another parent: its root and the roots beneath it are recomputed (§9.14.5).
            if (oldPath is not null && parent is not null && oldParent != parent
                && await Session.ScalarAsync<Guid?>("select id from core.resources where data_source_id = $1 and source_key = $2", ct, c.SourceId, r.SourceKey) is { } moved)
            {
                c.Moved.Add(moved);
            }

            // A moved or renamed container: the source does not report its descendants, so their paths are recomputed from it (§9.7.3 step 3).
            if (oldPath is not null && !string.Equals(oldPath, r.Path, StringComparison.Ordinal))
            {
                await Session.ExecuteAsync(
                    """
                    with recursive tree (id) as (
                        select c.id from core.resources c join core.resources p on p.id = c.parent_id where p.data_source_id = $1 and p.source_key = $2
                        union
                        select c.id from core.resources c join tree t on c.parent_id = t.id
                    )
                    update core.resources d set path = $4 || substr(d.path, length($3) + 1)
                    from tree where d.id = tree.id and left(d.path, length($3)) = $3
                    """, ct, c.SourceId, r.SourceKey, oldPath, r.Path);
            }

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

    // ----- permissions -----

    /// <summary>
    /// Each record replaces every entry of its <c>source</c> on one resource (§9.7.1): the entries become <c>has_permission</c> edges from the
    /// trustee to the resource, compared by trustee and <c>entryKey</c> with the current ones, so only what changed is closed, opened and
    /// published. The record also sets the owner, <c>attributes.inheritanceDisabled</c>, whether the resource is a permission root, and
    /// <c>permission_root_id</c> for it and the descendants that take their root from it (§9.14.3).
    /// </summary>
    private async Task<int?> PermissionsAsync(StateContext c, BatchPayload payload, CancellationToken ct)
    {
        for (var i = 0; i < payload.Lines.Count; i++)
        {
            var r = BatchPayload.Read<PermissionRecordV1>(payload.Lines[i]);
            if (r is null || r.Op != "replace" || string.IsNullOrEmpty(r.ResourceKey) || r.Source is null || !PermissionSources.Contains(r.Source) || r.Entries is null
                || r.Entries.Any(e => e is null || string.IsNullOrEmpty(e.EntryKey) || e.Allow is null || e.Trustee is null
                                      || (string.IsNullOrEmpty(e.Trustee.Sid) && string.IsNullOrEmpty(e.Trustee.SourceKey) && string.IsNullOrEmpty(e.Trustee.LinkId))))
            {
                return i + 1;
            }

            var seen = r.ObservedAt ?? c.Now;
            var resource = await Session.ScalarAsync<Guid?>(
                "select id from core.resources where data_source_id = $1 and source_key = $2 and deleted_at is null", ct, c.SourceId, r.ResourceKey);
            if (resource is not { } resourceId)
            {
                // The resource is not collected (yet): the next scan sends both again.
                continue;
            }

            var wanted = new Dictionary<(Guid Trustee, string EntryKey), JsonObject>();
            foreach (var e in r.Entries)
            {
                // A trustee that is only a sharing link is the Microsoft 365 connector's; there is no identity to draw the edge from.
                if (await identities.ResolveAsync(c.SourceId, e.Trustee!.SourceKey, e.Trustee.Sid, seen, ct) is { } trustee)
                {
                    wanted[(trustee, e.EntryKey!)] = EdgeProperties(r.Source, e);
                }
            }

            var current = new List<(Guid Id, Guid Trustee, string EntryKey, string Properties)>();
            await using (var command = await Session.CommandAsync(
                """
                select id, from_id, properties ->> 'entryKey', properties::text from core.edges
                where kind = 'has_permission' and to_id = $1 and properties ->> 'source' = $2 and valid_to is null
                """, ct, resourceId, r.Source))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    current.Add((reader.GetGuid(0), reader.GetGuid(1), reader.IsDBNull(2) ? "" : reader.GetString(2), reader.GetString(3)));
                }
            }

            foreach (var edge in current)
            {
                if (wanted.TryGetValue((edge.Trustee, edge.EntryKey), out var properties))
                {
                    // The same entry: only its ordinal or display fields can differ, which is not a change of access.
                    if (!JsonNode.DeepEquals(JsonNode.Parse(edge.Properties), properties))
                    {
                        await Session.ExecuteAsync("update core.edges set properties = $2::jsonb where id = $1", ct, edge.Id, properties.ToJsonString());
                    }

                    wanted.Remove((edge.Trustee, edge.EntryKey));
                    continue;
                }

                await Session.ExecuteAsync("update core.edges set valid_to = $2 where id = $1", ct, edge.Id, seen);
                c.Changed++;
                c.ChangedPermissions.Add(resourceId);
                PublishPermission(c, "removed", edge.Trustee, resourceId, JsonNode.Parse(edge.Properties)!.AsObject(), seen);
            }

            foreach (var ((trustee, _), properties) in wanted)
            {
                var inserted = await Session.ExecuteAsync(
                    """
                    insert into core.edges (id, kind, from_kind, from_id, to_kind, to_id, properties, valid_from)
                    values ($1, 'has_permission', 'identity', $2, 'resource', $3, $4::jsonb, $5)
                    on conflict do nothing
                    """, ct, Guid.CreateVersion7(), trustee, resourceId, properties.ToJsonString(), seen);
                if (inserted > 0)
                {
                    c.Changed++;
                    c.ChangedPermissions.Add(resourceId);
                    PublishPermission(c, "added", trustee, resourceId, properties, seen);
                }
            }

            await ApplyResourceAsync(c, resourceId, r, seen, ct);
        }

        return null;
    }

    private static JsonObject EdgeProperties(string source, PermissionEntryV1 e)
    {
        var properties = new JsonObject
        {
            ["source"] = source,
            ["entryKey"] = e.EntryKey,
            ["rights"] = new JsonArray((e.Rights ?? []).Select(x => (JsonNode?)x).ToArray()),
            ["rawMask"] = e.RawMask,
            ["inheritanceFlags"] = e.InheritanceFlags,
            ["propagationFlags"] = e.PropagationFlags,
            ["allow"] = e.Allow,
            ["inherited"] = e.Inherited ?? false,
            ["ordinal"] = e.Ordinal,
            ["appliesTo"] = new JsonArray((e.AppliesTo ?? []).Select(x => (JsonNode?)x).ToArray()),
        };
        if (e.Scope is not null)
        {
            properties["scope"] = e.Scope;
        }

        if (e.ExpiresAt is not null)
        {
            properties["expiresAt"] = e.ExpiresAt;
        }

        return properties;
    }

    /// <summary>The owner, the inheritance flag, the root flag and the permission root of the resource the record is for.</summary>
    private async Task ApplyResourceAsync(StateContext c, Guid resourceId, PermissionRecordV1 r, DateTimeOffset seen, CancellationToken ct)
    {
        var owner = string.IsNullOrEmpty(r.OwnerSid) ? null : await identities.ResolveAsync(c.SourceId, null, r.OwnerSid, seen, ct);
        var patch = new JsonObject();
        if (r.Source == "acl")
        {
            patch["inheritanceDisabled"] = r.Protected ?? false;
        }

        if (r.PermissionRoot is { } isRoot)
        {
            patch["permissionRoot"] = isRoot;
        }

        await Session.ExecuteAsync(
            """
            update core.resources set owner_identity_id = coalesce($2, owner_identity_id), attributes = attributes || $3::jsonb,
                permissions_seen_at = greatest(permissions_seen_at, $4)
            where id = $1
            """, ct, resourceId, owner, patch.ToJsonString(), seen);

        if (r.PermissionRoot is not { } root)
        {
            return;
        }

        // A root is its own; any other resource has its parent's (parents arrive first, §9.7.3 step 3).
        var newRoot = root
            ? resourceId
            : await Session.ScalarAsync<Guid?>("select p.permission_root_id from core.resources r join core.resources p on p.id = r.parent_id where r.id = $1", ct, resourceId);
        var oldRoot = await Session.ScalarAsync<Guid?>("select permission_root_id from core.resources where id = $1", ct, resourceId);
        if (oldRoot == newRoot)
        {
            return;
        }

        // A resource that becomes a root gets rows; one that stops being one loses them.
        c.ChangedPermissions.Add(resourceId);

        await Session.ExecuteAsync("update core.resources set permission_root_id = $2 where id = $1", ct, resourceId, newRoot);

        // The descendants that take their root from this resource: down to, and not into, the next roots.
        await Session.ExecuteAsync(
            """
            with recursive tree (id) as (
                select id from core.resources where parent_id = $1 and coalesce((attributes ->> 'permissionRoot')::bool, false) = false
                union
                select c.id from core.resources c join tree t on c.parent_id = t.id where coalesce((c.attributes ->> 'permissionRoot')::bool, false) = false
            )
            update core.resources d set permission_root_id = $2 from tree where d.id = tree.id and d.permission_root_id is distinct from $2
            """, ct, resourceId, newRoot);
    }

    private void PublishPermission(StateContext c, string change, Guid trustee, Guid resource, JsonObject properties, DateTimeOffset at)
    {
        if (!c.Publish)
        {
            return;
        }

        Session.Publish("core.permission.changed.v1", new
        {
            dataSourceId = c.SourceId,
            edgeKind = "has_permission",
            change,
            fromKind = "identity",
            fromId = trustee,
            resourceId = resource,
            properties,
            cause = c.Batch.ScanRunId is null ? "incremental" : "scan",
            occurredAt = at,
            scanRunId = c.Batch.ScanRunId,
        }, "resource", resource.ToString());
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
            var properties = new JsonObject { ["origin"] = c.SourceKind == "windows_file_server" ? "local" : "directory", ["primary"] = r.Primary ?? false };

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
        c.ChangedMembers.Add(member);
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
        c.ChangedMembers.Add(member);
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
