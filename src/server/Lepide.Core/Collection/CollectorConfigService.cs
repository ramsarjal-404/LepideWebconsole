using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Tenancy;

namespace Lepide.Core.Collection;

/// <summary>
/// Builds a collector's §9.3 configuration document and its entity tag. The configuration endpoint serves it; a change to what a collector
/// should run (file audit rules, policies, user groups, a file server's policy) calls <see cref="RefreshForPoliciesAsync"/> so the stored tag
/// moves at once and the collector's next heartbeat tells it to fetch again (§9.10 "Taking effect").
/// </summary>
public sealed class CollectorConfigService(TenantSession session, ISettings settings, ServerIdentity server, Commands.CommandSigner signer, TenantContext tenant)
{
    public sealed record Built(JsonObject Document, List<(JsonObject Source, Guid Reference)> Secrets, string Etag);

    public async Task<Built> BuildAsync(Guid collectorId, CancellationToken ct)
    {
        var sources = new JsonArray();
        var secrets = new List<(JsonObject Source, Guid Reference)>();
        var policies = new List<(JsonObject Options, Guid PolicyId)>();

        await using (var command = await session.CommandAsync(
            """
            select s.id, s.kind, s.status, s.audit_options::text, s.secret_ref, d.dns_name, d.account_upn,
                   coalesce((select json_agg(json_build_object('name', c.name, 'address', coalesce(c.ip_override, c.ip), 'preferred', c.preferred) order by c.name)
                             from core.domain_controllers c where c.data_source_id = s.id and c.included), '[]')::text,
                   coalesce((select json_object_agg(k.stream, k.position) from core.collection_checkpoints k where k.data_source_id = s.id), '{}')::text,
                   coalesce((select json_object_agg(b.stream, b.next) from (select stream, max(sequence) + 1 as next from core.ingestion_batches
                                                                            where data_source_id = s.id group by stream) b), '{}')::text,
                   d.domain_sid, f.host, f.mode, f.account_upn, f.policy_id
            from core.data_sources s left join core.directory_domains d on d.data_source_id = s.id left join core.file_servers f on f.data_source_id = s.id
            where s.collector_id = $1
            order by s.id
            """, ct, collectorId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var next = JsonNode.Parse(reader.GetString(9))!.AsObject();
                var sequences = new JsonObject();
                foreach (var stream in CollectorProtocolEndpoints.AllStreams)
                {
                    sequences[stream] = next[stream]?.GetValue<long>() ?? 1;
                }

                var options = new JsonObject
                {
                    ["auditOptions"] = JsonNode.Parse(reader.GetString(3)),
                    ["controllers"] = JsonNode.Parse(reader.GetString(7)),
                    ["filters"] = new JsonObject(),
                };
                if (!reader.IsDBNull(14))
                {
                    policies.Add((options, reader.GetGuid(14)));
                }

                var source = new JsonObject
                {
                    ["dataSourceId"] = reader.GetGuid(0).ToString(),
                    ["kind"] = reader.GetString(1),
                    ["state"] = reader.GetString(2) == "stopped" ? "stopped" : "started",
                    ["connection"] = !reader.IsDBNull(11)
                        ? new JsonObject { ["host"] = reader.GetString(11), ["mode"] = reader.GetString(12), ["account"] = reader.IsDBNull(13) ? null : reader.GetString(13) }
                        : reader.IsDBNull(5) ? new JsonObject() : new JsonObject { ["domainName"] = reader.GetString(5), ["account"] = reader.GetString(6), ["domainSid"] = reader.IsDBNull(10) ? null : reader.GetString(10) },
                    ["credential"] = null,
                    // The entity tag leaves the credential out, so a new secret must still change it for the collector to fetch the configuration again.
                    ["credentialVersion"] = reader.IsDBNull(4) ? null : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reader.GetString(4))))[..16].ToLowerInvariant(),
                    ["options"] = options,
                    ["checkpoints"] = JsonNode.Parse(reader.GetString(8)),
                    ["nextSequence"] = sequences,
                    ["modules"] = new JsonObject(),
                };
                if (!reader.IsDBNull(4) && Guid.TryParse(reader.GetString(4), out var reference))
                {
                    secrets.Add((source, reference));
                }

                sources.Add(source);
            }
        }

        var compiled = new Dictionary<Guid, JsonObject>();
        foreach (var (options, policyId) in policies)
        {
            if (!compiled.TryGetValue(policyId, out var filters))
            {
                compiled[policyId] = filters = await FiltersAsync(policyId, ct);
            }

            options["filters"] = filters.DeepClone();
        }

        var collectorSettings = await settings.GetAsync<JsonObject>(CoreSettings.CollectorsSettings, ct);
        var document = new JsonObject
        {
            ["tenantId"] = tenant.TenantId.ToString(),
            ["collectorId"] = collectorId.ToString(),
            ["heartbeatSeconds"] = await settings.GetAsync<int>(CoreSettings.HeartbeatSeconds, ct),
            ["bufferLimitBytes"] = collectorSettings?["bufferLimitGb"]?.GetValue<long>() is { } gb ? gb * 1024 * 1024 * 1024 : CollectorProtocolEndpoints.DefaultBufferLimitBytes,
            ["autoUpdate"] = collectorSettings?["autoUpdate"]?.GetValue<bool>() ?? false,
            ["latestVersion"] = ProductVersion.Current,
            ["serverThumbprints"] = new JsonArray(server.Thumbprint),
            ["commandKeys"] = new JsonArray((await signer.PublicKeysAsync(ct)).Select(k => (JsonNode)new JsonObject { ["keyId"] = k.KeyId, ["publicKey"] = k.PublicKey }).ToArray()),
            ["sources"] = sources,
        };

        // The entity tag covers everything except the credentials, which are encrypted afresh on each call.
        var etag = "\"" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(document.ToJsonString())))[..32].ToLowerInvariant() + "\"";
        return new Built(document, secrets, etag);
    }

    /// <summary>Stores the collector's current entity tag; the heartbeat reports it, so a moved tag makes the collector fetch again.</summary>
    public async Task<string> RefreshAsync(Guid collectorId, CancellationToken ct)
    {
        var built = await BuildAsync(collectorId, ct);
        await session.ExecuteAsync("update core.collectors set config_etag = $2 where id = $1 and config_etag is distinct from $2", ct, collectorId, built.Etag);
        return built.Etag;
    }

    /// <summary>
    /// Refreshes the collector that reads a source, and <paramref name="previousCollectorId"/> when the source has just left it. Every change to
    /// what a collector reads calls this in the same transaction: the heartbeat answers with the stored tag, so without it a running
    /// collector keeps its old configuration.
    /// </summary>
    public async Task RefreshForSourceAsync(Guid sourceId, Guid? previousCollectorId, CancellationToken ct)
    {
        var current = await session.ScalarAsync<Guid?>("select collector_id from core.data_sources where id = $1", ct, sourceId);
        foreach (var collector in new[] { current, previousCollectorId }.OfType<Guid>().Distinct())
        {
            await RefreshAsync(collector, ct);
        }
    }

    /// <summary>Refreshes every collector serving a file server under one of <paramref name="policyIds"/>.</summary>
    public async Task RefreshForPoliciesAsync(IEnumerable<Guid> policyIds, CancellationToken ct)
    {
        var ids = policyIds.Distinct().ToArray();
        if (ids.Length == 0)
        {
            return;
        }

        var collectors = new List<Guid>();
        await using (var command = await session.CommandAsync(
            """
            select distinct s.collector_id from core.file_servers f join core.data_sources s on s.id = f.data_source_id
            where f.policy_id = any($1) and s.collector_id is not null and s.removed_at is null
            """, ct, ids))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                collectors.Add(reader.GetGuid(0));
            }
        }

        foreach (var collector in collectors)
        {
            await RefreshAsync(collector, ct);
        }
    }

    /// <summary>Refreshes every collector the tenant has, for settings that every configuration carries.</summary>
    public async Task RefreshAllAsync(CancellationToken ct)
    {
        var collectors = new List<Guid>();
        await using (var command = await session.CommandAsync("select id from core.collectors where status <> 'revoked'", ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                collectors.Add(reader.GetGuid(0));
            }
        }

        foreach (var collector in collectors)
        {
            await RefreshAsync(collector, ct);
        }
    }

    /// <summary>The user identities the groups cover, directly or through nested group membership.</summary>
    private const string UsersOfGroups = """
        with m as (select identity_id from core.file_audit_user_group_members where group_id = any($1))
        select distinct u.id, u.sid from (
            select i.id, i.sid, i.kind from m join core.identities i on i.id = m.identity_id
            union
            select i.id, i.sid, i.kind from m join core.nested_membership n on n.group_id = m.identity_id join core.identities i on i.id = n.member_id
        ) u where u.kind in ('user', 'service_account', 'guest')
        """;

    public static async Task<long> CountUsersAsync(TenantSession session, Guid[] groups, CancellationToken ct) =>
        await session.ScalarAsync<long>($"select count(*) from ({UsersOfGroups}) x", ct, groups);

    /// <summary>§9.10 compiled filters: the policy's enabled rules, each with its users' SIDs when it names user groups.</summary>
    private async Task<JsonObject> FiltersAsync(Guid policyId, CancellationToken ct)
    {
        var rules = new List<(JsonObject Rule, Guid[] Groups)>();
        await using (var command = await session.CommandAsync(
            """
            select r.id, r.action, r.paths, r.file_types, r.operations, r.processes, r.users_mode,
                   coalesce((select array_agg(g.group_id) from core.file_audit_rule_user_groups g where g.rule_id = r.id), '{}')
            from core.file_audit_rules r where r.policy_id = $1 and r.enabled
            order by r.built_in_key is null, r.created_at, r.id
            """, ct, policyId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                static JsonArray Array(string[] values) => new(values.Select(v => (JsonNode)v).ToArray());
                var rule = new JsonObject
                {
                    ["id"] = reader.GetGuid(0).ToString(),
                    ["action"] = reader.GetString(1),
                    ["paths"] = Array(reader.GetFieldValue<string[]>(2)),
                    ["fileTypes"] = Array(reader.GetFieldValue<string[]>(3)),
                    ["operations"] = Array(reader.GetFieldValue<string[]>(4)),
                    ["processes"] = Array(reader.GetFieldValue<string[]>(5)),
                };
                rules.Add((rule, reader.GetString(6) == "selected" ? reader.GetFieldValue<Guid[]>(7) : []));
            }
        }

        foreach (var (rule, groups) in rules.Where(r => r.Groups.Length > 0))
        {
            var sids = new List<string>();
            await using var command = await session.CommandAsync($"select sid from ({UsersOfGroups}) x where sid is not null order by sid", ct, groups);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                sids.Add(reader.GetString(0));
            }

            rule["users"] = new JsonArray(sids.Select(s => (JsonNode)s).ToArray());
        }

        return new JsonObject { ["policyId"] = policyId.ToString(), ["rules"] = new JsonArray(rules.Select(r => (JsonNode)r.Rule).ToArray()) };
    }
}
