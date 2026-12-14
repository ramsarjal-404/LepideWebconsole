using System.Text.Json.Nodes;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.DataSources;

/// <summary>Reads the source object of core-collection.md §4.2.1. A secret, or its reference, is never part of it.</summary>
public static class DataSourceViews
{
    private const string Select = """
        select s.id, s.kind, s.name, s.status, s.status_detail, s.last_event_at, s.last_batch_at, s.audit_options::text, s.created_at, s.updated_at, s.version,
               c.id, c.name, c.status,
               d.dns_name, d.netbios_name, d.domain_sid, d.forest, d.account_upn, d.native_auditing, d.native_auditing_checked_at,
               (select json_build_object('name', p.name, 'ip', coalesce(p.ip_override, p.ip)) from core.domain_controllers p
                where p.data_source_id = s.id and p.preferred)::text,
               (select count(*) from core.domain_controllers k where k.data_source_id = s.id),
               f.host, f.domain_or_workgroup, f.agent_status, f.agent_status_detail, f.native_auditing, f.native_auditing_detail::text, f.native_auditing_checked_at,
               p.id, p.name, f.os_version, c.version, f.account_upn,
               (select count(*) from core.resources r where r.data_source_id = s.id and r.kind = 'share' and r.deleted_at is null),
               (select max(t.expires_at) from core.collector_enrolment_tokens t where t.data_source_id = s.id and t.used_at is null and t.expires_at > now()),
               f.mode
        from core.data_sources s
        left join core.collectors c on c.id = s.collector_id
        left join core.directory_domains d on d.data_source_id = s.id
        left join core.file_servers f on f.data_source_id = s.id
        left join core.file_audit_policies p on p.id = f.policy_id
        """;

    /// <summary>
    /// <c>fileServer.agentStatus</c> (screen §2.2): the stored value, except that an installed agent whose collector has missed its
    /// heartbeats is <c>offline</c>.
    /// </summary>
    public static string AgentStatus(string stored, string? collectorStatus) => stored == "installed" && collectorStatus == "offline" ? "offline" : stored;

    /// <summary><c>fileServer.auditingStatus</c> is the source's status with <c>healthy</c> shown as <c>running</c> (D-M4-02).</summary>
    public static string AuditingStatus(string status) => status == "healthy" ? "running" : status;

    public static async Task<JsonObject?> GetAsync(TenantSession session, Guid id, CancellationToken ct) =>
        (await ListAsync(session, " where s.id = $1", [id], ct)).SingleOrDefault();

    public static async Task<List<JsonObject>> ListAsync(TenantSession session, string where, object?[] values, CancellationToken ct)
    {
        var items = new List<JsonObject>();
        await using var command = await session.CommandAsync(Select + where + " order by s.kind, lower(s.name) limit 1000", ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            DateTimeOffset? Time(int i) => reader.IsDBNull(i) ? null : reader.GetFieldValue<DateTimeOffset>(i);
            string? Text(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
            var kind = reader.GetString(1);
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(),
                ["kind"] = kind,
                ["name"] = reader.GetString(2),
                ["status"] = reader.GetString(3),
                ["statusDetail"] = Text(4),
                ["collector"] = reader.IsDBNull(11) ? null : new JsonObject
                {
                    ["id"] = reader.GetGuid(11).ToString(), ["name"] = reader.GetString(12), ["status"] = reader.GetString(13),
                },
                ["lastEventAt"] = Time(5),
                ["lastBatchAt"] = Time(6),
                ["auditOptions"] = JsonNode.Parse(reader.GetString(7)),
                ["createdAt"] = Time(8),
                ["updatedAt"] = Time(9),
                ["version"] = reader.GetInt32(10),
                ["activeDirectory"] = kind != "active_directory" || reader.IsDBNull(14) ? null : new JsonObject
                {
                    ["dnsName"] = reader.GetString(14),
                    ["netbiosName"] = Text(15),
                    ["domainSid"] = Text(16),
                    ["forest"] = Text(17),
                    ["account"] = reader.GetString(18),
                    ["nativeAuditing"] = reader.GetString(19),
                    ["nativeAuditingCheckedAt"] = Time(20),
                    ["preferredController"] = Text(21) is { } preferred ? JsonNode.Parse(preferred) : null,
                    ["controllerCount"] = reader.GetInt64(22),
                },
                ["fileServer"] = kind != "windows_file_server" || reader.IsDBNull(23) ? null : new JsonObject
                {
                    ["host"] = reader.GetString(23),
                    ["mode"] = reader.GetString(37),
                    ["domainOrWorkgroup"] = Text(24),
                    ["agentStatus"] = AgentStatus(reader.GetString(25), Text(13)),
                    ["agentStatusDetail"] = Text(26),
                    ["auditingStatus"] = AuditingStatus(reader.GetString(3)),
                    ["nativeAuditing"] = reader.GetString(27),
                    ["nativeAuditingDetail"] = Text(28) is { } detail ? JsonNode.Parse(detail) : null,
                    ["nativeAuditingCheckedAt"] = Time(29),
                    ["policy"] = new JsonObject { ["id"] = reader.GetGuid(30).ToString(), ["name"] = reader.GetString(31) },
                    ["osVersion"] = Text(32),
                    ["agentVersion"] = Text(33),
                    ["account"] = Text(34),
                    ["shareCount"] = reader.GetInt64(35),
                    ["enrolmentTokenExpiresAt"] = Time(36),
                },
                ["cloud"] = null,
            });
        }

        return items;
    }
}
