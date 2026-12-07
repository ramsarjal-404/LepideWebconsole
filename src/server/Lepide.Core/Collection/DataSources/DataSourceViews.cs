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
               (select count(*) from core.domain_controllers k where k.data_source_id = s.id)
        from core.data_sources s
        left join core.collectors c on c.id = s.collector_id
        left join core.directory_domains d on d.data_source_id = s.id
        """;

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
                ["fileServer"] = null,
                ["cloud"] = null,
            });
        }

        return items;
    }
}
