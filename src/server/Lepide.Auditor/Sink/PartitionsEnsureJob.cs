using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;

namespace Lepide.Auditor.Sink;

/// <summary>
/// <c>auditor.partitions.ensure</c> (auditor.md §7): makes sure the audit-event partitions of the current month and the next three exist.
/// Scheduled daily at 00:30 UTC rather than monthly (D-M2-04); a missing month never loses an event, because the sink creates any month
/// it needs inside the retention period.
/// </summary>
public sealed class PartitionsEnsureJob(TenantSession session, TimeProvider time) : IJobHandler
{
    public const string JobType = "auditor.partitions.ensure";

    public string Type => JobType;

    public string Module => ModuleNames.Auditor;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var created = new JsonArray();
        for (var i = 0; i <= 3; i++)
        {
            var month = new DateOnly(now.Year, now.Month, 1).AddMonths(i);
            created.Add(await session.ScalarAsync<string>("select auditor.ensure_partition($1::date)", ct, month));
        }

        return new JsonObject { ["partitions"] = created };
    }
}
