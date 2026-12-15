using System.Diagnostics;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Graph;

/// <summary>
/// <c>core.graph.refresh_effective_access</c>, every minute (core-collection.md §9.14.5). Loops until the queue is empty or 50 seconds have
/// passed, taking roots queued by a change before roots queued by a scan and the oldest first; each root is recomputed in its own
/// transaction with its queue row deleted. <c>core.effective_access.refreshed.v1</c> names the roots done, after every 500 and at the end.
/// </summary>
public sealed class RefreshEffectiveAccessJob(TenantSession session, EffectiveAccessCalculator calculator, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.graph.refresh_effective_access";
    public const int PublishEvery = 500;
    public static readonly TimeSpan Budget = TimeSpan.FromSeconds(50);

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var clock = Stopwatch.StartNew();
        var done = new List<Guid>();
        var total = 0;
        while (clock.Elapsed < Budget)
        {
            await session.BeginAsync(ct);
            var next = await session.ScalarAsync<Guid?>(
                "select resource_id from core.effective_access_queue order by priority, queued_at limit 1 for update skip locked", ct);
            if (next is not { } root)
            {
                await session.RollbackAsync(ct);
                break;
            }

            await calculator.ComputeAsync(root, time.GetUtcNow(), ct);
            await session.ExecuteAsync("delete from core.effective_access_queue where resource_id = $1", ct, root);
            done.Add(root);
            total++;
            if (done.Count >= PublishEvery)
            {
                Publish(done);
                done.Clear();
            }

            await session.CommitAsync(ct);
        }

        if (done.Count > 0)
        {
            await session.BeginAsync(ct);
            Publish(done);
            await session.CommitAsync(ct);
        }

        return new JsonObject { ["refreshed"] = total, ["remaining"] = await session.ScalarAsync<long>("select count(*) from core.effective_access_queue", ct) };
    }

    private void Publish(List<Guid> roots) =>
        session.Publish("core.effective_access.refreshed.v1", new { resourceIds = roots.Select(r => r.ToString()).ToArray(), count = roots.Count });
}
