using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Lepide.Core.Graph;

/// <summary>
/// <c>core.graph.refresh_effective_access</c>, every minute (core-collection.md §9.14.5). Loops until the queue is empty or 50 seconds have
/// passed, taking roots queued by a change before roots queued by a scan and the oldest first; each root is recomputed in its own
/// transaction with its queue row deleted. A root that fails is tried again in the next run; after three tries it is left in the queue with
/// its error, and the others go on (§8.3). Roots do not depend on each other, so <see cref="Workers"/> of them are computed at a time, each
/// worker with a session of its own: one at a time misses the 15-minute budget at 100,000 roots (A-COLL-14). <c>core.effective_access.refreshed.v1</c> names the roots done, after every 500 and at the end.
/// </summary>
public sealed partial class RefreshEffectiveAccessJob(TenantSession session, TenantContext tenant, IServiceScopeFactory scopes, TimeProvider time,
    ILogger<RefreshEffectiveAccessJob> logger) : IJobHandler
{
    public const string JobType = "core.graph.refresh_effective_access";
    public const int PublishEvery = 500;
    public const int MaxAttempts = 3;
    private const int Workers = 3;
    private const int Take = 60;
    public static readonly TimeSpan Budget = TimeSpan.FromSeconds(50);

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var clock = Stopwatch.StartNew();
        var done = new List<Guid>();
        var failed = new List<Guid>();
        var total = 0;
        var workers = new List<AsyncServiceScope>();
        try
        {
            while (clock.Elapsed < Budget)
            {
                // A short list at a time, so that a change queued meanwhile waits for no more than this many roots.
                var next = await NextAsync(failed, ct);
                if (next.Count == 0)
                {
                    break;
                }

                while (workers.Count < Math.Min(Workers, next.Count))
                {
                    var scope = scopes.CreateAsyncScope();
                    workers.Add(scope);
                    scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant.Tenant);
                }

                var waiting = new ConcurrentQueue<Guid>(next);
                var results = await Task.WhenAll(workers.Select(w => WorkAsync(w.ServiceProvider, waiting, clock, ct)));
                failed.AddRange(results.SelectMany(r => r.Failed));
                done.AddRange(results.SelectMany(r => r.Done));
                total += results.Sum(r => r.Done.Count);
                if (done.Count >= PublishEvery)
                {
                    await PublishAsync(done, ct);
                }
            }
        }
        finally
        {
            foreach (var worker in workers)
            {
                await worker.DisposeAsync();
            }
        }

        if (done.Count > 0)
        {
            await PublishAsync(done, ct);
        }

        return new JsonObject
        {
            ["refreshed"] = total,
            ["failed"] = failed.Count,
            ["remaining"] = await session.ScalarAsync<long>("select count(*) from core.effective_access_queue where attempts < $1", ct, MaxAttempts),
            ["givenUp"] = await session.ScalarAsync<long>("select count(*) from core.effective_access_queue where attempts >= $1", ct, MaxAttempts),
        };
    }

    /// <summary>One worker: takes roots off the list until it is empty or the time is up, each in a transaction of its own.</summary>
    private async Task<(List<Guid> Done, List<Guid> Failed)> WorkAsync(IServiceProvider services, ConcurrentQueue<Guid> waiting, Stopwatch clock, CancellationToken ct)
    {
        var own = services.GetRequiredService<TenantSession>();
        var calculator = services.GetRequiredService<EffectiveAccessCalculator>();
        var done = new List<Guid>();
        var failed = new List<Guid>();
        while (clock.Elapsed < Budget && waiting.TryDequeue(out var root))
        {
            try
            {
                await own.BeginAsync(ct);

                // No wait for the disk at each root's commit: a crash undoes the rows and the queue row's deletion together, so the root is
                // computed again. The event's own commit waits, and carries every commit before it to disk.
                await own.ExecuteAsync("set local synchronous_commit = off", ct);

                // Deleting the row first locks it: a change that queues the root again waits for this transaction and gets a row of its own.
                if (await own.ExecuteAsync("delete from core.effective_access_queue where resource_id = $1", ct, root) == 0)
                {
                    await own.RollbackAsync(ct);
                    continue;
                }

                await calculator.ComputeAsync(root, time.GetUtcNow(), ct);
                await own.CommitAsync(ct);
                done.Add(root);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                LogFailed(logger, e, root);
                failed.Add(root);
                await own.RollbackAsync(ct);
                await own.ExecuteAsync("update core.effective_access_queue set attempts = attempts + 1, error = $2 where resource_id = $1", ct, root, e.Message);
            }
        }

        return (done, failed);
    }

    private async Task<List<Guid>> NextAsync(List<Guid> failed, CancellationToken ct)
    {
        var next = new List<Guid>(Take);
        await using var command = await session.CommandAsync(
            """
            select resource_id from core.effective_access_queue
            where attempts < $1 and not (resource_id = any($2::uuid[])) order by priority, queued_at limit $3
            """, ct, MaxAttempts, failed.ToArray(), Take);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            next.Add(reader.GetGuid(0));
        }

        return next;
    }

    private async Task PublishAsync(List<Guid> roots, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        session.Publish("core.effective_access.refreshed.v1", new { resourceIds = roots.Select(r => r.ToString()).ToArray(), count = roots.Count });
        await session.CommitAsync(ct);
        roots.Clear();
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Effective access of permission root {Root} could not be computed.")]
    private static partial void LogFailed(ILogger logger, Exception error, Guid root);
}
