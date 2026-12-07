using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Testing;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>Job and event handlers that exist only in the test server, keyed by a marker in the payload so tests never share counts.</summary>
public static class TestJobs
{
    public static ConcurrentDictionary<string, int> Runs { get; } = new();

    public static ConcurrentDictionary<string, TaskCompletionSource> Started { get; } = new();

    public static ConcurrentDictionary<Guid, int> Deliveries { get; } = new();

    private static string Marker(IJobContext context) => context.Payload?["marker"]?.GetValue<string>() ?? "";

    /// <summary>Fails <c>failTimes</c> times, then succeeds.</summary>
    public sealed class Flaky : IJobHandler
    {
        public string Type => "test.flaky";

        public string Module => ModuleNames.Core;

        public Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
        {
            var count = Runs.AddOrUpdate(Marker(context), 1, (_, n) => n + 1);
            if (context.Payload?["refuse"] is not null)
            {
                throw new JobFailedException(new JsonObject { ["status"] = 422, ["code"] = "validation.failed", ["detail"] = "refused " + count });
            }

            if (count <= (context.Payload?["failTimes"]?.GetValue<int>() ?? 0))
            {
                throw new InvalidOperationException("planned failure " + count);
            }

            return Task.FromResult<JsonNode?>(new JsonObject { ["runs"] = count });
        }
    }

    /// <summary>Counts its runs.</summary>
    public sealed class Counted : IJobHandler
    {
        public string Type => "test.counted";

        public string Module => ModuleNames.Core;

        public Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct) =>
            Task.FromResult<JsonNode?>(new JsonObject { ["runs"] = Runs.AddOrUpdate(Marker(context), 1, (_, n) => n + 1) });
    }

    /// <summary>Writes progress in a loop until it is cancelled (or about 10 seconds pass).</summary>
    public sealed class CancellableJob : IJobHandler
    {
        public string Type => "test.cancellable";

        public string Module => ModuleNames.Core;

        public bool Cancellable => true;

        public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
        {
            Started.GetOrAdd(Marker(context), _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
            for (var i = 0; i < 500; i++)
            {
                await context.ReportProgressAsync(i % 99, ct);
                await Task.Delay(20, ct);
            }

            return null;
        }
    }

    public sealed class AlwaysFails : IEventHandler
    {
        public string Name => "test.always_fails";

        public string Module => ModuleNames.Core;

        public IReadOnlyCollection<string> EventTypes => ["test.thing.happened.v1"];

        public Task HandleAsync(EventEnvelope envelope, CancellationToken ct) => throw new InvalidOperationException("planned handler failure");
    }

    public sealed class Records : IEventHandler
    {
        public string Name => "test.records";

        public string Module => ModuleNames.Core;

        public IReadOnlyCollection<string> EventTypes => ["test.thing.happened.v1"];

        public Task HandleAsync(EventEnvelope envelope, CancellationToken ct)
        {
            Deliveries.AddOrUpdate(envelope.EventId, 1, (_, n) => n + 1);
            return Task.CompletedTask;
        }
    }
}

/// <summary>Lets the Testing hook move the fixture's fake clock.</summary>
public sealed class FakeClock(FakeTimeProvider time) : IAdvanceableClock
{
    public void Advance(TimeSpan by) => time.Advance(by);
}
