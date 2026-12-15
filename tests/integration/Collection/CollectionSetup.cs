using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>Shared steps of the collection tests: an enrolled collector with a source, batches, and running a lane job in the tenant.</summary>
public static class CollectionSetup
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 100;

    /// <summary>An enrolled collector of tenant A with one source of the kind given (Active Directory by default) assigned to it.</summary>
    public static async Task<(FakeCollector Collector, Guid Source)> EnrolledWithSourceAsync(ServerFixture server, string kind = "active_directory")
    {
        var email = $"s{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password);
        var admin = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(server);
        var enrolled = await collector.EnrolAsync(token);
        if (enrolled.StatusCode != HttpStatusCode.OK)
        {
            throw new InvalidOperationException($"Enrolment answered {enrolled.StatusCode}: {await enrolled.Content.ReadAsStringAsync()}");
        }

        var source = await NewSourceAsync(server, server.TenantA, collector.CollectorId, kind);
        return (collector, source);
    }

    public static async Task<Guid> NewSourceAsync(ServerFixture server, TenantInfo tenant, Guid? collectorId, string kind = "active_directory")
    {
        var id = Guid.NewGuid();
        await TestUsers.ExecOn(server, tenant,
            "insert into core.data_sources (id, kind, name, status, collector_id) values ($1, $4, $2, 'healthy', $3)",
            id, $"d{id:N}.corp.example.com", (object?)collectorId ?? DBNull.Value, kind);
        return id;
    }

    /// <summary>A gzip NDJSON batch: the header line, then each record serialised as it is, or written as given when it is a string.</summary>
    public static byte[] Batch(Guid batchId, Guid source, string stream, long sequence, object[] records, Guid? scanRunId = null)
    {
        var lines = new StringBuilder();
        lines.Append(JsonSerializer.Serialize(new { batchId, dataSourceId = source, stream, sequence, schemaVersion = 1, recordCount = records.Length, collectorVersion = "1.0.0", scanRunId }));
        foreach (var record in records)
        {
            lines.Append('\n').Append(record as string ?? JsonSerializer.Serialize(record));
        }

        return Gzip(Encoding.UTF8.GetBytes(lines.ToString()));
    }

    public static byte[] Gzip(byte[] body)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, true))
        {
            gzip.Write(body);
        }

        return output.ToArray();
    }

    /// <summary>Posts a batch and checks it was staged; returns its ID.</summary>
    public static async Task<Guid> StageAsync(FakeCollector collector, Guid source, string stream, long sequence, object[] records, Guid? scanRunId = null)
    {
        var batchId = Guid.CreateVersion7();
        var response = await PostAsync(collector, Batch(batchId, source, stream, sequence, records, scanRunId));
        var body = await response.Content.ReadAsStringAsync();
        if (response.StatusCode != HttpStatusCode.OK || !body.Contains("staged", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"The batch was not staged: {response.StatusCode} {body}");
        }

        return batchId;
    }

    public static Task<HttpResponseMessage> PostAsync(FakeCollector collector, byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new("application/x-ndjson");
        content.Headers.ContentEncoding.Add("gzip");
        return collector.SendRawAsync(HttpMethod.Post, "/batches", content);
    }

    /// <summary>Runs one normalisation lane job for the source in tenant A, as the job host would, and returns its result.</summary>
    public static async Task<JsonNode?> RunLaneAsync(ServerFixture server, string jobType, Guid source)
    {
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantA);
        var job = scope.ServiceProvider.GetServices<IJobHandler>().Single(j => j.Type == jobType);
        return await job.RunAsync(new Context(new JsonObject { ["dataSourceId"] = source.ToString() }), CancellationToken.None);
    }

    public static Task<JsonNode?> EventsAsync(ServerFixture server, Guid source) => RunLaneAsync(server, "core.ingestion.normalise_events", source);

    public static Task<JsonNode?> StateAsync(ServerFixture server, Guid source) => RunLaneAsync(server, "core.ingestion.normalise_state", source);

    private sealed class Context(JsonNode payload) : IJobContext
    {
        public Guid JobId { get; } = Guid.NewGuid();

        public JsonNode? Payload => payload;

        public Guid? RequestedBy => null;

        public int Attempt => 1;

        public Task ReportProgressAsync(int percent, CancellationToken ct) => Task.CompletedTask;
    }
}
