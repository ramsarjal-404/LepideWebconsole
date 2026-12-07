using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Collection;

/// <summary>Receiving batches, checkpoints and configuration (core-collection.md §9.7.2, §4.6, §9.3): TC-COLL-03 (batches), TC-COLL-04.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class BatchTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 10;

    /// <summary>An enrolled collector of tenant A with one Active Directory source assigned to it.</summary>
    private async Task<(FakeCollector Collector, Guid Source)> EnrolledWithSourceAsync()
    {
        var email = $"b{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password);
        var admin = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}");
        await admin.SignInAsync(email, Password);
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        var source = await NewSourceAsync(server.TenantA, collector.CollectorId);
        return (collector, source);
    }

    private async Task<Guid> NewSourceAsync(Lepide.Infrastructure.Tenancy.TenantInfo tenant, Guid? collectorId)
    {
        var id = Guid.NewGuid();
        await TestUsers.ExecOn(server, tenant,
            "insert into core.data_sources (id, kind, name, status, collector_id) values ($1, 'active_directory', $2, 'healthy', $3)",
            id, $"d{id:N}.corp.example.com", (object?)collectorId ?? DBNull.Value);
        return id;
    }

    public static byte[] Batch(Guid batchId, Guid source, string stream, long sequence, params object[] records)
    {
        var lines = new StringBuilder();
        lines.Append(JsonSerializer.Serialize(new { batchId, dataSourceId = source, stream, sequence, schemaVersion = 1, recordCount = records.Length, collectorVersion = "1.0.0" }));
        foreach (var record in records)
        {
            lines.Append('\n').Append(JsonSerializer.Serialize(record));
        }

        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, true))
        {
            gzip.Write(Encoding.UTF8.GetBytes(lines.ToString()));
        }

        return output.ToArray();
    }

    public static Task<HttpResponseMessage> PostBatchAsync(FakeCollector collector, byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new("application/x-ndjson");
        content.Headers.ContentEncoding.Add("gzip");
        return collector.SendRawAsync(HttpMethod.Post, "/batches", content);
    }

    private static object Health() => new { kind = "collector_started", state = "notice", severity = "info", observedAt = DateTimeOffset.UtcNow };

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    [Fact]
    public async Task TC_COLL_04_a_repeated_batch_is_acknowledged_and_stored_once()
    {
        var (collector, source) = await EnrolledWithSourceAsync();
        using var _ = collector;
        var batchId = Guid.CreateVersion7();
        var body = Batch(batchId, source, "health", 1, Health(), Health());

        var answers = new List<string>();
        for (var i = 0; i < 3; i++)
        {
            if (i == 2)
            {
                // The third arrives after the batch was processed.
                await TestUsers.ExecOn(server, server.TenantA, "update core.ingestion_batches set status = 'processed', processed_at = now() where batch_id = $1", batchId);
                await TestUsers.ExecOn(server, server.TenantA, "delete from core.ingestion_batch_payloads where batch_id = $1", batchId);
            }

            var response = await PostBatchAsync(collector, body);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            answers.Add((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString()!);
        }

        Assert.Equal(["staged", "duplicate", "duplicate"], answers);
        Assert.Equal(1L, await CountAsync("select count(*) from core.ingestion_batches where data_source_id = $1", source));
        Assert.Equal(body.Length, await TestUsers.Scalar<int>(server, server.TenantA, "select size_bytes from core.ingestion_batches where batch_id = $1", batchId));
    }

    [Fact]
    public async Task TC_COLL_03_a_source_not_assigned_to_the_collector_is_refused_with_one_answer()
    {
        var (collector, _) = await EnrolledWithSourceAsync();
        using var __ = collector;
        var others = new[]
        {
            await NewSourceAsync(server.TenantA, null),   // (a) this tenant's, not assigned to this collector
            await NewSourceAsync(server.TenantB, null),   // (b) tenant B's
            Guid.NewGuid(),                               // (c) a random ID
        };

        var bodies = new List<string>();
        foreach (var source in others)
        {
            var response = await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 1));
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("forbidden.source_not_assigned", problem.GetProperty("code").GetString());
            bodies.Add(problem.GetProperty("detail").GetString()! + problem.GetProperty("title").GetString());
        }

        Assert.Single(bodies.Distinct());
        Assert.Equal(0L, await CountAsync("select count(*) from core.ingestion_batches where data_source_id = any($1)", others));
        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.ingestion_batches"));
    }

    [Fact]
    public async Task Limits_schema_version_and_a_sequence_used_twice_are_refused()
    {
        var (collector, source) = await EnrolledWithSourceAsync();
        using var _ = collector;

        var tooMany = await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 1, Enumerable.Range(0, 5_001).Select(_ => (object)new { }).ToArray()));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooMany.StatusCode);

        var lines = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { batchId = Guid.CreateVersion7(), dataSourceId = source, stream = "events", sequence = 1, schemaVersion = 2, recordCount = 0 }));
        using var gz = new MemoryStream();
        using (var gzip = new GZipStream(gz, CompressionLevel.Fastest, true))
        {
            gzip.Write(lines);
        }

        var version = await PostBatchAsync(collector, gz.ToArray());
        Assert.Equal(HttpStatusCode.Conflict, version.StatusCode);
        Assert.Equal("conflict.schema_version", await AuthClient.CodeOf(version));

        Assert.Equal(HttpStatusCode.BadRequest, (await PostBatchAsync(collector, Encoding.UTF8.GetBytes("not gzip"))).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 7))).StatusCode);
        var reused = await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 7));
        Assert.Equal(HttpStatusCode.Conflict, reused.StatusCode);
        Assert.Equal("conflict.sequence", await AuthClient.CodeOf(reused));
    }

    [Fact]
    public async Task Back_pressure_answers_429_except_for_health_batches()
    {
        var (collector, source) = await EnrolledWithSourceAsync();
        using var _ = collector;
        // The limit is "more than max_staged_batches unprocessed batches" (§9.7.6): with the limit at today's count, one more is accepted and
        // the next refused. Other tests' batches stay staged because jobs do not run here.
        var staged = await CountAsync("select count(*) from core.ingestion_batches where status = 'staged' and stuck_reason is null");
        await TestUsers.ExecOn(server, server.TenantA,
            "insert into core.settings (key, value) values ('core.ingestion.max_staged_batches', $1::jsonb) on conflict (key) do update set value = excluded.value",
            staged.ToString(System.Globalization.CultureInfo.InvariantCulture));
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 1))).StatusCode);
            var refused = await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 2));
            Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
            Assert.Equal("30", refused.Headers.RetryAfter!.ToString());
            Assert.Equal(HttpStatusCode.OK, (await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "health", 1, Health()))).StatusCode);
        }
        finally
        {
            await TestUsers.ExecOn(server, server.TenantA, "delete from core.settings where key = 'core.ingestion.max_staged_batches'");
            await TestUsers.ExecOn(server, server.TenantA, "update core.ingestion_batches set status = 'processed' where data_source_id = $1", source);
        }
    }

    [Fact]
    public async Task Config_carries_the_domain_sid_and_a_credential_version_that_changes_with_the_secret()
    {
        var (collector, source) = await EnrolledWithSourceAsync();
        using var _ = collector;
        await TestUsers.ExecOn(server, server.TenantA, "insert into core.directory_domains (data_source_id, dns_name, domain_sid, account_upn, upn_suffixes) values ($1, 'corp.example.com', 'S-1-5-21-1-2-3', 'svc@corp.example.com', array['corp.example.com'])", source);
        async Task<JsonElement> SourceAsync()
        {
            var document = await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadFromJsonAsync<JsonElement>();
            return document.GetProperty("sources").EnumerateArray().Single(s => s.GetProperty("dataSourceId").GetGuid() == source);
        }

        await TestUsers.ExecOn(server, server.TenantA, "update core.data_sources set secret_ref = $2 where id = $1", source, Guid.NewGuid().ToString());
        var first = await SourceAsync();
        await TestUsers.ExecOn(server, server.TenantA, "update core.data_sources set secret_ref = $2 where id = $1", source, Guid.NewGuid().ToString());
        var second = await SourceAsync();

        Assert.Equal("S-1-5-21-1-2-3", first.GetProperty("connection").GetProperty("domainSid").GetString());
        Assert.NotEqual(first.GetProperty("credentialVersion").GetString(), second.GetProperty("credentialVersion").GetString());
        Assert.DoesNotContain("-", second.GetProperty("credentialVersion").GetString()!);
    }

    [Fact]
    public async Task Checkpoints_never_run_ahead_and_config_gives_the_next_sequence()
    {
        var (collector, source) = await EnrolledWithSourceAsync();
        using var _ = collector;
        Assert.Equal(HttpStatusCode.OK, (await PostBatchAsync(collector, Batch(Guid.CreateVersion7(), source, "events", 41))).StatusCode);

        var position = new { logs = new Dictionary<string, object> { ["dc01.corp.example.com"] = new { minute = "2026-11-25T10:14:00Z", lastRecordId = 88213 } } };
        // A checkpoint for a sequence never staged is ignored; one for the staged batch is kept; a lower one later is ignored.
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, "/checkpoints", new { dataSourceId = source, stream = "events", throughSequence = 42, position })).StatusCode);
        Assert.Equal(0L, await CountAsync("select count(*) from core.collection_checkpoints where data_source_id = $1", source));
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, "/checkpoints", new { dataSourceId = source, stream = "events", throughSequence = 41, position })).StatusCode);
        Assert.Equal(41L, await CountAsync("select (position ->> 'throughSequence')::bigint from core.collection_checkpoints where data_source_id = $1", source));

        var config = await collector.SendAsync(HttpMethod.Get, "/config");
        Assert.Equal(HttpStatusCode.OK, config.StatusCode);
        var document = await config.Content.ReadFromJsonAsync<JsonElement>();
        var item = document.GetProperty("sources").EnumerateArray().Single(s => s.GetProperty("dataSourceId").GetGuid() == source);
        Assert.Equal(42, item.GetProperty("nextSequence").GetProperty("events").GetInt64());
        Assert.Equal(1, item.GetProperty("nextSequence").GetProperty("identities").GetInt64());
        Assert.Equal(88213, item.GetProperty("checkpoints").GetProperty("events").GetProperty("logs").GetProperty("dc01.corp.example.com").GetProperty("lastRecordId").GetInt64());

        // The same document again answers 304 to If-None-Match.
        var request = collector.Request(HttpMethod.Get, "/config");
        request.Headers.TryAddWithoutValidation("If-None-Match", config.Headers.ETag!.ToString());
        Assert.Equal(HttpStatusCode.NotModified, (await server.ClientFor(ServerFixture.HostA).SendAsync(request)).StatusCode);

        // A checkpoint for another source is refused like a batch.
        var foreign = await collector.SendAsync(HttpMethod.Post, "/checkpoints", new { dataSourceId = Guid.NewGuid(), stream = "events", throughSequence = 1, position });
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
    }
}
