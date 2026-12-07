using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// The command queue (core-collection.md §9.3) and the one-time credential release (§4.6): the server side of TC-COLL-30 and the credential
/// part of TC-COLL-03.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class CommandTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static readonly string[] Fields = ["collectorId", "dataSourceId", "id", "issuedAt", "keyId", "kind", "notAfter", "payload", "signature", "tenantId"];

    private async Task<T> InTenantAsync<T>(TenantInfo tenant, Func<IServiceProvider, Task<T>> work)
    {
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant);
        return await work(scope.ServiceProvider);
    }

    private Task<Guid> EnqueueAsync(FakeCollector collector, Guid? source, string kind, JsonObject? payload = null, Guid? credentialRef = null) =>
        InTenantAsync(server.TenantA, sp => sp.GetRequiredService<CollectorCommandQueue>()
            .EnqueueAsync(collector.CollectorId, source, kind, payload ?? new JsonObject { ["check"] = "all" }, credentialRef, CancellationToken.None));

    private Task<Guid> StoreSecretAsync(TenantInfo tenant, string purpose, string value) =>
        InTenantAsync(tenant, sp => sp.GetRequiredService<ISecretVault>().StorePendingAsync(purpose, Encoding.UTF8.GetBytes(value), TimeSpan.FromHours(1), CancellationToken.None));

    private static async Task<JsonArray> PollAsync(FakeCollector collector, int waitSeconds = 0)
    {
        var response = await collector.SendAsync(HttpMethod.Get, $"/commands?waitSeconds={waitSeconds}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync())!["commands"]!.AsArray();
    }

    private static async Task<Dictionary<string, byte[]>> KeysFromConfigAsync(FakeCollector collector)
    {
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        return config["commandKeys"]!.AsArray().ToDictionary(k => k!["keyId"]!.GetValue<string>(), k => Convert.FromBase64String(k!["publicKey"]!.GetValue<string>()));
    }

    private Task<string> StatusAsync(Guid id) =>
        TestUsers.Scalar<string>(server, server.TenantA, "select status from core.collector_commands where id = $1", id);

    private static string Decrypt(FakeCollector collector, JsonNode credential)
    {
        var key = collector.Key.Decrypt(Convert.FromBase64String(credential["encryptedKey"]!.GetValue<string>()), RSAEncryptionPadding.OaepSHA256);
        var ciphertext = Convert.FromBase64String(credential["ciphertext"]!.GetValue<string>());
        var plain = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(Convert.FromBase64String(credential["iv"]!.GetValue<string>()), ciphertext, Convert.FromBase64String(credential["tag"]!.GetValue<string>()), plain);
        return Encoding.UTF8.GetString(plain);
    }

    [Fact]
    public async Task A_command_is_signed_over_its_whole_envelope_and_delivered_once()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        await collector.HeartbeatAsync();
        var id = await EnqueueAsync(collector, source, "connection_test");

        var heartbeat = await (await collector.HeartbeatAsync()).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, heartbeat.GetProperty("commandsWaiting").GetInt32());

        var commands = await PollAsync(collector);
        var envelope = Assert.Single(commands)!.AsObject();
        Assert.Equal(Fields, envelope.Select(p => p.Key).Order(StringComparer.Ordinal));
        Assert.Equal(id.ToString(), envelope["id"]!.GetValue<string>());
        Assert.Equal(server.TenantA.Id.ToString(), envelope["tenantId"]!.GetValue<string>());
        Assert.Equal(collector.CollectorId.ToString(), envelope["collectorId"]!.GetValue<string>());
        Assert.Equal(source.ToString(), envelope["dataSourceId"]!.GetValue<string>());
        Assert.Equal(DateTimeOffset.Parse(envelope["issuedAt"]!.GetValue<string>()).AddMinutes(2), DateTimeOffset.Parse(envelope["notAfter"]!.GetValue<string>()));
        Assert.Equal("delivered", await StatusAsync(id));
        Assert.Empty(await PollAsync(collector));

        var keys = await KeysFromConfigAsync(collector);
        Assert.True(CommandSigner.Verify(envelope, keys));

        // TC-COLL-30, the checks that rest on the signature: unsigned, a bad signature, another tenant's key, and any signed field altered.
        var unsigned = (JsonObject)envelope.DeepClone();
        unsigned.Remove("signature");
        Assert.False(CommandSigner.Verify(unsigned, keys));
        var bad = (JsonObject)envelope.DeepClone();
        var signature = Convert.FromBase64String(bad["signature"]!.GetValue<string>());
        signature[5] ^= 0x40;
        bad["signature"] = Convert.ToBase64String(signature);
        Assert.False(CommandSigner.Verify(bad, keys));
        var tenantBKeys = (await InTenantAsync(server.TenantB, sp => sp.GetRequiredService<CommandSigner>().PublicKeysAsync(CancellationToken.None)))
            .ToDictionary(k => k.KeyId, k => Convert.FromBase64String(k.PublicKey));
        Assert.False(CommandSigner.Verify(envelope, tenantBKeys));
        foreach (var (field, value) in new (string, string?)[]
                 {
                     ("id", Guid.NewGuid().ToString()), ("notAfter", "2099-01-01T00:00:00.000Z"), ("dataSourceId", Guid.NewGuid().ToString()),
                     ("collectorId", Guid.NewGuid().ToString()), ("tenantId", server.TenantB.Id.ToString()), ("kind", "scan_now"),
                 })
        {
            var altered = (JsonObject)envelope.DeepClone();
            altered[field] = value;
            Assert.False(CommandSigner.Verify(altered, keys), field);
        }

        var payload = (JsonObject)envelope.DeepClone();
        payload["payload"]!["check"] = "none";
        Assert.False(CommandSigner.Verify(payload, keys));
    }

    [Fact]
    public async Task The_poll_returns_at_most_ten_in_issue_order_and_skips_expired_commands()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var ids = new List<Guid>();
        for (var i = 0; i < 12; i++)
        {
            ids.Add(await EnqueueAsync(collector, source, "connection_test", new JsonObject { ["n"] = i }));
            server.Time.Advance(TimeSpan.FromMilliseconds(5));
        }

        var first = await PollAsync(collector);
        Assert.Equal(ids.Take(10).Select(i => i.ToString()), first.Select(c => c!["id"]!.GetValue<string>()));
        Assert.Equal(2, (await PollAsync(collector)).Count);

        var late = await EnqueueAsync(collector, source, "connection_test");
        var scan = await EnqueueAsync(collector, source, "scan_now");
        server.Time.Advance(TimeSpan.FromMinutes(3));
        var after = await PollAsync(collector);
        Assert.Equal(scan.ToString(), Assert.Single(after)!["id"]!.GetValue<string>());
        Assert.Equal("expired", await StatusAsync(late));
    }

    [Fact]
    public async Task The_long_poll_answers_as_soon_as_a_command_is_queued()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var watch = Stopwatch.StartNew();
        var poll = PollAsync(collector, 20);
        await Task.Delay(1500);
        var id = await EnqueueAsync(collector, source, "connection_test");

        var commands = await poll;
        Assert.Equal(id.ToString(), Assert.Single(commands)!["id"]!.GetValue<string>());
        Assert.InRange(watch.Elapsed, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task A_result_is_taken_from_the_commands_collector_only_and_once()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        var (other, _) = await EnrolledWithSourceAsync(server);
        using var a = collector;
        using var b = other;
        var id = await EnqueueAsync(collector, source, "connection_test");

        Assert.Equal(HttpStatusCode.NotFound, (await collector.SendAsync(HttpMethod.Post, $"/commands/{id}/result", new { status = "completed", result = new { ok = true } })).StatusCode);
        await PollAsync(collector);
        Assert.Equal(HttpStatusCode.NotFound, (await other.SendAsync(HttpMethod.Post, $"/commands/{id}/result", new { status = "completed", result = new { ok = true } })).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await collector.SendAsync(HttpMethod.Post, $"/commands/{id}/result", new { status = "done" })).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, $"/commands/{id}/result", new { status = "completed", result = new { ok = true } })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, $"/commands/{id}/result", new { status = "failed", result = new { ok = false } })).StatusCode);
        Assert.Equal("completed:true", await TestUsers.Scalar<string>(server, server.TenantA,
            "select status || ':' || (result ->> 'ok') from core.collector_commands where id = $1", id));

        var refused = await EnqueueAsync(collector, source, "connection_test");
        await PollAsync(collector);
        await collector.SendAsync(HttpMethod.Post, $"/commands/{refused}/result", new { status = "refused", reason = "signature" });
        Assert.Equal("failed:signature", await TestUsers.Scalar<string>(server, server.TenantA,
            "select status || ':' || (result ->> 'reason') from core.collector_commands where id = $1", refused));
    }

    [Fact]
    public async Task TC_COLL_03_a_credential_is_released_once_to_the_commands_collector_while_it_is_delivered()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        var (other, _) = await EnrolledWithSourceAsync(server);
        using var a = collector;
        using var b = other;
        const string secret = "Lab-Only-Secret-7f3c9a";
        var reference = await StoreSecretAsync(server.TenantA, "data_source_credential", secret);
        var tenantB = await StoreSecretAsync(server.TenantB, "data_source_credential", "Lab-Only-Secret-tenant-b");
        var id = await EnqueueAsync(collector, null, "connection_test", new JsonObject { ["credentialRef"] = reference.ToString() }, reference);

        Task<HttpResponseMessage> Read(FakeCollector who, Guid secretRef, string? query) => who.SendAsync(HttpMethod.Get, $"/credentials/{secretRef}{query}");

        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, reference, $"?commandId={id}")).StatusCode);  // only queued
        await PollAsync(collector);
        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, tenantB, $"?commandId={id}")).StatusCode);   // another tenant's reference
        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, reference, "")).StatusCode);                 // no command
        Assert.Equal(HttpStatusCode.NotFound, (await Read(other, reference, $"?commandId={id}")).StatusCode);     // another collector

        var first = await Read(collector, reference, $"?commandId={id}");
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        var body = await first.Content.ReadAsStringAsync();
        Assert.DoesNotContain(secret, body, StringComparison.Ordinal);
        Assert.Equal(secret, Decrypt(collector, JsonNode.Parse(body)!["credential"]!));
        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, reference, $"?commandId={id}")).StatusCode);  // twice

        // A write credential is never released for an ordinary connection_test, only for the action framework's kinds.
        var write = await StoreSecretAsync(server.TenantA, CollectorProtocolEndpoints.WriteCredentialPurpose, "Lab-Only-Write-Secret");
        var test = await EnqueueAsync(collector, source, "connection_test", new JsonObject { ["credentialRef"] = write.ToString() }, write);
        var account = await EnqueueAsync(collector, source, "action_account_test", new JsonObject { ["credentialRef"] = write.ToString() }, write);
        await PollAsync(collector);
        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, write, $"?commandId={test}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Read(collector, write, $"?commandId={account}")).StatusCode);

        // After the result, nothing more is released.
        var done = await EnqueueAsync(collector, null, "connection_test", new JsonObject { ["credentialRef"] = reference.ToString() }, reference);
        await PollAsync(collector);
        await collector.SendAsync(HttpMethod.Post, $"/commands/{done}/result", new { status = "completed", result = new { } });
        Assert.Equal(HttpStatusCode.NotFound, (await Read(collector, reference, $"?commandId={done}")).StatusCode);

        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.collector_commands where payload::text like $1 or coalesce(result::text, '') like $1", $"%{secret}%"));
    }

    [Fact]
    public async Task Send_waits_for_the_result_and_says_when_the_collector_is_offline()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;

        var offline = await InTenantAsync(server.TenantA, sp => sp.GetRequiredService<CollectorCommandQueue>()
            .SendAsync(collector.CollectorId, source, "connection_test", new JsonObject(), null, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Equal("collector_offline", offline.Status);

        await collector.HeartbeatAsync();
        var send = InTenantAsync(server.TenantA, sp => sp.GetRequiredService<CollectorCommandQueue>()
            .SendAsync(collector.CollectorId, source, "connection_test", new JsonObject(), null, TimeSpan.FromSeconds(20), CancellationToken.None));
        var command = Assert.Single(await PollAsync(collector, 10))!;
        await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]!.GetValue<string>()}/result", new { status = "completed", result = new { passed = true } });
        var outcome = await send;
        Assert.True(outcome.Completed);
        Assert.True(outcome.Result!["passed"]!.GetValue<bool>());

        var timedOut = await InTenantAsync(server.TenantA, sp => sp.GetRequiredService<CollectorCommandQueue>()
            .SendAsync(collector.CollectorId, source, "connection_test", new JsonObject(), null, TimeSpan.FromSeconds(1), CancellationToken.None));
        Assert.Equal("timed_out", timedOut.Status);
        Assert.Equal("expired", await StatusAsync(timedOut.CommandId!.Value));
    }
}
