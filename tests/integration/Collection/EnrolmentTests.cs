using System.Net;
using System.Text.Json.Nodes;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Collection;

/// <summary>Collector enrolment and the client-certificate check (core-collection.md §9.2): TC-COLL-01, TC-COLL-02.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class EnrolmentTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 10;

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"c{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password);
        var client = new AuthClient(server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address)}");
        await client.SignInAsync(email, Password);
        return client;
    }

    private static async Task<JsonElement> NewTokenAsync(AuthClient admin) =>
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { name = "Lab collector" }, HttpStatusCode.Created);

    private Task<string> StatusAsync(Guid collectorId) =>
        TestUsers.Scalar<string>(server, server.TenantA, "select status from core.collectors where id = $1", collectorId);

    [Fact]
    public async Task The_collector_learns_its_tenant_from_enrolment_and_from_the_configuration()
    {
        var admin = await AdminAsync();
        var token = (await NewTokenAsync(admin)).GetProperty("token").GetString()!;
        using var collector = new FakeCollector(server);
        var enrolled = await collector.EnrolAsync(token);

        var reply = JsonNode.Parse(await enrolled.Content.ReadAsStringAsync())!;
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;

        Assert.Equal(server.TenantA.Id.ToString(), reply["tenantId"]!.GetValue<string>());
        Assert.Equal(server.TenantA.Id.ToString(), config["tenantId"]!.GetValue<string>());
        Assert.Equal(collector.CollectorId.ToString(), config["collectorId"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_installer_the_install_command_names_can_be_downloaded_and_the_download_is_audited()
    {
        var admin = await AdminAsync();
        var created = await NewTokenAsync(admin);
        var name = created.GetProperty("installerFileName").GetString()!;
        var folder = Path.Combine(server.Installation.Config.PackagesDirectory, "collector");
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, true);
        }

        // Not on the server: a reason, not a broken file.
        var missing = await admin.GetAsync(created.GetProperty("installerUrl").GetString()!);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Contains("not_found.collector_installer", await missing.Content.ReadAsStringAsync());

        var content = System.Security.Cryptography.RandomNumberGenerator.GetBytes(200_000);
        await File.WriteAllBytesAsync(Path.Combine(Directory.CreateDirectory(folder).FullName, name), content);
        var answer = await admin.GetAsync(created.GetProperty("installerUrl").GetString()!);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal("application/octet-stream", answer.Content.Headers.ContentType!.MediaType);
        Assert.Equal(name, answer.Content.Headers.ContentDisposition!.FileNameStar ?? answer.Content.Headers.ContentDisposition.FileName);
        Assert.Equal(content, await answer.Content.ReadAsByteArrayAsync());
        Assert.StartsWith($"msiexec /i {name} /qn ", created.GetProperty("installCommand").GetString());
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.audit_log where action = 'core.collector.installer_downloaded'"));

        var anonymous = new AuthClient(server, ServerFixture.HostA, "203.0.113.9");
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/collectors/installer")).StatusCode);
    }

    [Fact]
    public async Task TC_COLL_01_a_token_enrols_once_and_the_first_heartbeat_makes_the_collector_online()
    {
        var admin = await AdminAsync();
        var created = await NewTokenAsync(admin);
        var token = created.GetProperty("token").GetString()!;
        Assert.Matches($"^lpe_{server.TenantA.ShortId}_[A-Za-z0-9_-]{{43}}$", token);
        Assert.Contains($"ENROLMENT_TOKEN={token}", created.GetProperty("installCommand").GetString());

        using var collector = new FakeCollector(server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        Assert.Equal(created.GetProperty("collectorId").GetGuid(), collector.CollectorId);
        Assert.Equal($"CN={collector.CollectorId:D}", collector.Certificate!.Subject);
        Assert.Equal("pending", await StatusAsync(collector.CollectorId));

        Assert.Equal(HttpStatusCode.OK, (await collector.HeartbeatAsync()).StatusCode);
        Assert.Equal("online", await StatusAsync(collector.CollectorId));

        // The same token again, from another machine.
        using var second = new FakeCollector(server);
        var again = await second.EnrolAsync(token);
        Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
        Assert.Equal("auth.enrolment_token_invalid", await AuthClient.CodeOf(again));

        // Only the token's SHA-256 is stored.
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)), await TestUsers.Scalar<byte[]>(server, server.TenantA,
            "select token_hash from core.collector_enrolment_tokens where collector_id = $1", collector.CollectorId));
    }

    [Fact]
    public async Task TC_COLL_01_an_expired_token_and_one_naming_another_tenant_are_refused_alike()
    {
        var admin = await AdminAsync();
        var token = (await NewTokenAsync(admin)).GetProperty("token").GetString()!;

        // Another tenant's short ID with this tenant's secret.
        using var other = new FakeCollector(server);
        var forged = $"lpe_{server.TenantB.ShortId}_{token[^43..]}";
        var refused = await other.EnrolAsync(forged);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal("auth.enrolment_token_invalid", await AuthClient.CodeOf(refused));

        // The same token sent to tenant B's host is refused too: the host decides the tenant.
        using var atB = new FakeCollector(server, ServerFixture.HostB);
        Assert.Equal(HttpStatusCode.Unauthorized, (await atB.EnrolAsync(token)).StatusCode);

        server.Time.Advance(TimeSpan.FromHours(24) + TimeSpan.FromSeconds(1));
        using var late = new FakeCollector(server);
        var expired = await late.EnrolAsync(token);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.Equal("auth.enrolment_token_invalid", await AuthClient.CodeOf(expired));
    }

    [Fact]
    public async Task A_signing_request_with_a_short_key_is_refused_and_the_token_stays_unused()
    {
        var admin = await AdminAsync();
        var token = (await NewTokenAsync(admin)).GetProperty("token").GetString()!;
        using var collector = new FakeCollector(server);
        using var shortKey = System.Security.Cryptography.RSA.Create(2048);

        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await collector.EnrolAsync(token, collector.SigningRequest(shortKey))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
    }

    [Fact]
    public async Task TC_COLL_02_collector_calls_need_a_known_current_certificate_of_this_authority()
    {
        var admin = await AdminAsync();
        using var collector = new FakeCollector(server);
        await collector.EnrolAsync((await NewTokenAsync(admin)).GetProperty("token").GetString()!);
        var own = collector.Certificate;

        async Task<string?> HeartbeatCodeAsync()
        {
            var response = await collector.HeartbeatAsync();
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            return await AuthClient.CodeOf(response);
        }

        // No certificate.
        collector.Certificate = null;
        Assert.Equal("auth.collector_unknown", await HeartbeatCodeAsync());

        // One from another certificate authority, for the same collector ID.
        collector.Certificate = FakeCollector.FromAnotherAuthority(collector.CollectorId);
        Assert.Equal("auth.collector_unknown", await HeartbeatCodeAsync());

        // Its own certificate presented to another tenant's host.
        collector.Certificate = own;
        using var atB = new FakeCollector(server, ServerFixture.HostB) { Certificate = own };
        var crossTenant = await atB.HeartbeatAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, crossTenant.StatusCode);

        await using var control = await server.Installation.OpenControlAsOwnerAsync();

        // Expired: the record's end has passed by the server's clock.
        await TestUsers.Exec(control, "update collector_certificates set not_after = $2 where collector_id = $1", collector.CollectorId, server.Time.GetUtcNow().AddMinutes(-1));
        Assert.Equal("auth.collector_unknown", await HeartbeatCodeAsync());
        await TestUsers.Exec(control, "update collector_certificates set not_after = $2 where collector_id = $1", collector.CollectorId, server.Time.GetUtcNow().AddDays(300));
        Assert.Equal(System.Net.HttpStatusCode.OK, (await collector.HeartbeatAsync()).StatusCode);

        // Revoked.
        await TestUsers.Exec(control, "update collector_certificates set revoked_at = $2 where collector_id = $1", collector.CollectorId, server.Time.GetUtcNow().AddMinutes(-1));
        Assert.Equal("auth.collector_revoked", await HeartbeatCodeAsync());
        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.ingestion_batches where collector_id = $1", collector.CollectorId));
    }
}
