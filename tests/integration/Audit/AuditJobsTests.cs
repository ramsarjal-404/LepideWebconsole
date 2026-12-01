using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Npgsql;

namespace Lepide.Tests.Integration.Audit;

/// <summary>core.md §4.5, §7, §9.4: the verify, anchor and prune jobs and the integrity endpoint, run through the Testing hook.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class AuditJobsTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private async Task<AuthClient> AdminAsync()
    {
        var email = $"a{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password);
        var client = new AuthClient(server, ServerFixture.HostA, "192.0.2.200");
        await client.SignInAsync(email, MembersTests.Password);
        return client;
    }

    [Fact]
    public async Task Verification_runs_as_a_job_reports_its_result_and_a_broken_chain_raises_the_event_and_a_failure_entry()
    {
        var admin = await AdminAsync();
        Assert.Equal("never_run", (await admin.JsonAsync(HttpMethod.Get, "/api/v1/audit-log/integrity")).GetProperty("result").GetString());

        var ok = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.audit_log.verify");
        Assert.Equal("succeeded", ok.GetProperty("status").GetString());
        Assert.Equal("ok", ok.GetProperty("result").GetProperty("result").GetString());
        var integrity = await admin.JsonAsync(HttpMethod.Get, "/api/v1/audit-log/integrity");
        Assert.Equal("ok", integrity.GetProperty("result").GetString());
        Assert.Equal(server.Time.GetUtcNow(), integrity.GetProperty("checkedAt").GetDateTimeOffset());

        // The anchor job runs in the primary tenant and copies the ok result out of the tenant database.
        var anchor = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.audit_log.anchor");
        Assert.Equal("succeeded", anchor.GetProperty("status").GetString());
        await using (var control = await server.Installation.OpenControlAsOwnerAsync())
        await using (var count = new NpgsqlCommand("select count(*) from audit_anchors where tenant_id = $1", control))
        {
            count.Parameters.AddWithValue(server.TenantA.Id);
            Assert.True((long)(await count.ExecuteScalarAsync())! >= 1);
        }

        var prune = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.audit_log.prune");
        Assert.Equal(0, prune.GetProperty("result").GetProperty("removed").GetInt32());

        // Tamper with one entry's summary as a superuser would.
        await using (var super = await TestInstallation.OpenAsSuperuserAsync(server.TenantA.DatabaseName))
        {
            var changed = new List<int>();
            foreach (var sql in new[]
                     {
                         "alter table core.audit_log disable trigger audit_log_no_update",
                         "update core.audit_log set summary = 'Rewritten' where seq = 2",
                         "alter table core.audit_log enable trigger audit_log_no_update",
                     })
            {
                await using var command = new NpgsqlCommand(sql, super);
                changed.Add(await command.ExecuteNonQueryAsync());
            }

            Assert.Equal(1, changed[1]);
        }

        var broken = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.audit_log.verify");
        Assert.Equal("broken", broken.GetProperty("result").GetProperty("result").GetString());
        integrity = await admin.JsonAsync(HttpMethod.Get, "/api/v1/audit-log/integrity");
        Assert.Equal("broken", integrity.GetProperty("result").GetString());
        Assert.Equal(2, integrity.GetProperty("firstBadSeq").GetInt64());
        Assert.Equal("entry_changed", integrity.GetProperty("reason").GetString());
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.outbox_events where type = 'core.audit_log.chain_broken.v1'"));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.audit_log where action = 'core.audit_log.verification_failed' and outcome = 'failure' and actor_kind = 'service'"));
    }
}
