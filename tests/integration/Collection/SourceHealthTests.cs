using System.Net;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>TC-COLL-19: source status and health events (core-collection.md §9.12).</summary>
[Collection(DatabaseCollection.Name)]
public sealed class SourceHealthTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 120;
    private readonly ServerFixture _server;

    public SourceHealthTests(ServerFixture server)
    {
        _server = server;
        server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
            .Set(server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000 }));
    }

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"hl{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    private async Task<FakeCollector> OnlineCollectorAsync(AuthClient admin)
    {
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        await collector.HeartbeatAsync();
        return collector;
    }

    private async Task<Guid> SourceAsync(Guid collectorId)
    {
        var id = Guid.NewGuid();
        var domain = $"h{id:N}"[..12] + ".corp.example.com";
        await TestUsers.ExecOn(_server, _server.TenantA, "insert into core.data_sources (id, kind, name, status, collector_id) values ($1, 'active_directory', $2, 'configuring', $3)",
            id, domain, collectorId);
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.directory_domains (data_source_id, dns_name, account_upn, upn_suffixes) values ($1, $2, 'svc@corp.example.com', array[$2])", id, domain);
        return id;
    }

    private Task BeatAsync(FakeCollector collector, Guid source, string state, string? detail = null, long buffer = 0)
    {
        return collector.HeartbeatAsync(new
        {
            version = "1.0.0", capabilities = new[] { "active_directory" }, bufferBytes = buffer, bufferLimitBytes = 1000L,
            sources = new[] { new { dataSourceId = source, state, detail } },
        });
    }

    private async Task EvaluateAsync()
    {
        var engine = Engine;
        await using (var scope = engine.ScopeFor(_server.TenantA))
        {
            await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAtAsync(SourceHealthJob.JobType, new JsonObject(), _server.Time.GetUtcNow(), null, default);
        }

        var outcomes = await engine.RunDueAsync(_server.TenantA, _ => true, SourceHealthJob.JobType, default);
        Assert.All(outcomes, o => Assert.Equal("succeeded", o.Status));
    }

    private Task<string> StatusAsync(Guid id) => TestUsers.Scalar<string>(_server, _server.TenantA, "select status from core.data_sources where id = $1", id);

    private Task<long> OpenAsync(Guid id, string kind) =>
        TestUsers.Scalar<long>(_server, _server.TenantA, "select count(*) from core.source_health_events where data_source_id = $1 and kind = $2 and cleared_at is null", id, kind);

    [Fact]
    public async Task A_started_source_is_configuring_until_the_collector_reports_it_collecting()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);

        await EvaluateAsync();
        Assert.Equal("configuring", await StatusAsync(id));
        await BeatAsync(collector, id, "collecting");
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));
    }

    [Fact]
    public async Task A_silent_collector_goes_offline_and_fails_its_sources_then_recovers()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await BeatAsync(collector, id, "collecting");
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));

        _server.Time.Advance(TimeSpan.FromSeconds(120));
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));

        _server.Time.Advance(TimeSpan.FromSeconds(90));
        await EvaluateAsync();
        Assert.Equal("failed", await StatusAsync(id));
        Assert.Equal(1, await OpenAsync(id, "collection_stopped"));
        Assert.Equal("offline", await TestUsers.Scalar<string>(_server, _server.TenantA, "select status from core.collectors where id = $1", collector.CollectorId));
        Assert.Contains("has not reported since", await TestUsers.Scalar<string>(_server, _server.TenantA, "select status_detail from core.data_sources where id = $1", id));

        await BeatAsync(collector, id, "collecting");
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));
        Assert.Equal(0, await OpenAsync(id, "collection_stopped"));
        Assert.Equal("condition_ended", await TestUsers.Scalar<string>(_server, _server.TenantA,
            "select cleared_reason from core.source_health_events where data_source_id = $1 and kind = 'collection_stopped'", id));
    }

    [Fact]
    public async Task A_rejected_credential_fails_the_source_until_it_collects_again()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await BeatAsync(collector, id, "collecting");
        await EvaluateAsync();

        await BeatAsync(collector, id, "credential_rejected");
        await EvaluateAsync();
        Assert.Equal("failed", await StatusAsync(id));
        Assert.Equal(1, await OpenAsync(id, "credential_failed"));
        Assert.Contains("svc@corp.example.com", await TestUsers.Scalar<string>(_server, _server.TenantA, "select status_detail from core.data_sources where id = $1", id));

        await BeatAsync(collector, id, "collecting");
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));
        Assert.Equal(0, await OpenAsync(id, "credential_failed"));
    }

    [Fact]
    public async Task Five_unreachable_heartbeats_in_a_row_stop_collection()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await BeatAsync(collector, id, "collecting");
        for (var i = 0; i < 4; i++)
        {
            await BeatAsync(collector, id, "unreachable", "dc1.corp.example.com");
        }

        await EvaluateAsync();
        Assert.Equal(0, await OpenAsync(id, "collection_stopped"));
        await BeatAsync(collector, id, "unreachable", "dc1.corp.example.com");
        await EvaluateAsync();
        Assert.Equal(1, await OpenAsync(id, "collection_stopped"));
        Assert.Equal("failed", await StatusAsync(id));
    }

    [Fact]
    public async Task A_filling_buffer_degrades_the_source_with_hysteresis()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);

        await BeatAsync(collector, id, "collecting", buffer: 850);
        await EvaluateAsync();
        Assert.Equal("degraded", await StatusAsync(id));
        Assert.Equal(1, await OpenAsync(id, "buffer_high"));

        await BeatAsync(collector, id, "collecting", buffer: 750);
        await EvaluateAsync();
        Assert.Equal("degraded", await StatusAsync(id));

        await BeatAsync(collector, id, "collecting", buffer: 600);
        await EvaluateAsync();
        Assert.Equal("healthy", await StatusAsync(id));
        Assert.Equal(0, await OpenAsync(id, "buffer_high"));
    }

    [Fact]
    public async Task An_error_outranks_a_warning_and_gives_the_detail()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await BeatAsync(collector, id, "credential_rejected", buffer: 900);
        await EvaluateAsync();
        Assert.Equal("failed", await StatusAsync(id));
        Assert.Contains("rejected the account", await TestUsers.Scalar<string>(_server, _server.TenantA, "select status_detail from core.data_sources where id = $1", id));
    }

    [Fact]
    public async Task Stopping_clears_every_open_event_as_stopped_by_user_and_starting_raises_a_fault_that_still_holds()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await BeatAsync(collector, id, "credential_rejected", buffer: 900);
        await EvaluateAsync();
        Assert.Equal("failed", await StatusAsync(id));

        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync($"/api/v1/data-sources/{id}/stop")).StatusCode);
        Assert.Equal("stopped", await StatusAsync(id));
        Assert.Equal(0, await TestUsers.Scalar<long>(_server, _server.TenantA, "select count(*) from core.source_health_events where data_source_id = $1 and cleared_at is null", id));
        Assert.Equal(2, await TestUsers.Scalar<long>(_server, _server.TenantA,
            "select count(*) from core.source_health_events where data_source_id = $1 and cleared_reason = 'stopped_by_user'", id));

        await EvaluateAsync();
        Assert.Equal("stopped", await StatusAsync(id));
        Assert.Equal(0, await OpenAsync(id, "credential_failed"));

        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync($"/api/v1/data-sources/{id}/start")).StatusCode);
        await EvaluateAsync();
        Assert.Equal("failed", await StatusAsync(id));
        Assert.Equal(1, await OpenAsync(id, "credential_failed"));
    }
}
