using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Jobs;
using Lepide.Packaging;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>TC-COLL-23, the server's half: an update is asked for, followed and ended (core-collection.md §9.5). The collector's half is a unit test.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class CollectorUpdateTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private const string Old = "0.9.0";
    private static readonly byte[] Installer = System.Text.Encoding.UTF8.GetBytes("a fake installer for the update tests");
    private static int _address = 60;

    private string Folder => Path.Combine(server.Installation.Config.PackagesDirectory, "collector");

    private string InstallerPath => Path.Combine(Folder, PackageManifest.FileNameOf(ProductVersion.Current));

    private PackageManifest PutPackage()
    {
        Directory.CreateDirectory(Folder);
        File.WriteAllBytes(InstallerPath, Installer);
        var manifest = PackageManifest.Sign(ProductVersion.Current, PackageManifest.HashOf(new MemoryStream(Installer)), Installer.Length, ProductVersion.Current, PackageManifest.NewKey().Private);
        File.WriteAllText(InstallerPath + ".json", manifest.ToJson());
        return manifest;
    }

    private async Task<AuthClient> AdminAsync(string role = "platform_admin")
    {
        var email = $"up{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role);
        var admin = new AuthClient(server, ServerFixture.HostA, $"192.0.2.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    /// <summary>An online collector of the version given with a file server whose agent it is.</summary>
    private async Task<(FakeCollector Collector, Guid Source)> AgentAsync(string version = Old)
    {
        var (collector, source) = await CollectionSetup.EnrolledWithSourceAsync(server, "windows_file_server");
        await ExecAsync(
            """
            insert into core.file_servers (data_source_id, host, mode, agent_status, installed_collector_id, policy_id)
            values ($1, $2, 'local', 'installed', $3, (select id from core.file_audit_policies where built_in_key is not null limit 1))
            """, source, $"u{source:N}"[..12] + ".lab.lepide.test", collector.CollectorId);
        await BeatAsync(collector, version);
        return (collector, source);
    }

    private async Task BeatAsync(FakeCollector collector, string version, string? update = null, string? error = null)
    {
        var response = await collector.HeartbeatAsync(new
        {
            version, capabilities = new[] { "windows_file_server" }, bufferBytes = 0L, bufferLimitBytes = 1000L, update = update is null ? null : new { status = update, error },
        });
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{response.StatusCode} {server.Logs.Errors()}");
    }

    private Task ExecAsync(string sql, params object[] values) => TestUsers.ExecOn(server, server.TenantA, sql, values);

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(server, server.TenantA, sql, values);

    private Task<string> UpdateAsync(FakeCollector collector) => ScalarAsync<string>(
        "select update_status || '|' || coalesce(update_error, '') from core.collectors where id = $1", collector.CollectorId);

    private Task<string> AgentAsync(Guid source) => ScalarAsync<string>(
        "select agent_status || '|' || coalesce(agent_status_detail, '') from core.file_servers where data_source_id = $1", source);

    private async Task<JsonNode> FinishedAsync(FakeCollector collector) => JsonNode.Parse(await ScalarAsync<string>(
        "select payload::text from core.outbox_events where type = 'core.collector.update_finished.v1' and subject_id = $1 order by occurred_at desc limit 1", collector.CollectorId.ToString()))!["data"]!;

    private async Task RunAsync(string jobType)
    {
        var engine = server.Factory.Services.GetRequiredService<JobEngine>();
        if (jobType == SourceHealthJob.JobType)
        {
            await using var scope = engine.ScopeFor(server.TenantA);
            await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAtAsync(jobType, new JsonObject(), server.Time.GetUtcNow(), null, default);
        }

        Assert.All(await engine.RunDueAsync(server.TenantA, _ => true, jobType, default), o => Assert.Equal("succeeded", o.Status));
    }

    /// <summary>Asks for the update and takes the command as the collector would.</summary>
    private async Task<JsonObject> AskAsync(AuthClient admin, FakeCollector collector)
    {
        var accepted = await admin.JsonAsync(HttpMethod.Post, $"/api/v1/collectors/{collector.CollectorId}/update", new { }, HttpStatusCode.Accepted);
        Assert.NotEqual(Guid.Empty, accepted.GetProperty("jobId").GetGuid());
        await RunAsync(CollectorUpdateJob.JobType);
        return await CommandAsync(collector);
    }

    private static async Task<JsonObject> CommandAsync(FakeCollector collector)
    {
        var poll = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/commands?waitSeconds=1")).Content.ReadAsStringAsync())!;
        var command = Assert.Single(poll["commands"]!.AsArray())!.AsObject();
        Assert.Equal("update", command["kind"]!.GetValue<string>());
        return command;
    }

    private static async Task AnswerAsync(FakeCollector collector, JsonObject command, string status, object result) =>
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]}/result", new { status, result })).StatusCode);

    [Fact]
    public async Task TC_COLL_23_a_good_update_is_sent_downloaded_installed_and_ends_with_the_new_version()
    {
        var manifest = PutPackage();
        var admin = await AdminAsync();
        var (collector, source) = await AgentAsync();
        using var _ = collector;
        var download = $"/packages/{ProductVersion.Current}";
        Assert.Equal(HttpStatusCode.NotFound, (await collector.SendAsync(HttpMethod.Get, download)).StatusCode);

        var command = await AskAsync(admin, collector);

        Assert.Equal(["sha256", "sizeBytes", "version"], command["payload"]!.AsObject().Select(p => p.Key).Order());
        Assert.Equal((manifest.Version, manifest.Sha256, manifest.SizeBytes),
            (command["payload"]!["version"]!.GetValue<string>(), command["payload"]!["sha256"]!.GetValue<string>(), command["payload"]!["sizeBytes"]!.GetValue<long>()));
        Assert.Equal("requested|", await UpdateAsync(collector));
        Assert.Equal("updating|", await AgentAsync(source));

        var package = await collector.SendAsync(HttpMethod.Get, download);
        Assert.Equal(Installer, await package.Content.ReadAsByteArrayAsync());
        Assert.Equal(manifest.Signature, Assert.Single(package.Headers.GetValues(CollectorProtocolEndpoints.PackageSignatureHeader)));
        using var client = server.ClientFor(ServerFixture.HostA);
        using var part = collector.Request(HttpMethod.Get, download);
        part.Headers.Range = new RangeHeaderValue(2, 5);
        var ranged = await client.SendAsync(part);
        Assert.Equal(HttpStatusCode.PartialContent, ranged.StatusCode);
        Assert.Equal(Installer[2..6], await ranged.Content.ReadAsByteArrayAsync());

        await BeatAsync(collector, Old, "installing");
        await AnswerAsync(collector, command, "completed", new { status = "installing" });
        Assert.Equal("installing|", await UpdateAsync(collector));
        await BeatAsync(collector, ProductVersion.Current);

        Assert.Equal("none|", await UpdateAsync(collector));
        Assert.Equal("installed|", await AgentAsync(source));
        var finished = await FinishedAsync(collector);
        Assert.Equal((Old, ProductVersion.Current, "succeeded"), ((string)finished["fromVersion"]!, (string)finished["toVersion"]!, (string)finished["outcome"]!));
        Assert.Equal(HttpStatusCode.NotFound, (await collector.SendAsync(HttpMethod.Get, download)).StatusCode);
    }

    [Fact]
    public async Task TC_COLL_23_a_refused_package_fails_the_update_and_a_new_request_starts_afresh()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (collector, source) = await AgentAsync();
        using var _ = collector;

        await AnswerAsync(collector, await AskAsync(admin, collector), "failed", new { reason = "update.package_rejected" });

        Assert.Equal("failed|update.package_rejected", await UpdateAsync(collector));
        Assert.StartsWith("update_failed|The collector refused the update package", await AgentAsync(source));
        var finished = await FinishedAsync(collector);
        Assert.Equal(("failed", "update.package_rejected"), ((string)finished["outcome"]!, (string)finished["error"]!));
        // What the "Collector update failed" notification is written from.
        var notification = Lepide.Core.Notifications.NotificationCatalog.Derive(new EventEnvelope(Guid.NewGuid(), "core.collector.update_finished.v1", server.TenantA.Id, server.Time.GetUtcNow(), "collector",
            collector.CollectorId.ToString(), finished))!;
        Assert.Equal("core.collector.update_failed", notification.Type.Key);
        Assert.Equal(await ScalarAsync<string>("select name from core.collectors where id = $1", collector.CollectorId), notification.SubjectName);
        Assert.StartsWith("The collector refused the update package", notification.Detail);

        await AskAsync(admin, collector);
        Assert.Equal("requested|", await UpdateAsync(collector));
        Assert.Equal("updating|", await AgentAsync(source));
    }

    [Fact]
    public async Task TC_COLL_23_a_failed_installer_is_reported_with_its_exit_code_by_the_old_version()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (collector, source) = await AgentAsync();
        using var _ = collector;
        await AnswerAsync(collector, await AskAsync(admin, collector), "completed", new { status = "installing" });
        await BeatAsync(collector, Old, "installing");

        await BeatAsync(collector, Old, "failed", "update.installer_failed:1603");

        Assert.Equal("failed|update.installer_failed:1603", await UpdateAsync(collector));
        Assert.Contains("error 1603", await AgentAsync(source));
        Assert.Equal(Old, await ScalarAsync<string>("select version from core.collectors where id = $1", collector.CollectorId));
    }

    [Fact]
    public async Task TC_COLL_23_no_heartbeat_with_the_new_version_in_15_minutes_fails_the_update()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (collector, source) = await AgentAsync();
        using var _ = collector;
        await AskAsync(admin, collector);
        await BeatAsync(collector, Old, "installing");

        server.Time.Advance(TimeSpan.FromMinutes(14));
        await RunAsync(SourceHealthJob.JobType);
        Assert.Equal("installing|", await UpdateAsync(collector));
        server.Time.Advance(TimeSpan.FromMinutes(1));
        await RunAsync(SourceHealthJob.JobType);

        Assert.Equal("failed|update.timed_out", await UpdateAsync(collector));
        Assert.StartsWith("update_failed|", await AgentAsync(source));

        // It came after all.
        await BeatAsync(collector, ProductVersion.Current);
        Assert.Equal("none|", await UpdateAsync(collector));
        Assert.Equal("installed|", await AgentAsync(source));
    }

    [Fact]
    public async Task What_a_collector_says_as_a_reason_is_never_repeated()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (collector, source) = await AgentAsync();
        using var _ = collector;
        await AnswerAsync(collector, await AskAsync(admin, collector), "failed", new { reason = "<b>call 555-0100</b>" });

        Assert.Equal("failed|update.failed", await UpdateAsync(collector));
        Assert.Equal("update_failed|The collector could not install the update.", await AgentAsync(source));
    }

    [Fact]
    public async Task An_update_is_refused_when_it_cannot_be_made()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (current, _) = await AgentAsync(ProductVersion.Current);
        var (offline, _) = await AgentAsync();
        var (old, _) = await AgentAsync();
        using var a = current;
        using var b = offline;
        using var c = old;
        await ExecAsync("update core.collectors set status = 'offline' where id = $1", offline.CollectorId);

        async Task<(HttpStatusCode, string)> AskedAsync(AuthClient by, Guid id)
        {
            var response = await by.SendAsync(HttpMethod.Post, $"/api/v1/collectors/{id}/update", new { });
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, text.Length > 0 && JsonNode.Parse(text)!["detail"] is { } detail ? detail.GetValue<string>() : "");
        }

        Assert.Equal((HttpStatusCode.Conflict, "The collector is already up to date."), await AskedAsync(admin, current.CollectorId));
        Assert.Equal((HttpStatusCode.Conflict, "The collector is offline."), await AskedAsync(admin, offline.CollectorId));
        Assert.Equal(HttpStatusCode.NotFound, (await AskedAsync(admin, Guid.NewGuid())).Item1);
        Assert.Equal(HttpStatusCode.Forbidden, (await AskedAsync(await AdminAsync("auditor"), old.CollectorId)).Item1);

        // An installer that is not the one its manifest describes is never offered.
        File.WriteAllText(InstallerPath, "changed since it was signed");
        Assert.Equal(HttpStatusCode.NotFound, (await AskedAsync(admin, old.CollectorId)).Item1);
        Assert.Equal("none|", await UpdateAsync(old));
    }

    [Fact]
    public async Task Bulk_update_agent_asks_a_shared_collector_once_and_says_why_a_row_was_left_out()
    {
        PutPackage();
        var admin = await AdminAsync();
        var (collector, first) = await AgentAsync();
        var (current, upToDate) = await AgentAsync(ProductVersion.Current);
        using var a = collector;
        using var b = current;
        var second = await CollectionSetup.NewSourceAsync(server, server.TenantA, collector.CollectorId, "windows_file_server");
        var none = await CollectionSetup.NewSourceAsync(server, server.TenantA, null, "windows_file_server");

        var answer = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command = "update_agent", ids = new[] { first, second, upToDate, none } });

        var results = answer.GetProperty("results").EnumerateArray().ToDictionary(r => r.GetProperty("id").GetGuid(), r => r);
        Assert.All([first, second], id => Assert.Equal("succeeded", results[id].GetProperty("status").GetString()));
        Assert.All([upToDate, none], id => Assert.Equal(("failed", "conflict.state"), (results[id].GetProperty("status").GetString(), results[id].GetProperty("error").GetString())));
        Assert.Equal("The collector is already up to date.", results[upToDate].GetProperty("detail").GetString());
        await RunAsync(CollectorUpdateJob.JobType);
        await CommandAsync(collector);
    }

    [Fact]
    public async Task An_old_collector_is_updated_by_itself_once_when_the_tenant_chose_it()
    {
        PutPackage();
        var (collector, _) = await AgentAsync("0.1.0");
        using var c = collector;
        await RunAsync(SourceHealthJob.JobType);
        Assert.Equal("none|", await UpdateAsync(collector));

        var admin = await AdminAsync();
        const string settings = "/api/v1/settings/core.collectors.settings";
        async Task ChooseAsync(bool autoUpdate)
        {
            var version = (await admin.JsonAsync(HttpMethod.Get, settings)).GetProperty("version").GetInt32();
            await admin.JsonAsync(HttpMethod.Put, settings, new { value = new { bufferLimitGb = 10, autoUpdate }, version });
        }

        await ChooseAsync(true);
        await RunAsync(SourceHealthJob.JobType);
        Assert.Equal("requested|", await UpdateAsync(collector));
        await RunAsync(CollectorUpdateJob.JobType);
        await AnswerAsync(collector, await CommandAsync(collector), "failed", new { reason = "update.package_rejected" });
        await RunAsync(SourceHealthJob.JobType);

        Assert.Equal("failed|update.package_rejected", await UpdateAsync(collector));
        await ChooseAsync(false);
    }

    [Fact]
    public async Task A_collector_too_old_for_the_server_raises_a_warning_that_ends_with_its_update()
    {
        var (collector, source) = await AgentAsync("0.1.0");
        using var _ = collector;
        const string open = "select count(*) from core.source_health_events where data_source_id = $1 and kind = 'collector_update_required' and severity = 'warning' and cleared_at is null";
        await RunAsync(SourceHealthJob.JobType);
        Assert.Equal(1L, await ScalarAsync<long>(open, source));

        await BeatAsync(collector, ProductVersion.Current);
        await RunAsync(SourceHealthJob.JobType);
        Assert.Equal(0L, await ScalarAsync<long>(open, source));
    }
}
