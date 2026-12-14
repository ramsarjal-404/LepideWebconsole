using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Ingestion;
using Lepide.Core.Notifications;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>TC-COLL-20: health-event notifications by email (core-collection.md §8.4, §9.13).</summary>
[Collection(DatabaseCollection.Name)]
public sealed class NotificationTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 160;
    private readonly ServerFixture _server;

    public NotificationTests(ServerFixture server)
    {
        _server = server;
        server.Factory.Services.GetRequiredService<FakeEmailTransport>().Reset();
    }

    private FakeEmailTransport Mail => _server.Factory.Services.GetRequiredService<FakeEmailTransport>();

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"nt{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    /// <summary>A clean slate: no rules, nothing queued or sent, events of earlier tests dispatched to nobody.</summary>
    private async Task ResetAsync()
    {
        await TestUsers.ExecOn(_server, _server.TenantA, "delete from core.notification_rules");
        await TestUsers.ExecOn(_server, _server.TenantA, "delete from core.notification_outbox");
        await TestUsers.ExecOn(_server, _server.TenantA, "delete from core.notifications_sent");
        await Dispatch();
    }

    private Task Dispatch() => _server.Factory.Services.GetRequiredService<OutboxDispatcher>().DispatchAsync(_server.TenantA, _ => true, default);

    private async Task RunJobAsync(string type)
    {
        await using (var scope = Engine.ScopeFor(_server.TenantA))
        {
            await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAtAsync(type, new JsonObject(), _server.Time.GetUtcNow(), null, default);
        }

        Assert.All(await Engine.RunDueAsync(_server.TenantA, _ => true, type, default), o => Assert.Equal("succeeded", o.Status));
    }

    /// <summary>Dispatches the published events to the notification service, then delivers what is due.</summary>
    private async Task PumpAsync()
    {
        await Dispatch();
        await RunJobAsync(NotificationDeliverJob.JobType);
    }

    private async Task<Guid> SourceAsync()
    {
        var id = Guid.NewGuid();
        var domain = $"n{id:N}"[..12] + ".corp.example.com";
        await TestUsers.ExecOn(_server, _server.TenantA, "insert into core.data_sources (id, kind, name, status) values ($1, 'active_directory', $2, 'healthy')", id, domain);
        return id;
    }

    private async Task WithHealthAsync(Func<SourceHealth, Task> work)
    {
        await using var scope = Engine.ScopeFor(_server.TenantA);
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
        await session.BeginAsync(default);
        await work(scope.ServiceProvider.GetRequiredService<SourceHealth>());
        await session.CommitAsync(default);
    }

    private Task RaiseAsync(Guid source, string kind, string severity = "error", string detail = "It broke.") =>
        WithHealthAsync(h => h.RaiseAsync(source, kind, severity, detail, "server"));

    private Task ClearAsync(Guid source, string kind, string reason = "condition_ended") =>
        WithHealthAsync(h => h.ClearAsync(source, kind, "", reason));

    private static async Task SetUpEmailAsync(AuthClient admin)
    {
        var response = await admin.SendAsync(HttpMethod.Put, "/api/v1/notification-channels/email", new
        {
            host = "smtp.corp.example.com", port = 587, security = "starttls", authenticate = true, userName = "lepide@corp.example.com", password = "Mail-Secret-2026",
            fromAddress = "lepide@corp.example.com", fromName = "Lepide",
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task SetRuleAsync(AuthClient admin, string frequency, params string[] types)
    {
        var response = await admin.SendAsync(HttpMethod.Put, "/api/v1/notification-groups/active_directory/email-rules",
            new { enabled = true, eventTypeKeys = types, frequency, recipients = new[] { "ops@corp.example.com", "soc@corp.example.com" } });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private Task<long> SentAsync(string status) =>
        TestUsers.Scalar<long>(_server, _server.TenantA, "select count(*) from core.notifications_sent where status = $1", status);

    [Fact]
    public async Task An_immediate_rule_sends_one_email_with_the_title_and_source_name()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "immediate", "core.source.collection_stopped");
        var source = await SourceAsync();
        var name = await TestUsers.Scalar<string>(_server, _server.TenantA, "select name from core.data_sources where id = $1", source);

        await RaiseAsync(source, "collection_stopped", detail: "The collector A has not reported since 10:00 UTC.");
        await PumpAsync();

        var (settings, message) = Assert.Single(Mail.Sent);
        Assert.Equal($"[Lepide] Collection stopped: {name}", message.Subject);
        Assert.Equal(["ops@corp.example.com", "soc@corp.example.com"], message.To);
        Assert.Contains("The collector A has not reported since 10:00 UTC.", message.BodyText);
        Assert.NotNull(message.BodyHtml);
        Assert.Equal("Mail-Secret-2026", settings.Password);
        Assert.Equal(2L, await SentAsync("sent"));
    }

    [Fact]
    public async Task The_same_event_twice_within_ten_minutes_is_suppressed()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "immediate", "core.source.collection_stopped");
        var source = await SourceAsync();

        await RaiseAsync(source, "collection_stopped");
        await ClearAsync(source, "collection_stopped", "stopped_by_user");
        _server.Time.Advance(TimeSpan.FromMinutes(3));
        await RaiseAsync(source, "collection_stopped");
        await PumpAsync();

        Assert.Single(Mail.Sent);
        Assert.Equal(2L, await SentAsync("sent"));
        Assert.Equal(1L, await SentAsync("suppressed"));
    }

    [Fact]
    public async Task An_hourly_rule_folds_its_events_into_one_digest()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "hourly", "core.source.collection_stopped", "core.source.credential_failed", "core.source.warning");
        var source = await SourceAsync();

        await RaiseAsync(source, "collection_stopped");
        await RaiseAsync(source, "credential_failed");
        await RaiseAsync(source, "buffer_high", "warning", "The collector's buffer is 85% full.");
        await PumpAsync();
        Assert.Empty(Mail.Sent);

        _server.Time.Advance(TimeSpan.FromMinutes(61));
        await RunJobAsync(NotificationDigestJob.JobType);
        await RunJobAsync(NotificationDeliverJob.JobType);

        var (_, message) = Assert.Single(Mail.Sent);
        Assert.Equal("[Lepide] 3 notifications for Active Directory", message.Subject);
        Assert.Contains("Collection stopped", message.BodyText);
        Assert.Contains("Credential failed", message.BodyText);
        Assert.Contains("85% full", message.BodyText);
    }

    [Fact]
    public async Task An_open_failure_is_sent_again_after_the_repeat_period_with_Still()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "immediate", "core.source.collection_stopped");
        var source = await SourceAsync();
        await RaiseAsync(source, "collection_stopped");
        await PumpAsync();
        Assert.Single(Mail.Sent);

        _server.Time.Advance(TimeSpan.FromHours(23));
        await RunJobAsync(NotificationRepeatJob.JobType);
        await PumpAsync();
        Assert.Single(Mail.Sent);

        _server.Time.Advance(TimeSpan.FromHours(2));
        await RunJobAsync(NotificationRepeatJob.JobType);
        await PumpAsync();
        Assert.Equal(2, Mail.Sent.Count);
        Assert.StartsWith("[Lepide] Still: Collection stopped:", Mail.Sent[1].Message.Subject);

        await ClearAsync(source, "collection_stopped");
        _server.Time.Advance(TimeSpan.FromHours(30));
        await RunJobAsync(NotificationRepeatJob.JobType);
        await PumpAsync();
        Assert.Equal(2, Mail.Sent.Count);
    }

    [Fact]
    public async Task Without_an_email_channel_the_message_is_recorded_as_failed()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.notifications_channels set enabled = false, config = '{}'::jsonb where kind = 'email'");
        await SetRuleAsync(admin, "immediate", "core.source.collection_stopped");
        var source = await SourceAsync();

        await RaiseAsync(source, "collection_stopped");
        await PumpAsync();

        Assert.Empty(Mail.Sent);
        Assert.Equal(2L, await SentAsync("failed"));
        Assert.Equal("Email delivery is not set up.", await TestUsers.Scalar<string>(_server, _server.TenantA, "select error from core.notifications_sent limit 1"));
    }

    [Fact]
    public async Task Collection_resumed_follows_a_condition_that_ended_but_not_a_user_stop()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "immediate", "core.source.collection_resumed");
        var source = await SourceAsync();

        await RaiseAsync(source, "collection_stopped");
        await ClearAsync(source, "collection_stopped", "stopped_by_user");
        await PumpAsync();
        Assert.Empty(Mail.Sent);

        await RaiseAsync(source, "credential_failed");
        await ClearAsync(source, "credential_failed");
        await PumpAsync();
        Assert.StartsWith("[Lepide] Collection resumed:", Assert.Single(Mail.Sent).Message.Subject);
    }

    [Fact]
    public async Task A_transient_failure_is_retried_and_a_permanent_one_is_not()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetUpEmailAsync(admin);
        await SetRuleAsync(admin, "immediate", "core.source.collection_stopped");
        var source = await SourceAsync();
        Mail.Failure = new EmailDeliveryException("timed_out", "No answer within 10 seconds.", false);
        await RaiseAsync(source, "collection_stopped");
        await PumpAsync();
        Assert.Empty(Mail.Sent);
        Assert.Equal(0L, await SentAsync("failed"));

        Mail.Failure = null;
        _server.Time.Advance(TimeSpan.FromMinutes(2));
        await RunJobAsync(NotificationDeliverJob.JobType);
        Assert.Single(Mail.Sent);

        var other = await SourceAsync();
        Mail.Failure = new EmailDeliveryException("rejected_5xx", "The receiver answered with a server error.", true);
        await RaiseAsync(other, "collection_stopped");
        await PumpAsync();
        Assert.Equal(2L, await SentAsync("failed"));
    }

    [Fact]
    public async Task Email_settings_are_validated_and_the_password_is_never_returned()
    {
        var admin = await AdminAsync();
        var refused = await admin.SendAsync(HttpMethod.Put, "/api/v1/notification-channels/email", new
        {
            host = "smtp.corp.example.com", port = 25, security = "none", authenticate = true, userName = "u@corp.example.com", password = "x", fromAddress = "l@corp.example.com",
        });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, refused.StatusCode);

        await SetUpEmailAsync(admin);
        var body = await (await admin.SendAsync(HttpMethod.Get, "/api/v1/notification-channels/email")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Mail-Secret-2026", body);
        var json = JsonDocument.Parse(body).RootElement;
        Assert.True(json.GetProperty("enabled").GetBoolean());
        Assert.True(json.GetProperty("hasSecret").GetBoolean());
        Assert.DoesNotContain("Mail-Secret-2026", await TestUsers.Scalar<string>(_server, _server.TenantA, "select config::text from core.notifications_channels where kind = 'email'"));
    }

    [Fact]
    public async Task The_group_tiles_event_types_and_sent_log_can_be_read()
    {
        var admin = await AdminAsync();
        await ResetAsync();
        await SetRuleAsync(admin, "daily", "core.source.collection_stopped");

        var types = await admin.JsonAsync(HttpMethod.Get, "/api/v1/notification-event-types");
        Assert.Contains(types.GetProperty("items").EnumerateArray(), t => t.GetProperty("key").GetString() == "core.source.collection_stopped");
        var rules = await admin.JsonAsync(HttpMethod.Get, "/api/v1/notification-groups/active_directory/email-rules");
        Assert.True(rules.GetProperty("enabled").GetBoolean());
        Assert.Equal("daily", rules.GetProperty("frequency").GetString());
        Assert.Contains(rules.GetProperty("eventTypes").EnumerateArray(), t => t.GetProperty("key").GetString() == "core.source.collection_stopped" && t.GetProperty("selected").GetBoolean());
        var groups = await admin.JsonAsync(HttpMethod.Get, "/api/v1/notification-groups");
        Assert.Contains(groups.GetProperty("items").EnumerateArray(), g => g.GetProperty("key").GetString() == "active_directory");
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(HttpMethod.Get, "/api/v1/notifications-sent")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Get, "/api/v1/notification-groups/nope/email-rules")).StatusCode);
    }
}
