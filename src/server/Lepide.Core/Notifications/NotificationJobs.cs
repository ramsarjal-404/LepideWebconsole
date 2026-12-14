using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Notifications;

internal sealed record OutboxRow(Guid Id, Guid ChannelId, Guid? RuleId, string EventType, string[] Recipients, string Subject, string BodyText, string? BodyHtml, int Attempts,
    JsonObject? Source, JsonObject? Tags);

internal static class OutboxQueries
{
    public static async Task<List<OutboxRow>> DueAsync(TenantSession session, bool digests, DateTimeOffset now, CancellationToken ct)
    {
        var rows = new List<OutboxRow>();
        await using var command = await session.CommandAsync(
            $"""
            select id, channel_id, rule_id, event_type, recipients::text, subject, body_text, body_html, attempts, source::text, tags::text, digest_key
            from core.notification_outbox where status = 'queued' and due_at <= $1 and digest_key is {(digests ? "not null" : "null")} order by due_at, created_at limit 200
            """, ct, now);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            rows.Add(new OutboxRow(reader.GetGuid(0), reader.GetGuid(1), reader.IsDBNull(2) ? null : reader.GetGuid(2), reader.GetString(3),
                JsonSerializer.Deserialize<string[]>(reader.GetString(4)) ?? [], reader.GetString(5), reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetString(7),
                reader.GetInt32(8), reader.IsDBNull(9) ? null : JsonNode.Parse(reader.GetString(9)) as JsonObject, reader.IsDBNull(10) ? null : JsonNode.Parse(reader.GetString(10)) as JsonObject));
        }

        return rows;
    }
}

/// <summary><c>core.notification.deliver</c> (§9.13.4): sends what is due, with five attempts at 1, 5, 15, 60 and 240 minutes.</summary>
public sealed class NotificationDeliverJob(TenantSession session, ISecretVault vault, IEmailTransport transport, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.notification.deliver";

    public const string NotSetUp = "Email delivery is not set up.";

    private static readonly int[] RetryMinutes = [1, 5, 15, 60, 240];

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        int sent = 0, failed = 0, retried = 0;
        foreach (var row in await OutboxQueries.DueAsync(session, false, time.GetUtcNow(), ct))
        {
            switch (await DeliverAsync(row, ct))
            {
                case "sent": sent++; break;
                case "failed": failed++; break;
                default: retried++; break;
            }
        }

        return new JsonObject { ["sent"] = sent, ["failed"] = failed, ["retrying"] = retried };
    }

    private async Task<string> DeliverAsync(OutboxRow row, CancellationToken ct)
    {
        var channel = await LoadChannelAsync(row.ChannelId, ct);
        if (channel is null)
        {
            await FinishAsync(row, "failed", NotSetUp, ct);
            return "failed";
        }

        try
        {
            await transport.SendAsync(channel, new EmailMessage(row.Recipients, row.Subject, row.BodyText, row.BodyHtml), ct);
        }
        catch (EmailDeliveryException e)
        {
            await session.ExecuteAsync("update core.notifications_channels set last_error = $2 where id = $1", ct, row.ChannelId, e.Message);
            var attempts = row.Attempts + 1;
            if (e.Permanent || attempts >= RetryMinutes.Length)
            {
                await FinishAsync(row, "failed", e.Message, ct, attempts);
                return "failed";
            }

            await session.ExecuteAsync("update core.notification_outbox set attempts = $2, due_at = $3, last_error = $4 where id = $1", ct, row.Id, attempts,
                time.GetUtcNow().AddMinutes(RetryMinutes[row.Attempts]), e.Message);
            return "retry";
        }

        await session.ExecuteAsync("update core.notifications_channels set last_delivery_at = $2, last_error = null where id = $1", ct, row.ChannelId, time.GetUtcNow());
        await FinishAsync(row, "sent", null, ct, row.Attempts + 1);
        return "sent";
    }

    private async Task<EmailSettings?> LoadChannelAsync(Guid id, CancellationToken ct)
    {
        string? config = null;
        string? secret = null;
        bool enabled;
        await using (var command = await session.CommandAsync("select config::text, secret_ref::text, enabled from core.notifications_channels where id = $1", ct, id))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return null;
            }

            (config, secret, enabled) = (reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetBoolean(2));
        }

        if (!enabled || JsonNode.Parse(config) is not JsonObject c || (string?)c["host"] is not { } host)
        {
            return null;
        }

        string? password = null;
        if (secret is not null && await vault.RevealAsync(Guid.Parse(secret), ct) is { } bytes)
        {
            password = Encoding.UTF8.GetString(bytes);
        }

        return new EmailSettings(host, (int?)c["port"] ?? 587, (string?)c["security"] ?? "starttls", (bool?)c["authenticate"] ?? true, (string?)c["userName"], password,
            (string)c["fromAddress"]!, (string?)c["fromName"] ?? "Lepide Data Security Platform");
    }

    /// <summary>Records one <c>notifications_sent</c> row per recipient and removes the outbox row.</summary>
    private async Task FinishAsync(OutboxRow row, string status, string? error, CancellationToken ct, int? attempts = null)
    {
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        foreach (var recipient in row.Recipients)
        {
            await session.ExecuteAsync(
                """
                insert into core.notifications_sent (id, rule_id, channel_id, subject, recipient, sent_at, status, error, event_type, source_module, source_kind, source_id, tags, attempts)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14)
                """, ct, Guid.CreateVersion7(), row.RuleId, row.ChannelId, row.Subject, recipient, now, status, error, row.EventType, (string?)row.Source?["module"] ?? "core",
                (string?)row.Source?["kind"], (string?)row.Source?["id"], row.Tags?.ToJsonString(), attempts ?? row.Attempts);
        }

        await session.ExecuteAsync("delete from core.notification_outbox where id = $1", ct, row.Id);
        await session.CommitAsync(ct);
    }
}

/// <summary><c>core.notification.digest</c> (§9.13.3): folds the due items of one digest key into one message, listed in time order.</summary>
public sealed class NotificationDigestJob(TenantSession session, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.notification.digest";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var due = new List<(string Key, OutboxRow Row)>();
        await using (var command = await session.CommandAsync(
            "select digest_key, id from core.notification_outbox where status = 'queued' and digest_key is not null and due_at <= $1 order by created_at", ct, now))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            var keys = new Dictionary<Guid, string>();
            while (await reader.ReadAsync(ct))
            {
                keys[reader.GetGuid(1)] = reader.GetString(0);
            }

            await reader.DisposeAsync();
            foreach (var row in await OutboxQueries.DueAsync(session, true, now, ct))
            {
                due.Add((keys[row.Id], row));
            }
        }

        var digests = 0;
        await session.BeginAsync(ct);
        foreach (var group in due.GroupBy(d => d.Key))
        {
            var rows = group.Select(g => g.Row).ToList();
            var groupKey = group.Key[..group.Key.IndexOf(':')];
            var title = NotificationCatalog.Groups.FirstOrDefault(g => g.Key == groupKey)?.Title ?? groupKey;
            var text = new StringBuilder();
            var html = new StringBuilder("<ul>");
            foreach (var row in rows)
            {
                text.AppendLine(row.Subject).AppendLine(row.BodyText).AppendLine("----");
                html.Append("<li>").Append(row.BodyHtml ?? System.Net.WebUtility.HtmlEncode(row.BodyText)).Append("</li>");
            }

            html.Append("</ul>");
            await session.ExecuteAsync(
                """
                insert into core.notification_outbox (id, channel_id, rule_id, event_type, recipients, subject, body_text, body_html, due_at, source, tags, created_at)
                values ($1, $2, $3, 'core.notification.digest', $4::jsonb, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $8)
                """, ct, Guid.CreateVersion7(), rows[0].ChannelId, rows[0].RuleId, JsonSerializer.Serialize(rows[0].Recipients),
                $"[Lepide] {rows.Count} notifications for {title}", text.ToString(), html.ToString(), now,
                new JsonObject { ["module"] = "core", ["kind"] = "digest", ["id"] = group.Key }.ToJsonString(), new JsonObject { ["group"] = groupKey }.ToJsonString());
            foreach (var row in rows)
            {
                await session.ExecuteAsync("delete from core.notification_outbox where id = $1", ct, row.Id);
            }

            digests++;
        }

        await session.CommitAsync(ct);
        return new JsonObject { ["digests"] = digests };
    }
}

/// <summary>
/// <c>core.notification.repeat</c> (§9.13.3): an open <c>collection_stopped</c> or <c>credential_failed</c> event is notified again, with "Still:" before the
/// title, every <c>core.notifications.repeat_hours</c> after its last notification.
/// </summary>
public sealed class NotificationRepeatJob(TenantSession session, ISettings settings, NotificationService notifications, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.notification.repeat";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var hours = await settings.GetAsync<int>(CoreSettings.NotificationsRepeatHours, ct);
        var due = new List<(Guid Source, string Kind, string Detail, string SourceKind, string SourceName, DateTimeOffset RaisedAt)>();
        await using (var command = await session.CommandAsync(
            """
            select e.data_source_id, e.kind, coalesce(e.detail, ''), s.kind, s.name, e.raised_at from core.source_health_events e join core.data_sources s on s.id = e.data_source_id
            where e.cleared_at is null and e.kind in ('collection_stopped', 'credential_failed') and s.removed_at is null
            """, ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                due.Add((reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetFieldValue<DateTimeOffset>(5)));
            }
        }

        var repeated = 0;
        foreach (var (source, kind, detail, sourceKind, sourceName, raisedAt) in due)
        {
            var type = kind == "collection_stopped" ? NotificationCatalog.CollectionStopped : NotificationCatalog.CredentialFailed;
            var last = await session.ScalarAsync<DateTimeOffset?>(
                """
                select max(t) from (
                    select created_at as t from core.notification_outbox where event_type = $1 and source ->> 'id' = $2
                    union all
                    select sent_at from core.notifications_sent where event_type = $1 and source_id = $2 and status <> 'suppressed') x
                """, ct, type.Key, source.ToString());
            if (last is { } at && now - at >= TimeSpan.FromHours(hours))
            {
                var data = new JsonObject { ["kind"] = kind, ["dataSourceId"] = source.ToString(), ["sourceKind"] = sourceKind, ["sourceName"] = sourceName };
                await notifications.QueueAsync(new DerivedNotification(type, sourceKind, source, "data_source", sourceKind, sourceName, detail, raisedAt, data), true, ct);
                repeated++;
            }
        }

        return new JsonObject { ["repeated"] = repeated };
    }
}
