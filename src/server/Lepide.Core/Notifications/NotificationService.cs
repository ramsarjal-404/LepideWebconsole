using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Notifications;

/// <summary>
/// From event to message (core-collection.md §9.13.3): finds the enabled email rules of the derived type, renders the message and queues it in
/// <c>notification_outbox</c>, or records it as suppressed when the same message was queued in the last 10 minutes.
/// </summary>
public sealed class NotificationService(TenantSession session, ISettings settings, TimeProvider time) : IEventHandler
{
    public static readonly TimeSpan SuppressionWindow = TimeSpan.FromMinutes(10);

    public string Name => "core.notifications";

    public string Module => ModuleNames.Core;

    public IReadOnlyCollection<string> EventTypes => NotificationCatalog.EventTypes;

    public async Task HandleAsync(EventEnvelope envelope, CancellationToken ct)
    {
        if (NotificationCatalog.Derive(envelope) is { } derived)
        {
            await QueueAsync(derived, false, ct);
        }
    }

    /// <summary>Queues the message for every matching rule. <paramref name="still"/> is the repeat of an open failure, which is never suppressed.</summary>
    public async Task QueueAsync(DerivedNotification derived, bool still, CancellationToken ct)
    {
        var rules = new List<(Guid Id, Guid Channel, string[] Recipients, string Frequency)>();
        await using (var command = await session.CommandAsync(
            """
            select id, channel_id, coalesce(recipients::text, '[]'), frequency from core.notification_rules
            where event_type = $1 and enabled and group_key = $2 and ($3::text is null or filter ->> 'sourceKind' = $3)
            """, ct, derived.Type.Key, derived.GroupKey, derived.SourceKind))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var recipients = JsonSerializer.Deserialize<string[]>(reader.GetString(2)) ?? [];
                if (recipients.Length > 0)
                {
                    rules.Add((reader.GetGuid(0), reader.GetGuid(1), recipients, reader.GetString(3)));
                }
            }
        }

        if (rules.Count == 0)
        {
            return;
        }

        var name = derived.SubjectName ?? await SubjectNameAsync(derived, ct) ?? "Unknown";
        var message = await RenderAsync(derived, name, still, ct);
        var now = time.GetUtcNow();
        var source = new JsonObject { ["module"] = "core", ["kind"] = derived.SubjectKind, ["id"] = derived.SubjectId?.ToString(), ["name"] = name };
        var tags = new JsonObject { ["notificationType"] = derived.Type.Key, ["group"] = derived.GroupKey };
        await session.BeginAsync(ct);
        foreach (var rule in rules)
        {
            if (rule.Frequency == "immediate")
            {
                if (!still && await RecentlyQueuedAsync(derived, rule.Channel, now, ct))
                {
                    await session.ExecuteAsync(
                        """
                        insert into core.notifications_sent (id, rule_id, channel_id, subject, recipient, sent_at, status, event_type, source_module, source_kind, source_id, tags)
                        values ($1, $2, $3, $4, $5, $6, 'suppressed', $7, 'core', $8, $9, $10::jsonb)
                        """, ct, Guid.CreateVersion7(), rule.Id, rule.Channel, message.Subject, string.Join(", ", rule.Recipients), now, derived.Type.Key, derived.SubjectKind,
                        derived.SubjectId?.ToString(), tags.ToJsonString());
                    continue;
                }

                await InsertAsync(rule.Id, rule.Channel, derived, rule.Recipients, message, null, now, source, tags, ct);
            }
            else
            {
                await InsertAsync(rule.Id, rule.Channel, derived, rule.Recipients, message, $"{derived.GroupKey}:{rule.Frequency}", await NextDigestAsync(rule.Frequency, now, ct), source, tags, ct);
            }
        }

        await session.CommitAsync(ct);
    }

    private Task InsertAsync(Guid rule, Guid channel, DerivedNotification derived, string[] recipients, EmailMessage message, string? digestKey, DateTimeOffset due, JsonObject source,
        JsonObject tags, CancellationToken ct) =>
        session.ExecuteAsync(
            """
            insert into core.notification_outbox (id, channel_id, rule_id, event_type, recipients, subject, body_text, body_html, digest_key, due_at, source, tags, created_at)
            values ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13)
            """, ct, Guid.CreateVersion7(), channel, rule, derived.Type.Key, JsonSerializer.Serialize(recipients), message.Subject, message.BodyText, message.BodyHtml, digestKey, due,
            source.ToJsonString(), tags.ToJsonString(), time.GetUtcNow());

    private async Task<bool> RecentlyQueuedAsync(DerivedNotification derived, Guid channel, DateTimeOffset now, CancellationToken ct)
    {
        var since = now - SuppressionWindow;
        var subject = derived.SubjectId?.ToString();
        return await session.ScalarAsync<bool>(
            """
            select exists (select 1 from core.notification_outbox where event_type = $1 and channel_id = $2 and source ->> 'id' is not distinct from $3 and created_at > $4)
                or exists (select 1 from core.notifications_sent where event_type = $1 and channel_id = $2 and source_id is not distinct from $3 and status <> 'suppressed' and sent_at > $4)
            """, ct, derived.Type.Key, channel, subject, since);
    }

    private async Task<string?> SubjectNameAsync(DerivedNotification derived, CancellationToken ct) => derived.SubjectKind == "collector"
        ? await session.ScalarAsync<string>("select name from core.collectors where id = $1", ct, derived.SubjectId)
        : await session.ScalarAsync<string>("select name from core.data_sources where id = $1", ct, derived.SubjectId);

    /// <summary>Hourly: the next full hour. Daily: the next <c>core.notifications.digest_time</c> in the tenant's time zone.</summary>
    private async Task<DateTimeOffset> NextDigestAsync(string frequency, DateTimeOffset now, CancellationToken ct)
    {
        if (frequency == "hourly")
        {
            return new DateTimeOffset(now.UtcDateTime.Date.AddHours(now.UtcDateTime.Hour + 1), TimeSpan.Zero);
        }

        var zone = TimeZoneInfo.FindSystemTimeZoneById(await settings.GetAsync<string>(CoreSettings.TimeZone, ct));
        var digestTime = await settings.GetAsync<string>(CoreSettings.NotificationsDigestTime, ct);
        var parts = digestTime.Split(':');
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var next = local.Date.AddHours(int.Parse(parts[0], CultureInfo.InvariantCulture)).AddMinutes(int.Parse(parts[1], CultureInfo.InvariantCulture));
        if (next <= local.DateTime)
        {
            next = next.AddDays(1);
        }

        return new DateTimeOffset(next, zone.GetUtcOffset(next));
    }

    /// <summary>Subject <c>[Lepide] &lt;Title&gt;: &lt;source name&gt;</c>, with "Still:" before the title for a repeat; plain-text and HTML bodies (§9.13.3).</summary>
    private async Task<EmailMessage> RenderAsync(DerivedNotification derived, string name, bool still, CancellationToken ct)
    {
        var title = (still ? "Still: " : "") + derived.Type.Title;
        var zone = TimeZoneInfo.FindSystemTimeZoneById(await settings.GetAsync<string>(CoreSettings.TimeZone, ct));
        var when = TimeZoneInfo.ConvertTime(derived.At, zone).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " " + zone.Id;
        var url = await settings.GetAsync<string?>(CoreSettings.ApplicationUrl, ct);
        var link = url is null || derived.SubjectKind != "data_source" ? null : $"{url.TrimEnd('/')}/settings/manage-component?source={derived.SubjectId}";
        var kindLabel = NotificationCatalog.Groups.FirstOrDefault(g => g.Key == derived.SourceKind)?.Title ?? (derived.SubjectKind == "collector" ? "Collector" : derived.SourceKind ?? "");

        var text = new StringBuilder().AppendLine(title).AppendLine($"{name} ({kindLabel})").AppendLine().AppendLine(derived.Detail).AppendLine().AppendLine($"When: {when}");
        if (derived.Type == NotificationCatalog.ScanFinished && derived.Data["counts"] is JsonObject counts)
        {
            text.AppendLine($"Counts: {counts.ToJsonString()}");
        }

        if (link is not null)
        {
            text.AppendLine().AppendLine($"Open in Lepide: {link}");
        }

        string E(string s) => WebUtility.HtmlEncode(s);
        var html = new StringBuilder($"<h2>{E(title)}</h2><p><strong>{E(name)}</strong> ({E(kindLabel)})</p><p>{E(derived.Detail)}</p><p>When: {E(when)}</p>");
        if (link is not null)
        {
            html.Append($"<p><a href=\"{E(link)}\">Open in Lepide</a></p>");
        }

        return new EmailMessage([], $"[Lepide] {title}: {name}", text.ToString(), html.ToString());
    }
}
