using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Notifications;

public sealed record EmailSettingsRequest(string? Host, int? Port, string? Security, bool? Authenticate, string? UserName, string? Password, string? FromAddress, string? FromName,
    int? Version);

public sealed record EmailTestRequest(string? Recipient, EmailSettingsRequest? Settings);

public sealed record EmailRulesRequest(bool? Enabled, string[]? EventTypeKeys, string? Frequency, string[]? Recipients, int? Version);

/// <summary>Notification event types, tiles, the email channel and the sent log (core-collection.md §4.4, §9.13). Webhook and syslog destinations are M7.</summary>
public static class NotificationsEndpoints
{
    public const string PasswordPurpose = "email_password";
    private static readonly string[] Frequencies = ["immediate", "hourly", "daily"];
    private static readonly string[] Securities = ["starttls", "tls", "none"];

    public static void Map(IEndpointRouteBuilder api)
    {
        api.MapGet("/notification-event-types", EventTypesAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapGet("/notification-groups", GroupsAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapGet("/notification-groups/{key}/email-rules", GetRulesAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapPut("/notification-groups/{key}/email-rules", PutRulesAsync).RequirePermission(CorePermissions.NotificationsManage).WithTags("Notifications");
        api.MapGet("/notification-channels", ChannelsAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapGet("/notification-channels/email", EmailAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapPut("/notification-channels/email", PutEmailAsync).RequirePermission(CorePermissions.NotificationsManage).WithTags("Notifications");
        api.MapPost("/notification-channels/email/test", TestEmailAsync).RequirePermission(CorePermissions.NotificationsManage).WithTags("Notifications");
        api.MapGet("/notification-rules", RulesAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
        api.MapGet("/notifications-sent", SentAsync).RequirePermission(CorePermissions.NotificationsView).WithTags("Notifications");
    }

    private static IResult Json(JsonNode node) => Results.Text(node.ToJsonString(), "application/json");

    private static JsonObject List(IEnumerable<JsonNode?> items)
    {
        var array = new JsonArray(items.ToArray());
        return new JsonObject { ["items"] = array, ["nextCursor"] = null, ["total"] = array.Count };
    }

    // ---- Event types and tiles ----

    private static IResult EventTypesAsync() => Json(List(NotificationCatalog.Types.Select(t => (JsonNode?)new JsonObject
    {
        ["key"] = t.Key, ["module"] = "core", ["groupKey"] = t.GroupKey == NotificationType.SourceGroup ? null : t.GroupKey, ["title"] = t.Title, ["description"] = t.Description,
        ["severity"] = t.Severity, ["audience"] = t.Audience, ["channelKinds"] = new JsonArray(t.ChannelKinds.Select(k => (JsonNode?)k).ToArray()),
    })));

    private static async Task<IResult> GroupsAsync(TenantSession session, CancellationToken ct)
    {
        var items = new List<JsonNode?>();
        foreach (var group in NotificationCatalog.Groups.Where(g => NotificationCatalog.AvailableGroups.Contains(g.Key)))
        {
            var (enabled, events, recipients) = await SummaryAsync(session, group.Key, ct);
            items.Add(new JsonObject
            {
                ["key"] = group.Key, ["title"] = group.Title, ["icon"] = group.Icon, ["enabled"] = enabled, ["eventCount"] = events, ["recipientCount"] = recipients, ["available"] = true,
            });
        }

        return Json(List(items));
    }

    private static async Task<(bool Enabled, int Events, int Recipients)> SummaryAsync(TenantSession session, string group, CancellationToken ct)
    {
        var events = 0;
        var recipients = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var enabled = false;
        await using var command = await session.CommandAsync("select enabled, coalesce(recipients::text, '[]') from core.notification_rules where group_key = $1", ct, group);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (reader.GetBoolean(0))
            {
                enabled = true;
                events++;
                recipients.UnionWith(JsonSerializer.Deserialize<string[]>(reader.GetString(1)) ?? []);
            }
        }

        return (enabled, events, recipients.Count);
    }

    private static IResult GroupNotFound() => AccessData.NotFound("not_found.notification_group", "This notification group does not exist.");

    private static bool KnownGroup(string key) => NotificationCatalog.AvailableGroups.Contains(key);

    private static async Task<IResult> GetRulesAsync(string key, TenantSession session, CancellationToken ct)
    {
        if (!KnownGroup(key))
        {
            return GroupNotFound();
        }

        var selected = new HashSet<string>();
        bool enabled = false;
        string frequency = "immediate";
        var recipients = new JsonArray();
        var version = 0;
        await using (var command = await session.CommandAsync(
            "select event_type, enabled, frequency, coalesce(recipients::text, '[]'), version from core.notification_rules where group_key = $1 order by event_type", ct, key))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                selected.Add(reader.GetString(0));
                enabled |= reader.GetBoolean(1);
                (frequency, recipients, version) = (reader.GetString(2), JsonNode.Parse(reader.GetString(3))!.AsArray(), Math.Max(version, reader.GetInt32(4)));
            }
        }

        var sender = await session.ScalarAsync<string>("select config ->> 'fromAddress' from core.notifications_channels where kind = 'email'", ct);
        return Json(new JsonObject
        {
            ["enabled"] = enabled,
            ["eventTypes"] = new JsonArray(NotificationCatalog.TypesOfGroup(key).Select(t => (JsonNode?)new JsonObject
                { ["key"] = t.Key, ["title"] = t.Title, ["description"] = t.Description, ["selected"] = selected.Contains(t.Key) }).ToArray()),
            ["frequency"] = frequency, ["recipients"] = recipients, ["sender"] = sender, ["version"] = version,
        });
    }

    private static bool ValidAddress(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 320 && MailAddress.TryCreate(value, out var a) && a.Address == value && value.Contains('@');

    private static async Task<IResult> PutRulesAsync(string key, EmailRulesRequest body, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        if (!KnownGroup(key))
        {
            return GroupNotFound();
        }

        var errors = new Dictionary<string, string[]>();
        var allowed = NotificationCatalog.TypesOfGroup(key).Select(t => t.Key).ToHashSet();
        var keys = (body.EventTypeKeys ?? []).Distinct().ToArray();
        if (keys.Any(k => !allowed.Contains(k)))
        {
            errors["eventTypeKeys"] = ["Choose only events of this component."];
        }

        var frequency = body.Frequency ?? "immediate";
        if (!Frequencies.Contains(frequency))
        {
            errors["frequency"] = ["Choose immediately, hourly or daily."];
        }

        var recipients = (body.Recipients ?? []).Select(r => r.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (recipients.Length > 50 || recipients.Any(r => !ValidAddress(r)) || ((body.Enabled ?? false) && recipients.Length == 0))
        {
            errors["recipients"] = ["Enter 1 to 50 valid email addresses."];
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        await session.BeginAsync(ct);
        var current = await session.ScalarAsync<int?>("select max(version) from core.notification_rules where group_key = $1", ct, key) ?? 0;
        if (body.Version is { } sent && sent != current)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        var channel = await session.ScalarAsync<Guid>("select id from core.notifications_channels where kind = 'email'", ct);
        await session.ExecuteAsync("delete from core.notification_rules where group_key = $1", ct, key);
        var now = time.GetUtcNow();
        foreach (var type in keys)
        {
            await session.ExecuteAsync(
                """
                insert into core.notification_rules (id, event_type, channel_id, group_key, filter, recipients, frequency, enabled, updated_by, updated_at, version)
                values ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9, $10, $11)
                """, ct, Guid.CreateVersion7(), type, channel, key, key == "platform" ? "{}" : new JsonObject { ["sourceKind"] = key }.ToJsonString(),
                JsonSerializer.Serialize(recipients), frequency, body.Enabled ?? false, caller.UserId, now, current + 1);
        }

        session.Append(new AuditEntry("core.notification_rule.updated", $"{caller.DisplayName} changed the email notifications for {key}", TargetKind: "notification_group", TargetId: key,
            TargetName: key, Details: new JsonObject { ["enabled"] = body.Enabled ?? false, ["eventTypeKeys"] = JsonSerializer.SerializeToNode(keys), ["frequency"] = frequency,
                ["recipientCount"] = recipients.Length }));
        session.Publish("core.notification_rule.updated.v1", new { groupKey = key }, "notification_group", key);
        await session.CommitAsync(ct);
        return await GetRulesAsync(key, session, ct);
    }

    // ---- Channels ----

    private static async Task<JsonObject?> ChannelAsync(TenantSession session, string kindOrId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(
            """
            select id, kind, name, config::text, secret_ref is not null, enabled, last_delivery_at, last_error, version from core.notifications_channels where kind = $1
            """, ct, kindOrId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        return new JsonObject
        {
            ["id"] = reader.GetGuid(0).ToString(), ["kind"] = reader.GetString(1), ["name"] = reader.GetString(2), ["config"] = JsonNode.Parse(reader.GetString(3)),
            ["hasSecret"] = reader.GetBoolean(4), ["enabled"] = reader.GetBoolean(5), ["eventTypeKeys"] = new JsonArray(),
            ["lastDeliveryAt"] = reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6), ["lastError"] = reader.IsDBNull(7) ? null : reader.GetString(7), ["version"] = reader.GetInt32(8),
        };
    }

    private static async Task<IResult> ChannelsAsync(TenantSession session, [FromQuery(Name = "filter[kind]")] string? kind, CancellationToken ct)
    {
        var items = new List<JsonNode?>();
        if ((kind is null or "email") && await ChannelAsync(session, "email", ct) is { } email)
        {
            items.Add(email);
        }

        return Json(List(items));
    }

    private static async Task<IResult> EmailAsync(TenantSession session, CancellationToken ct) => Json((await ChannelAsync(session, "email", ct))!);

    private static async Task<IResult> PutEmailAsync(EmailSettingsRequest body, TenantSession session, ISecretVault vault, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var hasSecret = await session.ScalarAsync<bool>("select secret_ref is not null from core.notifications_channels where kind = 'email'", ct);
        var errors = Validate(body, hasSecret);
        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        var config = ConfigOf(body);
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select version || '|' || coalesce(secret_ref::text, '') from core.notifications_channels where kind = 'email' for update", ct);
        var text = row!;
        var (version, oldSecret) = (int.Parse(text[..text.IndexOf('|')]), text[(text.IndexOf('|') + 1)..]);
        if (body.Version is { } sent && sent != version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        Guid? newSecret = null;
        if (!string.IsNullOrEmpty(body.Password))
        {
            newSecret = await vault.StoreAsync(PasswordPurpose, Encoding.UTF8.GetBytes(body.Password), ct);
        }

        var keep = newSecret is null && oldSecret.Length > 0 && (body.Authenticate ?? true);
        await session.ExecuteAsync(
            """
            update core.notifications_channels set config = $1::jsonb, secret_ref = case when $2::uuid is not null then $2 when $3 then secret_ref else null end, enabled = true,
                updated_at = $4, version = version + 1 where kind = 'email'
            """, ct, config.ToJsonString(), newSecret, keep, time.GetUtcNow());
        session.Append(new AuditEntry("core.notification_channel.updated", $"{caller.DisplayName} changed the email delivery settings", TargetKind: "notification_channel", TargetName: "Email",
            Details: new JsonObject { ["host"] = config["host"]?.DeepClone(), ["port"] = config["port"]?.DeepClone(), ["security"] = config["security"]?.DeepClone(),
                ["fromAddress"] = config["fromAddress"]?.DeepClone(), ["passwordChanged"] = newSecret is not null }));
        session.Publish("core.notification_channel.updated.v1", new { kind = "email" }, "notification_channel", "email");
        await session.CommitAsync(ct);
        if (oldSecret.Length > 0 && (newSecret is not null || !keep))
        {
            await vault.DeleteAsync(Guid.Parse(oldSecret), ct);
        }

        return Json((await ChannelAsync(session, "email", ct))!);
    }

    private static Dictionary<string, string[]> Validate(EmailSettingsRequest b, bool hasSecret)
    {
        var errors = new Dictionary<string, string[]>();
        var authenticate = b.Authenticate ?? true;
        if (string.IsNullOrWhiteSpace(b.Host) || b.Host.Trim().Length > 255)
        {
            errors["host"] = ["Enter the mail server's host name or address (1 to 255 characters)."];
        }

        if (b.Port is < 1 or > 65535)
        {
            errors["port"] = ["Enter a port from 1 to 65535."];
        }

        if (b.Security is not null && !Securities.Contains(b.Security))
        {
            errors["security"] = ["Choose STARTTLS, TLS or none."];
        }
        else if (b.Security == "none" && authenticate)
        {
            errors["security"] = ["Choose STARTTLS or TLS to send a user name and password."];
        }

        if (authenticate && (string.IsNullOrWhiteSpace(b.UserName) || b.UserName.Length > 320))
        {
            errors["userName"] = ["Enter the user name (1 to 320 characters)."];
        }

        if (authenticate && string.IsNullOrEmpty(b.Password) && !hasSecret)
        {
            errors["password"] = ["Enter the password."];
        }
        else if (b.Password is { Length: > 256 })
        {
            errors["password"] = ["The password can have at most 256 characters."];
        }

        if (!ValidAddress(b.FromAddress))
        {
            errors["fromAddress"] = ["Enter an email address."];
        }

        if (b.FromName is { } n && (n.Trim().Length is < 1 or > 100))
        {
            errors["fromName"] = ["Enter a name of 1 to 100 characters."];
        }

        return errors;
    }

    private static JsonObject ConfigOf(EmailSettingsRequest b) => new()
    {
        ["host"] = b.Host!.Trim(), ["port"] = b.Port ?? 587, ["security"] = b.Security ?? "starttls", ["authenticate"] = b.Authenticate ?? true,
        ["userName"] = (b.Authenticate ?? true) ? b.UserName!.Trim() : null, ["fromAddress"] = b.FromAddress, ["fromName"] = b.FromName?.Trim() ?? "Lepide Data Security Platform",
    };

    /// <summary>§9.13.2: sends one test message, with the saved settings or the unsaved ones in the body. The answer is a fixed sentence, never the server's text.</summary>
    private static async Task<IResult> TestEmailAsync(EmailTestRequest body, TenantSession session, ISecretVault vault, IEmailTransport transport, Caller caller, CancellationToken ct)
    {
        if (!ValidAddress(body.Recipient))
        {
            return AccessData.Validation("recipient", "Enter an email address.");
        }

        var channel = await ChannelAsync(session, "email", ct);
        string? password = null;
        EmailSettings settings;
        if (body.Settings is { } unsaved)
        {
            var errors = Validate(unsaved, (bool)channel!["hasSecret"]!);
            if (errors.Count > 0)
            {
                return AccessData.Validation(errors.ToDictionary(e => "settings." + e.Key, e => e.Value));
            }

            password = unsaved.Password;
            settings = new EmailSettings(unsaved.Host!.Trim(), unsaved.Port ?? 587, unsaved.Security ?? "starttls", unsaved.Authenticate ?? true, unsaved.UserName, password, unsaved.FromAddress!,
                unsaved.FromName ?? "Lepide Data Security Platform");
        }
        else
        {
            if (channel!["enabled"]!.GetValue<bool>() is false || channel["config"] is not JsonObject c || (string?)c["host"] is null)
            {
                return AccessData.Validation("host", NotificationDeliverJob.NotSetUp);
            }

            settings = new EmailSettings((string)c["host"]!, (int?)c["port"] ?? 587, (string?)c["security"] ?? "starttls", (bool?)c["authenticate"] ?? true, (string?)c["userName"], null,
                (string)c["fromAddress"]!, (string?)c["fromName"] ?? "Lepide Data Security Platform");
        }

        if (settings.Password is null && settings.Authenticate && await session.ScalarAsync<string>("select secret_ref::text from core.notifications_channels where kind = 'email'", ct) is { } secret
            && await vault.RevealAsync(Guid.Parse(secret), ct) is { } bytes)
        {
            settings = settings with { Password = Encoding.UTF8.GetString(bytes) };
        }

        string? failure = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            await transport.SendAsync(settings, new EmailMessage([body.Recipient!], "[Lepide] Test message", "This is a test message from Lepide Data Security Platform.",
                "<p>This is a test message from Lepide Data Security Platform.</p>"), timeout.Token);
        }
        catch (EmailDeliveryException e)
        {
            failure = e.Message;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            failure = "No answer within 30 seconds.";
        }

        await session.BeginAsync(ct);
        session.Append(new AuditEntry("core.notification_channel.tested", $"{caller.DisplayName} sent a test email to {body.Recipient}", Outcome: failure is null ? "success" : "failure",
            TargetKind: "notification_channel", TargetName: "Email", Details: new JsonObject { ["recipient"] = body.Recipient }));
        await session.CommitAsync(ct);
        return failure is null ? Json(new JsonObject { ["status"] = "sent" }) : AccessData.Validation("host", failure);
    }

    // ---- Rules and the sent log ----

    private static async Task<IResult> RulesAsync(TenantSession session, CancellationToken ct)
    {
        var items = new List<JsonNode?>();
        await using var command = await session.CommandAsync(
            "select id, event_type, channel_id, group_key, filter::text, coalesce(recipients::text, '[]'), frequency, enabled from core.notification_rules order by group_key, event_type", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["eventType"] = reader.GetString(1), ["channelId"] = reader.GetGuid(2).ToString(), ["groupKey"] = reader.IsDBNull(3) ? null : reader.GetString(3),
                ["filter"] = JsonNode.Parse(reader.GetString(4)), ["recipients"] = JsonNode.Parse(reader.GetString(5)), ["frequency"] = reader.GetString(6), ["enabled"] = reader.GetBoolean(7),
            });
        }

        return Json(List(items));
    }

    private static async Task<IResult> SentAsync(TenantSession session, [FromQuery(Name = "filter[channelId]")] Guid? channelId, [FromQuery(Name = "filter[eventType]")] string? eventType,
        [FromQuery(Name = "filter[status]")] string? status, [FromQuery(Name = "filter[sourceModule]")] string? sourceModule, [FromQuery(Name = "filter[sentAt][gte]")] DateTimeOffset? from,
        [FromQuery(Name = "filter[sentAt][lte]")] DateTimeOffset? to, [FromQuery] string? q, CancellationToken ct)
    {
        var items = new List<JsonNode?>();
        await using var command = await session.CommandAsync(
            """
            select id, rule_id, channel_id, subject, recipient, sent_at, status, error, event_type, source_module, source_kind, source_id, attempts from core.notifications_sent
            where ($1::uuid is null or channel_id = $1) and ($2::text is null or event_type = $2) and ($3::text is null or status = $3) and ($4::text is null or source_module = $4)
              and ($5::timestamptz is null or sent_at >= $5) and ($6::timestamptz is null or sent_at <= $6)
              and ($7::text is null or recipient ilike '%' || $7 || '%' or subject ilike '%' || $7 || '%')
            order by sent_at desc, id desc limit 200
            """, ct, channelId, eventType, status, sourceModule, from, to, q);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            string? S(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["ruleId"] = reader.IsDBNull(1) ? null : reader.GetGuid(1).ToString(), ["channelId"] = reader.GetGuid(2).ToString(), ["subject"] = reader.GetString(3),
                ["recipient"] = reader.GetString(4), ["sentAt"] = reader.GetFieldValue<DateTimeOffset>(5), ["status"] = reader.GetString(6), ["error"] = S(7), ["eventType"] = S(8),
                ["sourceModule"] = S(9), ["sourceKind"] = S(10), ["sourceId"] = S(11), ["attempts"] = reader.GetInt32(12),
            });
        }

        return Json(List(items));
    }
}
