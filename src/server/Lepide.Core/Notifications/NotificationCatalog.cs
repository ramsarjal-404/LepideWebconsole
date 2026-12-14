using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;

namespace Lepide.Core.Notifications;

public sealed record NotificationGroup(string Key, string Title, string Icon);

/// <summary>A notification event type registered by this area (core-collection.md §8.4).</summary>
public sealed record NotificationType(string Key, string Title, string Description, string Severity, string GroupKey, string[] ChannelKinds, string Audience = "rule_recipients")
{
    public const string SourceGroup = "{source kind}";
}

/// <summary>What an outbox event means for notifications: the type, who it is about, and the text to show.</summary>
public sealed record DerivedNotification(NotificationType Type, string GroupKey, Guid? SubjectId, string SubjectKind, string? SourceKind, string? SubjectName, string Detail,
    DateTimeOffset At, JsonObject Data);

public static class NotificationCatalog
{
    private static readonly string[] Channels = ["email", "webhook", "syslog"];

    public static readonly IReadOnlyList<NotificationGroup> Groups =
    [
        new("active_directory", "Active Directory", "directory"),
        new("windows_file_server", "File server", "server"),
        new("entra_id", "Entra ID", "cloud"),
        new("microsoft_365", "Microsoft 365", "cloud"),
        new("platform", "Platform", "settings"),
    ];

    /// <summary>The groups whose connector is built; the others are listed once their milestone arrives (§9.13.1).</summary>
    public static readonly IReadOnlySet<string> AvailableGroups = new HashSet<string> { "active_directory", "platform" };

    public static readonly NotificationType CollectionStopped = new("core.source.collection_stopped", "Collection stopped", "Collection from a source stopped.", "error", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType CollectionResumed = new("core.source.collection_resumed", "Collection resumed", "A source that had stopped or failed collects again.", "info", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType CredentialFailed = new("core.source.credential_failed", "Credential failed", "A source rejected its account or the account lost rights.", "error", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType IngestionFailed = new("core.source.ingestion_failed", "Ingestion failed", "Records from a source could not be processed.", "error", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType Warning = new("core.source.warning", "Warnings", "A source has a condition that needs attention but still collects.", "warning", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType SecurityLogTooSmall = new("core.source.security_log_too_small", "Security log too small", "The Security log of a domain controller is too small.", "warning", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType ScanStarted = new("core.source.scan_started", "Scan started", "A scan of a source started.", "info", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType ScanFinished = new("core.source.scan_finished", "Scan finished", "A scan of a source finished.", "info", NotificationType.SourceGroup, Channels);
    public static readonly NotificationType CollectorOffline = new("core.collector.offline", "Collector offline", "A collector stopped sending heartbeats.", "error", "platform", Channels);
    public static readonly NotificationType CollectorUpdateFailed = new("core.collector.update_failed", "Collector update failed", "A collector could not install an update.", "warning", "platform", Channels);

    public static readonly IReadOnlyList<NotificationType> Types =
    [
        CollectionStopped, CollectionResumed, CredentialFailed, IngestionFailed, Warning, SecurityLogTooSmall, ScanStarted, ScanFinished, CollectorOffline, CollectorUpdateFailed,
    ];

    public static IReadOnlyCollection<string> EventTypes { get; } =
    [
        "core.source_health_event.raised.v1", "core.source_health_event.cleared.v1", "core.scan.started.v1", "core.scan.completed.v1",
        "core.collector.status_changed.v1", "core.collector.update_finished.v1",
    ];

    public static NotificationType? Find(string key) => Types.FirstOrDefault(t => t.Key == key);

    /// <summary>The source-kind types offered on a group's tile: every type of a source group, or the platform ones.</summary>
    public static IEnumerable<NotificationType> TypesOfGroup(string groupKey) =>
        Types.Where(t => t.Audience == "rule_recipients" && (groupKey == "platform" ? t.GroupKey == "platform" : t.GroupKey == NotificationType.SourceGroup));

    /// <summary>The notification this event derives, or null when none of the registered types matches (§8.4).</summary>
    public static DerivedNotification? Derive(EventEnvelope e)
    {
        var p = e.Payload as JsonObject ?? new JsonObject();
        var kind = (string?)p["kind"];
        var severity = (string?)p["severity"];
        var detail = (string?)p["detail"] ?? "";
        NotificationType? type = e.Type switch
        {
            "core.source_health_event.raised.v1" => kind switch
            {
                "collection_stopped" => CollectionStopped,
                "credential_failed" => CredentialFailed,
                "ingestion_failed" => IngestionFailed,
                "security_log_too_small" => SecurityLogTooSmall,
                _ => severity == "warning" ? Warning : null,
            },
            "core.source_health_event.cleared.v1" => kind is "collection_stopped" or "credential_failed" && (string?)p["clearedReason"] == "condition_ended" ? CollectionResumed : null,
            "core.scan.started.v1" => ScanStarted,
            "core.scan.completed.v1" => ScanFinished,
            "core.collector.status_changed.v1" => (string?)p["status"] == "offline" ? CollectorOffline : null,
            "core.collector.update_finished.v1" => (string?)p["outcome"] == "failed" ? CollectorUpdateFailed : null,
            _ => null,
        };
        if (type is null)
        {
            return null;
        }

        if (type.GroupKey == "platform")
        {
            return Guid.TryParse((string?)p["collectorId"], out var collector)
                ? new DerivedNotification(type, "platform", collector, "collector", null, (string?)p["collectorName"], detail, e.OccurredAt, p)
                : null;
        }

        if (!Guid.TryParse((string?)p["dataSourceId"], out var source))
        {
            return null;
        }

        if (type == ScanFinished)
        {
            detail = $"The {(string?)p["kind"]} scan {((string?)p["status"] == "succeeded" ? "finished" : "failed")}.";
        }
        else if (type == ScanStarted)
        {
            detail = $"A {(string?)p["kind"]} scan started.";
        }
        else if (type == CollectionResumed)
        {
            detail = $"Collection from {(string?)p["sourceName"]} is working again.";
        }

        var sourceKind = (string?)p["sourceKind"];
        return sourceKind is null ? null : new DerivedNotification(type, sourceKind, source, "data_source", sourceKind, (string?)p["sourceName"], detail, e.OccurredAt, p);
    }
}
