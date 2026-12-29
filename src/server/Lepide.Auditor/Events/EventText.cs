using System.Text.Json;

namespace Lepide.Auditor.Events;

/// <summary>What an event's text is built from: the stored columns and the <c>what</c> document (auditor.md §3.2).</summary>
public sealed record EventFacts(string Category, string Operation, string Outcome, string? ActorName, string? TargetClass, string? TargetPath,
    IReadOnlyList<EventChange> Changes, JsonElement Extra);

/// <summary>One attribute change, with the attribute's label (auditor.md §4.3).</summary>
public sealed record EventChange(string Attribute, string AttributeLabel, string? Old, string? New);

/// <summary>
/// The plain-English text of an event (auditor.md §9.3), built when it is read and never stored. The templates of file activity and of
/// permission changes are built; every other category reads as its operation until its reports are.
/// </summary>
public static class EventText
{
    public static string AttributeLabel(string attribute) => attribute switch
    {
        "path" => "Path",
        "securityDescriptor" or "nTSecurityDescriptor" => "Permissions",
        "title" => "Job title",
        "displayName" => "Display name",
        "department" => "Department",
        "manager" => "Manager",
        "mail" => "Email address",
        "userPrincipalName" => "User principal name",
        "accountExpires" => "Account expiry",
        "description" => "Description",
        "telephoneNumber" => "Telephone number",
        "scriptPath" => "Logon script",
        "versionNumber" => "Version",
        "gPLink" => "Group Policy links",
        _ => attribute,
    };

    /// <summary>The "What" column: "Read the file", "Renamed from "a.txt" to "b.txt"".</summary>
    public static string What(EventFacts e)
    {
        var thing = Class(e);
        var failed = e.Outcome == "failure";
        return (e.Category, e.Operation) switch
        {
            ("file_activity", "move" or "rename") when failed => $"Tried to {e.Operation} the {thing}",
            ("file_activity", "move" or "rename") => Moved(e),
            ("file_activity", "read") when IsTrue(e.Extra, "download") => failed ? $"Tried to download the {thing}" : $"Downloaded the {thing}",
            ("file_activity", var o) => failed ? $"Tried to {o} the {thing}" : $"{Past(o)} the {thing}",
            ("permission_change", "permission_change") => failed ? "Tried to change permissions" : "Changed permissions",
            ("permission_change", "owner_change") => failed ? "Tried to change the owner" : "Changed the owner",
            _ => Sentence(e.Operation) + (failed ? " (failed)" : ""),
        };
    }

    /// <summary>"sam.roe read the file budget.xlsx."; "sam.roe changed permissions on folder Finance."</summary>
    public static string Statement(EventFacts e)
    {
        var who = string.IsNullOrEmpty(e.ActorName) ? "An unknown account" : e.ActorName;
        var what = What(e);
        what = char.ToLowerInvariant(what[0]) + what[1..];
        var name = Name(e.TargetPath);
        if (name is null)
        {
            return $"{who} {what}.";
        }

        // A phrase that already names the kind of thing takes the name straight after it.
        var thing = Class(e);
        return what.EndsWith("the " + thing, StringComparison.Ordinal) ? $"{who} {what} {name}." : $"{who} {what} on {thing} {name}.";
    }

    /// <summary>The last part of a UNC path or canonical name; null for none.</summary>
    public static string? Name(string? path)
    {
        var trimmed = path?.TrimEnd('\\', '/');
        return string.IsNullOrEmpty(trimmed) ? null : trimmed[(trimmed.LastIndexOfAny(['\\', '/']) + 1)..];
    }

    private static string Moved(EventFacts e)
    {
        var change = e.Changes.FirstOrDefault(c => c.Attribute == "path");
        if (change is not { Old: { } old, New: { } @new } || IsTrue(e.Extra, "incomplete") || IsTrue(e.Extra, "newPathUnknown"))
        {
            return $"Renamed or moved the {Class(e)}";
        }

        return e.Operation == "move" ? $"Moved from {Parent(old)} to {Parent(@new)}" : $"Renamed from \"{Name(old)}\" to \"{Name(@new)}\"";
    }

    private static string Parent(string path) => path.LastIndexOf('\\') is > 1 and var at ? path[..at] : path;

    private static string Class(EventFacts e) => string.IsNullOrEmpty(e.TargetClass) ? "item" : e.TargetClass.Replace('_', ' ');

    private static string Past(string operation) => operation switch
    {
        "read" => "Read",
        "modify" => "Modified",
        _ => Sentence(operation) + "d",
    };

    private static string Sentence(string key) => key.Length == 0 ? key : char.ToUpperInvariant(key[0]) + key[1..].Replace('_', ' ');

    private static bool IsTrue(JsonElement extra, string key) =>
        extra.ValueKind == JsonValueKind.Object && extra.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.True;
}
