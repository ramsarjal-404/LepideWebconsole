using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices.Protocols;
using System.Net;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Collector.Readers;

/// <summary>A domain controller's Security log through the remote event log service. Lab-verified only (D-M2-23).</summary>
public sealed class EventLogSecuritySource(string controller, NetworkCredential credential) : ISecurityLogSource
{
    public static string Query(long afterRecordId) => $"*[System[EventRecordID > {afterRecordId}]]";

    private EventLogSession Session()
    {
        var user = credential.UserName;
        var at = user.IndexOf('@', StringComparison.Ordinal);
        return new EventLogSession(controller, at > 0 ? user[(at + 1)..] : credential.Domain, at > 0 ? user[..at] : user, credential.SecurePassword, SessionAuthentication.Negotiate);
    }

    public Task<long> LastRecordIdAsync(CancellationToken ct) => Task.Run(() =>
    {
        using var session = Session();
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*") { Session = session, ReverseDirection = true });
        using var newest = reader.ReadEvent();
        return newest?.RecordId ?? 0L;
    }, ct);

    public Task<IReadOnlyList<SecurityRecord>> ReadAsync(long afterRecordId, int max, CancellationToken ct) => Task.Run<IReadOnlyList<SecurityRecord>>(() =>
    {
        using var session = Session();
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, Query(afterRecordId)) { Session = session });
        var records = new List<SecurityRecord>();
        while (records.Count < max && !ct.IsCancellationRequested)
        {
            using var record = reader.ReadEvent(TimeSpan.FromSeconds(5));
            if (record is null)
            {
                break;
            }

            records.Add(SecurityRecordReader.FromXml(record.ToXml()));
        }

        return records;
    }, ct);
}

/// <summary>The directory's DirSync control over LDAP (core-collection.md §9.8.2). Lab-verified only (D-M2-23).</summary>
public sealed class LdapDirSyncSource(string controller, NetworkCredential credential, string baseDn) : IDirSyncSource
{
    public static byte[]? DecodeCookie(string? cookie) => cookie is null ? null : Convert.FromBase64String(cookie);

    public Task<DirSyncPage> ReadAsync(string? cookie, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, credential);
        var request = new SearchRequest(baseDn, "(objectClass=*)", SearchScope.Subtree);
        request.Controls.Add(new DirSyncRequestControl(DecodeCookie(cookie), DirectorySynchronizationOptions.ObjectSecurity | DirectorySynchronizationOptions.IncrementalValues, 5000));
        SearchResponse response;
        try
        {
            response = (SearchResponse)connection.SendRequest(request);
        }
        catch (DirectoryOperationException)
        {
            return new DirSyncPage([], null, false, CookieRejected: cookie is not null);
        }

        var control = response.Controls.OfType<DirSyncResponseControl>().Single();
        var entries = response.Entries.Cast<SearchResultEntry>().Select(ToEntry).ToList();
        return new DirSyncPage(entries, Convert.ToBase64String(control.Cookie), control.MoreData);
    }, ct);

    private static DirectoryEntry ToEntry(SearchResultEntry entry)
    {
        var attributes = new Dictionary<string, IReadOnlyList<object>>(StringComparer.OrdinalIgnoreCase);
        foreach (string name in entry.Attributes.AttributeNames)
        {
            attributes[name] = entry.Attributes[name].Cast<object>().ToList();
        }

        return new DirectoryEntry(entry.DistinguishedName, attributes);
    }
}
