using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.FileServer;
using Microsoft.Win32.SafeHandles;

namespace Lepide.Collector.Readers;

/// <summary>
/// The file server a runner works on, opened once per run (core-collection.md §9.9.1). Remote mode connects to <c>\\host\IPC$</c> with the source's
/// account, so the event-log session, the NetApi calls and the walk through the administrative shares all use it; <see cref="Dispose"/> closes it.
/// Lab-verified only (D-M2-23).
/// </summary>
public sealed partial class WindowsFileServerConnection : IDisposable
{
    private readonly string? _ipc;

    private WindowsFileServerConnection(FileServerSettings settings)
    {
        var credential = Credential(settings);
        if (credential is not null)
        {
            var remote = $@"\\{settings.Host}\IPC$";
            var resource = new NetResource { Type = 0, RemoteName = remote };
            var status = WNetAddConnection2(ref resource, settings.Password!, settings.Account!, 0);
            if (status is not (0 or 1219))
            {
                throw new Win32Exception(status);
            }

            _ipc = remote;
        }

        var local = settings.IsLocal;
        Server = new WindowsFileServerHost(settings.Host, local);
        Log = new EventLogFileSource(local ? null : settings.Host, credential);
        AccountSid = AccountSidOf(settings.Account);
    }

    public IFileServerHost Server { get; }

    public EventLogFileSource Log { get; }

    /// <summary>The source's own account, whose activity is dropped by a fixed rule (§9.9.5). Local mode runs as Local System, already dropped.</summary>
    public string? AccountSid { get; }

    public static WindowsFileServerConnection Open(FileServerSettings settings) => new(settings);

    internal static NetworkCredential? Credential(FileServerSettings settings)
    {
        if (settings.IsLocal || settings.Account is not { } account)
        {
            return null;
        }

        var at = account.IndexOf('@', StringComparison.Ordinal);
        var slash = account.IndexOf('\\', StringComparison.Ordinal);
        return at > 0 ? new NetworkCredential(account[..at], settings.Password, account[(at + 1)..])
            : slash > 0 ? new NetworkCredential(account[(slash + 1)..], settings.Password, account[..slash]) : new NetworkCredential(account, settings.Password);
    }

    private static string? AccountSidOf(string? account)
    {
        if (account is null)
        {
            return null;
        }

        try
        {
            return ((SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier))).Value;
        }
        catch (Exception e) when (e is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        if (_ipc is not null)
        {
            _ = WNetCancelConnection2(_ipc, 0, true);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NetResource
    {
        public int Scope;
        public int Type;
        public int DisplayType;
        public int Usage;
        public string? LocalName;
        public string? RemoteName;
        public string? Comment;
        public string? Provider;
    }

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2(ref NetResource resource, string password, string username, int flags);

    [LibraryImport("mpr.dll", EntryPoint = "WNetCancelConnection2W", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int WNetCancelConnection2(string name, int flags, [MarshalAs(UnmanagedType.Bool)] bool force);
}

/// <summary>
/// The file server's Security log (§9.9.5): read in record-ID order and asked for the look-backs of rules 1 to 5 with XPath filters on the event data.
/// A path holding an apostrophe cannot be written in an XPath literal and is left out of the rule-4 look-up, so such a write is classified as a modify.
/// Lab-verified only.
/// </summary>
public sealed class EventLogFileSource(string? host, NetworkCredential? credential) : ISecurityLogSource, IFileLogLookBack
{
    private const int LookBackLimit = 10_000;
    private const int Chunk = 20;
    private const string Ids = "(EventID=4656 or EventID=4658 or EventID=4660 or EventID=4663 or EventID=4670 or EventID=5140)";

    private EventLogSession Session() => host is null ? new EventLogSession()
        : credential is null ? new EventLogSession(host)
        : new EventLogSession(host, credential.Domain, credential.UserName, credential.SecurePassword, SessionAuthentication.Negotiate);

    public Task<long> LastRecordIdAsync(CancellationToken ct) => Task.Run(() =>
    {
        using var session = Session();
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*") { Session = session, ReverseDirection = true });
        using var newest = reader.ReadEvent();
        return newest?.RecordId ?? 0L;
    }, ct);

    public Task<IReadOnlyList<SecurityRecord>> ReadAsync(long afterRecordId, int max, CancellationToken ct) =>
        Task.Run<IReadOnlyList<SecurityRecord>>(() => Query($"*[System[EventRecordID > {afterRecordId} and {Ids}]]", max, ct), ct);

    public Task<IReadOnlyList<SecurityRecord>> HandleHistoryAsync(IReadOnlyCollection<(string LogonId, string HandleId)> handles, long beforeRecordId, CancellationToken ct) =>
        Task.Run(() => Chunked(handles.Where(h => Safe(h.LogonId) && Safe(h.HandleId)).ToList(), chunk =>
            $"*[System[EventRecordID < {beforeRecordId} and (EventID=4663 or EventID=4658 or EventID=4660)]] and *[EventData[{string.Join(" or ", chunk.Select(h =>
                $"(Data[@Name='SubjectLogonId']='{h.LogonId}' and Data[@Name='HandleId']='{h.HandleId}')"))}]]", ct), ct);

    public Task<IReadOnlyList<SecurityRecord>> ShareLogonsAsync(IReadOnlyCollection<string> logonIds, DateTimeOffset from, DateTimeOffset to, CancellationToken ct) =>
        Task.Run(() => Chunked(logonIds.Where(Safe).ToList(), chunk =>
            $"*[System[EventID=5140 and {Between(from, to)}]] and *[EventData[{string.Join(" or ", chunk.Select(l => $"Data[@Name='SubjectLogonId']='{l}'"))}]]", ct), ct);

    public Task<IReadOnlyList<SecurityRecord>> NamingRecordsAsync(IReadOnlyCollection<string> paths, DateTimeOffset from, DateTimeOffset to, CancellationToken ct) =>
        Task.Run(() => Chunked(paths.Where(Safe).ToList(), chunk =>
            $"*[System[{Ids} and {Between(from, to)}]] and *[EventData[{string.Join(" or ", chunk.Select(p => $"Data[@Name='ObjectName']='{p}'"))}]]", ct), ct);

    private static bool Safe(string value) => value.Length > 0 && !value.Contains('\'', StringComparison.Ordinal);

    private static string Between(DateTimeOffset from, DateTimeOffset to) =>
        $"TimeCreated[@SystemTime>='{from.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture)}' and @SystemTime<'{to.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture)}']";

    private IReadOnlyList<SecurityRecord> Chunked<T>(List<T> items, Func<IEnumerable<T>, string> query, CancellationToken ct)
    {
        var records = new List<SecurityRecord>();
        for (var i = 0; i < items.Count && records.Count < LookBackLimit; i += Chunk)
        {
            records.AddRange(Query(query(items.Skip(i).Take(Chunk)), LookBackLimit - records.Count, ct));
        }

        return records;
    }

    private List<SecurityRecord> Query(string xpath, int max, CancellationToken ct)
    {
        using var session = Session();
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, xpath) { Session = session });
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
    }
}

/// <summary>
/// The file server's shares, their own permissions, its folders and its local accounts (§9.9.2 to §9.9.4). Remote mode reaches a local path through
/// the administrative share of its drive. Directories are opened with backup semantics. Lab-verified only.
/// </summary>
public sealed partial class WindowsFileServerHost(string host, bool local) : IFileServerHost, IFolderTree
{
    private const uint FileFlagBackupSemantics = 0x02000000;

    public string Host => host;

    public IFolderTree Tree => this;

    private string Reach(string localPath) => local ? localPath : ShareTable.AdministrativePath(host, localPath);

    private string? Server => local ? null : host;

    public IReadOnlyList<ShareInfo> ListShares() => WindowsFileServerEnvironment.EnumerateShares(host)
        ?? throw new UnauthorizedAccessException($"{host} refused to list its shares.");

    public SecurityInfo? ReadShareSecurity(string share)
    {
        if (NetShareGetInfo(Server, share, 502, out var buffer) != 0)
        {
            return null;
        }

        try
        {
            var info = Marshal.PtrToStructure<WindowsFileServerEnvironment.ShareInfo502>(buffer);
            if (info.SecurityDescriptor == IntPtr.Zero)
            {
                return null;
            }

            var length = GetSecurityDescriptorLength(info.SecurityDescriptor);
            var bytes = new byte[length];
            Marshal.Copy(info.SecurityDescriptor, bytes, 0, (int)length);
            return FromDescriptor(new RawSecurityDescriptor(bytes, 0));
        }
        finally
        {
            _ = NetApiBufferFree(buffer);
        }
    }

    public FolderInfo ReadFolder(string localPath)
    {
        var path = Reach(localPath);
        using (WindowsFileServerEnvironment.Privilege.Enable("SeBackupPrivilege"))
        {
            using var handle = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, FileFlagBackupSemantics, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                throw error is 2 or 3 ? new DirectoryNotFoundException(localPath) : error == 5 ? new UnauthorizedAccessException(localPath) : new IOException(new Win32Exception(error).Message);
            }

            // FILE_ID_INFO: VolumeSerialNumber (8 bytes), FileId (16 bytes).
            var id = new byte[24];
            if (!GetFileInformationByHandleEx(handle, 18, id, id.Length))
            {
                throw new IOException(new Win32Exception(Marshal.GetLastWin32Error()).Message);
            }

            var key = $"{BitConverter.ToUInt64(id, 0):x16}:{Convert.ToHexString(id, 8, 16).ToLowerInvariant()}";
            var directory = new DirectoryInfo(path);
            var reparse = directory.Attributes.HasFlag(FileAttributes.ReparsePoint);
            long size = 0;
            var files = 0;
            if (!reparse)
            {
                foreach (var file in directory.EnumerateFiles("*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 }))
                {
                    size += file.Length;
                    files++;
                }
            }

            return new FolderInfo(key, new DateTimeOffset(directory.LastWriteTimeUtc, TimeSpan.Zero), size, files, reparse);
        }
    }

    public bool IsFolder(string localPath)
    {
        try
        {
            return Directory.Exists(Reach(localPath));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public IReadOnlyList<string> SubFolders(string localPath)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
        return Directory.EnumerateDirectories(Reach(localPath), "*", options).Select(d => localPath.TrimEnd('\\') + "\\" + Path.GetFileName(d)).ToList();
    }

    /// <summary><c>AclReader.Read(path)</c> (§9.9.3 step 4): the owner, the protected flag and the DACL exactly as Windows returns it.</summary>
    public SecurityInfo ReadSecurity(string localPath)
    {
        using (WindowsFileServerEnvironment.Privilege.Enable("SeBackupPrivilege"))
        {
            var security = new DirectoryInfo(Reach(localPath)).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            return FromDescriptor(new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0));
        }
    }

    internal static SecurityInfo FromDescriptor(RawSecurityDescriptor descriptor)
    {
        var entries = new List<AclEntry>();
        foreach (var ace in descriptor.DiscretionaryAcl?.OfType<CommonAce>() ?? [])
        {
            var flags = ace.AceFlags;
            var inheritance = (flags.HasFlag(AceFlags.ObjectInherit) ? 1 : 0) | (flags.HasFlag(AceFlags.ContainerInherit) ? 2 : 0);
            var propagation = (flags.HasFlag(AceFlags.NoPropagateInherit) ? 1 : 0) | (flags.HasFlag(AceFlags.InheritOnly) ? 2 : 0);
            entries.Add(new AclEntry(ace.SecurityIdentifier.Value, ace.AceQualifier == AceQualifier.AccessAllowed, unchecked((uint)ace.AccessMask), inheritance, propagation,
                flags.HasFlag(AceFlags.Inherited)));
        }

        return new SecurityInfo(descriptor.Owner?.Value ?? "", descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected), entries);
    }

    public (IReadOnlyList<LocalUser> Users, IReadOnlyList<LocalGroup> Groups) ReadLocalAccounts()
    {
        var users = new List<LocalUser>();
        var resume = 0;
        int status;
        do
        {
            status = NetUserEnum(Server, 23, 0, out var buffer, -1, out var read, out _, ref resume);
            if (status is not (0 or 234))
            {
                throw new Win32Exception(status);
            }

            try
            {
                var size = Marshal.SizeOf<UserInfo23>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<UserInfo23>(buffer + (i * size));
                    users.Add(new LocalUser(new SecurityIdentifier(info.Sid).Value, info.Name ?? "", info.FullName, (info.Flags & 0x2) == 0));
                }
            }
            finally
            {
                _ = NetApiBufferFree(buffer);
            }
        }
        while (status == 234);

        var groups = new List<LocalGroup>();
        resume = 0;
        do
        {
            status = NetLocalGroupEnum(Server, 1, out var buffer, -1, out var read, out _, ref resume);
            if (status is not (0 or 234))
            {
                throw new Win32Exception(status);
            }

            try
            {
                var size = Marshal.SizeOf<LocalGroupInfo1>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<LocalGroupInfo1>(buffer + (i * size));
                    if (GroupSid(info.Name ?? "") is { } sid)
                    {
                        groups.Add(new LocalGroup(sid, info.Name ?? "", info.Comment, Members(info.Name ?? "")));
                    }
                }
            }
            finally
            {
                _ = NetApiBufferFree(buffer);
            }
        }
        while (status == 234);

        return (users, groups);
    }

    private string? GroupSid(string name)
    {
        var sid = new byte[68];
        var sidLength = sid.Length;
        var domain = new StringBuilder(256);
        var domainLength = domain.Capacity;
        return LookupAccountName(Server, name, sid, ref sidLength, domain, ref domainLength, out _) ? new SecurityIdentifier(sid, 0).Value : null;
    }

    private List<string> Members(string group)
    {
        var members = new List<string>();
        var resume = IntPtr.Zero;
        int status;
        do
        {
            status = NetLocalGroupGetMembers(Server, group, 0, out var buffer, -1, out var read, out _, ref resume);
            if (status is not (0 or 234))
            {
                return members;
            }

            try
            {
                for (var i = 0; i < read; i++)
                {
                    members.Add(new SecurityIdentifier(Marshal.ReadIntPtr(buffer, i * IntPtr.Size)).Value);
                }
            }
            finally
            {
                _ = NetApiBufferFree(buffer);
            }
        }
        while (status == 234);

        return members;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo23
    {
        public string? Name;
        public string? FullName;
        public string? Comment;
        public uint Flags;
        public IntPtr Sid;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LocalGroupInfo1
    {
        public string? Name;
        public string? Comment;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, [Out] byte[] info, int size);

    [LibraryImport("advapi32.dll")]
    private static partial uint GetSecurityDescriptorLength(IntPtr descriptor);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetShareGetInfo(string? server, string share, int level, out IntPtr buffer);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetUserEnum(string? server, int level, int filter, out IntPtr buffer, int maxLength, out int read, out int total, ref int resume);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetLocalGroupEnum(string? server, int level, out IntPtr buffer, int maxLength, out int read, out int total, ref int resume);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetLocalGroupGetMembers(string? server, string group, int level, out IntPtr buffer, int maxLength, out int read, out int total, ref IntPtr resume);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buffer);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupAccountName(string? system, string name, byte[] sid, ref int sidLength, StringBuilder domain, ref int domainLength, out int use);
}
