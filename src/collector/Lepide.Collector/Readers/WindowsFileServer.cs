using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.FileServer;
using Microsoft.Win32;

namespace Lepide.Collector.Readers;

/// <summary>
/// The file server connection test's view of the network and the server (core-collection.md §9.9.6, §9.9.7): DNS, TCP, <c>WNetAddConnection2</c>, the
/// NetApi, the remote registry, the service list, the event-log service and <c>AuditQuerySystemPolicy</c>. One instance serves one test: the account
/// it logs on with is held for that test only and the IPC$ connection is closed by <see cref="Dispose"/>.
/// Lab-verified only (D-M2-23): this machine is never a test target, so none of these calls run in the gate.
/// </summary>
public sealed partial class WindowsFileServerEnvironment : IFileServerEnvironment, IDisposable
{
    private static readonly Guid FileSystem = new("0CCE921D-69AE-11D9-BED3-505054503030");
    private static readonly Guid HandleManipulation = new("0CCE9223-69AE-11D9-BED3-505054503030");
    private static readonly Guid FileShare = new("0CCE9224-69AE-11D9-BED3-505054503030");

    private string? _ipc;
    private NetworkCredential? _credential;

    public async Task<bool> ResolveAsync(string host, CancellationToken ct)
    {
        try
        {
            return (await Dns.GetHostAddressesAsync(host, ct)).Length > 0;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    public async Task<bool> CanConnectAsync(string host, int port, CancellationToken ct)
    {
        using var client = new TcpClient();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            await client.ConnectAsync(host, port, timeout.Token);
            return true;
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    public Task<IpcLogon> ConnectIpcAsync(string host, string account, string password, CancellationToken ct) => Task.Run(() =>
    {
        var remote = $@"\\{host}\IPC$";
        var resource = new NetResource { Type = 0, RemoteName = remote };
        var status = WNetAddConnection2(ref resource, password, account, 0);
        if (status is 1326 or 86 or 1909 or 1331 or 1330)
        {
            return IpcLogon.Rejected;
        }

        if (status != 0 && status != 1219)
        {
            throw new Win32Exception(status);
        }

        _ipc = remote;
        var at = account.IndexOf('@', StringComparison.Ordinal);
        var slash = account.IndexOf('\\', StringComparison.Ordinal);
        _credential = at > 0 ? new NetworkCredential(account[..at], password, account[(at + 1)..])
            : slash > 0 ? new NetworkCredential(account[(slash + 1)..], password, account[..slash]) : new NetworkCredential(account, password);
        return IpcLogon.Accepted;
    }, ct);

    public Task<ServerFacts?> ReadServerAsync(string host, CancellationToken ct) => Task.Run<ServerFacts?>(() =>
    {
        if (NetServerGetInfo(host, 101, out var buffer) != 0)
        {
            return null;
        }

        int major, minor;
        uint type;
        try
        {
            var info = Marshal.PtrToStructure<ServerInfo101>(buffer);
            (major, minor, type) = ((int)(info.VersionMajor & 0x0F), (int)info.VersionMinor, info.Type);
        }
        finally
        {
            NetApiBufferFree(buffer);
        }

        // SV_TYPE_DOMAIN_CTRL | SV_TYPE_DOMAIN_BAKCTRL | SV_TYPE_SERVER_NT.
        var isServer = (type & (0x8 | 0x10 | 0x8000)) != 0;
        var (product, build) = ReadVersion(host);

        // Windows Server 2016 is the first server release on version 10.0, so a 10.0 server whose registry cannot be read is at least build 14393.
        build ??= isServer && major >= 10 ? 14393 : 0;
        product ??= $"Windows {major}.{minor}";

        var joined = NetGetJoinInformation(host, out var nameBuffer, out var joinStatus) == 0;
        var name = "";
        if (joined)
        {
            name = Marshal.PtrToStringUni(nameBuffer) ?? "";
            NetApiBufferFree(nameBuffer);
        }

        return new ServerFacts(product, build.Value, isServer, name, joined && joinStatus == 3, HasClusterService(host));
    }, ct);

    private static (string? Product, int? Build) ReadVersion(string host)
    {
        try
        {
            using var root = RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, host);
            using var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var build = int.TryParse(key?.GetValue("CurrentBuildNumber") as string, out var number) ? number : (int?)null;
            return (key?.GetValue("ProductName") as string, build);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return (null, null);
        }
    }

    private static bool HasClusterService(string host)
    {
        try
        {
            return ServiceController.GetServices(host).Any(s => s.ServiceName.Equals("ClusSvc", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }

    private EventLogSession Session(string host) => _credential is { } c
        ? new EventLogSession(host, c.Domain, c.UserName, c.SecurePassword, SessionAuthentication.Negotiate)
        : IsLocal(host) ? new EventLogSession() : new EventLogSession(host);

    private static bool IsLocal(string host) => FileServerConnectionTest.IsOnHost(Environment.MachineName, host);

    public Task<bool> CanReadSecurityLogAsync(string host, CancellationToken ct) => Task.Run(() =>
    {
        try
        {
            using var session = Session(host);
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*") { Session = session, ReverseDirection = true });
            using var newest = reader.ReadEvent();
            return true;
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException)
        {
            return false;
        }
    }, ct);

    public Task<IReadOnlyList<ShareInfo>?> ListSharesAsync(string host, CancellationToken ct) => Task.Run(() => EnumerateShares(host), ct);

    /// <summary><c>NetShareEnum</c> level 502 (§9.9.2); null when access is denied.</summary>
    internal static IReadOnlyList<ShareInfo>? EnumerateShares(string host)
    {
        var shares = new List<ShareInfo>();
        var resume = 0;
        int status;
        do
        {
            status = NetShareEnum(host, 502, out var buffer, -1, out var read, out _, ref resume);
            if (status is not (0 or 234))
            {
                return status == 5 ? null : throw new Win32Exception(status);
            }

            try
            {
                var size = Marshal.SizeOf<ShareInfo502>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<ShareInfo502>(buffer + (i * size));
                    shares.Add(new ShareInfo(info.Name ?? "", info.Path ?? "", info.Remark, info.Type));
                }
            }
            finally
            {
                NetApiBufferFree(buffer);
            }
        }
        while (status == 234);

        return shares;
    }

    private static string Reach(string host, string localPath) => IsLocal(host) ? localPath : ShareTable.AdministrativePath(host, localPath);

    public Task<bool> CanOpenShareAsync(string host, ShareInfo share, CancellationToken ct) => Task.Run(() =>
    {
        var paths = new[] { Reach(host, share.LocalPath), $@"\\{host}\{share.Name}" };
        foreach (var path in paths.Distinct())
        {
            try
            {
                _ = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or PrivilegeNotHeldException)
            {
            }
        }

        return false;
    }, ct);

    public Task<NativeAuditingFacts> ReadNativeAuditingAsync(string host, string mode, IReadOnlyList<ShareInfo> shares, CancellationToken ct) => Task.Run(() =>
    {
        var recent = HasRecentFileRecord(host, shares);
        if (mode != "local")
        {
            return new NativeAuditingFacts(null, null, null, [], recent);
        }

        var without = new List<string>();
        using (Privilege.Enable("SeSecurityPrivilege"))
        {
            foreach (var share in shares)
            {
                try
                {
                    var rules = new DirectoryInfo(share.LocalPath).GetAccessControl(AccessControlSections.Audit).GetAuditRules(true, true, typeof(SecurityIdentifier));
                    if (rules.Count == 0)
                    {
                        without.Add(share.Name);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or PrivilegeNotHeldException)
                {
                    without.Add(share.Name);
                }
            }
        }

        return new NativeAuditingFacts(Success(FileSystem), Success(FileShare), Success(HandleManipulation), without, recent);
    }, ct);

    /// <summary>A 4663, 4660 or 4670 under a share in the last 24 hours, from the newest 200 such records (§9.9.7, remote evidence).</summary>
    private bool HasRecentFileRecord(string host, IReadOnlyList<ShareInfo> shares)
    {
        var table = new ShareTable(host, shares);
        try
        {
            using var session = Session(host);
            const string query = "*[System[(EventID=4663 or EventID=4660 or EventID=4670) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query) { Session = session, ReverseDirection = true });
            for (var i = 0; i < 200; i++)
            {
                using var record = reader.ReadEvent(TimeSpan.FromSeconds(5));
                if (record is null)
                {
                    return false;
                }

                var parsed = SecurityRecordReader.FromXml(record.ToXml());
                if (parsed.EventId == 4660 || table.ToUnc(parsed.Field("ObjectName")) is not null)
                {
                    return true;
                }
            }
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException)
        {
        }

        return false;
    }

    private static bool? Success(Guid subcategory)
    {
        if (!AuditQuerySystemPolicy([subcategory], 1, out var buffer))
        {
            return null;
        }

        try
        {
            // AUDIT_POLICY_INFORMATION: AuditSubCategoryGuid (16 bytes), AuditingInformation (4 bytes). POLICY_AUDIT_EVENT_SUCCESS is 1.
            return (Marshal.ReadInt32(buffer, 16) & 1) != 0;
        }
        finally
        {
            AuditFree(buffer);
        }
    }

    public void Dispose()
    {
        if (_ipc is { } remote)
        {
            _ = WNetCancelConnection2(remote, 0, true);
            _ipc = null;
        }

        _credential = null;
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

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServerInfo101
    {
        public uint PlatformId;
        public string? Name;
        public uint VersionMajor;
        public uint VersionMinor;
        public uint Type;
        public string? Comment;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct ShareInfo502
    {
        public string? Name;
        public uint Type;
        public string? Remark;
        public int Permissions;
        public int MaxUses;
        public int CurrentUses;
        public string? Path;
        public string? Password;
        public int Reserved;
        public IntPtr SecurityDescriptor;
    }

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2(ref NetResource resource, string password, string username, int flags);

    [LibraryImport("mpr.dll", EntryPoint = "WNetCancelConnection2W", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int WNetCancelConnection2(string name, int flags, [MarshalAs(UnmanagedType.Bool)] bool force);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetServerGetInfo(string server, int level, out IntPtr buffer);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetGetJoinInformation(string server, out IntPtr name, out int status);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetShareEnum(string server, int level, out IntPtr buffer, int maxLength, out int read, out int total, ref int resume);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buffer);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuditQuerySystemPolicy([In] Guid[] subcategories, uint count, out IntPtr policies);

    [LibraryImport("advapi32.dll")]
    private static partial void AuditFree(IntPtr buffer);

    /// <summary>Enables a privilege the process holds (LocalSystem holds SeSecurityPrivilege) for the life of the value, which reading a SACL needs.</summary>
    internal sealed partial class Privilege : IDisposable
    {
        private readonly IntPtr _token;
        private readonly bool _enabled;
        private readonly string _name;

        private Privilege(IntPtr token, bool enabled, string name) => (_token, _enabled, _name) = (token, enabled, name);

        public static Privilege Enable(string name)
        {
            if (!OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, out var token))
            {
                return new Privilege(IntPtr.Zero, false, name);
            }

            return new Privilege(token, LookupPrivilegeValue(null, name, out var luid) && Adjust(token, luid, 2), name);
        }

        private static bool Adjust(IntPtr token, long luid, int attributes)
        {
            var state = new TokenPrivileges { Count = 1, Luid = luid, Attributes = attributes };
            return AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
        }

        public void Dispose()
        {
            if (_token == IntPtr.Zero)
            {
                return;
            }

            if (_enabled && LookupPrivilegeValue(null, _name, out var luid))
            {
                _ = Adjust(_token, luid, 0);
            }

            _ = CloseHandle(_token);
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct TokenPrivileges
        {
            public int Count;
            public long Luid;
            public int Attributes;
        }

        [LibraryImport("kernel32.dll")]
        private static partial IntPtr GetCurrentProcess();

        [LibraryImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseHandle(IntPtr handle);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool OpenProcessToken(IntPtr process, int access, out IntPtr token);

        [LibraryImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool LookupPrivilegeValue(string? system, string name, out long luid);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TokenPrivileges state, int length, IntPtr previous,
            IntPtr returned);
    }
}
