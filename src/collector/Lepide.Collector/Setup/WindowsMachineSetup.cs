using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Lepide.Collector.Setup;

/// <summary>The real machine. Needs the installer's rights (Local System or an elevated administrator).</summary>
public sealed partial class WindowsMachineSetup : IMachineSetup
{
    private const string SecurityPrivilege = "SeSecurityPrivilege";
    private const int MemberInAlias = 1378;
    private const int MemberNotInAlias = 1377;
    private const int FileNotFound = 2;

    /// <summary>Event Log Readers and Backup Operators.</summary>
    private static readonly SecurityIdentifier[] FileServerGroups =
        [new("S-1-5-32-573"), new(WellKnownSidType.BuiltinBackupOperatorsSid, null)];

    public void ProtectDataFolder(string folder, SecurityIdentifier service)
    {
        var security = CollectorSetup.DataFolderSecurity(service);
        var data = new DirectoryInfo(folder);
        // Anyone may create folders in ProgramData: one that somebody else made there first could hold a planted collector.json, so it is not used.
        foreach (var existing in new[] { data.Parent!, data }.Where(d => d.Exists))
        {
            var owner = existing.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            var trusted = owner is not null && (owner == service || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
            if (!trusted || existing.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new SetupException($"The folder {existing.FullName} was not created by an administrator. Remove it and install again.");
            }
        }

        if (data.Exists)
        {
            data.SetAccessControl(security);
        }
        else
        {
            data.Parent!.Create();
            data.Create(security);
        }
    }

    public void GrantFileServerRights(SecurityIdentifier service)
    {
        foreach (var group in FileServerGroups)
        {
            ChangeMembership(group, service, NetLocalGroupAddMembers, MemberInAlias);
        }

        ChangePrivilege(service, add: true);
    }

    public void RevokeFileServerRights(SecurityIdentifier service)
    {
        foreach (var group in FileServerGroups)
        {
            ChangeMembership(group, service, NetLocalGroupDelMembers, MemberNotInAlias);
        }

        ChangePrivilege(service, add: false);
    }

    private delegate int GroupCall(string? server, string group, int level, ref nint member, int count);

    /// <summary>The group is named by its SID, because its name is translated with Windows.</summary>
    private static void ChangeMembership(SecurityIdentifier group, SecurityIdentifier member, GroupCall call, int alreadySo)
    {
        var name = group.Translate(typeof(NTAccount)).Value.Split('\\')[^1];
        WithSid(member, sid =>
        {
            // LOCALGROUP_MEMBERS_INFO_0 is one pointer to a SID.
            var entry = sid;
            var error = call(null, name, 0, ref entry, 1);
            if (error != 0 && error != alreadySo)
            {
                throw new Win32Exception(error, $"The group {name} could not be changed: {new Win32Exception(error).Message}");
            }
        });
    }

    private static void ChangePrivilege(SecurityIdentifier account, bool add)
    {
        var attributes = new LsaObjectAttributes { Length = Marshal.SizeOf<LsaObjectAttributes>() };
        // POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT
        Check(LsaOpenPolicy(0, ref attributes, 0x800 | 0x10, out var policy));
        var text = Marshal.StringToHGlobalUni(SecurityPrivilege);
        try
        {
            var right = new LsaUnicodeString { Buffer = text, Length = (ushort)(SecurityPrivilege.Length * 2), MaximumLength = (ushort)((SecurityPrivilege.Length + 1) * 2) };
            WithSid(account, sid =>
            {
                var status = add ? LsaAddAccountRights(policy, sid, ref right, 1) : LsaRemoveAccountRights(policy, sid, 0, ref right, 1);
                if (!add && LsaNtStatusToWinError(status) == FileNotFound)
                {
                    return;
                }

                Check(status);
            });
        }
        finally
        {
            Marshal.FreeHGlobal(text);
            _ = LsaClose(policy);
        }
    }

    private static void Check(uint status)
    {
        if (status != 0)
        {
            var error = LsaNtStatusToWinError(status);
            throw new Win32Exception(error, $"The right to manage the security log could not be changed: {new Win32Exception(error).Message}");
        }
    }

    private static void WithSid(SecurityIdentifier account, Action<nint> use)
    {
        var bytes = new byte[account.BinaryLength];
        account.GetBinaryForm(bytes, 0);
        var sid = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, sid, bytes.Length);
            use(sid);
        }
        finally
        {
            Marshal.FreeHGlobal(sid);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaUnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaObjectAttributes
    {
        public int Length;
        public nint RootDirectory;
        public nint ObjectName;
        public uint Attributes;
        public nint SecurityDescriptor;
        public nint SecurityQualityOfService;
    }

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetLocalGroupAddMembers(string? server, string group, int level, ref nint member, int count);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetLocalGroupDelMembers(string? server, string group, int level, ref nint member, int count);

    [LibraryImport("advapi32.dll")]
    private static partial uint LsaOpenPolicy(nint system, ref LsaObjectAttributes attributes, uint access, out nint policy);

    [LibraryImport("advapi32.dll")]
    private static partial uint LsaAddAccountRights(nint policy, nint sid, ref LsaUnicodeString rights, uint count);

    [LibraryImport("advapi32.dll")]
    private static partial uint LsaRemoveAccountRights(nint policy, nint sid, byte all, ref LsaUnicodeString rights, uint count);

    [LibraryImport("advapi32.dll")]
    private static partial int LsaNtStatusToWinError(uint status);

    [LibraryImport("advapi32.dll")]
    private static partial uint LsaClose(nint policy);
}
