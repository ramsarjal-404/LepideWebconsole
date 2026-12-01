using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Lepide.Infrastructure.Security;

/// <summary>
/// Protects small secrets (the master key, the database passwords in server.json) for this machine (core.md §9.12, BD-39).
/// Self-hosted: machine-scope DPAPI, with the file's access list limited to Administrators, SYSTEM and the running account.
/// </summary>
public interface IMachineProtector
{
    byte[] Protect(byte[] plaintext);

    byte[] Unprotect(byte[] protectedBytes);

    string ProtectString(string plaintext) => Convert.ToBase64String(Protect(Encoding.UTF8.GetBytes(plaintext)));

    string UnprotectString(string protectedText) => Encoding.UTF8.GetString(Unprotect(Convert.FromBase64String(protectedText)));

    /// <summary>Limits a file to Administrators, SYSTEM and the account this process runs as.</summary>
    void RestrictFileAccess(string path);
}

[SupportedOSPlatform("windows")]
public sealed class DpapiMachineProtector : IMachineProtector
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Lepide.MachineProtector.v1");

    public byte[] Protect(byte[] plaintext) => ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] protectedBytes) => ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.LocalMachine);

    public void RestrictFileAccess(string path)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var current = WindowsIdentity.GetCurrent().User!;
        foreach (var sid in new[]
                 {
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                     new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     current,
                 }.Distinct())
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        new FileInfo(path).SetAccessControl(security);
    }
}
