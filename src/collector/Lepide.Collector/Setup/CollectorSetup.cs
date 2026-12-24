using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Lepide.Collector.Settings;

namespace Lepide.Collector.Setup;

/// <summary>What setup changes on the machine, apart from <c>collector.json</c>: behind an interface so the tests change nothing.</summary>
public interface IMachineSetup
{
    /// <summary>Creates the data folder if it is missing, and makes it readable by the service account and administrators only.</summary>
    void ProtectDataFolder(string folder, SecurityIdentifier service);

    void GrantFileServerRights(SecurityIdentifier service);

    void RevokeFileServerRights(SecurityIdentifier service);
}

public sealed class SetupException(string message) : Exception(message);

/// <summary>
/// The part of the installation that is the collector's own (core-collection.md §9.1, §9.2 step 2), run by the installer as
/// <c>Lepide.Collector.exe setup configure</c> and <c>setup unconfigure</c>. The settings come on standard input, one <c>name=value</c> a line,
/// so the enrolment token is on no command line.
/// </summary>
public static class CollectorSetup
{
    public const string ServiceName = "LepideCollector";

    public static string DataFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Lepide", "Collector");

    /// <summary>The SID of <c>NT SERVICE\&lt;name&gt;</c>: made from the name alone, so it is known before the service exists and after it is gone.</summary>
    public static SecurityIdentifier ServiceSid(string serviceName)
    {
#pragma warning disable CA5350 // Windows defines a service's SID by SHA-1; nothing is protected by it.
        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
#pragma warning restore CA5350
        var parts = Enumerable.Range(0, 5).Select(i => BitConverter.ToUInt32(hash, i * 4));
        return new SecurityIdentifier("S-1-5-80-" + string.Join('-', parts));
    }

    public static int Run(string verb, TextReader input, TextWriter output, IMachineSetup machine, string dataFolder, ISecretProtector protector)
    {
        try
        {
            var service = ServiceSid(ServiceName);
            switch (verb)
            {
                case "configure":
                    Configure(Read(input), machine, service, dataFolder, protector);
                    return 0;
                case "unconfigure":
                    machine.RevokeFileServerRights(service);
                    return 0;
                default:
                    output.WriteLine("Unknown setup step.");
                    return 2;
            }
        }
        catch (Exception e) when (e is SetupException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            output.WriteLine(e.Message);
            return 1;
        }
    }

    private static void Configure(Dictionary<string, string> given, IMachineSetup machine, SecurityIdentifier service, string dataFolder, ISecretProtector protector)
    {
        // The folder first: nothing is written before only the service and administrators can read it.
        machine.ProtectDataFolder(dataFolder, service);
        if (given.GetValueOrDefault("url") is { Length: > 0 } url)
        {
            var store = new CollectorSettingsStore(Path.Combine(dataFolder, "collector.json"), protector);
            var current = store.Load() ?? new CollectorSettings();

            // §9.2 items 6 and 9: a collector that holds a certificate keeps it and ignores the token, but takes the server's new address and certificate.
            store.Save(current with
            {
                ServerUrl = url,
                ServerThumbprint = given.GetValueOrDefault("thumbprint", ""),
                EnrolmentToken = current.IsEnrolled ? null : given.GetValueOrDefault("token"),
            });
        }

        // An upgrade says nothing about it, and then the rights stay as they are.
        if (given.GetValueOrDefault("fileServer") == "1")
        {
            machine.GrantFileServerRights(service);
        }
    }

    private static Dictionary<string, string> Read(TextReader input)
    {
        var given = new Dictionary<string, string>(StringComparer.Ordinal);
        while (input.ReadLine() is { } line)
        {
            var at = line.IndexOf('=', StringComparison.Ordinal);
            if (at > 0)
            {
                given[line[..at]] = line[(at + 1)..].Trim();
            }
        }

        return given;
    }

    /// <summary>Full control for the service account and administrators, inherited by everything inside, and nothing from the parent folder.</summary>
    public static DirectorySecurity DataFolderSecurity(SecurityIdentifier service)
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(administrators);
        foreach (var account in new[] { administrators, service })
        {
            security.AddAccessRule(new FileSystemAccessRule(account, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        return security;
    }
}
