using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lepide.Packaging;

namespace Lepide.Collector.Update;

/// <summary>
/// Which installers this collector accepts as its update (core-collection.md §9.5 step 3): what the build put into it, never what a server or a file
/// says. The collector checks with it, and so does the updater, which has more rights and trusts nothing the collector hands it.
/// </summary>
public sealed record PackageTrust(byte[]? ReleaseKey, string? Publisher)
{
    /// <summary>Without a key (every build that <c>build-collector-installer.ps1</c> did not make) nothing is accepted.</summary>
    public static PackageTrust OfThisBuild()
    {
        var values = typeof(PackageTrust).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().ToLookup(a => a.Key, a => a.Value);
        return new PackageTrust(values["LepideReleaseKey"].FirstOrDefault() is { Length: > 0 } key ? Convert.FromBase64String(key) : null, values["LepidePublisher"].FirstOrDefault());
    }

    /// <summary>True for a newer version signed with the release key. Says nothing about a file yet.</summary>
    public bool AcceptsStatement(PackageManifest manifest, string installedVersion) =>
        ReleaseKey is not null && ProductVersions.IsOlder(installedVersion, manifest.Version) && manifest.IsSignedBy(ReleaseKey);

    /// <summary>The same, and the file is the one that was signed and, on a release, Authenticode-signed by the publisher.</summary>
    public bool Accepts(PackageManifest manifest, string path, string installedVersion) =>
        AcceptsStatement(manifest, installedVersion)
        && manifest.Describes(path)
        && (Publisher is null || Authenticode.IsSignedBy(path, Publisher));
}

/// <summary>Windows' own check of a signed file: the signature is whole, its certificate is trusted, and the signer is the one expected.</summary>
public static partial class Authenticode
{
    private static readonly Guid GenericVerify = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public static unsafe bool IsSignedBy(string path, string publisher)
    {
        fixed (char* name = path)
        {
            var file = new FileInfoData { Size = (uint)sizeof(FileInfoData), Path = name };
            var data = new TrustData
            {
                Size = (uint)sizeof(TrustData),
                UiChoice = 2, // WTD_UI_NONE
                Revocation = 0, // WTD_REVOKE_NONE: a file server often has no way out to the certificate authority.
                Union = 1, // WTD_CHOICE_FILE
                File = &file,
            };
            var action = GenericVerify;
            if (WinVerifyTrust(-1, &action, &data) != 0)
            {
                return false;
            }
        }

        try
        {
#pragma warning disable SYSLIB0057 // There is no other way to read an Authenticode signer.
            using var signer = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return string.Equals(signer.Subject, publisher, StringComparison.Ordinal);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct FileInfoData
    {
        public uint Size;
        public char* Path;
        public nint Handle;
        public Guid* KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct TrustData
    {
        public uint Size;
        public nint PolicyCallback;
        public nint SipClient;
        public uint UiChoice;
        public uint Revocation;
        public uint Union;
        public FileInfoData* File;
        public uint StateAction;
        public nint State;
        public nint UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public nint SignatureSettings;
    }

    [LibraryImport("wintrust.dll")]
    private static unsafe partial int WinVerifyTrust(nint window, Guid* action, TrustData* data);
}
