using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>
/// The GT-03 manifest that <c>lab/build-shares.ps1</c> writes on fs01 (core-collection.md §10.2). <see cref="AccessManifestFolder.Access"/>
/// comes from Windows' own access check (AuthzAccessCheck on the folder, intersected with the share's), never from a rule of the product;
/// <see cref="AccessManifestFolder.Grants"/> is the folder's DACL as Get-Acl reads it.
/// </summary>
public sealed record AccessManifest(string Run, string Host, IReadOnlyList<ManifestIdentity> Identities, IReadOnlyList<AccessManifestFolder> Folders)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { NumberHandling = JsonNumberHandling.AllowReadingFromString };

    public static AccessManifest Load(string path) =>
        JsonSerializer.Deserialize<AccessManifest>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is not a GT-03 manifest.");
}

/// <summary>An identity whose access the manifest states: a user or a computer of the lab domain, or a local user of the file server.</summary>
public sealed record ManifestIdentity(string Sid, string Name, string Kind);

/// <summary>One folder: its UNC path, its owner, its DACL in order, and every identity's granted mask (identities with no access are absent).</summary>
public sealed record AccessManifestFolder(string Path, string? Owner, IReadOnlyList<ManifestGrant> Grants, IReadOnlyList<ManifestAccess> Access);

public sealed record ManifestGrant(string Sid, bool Allow, long Mask, int InheritanceFlags, int PropagationFlags, bool Inherited);

public sealed record ManifestAccess(string Sid, long Mask);
