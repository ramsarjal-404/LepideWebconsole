using Lepide.Contracts.Graph;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>What the product answered for one folder or identity, as the comparison needs it (read by <see cref="ProductGraphReader"/>).</summary>
public sealed record ProductHolder(string Sid, string[] Rights);

public sealed record ProductReach(string Path, string[] Rights);

public sealed record ProductGrant(string? Sid, bool Allow, long? Mask, int? InheritanceFlags, int? PropagationFlags, bool Inherited);

/// <summary>
/// GT-03's pass rule (core-collection.md §10.2), with no I/O: <c>WhoCanAccess</c> with <c>expandBroad</c> and <c>EffectiveAccess</c> equal the
/// manifest exactly, both ways, and <c>ResourceGrants</c> equals the Get-Acl output entry for entry. Rights are compared as the product's
/// names: the manifest's masks are named with <see cref="AccessRights.Names"/>, so a bit the vocabulary does not name (SYNCHRONIZE alone)
/// is no access on either side. Each difference is one line that names the folder, the identity and both answers.
/// </summary>
public static class AccessComparison
{
    private static string Show(IEnumerable<string> rights)
    {
        var text = string.Join(',', rights.Order(StringComparer.Ordinal));
        return text.Length == 0 ? "no access" : text;
    }

    private static string Name(AccessManifest manifest, string sid) =>
        manifest.Identities.FirstOrDefault(i => i.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase))?.Name is { } name ? $"{name} ({sid})" : sid;

    /// <summary>The manifest's answer for a folder: SID → rights names, identities with no named right left out.</summary>
    public static Dictionary<string, string[]> Expected(AccessManifestFolder folder) =>
        folder.Access
            .Select(a => (a.Sid, Rights: AccessRights.Names(a.Mask)))
            .Where(a => a.Rights.Length > 0)
            .ToDictionary(a => a.Sid, a => a.Rights, StringComparer.OrdinalIgnoreCase);

    public static List<string> WhoCanAccess(AccessManifest manifest, AccessManifestFolder folder, IEnumerable<ProductHolder> product)
    {
        var expected = Expected(folder);
        var actual = product.Where(h => h.Rights.Length > 0).GroupBy(h => h.Sid, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.SelectMany(h => h.Rights).Distinct().ToArray(), StringComparer.OrdinalIgnoreCase);
        var differences = new List<string>();
        foreach (var sid in expected.Keys.Union(actual.Keys, StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase))
        {
            var want = Show(expected.GetValueOrDefault(sid) ?? []);
            var got = Show(actual.GetValueOrDefault(sid) ?? []);
            if (want != got)
            {
                differences.Add($"WhoCanAccess {folder.Path}: {Name(manifest, sid)} Windows {want}, product {got}");
            }
        }

        return differences;
    }

    /// <summary>One identity's reach over the manifest's folders. Product rows for paths the manifest does not hold are not compared.</summary>
    public static List<string> EffectiveAccess(AccessManifest manifest, string sid, IEnumerable<ProductReach> product)
    {
        var paths = manifest.Folders.Select(f => f.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var expected = manifest.Folders
            .Select(f => (f.Path, Rights: Expected(f).GetValueOrDefault(sid) ?? []))
            .Where(f => f.Rights.Length > 0)
            .ToDictionary(f => f.Path, f => f.Rights, StringComparer.OrdinalIgnoreCase);
        var actual = product.Where(r => paths.Contains(r.Path) && r.Rights.Length > 0)
            .GroupBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.SelectMany(r => r.Rights).Distinct().ToArray(), StringComparer.OrdinalIgnoreCase);
        var differences = new List<string>();
        foreach (var path in expected.Keys.Union(actual.Keys, StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase))
        {
            var want = Show(expected.GetValueOrDefault(path) ?? []);
            var got = Show(actual.GetValueOrDefault(path) ?? []);
            if (want != got)
            {
                differences.Add($"EffectiveAccess {Name(manifest, sid)}: {path} Windows {want}, product {got}");
            }
        }

        return differences;
    }

    /// <summary>The folder's DACL, entry for entry and in order: SID, type, mask, flags, inherited.</summary>
    public static List<string> ResourceGrants(AccessManifestFolder folder, IReadOnlyList<ProductGrant> product)
    {
        static string Entry(string? sid, bool allow, long? mask, int? inheritance, int? propagation, bool inherited) =>
            $"{sid ?? "?"} {(allow ? "allow" : "deny")} 0x{mask ?? 0:X} inheritance {inheritance ?? 0} propagation {propagation ?? 0}{(inherited ? " inherited" : "")}";

        var differences = new List<string>();
        for (var i = 0; i < Math.Max(folder.Grants.Count, product.Count); i++)
        {
            var want = i < folder.Grants.Count
                ? Entry(folder.Grants[i].Sid.ToUpperInvariant(), folder.Grants[i].Allow, folder.Grants[i].Mask, folder.Grants[i].InheritanceFlags, folder.Grants[i].PropagationFlags,
                    folder.Grants[i].Inherited)
                : "no entry";
            var got = i < product.Count
                ? Entry(product[i].Sid?.ToUpperInvariant(), product[i].Allow, product[i].Mask, product[i].InheritanceFlags, product[i].PropagationFlags, product[i].Inherited)
                : "no entry";
            if (want != got)
            {
                differences.Add($"ResourceGrants {folder.Path} entry {i}: Get-Acl {want}, product {got}");
            }
        }

        return differences;
    }
}
