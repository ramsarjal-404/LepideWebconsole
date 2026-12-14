using System.Text.Json.Nodes;

namespace Lepide.Collector.FileServer;

/// <summary>A folder as the walk reads it. <see cref="Key"/> is <c>&lt;volume serial&gt;:&lt;128-bit file ID&gt;</c>, stable across renames and moves.</summary>
public sealed record FolderInfo(string Key, DateTimeOffset ModifiedAt, long SizeBytes, int FileCount, bool ReparsePoint);

/// <summary>
/// The file system the walk reads, by local path. The Windows implementation opens directories with backup semantics and, in remote mode, goes
/// through the administrative share (§9.9.1); it is verified in the lab. A folder that cannot be read throws <see cref="UnauthorizedAccessException"/>
/// or <see cref="IOException"/>.
/// </summary>
public interface IFolderTree
{
    FolderInfo ReadFolder(string localPath);

    IReadOnlyList<string> SubFolders(string localPath);

    /// <summary><c>AclReader.Read(path)</c> (§9.9.3 step 4).</summary>
    SecurityInfo ReadSecurity(string localPath);
}

public sealed record ScanResult(List<JsonObject> Resources, List<JsonObject> Permissions, List<string> Unreadable, int Roots);

/// <summary>
/// §9.9.3 steps 1, 2 and 5: one breadth-first walk from each share's root gives the share, every folder as a resource, and one <c>permissions</c> record
/// per folder, with entries only for permission roots. Reparse points are recorded and not followed; files are not sent.
/// </summary>
public sealed class StructureScanner(IFolderTree tree, ShareTable shares, TimeProvider time)
{
    public ScanResult Scan()
    {
        var at = time.GetUtcNow();
        var resources = new List<JsonObject>();
        var permissions = new List<JsonObject>();
        var unreadable = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var roots = 0;

        foreach (var share in shares.Shares)
        {
            resources.Add(shares.ShareResource(share, at));
            var queue = new Queue<(string Path, string ParentKey, SecurityInfo? Parent, int Depth)>();
            queue.Enqueue((share.LocalPath.TrimEnd('\\'), ShareTable.ShareKey(share), null, 0));
            while (queue.Count > 0)
            {
                var (path, parentKey, parent, depth) = queue.Dequeue();
                var unc = shares.ToUnc(path) ?? path;
                FolderInfo info;
                SecurityInfo security;
                IReadOnlyList<string> children;
                try
                {
                    info = tree.ReadFolder(path);
                    security = tree.ReadSecurity(path);
                    children = info.ReparsePoint ? [] : tree.SubFolders(path);
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException)
                {
                    unreadable.Add(unc);
                    continue;
                }

                if (!seen.Add(info.Key))
                {
                    continue;
                }

                var root = PermissionRoots.IsRoot(security, parent, depth == 0);
                roots += root ? 1 : 0;
                resources.Add(new JsonObject
                {
                    ["op"] = "upsert",
                    ["sourceKey"] = info.Key,
                    ["kind"] = "folder",
                    ["parentKey"] = parentKey,
                    ["path"] = unc,
                    ["name"] = depth == 0 ? share.Name : path[(path.LastIndexOf('\\') + 1)..],
                    ["ownerSid"] = security.OwnerSid,
                    ["sizeBytes"] = info.SizeBytes,
                    ["modifiedAt"] = ShareTable.Time(info.ModifiedAt),
                    ["attributes"] = new JsonObject { ["localPath"] = path, ["fileCount"] = info.FileCount, ["depth"] = depth, ["reparsePoint"] = info.ReparsePoint },
                    ["observedAt"] = ShareTable.Time(at),
                });
                permissions.Add(PermissionRoots.Record(info.Key, "acl", security, root, at));
                foreach (var child in children)
                {
                    queue.Enqueue((child, info.Key, security, depth + 1));
                }
            }
        }

        return new ScanResult(resources, permissions, unreadable, roots);
    }
}
