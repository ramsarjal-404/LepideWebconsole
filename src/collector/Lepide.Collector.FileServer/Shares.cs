using System.Globalization;
using System.Text.Json.Nodes;

namespace Lepide.Collector.FileServer;

/// <summary>A share as <c>NetShareEnum</c> level 502 describes it. <see cref="Type"/> is <c>shi502_type</c>.</summary>
public sealed record ShareInfo(string Name, string LocalPath, string? Remark, uint Type);

/// <summary>
/// §9.9.2: the audited shares of one file server, and the mapping of a local path to its UNC form through the share with the longest local path.
/// Activity under no share is never audited.
/// </summary>
public sealed class ShareTable
{
    private const uint TypeMask = 0xFF;
    private const uint DiskTree = 0;
    private const uint SpecialFlag = 0x80000000;

    private readonly string _host;
    private readonly List<ShareInfo> _byLength;

    public ShareTable(string host, IEnumerable<ShareInfo> shares)
    {
        _host = host;
        Shares = shares.Where(IsAudited).OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        _byLength = Shares.OrderByDescending(s => Trim(s.LocalPath).Length).ToList();
    }

    public IReadOnlyList<ShareInfo> Shares { get; }

    public string Host => _host;

    /// <summary>Disk shares only; not <c>ADMIN$</c>, <c>IPC$</c>, a drive-letter share or <c>print$</c>. A hidden share a person made is kept.</summary>
    public static bool IsAudited(ShareInfo share)
    {
        if ((share.Type & TypeMask) != DiskTree || (share.Type & SpecialFlag) != 0 || string.IsNullOrEmpty(share.LocalPath))
        {
            return false;
        }

        var name = share.Name;
        return !name.Equals("ADMIN$", StringComparison.OrdinalIgnoreCase) && !name.Equals("IPC$", StringComparison.OrdinalIgnoreCase)
            && !name.Equals("print$", StringComparison.OrdinalIgnoreCase) && !(name.Length == 2 && char.IsAsciiLetter(name[0]) && name[1] == '$');
    }

    private static string Trim(string path) => path.TrimEnd('\\');

    public ShareInfo? ShareOf(string localPath)
    {
        foreach (var share in _byLength)
        {
            var root = Trim(share.LocalPath);
            if (localPath.Equals(root, StringComparison.OrdinalIgnoreCase)
                || (localPath.Length > root.Length && localPath.StartsWith(root, StringComparison.OrdinalIgnoreCase) && localPath[root.Length] == '\\'))
            {
                return share;
            }
        }

        return null;
    }

    /// <summary>The UNC form of a local path, or null when it is under no share.</summary>
    public string? ToUnc(string localPath)
    {
        if (ShareOf(localPath) is not { } share)
        {
            return null;
        }

        var rest = localPath[Trim(share.LocalPath).Length..];
        return $@"\\{_host}\{share.Name}{rest}";
    }

    public static string ShareKey(ShareInfo share) => "share:" + share.Name.ToLowerInvariant();

    /// <summary>Remote mode reaches a local path through the administrative share of its drive: <c>D:\x</c> on <c>fs01</c> is <c>\\fs01\D$\x</c>.</summary>
    public static string AdministrativePath(string host, string localPath) => $@"\\{host}\{localPath[0]}${localPath[2..]}";

    public JsonObject ShareResource(ShareInfo share, DateTimeOffset observedAt) => new()
    {
        ["op"] = "upsert",
        ["sourceKey"] = ShareKey(share),
        ["kind"] = "share",
        ["parentKey"] = null,
        ["path"] = $@"\\{_host}\{share.Name}",
        ["name"] = share.Name,
        ["ownerSid"] = null,
        ["sizeBytes"] = null,
        ["modifiedAt"] = null,
        ["attributes"] = new JsonObject { ["localPath"] = share.LocalPath, ["remark"] = share.Remark },
        ["observedAt"] = Time(observedAt),
    };

    internal static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
