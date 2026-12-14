using System.Globalization;
using System.Text.Json.Nodes;

namespace Lepide.Collector.FileServer;

/// <summary>One entry of a DACL as Windows returns it, with the mask after generic rights are mapped (§9.9.3 step 4).</summary>
public sealed record AclEntry(string Sid, bool Allow, uint RawMask, int InheritanceFlags, int PropagationFlags, bool Inherited)
{
    public const int ObjectInherit = 1;
    public const int ContainerInherit = 2;
    public const int NoPropagate = 1;
    public const int InheritOnly = 2;

    public bool IsInheritOnly => (PropagationFlags & InheritOnly) != 0;
}

/// <summary>What <c>AclReader.Read(path)</c> returns: the owner, the protected flag and the complete DACL in order.</summary>
public sealed record SecurityInfo(string OwnerSid, bool Protected, IReadOnlyList<AclEntry> Dacl);

/// <summary>§9.9.3 step 6: the rights vocabulary, and the fields of one permission entry.</summary>
public static class FileRights
{
    public const uint FullControl = 0x1F01FF;
    public const uint Modify = 0x1301BF;
    public const uint WriteDac = 0x040000;
    public const uint WriteOwner = 0x080000;

    public static uint MapGeneric(uint mask)
    {
        var mapped = mask & 0x0FFFFFFF;
        if ((mask & 0x10000000) != 0)
        {
            mapped |= FullControl;
        }

        if ((mask & 0x80000000) != 0)
        {
            mapped |= 0x120089;
        }

        if ((mask & 0x40000000) != 0)
        {
            mapped |= 0x120116;
        }

        if ((mask & 0x20000000) != 0)
        {
            mapped |= 0x1200A0;
        }

        return mapped;
    }

    /// <summary>The detailed names for a mask, reduced as step 6 says.</summary>
    public static string[] Names(uint mask)
    {
        mask = MapGeneric(mask);
        if ((mask & FullControl) == FullControl)
        {
            return ["full_control"];
        }

        var names = new List<string>();
        if ((mask & Modify) == Modify)
        {
            names.Add("modify");
        }
        else
        {
            if ((mask & 0x6) != 0)
            {
                names.Add("write");
            }

            if ((mask & 0x010040) != 0)
            {
                names.Add("delete");
            }

            if ((mask & 0x1) != 0)
            {
                names.Add("read");
            }

            if ((mask & 0x20) != 0)
            {
                names.Add("execute");
            }
        }

        if ((mask & WriteDac) != 0)
        {
            names.Add("change_permissions");
        }

        if ((mask & WriteOwner) != 0)
        {
            names.Add("take_ownership");
        }

        return [.. names];
    }

    public static string[] AppliesTo(int inheritanceFlags, int propagationFlags)
    {
        var applies = new List<string>();
        if ((propagationFlags & AclEntry.InheritOnly) == 0)
        {
            applies.Add("this_folder");
        }

        if ((inheritanceFlags & AclEntry.ContainerInherit) != 0)
        {
            applies.Add("subfolders");
        }

        if ((inheritanceFlags & AclEntry.ObjectInherit) != 0)
        {
            applies.Add("files");
        }

        if ((propagationFlags & AclEntry.NoPropagate) != 0)
        {
            applies.Add("one_level");
        }

        return [.. applies];
    }

    public static string EntryKey(AclEntry e) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{e.Sid}:{(e.Allow ? 'A' : 'D')}:{MapGeneric(e.RawMask):x}:{e.InheritanceFlags}:{e.PropagationFlags}:{(e.Inherited ? 'I' : 'E')}");

    public static JsonObject Entry(AclEntry e, int ordinal) => new()
    {
        ["ordinal"] = ordinal,
        ["entryKey"] = EntryKey(e),
        ["trustee"] = new JsonObject { ["sid"] = e.Sid },
        ["rights"] = new JsonArray(Names(e.RawMask).Select(n => (JsonNode)n).ToArray()),
        ["rawMask"] = (long)MapGeneric(e.RawMask),
        ["inheritanceFlags"] = e.InheritanceFlags,
        ["propagationFlags"] = e.PropagationFlags,
        ["allow"] = e.Allow,
        ["inherited"] = e.Inherited,
        ["appliesTo"] = new JsonArray(AppliesTo(e.InheritanceFlags, e.PropagationFlags).Select(n => (JsonNode)n).ToArray()),
    };
}

/// <summary>§9.9.3 step 5: which folders are permission roots, and the <c>permissions</c> record of a folder.</summary>
public static class PermissionRoots
{
    public const string CreatorOwner = "S-1-3-0";

    /// <summary>The entries a parent folder propagates to a child folder owned by <paramref name="childOwnerSid"/>, under the Windows inheritance rules.</summary>
    public static IReadOnlyList<AclEntry> Propagate(SecurityInfo parent, string childOwnerSid)
    {
        var result = new List<AclEntry>();
        foreach (var e in parent.Dacl)
        {
            var mask = FileRights.MapGeneric(e.RawMask);
            var container = (e.InheritanceFlags & AclEntry.ContainerInherit) != 0;
            var objects = (e.InheritanceFlags & AclEntry.ObjectInherit) != 0;
            var noPropagate = (e.PropagationFlags & AclEntry.NoPropagate) != 0;
            if (container)
            {
                if (e.Sid == CreatorOwner)
                {
                    result.Add(new AclEntry(childOwnerSid, e.Allow, mask, 0, 0, true));
                    if (!noPropagate)
                    {
                        result.Add(new AclEntry(CreatorOwner, e.Allow, mask, e.InheritanceFlags, AclEntry.InheritOnly, true));
                    }
                }
                else
                {
                    result.Add(noPropagate ? new AclEntry(e.Sid, e.Allow, mask, 0, 0, true) : new AclEntry(e.Sid, e.Allow, mask, e.InheritanceFlags, 0, true));
                }
            }
            else if (objects && !noPropagate)
            {
                result.Add(new AclEntry(e.Sid, e.Allow, mask, AclEntry.ObjectInherit, AclEntry.InheritOnly, true));
            }
        }

        return result;
    }

    /// <summary>The entries effective on the object itself, in DACL order, as (SID, allow, mask).</summary>
    public static IReadOnlyList<(string Sid, bool Allow, uint Mask)> Effective(SecurityInfo info) =>
        info.Dacl.Where(e => !e.IsInheritOnly).Select(e => (e.Sid.ToUpperInvariant(), e.Allow, FileRights.MapGeneric(e.RawMask))).ToList();

    public static bool IsRoot(SecurityInfo folder, SecurityInfo? parent, bool isShareRoot)
    {
        if (isShareRoot || parent is null || folder.Protected || folder.Dacl.Any(e => !e.Inherited))
        {
            return true;
        }

        static (string, bool, uint, int, int) Shape(AclEntry e) => (e.Sid.ToUpperInvariant(), e.Allow, FileRights.MapGeneric(e.RawMask), e.InheritanceFlags, e.PropagationFlags);
        var inherited = folder.Dacl.Where(e => e.Inherited).Select(Shape).ToHashSet();
        var propagated = Propagate(parent, folder.OwnerSid).Select(Shape).ToHashSet();
        if (!inherited.SetEquals(propagated))
        {
            return true;
        }

        return !Effective(folder).SequenceEqual(Effective(parent));
    }

    public static JsonObject Record(string resourceKey, string source, SecurityInfo info, bool root, DateTimeOffset observedAt) => new()
    {
        ["op"] = "replace",
        ["resourceKey"] = resourceKey,
        ["source"] = source,
        ["protected"] = info.Protected,
        ["ownerSid"] = info.OwnerSid,
        ["permissionRoot"] = root,
        ["entries"] = root ? new JsonArray(info.Dacl.Select((e, i) => (JsonNode)FileRights.Entry(e, i)).ToArray()) : new JsonArray(),
        ["observedAt"] = observedAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
    };
}
