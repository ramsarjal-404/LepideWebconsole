namespace Lepide.Contracts.Graph;

/// <summary>
/// The rights vocabulary (core-collection.md §9.9.3 step 6, data model §3.4): the detailed names stored in <c>rights</c>, worked out from an
/// access mask, and the mask of a list of names. Effective access is computed on masks; names are only ever derived from them.
/// </summary>
public static class AccessRights
{
    public const long FullControl = 0x1F01FF;
    public const long Modify = 0x1301BF;
    public const long ChangePermissions = 0x040000;
    public const long TakeOwnership = 0x080000;

    private static readonly (string Name, long Mask)[] MaskOfName =
    [
        ("full_control", FullControl), ("modify", Modify), ("change_permissions", ChangePermissions), ("take_ownership", TakeOwnership),
        ("write", 0x120116), ("delete", 0x010040), ("read", 0x120089), ("execute", 0x1200A0),
    ];

    /// <summary>The names for a mask: <c>full_control</c> alone; else <c>modify</c> or the four basic names; then the two ownership names.</summary>
    public static string[] Names(long mask)
    {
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

        if ((mask & ChangePermissions) != 0)
        {
            names.Add("change_permissions");
        }

        if ((mask & TakeOwnership) != 0)
        {
            names.Add("take_ownership");
        }

        return [.. names];
    }

    /// <summary>The OR of the names' masks: used for an entry that has no mask of its own (Microsoft 365).</summary>
    public static long MaskOf(IEnumerable<string> names) =>
        names.Aggregate(0L, (mask, name) => mask | MaskOfName.FirstOrDefault(m => m.Name == name).Mask);
}

/// <summary>The one reduction of a rights list to a level (§9.9.3 step 6). Levels are never stored.</summary>
public enum RightsLevel
{
    None,
    Read,
    Write,
    Full,
}

/// <summary><c>RightsLevel.From(rights)</c>: <c>full</c> if any name is full, else <c>write</c>, else <c>read</c>, else <c>none</c>.</summary>
public static class RightsLevels
{
    extension(RightsLevel)
    {
        public static RightsLevel From(IEnumerable<string> rights) => rights.Select(Of).DefaultIfEmpty(RightsLevel.None).Max();
    }

    private static RightsLevel Of(string name) => name switch
    {
        "full_control" or "change_permissions" or "take_ownership" => RightsLevel.Full,
        "modify" or "write" or "delete" => RightsLevel.Write,
        "read" or "execute" => RightsLevel.Read,
        _ => RightsLevel.None,
    };
}
