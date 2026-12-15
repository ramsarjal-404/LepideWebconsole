namespace Lepide.Core.Graph;

/// <summary>One entry of a permission root as the walk sees it: its position, trustee, type, mask and whether it applies to the object itself.</summary>
public sealed record AccessEntry(int Ordinal, Guid Trustee, bool Allow, long Mask, bool AppliesToObject);

/// <summary>What a walk ends with: the bits granted, and the bits a deny entry held back.</summary>
public readonly record struct WalkResult(long Granted, long Denied);

/// <summary>
/// The mask walk of core-collection.md §9.14.4: entries in <c>ordinal</c> order, as Windows evaluates a DACL. An allow adds to
/// <c>granted</c> the bits of its mask not already denied; a deny adds to <c>denied</c> the bits not already granted. An entry that does not
/// apply to the object itself (inherit-only) is left out; an entry whose trustee is not one of the principals does nothing.
/// </summary>
public static class AccessWalk
{
    public static WalkResult Walk(IEnumerable<AccessEntry> entries, IReadOnlyCollection<Guid> principals)
    {
        long granted = 0, denied = 0;
        foreach (var e in entries.Where(e => e.AppliesToObject && principals.Contains(e.Trustee)).OrderBy(e => e.Ordinal))
        {
            if (e.Allow)
            {
                granted |= e.Mask & ~denied;
            }
            else
            {
                denied |= e.Mask & ~granted;
            }
        }

        return new WalkResult(granted, denied);
    }
}
