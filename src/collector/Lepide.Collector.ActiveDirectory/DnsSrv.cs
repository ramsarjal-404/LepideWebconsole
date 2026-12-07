using System.Runtime.InteropServices;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>An SRV query through the Windows DNS client (.NET has no SRV lookup): the target host names, lower case, in the order the resolver returns them.</summary>
public static partial class DnsSrv
{
    private const ushort TypeSrv = 33;
    private const uint OptionsStandard = 0;
    private const int FreeRecordList = 1;

    public static IReadOnlyList<string> Query(string name)
    {
        var status = DnsQuery(name, TypeSrv, OptionsStandard, IntPtr.Zero, out var records, IntPtr.Zero);
        if (status != 0 || records == IntPtr.Zero)
        {
            return [];
        }

        try
        {
            var hosts = new List<string>();
            for (var next = records; next != IntPtr.Zero; next = Marshal.ReadIntPtr(next))
            {
                // DNS_RECORD: pNext, pName, wType (ushort) ... then the data union at offset 32 on 64-bit; SRV data begins with pNameTarget.
                if ((ushort)Marshal.ReadInt16(next, IntPtr.Size * 2) == TypeSrv && Marshal.PtrToStringUni(Marshal.ReadIntPtr(next, IntPtr.Size == 8 ? 32 : 24)) is { Length: > 0 } target)
                {
                    hosts.Add(target.TrimEnd('.').ToLowerInvariant());
                }
            }

            return hosts.Distinct().ToList();
        }
        finally
        {
            DnsRecordListFree(records, FreeRecordList);
        }
    }

    [LibraryImport("dnsapi.dll", EntryPoint = "DnsQuery_W", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr records, IntPtr reserved);

    [LibraryImport("dnsapi.dll")]
    private static partial void DnsRecordListFree(IntPtr records, int freeType);
}
