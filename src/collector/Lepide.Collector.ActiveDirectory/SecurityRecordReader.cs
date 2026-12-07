using System.Globalization;
using System.Xml.Linq;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>Reads the XML of a Windows event (<c>EventRecord.ToXml()</c>) into a <see cref="SecurityRecord"/>.</summary>
public static class SecurityRecordReader
{
    public static SecurityRecord FromXml(string xml)
    {
        var document = XDocument.Parse(xml);
        var ns = document.Root!.Name.Namespace;
        var system = document.Root.Element(ns + "System")!;
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var data in document.Root.Element(ns + "EventData")?.Elements(ns + "Data") ?? [])
        {
            if (data.Attribute("Name")?.Value is { Length: > 0 } name)
            {
                fields[name] = data.Value;
            }
        }

        return new SecurityRecord(
            long.Parse(system.Element(ns + "EventRecordID")!.Value, CultureInfo.InvariantCulture),
            int.Parse(system.Element(ns + "EventID")!.Value, CultureInfo.InvariantCulture),
            DateTimeOffset.Parse(system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!.Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal),
            system.Element(ns + "Computer")!.Value, fields);
    }
}
