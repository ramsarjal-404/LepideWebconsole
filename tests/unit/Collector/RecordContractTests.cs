using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Contracts.Collection.V1;
using Lepide.Core.Collection.Ingestion;

namespace Lepide.Tests.Unit.Collector;

/// <summary>TC-COLL-07 for Active Directory: what the connector's mappers write is read by the server's own record parser, field for field.</summary>
public sealed class RecordContractTests
{
    private static byte[] Line(JsonNode node) => Encoding.UTF8.GetBytes(node.ToJsonString());

    [Fact]
    public void An_event_the_mapper_wrote_is_read_by_the_server_with_its_key_time_and_source_records()
    {
        var minute = new DateTimeOffset(2026, 12, 7, 9, 30, 0, TimeSpan.Zero);
        var record = new SecurityRecord(4242, 4740, minute.AddSeconds(3), "dc01.corp.example.com", new Dictionary<string, string>
        {
            ["TargetUserName"] = "ann", ["TargetDomainName"] = "PC01", ["TargetSid"] = "S-1-5-21-1-2-3-1105",
        });

        var json = new SecurityEventMapper("corp.example.com", new EventMappingOptions(true, true, true, true, false), null).Map([record], minute).Events.Single();
        var read = BatchPayload.Read<EventRecordV1>(Line(json))!;

        Assert.Equal(json["dedupeKey"]!.GetValue<string>(), read.DedupeKey);
        Assert.Equal(record.TimeCreated, read.OccurredAt);
        Assert.Equal("lockout", read.Operation);
        Assert.Equal("logon", read.Category);
        Assert.Equal(["4242"], read.SourceRecords!);
        Assert.Equal("ann", read.Actor!.Name);
        Assert.Equal("PC01", read.FromHost);
    }

    [Fact]
    public void State_records_the_mapper_wrote_are_read_by_the_server()
    {
        var sid = new System.Security.Principal.SecurityIdentifier("S-1-5-21-111-222-333-1105");
        var sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        var guid = Guid.NewGuid();
        var attributes = new Dictionary<string, IReadOnlyList<object>>(StringComparer.OrdinalIgnoreCase)
        {
            ["objectClass"] = ["user"], ["objectGUID"] = [guid.ToByteArray()], ["objectSid"] = [sidBytes], ["sAMAccountName"] = ["ann"], ["userAccountControl"] = ["512"],
        };
        var result = new DirectoryStateMapper("S-1-5-21-111-222-333", "corp.example.com", _ => null, null)
            .Map([new DirectoryEntry("CN=Ann,DC=corp,DC=example,DC=com", attributes)], DateTimeOffset.UtcNow);

        var identity = BatchPayload.Read<IdentityRecordV1>(Line(result.Identities.Single()))!;

        Assert.Equal(guid.ToString("D"), identity.SourceKey);
        Assert.Equal("user", identity.Kind);
        Assert.Equal("S-1-5-21-111-222-333-1105", identity.Sid);
        Assert.True(identity.Enabled);
        Assert.NotNull(identity.ObservedAt);
    }
}

public sealed class SecurityRecordReaderTests
{
    [Fact]
    public void A_windows_event_xml_becomes_a_record_with_its_named_fields()
    {
        const string xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><EventID>4740</EventID><TimeCreated SystemTime="2026-12-07T09:30:03.1234567Z"/><EventRecordID>98765</EventRecordID><Computer>dc01.corp.example.com</Computer></System>
              <EventData><Data Name="TargetUserName">ann</Data><Data Name="TargetDomainName">PC01</Data><Data Name="Empty"/></EventData>
            </Event>
            """;

        var record = Lepide.Collector.ActiveDirectory.SecurityRecordReader.FromXml(xml);

        Assert.Equal((98765L, 4740, "dc01.corp.example.com"), (record.RecordId, record.EventId, record.Computer));
        Assert.Equal(new DateTimeOffset(2026, 12, 7, 9, 30, 3, TimeSpan.Zero).AddTicks(1234567), record.TimeCreated);
        Assert.Equal("ann", record.Field("TargetUserName"));
        Assert.Equal("", record.Field("Empty"));
        Assert.Equal("", record.Field("Missing"));
    }
}
