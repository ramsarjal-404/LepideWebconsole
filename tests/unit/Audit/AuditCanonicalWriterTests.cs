using System.Globalization;
using System.Text.Json.Nodes;
using Lepide.Infrastructure.Audit;

namespace Lepide.Tests.Unit.Audit;

/// <summary>TC-CORE-23: <see cref="AuditCanonicalWriter"/> against the test vectors of RFC 8785.</summary>
public sealed class AuditCanonicalWriterTests
{
    [Fact]
    public void TC_CORE_23_rfc8785_main_example()
    {
        const string input = """
            {
              "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
              "string": "€$\u000F\u000aA'B\"\\\\\"\/",
              "literals": [null, true, false]
            }
            """;
        const string expected = """{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}""";

        Assert.Equal(expected, AuditCanonicalWriter.Canonicalize(input));
    }

    // RFC 8785 Appendix B: IEEE 754 bit patterns and their canonical text.
    [Theory]
    [InlineData("0000000000000000", "0")]
    [InlineData("8000000000000000", "0")]
    [InlineData("0000000000000001", "5e-324")]
    [InlineData("8000000000000001", "-5e-324")]
    [InlineData("7fefffffffffffff", "1.7976931348623157e+308")]
    [InlineData("ffefffffffffffff", "-1.7976931348623157e+308")]
    [InlineData("4340000000000000", "9007199254740992")]
    [InlineData("c340000000000000", "-9007199254740992")]
    [InlineData("4430000000000000", "295147905179352830000")]
    [InlineData("44b52d02c7e14af5", "9.999999999999997e+22")]
    [InlineData("44b52d02c7e14af6", "1e+23")]
    [InlineData("44b52d02c7e14af7", "1.0000000000000001e+23")]
    [InlineData("444b1ae4d6e2ef4e", "999999999999999700000")]
    [InlineData("444b1ae4d6e2ef4f", "999999999999999900000")]
    [InlineData("444b1ae4d6e2ef50", "1e+21")]
    [InlineData("3eb0c6f7a0b5ed8c", "9.999999999999997e-7")]
    [InlineData("3eb0c6f7a0b5ed8d", "0.000001")]
    [InlineData("41b3de4355555553", "333333333.3333332")]
    [InlineData("41b3de4355555554", "333333333.33333325")]
    [InlineData("41b3de4355555555", "333333333.3333333")]
    [InlineData("41b3de4355555556", "333333333.3333334")]
    [InlineData("41b3de4355555557", "333333333.33333343")]
    [InlineData("becbf647612f3696", "-0.0000033333333333333333")]
    [InlineData("43143ff3c1cb0959", "1424953923781206.2")]
    public void TC_CORE_23_rfc8785_number_vectors(string ieeeHex, string expected)
    {
        var value = BitConverter.Int64BitsToDouble(long.Parse(ieeeHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        Assert.Equal(expected, AuditCanonicalWriter.FormatNumber(value));
    }

    [Fact]
    public void Object_members_are_sorted_by_utf16_code_units()
    {
        // RFC 8785 §3.2.3 example of member sorting.
        const string input = """{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}""";
        var output = AuditCanonicalWriter.Canonicalize(input);
        var keysInOrder = JsonNode.Parse(output)!.AsObject().Select(p => p.Key).ToArray();

        Assert.Equal(["\r", "1", "\u0080", "ö", "€", "😀", "דּ"], keysInOrder);
    }

    [Fact]
    public void TC_CORE_23_reordered_keys_unusual_numbers_and_non_ascii_text_give_one_canonical_form()
    {
        var a = JsonNode.Parse("""{"b":1.50,"a":"Zoë – ünïcode ✓","c":{"y":[1E2,0.1],"x":null}}""");
        var b = JsonNode.Parse("""{"c":{"x":null,"y":[100,1e-1]},"a":"Zoë – ünïcode ✓","b":1.5}""");

        Assert.Equal(AuditCanonicalWriter.Canonicalize(a), AuditCanonicalWriter.Canonicalize(b));
        Assert.Equal("""{"a":"Zoë – ünïcode ✓","b":1.5,"c":{"x":null,"y":[100,0.1]}}""", AuditCanonicalWriter.Canonicalize(a));
    }

    [Fact]
    public void Details_holding_values_parsed_from_json_are_written()
    {
        // Values read from a request body or from jsonb arrive as parsed nodes, not as CLR values; Write copies the details first.
        var details = new JsonObject
        {
            ["before"] = JsonNode.Parse("30"),
            ["after"] = JsonNode.Parse("45.0"),
            ["name"] = JsonNode.Parse("\"Tenant A\""),
            ["flag"] = JsonNode.Parse("true"),
            ["list"] = JsonNode.Parse("{\"enabled\":false,\"ranges\":[\"192.0.2.0/24\"]}"),
        };

        Assert.Equal("""{"after":45,"before":30,"flag":true,"list":{"enabled":false,"ranges":["192.0.2.0/24"]},"name":"Tenant A"}""",
            AuditCanonicalWriter.Canonicalize(details.DeepClone()));
    }

    [Fact]
    public void Details_holding_values_deserialised_from_a_request_body_are_written()
    {
        // A request body bound to JsonNode is built by the serializer, whose nodes are not JsonElement-backed.
        var details = new JsonObject
        {
            ["after"] = System.Text.Json.JsonSerializer.Deserialize<JsonNode>("45"),
            ["name"] = System.Text.Json.JsonSerializer.Deserialize<JsonNode>("\"Tenant A\""),
            ["flag"] = System.Text.Json.JsonSerializer.Deserialize<JsonNode>("false"),
            ["list"] = System.Text.Json.JsonSerializer.Deserialize<JsonNode>("{\"enabled\":true,\"ranges\":[\"192.0.2.0/24\",1.50]}"),
        };

        Assert.Equal("""{"after":45,"flag":false,"list":{"enabled":true,"ranges":["192.0.2.0/24",1.5]},"name":"Tenant A"}""",
            AuditCanonicalWriter.Canonicalize(details.DeepClone()));
    }

    [Fact]
    public void An_entry_is_written_as_the_fixed_array_of_section_9_4()
    {
        var entry = new AuditRecord(42, new DateTimeOffset(2026, 11, 25, 10, 15, 30, TimeSpan.Zero).AddTicks(1234567), "user",
            Guid.Parse("0193a0b2-0000-7000-8000-000000000001"), "Ann Lee", "core.setting.updated", "setting", "core.organisation.name",
            "General settings", "success", "Ann Lee updated General settings", JsonNode.Parse("""{"key":"core.organisation.name"}"""), "203.0.113.5", "c-1");

        Assert.Equal(
            """[42,"2026-11-25T10:15:30.123456Z","user","0193a0b2-0000-7000-8000-000000000001","Ann Lee","core.setting.updated","setting","core.organisation.name","General settings","success","Ann Lee updated General settings",{"key":"core.organisation.name"},"203.0.113.5","c-1"]""",
            AuditCanonicalWriter.Write(entry));
    }
}
