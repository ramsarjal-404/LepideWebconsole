using Lepide.Collector.ActiveDirectory;

namespace Lepide.Tests.Unit.Collector;

public sealed class LdapAccessTests
{
    [Theory]
    [InlineData("80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, data 775, v4563", 775)]
    [InlineData("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v4563", 533)]
    [InlineData("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563", 0x52e)]
    [InlineData("no code here", null)]
    [InlineData(null, null)]
    public void The_bind_sub_code_is_the_number_the_server_wrote(string? message, int? expected) => Assert.Equal(expected, LdapAccess.SubCode(message));

    [Theory]
    [InlineData("DC=corp,DC=example,DC=com", "corp.example.com")]
    [InlineData("dc=Corp, dc=Example, dc=Test", "Corp.Example.Test")]
    [InlineData("OU=x,DC=lab,DC=lepide,DC=test", "lab.lepide.test")]
    public void A_naming_context_gives_its_dns_name(string context, string expected) => Assert.Equal(expected, LdapAccess.DnsNameOf(context));
}
