using Lepide.Core.Collection;

namespace Lepide.Tests.Unit.Collection;

/// <summary>
/// Enrolment tokens are <c>lpe_&lt;shortId&gt;_&lt;43 base64url characters&gt;</c>. Base64url includes <c>_</c>, so the secret may contain it
/// (defect found in M2: about half of all tokens were refused).
/// </summary>
public sealed class EnrolmentTokenTests
{
    [Theory]
    [InlineData("lpe_ab12cd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lpe_ab12cd_AAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lpe_ab12cd____________________________________________")]
    public void A_well_formed_token_parses_whatever_its_secret_holds(string token)
    {
        Assert.True(CollectorProtocolEndpoints.TryParseToken(token, out var shortId));
        Assert.Equal("ab12cd", shortId);
    }

    [Theory]
    [InlineData("")]
    [InlineData("lpe_ab12cd")]
    [InlineData("lpx_ab12cd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lpe_ab12cd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lpe_ab12cd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lpe_ab12cd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    public void A_malformed_token_does_not_parse(string token) =>
        Assert.False(CollectorProtocolEndpoints.TryParseToken(token, out _));
}
