using System.Text;
using Lepide.Infrastructure.Licensing;

namespace Lepide.Tests.Unit.Licensing;

/// <summary>core.md §9.5: licence files (TC-CORE-26), status by date (TC-CORE-27) and the development licence (TC-CORE-45, unit part).</summary>
public sealed class LicenceTests
{
    private static readonly Guid Installation = Guid.Parse("0b0b0b0b-0000-4000-8000-000000000001");
    private static readonly Guid Tenant = Guid.Parse("0c0c0c0c-0000-4000-8000-000000000002");
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 9, 0, 0, TimeSpan.Zero);
    private static readonly (byte[] Private, byte[] Public) Key = LicenceCodec.NewKeyPair();
    private static readonly (byte[] Private, byte[] Public) OtherKey = LicenceCodec.NewKeyPair();
    private static readonly Dictionary<string, byte[]> Keys = new() { ["unit-1"] = Key.Public };

    private static LicenceDocument Document(long serial = 5, Guid? installation = null, DateTimeOffset? validFrom = null, string kind = "subscription",
        string deployment = "self_hosted") =>
        new(1, "LIC-1001", serial, "Example Ltd", "ACC-1", kind, deployment, installation ?? Installation, null, Now.AddDays(-10),
            validFrom ?? Now.AddDays(-10), Now.AddDays(365), 30, ["auditor"], [], new Dictionary<string, long?> { ["windows_file_servers"] = 10 });

    private static SignedLicence Signed(LicenceDocument document, byte[]? key = null) =>
        LicenceCodec.Sign(LicenceCodec.Build(document), "unit-1", key ?? Key.Private);

    private static LicenceCheckContext Context(LicenceDocument? active = null, bool allowDevelopment = true) =>
        new(Now, Installation, Tenant, "self_hosted", allowDevelopment, active);

    private static string CodeOf(Action verify) => Assert.Throws<LicenceException>(verify).Code;

    [Fact]
    public void TC_CORE_26_a_valid_licence_is_accepted_and_survives_a_round_trip_through_its_file()
    {
        var file = Encoding.UTF8.GetBytes(Signed(Document()).ToFileJson());

        var document = LicenceVerifier.Verify(LicenceCodec.Parse(file), Keys, Context());

        Assert.Equal("LIC-1001", document.LicenceId);
        Assert.Equal(["auditor"], document.Modules);
        Assert.Equal(10, document.Limits["windows_file_servers"]);
    }

    [Fact]
    public void TC_CORE_26_a_file_altered_by_one_byte_is_refused()
    {
        var text = Signed(Document()).ToFileJson().Replace("Example Ltd", "Examplf Ltd", StringComparison.Ordinal);

        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceVerifier.Verify(LicenceCodec.Parse(Encoding.UTF8.GetBytes(text)), Keys, Context())));
    }

    [Fact]
    public void TC_CORE_26_a_licence_signed_with_another_key_or_an_unknown_key_id_is_refused()
    {
        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceVerifier.Verify(Signed(Document(), OtherKey.Private), Keys, Context())));
        var unknownKeyId = Signed(Document()) with { KeyId = "unit-9" };
        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceVerifier.Verify(unknownKeyId, Keys, Context())));
        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceCodec.Parse("not json"u8)));
    }

    [Fact]
    public void TC_CORE_26_a_licence_for_another_installation_or_deployment_is_refused()
    {
        Assert.Equal("validation.licence_installation", CodeOf(() => LicenceVerifier.Verify(Signed(Document(installation: Guid.NewGuid())), Keys, Context())));
        Assert.Equal("validation.licence_deployment", CodeOf(() => LicenceVerifier.Verify(Signed(Document(deployment: "saas")), Keys, Context())));
    }

    [Fact]
    public void TC_CORE_26_a_licence_that_has_not_started_is_refused()
    {
        Assert.Equal("validation.licence_not_yet_valid", CodeOf(() => LicenceVerifier.Verify(Signed(Document(validFrom: Now.AddDays(1))), Keys, Context())));
    }

    [Fact]
    public void TC_CORE_26_a_lower_or_equal_serial_of_the_active_licence_is_refused()
    {
        var active = Document(serial: 5);

        Assert.Equal("validation.licence_superseded", CodeOf(() => LicenceVerifier.Verify(Signed(Document(serial: 4)), Keys, Context(active))));
        Assert.Equal("validation.licence_superseded", CodeOf(() => LicenceVerifier.Verify(Signed(Document(serial: 5)), Keys, Context(active))));
        Assert.Equal(6, LicenceVerifier.Verify(Signed(Document(serial: 6)), Keys, Context(active)).Serial);
    }

    [Theory]
    [InlineData(-400, "active")]
    [InlineData(-31, "active")]
    [InlineData(-30, "expiring")]
    [InlineData(-1, "expiring")]
    [InlineData(0, "expiring")]
    [InlineData(1, "grace")]
    [InlineData(30, "grace")]
    [InlineData(31, "expired")]
    public void TC_CORE_27_status_follows_the_dates(int daysAfterValidTo, string expected)
    {
        var validTo = new DateTimeOffset(2026, 12, 14, 0, 0, 0, TimeSpan.Zero);
        var licence = Document() with { ValidFrom = validTo.AddYears(-2), ValidTo = validTo };

        var status = LicenceStatus.Of(licence, validTo.AddDays(daysAfterValidTo));

        Assert.Equal(expected, status.Status);
        Assert.Equal(expected is "grace" or "expired" ? expected : "active", status.State);
        Assert.Equal(validTo.AddDays(30), status.GraceEndsOn);
        Assert.Equal("none", LicenceStatus.Of(null, Now).Status);
        Assert.Equal("active", LicenceStatus.Of(null, Now).State);
    }

    [Fact]
    public void TC_CORE_45_the_committed_development_licence_lists_no_modules_at_M1_and_only_a_development_build_accepts_it()
    {
        var file = File.ReadAllBytes(Path.Combine(RepositoryRoot(), "tests", "fixtures", "licences", "development.lic"));
        var licence = LicenceCodec.Parse(file);

        var accepted = LicenceVerifier.Verify(licence, LicenceKeys.Trusted, Context(allowDevelopment: true));

        Assert.Equal("development", accepted.Kind);
        Assert.Empty(accepted.Modules); // M1 and M2: no module exists yet (07-BUILD-ORDER.md)
        Assert.All(accepted.Limits.Values, Assert.Null);
        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceVerifier.Verify(licence, LicenceKeys.Trusted, Context(allowDevelopment: false))));
        // A release build trusts no development key at all.
        Assert.Equal("validation.licence_signature", CodeOf(() => LicenceVerifier.Verify(licence, new Dictionary<string, byte[]>(), Context())));
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "build.ps1")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }
}
