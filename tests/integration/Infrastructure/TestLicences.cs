using Lepide.Infrastructure.Licensing;

namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>Licence files signed with the committed test key (tests/fixtures/licences), which only development builds trust.</summary>
public static class TestLicences
{
    private static readonly byte[] TestKey = Convert.FromBase64String(System.IO.File.ReadAllText(Path.Combine(RepositoryRoot(), "tests", "fixtures", "licences",
        "development-signing.key")).Trim());

    public static byte[] File(string licenceId, long serial, DateTimeOffset validFrom, DateTimeOffset validTo, params string[] modules)
    {
        var document = new LicenceDocument(1, licenceId, serial, "Example Ltd", "ACC-0001", "subscription", "self_hosted", null, null, validFrom, validFrom, validTo, 30,
            modules, [], new Dictionary<string, long?> { ["windows_file_servers"] = 10, ["enabled_users"] = null });
        return System.Text.Encoding.UTF8.GetBytes(LicenceCodec.Sign(LicenceCodec.Build(document), LicenceKeys.DevelopmentKeyId, TestKey).ToFileJson());
    }

    public static MultipartFormDataContent Form(byte[] file, string fileName = "licence.lic")
    {
        var form = new MultipartFormDataContent { { new StringContent("offline"), "mode" } };
        form.Add(new ByteArrayContent(file), "file", fileName);
        return form;
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !System.IO.File.Exists(Path.Combine(directory.FullName, "build.ps1")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }
}
