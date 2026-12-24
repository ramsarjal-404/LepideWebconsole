using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using WixToolset.Dtf.WindowsInstaller;
using WixToolset.Dtf.WindowsInstaller.Package;

namespace Lepide.Tests.Installer;

/// <summary>
/// The built collector installer, read but never installed (core-collection.md §9.1). scripts/build-collector-installer.ps1 builds it first.
/// Installing, upgrading and removing it on Windows Server is the lab's part.
/// </summary>
public sealed class CollectorInstallerTests : IDisposable
{
    private static readonly string Root = FindRoot();
    private static readonly string Version = XDocument.Load(Path.Combine(Root, "Version.props")).Descendants("Version").Single().Value;
    private static readonly string Msi = Path.Combine(Root, "artifacts", "dev", "packages", "collector", $"LepideCollector-{Version}-x64.msi");
    private readonly Database _database = new(Msi, DatabaseOpenMode.ReadOnly);

    public void Dispose() => _database.Dispose();

    private static string FindRoot()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(folder.FullName, "Lepide.slnx")))
        {
            folder = folder.Parent ?? throw new InvalidOperationException("The repository was not found.");
        }

        return folder.FullName;
    }

    private string Property(string name) => (string)_database.ExecuteScalar($"SELECT `Value` FROM `Property` WHERE `Property` = '{name}'");

    private List<string[]> Rows(string sql, int columns)
    {
        var rows = new List<string[]>();
        using var view = _database.OpenView(sql);
        view.Execute();
        for (var record = view.Fetch(); record is not null; record = view.Fetch())
        {
            using (record)
            {
                rows.Add(Enumerable.Range(1, columns).Select(record.GetString).ToArray());
            }
        }

        return rows;
    }

    private Dictionary<string, (string Condition, int At)> Sequence() =>
        Rows("SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`", 3).ToDictionary(r => r[0], r => (r[1], int.Parse(r[2])));

    [Fact]
    public void It_is_the_collector_of_this_version_for_the_whole_machine()
    {
        Assert.Equal("Lepide Collector", Property("ProductName"));
        Assert.Equal(Version, Property("ProductVersion"));
        Assert.Equal("{7D2C6C0E-5B0B-4C55-9C1C-3B6C2C1F4A10}", Property("UpgradeCode"));
        Assert.Equal("1", Property("ALLUSERS"));
    }

    [Fact]
    public void The_service_runs_as_its_own_account_starts_delayed_and_restarts_after_a_minute()
    {
        var service = Assert.Single(Rows("SELECT `Name`, `DisplayName`, `StartType`, `StartName`, `Password` FROM `ServiceInstall`", 5));
        Assert.Equal(["LepideCollector", "Lepide Collector", "2", @"NT SERVICE\LepideCollector", ""], service);
        // 3: SERVICE_CONFIG_DELAYED_AUTO_START
        Assert.Equal(["LepideCollector", "3", "1"], Assert.Single(Rows("SELECT `Name`, `ConfigType`, `Argument` FROM `MsiServiceConfig`", 3)));
        Assert.Equal(["LepideCollector", "restart", "60"],
            Assert.Single(Rows("SELECT `ServiceName`, `FirstFailureActionType`, `RestartServiceDelayInSeconds` FROM `Wix4ServiceConfig`", 3)));
    }

    [Fact]
    public void The_enrolment_token_is_hidden_from_the_log_and_the_settings_reach_the_elevated_part()
    {
        var hidden = Property("MsiHiddenProperties").Split(';');
        Assert.Contains("ENROLMENT_TOKEN", hidden);
        Assert.Contains("ConfigureCollector", hidden);
        var secure = Property("SecureCustomProperties").Split(';');
        Assert.All(["SERVER_URL", "SERVER_THUMBPRINT", "ENROLMENT_TOKEN", "FILESERVER"], p => Assert.Contains(p, secure));
        // 0x2000: msidbCustomActionTypeHideTarget
        Assert.NotEqual(0, int.Parse(Rows("SELECT `Type` FROM `CustomAction` WHERE `Action` = 'ConfigureCollector'", 1)[0][0]) & 0x2000);
    }

    [Fact]
    public void The_collector_is_set_up_after_its_service_exists_and_before_it_starts()
    {
        var sequence = Sequence();
        Assert.True(sequence["InstallFiles"].At < sequence["ConfigureCollector"].At);
        Assert.True(sequence["InstallServices"].At < sequence["ConfigureCollector"].At);
        Assert.True(sequence["ConfigureCollector"].At < sequence["StartServices"].At);
        Assert.True(sequence["UndoConfigure"].At < sequence["ConfigureCollector"].At);
    }

    [Fact]
    public void Only_a_real_uninstall_removes_the_rights_and_the_data_and_an_upgrade_keeps_them()
    {
        var sequence = Sequence();
        Assert.Equal("REMOVE=\"ALL\" AND NOT UPGRADINGPRODUCTCODE", sequence["RemoveData"].Condition);
        Assert.Equal("REMOVE=\"ALL\" AND NOT UPGRADINGPRODUCTCODE", sequence["UnconfigureCollector"].Condition);
        Assert.True(sequence["UnconfigureCollector"].At < sequence["RemoveFiles"].At);
    }

    [Fact]
    public void Without_the_console_s_command_it_says_where_to_find_it()
    {
        var condition = Rows("SELECT `Condition`, `Description` FROM `LaunchCondition`", 2).Single(r => r[0].Contains("ENROLMENT_TOKEN"));
        Assert.Contains("choose Install agent", condition[1]);
    }

    [Fact]
    public void Its_files_run_without_a_dotnet_runtime_and_report_the_same_version()
    {
        var folder = Path.Combine(Path.GetTempPath(), "collector-msi-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var copy = Path.Combine(folder, "collector.msi");
            File.Copy(Msi, copy);
            using (var package = new InstallPackage(copy, DatabaseOpenMode.ReadOnly) { WorkingDirectory = folder })
            {
                package.ExtractFiles();
            }

            var program = Assert.Single(Directory.GetFiles(folder, "Lepide.Collector.exe", SearchOption.AllDirectories));
            Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(program)!, "coreclr.dll")));
            Assert.Empty(Directory.GetFiles(folder, "*.pdb", SearchOption.AllDirectories));
            var start = new ProcessStartInfo(program, "--version") { RedirectStandardOutput = true, UseShellExecute = false };
            start.Environment["DOTNET_ROOT"] = Path.Combine(folder, "none");
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEnd().Trim();
            process.WaitForExit();
            Assert.Equal((0, Version), (process.ExitCode, output));
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    private const string Url = "https://console.lab.lepide.test:5443";
    private const string Token = "lpe_abc123_0123456789012345678901234567890123456789012";
    private static readonly string Thumbprint = string.Concat(Enumerable.Repeat("AB", 32));

    /// <summary>Opens the package as Windows Installer does before it installs, and runs single steps that change nothing.</summary>
    private static T InSession<T>(Dictionary<string, string> properties, Func<Session, T> use)
    {
        var ui = WixToolset.Dtf.WindowsInstaller.Installer.SetInternalUI(InstallUIOptions.Silent);
        try
        {
            // Not "ignore machine state": Windows Installer refuses to run a package's own steps in such a session.
            using var session = WixToolset.Dtf.WindowsInstaller.Installer.OpenPackage(Msi, false);
            foreach (var (name, value) in properties)
            {
                session[name] = value;
            }

            return use(session);
        }
        finally
        {
            WixToolset.Dtf.WindowsInstaller.Installer.SetInternalUI(ui);
        }
    }

    private static Dictionary<string, string> Given(string url, string thumbprint, string token) =>
        new() { ["SERVER_URL"] = url, ["SERVER_THUMBPRINT"] = thumbprint, ["ENROLMENT_TOKEN"] = token, ["FILESERVER"] = "1" };

    [Fact]
    public void The_console_s_command_is_accepted_and_reaches_the_elevated_step_unchanged()
    {
        var packed = InSession(Given(Url + "/a;b=c", Thumbprint, Token), session =>
        {
            session.DoAction("CostInitialize");
            session.DoAction("FileCost");
            session.DoAction("CostFinalize");
            session.DoAction("CheckSettings");
            return new CustomActionData(session["ConfigureCollector"]);
        });

        Assert.Equal((Url + "/a;b=c", Thumbprint, Token), (packed["Url"], packed["Thumbprint"], packed["Token"]));
        Assert.Equal(("1", "0"), (packed["FileServer"], packed["Restart"]));
        Assert.EndsWith(@"\Lepide\Collector\", packed["Folder"]);
    }

    [Theory]
    [InlineData("http://console.lab.lepide.test", null, Token, "SERVER_URL must be")]
    [InlineData(Url, "AB", Token, "SERVER_THUMBPRINT must be")]
    [InlineData(Url, null, "not-a-token", "ENROLMENT_TOKEN is not")]
    [InlineData(Url, null, "", "ENROLMENT_TOKEN is not")]
    public void A_wrong_address_thumbprint_or_token_stops_the_installation_and_says_which(string url, string? thumbprint, string token, string reason)
    {
        var errors = new List<string>();
        ExternalUIHandler handler = (type, message, _, _, _) =>
        {
            errors.Add(message);
            return MessageResult.OK;
        };
        var previous = WixToolset.Dtf.WindowsInstaller.Installer.SetExternalUI(handler, InstallLogModes.Error);
        try
        {
            Assert.ThrowsAny<InstallerException>(() => InSession(Given(url, thumbprint ?? Thumbprint, token), session =>
            {
                session.DoAction("CheckSettings");
                return 0;
            }));
        }
        finally
        {
            WixToolset.Dtf.WindowsInstaller.Installer.SetExternalUI(previous, InstallLogModes.None);
        }

        Assert.Contains(errors, e => e.Contains(reason, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true, "20348", true)]
    [InlineData(true, "14393", true)]
    [InlineData(true, "9600", false)]
    [InlineData(false, "20348", false)]
    public void It_installs_only_with_its_settings_and_on_windows_server_2016_or_later(bool settings, string build, bool allowed)
    {
        var conditions = Rows("SELECT `Condition`, `Description` FROM `LaunchCondition`", 2).Select(r => r[0]).ToList();
        var given = settings ? Given(Url, Thumbprint, Token) : [];
        given["WINDOWSBUILD"] = build;

        Assert.Equal(allowed, InSession(given, session => conditions.TrueForAll(c => session.EvaluateCondition(c))));
    }

    [Fact]
    public void The_installer_is_signed()
    {
#pragma warning disable SYSLIB0057 // There is no other way to read an Authenticode signer.
        using var signer = X509Certificate.CreateFromSignedFile(Msi);
#pragma warning restore SYSLIB0057
        Assert.StartsWith("CN=Lepide", signer.Subject);
    }
}
