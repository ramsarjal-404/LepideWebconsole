using System.Security.AccessControl;
using System.Security.Principal;
using Lepide.Collector.Settings;
using Lepide.Collector.Setup;
using Lepide.Collector.Transport;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector;

/// <summary>core-collection.md §9.1 and §9.2: what the installer has the collector do to the machine. The machine itself is a fake.</summary>
public sealed class CollectorSetupTests : IDisposable
{
    private const string Token = "lpe_abc123_0123456789012345678901234567890123456789012";
    private const string Settings = "url=https://console.lab.lepide.test\nthumbprint=AABB\ntoken=" + Token + "\nfileServer=0";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "setup-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _machine = new();
    private readonly StringWriter _output = new();

    public void Dispose()
    {
        _output.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, true);
        }
    }

    private int Run(string verb, string input) => CollectorSetup.Run(verb, new StringReader(input), _output, _machine, _dir, new Reverse());

    private CollectorSettingsStore Store() => new(Path.Combine(_dir, "collector.json"), new Reverse());

    [Fact]
    public void Configure_protects_the_folder_first_and_writes_the_settings_with_the_token_protected()
    {
        Assert.Equal(0, Run("configure", Settings));

        Assert.Equal(["protect"], _machine.Calls);
        var settings = Store().Load()!;
        Assert.Equal("https://console.lab.lepide.test", settings.ServerUrl);
        Assert.Equal("AABB", settings.ServerThumbprint);
        Assert.Equal(Token, settings.EnrolmentToken);
        Assert.DoesNotContain(Token, File.ReadAllText(Path.Combine(_dir, "collector.json")));
    }

    [Fact]
    public void Only_a_file_server_gets_the_file_server_rights_and_uninstalling_takes_them_away()
    {
        Assert.Equal(0, Run("configure", Settings.Replace("fileServer=0", "fileServer=1")));
        Assert.Equal(0, Run("unconfigure", ""));

        Assert.Equal(["protect", "grant", "revoke"], _machine.Calls);
    }

    [Fact]
    public void Running_the_installer_again_keeps_the_certificate_ignores_the_token_and_takes_the_new_server_certificate()
    {
        Directory.CreateDirectory(_dir);
        var id = Guid.NewGuid();
        Store().Save(new CollectorSettings { ServerUrl = "https://old.lab.lepide.test", ServerThumbprint = "0000", CollectorId = id, CertificatePem = "cert", PrivateKeyPem = "key" });

        Assert.Equal(0, Run("configure", Settings));

        var settings = Store().Load()!;
        Assert.Equal((id, "cert", "key"), (settings.CollectorId!.Value, settings.CertificatePem, settings.PrivateKeyPem));
        Assert.Equal(("https://console.lab.lepide.test", "AABB"), (settings.ServerUrl, settings.ServerThumbprint));
        Assert.Null(settings.EnrolmentToken);
    }

    [Fact]
    public void An_upgrade_without_settings_leaves_collector_json_alone()
    {
        Assert.Equal(0, Run("configure", Settings));
        var before = File.ReadAllBytes(Path.Combine(_dir, "collector.json"));

        Assert.Equal(0, Run("configure", "url=\nthumbprint=\ntoken=\nfileServer=0"));

        Assert.Equal(before, File.ReadAllBytes(Path.Combine(_dir, "collector.json")));
    }

    [Fact]
    public void A_refused_step_ends_with_an_exit_code_and_a_reason_and_writes_nothing()
    {
        _machine.Refuse = true;

        Assert.Equal(1, Run("configure", Settings));

        Assert.Contains("not created by an administrator", _output.ToString());
        Assert.False(File.Exists(Path.Combine(_dir, "collector.json")));
        Assert.DoesNotContain(Token, _output.ToString());
    }

    [Fact]
    public void The_service_sid_is_the_one_windows_makes_from_the_name()
    {
        // The published SID of NT SERVICE\TrustedInstaller.
        Assert.Equal("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", CollectorSetup.ServiceSid("TrustedInstaller").Value);
    }

    [Fact]
    public void The_data_folder_is_open_to_the_service_and_administrators_only()
    {
        var service = CollectorSetup.ServiceSid(CollectorSetup.ServiceName);

        var security = CollectorSetup.DataFolderSecurity(service);

        Assert.True(security.AreAccessRulesProtected);
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Equal(new[] { "S-1-5-32-544", service.Value }.Order(), rules.Select(r => r.IdentityReference.Value).Order());
        Assert.All(rules, r => Assert.Equal((FileSystemRights.FullControl, AccessControlType.Allow), (r.FileSystemRights, r.AccessControlType)));
    }

    [Fact]
    public async Task Enrolment_is_tried_again_every_minute_until_the_server_answers()
    {
        var time = new FakeTimeProvider();
        var tries = 0;
        var unreachable = 0;
        var enrolled = new CollectorSettings { ServerUrl = "https://console.lab.lepide.test" };

        var running = EnrolmentClient.RetryAsync(
            _ => ++tries switch { 1 => throw new HttpRequestException("down"), 2 => throw new TaskCanceledException("timed out"), _ => Task.FromResult(enrolled) },
            _ => unreachable++, time, CancellationToken.None);
        Assert.False(running.IsCompleted);
        time.Advance(EnrolmentClient.RetryDelay);
        time.Advance(EnrolmentClient.RetryDelay);

        Assert.Same(enrolled, await running.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal((3, 2), (tries, unreachable));
    }

    [Fact]
    public async Task A_refused_token_is_not_tried_again()
    {
        await Assert.ThrowsAsync<EnrolmentRefusedException>(() => EnrolmentClient.RetryAsync(
            _ => throw new EnrolmentRefusedException("no"), _ => Assert.Fail("not unreachable"), new FakeTimeProvider(), CancellationToken.None));
    }

    private sealed class Reverse : ISecretProtector
    {
        public string Protect(string plain) => new(plain.Reverse().ToArray());

        public string Unprotect(string protectedText) => Protect(protectedText);
    }

    private sealed class FakeMachine : IMachineSetup
    {
        public List<string> Calls { get; } = [];

        public bool Refuse { get; set; }

        public void ProtectDataFolder(string folder, SecurityIdentifier service)
        {
            if (Refuse)
            {
                throw new SetupException("The folder was not created by an administrator.");
            }

            Calls.Add("protect");
            Directory.CreateDirectory(folder);
        }

        public void GrantFileServerRights(SecurityIdentifier service) => Calls.Add("grant");

        public void RevokeFileServerRights(SecurityIdentifier service) => Calls.Add("revoke");
    }
}
