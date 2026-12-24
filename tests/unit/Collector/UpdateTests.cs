using System.ComponentModel;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.Setup;
using Lepide.Collector.Transport;
using Lepide.Collector.Update;
using Lepide.Packaging;

namespace Lepide.Tests.Unit.Collector;

/// <summary>TC-COLL-23, the collector's half (core-collection.md §9.5): what it accepts, what the updater does, and what it reports. Nothing is installed.</summary>
public sealed class UpdateTests : IDisposable
{
    private const string Installed = "1.0.0";
    private const string Newer = "1.1.0";
    private static readonly (byte[] Private, byte[] Public) Key = PackageManifest.NewKey();
    private static readonly byte[] Package = Encoding.UTF8.GetBytes("a fake installer");

    private readonly string _dir = Directory.CreateTempSubdirectory("lepide-update-").FullName;
    private readonly UpdateFiles _files;
    private readonly UpdateTracker _tracker;
    private readonly FakeMachine _machine = new();
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = new();
    private readonly List<JsonObject?> _reported = [];
    private int _started;

    public UpdateTests()
    {
        _files = new UpdateFiles(Path.Combine(_dir, "data"), Path.Combine(_dir, "updater"));
        _tracker = new UpdateTracker(_files, Installed);
        _machine.Result = _files.Result;
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private static PackageManifest Signed(string version = Newer, byte[]? key = null) =>
        PackageManifest.Sign(version, PackageManifest.HashOf(new MemoryStream(Package)), Package.Length, version, key ?? Key.Private);

    private static PackageTrust Trust => new(Key.Public, null);

    private static CommandEnvelope Command(PackageManifest manifest) => new(Guid.NewGuid(), "update", Guid.NewGuid(), null, Guid.NewGuid(), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(15),
        new JsonObject { ["version"] = manifest.Version, ["sha256"] = manifest.Sha256, ["sizeBytes"] = manifest.SizeBytes }, "k", "s");

    private UpdateHandler Handler(PackageManifest manifest, byte[]? sent = null, HttpStatusCode answer = HttpStatusCode.OK, PackageTrust? trust = null, Exception? startFails = null)
    {
        var http = new HttpClient(new PackageServer(answer, sent ?? Package, manifest.Signature)) { BaseAddress = new Uri("https://server.example.test/collector/v1/") };
        return new UpdateHandler(new HttpCollectorServer(http, () => throw new InvalidOperationException()), _files, _tracker, trust ?? Trust, Installed, _ =>
        {
            _reported.Add(_tracker.Current());
            return Task.CompletedTask;
        }, () =>
        {
            _started++;
            if (startFails is not null)
            {
                throw startFails;
            }
        }, _time);
    }

    private async Task RefusedAsync(string reason, UpdateHandler handler, PackageManifest manifest)
    {
        var refused = await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(Command(manifest), CancellationToken.None));
        Assert.Equal(reason, refused.Message);
        Assert.False(File.Exists(_files.Package));
        Assert.Null(_tracker.Current());
    }

    private Updater NewUpdater(string version = Installed) => new(_files, Trust, version, _machine);

    /// <summary>What the collector's handler leaves for the updater.</summary>
    private Guid Request(PackageManifest manifest, byte[]? package = null)
    {
        var request = new UpdateRequest(Guid.NewGuid(), manifest);
        Directory.CreateDirectory(_files.Folder);
        File.WriteAllBytes(_files.Package, package ?? Package);
        _tracker.Begin(request);
        return request.Id;
    }

    private string Program()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "program", "sub")).Parent!.FullName;
        File.WriteAllText(Path.Combine(folder, Updater.ProgramName), "program");
        File.WriteAllText(Path.Combine(folder, "sub", "resource.dll"), "resource");
        return folder;
    }

    [Fact]
    public async Task A_good_package_is_kept_the_server_is_told_and_the_updater_is_started()
    {
        var manifest = Signed();

        var result = await Handler(manifest).RunAsync(Command(manifest), CancellationToken.None);

        Assert.Equal("installing", result!["status"]!.GetValue<string>());
        Assert.Equal(Package, File.ReadAllBytes(_files.Package));
        Assert.Equal("installing", Assert.Single(_reported)!["status"]!.GetValue<string>());
        Assert.Equal(1, _started);
    }

    [Fact]
    public async Task TC_COLL_23_a_package_that_is_not_the_one_named_or_not_signed_with_the_release_key_is_rejected_and_deleted()
    {
        var manifest = Signed();
        var changed = (byte[])Package.Clone();
        changed[3] ^= 1;
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(manifest, changed), manifest);
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(manifest, Package[..^1]), manifest);

        var another = Signed(key: PackageManifest.NewKey().Private);
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(another), another);
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(manifest with { Signature = "" }), manifest);

        // A genuine old installer named as a newer version, and one that is not newer.
        var renamed = Signed("0.9.0") with { Version = Newer };
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(renamed), renamed);
        var same = Signed(Installed);
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(same), same);

        // A build without a release key accepts nothing; a release also wants the publisher's signature on the file.
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(manifest, trust: new PackageTrust(null, null)), manifest);
        await RefusedAsync(UpdateErrors.PackageRejected, Handler(manifest, trust: new PackageTrust(Key.Public, "CN=Example Ltd")), manifest);
        Assert.Equal(0, _started);
    }

    [Fact]
    public async Task A_package_that_cannot_be_downloaded_or_is_larger_than_named_ends_the_download()
    {
        var manifest = Signed();
        await RefusedAsync(UpdateErrors.DownloadFailed, Handler(manifest, answer: HttpStatusCode.NotFound), manifest);
        await RefusedAsync(UpdateErrors.DownloadFailed, Handler(manifest, answer: HttpStatusCode.InternalServerError), manifest);
        await RefusedAsync(UpdateErrors.DownloadFailed, Handler(manifest, [.. Package, 1, 2, 3]), manifest);
    }

    [Fact]
    public async Task A_download_that_stalls_is_given_up_so_that_later_commands_are_run()
    {
        var manifest = Signed();
        var stalled = new StalledDownload();
        var handler = new UpdateHandler(stalled, _files, _tracker, Trust, Installed, _ => Task.CompletedTask, () => _started++, _time);
        var running = handler.RunAsync(Command(manifest), CancellationToken.None);
        await stalled.Started.Task;

        _time.Advance(UpdateHandler.DownloadLimit);

        var refused = await Assert.ThrowsAsync<CommandFailedException>(() => running.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(UpdateErrors.DownloadFailed, refused.Message);
        Assert.Equal(0, _started);
    }

    [Fact]
    public async Task An_updater_that_cannot_be_started_is_a_failure_and_nothing_stays_behind()
    {
        var manifest = Signed();
        await RefusedAsync(UpdateErrors.UpdaterFailed, Handler(manifest, startFails: new InvalidOperationException("no service", new Win32Exception(5))), manifest);
    }

    [Fact]
    public void The_updater_checks_and_installs_its_own_copy_from_a_copy_of_the_program()
    {
        Request(Signed());

        NewUpdater().Stage(Program());

        var (program, staged) = Assert.Single(_machine.Launched);
        Assert.StartsWith(_files.UpdaterFolder, program);
        Assert.Equal("program", File.ReadAllText(program));
        Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(program)!, "sub", "resource.dll")));

        // Changed by the collector's account after the check: not what is installed.
        File.WriteAllText(_files.Package, "something else");
        var result = NewUpdater().Apply(staged);

        Assert.Null(result.Error);
        Assert.Equal(["wait", "stop", "install", "start"], _machine.Steps);
        Assert.Equal(Package, _machine.InstalledPackage);
    }

    [Fact]
    public void The_updater_refuses_what_the_collector_should_not_have_asked_for()
    {
        foreach (var (manifest, package) in new (PackageManifest, byte[])[]
        {
            (Signed(key: PackageManifest.NewKey().Private), Package),
            (Signed(Installed), Package),
            (Signed(), Encoding.UTF8.GetBytes("another installer")),
            (Signed(), Encoding.UTF8.GetBytes("a fake instalLer")),
        })
        {
            var id = Request(manifest, package);
            Assert.Throws<UpdateRejectedException>(() => NewUpdater().Stage(Program()));
            Assert.Equal(new UpdateResult(id, UpdateErrors.PackageRejected), UpdateFiles.Read<UpdateResult>(_files.Result));
            Assert.Empty(Directory.GetFiles(_files.UpdaterFolder, "*.msi", SearchOption.AllDirectories));
        }

        Assert.Empty(_machine.Launched);
        Assert.Equal("failed", _tracker.Current()!["status"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(0, null)]
    [InlineData(3010, null)]
    [InlineData(1641, null)]
    [InlineData(1603, "update.installer_failed:1603")]
    public void TC_COLL_23_the_collector_runs_again_and_the_installer_s_exit_code_is_kept(int exit, string? error)
    {
        var id = Request(Signed());
        NewUpdater().Stage(Program());
        _machine.ExitCode = exit;

        NewUpdater().Apply(_machine.Launched[0].Staged);

        Assert.Equal("start", _machine.Steps[^1]);
        Assert.True(_machine.ResultWasThereAtStart);
        Assert.Equal(new UpdateResult(id, error), UpdateFiles.Read<UpdateResult>(_files.Result));
    }

    [Fact]
    public void The_collector_is_started_again_when_the_update_breaks_down()
    {
        Request(Signed());
        NewUpdater().Stage(Program());
        _machine.StopFails = true;

        Assert.Throws<InvalidOperationException>(() => NewUpdater().Apply(_machine.Launched[0].Staged));

        Assert.Equal(["wait", "stop", "start"], _machine.Steps);
        Assert.Equal(UpdateErrors.UpdaterFailed, UpdateFiles.Read<UpdateResult>(_files.Result)!.Error);
    }

    [Fact]
    public void A_failure_is_told_once_and_never_against_a_later_request()
    {
        var first = Request(Signed());
        UpdateFiles.Write(_files.Result, new UpdateResult(first, "update.installer_failed:1603"));
        var said = _tracker.Current();
        Assert.Equal(("failed", "update.installer_failed:1603"), (said!["status"]!.GetValue<string>(), said["error"]!.GetValue<string>()));

        // Not told yet: said again. Told: over.
        Assert.Equal("failed", _tracker.Current()!["status"]!.GetValue<string>());
        _tracker.Delivered(said);
        Assert.Null(_tracker.Current());

        Request(Signed());
        Assert.Equal("installing", _tracker.Current()!["status"]!.GetValue<string>());
    }

    [Fact]
    public void The_new_version_reports_no_update_and_clears_the_files()
    {
        Request(Signed());
        Assert.Null(new UpdateTracker(_files, Newer).Current());
        Assert.False(File.Exists(_files.Request) || File.Exists(_files.Package));
    }

    [Theory]
    [InlineData("1.4.0", "1.4.2", true)]
    [InlineData("1.3.9", "1.4.0", true)]
    [InlineData("1.2.0", "1.4.0", false)]
    [InlineData("0.9.0", "1.0.0", false)]
    [InlineData("1.5.0", "1.4.0", true)]
    public void A_server_accepts_its_own_and_the_previous_minor_version(string collector, string server, bool accepted) =>
        Assert.Equal(accepted, ProductVersions.IsAccepted(collector, server));

    [Fact]
    public void The_updater_service_may_be_started_by_the_collector_s_own_account()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(folder.FullName, "Lepide.slnx")))
        {
            folder = folder.Parent!;
        }

        var package = File.ReadAllText(Path.Combine(folder.FullName, "installer", "Lepide.Collector.Installer", "Package.wxs"));
        Assert.Contains($"(A;;LCRP;;;{CollectorSetup.ServiceSid(CollectorSetup.ServiceName).Value})", package);
        Assert.Contains($"Name=\"{Updater.ServiceName}\"", package);
    }

    private sealed class StalledDownload : IPackageDownload
    {
        public TaskCompletionSource Started { get; } = new();

        public async Task<string?> DownloadPackageAsync(string version, string path, long sizeBytes, CancellationToken ct)
        {
            Started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return null;
        }
    }

    private sealed class PackageServer(HttpStatusCode answer, byte[] package, string signature) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(answer) { Content = new ByteArrayContent(package) };
            response.Headers.TryAddWithoutValidation("X-Lepide-Package-Signature", signature);
            return Task.FromResult(response);
        }
    }

    private sealed class FakeMachine : IUpdateMachine
    {
        public List<(string Program, string Staged)> Launched { get; } = [];

        public List<string> Steps { get; } = [];

        public byte[]? InstalledPackage { get; private set; }

        public string Result { get; set; } = "";

        public bool ResultWasThereAtStart { get; private set; }

        public int ExitCode { get; set; }

        public bool StopFails { get; set; }

        public void Launch(string program, string stagedFolder) => Launched.Add((program, stagedFolder));

        public void WaitForUpdaterService() => Steps.Add("wait");

        public void StopCollector()
        {
            Steps.Add("stop");
            if (StopFails)
            {
                throw new InvalidOperationException("It does not stop.");
            }
        }

        public void StartCollector()
        {
            Steps.Add("start");
            ResultWasThereAtStart = File.Exists(Result);
        }

        public int Install(string package, string log)
        {
            Steps.Add("install");
            InstalledPackage = File.ReadAllBytes(package);
            return ExitCode;
        }
    }
}
