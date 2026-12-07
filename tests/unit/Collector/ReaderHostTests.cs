using System.Text.Json.Nodes;
using Lepide.Collector.Readers;

namespace Lepide.Tests.Unit.Collector;

public sealed class ReaderHostTests
{
    private static readonly Guid A = Guid.CreateVersion7();
    private static readonly Guid B = Guid.CreateVersion7();

    private static JsonObject Source(Guid id, string state = "started", string version = "v1", bool credential = true, string kind = "active_directory", bool failedLogons = true) => new()
    {
        ["dataSourceId"] = id.ToString(), ["kind"] = kind, ["state"] = state, ["credentialVersion"] = version,
        ["connection"] = new JsonObject { ["domainName"] = "corp.example.com", ["account"] = "svc@corp.example.com", ["domainSid"] = "S-1-5-21-1-2-3" },
        ["credential"] = credential ? new JsonObject { ["alg"] = "x" } : null,
        ["options"] = new JsonObject
        {
            ["auditOptions"] = new JsonObject { ["directoryChanges"] = true, ["groupPolicyChanges"] = false, ["failedLogons"] = failedLogons, ["logonsAndLogoffs"] = true },
            ["controllers"] = new JsonArray(new JsonObject { ["name"] = "dc1", ["address"] = "198.51.100.10", ["preferred"] = true },
                new JsonObject { ["name"] = "dc2", ["address"] = "198.51.100.11", ["preferred"] = false }),
        },
    };

    private static JsonObject Config(params JsonObject[] sources) => new() { ["sources"] = new JsonArray(sources.Select(s => (JsonNode)s).ToArray()) };

    private sealed class Harness
    {
        public List<SourceSettings> Started { get; } = [];

        public List<Guid> Cancelled { get; } = [];

        public ReaderHost Host { get; }

        public Harness() => Host = new ReaderHost(async (settings, ct) =>
        {
            lock (Started)
            {
                Started.Add(settings);
            }

            try
            {
                await Task.Delay(Timeout.Infinite, ct);
            }
            catch (OperationCanceledException)
            {
                lock (Cancelled)
                {
                    Cancelled.Add(settings.Id);
                }
            }
        }, _ => "secret");

        public async Task Until(Func<bool> condition)
        {
            for (var i = 0; i < 200 && !condition(); i++)
            {
                await Task.Delay(10);
            }

            Assert.True(condition());
        }
    }

    [Fact]
    public void The_settings_come_from_the_configuration_and_the_password_is_opened_with_the_collectors_key()
    {
        var settings = SourceSettings.From(Source(A), _ => "pa55")!;

        Assert.Equal(("corp.example.com", "svc@corp.example.com", "pa55", "S-1-5-21-1-2-3"), (settings.DomainName, settings.Account, settings.Password, settings.DomainSid));
        Assert.Equal("198.51.100.10", settings.Preferred!.Address);
        Assert.Equal("DC=corp,DC=example,DC=com", settings.BaseDn);
        Assert.Equal(new Lepide.Collector.ActiveDirectory.EventMappingOptions(true, false, true, true, false), settings.Options);
    }

    [Theory]
    [InlineData("stopped", true, "active_directory")]
    [InlineData("started", false, "active_directory")]
    [InlineData("started", true, "file_server")]
    public void A_source_that_is_stopped_has_no_credential_or_is_not_Active_Directory_is_not_run(string state, bool credential, string kind) =>
        Assert.Null(SourceSettings.From(Source(A, state, credential: credential, kind: kind), _ => "x"));

    [Fact]
    public void A_credential_that_cannot_be_opened_means_the_source_is_not_run() =>
        Assert.Null(SourceSettings.From(Source(A), _ => throw new System.Security.Cryptography.CryptographicException()));

    [Fact]
    public async Task Each_started_source_gets_one_run_and_applying_the_same_configuration_again_changes_nothing()
    {
        var h = new Harness();
        h.Host.Apply(Config(Source(A), Source(B, "stopped")));
        h.Host.Apply(Config(Source(A), Source(B, "stopped")));
        await h.Until(() => h.Started.Count == 1);

        Assert.Equal([A], h.Host.Running);
        await h.Host.StopAllAsync();
    }

    [Fact]
    public async Task A_source_that_leaves_the_configuration_is_stopped_and_the_others_keep_running()
    {
        var h = new Harness();
        h.Host.Apply(Config(Source(A), Source(B)));
        await h.Until(() => h.Started.Count == 2);

        h.Host.Apply(Config(Source(B)));

        await h.Until(() => h.Cancelled.Contains(A));
        Assert.Equal([B], h.Host.Running);
        await h.Host.StopAllAsync();
    }

    [Theory]
    [InlineData("v2", true)]
    [InlineData("v1", false)]
    public async Task A_new_secret_or_a_new_audit_option_restarts_the_source(string version, bool failedLogons)
    {
        var h = new Harness();
        h.Host.Apply(Config(Source(A)));
        await h.Until(() => h.Started.Count == 1);

        h.Host.Apply(Config(Source(A, version: version, failedLogons: failedLogons)));

        await h.Until(() => h.Started.Count == 2);
        await h.Until(() => h.Cancelled.Contains(A));
        await h.Host.StopAllAsync();
    }

    [Fact]
    public async Task Stopping_the_host_stops_every_run()
    {
        var h = new Harness();
        h.Host.Apply(Config(Source(A), Source(B)));
        await h.Until(() => h.Started.Count == 2);

        await h.Host.StopAllAsync();

        Assert.Equal(2, h.Cancelled.Count);
        Assert.Empty(h.Host.Running);
    }
}
