using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>
/// A running server over a throwaway installation with two tenants on two hosts (GT-10 needs two): tenant A on <c>a.lab.lepide.test</c>,
/// tenant B on <c>b.lab.lepide.test</c>. Time is a <see cref="FakeTimeProvider"/> the tests can move.
/// </summary>
public class ServerFixture : IAsyncLifetime
{
    public const string HostA = "a.lab.lepide.test";
    public const string HostB = "b.lab.lepide.test";

    public TestInstallation Installation { get; private set; } = null!;

    public TenantInfo TenantA { get; private set; } = null!;

    public TenantInfo TenantB { get; private set; } = null!;

    /// <summary>Temporary password of tenant B's built-in administrator.</summary>
    public string AdminPasswordB { get; private set; } = null!;

    /// <summary>
    /// The server's clock, starting at the real time to the minute: the database's own clock (now(), used by the audit-event partition
    /// functions and retention) then agrees with the server's within the time a test advances it (D-M2-03).
    /// </summary>
    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, TimeSpan.Zero));

    public WebApplicationFactory<Program> Factory { get; private set; } = null!;

    public CapturedLogs Logs { get; } = new();

    /// <summary>False for an installation with one tenant only (the Application URL can be changed in the console only then).</summary>
    protected virtual bool WithSecondTenant => true;

    /// <summary>The background job loop is off unless a fixture turns it on: tests drive the engine one pass at a time.</summary>
    protected virtual bool RunJobLoop => false;

    /// <summary>Lets a fixture replace server services (for example which modules count as built).</summary>
    protected virtual void ConfigureServices(IServiceCollection services)
    {
    }

    public async Task InitializeAsync()
    {
        Installation = await TestInstallation.CreateAsync("Tenant A Ltd", "https://" + HostA);
        if (WithSecondTenant)
        {
            var b = await Installation.NewProvisioning().CreateTenantAsync("Tenant B Ltd", TestInstallation.AdminEmail, null, "https://" + HostB, CancellationToken.None);
            TenantB = b.Tenant;
            AdminPasswordB = b.AdminTemporaryPassword!;
        }
        TenantA = (await Installation.NewProvisioning().ListTenantsAsync(CancellationToken.None)).Single(t => t.Tenant.Id == Installation.Init.TenantId).Tenant;

        Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.UseSetting("Jobs:Run", RunJobLoop ? "true" : "false");
            builder.ConfigureLogging(logging => logging.AddProvider(Logs));
            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton(Installation.Config);
                services.AddSingleton(Installation.MasterKey);
                services.AddSingleton<TimeProvider>(Time);
                services.AddSingleton<Lepide.Infrastructure.Testing.IAdvanceableClock>(new FakeClock(Time));
                services.AddScoped<Lepide.Contracts.Platform.IJobHandler, TestJobs.Flaky>();
                services.AddScoped<Lepide.Contracts.Platform.IJobHandler, TestJobs.Counted>();
                services.AddScoped<Lepide.Contracts.Platform.IJobHandler, TestJobs.CancellableJob>();
                services.AddScoped<Lepide.Contracts.Platform.IEventHandler, TestJobs.AlwaysFails>();
                services.AddSingleton<Lepide.Tests.Integration.Collection.FakeEmailTransport>();
                services.AddSingleton<Lepide.Core.Notifications.IEmailTransport>(sp => sp.GetRequiredService<Lepide.Tests.Integration.Collection.FakeEmailTransport>());
                services.AddScoped<Lepide.Contracts.Platform.IEventHandler, TestJobs.Records>();
                ConfigureServices(services);
            });
        });
    }

    /// <summary>A client whose requests carry <paramref name="host"/>.</summary>
    public HttpClient ClientFor(string host)
    {
        var client = Factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://" + host), HandleCookies = true, AllowAutoRedirect = false });
        return client;
    }

    public async Task DisposeAsync()
    {
        await Factory.DisposeAsync();
        await Installation.DisposeAsync();
    }
}

/// <summary>A server over an installation with tenant A only.</summary>
public sealed class SingleTenantServerFixture : ServerFixture
{
    protected override bool WithSecondTenant => false;
}

/// <summary>A server whose background job loop runs, as in production.</summary>
public sealed class JobLoopServerFixture : ServerFixture
{
    protected override bool RunJobLoop => true;
}
