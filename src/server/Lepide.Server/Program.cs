using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Lepide.Infrastructure.Modules;
using Serilog;

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseWindowsService();
builder.Host.UseSerilog((context, configuration) => configuration.ReadFrom.Configuration(context.Configuration).WriteTo.Console(), writeToProviders: true);

IModule[] modules = Lepide.Server.PlatformModules.Create();

#if LEPIDE_DEVELOPMENT_LICENCE
// The Testing build's clock can be moved forward by POST /api/v1/testing/advance-time (core.md §9.14).
if (builder.Environment.IsEnvironment("Testing"))
{
    var clock = new Lepide.Infrastructure.Testing.TestingTimeProvider();
    builder.Services.AddSingleton<TimeProvider>(clock);
    builder.Services.AddSingleton<Lepide.Infrastructure.Testing.IAdvanceableClock>(clock);
}
#endif

builder.Services.AddLepidePlatform();
// Numbers are numbers: the web defaults also accept them written as strings, which the API does not (and the OpenAPI document then says
// every integer may be a string).
builder.Services.ConfigureHttpJsonOptions(options => options.SerializerOptions.NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.Strict);
builder.Services.AddOpenApi("v1");
builder.Services.AddProblemDetails();
foreach (var module in modules)
{
    builder.Services.AddSingleton(module);
    module.AddServices(builder.Services, builder.Configuration);
}

// Stack §3: the server listens on HTTPS only, on the configured port, with the installation's certificate (self-signed until replaced).
// The in-memory test host never starts Kestrel, so this runs only for a real server.
builder.WebHost.ConfigureKestrel(options =>
{
    var services = options.ApplicationServices;
    var configuration = services.GetRequiredService<Lepide.Infrastructure.Configuration.ServerConfiguration>();
    var certificate = services.GetRequiredService<ServerIdentity>().Certificate;
    // Collectors present a client certificate on the same address (BD-38): asked for only when /collector/v1 code requests it, so a
    // browser is never prompted. Any certificate is let through TLS; CollectorAuthenticationMiddleware decides whether it is known.
    options.ListenAnyIP(configuration.HttpsPort, listen => listen.UseHttps(https =>
    {
        https.ServerCertificate = certificate;
        https.ClientCertificateMode = Microsoft.AspNetCore.Server.Kestrel.Https.ClientCertificateMode.DelayCertificate;
        https.ClientCertificateValidation = (_, _, _) => true;
    }));
});

var app = builder.Build();

app.UseExceptionHandler();
app.UseMiddleware<TenantResolutionMiddleware>();
app.UseMiddleware<Lepide.Infrastructure.Collection.CollectorAuthenticationMiddleware>();
app.UseMiddleware<Lepide.Infrastructure.Security.RequestAuthenticationMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

// The API description is for building and testing the product; an installed server does not publish it (M0-R13, D-M1-28).
if (app.Environment.IsDevelopment() || app.Environment.IsEnvironment("Testing"))
{
    app.MapOpenApi("/openapi/{documentName}.json").AllowAnonymousAccess();
}

var api = app.MapGroup("/api/v1").WithAccessRules();
api.MapGet("/health", () => Results.Ok(new HealthResponse("ok", PlatformServices.InstanceId, ProductVersion.Current)))
    .WithName("GetHealth")
    .AllowAnonymousAccess();

foreach (var module in modules)
{
    // A product module's endpoints are refused while the tenant's licence does not include it (core.md §9.5).
    module.MapEndpoints(module.Name == Lepide.Contracts.ModuleNames.Core ? api : api.MapGroup("").WithMetadata(new ModuleEndpointAttribute(module.Name)));
}

// The collector protocol (API §4): not part of the public API description; the client certificate decides the tenant.
var collector = app.MapGroup("/collector/v1").AddEndpointFilter<Lepide.Infrastructure.Collection.CollectorAccessFilter>().ExcludeFromDescription();
foreach (var module in modules)
{
    module.MapCollectorEndpoints(collector);
}

app.Map("/collector", ApiProblem.NotFoundRoute).AllowAnonymousAccess();

if (app.Services.GetRequiredService<TestingSwitches>().Enabled)
{
    Lepide.Infrastructure.Testing.TestingHooks.Map(api);
}

// An unknown API address is a 404 problem (API §1.4); only other addresses fall back to the web application.
app.Map("/api", ApiProblem.NotFoundRoute).AllowAnonymousAccess();
app.Map("/api/{**rest}", ApiProblem.NotFoundRoute).AllowAnonymousAccess();
app.MapFallbackToFile("index.html").AllowAnonymousAccess();

app.Run();

public sealed record HealthResponse(string Status, Guid InstanceId, string Version);

public partial class Program;
