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
builder.Services.AddOpenApi("v1");
builder.Services.AddProblemDetails();
foreach (var module in modules)
{
    builder.Services.AddSingleton(module);
    module.AddServices(builder.Services, builder.Configuration);
}

var app = builder.Build();

app.UseExceptionHandler();
app.UseMiddleware<TenantResolutionMiddleware>();
app.UseMiddleware<Lepide.Infrastructure.Security.RequestAuthenticationMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapOpenApi("/openapi/{documentName}.json").AllowAnonymousAccess();

var api = app.MapGroup("/api/v1").WithAccessRules();
api.MapGet("/health", () => Results.Ok(new HealthResponse("ok", PlatformServices.InstanceId, ProductVersion.Current)))
    .WithName("GetHealth")
    .AllowAnonymousAccess();

foreach (var module in modules)
{
    module.MapEndpoints(api);
}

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
