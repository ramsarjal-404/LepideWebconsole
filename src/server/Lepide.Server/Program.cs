using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Modules;
using Serilog;

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseWindowsService();
builder.Host.UseSerilog((context, configuration) => configuration.ReadFrom.Configuration(context.Configuration).WriteTo.Console());

IModule[] modules =
[
    new Lepide.Core.CoreModule(),
    new Lepide.Auditor.AuditorModule(),
    new Lepide.Trust.TrustModule(),
    new Lepide.Identify.IdentifyModule(),
    new Lepide.Protect.ProtectModule(),
    new Lepide.Detect.DetectModule(),
    new Lepide.Ai.AiModule(),
];

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddOpenApi("v1");
builder.Services.AddProblemDetails();
foreach (var module in modules)
{
    module.AddServices(builder.Services, builder.Configuration);
}

var app = builder.Build();

app.UseExceptionHandler();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapOpenApi("/openapi/{documentName}.json").AllowAnonymousAccess();

var api = app.MapGroup("/api/v1");
api.MapGet("/health", () => Results.Ok(new HealthResponse("ok")))
    .WithName("GetHealth")
    .AllowAnonymousAccess();

foreach (var module in modules)
{
    module.MapEndpoints(api);
}

// An unknown API address is a 404 problem (API §1.4); only other addresses fall back to the web application.
app.Map("/api", ApiProblem.NotFoundRoute).AllowAnonymousAccess();
app.Map("/api/{**rest}", ApiProblem.NotFoundRoute).AllowAnonymousAccess();
app.MapFallbackToFile("index.html").AllowAnonymousAccess();

app.Run();

public sealed record HealthResponse(string Status);

public partial class Program;
