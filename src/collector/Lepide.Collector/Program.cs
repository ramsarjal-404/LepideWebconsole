using Lepide.Collector;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "Lepide Collector");
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHostedService<CollectorWorker>();
builder.Build().Run();
