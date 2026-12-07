using Lepide.Collector;
using Lepide.Collector.Settings;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "Lepide Collector");
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(new CollectorSettingsStore(
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Lepide", "Collector", "collector.json"), new DpapiProtector()));
builder.Services.AddHostedService<CollectorWorker>();
builder.Build().Run();
