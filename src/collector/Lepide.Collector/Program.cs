using Lepide.Collector;
using Lepide.Collector.Settings;
using Lepide.Collector.Setup;
using Microsoft.Extensions.Logging.EventLog;

// The installer runs the collector's own setup steps, and checks what it installed, with the same program.
switch (args)
{
    case ["--version"]:
        Console.WriteLine(CollectorWorker.Version);
        return 0;
    case ["setup", var verb]:
        return CollectorSetup.Run(verb, Console.In, Console.Out, new WindowsMachineSetup(), CollectorSetup.DataFolder, new DpapiProtector());
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = CollectorSetup.ServiceName);
// The installer registers this source in the Windows Application log.
builder.Services.Configure<EventLogSettings>(options => options.SourceName = "Lepide Collector");
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(new CollectorSettingsStore(
    Path.Combine(CollectorSetup.DataFolder, "collector.json"), new DpapiProtector()));
builder.Services.AddHostedService<CollectorWorker>();
builder.Build().Run();
return 0;
