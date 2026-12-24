using Lepide.Collector;
using Lepide.Collector.Settings;
using Lepide.Collector.Setup;
using Lepide.Collector.Update;
using Microsoft.Extensions.Logging.EventLog;

// The installer runs the collector's own setup steps, and checks what it installed, with the same program.
switch (args)
{
    case ["--version"]:
        Console.WriteLine(CollectorWorker.Version);
        return 0;
    case ["setup", var verb]:
        return CollectorSetup.Run(verb, Console.In, Console.Out, new WindowsMachineSetup(), CollectorSetup.DataFolder, new DpapiProtector());
    case ["apply-update", var staged]:
        return new Updater(UpdateFiles.OfThisMachine(), PackageTrust.OfThisBuild(), CollectorWorker.Version, new WindowsUpdateMachine()).Apply(staged).Error is null ? 0 : 1;
}

var updating = args is ["updater"];
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = updating ? Updater.ServiceName : CollectorSetup.ServiceName);
// The installer registers this source in the Windows Application log.
builder.Services.Configure<EventLogSettings>(options => options.SourceName = "Lepide Collector");
if (updating)
{
    builder.Services.AddSingleton(new Updater(UpdateFiles.OfThisMachine(), PackageTrust.OfThisBuild(), CollectorWorker.Version, new WindowsUpdateMachine()));
    builder.Services.AddHostedService<UpdaterService>();
    builder.Build().Run();
    return 0;
}

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(new CollectorSettingsStore(
    Path.Combine(CollectorSetup.DataFolder, "collector.json"), new DpapiProtector()));
builder.Services.AddHostedService<CollectorWorker>();
builder.Build().Run();
return 0;
