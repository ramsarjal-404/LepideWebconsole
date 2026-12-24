using System.Diagnostics;
using System.ServiceProcess;
using Lepide.Collector.Setup;

namespace Lepide.Collector.Update;

/// <summary>What the updater does to the machine: behind an interface so the tests change nothing.</summary>
public interface IUpdateMachine
{
    /// <summary>Starts the copied program on the staged folder; it goes on when this process ends.</summary>
    void Launch(string program, string stagedFolder);

    void WaitForUpdaterService();

    void StopCollector();

    void StartCollector();

    /// <summary>Runs Windows Installer on the package and returns its exit code.</summary>
    int Install(string package, string log);
}

/// <summary>The package was refused, or is not there.</summary>
public sealed class UpdateRejectedException() : Exception("The update package was refused.");

/// <summary>
/// The half of the update that has the rights to install (core-collection.md §9.5 step 4). The service <c>LepideCollectorUpdater</c> runs as Local
/// System and only when the collector starts it. It copies the package and the collector's program into a folder only administrators can write,
/// checks the copy itself, and starts the copied program, because the installer replaces the installed one.
/// </summary>
public sealed class Updater(UpdateFiles files, PackageTrust trust, string installedVersion, IUpdateMachine machine)
{
    public const string ServiceName = "LepideCollectorUpdater";
    public const string ProgramName = "Lepide.Collector.exe";
    private const string StagedPackage = "LepideCollector.msi";
    private const string StagedRequest = "request.json";

    /// <summary>In the updater service. Every failure ends as a result the collector can report.</summary>
    public void Stage(string programFolder)
    {
        var request = UpdateFiles.Read<UpdateRequest>(files.Request);
        try
        {
            // Before anything is copied: otherwise the collector's account could have a file it may not read copied to where it may.
            if (request?.Manifest is not { Version: not null, Sha256: not null, Signature: not null } manifest || !trust.AcceptsStatement(manifest, installedVersion))
            {
                throw new UpdateRejectedException();
            }

            Directory.CreateDirectory(files.UpdaterFolder);
            foreach (var old in Directory.GetDirectories(files.UpdaterFolder, "run-*"))
            {
                Directory.Delete(old, true);
            }

            var run = Directory.CreateDirectory(Path.Combine(files.UpdaterFolder, $"run-{Guid.NewGuid():N}")).FullName;
            var package = Path.Combine(run, StagedPackage);
            CopyPackage(files.Package, package, manifest.SizeBytes);
            // The copy is what is checked and what is installed: the collector's account cannot change it any more.
            if (!trust.Accepts(manifest, package, installedVersion))
            {
                File.Delete(package);
                throw new UpdateRejectedException();
            }

            UpdateFiles.Write(Path.Combine(run, StagedRequest), request);
            var program = Path.Combine(run, "program");
            CopyFolder(programFolder, program);
            machine.Launch(Path.Combine(program, ProgramName), run);
        }
        catch (Exception e)
        {
            if (request is not null)
            {
                UpdateFiles.Write(files.Result, new UpdateResult(request.Id, e is UpdateRejectedException ? UpdateErrors.PackageRejected : UpdateErrors.UpdaterFailed));
            }

            throw;
        }
    }

    /// <summary>In the copied program, with nothing of the installed one in use. The collector runs again afterwards, whatever happened.</summary>
    public UpdateResult Apply(string stagedFolder)
    {
        var request = UpdateFiles.Read<UpdateRequest>(Path.Combine(stagedFolder, StagedRequest)) ?? throw new UpdateRejectedException();
        var error = (string?)UpdateErrors.UpdaterFailed;
        try
        {
            machine.WaitForUpdaterService();
            machine.StopCollector();
            var exit = machine.Install(Path.Combine(stagedFolder, StagedPackage), Path.Combine(files.UpdaterFolder, "install.log"));
            // 1641 and 3010: installed, and Windows wants a restart for something else.
            error = exit is 0 or 1641 or 3010 ? null : $"{UpdateErrors.InstallerFailed}:{exit}";
        }
        finally
        {
            // The result first: the collector may read it as soon as it runs.
            UpdateFiles.Write(files.Result, new UpdateResult(request.Id, error));
            machine.StartCollector();
        }

        return new UpdateResult(request.Id, error);
    }

    private static void CopyPackage(string from, string to, long sizeBytes)
    {
        try
        {
            using var source = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (source.Length != sizeBytes)
            {
                throw new UpdateRejectedException();
            }

            using var target = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            source.CopyTo(target);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new UpdateRejectedException();
        }
    }

    private static void CopyFolder(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var file in Directory.GetFiles(from))
        {
            File.Copy(file, Path.Combine(to, Path.GetFileName(file)));
        }

        foreach (var folder in Directory.GetDirectories(from))
        {
            CopyFolder(folder, Path.Combine(to, Path.GetFileName(folder)));
        }
    }
}

/// <summary>The real machine. Needs Local System's rights.</summary>
public sealed class WindowsUpdateMachine : IUpdateMachine
{
    private static readonly TimeSpan ServiceWait = TimeSpan.FromSeconds(60);

    public void Launch(string program, string stagedFolder)
    {
        using var process = Process.Start(new ProcessStartInfo(program, ["apply-update", stagedFolder])
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(program),
        });
    }

    public void WaitForUpdaterService()
    {
        using var service = new ServiceController(Updater.ServiceName);
        service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceWait);
    }

    public void StopCollector()
    {
        using var service = new ServiceController(CollectorSetup.ServiceName);
        if (service.Status != ServiceControllerStatus.Stopped)
        {
            service.Stop();
            service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceWait);
        }
    }

    public void StartCollector()
    {
        using var service = new ServiceController(CollectorSetup.ServiceName);
        if (service.Status is ServiceControllerStatus.Stopped)
        {
            service.Start();
        }

        service.WaitForStatus(ServiceControllerStatus.Running, ServiceWait);
    }

    public int Install(string package, string log)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
            ["/i", package, "/qn", "/norestart", "/l*", log]) { UseShellExecute = false, CreateNoWindow = true })!;
        process.WaitForExit();
        return process.ExitCode;
    }

    /// <summary>From the collector: all its account may do with the updater is start it.</summary>
    public static void StartUpdaterService()
    {
        using var service = new ServiceController(Updater.ServiceName);
        service.Start();
    }
}

/// <summary>The updater as a Windows service: one piece of work, then it stops.</summary>
public sealed partial class UpdaterService(ILogger<UpdaterService> logger, IHostApplicationLifetime lifetime, Updater updater) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Lets the service report that it runs before the copying starts.
        await Task.Yield();
        try
        {
            updater.Stage(AppContext.BaseDirectory);
            LogStarted(logger);
        }
        catch (Exception e)
        {
            LogFailed(logger, e);
        }
        finally
        {
            lifetime.StopApplication();
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "The collector's update was checked and is being installed.")]
    private static partial void LogStarted(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "The collector's update was not installed.")]
    private static partial void LogFailed(ILogger logger, Exception e);
}
