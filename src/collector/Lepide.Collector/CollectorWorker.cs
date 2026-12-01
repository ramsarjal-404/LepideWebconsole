namespace Lepide.Collector;

/// <summary>Collector service host. Enrolment, buffer, transport and command execution arrive at M2 and M8.</summary>
public sealed partial class CollectorWorker(ILogger<CollectorWorker> logger) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogNotEnrolled(logger);
        return Task.CompletedTask;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Collector started; not enrolled.")]
    private static partial void LogNotEnrolled(ILogger logger);
}
