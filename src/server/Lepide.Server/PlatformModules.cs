using Lepide.Infrastructure.Modules;

namespace Lepide.Server;

/// <summary>The modules of this build, in the order the shell lists them. Shared with Lepide.Admin so both register the same catalogue.</summary>
public static class PlatformModules
{
    public static IModule[] Create() =>
    [
        new Lepide.Core.CoreModule(),
        new Lepide.Auditor.AuditorModule(),
        new Lepide.Trust.TrustModule(),
        new Lepide.Identify.IdentifyModule(),
        new Lepide.Protect.ProtectModule(),
        new Lepide.Detect.DetectModule(),
        new Lepide.Ai.AiModule(),
    ];
}
