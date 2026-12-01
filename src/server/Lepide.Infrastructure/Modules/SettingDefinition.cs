using System.Text.Json.Nodes;

namespace Lepide.Infrastructure.Modules;

public enum DeploymentProfile
{
    Any,
    SelfHosted,
    SaaS,
}

/// <summary>
/// A tenant setting a module registers (core.md §8.1): key, default, rules, write permission, deployment profile, whether a change is a
/// security change and whether the value is secret. <see cref="Validate"/> returns the message to show, or null when the value is valid.
/// </summary>
public sealed record SettingDefinition(
    string Key,
    Func<JsonNode?> Default,
    Func<JsonNode?, string?> Validate,
    string WritePermission,
    DeploymentProfile Profile = DeploymentProfile.Any,
    bool SecurityChange = false,
    bool Secret = false,
    string? Label = null);
