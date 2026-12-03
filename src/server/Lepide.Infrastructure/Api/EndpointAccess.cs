using Microsoft.AspNetCore.Builder;

namespace Lepide.Infrastructure.Api;

/// <summary>The four kinds of access an endpoint may declare (API §1.2). Exactly one per endpoint.</summary>
public enum AccessKind
{
    Anonymous,
    PreSignIn,
    Authenticated,
    Permission,

    /// <summary>An enrolled collector, identified by its client certificate (core-collection.md §9.2 item 7). Only under <c>/collector/v1</c>.</summary>
    Collector,
}

/// <summary>Endpoint metadata recording the declared access.</summary>
public sealed record EndpointAccess(AccessKind Kind, IReadOnlyList<string> Permissions)
{
    public static EndpointAccess Anonymous { get; } = new(AccessKind.Anonymous, []);
    public static EndpointAccess PreSignIn { get; } = new(AccessKind.PreSignIn, []);
    public static EndpointAccess Authenticated { get; } = new(AccessKind.Authenticated, []);
    public static EndpointAccess Collector { get; } = new(AccessKind.Collector, []);
}

public static class EndpointAccessExtensions
{
    public static TBuilder AllowAnonymousAccess<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(EndpointAccess.Anonymous);

    public static TBuilder RequirePreSignIn<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(EndpointAccess.PreSignIn);

    public static TBuilder RequireAuthenticated<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(EndpointAccess.Authenticated);

    public static TBuilder RequireCollector<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(EndpointAccess.Collector);

    /// <summary>Requires any one of the listed permission keys.</summary>
    public static TBuilder RequirePermission<TBuilder>(this TBuilder builder, params string[] anyOf) where TBuilder : IEndpointConventionBuilder
    {
        if (anyOf.Length == 0)
        {
            throw new ArgumentException("At least one permission key is required.", nameof(anyOf));
        }

        return builder.WithMetadata(new EndpointAccess(AccessKind.Permission, anyOf));
    }
}
