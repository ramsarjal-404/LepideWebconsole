using Lepide.Infrastructure.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Lepide.Tests.Unit;

public sealed class EndpointAccessTests
{
    private sealed class FakeBuilder : IEndpointConventionBuilder
    {
        public List<object> Metadata { get; } = [];

        public void Add(Action<EndpointBuilder> convention)
        {
            var b = new TestEndpointBuilder();
            convention(b);
            Metadata.AddRange(b.Metadata);
        }

        private sealed class TestEndpointBuilder : EndpointBuilder
        {
            public override Endpoint Build() => throw new NotSupportedException();
        }
    }

    [Fact]
    public void RequirePermission_records_the_permission_keys()
    {
        var builder = new FakeBuilder();
        builder.RequirePermission("core.settings.view", "core.settings.manage");
        var access = Assert.Single(builder.Metadata.OfType<EndpointAccess>());
        Assert.Equal(AccessKind.Permission, access.Kind);
        Assert.Equal(["core.settings.view", "core.settings.manage"], access.Permissions);
    }

    [Fact]
    public void RequirePermission_with_no_key_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new FakeBuilder().RequirePermission());
    }
}
