using System.Reflection;
using Mono.Cecil;
using Mono.Cecil.Cil;
using NetArchTest.Rules;

namespace Lepide.Tests.Architecture;

/// <summary>
/// Stack §7: every database query runs through a tenant-bound connection, and code cannot open a tenant database without a
/// <c>TenantContext</c>. Tenant connections are made only by <c>TenantDataSources</c>, reached through <c>TenantSession</c> (which needs the
/// request's or job's <c>TenantContext</c>). So a module, and the host, may neither build a connection string nor make a connection or a data
/// source of its own: it holds connections only as <c>TenantSession</c> or <c>ControlPlane</c> hand them out.
/// </summary>
public sealed class TenantConnectionTests
{
    private static readonly string[] Builders =
    [
        "Npgsql.NpgsqlDataSource",
        "Npgsql.NpgsqlDataSourceBuilder",
        "Npgsql.NpgsqlSlimDataSourceBuilder",
        "Npgsql.NpgsqlConnectionStringBuilder",
        "Lepide.Infrastructure.Tenancy.TenantDataSources",
    ];

    /// <summary>The modules and the server host: everything outside the shared Infrastructure project, which owns connections.</summary>
    public static TheoryData<string> Callers() => new(ModuleBoundaryTests.Modules.Append(typeof(Program).Assembly.GetName().Name!));

    [Theory]
    [MemberData(nameof(Callers))]
    public void Code_outside_infrastructure_cannot_build_a_connection_of_its_own(string name)
    {
        var assembly = Assembly.Load(name);

        var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOnAny(Builders).GetResult();
        var constructs = NewConnections(assembly.Location).ToList();

        Assert.True(result.IsSuccessful, $"{name} can make connections or data sources: {string.Join(", ", result.FailingTypeNames ?? [])}");
        Assert.True(constructs.Count == 0, $"{name} makes a connection or reads a connection string in: {string.Join(", ", constructs)}");
    }

    /// <summary>
    /// Methods whose IL creates an <c>NpgsqlConnection</c> or asks <c>ServerConfiguration</c> for a connection string. Depending on either type
    /// alone is allowed: TenantSession hands out connections, and the host reads the HTTPS port and keys folder from the configuration.
    /// </summary>
    private static IEnumerable<string> NewConnections(string path)
    {
        using var module = ModuleDefinition.ReadModule(path);
        foreach (var type in module.GetTypes())
        {
            foreach (var method in type.Methods.Where(m => m.HasBody))
            {
                if (method.Body.Instructions.Any(i => i.Operand is MethodReference m &&
                        ((i.OpCode == OpCodes.Newobj && m.DeclaringType.FullName == "Npgsql.NpgsqlConnection") ||
                         (m.DeclaringType.FullName == "Lepide.Infrastructure.Configuration.ServerConfiguration" && m.Name.EndsWith("ConnectionString", StringComparison.Ordinal)))))
                {
                    yield return $"{type.FullName}.{method.Name}";
                }
            }
        }
    }
}
