using System.Reflection;
using Lepide.Infrastructure.Modules;
using NetArchTest.Rules;

namespace Lepide.Tests.Architecture;

/// <summary>Stack §2 and §7: no module references another module; shared projects reference no module.</summary>
public sealed class ModuleBoundaryTests
{
    /// <summary>Every assembly that the server host loads and that implements <see cref="IModule"/> is a module.</summary>
    public static readonly string[] Modules = DiscoverModules();

    private static readonly string[] SharedAssemblies = ["Lepide.Contracts", "Lepide.Infrastructure", "Lepide.Classification", "Lepide.Packaging"];

    public static TheoryData<string> ModuleNames() => new(Modules);

    public static TheoryData<string> SharedNames() => new(SharedAssemblies);

    private static string[] DiscoverModules()
    {
        var server = typeof(Program).Assembly;
        return server.GetReferencedAssemblies()
            .Where(a => a.Name!.StartsWith("Lepide.", StringComparison.Ordinal))
            .Select(Assembly.Load)
            .Where(a => a.GetTypes().Any(t => typeof(IModule).IsAssignableFrom(t) && t is { IsClass: true, IsAbstract: false }))
            .Select(a => a.GetName().Name!)
            .Order(StringComparer.Ordinal)
            .ToArray();
    }

    [Fact]
    public void Every_module_the_host_registers_is_discovered()
    {
        // The seven modules of stack §2. A new module is found automatically; one going missing is a failure.
        string[] expected = ["Lepide.Ai", "Lepide.Auditor", "Lepide.Core", "Lepide.Detect", "Lepide.Identify", "Lepide.Protect", "Lepide.Trust"];
        Assert.Subset(Modules.ToHashSet(), expected.ToHashSet());
    }

    [Theory]
    [MemberData(nameof(ModuleNames))]
    public void Module_does_not_depend_on_another_module(string module)
    {
        var assembly = Assembly.Load(module);
        var others = Modules.Where(m => m != module).ToArray();

        var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOnAny(others).GetResult();

        Assert.True(result.IsSuccessful,
            $"{module} depends on another module: {string.Join(", ", result.FailingTypeNames ?? [])}");
    }

    [Theory]
    [MemberData(nameof(ModuleNames))]
    public void Module_references_only_contracts_infrastructure_and_shared(string module)
    {
        var forbidden = Assembly.Load(module).GetReferencedAssemblies()
            .Select(a => a.Name!)
            .Where(n => n.StartsWith("Lepide.", StringComparison.Ordinal) && !SharedAssemblies.Contains(n))
            .ToArray();
        Assert.True(forbidden.Length == 0, $"{module} references {string.Join(", ", forbidden)}");
    }

    [Theory]
    [MemberData(nameof(SharedNames))]
    public void Shared_assembly_references_no_module(string shared)
    {
        // A shared project that referenced a module would let one module reach another through it.
        var assembly = Assembly.Load(shared);
        var referenced = assembly.GetReferencedAssemblies().Select(a => a.Name!).Intersect(Modules).ToArray();
        Assert.True(referenced.Length == 0, $"{shared} references module(s) {string.Join(", ", referenced)}");

        var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOnAny(Modules).GetResult();
        Assert.True(result.IsSuccessful, $"{shared} depends on a module: {string.Join(", ", result.FailingTypeNames ?? [])}");
    }

    [Fact]
    public void Contracts_depend_on_no_module_and_no_infrastructure()
    {
        string[] forbidden = [.. Modules, "Lepide.Infrastructure"];
        var result = Types.InAssembly(typeof(Lepide.Contracts.ModuleNames).Assembly)
            .ShouldNot().HaveDependencyOnAny(forbidden)
            .GetResult();
        Assert.True(result.IsSuccessful);
    }
}
