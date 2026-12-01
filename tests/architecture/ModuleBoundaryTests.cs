using System.Reflection;
using NetArchTest.Rules;

namespace Lepide.Tests.Architecture;

/// <summary>Stack §7: no module references another module.</summary>
public sealed class ModuleBoundaryTests
{
    public static readonly string[] Modules = ["Core", "Auditor", "Trust", "Identify", "Protect", "Detect", "Ai"];

    public static TheoryData<string> ModuleNames() => new(Modules);

    [Theory]
    [MemberData(nameof(ModuleNames))]
    public void Module_does_not_depend_on_another_module(string module)
    {
        var assembly = Assembly.Load($"Lepide.{module}");
        var others = Modules.Where(m => m != module).Select(m => $"Lepide.{m}").ToArray();

        var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOnAny(others).GetResult();

        Assert.True(result.IsSuccessful,
            $"Lepide.{module} depends on another module: {string.Join(", ", result.FailingTypeNames ?? [])}");
    }

    [Theory]
    [MemberData(nameof(ModuleNames))]
    public void Module_references_only_contracts_infrastructure_and_shared(string module)
    {
        var assembly = Assembly.Load($"Lepide.{module}");
        var forbidden = assembly.GetReferencedAssemblies()
            .Select(a => a.Name!)
            .Where(n => n.StartsWith("Lepide.", StringComparison.Ordinal))
            .Where(n => n is not ("Lepide.Contracts" or "Lepide.Infrastructure" or "Lepide.Classification"))
            .ToArray();
        Assert.True(forbidden.Length == 0, $"Lepide.{module} references {string.Join(", ", forbidden)}");
    }

    [Fact]
    public void Contracts_depend_on_no_module_and_no_infrastructure()
    {
        string[] forbidden = [.. Modules.Select(m => $"Lepide.{m}"), "Lepide.Infrastructure"];
        var result = Types.InAssembly(typeof(Lepide.Contracts.ModuleNames).Assembly)
            .ShouldNot().HaveDependencyOnAny(forbidden)
            .GetResult();
        Assert.True(result.IsSuccessful);
    }
}
