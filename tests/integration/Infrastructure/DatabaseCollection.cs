namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>Tests that create installations in PostgreSQL run one class at a time, so the machine is not swamped with databases.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DatabaseCollection
{
    public const string Name = "database";
}
