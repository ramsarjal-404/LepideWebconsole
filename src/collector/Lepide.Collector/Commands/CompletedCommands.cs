using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lepide.Collector.Commands;

/// <summary>The collector's completed list (§9.3 check 2): the stored result of every command it has run, kept so a result lost on the way back can be sent again.</summary>
public interface ICompletedCommands
{
    CommandOutcome? Find(Guid id, DateTimeOffset now);

    void Save(Guid id, CommandOutcome outcome, DateTimeOffset keepUntil);
}

public sealed class InMemoryCompletedCommands : ICompletedCommands
{
    private readonly Dictionary<Guid, (CommandOutcome Outcome, DateTimeOffset Until)> _items = [];

    public CommandOutcome? Find(Guid id, DateTimeOffset now) => _items.TryGetValue(id, out var item) && item.Until > now ? item.Outcome : null;

    public void Save(Guid id, CommandOutcome outcome, DateTimeOffset keepUntil) => _items[id] = (outcome, keepUntil);
}

/// <summary>The list in the collector's <c>state.db</c>, so a restart does not forget what was run.</summary>
public sealed class SqliteCompletedCommands : ICompletedCommands, IDisposable
{
    private readonly SqliteConnection _connection;

    public SqliteCompletedCommands(string connectionString)
    {
        _connection = new SqliteConnection(connectionString);
        _connection.Open();
        using var create = _connection.CreateCommand();
        create.CommandText = "create table if not exists completed_commands (id text primary key, status text not null, result text, reason text, keep_until integer not null)";
        create.ExecuteNonQuery();
    }

    public CommandOutcome? Find(Guid id, DateTimeOffset now)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "select status, result, reason from completed_commands where id = $id and keep_until > $now";
        command.Parameters.AddWithValue("$id", id.ToString());
        command.Parameters.AddWithValue("$now", now.ToUnixTimeMilliseconds());
        using var reader = command.ExecuteReader();
        return reader.Read()
            ? new CommandOutcome(reader.GetString(0), reader.IsDBNull(1) ? null : JsonNode.Parse(reader.GetString(1)), reader.IsDBNull(2) ? null : reader.GetString(2))
            : null;
    }

    public void Save(Guid id, CommandOutcome outcome, DateTimeOffset keepUntil)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "insert or replace into completed_commands (id, status, result, reason, keep_until) values ($id, $status, $result, $reason, $until)";
        command.Parameters.AddWithValue("$id", id.ToString());
        command.Parameters.AddWithValue("$status", outcome.Status);
        command.Parameters.AddWithValue("$result", (object?)outcome.Result?.ToJsonString() ?? DBNull.Value);
        command.Parameters.AddWithValue("$reason", (object?)outcome.Reason ?? DBNull.Value);
        command.Parameters.AddWithValue("$until", keepUntil.ToUnixTimeMilliseconds());
        command.ExecuteNonQuery();
    }

    public void Dispose() => _connection.Dispose();
}
