using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lepide.Collector.Buffer;

/// <summary>A batch waiting to be sent: its identity, its sequence and its record lines in order.</summary>
public sealed record PendingBatch(Guid BatchId, Guid Source, string Stream, long Sequence, IReadOnlyList<string> Records, Guid? ScanRunId = null);

/// <summary>
/// One of the collector's two SQLite files (<c>events.db</c> for events and health, <c>state.db</c> for the rest), core-collection.md §9.4. WAL mode and
/// <c>synchronous = FULL</c>. Rows are deleted only when the server has acknowledged the batch that holds them; the sequence of every (source, stream)
/// survives restarts.
/// </summary>
public sealed class StreamBuffer : IDisposable
{
    private readonly SqliteConnection _connection;

    // One SQLite connection is not safe for use from several threads; readers, scans and the uploader share this buffer, so every public call holds it.
    private readonly object _gate = new();

    public StreamBuffer(string path)
    {
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _connection.Open();
        Run("pragma journal_mode = wal; pragma synchronous = full;");
        Run("""
            create table if not exists rows (id integer primary key autoincrement, source text not null, stream text not null, payload text not null, position text not null,
                batch_id text null, created_at integer not null);
            create table if not exists batches (batch_id text primary key, source text not null, stream text not null, sequence integer not null, scan_run_id text null);
            create table if not exists sequences (source text not null, stream text not null, next integer not null, primary key (source, stream));
            create table if not exists local_positions (key text primary key, value text not null);
            """);
    }

    /// <summary>Rows plus batch bookkeeping, in bytes: what counts against <c>bufferLimitBytes</c>.</summary>
    public long SizeBytes => Locked(() => Scalar<long>("select coalesce(sum(length(payload) + length(position)), 0) from rows"));

    public string? GetLocalPosition(string key) => Locked(() => Scalar<string?>("select value from local_positions where key = $a", ("$a", key)));

    public void SetLocalPosition(string key, string value) => Locked(() => { Run("insert or replace into local_positions (key, value) values ($a, $b)", ("$a", key), ("$b", value)); });

    /// <summary>A collector with no sequence of its own for a (source, stream) starts at the one the server's configuration gives; one that has a sequence keeps it.</summary>
    public void AdoptSequence(Guid source, string stream, long next) => Locked(() =>
        Run("insert or ignore into sequences (source, stream, next) values ($s, $t, $n)", ("$s", source.ToString()), ("$t", stream), ("$n", next)));

    public long NextSequence(Guid source, string stream) => Locked(() => Scalar<long?>("select next from sequences where source = $s and stream = $t", ("$s", source.ToString()), ("$t", stream)) ?? 1);

    /// <summary>
    /// Events and health: adds rows that are batched later, when 2,000 wait or 5 seconds have passed. The rows and the local read position are written in
    /// one transaction, so a crash leaves both or neither (§9.4 item 2).
    /// </summary>
    public void AppendRows(Guid source, string stream, IEnumerable<string> payloads, string position, DateTimeOffset now, (string Key, string Value)? localPosition = null)
    {
        lock (_gate)
        {
            using var transaction = _connection.BeginTransaction();
            foreach (var payload in payloads)
            {
                Run("insert into rows (source, stream, payload, position, created_at) values ($s, $t, $p, $o, $c)", transaction,
                    ("$s", source.ToString()), ("$t", stream), ("$p", payload), ("$o", position), ("$c", now.ToUnixTimeMilliseconds()));
            }

            if (localPosition is { } local)
            {
                Run("insert or replace into local_positions (key, value) values ($a, $b)", transaction, ("$a", local.Key), ("$b", local.Value));
            }

            transaction.Commit();
        }
    }

    /// <summary>
    /// State streams: a page becomes batches at once, at most <paramref name="maxPerBatch"/> records each, so the sequences are known when the scan
    /// ends (<c>lastSequences</c>, §9.7.5). Returns the sequence of each batch made.
    /// </summary>
    public IReadOnlyList<long> AppendBatches(Guid source, string stream, IReadOnlyList<string> payloads, string position, DateTimeOffset now, int maxPerBatch = 5000, Guid? scanRunId = null)
    {
        lock (_gate)
        {
            var sequences = new List<long>();
            using var transaction = _connection.BeginTransaction();
            for (var offset = 0; offset < payloads.Count; offset += maxPerBatch)
            {
                var batchId = Guid.CreateVersion7();
                var sequence = TakeSequence(source, stream, transaction);
                Run("insert into batches (batch_id, source, stream, sequence, scan_run_id) values ($b, $s, $t, $q, $r)", transaction,
                    ("$b", batchId.ToString()), ("$s", source.ToString()), ("$t", stream), ("$q", sequence), ("$r", scanRunId?.ToString() ?? (object)DBNull.Value));
                foreach (var payload in payloads.Skip(offset).Take(maxPerBatch))
                {
                    Run("insert into rows (source, stream, payload, position, batch_id, created_at) values ($s, $t, $p, $o, $b, $c)", transaction,
                        ("$s", source.ToString()), ("$t", stream), ("$p", payload), ("$o", position), ("$b", batchId.ToString()), ("$c", now.ToUnixTimeMilliseconds()));
                }

                sequences.Add(sequence);
            }

            transaction.Commit();
            return sequences;
        }
    }

    /// <summary>
    /// The batch to send next for a (source, stream): one already made and not acknowledged (the same <c>batchId</c> goes out again), else a new one from
    /// the rows waiting when <paramref name="maxRecords"/> have gathered, the oldest is <paramref name="maxAge"/> old, or <paramref name="force"/> is set.
    /// </summary>
    public PendingBatch? NextBatch(Guid source, string stream, int maxRecords, TimeSpan maxAge, DateTimeOffset now, bool force = false)
    {
        lock (_gate)
        {
            var existing = Scalar<string?>("select batch_id from batches where source = $s and stream = $t order by sequence limit 1", ("$s", source.ToString()), ("$t", stream));
            if (existing is not null)
            {
                return Load(Guid.Parse(existing));
            }

            var (count, oldest) = Pair("select count(*), coalesce(min(created_at), 0) from rows where source = $s and stream = $t and batch_id is null", ("$s", source.ToString()), ("$t", stream));
            if (count == 0 || !(force || count >= maxRecords || now.ToUnixTimeMilliseconds() - oldest >= maxAge.TotalMilliseconds))
            {
                return null;
            }

            using var transaction = _connection.BeginTransaction();
            var batchId = Guid.CreateVersion7();
            var sequence = TakeSequence(source, stream, transaction);
            Run("insert into batches (batch_id, source, stream, sequence) values ($b, $s, $t, $q)", transaction, ("$b", batchId.ToString()), ("$s", source.ToString()), ("$t", stream), ("$q", sequence));
            Run("update rows set batch_id = $b where id in (select id from rows where source = $s and stream = $t and batch_id is null order by id limit $n)", transaction,
                ("$b", batchId.ToString()), ("$s", source.ToString()), ("$t", stream), ("$n", maxRecords));
            transaction.Commit();
            return Load(batchId);
        }
    }

    /// <summary>A batch over the size limit is sent as two halves: the first keeps the batch's sequence, the second takes the next one.</summary>
    public (PendingBatch First, PendingBatch Second) Split(PendingBatch batch)
    {
        lock (_gate)
        {
            var ids = new List<long>();
            using (var command = _connection.CreateCommand())
            {
                command.CommandText = "select id from rows where batch_id = $b order by id";
                command.Parameters.AddWithValue("$b", batch.BatchId.ToString());
                using var reader = command.ExecuteReader();
                while (reader.Read())
                {
                    ids.Add(reader.GetInt64(0));
                }
            }

            if (ids.Count < 2)
            {
                throw new InvalidOperationException("A batch of one record cannot be split.");
            }

            using var transaction = _connection.BeginTransaction();
            // Later batches of the stream move up by one so the sequences stay consecutive.
            Run("update batches set sequence = sequence + 1 where source = $s and stream = $t and sequence > $q", transaction,
                ("$s", batch.Source.ToString()), ("$t", batch.Stream), ("$q", batch.Sequence));
            var second = Guid.CreateVersion7();
            Run("insert into batches (batch_id, source, stream, sequence, scan_run_id) values ($b, $s, $t, $q, $r)", transaction,
                ("$b", second.ToString()), ("$s", batch.Source.ToString()), ("$t", batch.Stream), ("$q", batch.Sequence + 1), ("$r", batch.ScanRunId?.ToString() ?? (object)DBNull.Value));
            Run("update sequences set next = next + 1 where source = $s and stream = $t", transaction, ("$s", batch.Source.ToString()), ("$t", batch.Stream));
            Run("update rows set batch_id = $b where batch_id = $old and id >= $from", transaction, ("$b", second.ToString()), ("$old", batch.BatchId.ToString()), ("$from", ids[ids.Count / 2]));
            transaction.Commit();
            return (Load(batch.BatchId)!, Load(second)!);
        }
    }

    /// <summary>
    /// Deletes the batch's rows after the server's <c>200</c> (§9.4 item 4) and returns the checkpoint position they carried: for an event log the
    /// greatest minute of each log, for a state stream the position of the last row.
    /// </summary>
    public string? Acknowledge(Guid batchId)
    {
        lock (_gate)
        {
            var positions = new List<string>();
            using var transaction = _connection.BeginTransaction();
            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "select position from rows where batch_id = $b order by id";
                command.Parameters.AddWithValue("$b", batchId.ToString());
                using var reader = command.ExecuteReader();
                while (reader.Read())
                {
                    positions.Add(reader.GetString(0));
                }
            }

            Run("delete from rows where batch_id = $b", transaction, ("$b", batchId.ToString()));
            Run("delete from batches where batch_id = $b", transaction, ("$b", batchId.ToString()));
            transaction.Commit();
            return Merge(positions);
        }
    }

    /// <summary>The source is no longer assigned to this collector (<c>403</c>): its rows, batches and sequences are dropped (§9.4 item 6).</summary>
    public void DropSource(Guid source)
    {
        lock (_gate)
        {
            Run("delete from rows where source = $s; delete from batches where source = $s; delete from sequences where source = $s;", ("$s", source.ToString()));
        }
    }

    public IReadOnlyList<(Guid Source, string Stream)> Streams()
    {
        lock (_gate)
        {
            var list = new List<(Guid, string)>();
            using var command = _connection.CreateCommand();
            command.CommandText = "select distinct source, stream from rows";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                list.Add((Guid.Parse(reader.GetString(0)), reader.GetString(1)));
            }

            return list;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _connection.Dispose();
        }
    }

    private T Locked<T>(Func<T> call)
    {
        lock (_gate)
        {
            return call();
        }
    }

    private void Locked(Action call)
    {
        lock (_gate)
        {
            call();
        }
    }

    private PendingBatch? Load(Guid batchId)
    {
        using var meta = _connection.CreateCommand();
        meta.CommandText = "select source, stream, sequence, scan_run_id from batches where batch_id = $b";
        meta.Parameters.AddWithValue("$b", batchId.ToString());
        using var reader = meta.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        var (source, stream, sequence) = (Guid.Parse(reader.GetString(0)), reader.GetString(1), reader.GetInt64(2));
        Guid? scanRun = reader.IsDBNull(3) ? null : Guid.Parse(reader.GetString(3));
        reader.Close();
        var records = new List<string>();
        using var rows = _connection.CreateCommand();
        rows.CommandText = "select payload from rows where batch_id = $b order by id";
        rows.Parameters.AddWithValue("$b", batchId.ToString());
        using var rowReader = rows.ExecuteReader();
        while (rowReader.Read())
        {
            records.Add(rowReader.GetString(0));
        }

        return new PendingBatch(batchId, source, stream, sequence, records, scanRun);
    }

    private long TakeSequence(Guid source, string stream, SqliteTransaction transaction)
    {
        Run("insert or ignore into sequences (source, stream, next) values ($s, $t, 1)", transaction, ("$s", source.ToString()), ("$t", stream));
        var command = _connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "update sequences set next = next + 1 where source = $s and stream = $t returning next - 1";
        command.Parameters.AddWithValue("$s", source.ToString());
        command.Parameters.AddWithValue("$t", stream);
        return (long)command.ExecuteScalar()!;
    }

    private static string? Merge(List<string> positions)
    {
        if (positions.Count == 0)
        {
            return null;
        }

        var logs = new JsonObject();
        foreach (var text in positions)
        {
            if (JsonNode.Parse(text) is JsonObject { } position && position["logs"] is JsonObject rowLogs)
            {
                foreach (var (host, value) in rowLogs)
                {
                    if (logs[host] is not JsonObject known || string.CompareOrdinal(known["minute"]?.GetValue<string>(), value?["minute"]?.GetValue<string>()) < 0)
                    {
                        logs[host] = value?.DeepClone();
                    }
                }
            }
        }

        return logs.Count > 0 ? new JsonObject { ["logs"] = logs }.ToJsonString() : positions[^1];
    }

    private void Run(string sql, params (string Name, object Value)[] parameters) => Run(sql, null, parameters);

    private void Run(string sql, SqliteTransaction? transaction, params (string Name, object Value)[] parameters)
    {
        using var command = _connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        command.ExecuteNonQuery();
    }

    private T Scalar<T>(string sql, params (string Name, object Value)[] parameters)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        var result = command.ExecuteScalar();
        return result is null or DBNull ? default! : (T)Convert.ChangeType(result, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T), CultureInfo.InvariantCulture);
    }

    private (long, long) Pair(string sql, params (string Name, object Value)[] parameters)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        using var reader = command.ExecuteReader();
        reader.Read();
        return (reader.GetInt64(0), reader.GetInt64(1));
    }
}
