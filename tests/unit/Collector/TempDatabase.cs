namespace Lepide.Tests.Unit.Collector;

/// <summary>Removes a test's SQLite files. Windows can hold a file for a moment after the connection closes, so it retries, and a leftover temp file is not a failure.</summary>
internal static class TempDatabase
{
    public static void Delete(string path)
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(path)!, Path.GetFileName(path) + "*"))
        {
            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    File.Delete(file);
                    break;
                }
                catch (IOException)
                {
                    Thread.Sleep(50);
                }
            }
        }
    }
}
