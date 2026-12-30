namespace VpsVpnApp.Core;

// A single day of core errors once added 20,000 lines and app.log passed 2.5 MB. Keep the
// current file near a size limit plus one previous file.
public static class LogFile
{
    public const long MaxBytes = 1024 * 1024;
    // Core output and the pool switcher write from their own threads.
    private static readonly object Gate = new();

    private static int _revision;
    internal static int Revision => Volatile.Read(ref _revision);
    internal static JournalEntry[] Read(string path)
    {
        var lines = new Queue<string>();
        lock (Gate)
        {
            foreach(var file in new[]{path+".1",path})
            {
                if (!File.Exists(file)) continue;
                foreach (var line in File.ReadLines(file))
                {
                    if (lines.Count==3000) lines.Dequeue();
                    lines.Enqueue(line);
                }
            }
        }
        return lines.Reverse().Select(Journal.Parse).ToArray();
    }

    internal static void Clear(string path)
    {
        lock(Gate)
        {
            File.Delete(path+".1");
            File.Delete(path);
            Interlocked.Increment(ref _revision);
        }
    }

    public static void Append(string path, string text, long maxBytes = MaxBytes)
    {
        lock (Gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var file = new FileInfo(path);
            if (file.Exists && file.Length >= maxBytes) File.Move(path, path + ".1", overwrite: true);
            File.AppendAllText(path, text);
            Interlocked.Increment(ref _revision);
        }
    }
}
