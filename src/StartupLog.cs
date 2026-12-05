using System.Globalization;

namespace TornexVPN.Desktop;

internal static class StartupLog
{
    private static readonly object Sync = new();
    private static int _retentionHours = 168;

    public static string LogPath
    {
        get
        {
            var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(root, "TornexVPN", "startup.log");
        }
    }

    public static void SetRetentionHours(int hours)
    {
        lock (Sync)
        {
            _retentionHours = hours is 0 or 1 or 6 or 24 or 168 ? hours : 168;
            PruneNoLock();
        }
    }

    public static void Write(string message, Exception? exception = null)
    {
        try
        {
            lock (Sync)
            {
                if (_retentionHours == 0) return;
                var path = LogPath;
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                var entry = $"[{DateTimeOffset.Now:O}] {message}" +
                            (exception is null ? string.Empty : Environment.NewLine + exception) +
                            Environment.NewLine;
                File.AppendAllText(path, entry, System.Text.Encoding.UTF8);
                PruneNoLock();
            }
        }
        catch
        {
            // Logging must never prevent the application from starting or closing.
        }
    }

    public static string ReadRecent(int maxLines = 250)
    {
        try
        {
            lock (Sync)
            {
                if (!File.Exists(LogPath)) return "Журнал приложения пока пуст.";
                var lines = File.ReadAllLines(LogPath);
                return string.Join(Environment.NewLine, lines.TakeLast(Math.Clamp(maxLines, 1, 2000)));
            }
        }
        catch (Exception ex) { return "Не удалось прочитать журнал приложения: " + ex.Message; }
    }

    public static void Clear()
    {
        try
        {
            lock (Sync)
            {
                if (File.Exists(LogPath)) File.Delete(LogPath);
            }
        }
        catch { }
    }

    private static void PruneNoLock()
    {
        try
        {
            if (!File.Exists(LogPath)) return;
            if (_retentionHours == 0)
            {
                File.Delete(LogPath);
                return;
            }

            var cutoff = DateTimeOffset.Now.AddHours(-_retentionHours);
            var lines = File.ReadAllLines(LogPath);
            var retained = new List<string>(lines.Length);
            var currentEntry = new List<string>();
            var keepCurrent = false;
            void FlushEntry()
            {
                if (keepCurrent) retained.AddRange(currentEntry);
                currentEntry.Clear();
            }

            foreach (var line in lines)
            {
                if (line.Length > 2 && line[0] == '[')
                {
                    FlushEntry();
                    var close = line.IndexOf(']');
                    keepCurrent = close > 1 && DateTimeOffset.TryParse(line.AsSpan(1, close - 1), CultureInfo.InvariantCulture, DateTimeStyles.None, out var stamp) && stamp >= cutoff;
                }
                currentEntry.Add(line);
            }
            FlushEntry();
            File.WriteAllLines(LogPath, retained, System.Text.Encoding.UTF8);
        }
        catch
        {
            // A retention cleanup failure must not block network or UI operations.
        }
    }
}
