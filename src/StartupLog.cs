namespace TornexVPN.Desktop;

internal static class StartupLog
{
    public static string LogPath
    {
        get
        {
            var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(root, "TornexVPN", "startup.log");
        }
    }

    public static void Write(string message, Exception? exception = null)
    {
        try
        {
            var path = LogPath;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var entry = $"[{DateTimeOffset.Now:O}] {message}" +
                        (exception is null ? string.Empty : Environment.NewLine + exception) +
                        Environment.NewLine;
            File.AppendAllText(path, entry, System.Text.Encoding.UTF8);
        }
        catch
        {
            // Logging must never prevent the application from starting or closing.
        }
    }
}
