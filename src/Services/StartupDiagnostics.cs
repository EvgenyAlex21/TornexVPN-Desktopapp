using System.Text;
using System.Windows;

namespace TornexVPN.Desktop.Services;

/// <summary>Captures early WPF startup failures for a WinExe that has no console.</summary>
internal static class StartupDiagnostics
{
    private static readonly object Sync = new();
    private static string? _logPath;

    public static string LogPath
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(_logPath)) return _logPath;
            return Path.Combine(Path.GetTempPath(), "TornexVPN-startup.log");
        }
    }

    public static void Initialize()
    {
        try
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TornexVPN", "logs");
            Directory.CreateDirectory(root);
            _logPath = Path.Combine(root, "startup.log");
        }
        catch
        {
            _logPath = Path.Combine(Path.GetTempPath(), "TornexVPN-startup.log");
        }

        Write("============================================================");
        Write("Startup diagnostics initialized.");
        Write($"Time (UTC): {DateTimeOffset.UtcNow:O}");
        Write($"Process: {Environment.ProcessPath ?? "unknown"}");
        Write($"Base directory: {AppContext.BaseDirectory}");
        Write($"OS: {Environment.OSVersion}; 64-bit OS: {Environment.Is64BitOperatingSystem}; 64-bit process: {Environment.Is64BitProcess}");
        Write($"User: {Environment.UserDomainName}\\{Environment.UserName}");
    }

    public static void Write(string message)
    {
        try
        {
            var line = $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz}] {message}{Environment.NewLine}";
            lock (Sync) File.AppendAllText(LogPath, line, new UTF8Encoding(false));
        }
        catch
        {
            // Startup diagnostics must never prevent the application from launching.
        }
    }

    public static void WriteException(string phase, Exception exception)
    {
        Write($"EXCEPTION during {phase}:");
        Write(exception.ToString());
    }

    public static void ShowFatal(Exception exception)
    {
        WriteException("fatal startup", exception);
        try
        {
            var message = "Tornex VPN не удалось запустить." + Environment.NewLine + Environment.NewLine +
                          exception.GetType().FullName + Environment.NewLine + exception.Message + Environment.NewLine + Environment.NewLine +
                          "Подробный журнал запуска:" + Environment.NewLine + LogPath + Environment.NewLine + Environment.NewLine +
                          "Передайте этот файл разработчику. Профили и хранилище автоматически не удалялись.";
            MessageBox.Show(message, "Tornex VPN — ошибка запуска", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch { }
    }
}
