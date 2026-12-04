using System.Diagnostics;
using System.Runtime.InteropServices;
using Avalonia;
using TornexVPN.Desktop.Core;

namespace TornexVPN.Desktop;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        if (args.Any(argument => argument.Equals("--background-refresh", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                StartupLog.Write("Запуск фонового обновления подписок без графического интерфейса.");
                SubscriptionBackgroundRefreshRunner.RunAsync().GetAwaiter().GetResult();
                return;
            }
            catch (Exception ex)
            {
                StartupLog.Write("Фоновое обновление подписок завершилось ошибкой", ex);
                Environment.ExitCode = 1;
                return;
            }
        }

        try
        {
            AppDomain.CurrentDomain.UnhandledException += (_, e) =>
                StartupLog.Write($"Необработанное исключение AppDomain (IsTerminating={e.IsTerminating})", e.ExceptionObject as Exception);
            TaskScheduler.UnobservedTaskException += (_, e) =>
            {
                StartupLog.Write("Необработанное исключение фоновой задачи", e.Exception);
                e.SetObserved();
            };

            StartupLog.Write($"Этап 1/5: вход в Main. PID={Environment.ProcessId}; BaseDirectory={AppContext.BaseDirectory}");
            StartupLog.Write("Этап 2/5: создание AppBuilder.");
            var builder = BuildAvaloniaApp();
            StartupLog.Write("Этап 3/5: AppBuilder создан. Запуск ClassicDesktopLifetime.");
            builder.StartWithClassicDesktopLifetime(args);
            StartupLog.Write("Этап 5/5: цикл приложения завершился штатно.");
        }
        catch (Exception ex)
        {
            StartupLog.Write("Критическая ошибка запуска приложения", ex);
            try
            {
                MessageBoxW(
                    IntPtr.Zero,
                    $"TornexVPN не удалось запустить.\n\n{ex}\n\nЖурнал: {StartupLog.LogPath}",
                    "TornexVPN — ошибка запуска",
                    0x00000010);
            }
            catch
            {
                // The log file remains available even if the message box cannot be shown.
            }
        }
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        StartupLog.Write("BuildAvaloniaApp: Configure<App>().");
        var builder = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
        StartupLog.Write("BuildAvaloniaApp: platform detection and trace logging configured.");
        return builder;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
