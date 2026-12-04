using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using TornexVPN.Desktop.Services;

namespace TornexVPN.Desktop;

public partial class App : Application
{
    static App()
    {
        // Static constructor runs before generated App.InitializeComponent(),
        // so resource/BAML startup failures are also recorded by AppDomain.
        StartupDiagnostics.Initialize();
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception exception)
                StartupDiagnostics.WriteException("AppDomain unhandled exception", exception);
            else
                StartupDiagnostics.Write("AppDomain reported a non-Exception fatal object: " + args.ExceptionObject);
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            StartupDiagnostics.WriteException("unobserved task exception", args.Exception);
            args.SetObserved();
        };
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        StartupDiagnostics.Write("WPF OnStartup entered.");
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        try
        {
            base.OnStartup(e);
            StartupDiagnostics.Write("Application base startup completed.");
            var args = e.Args;
            var silent = args.Any(arg => arg.Equals("--silent", StringComparison.OrdinalIgnoreCase));

            if (args.Any(arg => arg.Equals("--show-startup-log", StringComparison.OrdinalIgnoreCase)))
            {
                var path = StartupDiagnostics.LogPath;
                if (!File.Exists(path)) File.WriteAllText(path, "No startup log has been written yet.");
                var notepad = new ProcessStartInfo("notepad.exe") { UseShellExecute = true };
                notepad.ArgumentList.Add(path);
                Process.Start(notepad);
                Shutdown(0);
                return;
            }

            if (args.Any(arg => arg.Equals("--disable-killswitch", StringComparison.OrdinalIgnoreCase)))
            {
                StartupDiagnostics.Write("CLI command: disable Kill Switch.");
                WfpKillSwitchService.Disable();
                if (!silent) MessageBox.Show("Фильтры Tornex Kill Switch удалены. Сетевой доступ Windows восстановлен.", "Tornex VPN — восстановление сети", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
            if (args.Any(arg => arg.Equals("--register-startup", StringComparison.OrdinalIgnoreCase)))
            {
                StartupDiagnostics.Write("CLI command: register startup task.");
                await WindowsStartupService.SetEnabledAsync(true);
                if (!silent) MessageBox.Show("Автозапуск Tornex зарегистрирован в Планировщике заданий.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
            if (args.Any(arg => arg.Equals("--unregister-startup", StringComparison.OrdinalIgnoreCase)))
            {
                StartupDiagnostics.Write("CLI command: unregister startup task.");
                await WindowsStartupService.SetEnabledAsync(false);
                if (!silent) MessageBox.Show("Автозапуск Tornex удалён.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }

            StartupDiagnostics.Write("Constructing MainWindow.");
            var window = new MainWindow();
            MainWindow = window;
            StartupDiagnostics.Write("MainWindow constructed; showing window.");
            window.WindowState = WindowState.Normal;
            window.Show();
            window.Activate();
            StartupDiagnostics.Write("MainWindow.Show() and Activate() completed.");
        }
        catch (Exception ex)
        {
            StartupDiagnostics.ShowFatal(ex);
            Shutdown(1);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        StartupDiagnostics.WriteException("WPF dispatcher exception", e.Exception);
        e.Handled = true;
        try
        {
            MessageBox.Show(
                "Во время работы Tornex VPN произошла ошибка. Приложение записало подробности в журнал:" + Environment.NewLine +
                StartupDiagnostics.LogPath + Environment.NewLine + Environment.NewLine + e.Exception.Message,
                "Tornex VPN — ошибка", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch { }
    }
}
