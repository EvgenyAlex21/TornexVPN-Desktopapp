using System.Windows;
using TornexVPN.Desktop.Services;

namespace TornexVPN.Desktop;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args;
        var silent = args.Any(arg => arg.Equals("--silent", StringComparison.OrdinalIgnoreCase));

        try
        {
            if (args.Any(arg => arg.Equals("--disable-killswitch", StringComparison.OrdinalIgnoreCase)))
            {
                WfpKillSwitchService.Disable();
                if (!silent) MessageBox.Show("Фильтры Tornex Kill Switch удалены. Сетевой доступ Windows восстановлен.", "Tornex VPN — восстановление сети", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
            if (args.Any(arg => arg.Equals("--register-startup", StringComparison.OrdinalIgnoreCase)))
            {
                await WindowsStartupService.SetEnabledAsync(true);
                if (!silent) MessageBox.Show("Автозапуск Tornex зарегистрирован в Планировщике заданий.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
            if (args.Any(arg => arg.Equals("--unregister-startup", StringComparison.OrdinalIgnoreCase)))
            {
                await WindowsStartupService.SetEnabledAsync(false);
                if (!silent) MessageBox.Show("Автозапуск Tornex удалён.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
        }
        catch (Exception ex)
        {
            if (!silent) MessageBox.Show("Команда Tornex завершилась с ошибкой.\n\n" + ex.Message, "Tornex VPN — ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(2);
            return;
        }

        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }
}
