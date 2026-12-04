using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using TornexVPN.Desktop.Core;

namespace TornexVPN.Desktop;

public sealed partial class App : Application
{
    private SecureProfileStore? _store;
    private SingBoxEngine? _engine;

    public override void Initialize()
    {
        StartupLog.Write("Этап 4/5: App.Initialize — начало загрузки App.axaml.");
        AvaloniaXamlLoader.Load(this);
        StartupLog.Write("App.Initialize — App.axaml успешно загружен.");
    }

    public override void OnFrameworkInitializationCompleted()
    {
        // Последний рубеж диагностики UI-исключений: вместо бесшумного выхода
        // записываем полный стек в %LOCALAPPDATA%\TornexVPN\startup.log.
        Dispatcher.UIThread.UnhandledException += (_, e) =>
        {
            StartupLog.Write("Необработанное исключение UI-потока Avalonia.", e.Exception);
            // Необработанные ошибки построения экранов и обработчиков ввода
            // логируются; локальная навигация сама показывает экран ошибки.
            e.Handled = true;
        };

        StartupLog.Write($"OnFrameworkInitializationCompleted: вход. ApplicationLifetime={ApplicationLifetime?.GetType().FullName ?? "<null>"}.");
        try
        {
            if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            {
                StartupLog.Write("ClassicDesktopLifetime обнаружен. Создание SecureProfileStore.");
                _store = new SecureProfileStore();
                StartupLog.Write($"SecureProfileStore создан. Каталог данных: {_store.DataDirectory}");

                _engine = new SingBoxEngine(_store.DataDirectory);
                StartupLog.Write("SingBoxEngine создан.");

                var snapshot = new AppSnapshot();
                StartupLog.Write("Создание MainWindow.");
                var window = new MainWindow(_store, _engine, snapshot);
                StartupLog.Write("Конструктор MainWindow завершился.");

                window.Opened += (_, _) => StartupLog.Write($"Событие MainWindow.Opened. IsVisible={window.IsVisible}; Bounds={window.Bounds}; ClientSize={window.ClientSize}.");
                window.Closed += (_, _) => StartupLog.Write("Событие MainWindow.Closed.");
                desktop.MainWindow = window;
                StartupLog.Write("MainWindow назначено в desktop.MainWindow.");

                desktop.Exit += async (_, _) =>
                {
                    StartupLog.Write("Получено событие desktop.Exit.");
                    if (_engine is not null)
                    {
                        try { await _engine.DisposeAsync(); }
                        catch (Exception ex) { StartupLog.Write("Ошибка закрытия VPN-движка", ex); }
                    }
                };

                base.OnFrameworkInitializationCompleted();
                StartupLog.Write($"base.OnFrameworkInitializationCompleted завершён. IsVisible={window.IsVisible}.");

                // Show the lightweight placeholder before building the full visual tree.
                // The old constructor built every control before the native window existed,
                // so a stall inside BuildShell looked like a silent process with no window.
                if (!window.IsVisible)
                {
                    StartupLog.Write("Окно ещё не видимо — выполняется явный Show().");
                    window.Show();
                }
                window.WindowState = Avalonia.Controls.WindowState.Normal;
                window.Activate();
                StartupLog.Write($"Show/Activate выполнены. IsVisible={window.IsVisible}; Bounds={window.Bounds}.");

                Dispatcher.UIThread.Post(() =>
                {
                    StartupLog.Write("UI callback: запуск построения основного интерфейса.");
                    if (window.InitializeShell())
                    {
                        window.SetStartupLoading();
                        StartupLog.Write("UI callback: интерфейс подготовлен; запуск загрузки хранилища.");
                        _ = LoadSnapshotAndInitializeWindowAsync(window, snapshot);
                    }
                    else
                    {
                        StartupLog.Write("UI callback: построение интерфейса завершилось ошибкой; загрузка хранилища пропущена.");
                    }
                }, DispatcherPriority.Background);
                return;
            }

            StartupLog.Write("ClassicDesktopLifetime не обнаружен; вызывается базовая инициализация без MainWindow.");
            base.OnFrameworkInitializationCompleted();
        }
        catch (Exception ex)
        {
            StartupLog.Write("Ошибка внутри OnFrameworkInitializationCompleted", ex);
            throw;
        }
    }

    private async Task LoadSnapshotAndInitializeWindowAsync(MainWindow window, AppSnapshot target)
    {
        try
        {
            StartupLog.Write("Окно создано. Чтение локального хранилища.");
            var loaded = await _store!.LoadAsync().ConfigureAwait(false);

            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                target.Nodes = loaded.Nodes;
                target.Subscriptions = loaded.Subscriptions;
                target.Settings = loaded.Settings;
                target.SelectedNodeId = loaded.SelectedNodeId;

                window.CompleteStartupLoad();
                StartupLog.Write($"Хранилище загружено. Серверов: {target.Nodes.Count}; подписок: {target.Subscriptions.Count}.");
                _ = window.RefreshSubscriptionsAfterStartupAsync();
            });
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось загрузить локальное хранилище", ex);
            try
            {
                await Dispatcher.UIThread.InvokeAsync(() => window.SetStartupError(ex.Message));
            }
            catch (Exception dispatchException)
            {
                StartupLog.Write("Не удалось показать сообщение об ошибке запуска", dispatchException);
            }
        }
    }
}
