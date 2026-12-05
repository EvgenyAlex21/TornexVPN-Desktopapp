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
    private MainWindow? _mainWindow;
    private readonly Queue<IReadOnlyList<string>> _pendingActivations = new();
    private bool _startupReady;

    public override void Initialize()
    {
        StartupLog.Write("Этап 4/5: App.Initialize — начало загрузки App.axaml.");
        AvaloniaXamlLoader.Load(this);
        StartupLog.Write("App.Initialize — App.axaml успешно загружен.");
    }

    public override void OnFrameworkInitializationCompleted()
    {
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
                _mainWindow = window;
                Program.ActivationReceived += OnActivationReceived;
                StartupLog.Write("MainWindow назначено в desktop.MainWindow.");

                desktop.Exit += async (_, _) =>
                {
                    StartupLog.Write("Получено событие desktop.Exit.");
                    Program.ActivationReceived -= OnActivationReceived;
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

    private void OnActivationReceived(IReadOnlyList<string> arguments)
    {
        Dispatcher.UIThread.Post(async () =>
        {
            if (!_startupReady || _mainWindow is null)
            {
                _pendingActivations.Enqueue(arguments);
                return;
            }
            try { await _mainWindow.ProcessActivationArgumentsAsync(arguments); }
            catch (Exception ex) { StartupLog.Write("Не удалось обработать внешнюю активацию Tornex", ex); }
        });
    }

    private async Task LoadSnapshotAndInitializeWindowAsync(MainWindow window, AppSnapshot target)
    {
        try
        {
            StartupLog.Write("Окно создано. Чтение локального хранилища.");
            var loaded = await _store!.LoadAsync().ConfigureAwait(false);
            StartupLog.SetRetentionHours(loaded.Settings.LogRetentionHours);
            string? killSwitchError = null;
            if (loaded.Settings.KillSwitchEnabled)
            {
                var selected = loaded.Nodes.FirstOrDefault(n => n.Id == loaded.SelectedNodeId);
                try
                {
                    // Restore WFP protection before any subscription refresh or autoconnect network work.
                    await _engine!.SetKillSwitchEnabledAsync(true, selected, loaded.Settings).ConfigureAwait(false);
                    StartupLog.Write("WFP Kill Switch восстановлен при запуске.");
                }
                catch (Exception wfpException)
                {
                    killSwitchError = wfpException.Message;
                    StartupLog.Write("Не удалось восстановить WFP Kill Switch при запуске", wfpException);
                }
            }

            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                target.Nodes = loaded.Nodes;
                target.Subscriptions = loaded.Subscriptions;
                target.Settings = loaded.Settings;
                target.SelectedNodeId = loaded.SelectedNodeId;

                window.CompleteStartupLoad();
                if (killSwitchError is not null) window.SetKillSwitchStartupError(killSwitchError);
                StartupLog.Write($"Хранилище загружено. Серверов: {target.Nodes.Count}; подписок: {target.Subscriptions.Count}.");
            });

            Dispatcher.UIThread.Post(async () =>
            {
                try
                {
                    _startupReady = true;
                    var explicitControlAction = Program.StartupArguments.Any(argument => ProtocolActivation.Parse(argument).ControlAction is not null);
                    await window.ProcessActivationArgumentsAsync(Program.StartupArguments);
                    while (_pendingActivations.Count > 0)
                    {
                        var activation = _pendingActivations.Dequeue();
                        explicitControlAction |= activation.Any(argument => ProtocolActivation.Parse(argument).ControlAction is not null);
                        await window.ProcessActivationArgumentsAsync(activation);
                    }
                    if (!explicitControlAction)
                        await window.RefreshSubscriptionsAfterStartupAsync();
                }
                catch (Exception activationException)
                {
                    StartupLog.Write("Ошибка обработки аргументов запуска/внешнего URI", activationException);
                    window.SetStartupError(activationException.Message);
                }
            });

            try
            {
                await WindowsSubscriptionTaskScheduler.SyncAsync(target);
            }
            catch (Exception schedulerException)
            {
                StartupLog.Write("Не удалось синхронизировать Windows Task Scheduler для подписок", schedulerException);
                await Dispatcher.UIThread.InvokeAsync(() =>
                    window.SetStartupError("Не удалось настроить автообновление подписок: " + schedulerException.Message));
            }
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
