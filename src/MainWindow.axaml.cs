using System.Diagnostics;
using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Core.Engine;
using TornexVPN.Desktop.UI;

namespace TornexVPN.Desktop;

public sealed partial class MainWindow : Window
{
    private static Color Bg => Nx.Bg;
    private static Color Surface => Nx.Surface;
    private static Color SurfaceHigh => Nx.SurfaceHigh;
    private static Color Line => Nx.Line;
    private static Color Ink => Nx.Text;
    private static Color Muted => Nx.Muted;
    private static Color Violet => Nx.Violet;
    private static Color Cyan => Nx.Cyan;
    private static Color Green => Nx.Green;
    private static Color Amber => Nx.Amber;
    private static Color Red => Nx.Red;

    private readonly SecureProfileStore _store;
    private readonly SingBoxEngine _engine;
    private readonly SubscriptionClient _subscriptions = new();
    private readonly TrafficHistoryStore _history;
    private TrafficHistorySnapshot _historySnapshot = new();
    private bool _clockTickBusy;
    private bool _scheduleCheckBusy;
    private string? _subscriptionExpiryScheduleFingerprint;
    private int _expiryNotificationCheckRunning;
    private DateTimeOffset _lastAutoRefreshCheckUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastHistorySampleUtc = DateTimeOffset.MinValue;
    private long _lastTrafficReceivedBytes, _lastTrafficSentBytes;
    private long _pendingHistoryReceiveBytes, _pendingHistorySendBytes;
    private long _sessionReceivedBytes, _sessionSentBytes;
    private DateTimeOffset? _historySessionStartedAt;
    private string _historySessionServer = "Сервер";
    private readonly HashSet<string> _subscriptionsRefreshing = new(StringComparer.Ordinal);
    private string? _storeImportingUrl;
    private bool _bulkProbeRunning;
    private bool _bulkRefreshRunning;
    private int _bulkProbeComplete, _bulkProbeTotal;
    private int _bulkRefreshComplete, _bulkRefreshTotal;
    private readonly Dictionary<string, DateTimeOffset> _subscriptionRetryAfter = new(StringComparer.Ordinal);
    private ProgressBar? _bulkProgressBar;
    private TextBlock? _bulkProgressLabel;
    private readonly AppSnapshot _snapshot;
    private readonly StackPanel _pageHost = new() { Spacing = 16 };
    private readonly StackPanel _navHost = new() { Spacing = 8 };
    private readonly TextBlock _globalStatus = new() { FontSize = Nx.ScaleFont(11), FontWeight = FontWeight.SemiBold };
    private readonly TextBlock _messageLine = new() { FontSize = Nx.ScaleFont(12), Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap };
    private readonly Border _navContainer = new();
    private readonly Border _contentHost = new();
    private Grid? _shellRoot;
    private Control? _legacyView;
    private Grid? _overlayLayer;
    private TaskCompletionSource<object?>? _overlayCompletion;
    private readonly HashSet<string> _collapsedSubscriptions = new(StringComparer.Ordinal);
    private bool _portraitLayout;
    private ScrollViewer? _pageScrollViewer;
    private DispatcherTimer? _searchSaveTimer;
    private DispatcherTimer? _toastTimer;
    private Border? _toastHost;
    private bool _snapshotLoaded;
    private TextBlock? _toastText;
    private string _settingsSection = "overview";
    private NxHome? _home;
    private DispatcherTimer? _clock;
    private bool _homeCompact;
    private bool _probeRunning, _autoSelectRunning, _tunnelProbeRunning;
    private string? _probeNodeId;
    private string? _focusedNodeId;
    private string? _focusedSubscriptionId;
    private readonly Dictionary<string, string> _probeSummaries = new(StringComparer.Ordinal);
    private string? _tunnelProbeResult;
    private int _autoSelectProgress, _autoSelectTotal;
    private static readonly (string Id, string Label, string Icon)[] NavItems =
    [
        ("home", "Главная", Nx.Icons.Home), ("servers", "Серверы", Nx.Icons.Public), ("store", "Магазин", Nx.Icons.Store),
        ("routes", "Маршруты", Nx.Icons.Tune), ("settings", "Настройки", Nx.Icons.Settings)
    ];
    private string _page = "home";
    private string _serverSearch = "";
    private EngineStatus _engineStatus = EngineStatus.Offline;
    private bool _busy;
    private bool _windowActive = true;
    private bool _pingOnLaunchTriggered;
    private string? _startupError;
    private string? _killSwitchError;
    private TrayIcon? _trayIcon;
    private NativeMenuItem? _trayPauseItem;
    private NativeMenuItem? _trayDisconnectItem;
    private NativeMenuItem? _trayStatusItem;
    private TrafficSample? _lastTrafficSample;
    private bool _allowWindowClose;

    private const uint EsContinuous = 0x80000000;
    private const uint EsDisplayRequired = 0x00000002;

    [DllImport("user32.dll")]
    private static extern uint GetSysColor(int nIndex);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint SetThreadExecutionState(uint executionState);

    public MainWindow(SecureProfileStore store, SingBoxEngine engine, AppSnapshot snapshot, string? startupError = null)
    {
        StartupLog.Write("MainWindow: вход в конструктор.");
        InitializeComponent();
        WindowDecorations = Avalonia.Controls.WindowDecorations.Full;
        ExtendClientAreaToDecorationsHint = false;
        CanMinimize = true;
        CanMaximize = true;
        CanResize = true;
        ShowInTaskbar = true;
        DragDrop.SetAllowDrop(this, true);
        DragDrop.AddDragOverHandler(this, OnDragOver);
        DragDrop.AddDropHandler(this, OnDrop);
        StartupLog.Write("MainWindow: InitializeComponent завершён; drag-and-drop импорта включён.");

        _store = store;
        _history = new TrafficHistoryStore(store.DataDirectory);
        _ = LoadTrafficHistoryAsync();
        StartupLog.Write("MainWindow: SecureProfileStore назначен.");
        _engine = engine;
        StartupLog.Write("MainWindow: SingBoxEngine назначен.");
        _snapshot = snapshot;
        _startupError = startupError;
        _collapsedSubscriptions.UnionWith(snapshot.Settings.CollapsedSubscriptionIds ?? []);
        _page = snapshot.Settings.WindowsLastVisitedPage is "home" or "servers" or "store" or "routes" or "settings"
            ? snapshot.Settings.WindowsLastVisitedPage : "home";
        _settingsSection = string.IsNullOrWhiteSpace(snapshot.Settings.WindowsLastSettingsSection)
            ? "overview" : snapshot.Settings.WindowsLastSettingsSection;
        _serverSearch = snapshot.Settings.WindowsServerSearchQuery ?? string.Empty;
        _engineStatus = engine.Status;
        StartupLog.Write("MainWindow: зависимости и состояние назначены.");

        Title = "Tornex VPN";
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "tornex.ico");
            if (File.Exists(iconPath)) Icon = new WindowIcon(iconPath);
            else StartupLog.Write($"Иконка окна не найдена: {iconPath}");
        }
        catch (Exception ex) { StartupLog.Write("Не удалось загрузить иконку окна", ex); }
        Content = CreateStartupPlaceholder();
        _engine.StatusChanged += OnEngineStatusChanged;
        _engine.LogLine += OnEngineLogLine;
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        if (_startupError is not null)
            _messageLine.Text = "Хранилище не открыто: " + _startupError;
        StartupLog.Write("MainWindow: конструктор завершён; показано стартовое содержимое.");
    }

    private static Control CreateStartupPlaceholder()
    {
        var title = new TextBlock
        {
            Text = "Tornex VPN",
            FontSize = Nx.ScaleFont(28),
            FontWeight = FontWeight.Bold,
            Foreground = Brush(Ink),
            HorizontalAlignment = HorizontalAlignment.Center
        };
        var subtitle = new TextBlock
        {
            Text = "Инициализация интерфейса…",
            FontSize = Nx.ScaleFont(13),
            Foreground = Brush(Muted),
            HorizontalAlignment = HorizontalAlignment.Center
        };
        var stack = new StackPanel
        {
            Spacing = 10,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { title, subtitle }
        };
        return new Grid { Background = Brush(Bg), Children = { stack } };
    }

    /// <summary>
    /// Builds the full desktop interface only after the native window has been shown.
    /// This keeps startup failures visible and makes each initialization stage traceable.
    /// </summary>
    public bool InitializeShell()
    {
        StartupLog.Write("MainWindow.InitializeShell: начало построения интерфейса.");
        try
        {
            BuildShell();
            InitializeSystemTray();
            StartupLog.Write("MainWindow.InitializeShell: интерфейс и системный трей построены.");
            if (_startupError is not null)
                _messageLine.Text = "Хранилище не открыто: " + _startupError;
            return true;
        }
        catch (Exception ex)
        {
            StartupLog.Write("Ошибка построения интерфейса MainWindow", ex);
            Content = CreateStartupErrorContent(ex);
            return false;
        }
    }

    private static Control CreateStartupErrorContent(Exception ex)
    {
        var stack = new StackPanel
        {
            Margin = new Thickness(28),
            Spacing = 12,
            VerticalAlignment = VerticalAlignment.Center
        };
        stack.Children.Add(new TextBlock
        {
            Text = "Не удалось построить интерфейс Tornex VPN",
            FontSize = Nx.ScaleFont(22),
            FontWeight = FontWeight.Bold,
            Foreground = Brush(Red),
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = ex.Message,
            FontSize = Nx.ScaleFont(13),
            Foreground = Brush(Ink),
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = "Подробности записаны в startup.log в каталоге AppData\\Local\\TornexVPN.",
            FontSize = Nx.ScaleFont(11),
            Foreground = Brush(Muted),
            TextWrapping = TextWrapping.Wrap
        });
        return new Grid { Background = Brush(Bg), Children = { stack } };
    }

    public void SetStartupLoading()
    {
        _messageLine.Text = "Загрузка защищённого хранилища…";
        RenderCurrentPage();
    }

    /// <summary>Called after App has loaded the encrypted profile vault.</summary>
    public void CompleteStartupLoad()
    {
        _startupError = null;
        _snapshotLoaded = true;
        _collapsedSubscriptions.Clear();
        _collapsedSubscriptions.UnionWith(_snapshot.Settings.CollapsedSubscriptionIds ?? []);
        _page = _snapshot.Settings.WindowsLastVisitedPage is "home" or "servers" or "store" or "routes" or "settings"
            ? _snapshot.Settings.WindowsLastVisitedPage : "home";
        _settingsSection = string.IsNullOrWhiteSpace(_snapshot.Settings.WindowsLastSettingsSection)
            ? "overview" : _snapshot.Settings.WindowsLastSettingsSection;
        _serverSearch = _snapshot.Settings.WindowsServerSearchQuery ?? string.Empty;
        if (PopulateKnownStoreDescriptions())
            _ = SaveSnapshotAsync();
        _messageLine.Text = "Локальное хранилище загружено.";
        UpdateTrayMenu();
        RenderCurrentPage();
        ShowToast("Настройки и состояние интерфейса восстановлены");
        CheckSubscriptionExpiryNotifications();
    }

    /// <summary>Keep the window visible and show a useful message if startup loading fails.</summary>
    public void SetStartupError(string error)
    {
        _startupError = error;
        _messageLine.Text = "Хранилище не открыто: " + error;
        RenderCurrentPage();
    }

    public void SetKillSwitchStartupError(string error)
    {
        _killSwitchError = error;
        _messageLine.Text = "ВНИМАНИЕ: WFP Kill Switch не активирован: " + error;
        RenderCurrentPage();
    }

    public async Task RefreshSubscriptionsAfterStartupAsync()
    {
        var settings = _snapshot.Settings;
        if (settings.KillSwitchEnabled)
        {
            if (!_engine.KillSwitchIsActive)
            {
                _messageLine.Text = "Сетевые действия приостановлены: WFP Kill Switch запрошен, но фильтры не активны. Проверьте права администратора и состояние WFP.";
                RenderCurrentPage();
                return;
            }

            if (settings.AutoConnectOnLaunch && GetConnectionTarget() is not null)
                await ToggleConnectionAsync();

            if (_engine.Status.State != TunnelState.Running)
            {
                _messageLine.Text = "WFP Kill Switch активен. Подключитесь к VPN, чтобы разрешить обновление подписок и проверку серверов.";
                RenderCurrentPage();
                return;
            }
        }

        await RefreshSubscriptionsOnLaunchAsync();

        if (!_pingOnLaunchTriggered && settings.PingOnLaunch)
        {
            _pingOnLaunchTriggered = true;
            var hasActiveNodes = GetActiveNodes().Count > 0;
            if (hasActiveNodes)
                await ProbeAllServersAsync(showCompletion: false);
        }

        if (!settings.KillSwitchEnabled && settings.AutoConnectOnLaunch && GetConnectionTarget() is not null)
            await ToggleConnectionAsync();
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        var acceptsFiles = e.DataTransfer.Formats.Contains(DataFormat.File);
        var acceptsText = e.DataTransfer.Formats.Contains(DataFormat.Text);
        e.DragEffects = acceptsFiles || acceptsText ? DragDropEffects.Copy : DragDropEffects.None;
    }

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        e.DragEffects = DragDropEffects.Copy;
        try
        {
            if (e.DataTransfer.Formats.Contains(DataFormat.File))
            {
                var files = e.DataTransfer.TryGetFiles()?.OfType<IStorageFile>().Take(10).ToArray() ?? [];
                if (files.Length == 0)
                {
                    await ShowMessageAsync("Импорт перетаскиванием", "Не удалось получить локальные файлы.");
                    return;
                }

                var imported = 0;
                var failures = new List<string>();
                foreach (var file in files)
                {
                    try
                    {
                        await ImportFromPathAsync(file.Path.LocalPath);
                        imported++;
                    }
                    catch (Exception ex)
                    {
                        failures.Add(file.Name + ": " + ex.Message);
                    }
                }

                if (files.Length > 1 || failures.Count > 0)
                {
                    var details = failures.Count == 0 ? "Все файлы обработаны." : string.Join(Environment.NewLine, failures.Take(5));
                    await ShowMessageAsync("Импорт перетаскиванием", $"Обработано файлов: {imported}/{files.Length}.{Environment.NewLine}{details}");
                }
                return;
            }

            if (e.DataTransfer.Formats.Contains(DataFormat.Text))
            {
                var text = e.DataTransfer.TryGetText()?.Trim();
                if (!string.IsNullOrWhiteSpace(text)) await ImportTextAsync(text, "перетаскивания текста");
            }
        }
        catch (Exception ex)
        {
            StartupLog.Write("Ошибка импорта перетаскиваемого содержимого", ex);
            await ShowMessageAsync("Импорт перетаскиванием", ex.Message);
        }
    }

    private async Task ImportFromPathAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException("Файл импорта не найден.", path);

        var extension = Path.GetExtension(path).ToLowerInvariant();
        if (extension == ".nxb")
        {
            await ImportBackupFromPathAsync(path);
            return;
        }
        if (extension is ".png" or ".jpg" or ".jpeg" or ".bmp")
        {
            var payload = await Task.Run(() => QrImageDecoder.DecodeFile(path));
            await ImportTextAsync(payload, "QR · " + Path.GetFileName(path));
            return;
        }
        var info = new FileInfo(path);
        if (info.Length is < 1 or > 1_500_000)
            throw new InvalidDataException("Размер файла профиля должен быть от 1 байта до 1,5 МБ.");
        var text = await File.ReadAllTextAsync(path, new UTF8Encoding(false, true));
        await ImportTextAsync(text, Path.GetFileName(path));
    }

    private void InitializeSystemTray()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "tornex.ico");
            if (!File.Exists(iconPath))
            {
                StartupLog.Write("Системный трей не создан: Assets/tornex.ico не найден.");
                return;
            }

            var menu = new NativeMenu();
            var open = new NativeMenuItem("Открыть TornexVPN");
            open.Click += (_, _) => ShowMainWindow();
            _trayPauseItem = new NativeMenuItem("Пауза TornexVPN");
            _trayPauseItem.Click += async (_, _) => await TogglePauseResumeFromTrayAsync();
            _trayDisconnectItem = new NativeMenuItem("Отключить TornexVPN");
            _trayDisconnectItem.Click += async (_, _) => await DisconnectFromTrayAsync();
            var exit = new NativeMenuItem("Выход из TornexVPN");
            exit.Click += async (_, _) => await ExitFromTrayAsync();
            _trayStatusItem = new NativeMenuItem("VPN отключён") { IsEnabled = false };
            menu.Items.Add(_trayStatusItem);
            menu.Items.Add(new NativeMenuItemSeparator());
            menu.Items.Add(open);
            menu.Items.Add(new NativeMenuItemSeparator());
            menu.Items.Add(_trayPauseItem);
            menu.Items.Add(_trayDisconnectItem);
            menu.Items.Add(new NativeMenuItemSeparator());
            menu.Items.Add(exit);

            _trayIcon = new TrayIcon
            {
                Icon = new WindowIcon(iconPath),
                ToolTipText = "Tornex VPN — отключено",
                Menu = menu,
                IsVisible = true
            };
            _trayIcon.Clicked += (_, _) => ShowMainWindow();
            var icons = new TrayIcons();
            icons.Add(_trayIcon);
            TrayIcon.SetIcons(Application.Current!, icons);
            UpdateTrayMenu();
            StartupLog.Write("Системный трей Tornex активирован.");
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось создать системный трей", ex);
        }
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_allowWindowClose) return;
        CaptureCurrentPageUiState();
        if (_snapshotLoaded) _ = SaveSnapshotAsync();
        if (!_snapshot.Settings.MinimizeToTray || _trayIcon is null) return;

        e.Cancel = true;
        ShowInTaskbar = false;
        Hide();
        _messageLine.Text = "TornexVPN скрыт в системном трее. Для полного выхода используйте меню значка.";
        StartupLog.Write("Окно скрыто в системный трей по команде закрытия; процесс остаётся доступен из меню трея.");
    }

    private void ShowMainWindow()
    {
        if (!IsVisible) Show();
        WindowState = WindowState.Normal;
        ShowInTaskbar = true;
        Activate();
    }

    private async Task TogglePauseResumeFromTrayAsync()
    {
        try
        {
            if (_engineStatus.State == TunnelState.Running)
                await _engine.PauseAsync();
            else if (_engineStatus.State == TunnelState.Paused)
            {
                if (await EnsureNoCompetingVpnConnectionsAsync())
                    await _engine.ResumeAsync();
            }
            else
                await ShowMessageAsync("Управление VPN", "Пауза доступна только для активного или приостановленного подключения.");
        }
        catch (Exception ex) { StartupLog.Write("Команда паузы/возобновления из системного трея завершилась ошибкой", ex); }
        UpdateTrayMenu();
    }

    private async Task DisconnectFromTrayAsync()
    {
        try
        {
            if (_engineStatus.State != TunnelState.Disconnected)
                await _engine.DisconnectAsync();
        }
        catch (Exception ex) { StartupLog.Write("Отключение из системного трея завершилось ошибкой", ex); }
        UpdateTrayMenu();
    }

    private async Task ExitFromTrayAsync()
    {
        CaptureCurrentPageUiState();
        await SaveSnapshotAsync();
        if (_engine.KillSwitchIsActive)
        {
            var confirmed = await ConfirmAsync("Отключить защиту и выйти?",
                "При выходе WFP Kill Switch будет снят вместе с процессом Tornex. VPN-туннель также будет закрыт. Продолжить?");
            if (!confirmed) return;
        }
        _allowWindowClose = true;
        _trayIcon?.Dispose();
        Close();
    }

    private static string FormatRate(long bytesPerSecond)
    {
        var value = Math.Max(0, bytesPerSecond);
        return value >= 1_048_576 ? $"{value / 1_048_576d:0.0} MB/s" : value >= 1024 ? $"{value / 1024d:0.0} KB/s" : $"{value} B/s";
    }

    private void UpdateTrayMenu()
    {
        if (_trayIcon is null) return;
        var state = _engineStatus.State;
        var active = state is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting;
        if (_trayPauseItem is not null)
        {
            _trayPauseItem.Header = state == TunnelState.Paused ? "Возобновить TornexVPN" : "Пауза TornexVPN";
            _trayPauseItem.IsEnabled = state is TunnelState.Running or TunnelState.Paused;
        }
        if (_trayDisconnectItem is not null) _trayDisconnectItem.IsEnabled = active;
        var label = state switch
        {
            TunnelState.Running => "подключено",
            TunnelState.Paused => "приостановлено",
            TunnelState.Starting => "подключение",
            TunnelState.Reconnecting => "восстановление",
            TunnelState.Failed => "ошибка",
            _ => "отключено"
        };
        var speed = _snapshot.Settings.ShowSpeedInNotification && state == TunnelState.Running && _lastTrafficSample is { } sample
            ? $" · ↓ {FormatRate(sample.ReceiveBytesPerSecond)} ↑ {FormatRate(sample.SendBytesPerSecond)}"
            : string.Empty;
        _trayIcon.ToolTipText = "TornexVPN — " + label + speed;
        if (_trayStatusItem is not null) _trayStatusItem.Header = "VPN: " + label + speed;
    }

    /// <summary>Handles the exact Android-compatible URI actions after the vault has loaded.</summary>
    public async Task ProcessActivationArgumentsAsync(IReadOnlyList<string> arguments)
    {
        foreach (var argument in arguments.Where(x => !string.IsNullOrWhiteSpace(x)))
        {
            try
            {
                if (argument.Equals("--show", StringComparison.OrdinalIgnoreCase))
                {
                    ShowMainWindow();
                    continue;
                }
                if (File.Exists(argument))
                {
                    ShowMainWindow();
                    await ImportFromPathAsync(argument);
                    continue;
                }

                var activation = ProtocolActivation.Parse(argument);
                if (activation.ImportText is not null || activation.ControlAction is not null)
                    ShowMainWindow();
                if (!string.IsNullOrWhiteSpace(activation.ImportText))
                    await ImportTextAsync(activation.ImportText, "внешней ссылки");
                if (activation.ControlAction is { } action)
                {
                    switch (action)
                    {
                        case "start":
                            if (_engineStatus.State == TunnelState.Paused)
                            {
                                if (await EnsureNoCompetingVpnConnectionsAsync()) await _engine.ResumeAsync();
                            }
                            else if (_engineStatus.State is TunnelState.Disconnected or TunnelState.Failed) await ToggleConnectionAsync();
                            break;
                        case "stop": await _engine.DisconnectAsync(); break;
                        case "restart": await RestartVpnAsync(); break;
                        case "update": await RefreshAllSubscriptionsAsync(); break;
                        case "toggle": await ToggleConnectionAsync(); break;
                    }
                }
            }
            catch (Exception ex)
            {
                StartupLog.Write("Не удалось обработать URI/файл активации: " + argument, ex);
                await ShowMessageAsync("Внешняя команда Tornex", ex.Message);
            }
        }
    }

    private void BuildShell()
    {
        StartupLog.Write("BuildShell: применение палитры и адаптивная оболочка.");
        ApplyThemeFromSettings();
        Background = Nx.B(Nx.Bg);

        _windowActive = true;
        Activated += (_, _) => { _windowActive = true; UpdateDisplayAwakeRequest(); };
        Deactivated += (_, _) => { _windowActive = false; UpdateDisplayAwakeRequest(); };
        Closing += OnWindowClosing;
        Closed += (_, _) =>
        {
            _windowActive = false;
            UpdateDisplayAwakeRequest(forceRelease: true);
            _engine.StatusChanged -= OnEngineStatusChanged;
            _engine.LogLine -= OnEngineLogLine;
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            _trayIcon?.Dispose();
            _trayIcon = null;
        };

        _shellRoot = new Grid { Background = Nx.B(Nx.Bg) };
        Grid.SetColumn(_navContainer, 0);
        _shellRoot.Children.Add(_navContainer);
        Grid.SetColumn(_contentHost, 1);
        _shellRoot.Children.Add(_contentHost);

        _pageHost.HorizontalAlignment = HorizontalAlignment.Stretch;
        _pageHost.MaxWidth = 1040;
        var pageFrame = new Border
        {
            MaxWidth = 1040,
            HorizontalAlignment = HorizontalAlignment.Center,
            Child = _pageHost
        };
        var scroll = new ScrollViewer
        {
            Content = pageFrame,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Margin = new Thickness(20, 14, 20, 24)
        };
        _pageScrollViewer = scroll;
        _legacyView = scroll;
        _contentHost.Child = scroll;
        Content = _shellRoot;

        UpdateResponsiveShell(force: true);
        _toastText = Nx.Label(string.Empty, 12, Colors.White, FontWeight.SemiBold, wrap: true);
        _toastHost = new Border
        {
            IsVisible = false,
            MaxWidth = 420,
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(12, 14, 18, 0),
            Padding = new Thickness(14, 10),
            CornerRadius = new CornerRadius(12),
            Background = Nx.B(Nx.SurfaceHigh),
            BorderBrush = Nx.B(Nx.Line),
            BorderThickness = new Thickness(1),
            Child = _toastText
        };
        Grid.SetRow(_toastHost, 0);
        Grid.SetColumn(_toastHost, _portraitLayout ? 0 : 1);
        _toastHost.ZIndex = 100;
        _shellRoot.Children.Add(_toastHost);
        SizeChanged += (_, _) =>
        {
            var oldPortrait = _portraitLayout;
            UpdateResponsiveShell();
            if (oldPortrait != _portraitLayout)
                RenderCurrentPage();
        };

        _clock = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _clock.Tick += async (_, _) =>
        {
            if (_clockTickBusy) return;
            _clockTickBusy = true;
            try
            {
                _home?.Tick();
                if (_engineStatus.State == TunnelState.Running && _engine.Traffic is { } monitor)
                {
                    var sample = await monitor.SampleAsync();
                    if (sample is not null)
                    {
                        var deltaDown = Math.Max(0, sample.ReceivedBytes >= _lastTrafficReceivedBytes
                            ? sample.ReceivedBytes - _lastTrafficReceivedBytes : sample.ReceivedBytes);
                        var deltaUp = Math.Max(0, sample.SentBytes >= _lastTrafficSentBytes
                            ? sample.SentBytes - _lastTrafficSentBytes : sample.SentBytes);
                        _lastTrafficReceivedBytes = sample.ReceivedBytes;
                        _lastTrafficSentBytes = sample.SentBytes;
                        _lastTrafficSample = sample;
                        UpdateTrayMenu();
                        _pendingHistoryReceiveBytes += deltaDown;
                        _pendingHistorySendBytes += deltaUp;
                        _sessionReceivedBytes += deltaDown;
                        _sessionSentBytes += deltaUp;

                        _home?.UpdateTraffic(new TrafficUiState
                        {
                            Available = true, Source = "clash-api",
                            ReceivedBytes = sample.ReceivedBytes, SentBytes = sample.SentBytes,
                            ReceiveBytesPerSecond = sample.ReceiveBytesPerSecond, SendBytesPerSecond = sample.SendBytesPerSecond
                        });

                        var now = DateTimeOffset.UtcNow;
                        if (now - _lastHistorySampleUtc >= TimeSpan.FromMinutes(5))
                        {
                            await _history.AppendSampleAsync(new TrafficHistorySample
                            {
                                At = now, ReceivedBytes = _pendingHistoryReceiveBytes, SentBytes = _pendingHistorySendBytes,
                                ReceiveBytesPerSecond = sample.ReceiveBytesPerSecond, SendBytesPerSecond = sample.SendBytesPerSecond
                            });
                            _pendingHistoryReceiveBytes = 0;
                            _pendingHistorySendBytes = 0;
                            _lastHistorySampleUtc = now;
                            _historySnapshot = await _history.LoadAsync();
                            if (_page == "settings" && _settingsSection == "statistics") RenderCurrentPage();
                        }
                    }
                }
                var checkNow = DateTimeOffset.UtcNow;
                if (checkNow - _lastAutoRefreshCheckUtc >= TimeSpan.FromMinutes(1))
                {
                    _lastAutoRefreshCheckUtc = checkNow;
                    _ = RunScheduledRefreshSafelyAsync();
                }
            }
            catch (Exception ex) { StartupLog.Write("Ошибка фонового обновления статистики/подписок", ex); }
            finally { _clockTickBusy = false; }
        };
        _clock.Start();
        Navigate(_page);
        UpdateGlobalStatus();
        UpdateDisplayAwakeRequest();
        StartupLog.Write("BuildShell: оболочка готова.");
    }

    /// <summary>
    /// Навигация во всех размерах окна повторяет Android: одна нижняя панель из пяти разделов.
    /// Ширина панели ограничена шириной основного содержимого, чтобы интерфейс не растягивался на весь монитор.
    /// </summary>
    private void UpdateResponsiveShell(bool force = false)
    {
        if (_shellRoot is null) return;

        var width = ClientSize.Width > 0 ? ClientSize.Width : Bounds.Width;
        if (width <= 0) width = 540;

        var layoutChanged = !_portraitLayout;
        _portraitLayout = true;

        _navContainer.Width = Math.Clamp(width - 28, 220, 760);
        _navContainer.MaxWidth = 760;
        _navContainer.HorizontalAlignment = HorizontalAlignment.Center;
        _navContainer.VerticalAlignment = VerticalAlignment.Bottom;

        if (!force && !layoutChanged)
        {
            if (_toastHost is not null)
            {
                Grid.SetColumn(_toastHost, 0);
                Grid.SetColumnSpan(_toastHost, 1);
            }
            return;
        }

        _shellRoot.ColumnDefinitions.Clear();
        _shellRoot.RowDefinitions.Clear();
        _shellRoot.ColumnDefinitions.Add(new ColumnDefinition(1, GridUnitType.Star));
        _shellRoot.RowDefinitions.Add(new RowDefinition(1, GridUnitType.Star));
        _shellRoot.RowDefinitions.Add(new RowDefinition(GridLength.Auto));

        Grid.SetRow(_contentHost, 0);
        Grid.SetColumn(_contentHost, 0);
        Grid.SetRow(_navContainer, 1);
        Grid.SetColumn(_navContainer, 0);

        if (_toastHost is not null)
        {
            Grid.SetRow(_toastHost, 0);
            Grid.SetColumn(_toastHost, 0);
            Grid.SetColumnSpan(_toastHost, 1);
        }
        RebuildNav();
    }

    private string CurrentPageScrollKey(string? page = null)
    {
        var target = page ?? _page;
        return target == "settings" ? "settings:" + _settingsSection : target;
    }

    private void CaptureCurrentPageUiState()
    {
        var key = CurrentPageScrollKey();
        var offset = _page == "home" ? _home?.ScrollOffset : _pageScrollViewer?.Offset.Y;
        if (offset is { } value && double.IsFinite(value))
            _snapshot.Settings.WindowsPageScrollOffsets[key] = Math.Clamp(value, 0, 1_000_000);
        _snapshot.Settings.WindowsLastVisitedPage = _page;
        _snapshot.Settings.WindowsLastSettingsSection = _settingsSection;
        _snapshot.Settings.WindowsServerSearchQuery = _serverSearch;
        _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
    }

    private void RestorePageUiState(string page)
    {
        var offset = _snapshot.Settings.WindowsPageScrollOffsets.GetValueOrDefault(CurrentPageScrollKey(page));
        if (page == "home")
        {
            _home?.RestoreScrollOffset(offset);
            return;
        }
        if (_pageScrollViewer is null) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (_pageScrollViewer is null) return;
            var max = Math.Max(0, _pageScrollViewer.Extent.Height - _pageScrollViewer.Viewport.Height);
            _pageScrollViewer.Offset = new Vector(_pageScrollViewer.Offset.X, Math.Clamp(offset, 0, max));
        }, DispatcherPriority.Background);
    }

    private void ScheduleUiStateSave()
    {
        _searchSaveTimer ??= new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
        _searchSaveTimer.Stop();
        _searchSaveTimer.Tick -= OnSearchSaveTimerTick;
        _searchSaveTimer.Tick += OnSearchSaveTimerTick;
        _searchSaveTimer.Start();
    }

    private void OnSearchSaveTimerTick(object? sender, EventArgs e)
    {
        _searchSaveTimer?.Stop();
        _snapshot.Settings.WindowsServerSearchQuery = _serverSearch;
        _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
        _ = SaveSnapshotAsync();
    }

    private void ShowToast(string message, bool isError = false)
    {
        if (_toastHost is null || _toastText is null)
        {
            _messageLine.Text = message;
            return;
        }
        _toastText.Text = message;
        _toastHost.Background = Nx.B(isError ? Nx.A(Nx.Red, 0.18) : Nx.SurfaceHigh);
        _toastHost.BorderBrush = Nx.B(isError ? Nx.A(Nx.Red, 0.65) : Nx.A(Nx.Cyan, 0.45));
        _toastHost.IsVisible = true;
        _toastTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
        _toastTimer.Stop();
        _toastTimer.Tick -= OnToastTimerTick;
        _toastTimer.Tick += OnToastTimerTick;
        _toastTimer.Start();
    }

    private void OnToastTimerTick(object? sender, EventArgs e)
    {
        _toastTimer?.Stop();
        if (_toastHost is not null) _toastHost.IsVisible = false;
    }

    private void ApplyThemeFromSettings()
    {
        Nx.ApplyFontScale(_snapshot.Settings.UiFontScale);
        _globalStatus.FontSize = Nx.ScaleFont(11);
        _messageLine.FontSize = Nx.ScaleFont(12);
        var mode = _snapshot.Settings.ThemeMode ?? "dark";
        var systemDark = ActualThemeVariant != Avalonia.Styling.ThemeVariant.Light;
        Nx.ApplyPalette(mode switch { "light" => false, "system" => systemDark, _ => true }, mode);
        if (OperatingSystem.IsWindows() && _snapshot.Settings.MaterialYouEnabled && (mode is "system" or "dark" or "light"))
        {
            try
            {
                var value = GetSysColor(13); 
                Nx.ApplySystemAccent(Color.FromRgb((byte)(value & 0xFF), (byte)((value >> 8) & 0xFF), (byte)((value >> 16) & 0xFF)));
            }
            catch (Exception ex) { StartupLog.Write("Не удалось применить системный цвет Windows", ex); }
        }
        Background = Nx.B(Nx.Bg);
        if (_shellRoot is not null) _shellRoot.Background = Nx.B(Nx.Bg);
    }

    private void RebuildNav()
    {
        var index = Array.FindIndex(NavItems, x => x.Id == _page);
        var items = NavItems.Select(x => new Nx.NavItem(x.Label, x.Icon)).ToList();
        Action<int> select = i =>
        {
            if (i < 0 || i >= NavItems.Length) return;
            RequestNavigate(NavItems[i].Id);
        };
        _navContainer.Child = Nx.BottomNav(items, Math.Max(0, index), select);
    }

    private bool ExtraBool(string key, bool fallback) =>
        _snapshot.Settings.AdditionalAndroidSettings?[key] is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<bool>(out var b) ? b : fallback;

    private string ExtraString(string key, string fallback) =>
        _snapshot.Settings.AdditionalAndroidSettings?[key] is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<string>(out var t) ? t : fallback;

    private static IImage? LoadLogo()
    {
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Assets", "tornex_logo.webp");
            if (File.Exists(path)) return new Avalonia.Media.Imaging.Bitmap(path);
        }
        catch { }
        return null;
    }

    private void RequestNavigate(string page)
    {
        StartupLog.Write($"Навигация запрошена: '{page}'. Переход будет выполнен после завершения текущего события ввода.");
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                Navigate(page);
            }
            catch (Exception ex)
            {
                StartupLog.Write($"Критическая ошибка при переходе в раздел '{page}'.", ex);
                try
                {
                    _messageLine.Text = $"Не удалось открыть раздел «{page}»: {ex.Message}";
                    if (_legacyView is not null) _contentHost.Child = _legacyView;
                }
                catch (Exception recoveryEx)
                {
                    StartupLog.Write("Не удалось восстановить содержимое окна после ошибки навигации.", recoveryEx);
                }
            }
        }, DispatcherPriority.Background);
    }

    private void Navigate(string page)
    {
        StartupLog.Write($"NAV[00] вход: page='{page}', current='{_page}', nodes={_snapshot.Nodes?.Count ?? -1}, subscriptions={_snapshot.Subscriptions?.Count ?? -1}.");
        CaptureCurrentPageUiState();
        if (_page == "servers" && page != "servers")
        {
            _focusedNodeId = null;
            _focusedSubscriptionId = null;
        }
        _page = page;
        _snapshot.Settings.WindowsLastVisitedPage = page;
        _snapshot.Settings.WindowsLastSettingsSection = _settingsSection;
        if (page == "servers") _serverSearch = _snapshot.Settings.WindowsServerSearchQuery ?? string.Empty;
        RebuildNav();
        try
        {
            StartupLog.Write($"NAV[01] ApplyThemeFromSettings: начало ({page}).");
            ApplyThemeFromSettings();
            StartupLog.Write($"NAV[02] ApplyThemeFromSettings: завершено ({page}).");

            var accent = _engineStatus.State switch
            {
                TunnelState.Running => Nx.Green,
                TunnelState.Starting or TunnelState.Reconnecting => Nx.Amber,
                TunnelState.Failed => Nx.Red,
                _ => Nx.Violet
            };
            StartupLog.Write($"NAV[03] вычислен цвет состояния ({page}).");
            _contentHost.Background = Nx.AccentWash(accent);
            StartupLog.Write($"NAV[04] фон контента установлен ({page}).");

            if (page == "home")
            {
                _homeCompact = false;
                StartupLog.Write("NAV[HOME-1] создание NxHome.");
                var nextHome = new NxHome(CreateHomeContext());
                StartupLog.Write("NAV[HOME-2] NxHome создан; Build начинается.");
                var nextView = nextHome.Build();
                StartupLog.Write("NAV[HOME-3] NxHome.Build завершён.");
                _home = nextHome;
                _contentHost.Child = nextView;
                StartupLog.Write("NAV[HOME-4] View главной назначен.");
            }
            else
            {
                _home = null;
                StartupLog.Write($"NAV[05] очистка pageHost; текущих элементов={_pageHost.Children.Count}.");
                _pageHost.Children.Clear();
                StartupLog.Write($"NAV[06] pageHost очищен; построение '{page}'.");
                switch (page)
                {
                    case "servers":
                        StartupLog.Write("PAGE[servers:0] BuildServersPage вход.");
                        BuildServersPage();
                        StartupLog.Write($"PAGE[servers:9] BuildServersPage выход; controls={_pageHost.Children.Count}.");
                        break;
                    case "store":
                        StartupLog.Write("PAGE[store:0] BuildStorePage вход.");
                        BuildStorePage();
                        StartupLog.Write($"PAGE[store:9] BuildStorePage выход; controls={_pageHost.Children.Count}.");
                        break;
                    case "routes":
                        StartupLog.Write("PAGE[routes:0] BuildRoutesPage вход.");
                        BuildRoutesPage();
                        StartupLog.Write($"PAGE[routes:9] BuildRoutesPage выход; controls={_pageHost.Children.Count}.");
                        break;
                    case "settings":
                        StartupLog.Write($"PAGE[settings:0] BuildSettingsPage вход; section='{_settingsSection}'.");
                        BuildSettingsPage();
                        StartupLog.Write($"PAGE[settings:9] BuildSettingsPage выход; controls={_pageHost.Children.Count}.");
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(page), page, "Неизвестный раздел интерфейса.");
                }
                StartupLog.Write($"NAV[07] назначение legacy view; childType={_legacyView?.GetType().FullName ?? "<null>"}.");
                _contentHost.Child = _legacyView;
                StartupLog.Write("NAV[08] legacy view назначен.");
            }

            StartupLog.Write($"NAV[09] RebuildNav вход ({page}).");
            RebuildNav();
            StartupLog.Write($"NAV[10] RebuildNav выход ({page}).");
            if (_contentHost.Child is { } pageContent) Nx.AnimateIn(pageContent, 230, 9);
            RestorePageUiState(page);
            if (_snapshotLoaded) _ = SaveSnapshotAsync();
            StartupLog.Write($"Navigate: раздел '{page}' построен с плавным появлением.");
        }
        catch (Exception ex)
        {
            StartupLog.Write($"Ошибка построения раздела '{page}'", ex);
            _home = null;
            try
            {
                StartupLog.Write($"NAV[ERR-1] восстановление экрана ошибки для '{page}'.");
                _pageHost.Children.Clear();
                _pageHost.Children.Add(Nx.Label("Не удалось открыть раздел", 21, Nx.Red, FontWeight.Bold, wrap: true));
                _pageHost.Children.Add(Nx.Label($"Раздел: {page}\n{ex.GetType().Name}: {ex.Message}", 13, Nx.Text, wrap: true));
                _pageHost.Children.Add(ActionButton("Повторить", () => RequestNavigate(page), true));
                if (_legacyView is not null) _contentHost.Child = _legacyView;
                RebuildNav();
                StartupLog.Write($"NAV[ERR-2] экран ошибки восстановлен для '{page}'.");
            }
            catch (Exception recoveryEx)
            {
                StartupLog.Write($"Не удалось показать экран ошибки раздела '{page}'.", recoveryEx);
                _contentHost.Child = new Border
                {
                    Padding = new Thickness(24),
                    Background = Nx.B(Nx.Surface),
                    Child = new StackPanel
                    {
                        Spacing = 10,
                        Children =
                        {
                            Nx.Label("Ошибка открытия раздела", 20, Nx.Red, FontWeight.Bold, wrap: true),
                            Nx.Label($"{page}: {ex.Message}\nДополнительная ошибка: {recoveryEx.Message}", 12, Nx.Text, wrap: true)
                        }
                    }
                };
            }
        }
    }

    private HomeContext CreateHomeContext()
    {
        var selected = SelectedNode();
        return new HomeContext
        {
            Snapshot = _snapshot,
            Status = _engineStatus,
            Message = _engineStatus.Message,
            DisplayNodeId = null,
            ProbeSummary = selected is null ? null : _probeSummaries.GetValueOrDefault(selected.Id) ?? selected.LastProbeStatus,
            SelectedPingMs = selected?.LastLatencyMs,
            SelectedTunnelPingMs = selected?.LastTunnelLatencyMs,
            SelectedProbeRunning = selected is not null && _probeRunning && _probeNodeId == selected.Id,
            AutoSelectRunning = _autoSelectRunning,
            AutoSelectProgress = _autoSelectProgress,
            AutoSelectTotal = _autoSelectTotal,
            AutoSelectAvailable = GetActiveNodes().Count > 0,
            ScrollLongNames = _snapshot.Settings.ScrollLongNames,
            ConnectionStyle = _snapshot.Settings.ConnectionStyle,
            PinConnectionButton = _snapshot.Settings.PinConnectionButton,
            ShowMemoryMonitor = _snapshot.Settings.ShowMemoryMonitor,
            ForceCompact = _homeCompact,
            OnConnect = () => _ = ToggleConnectionAsync(),
            OnAutoSelect = () => _ = AutoSelectServerAsync(),
            OnImport = () => RunUiAction(AddConnectionDialogAsync, "Добавление подключения"),
            OnImportFile = () => _ = ImportFromFileAsync(),
            OnOpenServers = () => OpenServersFromHome(null, null),
            OnOpenSelectedServer = node => OpenServersFromHome(node, null),
            OnOpenSubscription = subscriptionId => OpenServersFromHome(null, subscriptionId),
            OnProbeSelected = () => _ = ProbeSelectedAsync(),
            OnExportSelected = () => _ = ExportSelectedConfigAsync()
        };
    }

    private void OpenServersFromHome(NodeProfile? node, string? subscriptionId)
    {
        _focusedNodeId = node?.Id;
        _focusedSubscriptionId = subscriptionId ?? node?.SubscriptionId ??
            (node is null ? null : _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(node.Id, StringComparer.Ordinal))?.Id);
        _serverSearch = string.Empty;
        _snapshot.Settings.WindowsServerSearchQuery = string.Empty;

        _snapshot.Settings.ServerProtocolFilter = "all";
        _snapshot.Settings.ServerPingFilter = "all";
        _snapshot.Settings.WindowsServerSearchQuery = _serverSearch;
        _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
        _ = SaveSnapshotAsync();
        RequestNavigate("servers");
    }

    /// <summary>Проверка выбранного узла с главного экрана.</summary>
    private async Task ProbeSelectedAsync()
    {
        var node = SelectedNode();
        if (node is null) return;
        await ProbeNodeFromListAsync(node);
    }

    private async Task ProbeNodeFromListAsync(NodeProfile node)
    {
        if (_probeRunning) return;
        _probeRunning = true;
        _probeNodeId = node.Id;
        RenderCurrentPage();
        try
        {
            if (_engineStatus.State == TunnelState.Running)
            {
                EnsureTornexProcessIsRouted(_snapshot.Settings);
                var (milliseconds, host) = await ProbeCurrentTunnelHttpWithFallbackAsync(_snapshot.Settings);
                node.LastTunnelLatencyMs = milliseconds;
                var method = _snapshot.Settings.PingMethod == "proxy_head" ? "HEAD" : "GET";
                node.LastProbeStatus = $"Через VPN: HTTPS {method} {milliseconds} мс · ответ от {host}";
            }
            else
            {
                var result = await ProbeNodeAsync(node, _snapshot.Settings);
                node.LastLatencyMs = result.Milliseconds;
                node.LastProbeStatus = result.Summary;
            }
            node.LastProbeAt = DateTimeOffset.UtcNow;
            _probeSummaries[node.Id] = node.LastProbeStatus ?? "Проверка завершена";
            await SaveSnapshotAsync();
        }
        catch (Exception ex)
        {
            var detail = ex is OperationCanceledException
                ? "превышено время ожидания"
                : ex.Message;
            node.LastProbeStatus = _engineStatus.State == TunnelState.Running
                ? "Проверка через VPN не выполнена: " + detail
                : "Ошибка проверки узла: " + detail;
            node.LastProbeAt = DateTimeOffset.UtcNow;
            _probeSummaries[node.Id] = node.LastProbeStatus;
            await SaveSnapshotAsync();
        }
        finally
        {
            _probeRunning = false;
            _probeNodeId = null;
            RenderCurrentPage();
        }
    }

    private static void EnsureTornexProcessIsRouted(AppSettings settings)
    {
        var currentProcess = Path.GetFileName(Environment.ProcessPath ?? "TornexVPN.exe");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            currentProcess,
            "TornexVPN.exe"
        };
        var selected = settings.SelectedPackages;
        switch (RoutingPolicyCompiler.NormalizeMode(settings.RoutingMode))
        {
            case RoutingPolicyCompiler.ModeInclude when !selected.Any(names.Contains):
                throw new InvalidOperationException("Проверка через VPN невозможна: в режиме «Только выбранные» добавьте TornexVPN.exe в список приложений, направляемых через VPN.");
            case RoutingPolicyCompiler.ModeExclude when selected.Any(names.Contains):
                throw new InvalidOperationException("Проверка через VPN невозможна: TornexVPN.exe исключён из VPN-туннеля. Уберите его из списка исключений.");
        }
    }

    private static bool IsProbeFailure(string summary) =>
        summary.Contains("ошибка", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("недоступ", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("таймаут", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("timeout", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("не ответил", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("не прошла", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("не удалось", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("некорректный порт", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("нет адреса", StringComparison.OrdinalIgnoreCase);

    private static readonly HashSet<string> UdpOnlyProbeProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "HYSTERIA", "HYSTERIA2", "HY2", "TUIC", "WIREGUARD"
    };

    private async Task<(long? Milliseconds, string Summary)> ProbeNodeAsync(NodeProfile node, AppSettings settings)
    {
        var timeoutMs = Math.Clamp(settings.PingTimeoutSeconds, 3, 30) * 1000;

        if (UdpOnlyProbeProtocols.Contains(node.Protocol))
        {
            try
            {
                await using var temporaryWfpPermit = _engine.KillSwitchIsActive
                    ? await _engine.AllowTemporaryProbeEndpointsAsync(node, settings)
                    : null;
                return await SingBoxUdpProbe.ProbeAsync(node, settings, TimeSpan.FromMilliseconds(timeoutMs));
            }
            catch (Exception ex) { return (null, "UDP-проверка не прошла: " + ex.Message); }
        }

        if (string.IsNullOrWhiteSpace(node.Host)) return (null, "У профиля нет адреса сервера");
        if (node.Port is < 1 or > 65535) return (null, "Некорректный порт сервера");

        if (settings.PingMethod == "icmp")
        {
            if (_engine.KillSwitchIsActive)
                return (null, "ICMP-проверка заблокирована активным Kill Switch; выберите TCP для временной проверки узла.");
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(node.Host, timeoutMs);
                if (reply.Status != IPStatus.Success)
                    return (null, $"ICMP: {reply.Status} · узел не ответил");
                var ms = Math.Max(1, reply.RoundtripTime);
                return (ms, $"ICMP {ms} мс");
            }
            catch (Exception ex)
            {
                return (null, "Ошибка ICMP: " + ex.Message);
            }
        }

        await using var tcpProbeWfpPermit = _engine.KillSwitchIsActive
            ? await _engine.AllowTemporaryProbeEndpointsAsync(node, settings)
            : null;
        try
        {
            using var client = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
            var started = Stopwatch.GetTimestamp();
            await client.ConnectAsync(node.Host, node.Port, cts.Token);
            var ms = Math.Max(1, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return (ms, $"TCP {ms} мс");
        }
        catch (OperationCanceledException) { return (null, "Таймаут TCP-подключения"); }
        catch (Exception ex) { return (null, "TCP недоступен: " + ex.Message); }
    }

    private async Task ProbeCurrentTunnelAsync()
    {
        if (_tunnelProbeRunning) return;
        if (_engineStatus.State != TunnelState.Running)
        {
            _tunnelProbeResult = "Ошибка: сначала подключите Tornex VPN.";
            RenderCurrentPage();
            return;
        }
        var settings = _snapshot.Settings;
        if (settings.PingMethod is not ("proxy_get" or "proxy_head"))
        {
            _tunnelProbeResult = "Выберите Proxy GET или Proxy HEAD в типе проверки.";
            RenderCurrentPage();
            return;
        }

        _tunnelProbeRunning = true;
        _tunnelProbeResult = null;
        RenderCurrentPage();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Clamp(settings.PingTimeoutSeconds, 3, 30)));
            var elapsed = await ProbeCurrentTunnelHttpAsync(settings, cts.Token);
            var method = settings.PingMethod == "proxy_head" ? "HEAD" : "GET";
            _tunnelProbeResult = $"{method} через активный туннель: {elapsed} мс";
        }
        catch (Exception ex) { _tunnelProbeResult = "Ошибка HTTP ping: " + ex.Message; }
        finally { _tunnelProbeRunning = false; RenderCurrentPage(); }
    }

    private static async Task<long> ProbeCurrentTunnelHttpAsync(AppSettings settings, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(settings.PingTestUrl, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo))
            throw new InvalidOperationException("Укажите корректный HTTPS URL без логина и пароля.");

        var keepAlive = settings.PingMode == "keepalive";
        var repeats = settings.PingMode is "double" or "keepalive" ? 2 : 1;
        var method = settings.PingMethod == "proxy_head" ? HttpMethod.Head : HttpMethod.Get;
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
        using var client = new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
        long best = long.MaxValue;
        for (var index = 0; index < repeats; index++)
        {
            using var request = new HttpRequestMessage(method, uri);
            request.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
            request.Headers.Pragma.ParseAdd("no-cache");
            request.Headers.ConnectionClose = !keepAlive;
            request.Headers.UserAgent.ParseAdd("Tornex-Ping/1.0 Windows");
            var started = Stopwatch.GetTimestamp();
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var elapsed = Math.Max(1, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            if ((int)response.StatusCode is < 200 or >= 300)
                throw new HttpRequestException($"HTTPS endpoint вернул статус {(int)response.StatusCode}.");
            if (method == HttpMethod.Get)
            {
                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                var buffer = new byte[4096];
                var remaining = 64 * 1024;
                while (remaining > 0)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, remaining)), cancellationToken);
                    if (read <= 0) break;
                    remaining -= read;
                }
            }
            best = Math.Min(best, elapsed);
        }
        return best;
    }

    private void BuildServersPage()
    {
        var measured = _snapshot.Nodes.Count(n => n.LastLatencyMs is > 0);
        var header = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), VerticalAlignment = VerticalAlignment.Center };
        header.Children.Add(Heading("Серверы", $"{_snapshot.Nodes.Count} серверов · {_snapshot.Subscriptions.Count} подписок · замеров: {measured}"));
        var management = ActionButton("⋮", OpenServerManagementAsync, false, compact: true);
        Grid.SetColumn(management, 1);
        header.Children.Add(management);
        _pageHost.Children.Add(header);

        var importGrid = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,Auto"),
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            RowSpacing = 8,
            ColumnSpacing = 8
        };
        AddImportAction(importGrid, "Добавить", AddConnectionDialogAsync, true, 0, 0);
        AddImportAction(importGrid, "Файл", ImportFromFileAsync, false, 0, 1);
        AddImportAction(importGrid, "Буфер", ImportFromClipboardAsync, false, 1, 0);
        AddImportAction(importGrid, "QR", ImportQrImageAsync, false, 1, 1);
        _pageHost.Children.Add(importGrid);
        _pageHost.Children.Add(Nx.Label(
            "Также можно перетащить сюда ссылку, TXT/JSON, WireGuard .conf, изображение QR (PNG/JPG/BMP) или зашифрованную резервную копию .nxb.",
            10, Nx.Muted, wrap: true));

        var probeText = _bulkProbeRunning
            ? $"Проверяем серверы: {_bulkProbeComplete}/{_bulkProbeTotal}"
            : $"Проверить все серверы ({_snapshot.Nodes.Count})";
        var probe = Nx.PrimaryButton(probeText, () => _ = ProbeAllServersAsync(), Nx.Icons.Search,
            enabled: _snapshot.Nodes.Count > 0 && !_bulkProbeRunning && !_bulkRefreshRunning,
            loading: _bulkProbeRunning);
        probe.HorizontalAlignment = HorizontalAlignment.Stretch;
        _pageHost.Children.Add(probe);

        if (_bulkProbeRunning || _bulkRefreshRunning)
        {
            var progress = new StackPanel { Spacing = 6 };
            var complete = _bulkRefreshRunning ? _bulkRefreshComplete : _bulkProbeComplete;
            var total = _bulkRefreshRunning ? _bulkRefreshTotal : _bulkProbeTotal;
            var caption = _bulkRefreshRunning ? "Обновлено подписок" : "Проверено серверов";
            _bulkProgressLabel = Nx.Label($"{caption}: {complete} из {total}", 11, Nx.Muted);
            _bulkProgressBar = new ProgressBar { Minimum = 0, Maximum = Math.Max(1, total), Value = complete, Height = 7 };
            progress.Children.Add(_bulkProgressLabel);
            progress.Children.Add(_bulkProgressBar);
            _pageHost.Children.Add(Nx.Card(progress, padding: 12));
        }
        else { _bulkProgressBar = null; _bulkProgressLabel = null; }

        var serverList = new StackPanel { Spacing = 10 };
        var search = Nx.SearchField(_serverSearch, value =>
        {
            _serverSearch = value;
            _snapshot.Settings.WindowsServerSearchQuery = value;
            RenderServerList(serverList);
            ScheduleUiStateSave();
        }, "Поиск по названию, адресу или протоколу…", Nx.Icons.Search);
        _pageHost.Children.Add(search);

        var filterRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), VerticalAlignment = VerticalAlignment.Center };
        var filterCount = ( _snapshot.Settings.ServerProtocolFilter != "all" ? 1 : 0)
            + (_snapshot.Settings.ServerSortOrder != "none" ? 1 : 0)
            + (_snapshot.Settings.ServerPingFilter != "all" ? 1 : 0);
        var filterButton = Nx.GhostButton("Фильтр", ShowServerFilterDialog, Nx.Icons.Tune);
        filterButton.HorizontalAlignment = HorizontalAlignment.Stretch;
        Grid.SetColumn(filterButton, 0);
        filterRow.Children.Add(filterButton);
        if (filterCount > 0)
        {
            var active = Nx.Pill($"Активно: {filterCount}", Nx.Cyan);
            active.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(active, 1);
            filterRow.Children.Add(active);
        }
        _pageHost.Children.Add(filterRow);

        RenderServerList(serverList);
        _pageHost.Children.Add(serverList);
    }

    private static void AddImportAction(Grid grid, string title, Func<Task> action, bool primary, int row, int column)
    {
        var button = ActionButton(title, action, primary);
        button.Margin = new Thickness(0);
        button.HorizontalAlignment = HorizontalAlignment.Stretch;
        Grid.SetRow(button, row);
        Grid.SetColumn(button, column);
        grid.Children.Add(button);
    }

    private void RenderServerList(StackPanel list)
    {
        list.Children.Clear();
        var search = _serverSearch.Trim();
        var queryNodes = _snapshot.Nodes.Where(node => search.Length == 0 ||
            node.Name.Contains(search, StringComparison.OrdinalIgnoreCase) ||
            node.Host.Contains(search, StringComparison.OrdinalIgnoreCase) ||
            node.Protocol.Contains(search, StringComparison.OrdinalIgnoreCase)).ToList();

        if (_snapshot.Settings.FilterProfilesByNetwork && CurrentNetworkProfileType() is { } networkType)
            queryNodes = queryNodes.Where(node => NetworkProfileFilter.Matches(node.Name, networkType)).ToList();

        var protocolFilter = _snapshot.Settings.ServerProtocolFilter ?? "all";
        queryNodes = queryNodes.Where(node => MatchesProtocolFilter(node.Protocol, protocolFilter)).ToList();
        queryNodes = _snapshot.Settings.ServerPingFilter switch
        {
            "fast" => queryNodes.Where(node => node.LastLatencyMs is <= 100).ToList(),
            "medium" => queryNodes.Where(node => node.LastLatencyMs is >= 101 and <= 200).ToList(),
            "slow" => queryNodes.Where(node => node.LastLatencyMs is > 200).ToList(),
            "untested" => queryNodes.Where(node => node.LastLatencyMs is null).ToList(),
            _ => queryNodes
        };

        if (_focusedNodeId is not null)
        {
            var focused = _snapshot.Nodes.FirstOrDefault(node => node.Id == _focusedNodeId);
            if (focused is not null && queryNodes.All(node => node.Id != focused.Id)) queryNodes.Add(focused);
        }
        if (_focusedSubscriptionId is not null)
        {
            var focusedSubscription = _snapshot.Subscriptions.FirstOrDefault(sub => sub.Id == _focusedSubscriptionId);
            if (focusedSubscription is not null)
            {
                foreach (var node in _snapshot.Nodes.Where(node => node.SubscriptionId == focusedSubscription.Id || focusedSubscription.NodeIds.Contains(node.Id, StringComparer.Ordinal)))
                    if (queryNodes.All(existing => existing.Id != node.Id)) queryNodes.Add(node);
            }
        }

        List<NodeProfile> SortNodes(IEnumerable<NodeProfile> source)
        {
            var materialized = source.ToList();
            return _snapshot.Settings.ServerSortOrder switch
            {
                "ping" => materialized.OrderBy(node => node.LastLatencyMs ?? long.MaxValue)
                    .ThenByDescending(node => node.Favorite).ThenBy(node => node.Name, StringComparer.CurrentCultureIgnoreCase).ToList(),
                "name" => materialized.OrderBy(node => node.Name, StringComparer.CurrentCultureIgnoreCase).ToList(),
                "none" => materialized,
                _ => materialized.OrderByDescending(node => node.Favorite)
                    .ThenBy(node => node.Name, StringComparer.CurrentCultureIgnoreCase).ToList()
            };
        }

        var knownSubscriptions = _snapshot.Subscriptions.ToDictionary(item => item.Id, StringComparer.Ordinal);
        var linkedNodeIds = _snapshot.Subscriptions.SelectMany(item => item.NodeIds).ToHashSet(StringComparer.Ordinal);
        foreach (var node in _snapshot.Nodes.Where(node => node.SubscriptionId is not null))
            linkedNodeIds.Add(node.Id);

        var visibleGroups = new List<(SubscriptionProfile Subscription, List<NodeProfile> Nodes, List<NodeProfile> AllNodes)>();
        foreach (var subscription in _snapshot.Subscriptions.OrderByDescending(item => item.Pinned).ThenBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            var allNodes = _snapshot.Nodes.Where(node => node.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(node.Id, StringComparer.Ordinal)).ToList();
            var matched = SortNodes(queryNodes.Where(node => node.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(node.Id, StringComparer.Ordinal)));
            if (matched.Count == 0 && subscription.Enabled && !subscription.HideServers && !string.IsNullOrWhiteSpace(search))
                continue;
            if (allNodes.Count == 0 && subscription.Enabled && !subscription.HideServers)
                continue;
            visibleGroups.Add((subscription, matched, allNodes));
        }

        var standalone = SortNodes(queryNodes.Where(node => !linkedNodeIds.Contains(node.Id) &&
            (node.SubscriptionId is null || !knownSubscriptions.ContainsKey(node.SubscriptionId))));

        if (visibleGroups.Count == 0 && standalone.Count == 0)
        {
            var empty = new StackPanel { Spacing = 8, HorizontalAlignment = HorizontalAlignment.Center };
            empty.Children.Add(Nx.Icon(Nx.Icons.Router, Nx.Muted, 42));
            empty.Children.Add(Nx.Label(
                _snapshot.Nodes.Count == 0 ? "Серверов ещё нет" : "Ничего не найдено",
                16, Nx.Text, FontWeight.SemiBold));
            empty.Children.Add(Nx.Label(
                _snapshot.Nodes.Count == 0
                    ? "Добавьте конфигурацию из URI, файла, буфера обмена или QR-изображения."
                    : "Измените поисковый запрос или параметры фильтра.",
                12, Nx.Muted, wrap: true));
            empty.Margin = new Thickness(0, 30, 0, 30);
            list.Children.Add(Nx.Card(empty, padding: 22));
            return;
        }

        if (visibleGroups.Count > 0)
            list.Children.Add(SectionTitle("ПОДПИСКИ"));
        var animatedSubscriptionCards = 0;
        foreach (var (subscription, nodes, allNodes) in visibleGroups)
        {
            var group = new StackPanel { Spacing = 8 };
            var collapsed = _collapsedSubscriptions.Contains(subscription.Id) &&
                _snapshot.Settings.AllowCollapseSubscriptions && !subscription.KeepExpanded &&
                _focusedSubscriptionId != subscription.Id;
            var visible = subscription.Enabled && !subscription.HideServers && !collapsed;
            var header = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*,Auto"), VerticalAlignment = VerticalAlignment.Center };

            var canCollapse = subscription.HideServers ||
                (subscription.Enabled && _snapshot.Settings.AllowCollapseSubscriptions && !subscription.KeepExpanded);
            Control collapseButton;
            if (canCollapse)
            {
                collapseButton = MiniActionButton(subscription.HideServers || collapsed ? "›" : "⌄", () =>
                {
                    if (subscription.HideServers)
                    {
                        subscription.HideServers = false;
                        _ = SaveSnapshotAsync();
                        ShowToast("Серверы подписки показаны");
                    }
                    else if (_snapshot.Settings.AllowCollapseSubscriptions && !subscription.KeepExpanded)
                    {
                        _focusedSubscriptionId = null;
                        _focusedNodeId = null;
                        var isNowCollapsed = _collapsedSubscriptions.Add(subscription.Id);
                        if (!isNowCollapsed) _collapsedSubscriptions.Remove(subscription.Id);
                        _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
                        _ = SaveSnapshotAsync();
                        ShowToast(isNowCollapsed ? "Серверы подписки свёрнуты" : "Серверы подписки развёрнуты");
                    }
                    RenderCurrentPage();
                }, Nx.Muted, 26);
            }
            else
            {
                collapseButton = new Border { Width = 26, Height = 26, Background = Brushes.Transparent };
            }
            collapseButton.Margin = new Thickness(0, 0, 5, 0);
            Grid.SetColumn(collapseButton, 0);
            header.Children.Add(collapseButton);

            var shield = new Border
            {
                Width = 38, Height = 38, CornerRadius = new CornerRadius(13),
                Background = Nx.B(Nx.A(Nx.Violet, subscription.Enabled ? 0.18 : 0.08)),
                BorderBrush = Nx.B(Nx.A(Nx.Violet, 0.34)), BorderThickness = new Thickness(1),
                Child = Nx.Icon(Nx.Icons.Shield, subscription.Enabled ? Nx.Violet : Nx.Muted, 20)
            };
            ((Control)shield.Child!).HorizontalAlignment = HorizontalAlignment.Center;
            ((Control)shield.Child!).VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(shield, 1);
            header.Children.Add(shield);

            var title = new StackPanel { Spacing = 3, Margin = new Thickness(10, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
            title.Children.Add(Nx.Label(subscription.Name, 14, Nx.Text, FontWeight.SemiBold, maxLines: 1, ellipsis: true));
            title.Children.Add(Nx.Label($"{allNodes.Count} конфигураций · обновлено {subscription.UpdatedAt.ToLocalTime():dd.MM HH:mm}", 10, Nx.Muted, maxLines: 1, ellipsis: true));
            Grid.SetColumn(title, 2);
            header.Children.Add(title);

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 1, VerticalAlignment = VerticalAlignment.Center };
            actions.Children.Add(MiniActionButton(subscription.Pinned ? "★" : "☆", () =>
            {
                subscription.Pinned = !subscription.Pinned;
                _ = SaveSnapshotAsync(); RenderCurrentPage();
            }, subscription.Pinned ? Nx.Amber : Nx.Muted));
            if (subscription.CustomRefreshIntervalMinutes is { } refreshMinutes)
                actions.Children.Add(Nx.Pill(refreshMinutes % 60 == 0 ? $"{refreshMinutes / 60}ч" : $"{refreshMinutes}м", Nx.Muted));
            actions.Children.Add(MiniActionButton("↻", () => RunUiAction(() => RefreshSubscriptionAsync(subscription), "Обновление подписки"), Nx.Violet));
            actions.Children.Add(MiniActionButton("◉", () => RunUiAction(() => ProbeSubscriptionAsync(subscription), "Проверка подписки"), Nx.Cyan));
            actions.Children.Add(MiniActionButton("⋮", () => RunUiAction(() => ShowSubscriptionActionsAsync(subscription), "Управление подпиской"), Nx.Muted));
            Grid.SetColumn(actions, 3);
            header.Children.Add(actions);
            group.Children.Add(header);

            var statusRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), VerticalAlignment = VerticalAlignment.Center };
            var checkedCount = allNodes.Count(node => node.LastLatencyMs is > 0 || node.LastTunnelLatencyMs is > 0 || !string.IsNullOrWhiteSpace(node.LastProbeStatus));
            statusRow.Children.Add(Nx.Label(
                $"{(subscription.Enabled ? "Активна" : "Отключена")} · {checkedCount}/{allNodes.Count} проверено" +
                (subscription.HideServers ? " · серверы скрыты" : collapsed ? " · свёрнута" : ""),
                11, subscription.Enabled ? Nx.Green : Nx.Muted, FontWeight.SemiBold, wrap: true));
            var enabledSwitch = new NxSwitch(subscription.Enabled, true);
            enabledSwitch.Changed += value => _ = SetSubscriptionEnabledAsync(subscription, value);
            Grid.SetColumn(enabledSwitch, 1);
            statusRow.Children.Add(enabledSwitch);
            group.Children.Add(statusRow);

            if (!string.IsNullOrWhiteSpace(subscription.Description))
                group.Children.Add(Nx.Label(subscription.Description, 11, Nx.Muted, maxLines: 3, ellipsis: true, wrap: true));
            var usage = NxHome.UsageDetails(subscription.Usage, subscription.WebPageUrl, compact: true);
            if (usage is not null) group.Children.Add(usage);

            if (!visible)
            {
                var detail = !subscription.Enabled ? "Подписка отключена" : subscription.HideServers ? $"Серверы скрыты · {allNodes.Count}" : $"Серверы свёрнуты · {allNodes.Count}";
                group.Children.Add(Nx.Label(detail, 11, Nx.Muted));
            }
            else if (nodes.Count == 0)
            {
                group.Children.Add(Nx.Label("В этой подписке нет конфигураций, соответствующих фильтру.", 11, Nx.Muted, wrap: true));
            }
            else
            {
                foreach (var node in nodes)
                    group.Children.Add(BuildServerNodeCard(node));
            }

            var borderColor = _focusedSubscriptionId == subscription.Id
                ? Nx.Cyan
                : subscription.Pinned ? Nx.A(Nx.Violet, 0.68) : Nx.Line;
            var subscriptionCard = Nx.Card(group, borderColor: borderColor, padding: 13);
            list.Children.Add(subscriptionCard);
            if (animatedSubscriptionCards++ < 6) Nx.AnimateIn(subscriptionCard, 190, 5);
        }

        if (standalone.Count > 0)
        {
            list.Children.Add(SectionTitle(visibleGroups.Count > 0 ? "ОТДЕЛЬНЫЕ СЕРВЕРЫ" : "СЕРВЕРЫ"));
            var animatedStandaloneNodes = 0;
            foreach (var node in standalone)
            {
                var nodeCard = BuildServerNodeCard(node);
                list.Children.Add(nodeCard);
                if (animatedStandaloneNodes++ < 10) Nx.AnimateIn(nodeCard, 180, 4);
            }
        }
    }

    private Control BuildServerNodeCard(NodeProfile node)
    {
        var selected = node.Id == _snapshot.SelectedNodeId;
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), VerticalAlignment = VerticalAlignment.Center };
        var badge = Nx.ProtocolBadge(node.Protocol, 42);
        badge.VerticalAlignment = VerticalAlignment.Center;
        grid.Children.Add(badge);

        var info = new StackPanel { Spacing = 4, Margin = new Thickness(11, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
        var heading = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, VerticalAlignment = VerticalAlignment.Center };
        heading.Children.Add(Nx.Label(node.Name, 15, Nx.Text, FontWeight.SemiBold, maxLines: 1, ellipsis: true));
        if (selected)
        {
            var selectedMark = new Border
            {
                Width = 18, Height = 18, CornerRadius = new CornerRadius(9),
                Background = Nx.B(Nx.A(Nx.Violet, 0.16)),
                Child = Nx.Label("✓", 11, Nx.Violet, FontWeight.Bold)
            };
            ((Control)selectedMark.Child!).HorizontalAlignment = HorizontalAlignment.Center;
            ((Control)selectedMark.Child!).VerticalAlignment = VerticalAlignment.Center;
            heading.Children.Add(selectedMark);
        }
        if (node.LastLatencyMs is > 0) heading.Children.Add(PingIndicator(node.LastLatencyMs.Value, _snapshot.Settings.PingDisplayMode));
        if (_focusedNodeId == node.Id)
            heading.Children.Add(Nx.Pill("ОТКРЫТ", Nx.Cyan));
        info.Children.Add(heading);
        info.Children.Add(Nx.Label($"{node.Protocol}  ·  {node.EndpointLabel}", 11, Nx.Muted, maxLines: 1, ellipsis: true));
        if (node.LastTunnelLatencyMs is > 0)
            info.Children.Add(Nx.Pill($"Через VPN · {node.LastTunnelLatencyMs} мс", Nx.Cyan));
        var status = _probeSummaries.GetValueOrDefault(node.Id) ?? node.LastProbeStatus;
        if (!string.IsNullOrWhiteSpace(status))
            info.Children.Add(Nx.Label(status, 9, IsProbeFailure(status) ? Nx.Red : Nx.Muted, maxLines: 1, ellipsis: true));
        if (_probeRunning && _probeNodeId == node.Id)
            info.Children.Add(Nx.Label("Проверяем узел…", 9, Nx.Amber));
        var infoHit = new Border { Background = Avalonia.Media.Brushes.Transparent, Child = info };
        infoHit.Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand);
        infoHit.PointerPressed += (_, e) =>
        {
            if (!e.GetCurrentPoint(infoHit).Properties.IsLeftButtonPressed) return;
            e.Handled = true;
            SelectNode(node);
        };
        Grid.SetColumn(infoHit, 1);
        grid.Children.Add(infoHit);

        var controls = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 1, VerticalAlignment = VerticalAlignment.Center };
        controls.Children.Add(MiniActionButton(node.Favorite ? "★" : "☆", () => ToggleFavorite(node), node.Favorite ? Nx.Amber : Nx.Muted));
        if (_probeRunning && _probeNodeId == node.Id)
            controls.Children.Add(new TornexVPN.Desktop.UI.Spinner(17, Nx.Amber) { Margin = new Thickness(5, 0), VerticalAlignment = VerticalAlignment.Center });
        else
            controls.Children.Add(MiniActionButton("◉", () => RunUiAction(() => ProbeNodeFromListAsync(node), "Проверка сервера"), Nx.Cyan));
        controls.Children.Add(MiniActionButton("⋮", () => RunUiAction(() => ShowNodeActionsAsync(node), "Управление сервером"), Nx.Muted));
        Grid.SetColumn(controls, 2);
        grid.Children.Add(controls);

        var borderColor = _focusedNodeId == node.Id ? Nx.Cyan : selected ? Nx.Violet : Nx.Line;
        return Nx.Card(grid, borderColor: borderColor, padding: 11);
    }

    private static bool MatchesProtocolFilter(string protocolValue, string filter)
    {
        var protocol = new string(protocolValue.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
        return filter switch
        {
            "vless" => protocol == "vless",
            "vmess" => protocol == "vmess",
            "trojan" => protocol == "trojan",
            "shadowsocks" => protocol is "ss" or "shadowsocks",
            "hysteria2" => protocol is "hysteria2" or "hy2",
            "tuic" => protocol == "tuic",
            "wireguard" => protocol == "wireguard",
            "socks" => protocol is "socks" or "socks5",
            "anytls" => protocol == "anytls",
            "other" => protocol is not ("vless" or "vmess" or "trojan" or "ss" or "shadowsocks" or "hysteria2" or "hy2" or "tuic" or "wireguard" or "socks" or "socks5" or "anytls"),
            _ => true
        };
    }

    /// <summary>Allows horizontal filter chips to be panned with a held left mouse button.</summary>
    private static void EnableMouseDragScroll(ScrollViewer scroll)
    {
        IPointer? activePointer = null;
        Point pressPosition = default;
        double initialOffset = 0;
        var dragging = false;

        scroll.AddHandler(InputElement.PointerPressedEvent, (_, e) =>
        {
            if (e.Pointer.Type != PointerType.Mouse || !e.GetCurrentPoint(scroll).Properties.IsLeftButtonPressed)
                return;

            activePointer = e.Pointer;
            pressPosition = e.GetPosition(scroll);
            initialOffset = scroll.Offset.X;
            dragging = false;
        }, Avalonia.Interactivity.RoutingStrategies.Bubble, handledEventsToo: true);

        scroll.PointerMoved += (_, e) =>
        {
            if (activePointer != e.Pointer || !e.GetCurrentPoint(scroll).Properties.IsLeftButtonPressed)
                return;

            var current = e.GetPosition(scroll);
            var delta = current.X - pressPosition.X;
            if (!dragging && Math.Abs(delta) >= 6)
            {
                dragging = true;
                e.Pointer.Capture(scroll);
            }

            if (!dragging) return;
            var maxOffset = Math.Max(0, scroll.Extent.Width - scroll.Viewport.Width);
            scroll.Offset = new Vector(Math.Clamp(initialOffset - delta, 0, maxOffset), scroll.Offset.Y);
            e.Handled = true;
        };

        scroll.AddHandler(InputElement.PointerReleasedEvent, (_, e) =>
        {
            if (activePointer != e.Pointer) return;
            var wasDragging = dragging;
            activePointer = null;
            dragging = false;
            if (!wasDragging) return;
            e.Pointer.Capture(null);
            e.Handled = true;
        }, Avalonia.Interactivity.RoutingStrategies.Bubble, handledEventsToo: true);
    }

    private static Border StoreCountBadge(int count)
    {
        const double diameter = 38;
        return new Border
        {
            Width = diameter,
            Height = diameter,
            MinWidth = diameter,
            MinHeight = diameter,
            CornerRadius = new CornerRadius(diameter / 2),
            Background = Nx.B(Nx.A(Nx.Green, 0.14)),
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = count.ToString(System.Globalization.CultureInfo.InvariantCulture),
                FontSize = Nx.ScaleFont(11),
                FontWeight = FontWeight.SemiBold,
                Foreground = Nx.B(Nx.Green),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                TextAlignment = TextAlignment.Center
            }
        };
    }

    private void ShowServerFilterDialog()
    {
        var protocolOptions = new (string Id, string Label)[]
        {
            ("all", "Все"), ("vless", "VLESS"), ("vmess", "VMess"), ("trojan", "Trojan"),
            ("shadowsocks", "Shadowsocks"), ("hysteria2", "Hysteria2"), ("tuic", "TUIC"),
            ("wireguard", "WireGuard"), ("anytls", "AnyTLS"), ("socks", "SOCKS"), ("other", "Другие")
        };
        var sortOptions = new (string Id, string Label)[] { ("none", "Без сортировки"), ("ping", "По пингу"), ("name", "По имени"), ("default", "Избранные") };
        var pingOptions = new (string Id, string Label)[] { ("all", "Все"), ("fast", "≤100 мс"), ("medium", "101–200 мс"), ("slow", ">200 мс"), ("untested", "Без замера") };
        var protocol = _snapshot.Settings.ServerProtocolFilter;
        var sort = _snapshot.Settings.ServerSortOrder == "default" ? "default" : _snapshot.Settings.ServerSortOrder;
        var ping = _snapshot.Settings.ServerPingFilter;
        var host = new StackPanel { Spacing = 12 };
        host.Children.Add(Nx.Label("Фильтр серверов", 21, Nx.Text, FontWeight.Bold));
        var protocolHost = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var sortHost = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var pingHost = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        static ScrollViewer ChipRail(Control content)
        {
            var rail = new ScrollViewer
            {
                Content = content,
                Height = 44,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            EnableMouseDragScroll(rail);
            return rail;
        }

        void RebuildChips(StackPanel target, (string Id, string Label)[] options, string current, Action<string> changed)
        {
            target.Children.Clear();
            foreach (var option in options)
                target.Children.Add(Nx.Chip(option.Label, current == option.Id, () => changed(option.Id)));
        }
        void Rebuild()
        {
            RebuildChips(protocolHost, protocolOptions, protocol, value => { protocol = value; Rebuild(); });
            RebuildChips(sortHost, sortOptions, sort, value => { sort = value; Rebuild(); });
            RebuildChips(pingHost, pingOptions, ping, value => { ping = value; Rebuild(); });
        }

        host.Children.Add(Nx.Label("Протокол", 13, Nx.Text, FontWeight.SemiBold));
        host.Children.Add(ChipRail(protocolHost));
        host.Children.Add(Nx.Label("Сортировка", 13, Nx.Text, FontWeight.SemiBold));
        host.Children.Add(ChipRail(sortHost));
        host.Children.Add(Nx.Label("Задержка", 13, Nx.Text, FontWeight.SemiBold));
        host.Children.Add(ChipRail(pingHost));
        host.Children.Add(Nx.Label("Для TCP измеряется установка соединения. Hysteria2, TUIC и WireGuard запускаются во временном sing-box-процессе и проверяются реальным HTTP(S)-запросом через выбранный UDP-туннель.", 11, Nx.Muted, wrap: true));
        var actions = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        actions.Children.Add(ActionButton("Сбросить", () =>
        {
            protocol = "all"; sort = "none"; ping = "all"; Rebuild();
        }, false, compact: true));
        actions.Children.Add(ActionButton("Готово", async () =>
        {
            _snapshot.Settings.ServerProtocolFilter = protocol;
            _snapshot.Settings.ServerSortOrder = sort;
            _snapshot.Settings.PingResultSortOrder = sort == "name" ? "name" : "time";
            _snapshot.Settings.ServerPingFilter = ping;
            await SaveSnapshotAsync();
            CloseInWindowOverlay(true);
            RenderCurrentPage();
        }, true, compact: true));
        host.Children.Add(actions);
        Rebuild();
        _ = ShowOverlayAsync(host, 720, 640);
    }

    private async Task ShowSubscriptionActionsAsync(SubscriptionProfile subscription)
    {
        var count = _snapshot.Nodes.Count(node => node.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(node.Id, StringComparer.Ordinal));
        var options = new[]
        {
            "Обновить подписку",
            $"Проверить серверы · {count}",
            "Редактировать",
            subscription.Enabled ? "Отключить подписку" : "Включить подписку",
            subscription.Pinned ? "Открепить" : "Закрепить",
            subscription.HideServers ? "Показать серверы" : "Скрыть серверы",
            subscription.ShowOnHome ? "Скрыть с главной" : "Показывать на главной",
            subscription.KeepExpanded ? "Разрешить сворачивать" : "Не сворачивать",
            "Удалить подписку"
        };
        var action = await ChooseAsync($"Подписка: {subscription.Name}", options);
        switch (action)
        {
            case 0: await RefreshSubscriptionAsync(subscription); break;
            case 1: await ProbeSubscriptionAsync(subscription); break;
            case 2: await EditSubscriptionAsync(subscription); break;
            case 3: await SetSubscriptionEnabledAsync(subscription, !subscription.Enabled); break;
            case 4:
                subscription.Pinned = !subscription.Pinned;
                await SaveSnapshotAsync(); RenderCurrentPage(); ShowToast(subscription.Pinned ? "Подписка закреплена" : "Подписка откреплена");
                break;
            case 5:
                subscription.HideServers = !subscription.HideServers;
                _collapsedSubscriptions.Remove(subscription.Id);
                _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
                await SaveSnapshotAsync(); RenderCurrentPage();
                ShowToast(subscription.HideServers ? "Серверы подписки скрыты" : "Серверы подписки показаны");
                break;
            case 6:
                subscription.ShowOnHome = !subscription.ShowOnHome;
                await SaveSnapshotAsync(); RenderCurrentPage();
                ShowToast(subscription.ShowOnHome ? "Подписка показана на главной" : "Подписка скрыта с главной");
                break;
            case 7:
                subscription.KeepExpanded = !subscription.KeepExpanded;
                if (subscription.KeepExpanded) _collapsedSubscriptions.Remove(subscription.Id);
                _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
                await SaveSnapshotAsync(); RenderCurrentPage();
                ShowToast(subscription.KeepExpanded ? "Сворачивание отключено для этой подписки" : "Сворачивание разрешено");
                break;
            case 8: await DeleteSubscriptionAsync(subscription); break;
        }
    }

    private async Task SetSubscriptionEnabledAsync(SubscriptionProfile subscription, bool enabled)
    {
        if (subscription.Enabled == enabled) return;
        var selectedBelongs = _snapshot.Nodes.Any(node => node.Id == _snapshot.SelectedNodeId &&
            (node.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(node.Id, StringComparer.Ordinal)));
        if (!enabled && selectedBelongs && (_engineStatus.State is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting))
        {
            try { await _engine.DisconnectAsync(); }
            catch (Exception ex) { await ShowMessageAsync("Отключение подписки", ex.Message); }
        }
        subscription.Enabled = enabled;
        await SaveSnapshotAsync();
        RenderCurrentPage();
        ShowToast(enabled ? "Подписка включена" : "Подписка отключена");
    }

    private async Task DeleteSubscriptionAsync(SubscriptionProfile subscription)
    {
        if (_snapshot.Settings.ConfirmDelete)
        {
            var confirm = await ConfirmAsync("Удалить подписку?", $"Подписка «{subscription.Name}» и связанные серверы будут удалены.", "Удалить подписку");
            if (!confirm) return;
        }
        var nodeIds = _snapshot.Nodes.Where(node => node.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(node.Id, StringComparer.Ordinal))
            .Select(node => node.Id).ToHashSet(StringComparer.Ordinal);
        if (_snapshot.SelectedNodeId is { } selectedId && nodeIds.Contains(selectedId) &&
            (_engineStatus.State is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting))
            await _engine.DisconnectAsync();
        _snapshot.Nodes.RemoveAll(node => nodeIds.Contains(node.Id));
        foreach (var other in _snapshot.Subscriptions) other.NodeIds.RemoveAll(nodeIds.Contains);
        _snapshot.Subscriptions.Remove(subscription);
        _collapsedSubscriptions.Remove(subscription.Id);
        _snapshot.Settings.CollapsedSubscriptionIds = _collapsedSubscriptions.ToList();
        foreach (var id in nodeIds) _probeSummaries.Remove(id);
        if (_snapshot.SelectedNodeId is { } current && nodeIds.Contains(current)) _snapshot.SelectedNodeId = GetActiveNodes().FirstOrDefault()?.Id;
        await SaveSnapshotAsync();
        RenderCurrentPage();
        await ShowMessageAsync("Подписка удалена", $"Удалено серверов: {nodeIds.Count}.");
    }

    private static Control PingIndicator(long milliseconds, string mode)
    {
        var color = milliseconds <= 100 ? Nx.Green : milliseconds <= 200 ? Nx.Amber : Nx.Red;
        var label = mode switch
        {
            "dots" => milliseconds <= 100 ? "●●●" : milliseconds <= 200 ? "●●○" : "●○○",
            "scale" => milliseconds <= 100 ? "Быстро" : milliseconds <= 200 ? "Средне" : "Медленно",
            "both" => $"{milliseconds} мс · {(milliseconds <= 100 ? "●●●" : milliseconds <= 200 ? "●●○" : "●○○")}",
            _ => $"{milliseconds} мс"
        };
        return Nx.Pill(label, color);
    }

    private void BuildStorePage()
    {
        var settings = _snapshot.Settings;
        _pageHost.Children.Add(Heading("Магазин подписок", "Бесплатные источники и платные предложения"));

        var tabs = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var freeTab = Nx.Chip($"✓  Бесплатные · {StoreCatalog.FreeProfiles.Count}", !settings.StorePaidSection,
            () => { settings.StorePaidSection = false; _ = SaveSnapshotAsync(); RenderCurrentPage(); });
        var paidTab = Nx.Chip($"▣  Платные · {StoreCatalog.PaidOffers.Count}", settings.StorePaidSection,
            () => { settings.StorePaidSection = true; _ = SaveSnapshotAsync(); RenderCurrentPage(); });
        tabs.Children.Add(freeTab); tabs.Children.Add(paidTab);
        _pageHost.Children.Add(tabs);

        if (!settings.StorePaidSection)
        {
            var warning = new StackPanel { Spacing = 9 };
            var warningHeader = new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("28,*"),
                MinHeight = 28,
                VerticalAlignment = VerticalAlignment.Center
            };
            warningHeader.Children.Add(new TextBlock
            {
                Text = "ⓘ",
                FontSize = Nx.ScaleFont(20),
                FontWeight = FontWeight.Bold,
                Foreground = Nx.B(Nx.Amber),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                TextAlignment = TextAlignment.Center
            });
            var warningTitle = Nx.Label("Важное предупреждение", 14, Nx.Text, FontWeight.SemiBold);
            warningTitle.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(warningTitle, 1);
            warningHeader.Children.Add(warningTitle);
            warning.Children.Add(warningHeader);
            warning.Children.Add(Nx.Label(
                "Бесплатные подписки публикуются сторонними авторами. Tornex не владеет этими серверами, не контролирует их операторов и не гарантирует доступность, конфиденциальность или безопасность. Добавляйте только те источники, которым доверяете. Не передавайте через неизвестные узлы пароли, платёжные данные и другую чувствительную информацию; используйте HTTPS и сквозное шифрование. Ответственность за выбор и использование сторонней подписки несёт пользователь.",
                12, Nx.Muted, wrap: true));
            warning.Children.Add(Nx.Label(
                "Перед добавлением Tornex проверяет HTTPS-ссылку и наличие распознаваемых конфигураций. Если URL недоступен, сервер вернул ошибку, файл пустой или формат не поддерживается, подписка не будет добавлена.",
                11, Nx.Muted, wrap: true));
            var warningCard = Nx.Card(warning, padding: 16, borderColor: Nx.A(Nx.Amber, 0.62));
            warningCard.Background = Nx.B(Nx.A(Nx.Amber, 0.055));
            _pageHost.Children.Add(warningCard);
            _pageHost.Children.Add(SectionTitle("БЕСПЛАТНЫЕ ПОДПИСКИ"));

            foreach (var ownerGroup in StoreCatalog.FreeProfiles.GroupBy(item => item.Owner, StringComparer.OrdinalIgnoreCase))
            {
                var ownerStack = new StackPanel { Spacing = 12 };
                var ownerHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
                ownerHeader.Children.Add(Nx.Label(ownerGroup.Key, 18, Nx.Text, FontWeight.Bold));
                var repoCount = Nx.Pill($"{ownerGroup.Count()} репозитор.", Nx.Violet);
                repoCount.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(repoCount, 1); ownerHeader.Children.Add(repoCount);
                ownerStack.Children.Add(ownerHeader);

                foreach (var profile in ownerGroup)
                {
                    var key = profile.Repository;
                    var collapsed = settings.CollapsedStoreProfiles.Contains(key, StringComparer.OrdinalIgnoreCase);
                    var showAll = !collapsed && (profile.Feeds.Count <= 4 || settings.ExpandedStoreProfiles.Contains(key, StringComparer.OrdinalIgnoreCase));
                    var feeds = profile.Feeds.Take(showAll ? profile.Feeds.Count : Math.Min(3, profile.Feeds.Count)).ToArray();
                    var repoStack = new StackPanel { Spacing = 9 };
                    var repoHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
                    var folderIcon = Nx.Icon(Nx.Icons.FolderOpen, Nx.Violet, 23);
                    folderIcon.Margin = new Thickness(0, 0, 9, 0);
                    folderIcon.VerticalAlignment = VerticalAlignment.Center;
                    repoHeader.Children.Add(folderIcon);
                    var repoTitle = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
                    repoTitle.Children.Add(Nx.Label(profile.Repository.Split('/').LastOrDefault() ?? profile.Repository, 14, Nx.Text, FontWeight.Bold));
                    repoTitle.Children.Add(Nx.Label(profile.Repository, 10, Nx.Muted, wrap: true));
                    Grid.SetColumn(repoTitle, 1); repoHeader.Children.Add(repoTitle);
                    var sourceCount = StoreCountBadge(profile.Feeds.Count);
                    Grid.SetColumn(sourceCount, 2); repoHeader.Children.Add(sourceCount);
                    repoStack.Children.Add(repoHeader);
                    repoStack.Children.Add(Nx.Label(profile.Description, 11, Nx.Muted, wrap: true));

                    var links = new WrapPanel { Orientation = Orientation.Horizontal };
                    var profileLinkText = Nx.Row(3, Nx.Label("↗", 10, Nx.Cyan), Nx.Label("Профиль GitHub", 10, Nx.Cyan));
                    var repoLinkText = Nx.Row(3, Nx.Label("↗", 10, Nx.Cyan), Nx.Label("Репозиторий", 10, Nx.Cyan));
                    links.Children.Add(Nx.TextButton(profileLinkText, () => OpenExternal(profile.ProfileUrl)));
                    links.Children.Add(Nx.TextButton(repoLinkText, () => OpenExternal(profile.RepositoryUrl)));
                    if (!string.IsNullOrWhiteSpace(profile.RelatedProjectUrl))
                    {
                        var projectLinkText = Nx.Row(3, Nx.Label("↗", 10, Nx.Cyan), Nx.Label("Проект", 10, Nx.Cyan));
                        links.Children.Add(Nx.TextButton(projectLinkText, () => OpenExternal(profile.RelatedProjectUrl!)));
                    }
                    repoStack.Children.Add(links);

                    {
                        foreach (var feed in feeds)
                        {
                            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), VerticalAlignment = VerticalAlignment.Center };
                            var feedInfo = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
                            feedInfo.Children.Add(Nx.Label(feed.Title, 12, Nx.Text, FontWeight.SemiBold, wrap: true));
                            if (!string.IsNullOrWhiteSpace(feed.Note)) feedInfo.Children.Add(Nx.Label(feed.Note, 10, Nx.Muted, wrap: true));
                            if (!string.IsNullOrWhiteSpace(feed.UnavailableReason)) feedInfo.Children.Add(Nx.Label(feed.UnavailableReason, 10, Nx.Amber, wrap: true));
                            Grid.SetColumn(feedInfo, 0); row.Children.Add(feedInfo);
                            Control feedAction;
                            if (feed.UnavailableReason is not null)
                            {
                                var unavailable = new StackPanel
                                {
                                    Spacing = 2,
                                    HorizontalAlignment = HorizontalAlignment.Right,
                                    VerticalAlignment = VerticalAlignment.Center
                                };
                                unavailable.Children.Add(Nx.Pill("Не импортируется", Nx.Amber));
                                unavailable.Children.Add(Nx.TextButton(
                                    Nx.Label("Открыть Raw", 10, Nx.Cyan, FontWeight.Medium),
                                    () => OpenExternal(feed.Url)));
                                feedAction = unavailable;
                            }
                            else
                            {
                                var importing = string.Equals(_storeImportingUrl, feed.Url, StringComparison.OrdinalIgnoreCase);
                                feedAction = Nx.GhostButton(
                                    importing ? "Проверяем…" : "Добавить",
                                    () => { _ = ImportStoreFeedAsync($"{profile.Owner} · {feed.Title}", feed.Url); },
                                    icon: Nx.Icons.Add,
                                    enabled: _storeImportingUrl is null && !_busy,
                                    loading: importing);
                            }
                            Grid.SetColumn(feedAction, 1); row.Children.Add(feedAction);
                            repoStack.Children.Add(row);
                        }
                    }

                    if (profile.Feeds.Count > 3)
                    {
                        var showText = showAll ? "Свернуть список" : $"Показать все подписки ({profile.Feeds.Count})";
                        var showLink = Nx.TextButton(Nx.Label(showText, 11, Nx.Violet, FontWeight.Medium), () =>
                        {
                            if (showAll)
                            {
                                settings.ExpandedStoreProfiles.RemoveAll(x => x.Equals(key, StringComparison.OrdinalIgnoreCase));
                                if (profile.Feeds.Count <= 4 && !settings.CollapsedStoreProfiles.Contains(key, StringComparer.OrdinalIgnoreCase))
                                    settings.CollapsedStoreProfiles.Add(key);
                            }
                            else
                            {
                                settings.CollapsedStoreProfiles.RemoveAll(x => x.Equals(key, StringComparison.OrdinalIgnoreCase));
                                if (!settings.ExpandedStoreProfiles.Contains(key, StringComparer.OrdinalIgnoreCase))
                                    settings.ExpandedStoreProfiles.Add(key);
                            }
                            _ = SaveSnapshotAsync(); RenderCurrentPage();
                        });
                        showLink.HorizontalAlignment = HorizontalAlignment.Center;
                        repoStack.Children.Add(showLink);
                    }

                    var repoCard = Nx.Card(repoStack, padding: 13);
                    repoCard.Margin = new Thickness(0, 0, 0, 2);
                    ownerStack.Children.Add(repoCard);
                    Nx.AnimateIn(repoCard, 220, 5);
                }
                var ownerCard = Nx.Card(ownerStack, padding: 14);
                _pageHost.Children.Add(ownerCard);
                Nx.AnimateIn(ownerCard, 230, 7);
            }
        }
        else
        {
            _pageHost.Children.Add(SectionTitle("ПЛАТНЫЕ ПОДПИСКИ"));
            foreach (var offer in StoreCatalog.PaidOffers)
            {
                var card = new StackPanel { Spacing = 12 };
                card.Children.Add(Nx.Row(12,
                    Nx.Icon(Nx.Icons.Shield, Nx.Violet, 23),
                    Nx.Column(4,
                        Nx.Label(offer.Title, 16, Nx.Text, FontWeight.SemiBold),
                        Nx.Label(offer.Note, 11, Nx.Muted, wrap: true))));
                card.Children.Add(Nx.PrimaryButton("↗  Открыть в Telegram", () => OpenExternal(offer.Url)));
                var offerCard = Nx.Card(card, padding: 16);
                _pageHost.Children.Add(offerCard);
                Nx.AnimateIn(offerCard, 200, 6);
            }
            _pageHost.Children.Add(Nx.Label(
                "Покупка и условия платной услуги оформляются у стороннего поставщика. Tornex не принимает оплату и не выступает продавцом этих услуг.",
                11, Nx.Muted, wrap: true));
        }
    }

    private void BuildRoutesPage()
    {
        var settings = _snapshot.Settings;
        _pageHost.Children.Add(Heading("Маршруты", "Приложения, домены и DNS"));

        var modeCard = new StackPanel { Spacing = 12 };
        modeCard.Children.Add(Nx.Label("Какие приложения идут через VPN", 16, Nx.Text, FontWeight.SemiBold));
        var modeValues = new[] { "all", "include", "exclude" };
        var currentModeIndex = Array.IndexOf(modeValues, settings.RoutingMode);
        void SetMode(string value)
        {
            settings.RoutingMode = value;
            _ = SaveSettingsAndNotify("Маршрутизация");
            RenderCurrentPage();
        }
        modeCard.Children.Add(Nx.Segmented(
            ["Выкл.", "Вкл.", "Обход"],
            Math.Max(0, currentModeIndex),
            index => SetMode(modeValues[index])));
        var modeText = settings.RoutingMode switch
        {
            "include" => "Через VPN пойдут только выбранные приложения.",
            "exclude" => "Выбранные приложения пойдут напрямую, остальные — через VPN.",
            _ => "Весь трафик идёт через выбранный сервер, кроме локальных адресов при включённом обходе LAN."
        };
        modeCard.Children.Add(Nx.Label(modeText, 12, Nx.Muted, wrap: true));
        if (settings.RoutingMode is "include" or "exclude")
        {
            modeCard.Children.Add(Nx.GhostButton(
                $"Выбрать приложения · {settings.SelectedPackages.Count}",
                () => { _ = ShowRouteAppsPickerAsync(); },
                icon: Nx.Icons.FolderOpen));
            if (settings.RoutingMode == "include" && settings.SelectedPackages.Count == 0)
                modeCard.Children.Add(Nx.Label("Выберите хотя бы одно приложение, иначе VPN не сможет запуститься.", 11, Nx.Amber, wrap: true));
        }
        _pageHost.Children.Add(Nx.Card(modeCard, padding: 16));

        var networkCard = new StackPanel { Spacing = 8 };
        networkCard.Children.Add(SettingToggle("Обход LAN", "Частные IPv4/IPv6-сети направлять напрямую", settings.BypassLan, async value =>
        {
            settings.BypassLan = value;
            await SaveSettingsAndNotify("Маршрутизация");
        }));
        networkCard.Children.Add(SettingToggle("Автопереподключение", "До 5 попыток после неожиданной остановки ядра", settings.AutoReconnect, async value =>
        {
            settings.AutoReconnect = value;
            await SaveSettingsAndNotify("Маршрутизация");
        }));
        _pageHost.Children.Add(Nx.Card(networkCard, padding: 16));

        var dnsModes = new[] { "cloudflare", "google", "quad9" };
        var dnsCard = new StackPanel { Spacing = 11 };
        dnsCard.Children.Add(Nx.Label("Зашифрованный DNS", 16, Nx.Text, FontWeight.SemiBold));
        dnsCard.Children.Add(Nx.Label("DoH-провайдер для DNS-запросов внутри туннеля", 12, Nx.Muted, wrap: true));
        void SetDns(string mode)
        {
            settings.DnsMode = mode;
            (settings.RemoteDnsAddress, settings.RemoteDnsServerName) = mode switch
            {
                "google" => ("8.8.8.8", "dns.google"),
                "quad9" => ("9.9.9.9", "dns.quad9.net"),
                _ => ("1.1.1.1", "cloudflare-dns.com")
            };
            _ = SaveSettingsAndNotify("DNS");
            RenderCurrentPage();
        }
        dnsCard.Children.Add(Nx.Segmented(
            ["Cloudflare", "Google", "Quad9"],
            Math.Max(0, Array.IndexOf(dnsModes, settings.DnsMode)),
            index => SetDns(dnsModes[index])));
        dnsCard.Children.Add(Nx.Label(
            "Адрес VPN-сервера до запуска туннеля определяется через DoT по обычной сети. DNS из WireGuard .conf идёт через WireGuard.",
            11, Nx.Muted, wrap: true));
        _pageHost.Children.Add(Nx.Card(dnsCard, padding: 16));

        var domains = new StackPanel { Spacing = 12 };
        domains.Children.Add(Nx.Label("Сайты и домены", 16, Nx.Text, FontWeight.SemiBold));
        domains.Children.Add(Nx.Label(
            "Правила применяются по домену и поддоменам. В режиме «Обход» отдельный сайт можно вернуть в VPN даже для приложения из списка обхода. В режиме «Только выбранные» правила действуют внутри выбранных приложений. До 200 доменов в категории.",
            11, Nx.Muted, wrap: true));
        var domainButtons = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            RowDefinitions = new RowDefinitions("Auto,Auto"),
            ColumnSpacing = 8,
            RowSpacing = 8
        };
        var directDomains = Nx.GhostButton($"В обход · {settings.DirectDomains.Count}",
            () => { _ = EditDomainListAsync("В обход VPN", settings.DirectDomains, list => settings.DirectDomains = list); },
            color: Nx.Cyan);
        var proxyDomains = Nx.GhostButton($"Через VPN · {settings.ProxyDomains.Count}",
            () => { _ = EditDomainListAsync("Через VPN", settings.ProxyDomains, list => settings.ProxyDomains = list); },
            color: Nx.Violet);
        var blockedDomains = Nx.GhostButton($"Блокировать · {settings.BlockedDomains.Count}",
            () => { _ = EditDomainListAsync("Блокировать домены", settings.BlockedDomains, list => settings.BlockedDomains = list); },
            color: Nx.Red);
        Grid.SetColumn(proxyDomains, 1);
        domainButtons.Children.Add(directDomains);
        domainButtons.Children.Add(proxyDomains);
        Grid.SetRow(blockedDomains, 1);
        Grid.SetColumnSpan(blockedDomains, 2);
        domainButtons.Children.Add(blockedDomains);
        domains.Children.Add(domainButtons);
        domains.Children.Add(Nx.Label(
            "Например: vk.ru в «В обход» — сайт пойдёт напрямую. Добавьте vk.ru в «Через VPN», чтобы направить его через туннель. Если домен есть в списке блокировки, он будет заблокирован.",
            10, Nx.Muted, wrap: true));
        if (!settings.SniffingEnabled &&
            (settings.DirectDomains.Count > 0 || settings.ProxyDomains.Count > 0 || settings.BlockedDomains.Count > 0))
        {
            domains.Children.Add(Nx.Label(
                "Внимание: анализ доменов выключен. Для надёжного распознавания HTTPS/QUIC-сайтов включите Sniffing в настройках трафика; без него часть соединений может не совпасть с правилом.",
                11, Nx.Amber, wrap: true));
        }
        _pageHost.Children.Add(Nx.Card(domains, padding: 16));

        var killSwitch = new StackPanel { Spacing = 8 };
        killSwitch.Children.Add(Nx.Label("Kill Switch — системная защита Windows", 16, Nx.Text, FontWeight.SemiBold));
        killSwitch.Children.Add(SettingToggle(
            "Блокировать трафик вне VPN (WFP)",
            "Включает фильтры WFP на исходящих IP-пакетном и транспортном слоях IPv4/IPv6. Разрешаются loopback, IP-адреса серверных endpoint-ов активной конфигурации (с ограничением порта/протокола на транспортном уровне), DNS bootstrap через настроенный адрес и порт 853/TCP, адаптер TornexVPN, IPv6 Neighbor Discovery на IP-пакетном слое, DHCPv6 UDP/547 и узкий DHCPv4 UDP/67 к известным DHCP-серверам; локальная сеть — при включённом обходе LAN. Системные DNS Windows временно разрешаются только на время определения IP VPN-сервера и затем снова блокируются. При отключении VPN прямой интернет останется заблокированным, пока выключатель не будет отключён.",
            settings.KillSwitchEnabled, SetKillSwitchEnabledAsync));
        var wfpActive = _engine.KillSwitchIsActive;
        var statusText = _killSwitchError is not null
            ? "ОШИБКА: защита не активна. " + _killSwitchError
            : settings.KillSwitchEnabled && wfpActive
                ? "WFP-фильтры активны. Прямой исходящий трафик блокируется; разрешены только endpoint-ы текущего VPN-профиля и перечисленные исключения."
                : settings.KillSwitchEnabled
                    ? "Защита включена в настройках, но WFP-фильтры ещё не активны. Повторите включение или перезапустите приложение от администратора."
                    : "Защита выключена. При остановке VPN интернет продолжит работать напрямую.";
        killSwitch.Children.Add(Nx.Label(statusText, 11, _killSwitchError is not null ? Nx.Red : settings.KillSwitchEnabled && wfpActive ? Nx.Green : Nx.Muted, wrap: true));
        killSwitch.Children.Add(Nx.Label(
            "Системные DNS-резолверы Windows не находятся в постоянном allow-list: IP/порт 53 UDP и TCP временно открываются только на время определения адреса VPN endpoint, затем правила удаляются. На IP-пакетном слое разрешается адрес серверного endpoint, а транспортные фильтры дополнительно ограничивают порт и TCP/UDP. DHCP и IPv6 link-local multicast разрешены только для обслуживания сети. Динамические WFP-фильтры автоматически снимаются Windows при завершении процесса Tornex; после полного выхода из клиента защита не сохраняется.",
            10, Nx.Muted, wrap: true));
        _pageHost.Children.Add(Nx.Card(killSwitch, padding: 16, borderColor: Nx.A(settings.KillSwitchEnabled && wfpActive ? Nx.Green : Nx.Amber, 0.55)));
    }

    private async Task SetKillSwitchEnabledAsync(bool enabled)
    {
        var settings = _snapshot.Settings;
        var previous = settings.KillSwitchEnabled;
        _killSwitchError = null;
        _busy = true;
        _messageLine.Text = enabled ? "Устанавливаю фильтры Windows Filtering Platform…" : "Отключаю фильтры Windows Filtering Platform…";
        RenderCurrentPage();
        try
        {
            await _engine.SetKillSwitchEnabledAsync(enabled, GetConnectionTarget(), settings);
            settings.KillSwitchEnabled = enabled;
            await SaveSnapshotAsync();
            _messageLine.Text = enabled
                ? "WFP Kill Switch активирован. Трафик вне VPN заблокирован."
                : "WFP Kill Switch отключён. Обычный сетевой доступ восстановлен.";
        }
        catch (Exception ex)
        {
            settings.KillSwitchEnabled = previous;
            var rollbackMessage = "";
            if (_engine.KillSwitchIsActive != previous)
            {
                try
                {
                    await _engine.SetKillSwitchEnabledAsync(previous, GetConnectionTarget(), settings);
                }
                catch (Exception rollbackException)
                {
                    rollbackMessage = " Не удалось вернуть предыдущее состояние WFP: " + rollbackException.Message;
                }
            }
            _killSwitchError = ex.Message + rollbackMessage;
            _messageLine.Text = "Не удалось изменить WFP Kill Switch: " + _killSwitchError;
            await ShowMessageAsync("WFP Kill Switch", _killSwitchError);
        }
        finally
        {
            _busy = false;
            RenderCurrentPage();
        }
    }

    private void BuildSettingsPage()
    {
        var settings = _snapshot.Settings;
        if (_settingsSection == "overview")
        {
            _pageHost.Children.Add(Heading("Настройки", "Параметры Tornex и управления VPN"));
            _pageHost.Children.Add(SectionTitle("ПАРАМЕТРЫ"));
            _pageHost.Children.Add(SettingsLink("Настройки трафика и ядра", "DNS, TUN, транспорт и параметры VPN-движка", Nx.Icons.Router, "traffic"));
            _pageHost.Children.Add(SettingsLink("Пинг", "Проверка задержки серверов и активного туннеля", Nx.Icons.Speed, "ping"));
            _pageHost.Children.Add(SettingsLink("Статистика", "Текущая скорость, история трафика и VPN-сеансов", Nx.Icons.Speed, "statistics"));
            _pageHost.Children.Add(SettingsLink("Настройки приложения", "Поведение клиента, уведомления и оформление", Nx.Icons.Settings, "app"));
            _pageHost.Children.Add(SettingsLink("Пользовательские правила и маршрутизация", "Домены, IP/CIDR, приложения и правила маршрутов", Nx.Icons.FolderOpen, "route-rules"));
            _pageHost.Children.Add(SettingsLink("Правила трафика", "Пресеты маршрутизации, QUIC и UDP", Nx.Icons.Tune, "traffic-rules"));
            _pageHost.Children.Add(SettingsLink("Rule-set и георесурсы", "Удалённые наборы правил sing-box", Nx.Icons.Public, "geo"));
            _pageHost.Children.Add(SettingsLink("URL-схемы и команды", "Импорт конфигураций и внешнее управление", Nx.Icons.Public, "url"));
            _pageHost.Children.Add(SettingsLink("Журнал и диагностика", "Уровень логирования, хранение и просмотр журналов", Nx.Icons.FolderOpen, "logs"));
            _pageHost.Children.Add(SectionTitle("РЕЗЕРВНАЯ КОПИЯ"));
            _pageHost.Children.Add(SettingsLink("Резервная копия", "Экспорт и восстановление профилей и подписок", Nx.Icons.Lock, "backup"));
            _pageHost.Children.Add(SectionTitle("СИСТЕМА WINDOWS"));
            _pageHost.Children.Add(SettingsLink("Защита Windows", "WFP Kill Switch и блокировка трафика вне VPN", Nx.Icons.Shield, "security"));
            _pageHost.Children.Add(SettingsLink("Разрешения Windows", "Права администратора, ядро и системные компоненты", Nx.Icons.Shield, "permissions"));
            _pageHost.Children.Add(SectionTitle("О ПРОГРАММЕ"));
            _pageHost.Children.Add(SettingsLink("О программе", "Версия Tornex и сведения о платформе", Nx.Icons.Settings, "about"));
            return;
        }

        _pageHost.Children.Add(ActionButton("‹  Все настройки", () =>
        {
            CaptureCurrentPageUiState();
            _settingsSection = "overview";
            _snapshot.Settings.WindowsLastSettingsSection = _settingsSection;
            RenderCurrentPage();
        }, false));
        switch (_settingsSection)
        {
            case "traffic": BuildTrafficSettings(settings); break;
            case "ping": BuildPingSettings(settings); break;
            case "statistics": BuildStatisticsSettings(); break;
            case "app": BuildApplicationSettings(settings); break;
            case "url": BuildUrlSettings(); break;
            case "traffic-rules": BuildTrafficRuleSettings(settings); break;
            case "route-rules": BuildCustomRouteSettings(settings); break;
            case "geo": BuildRemoteRuleSetSettings(settings); break;
            case "security": BuildWindowsSecuritySettings(settings); break;
            case "logs": BuildLogSettings(settings); break;
            case "backup": BuildBackupSettings(); break;
            case "permissions": BuildPermissionSettings(); break;
            case "about": BuildAboutSettings(); break;
            default: _settingsSection = "overview"; BuildSettingsPage(); break;
        }
    }

    private Control SettingsLink(string title, string subtitle, string iconPath, string section)
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), MinHeight = 62 };
        var icon = Nx.Icon(iconPath, Nx.Violet, 23);
        icon.Margin = new Thickness(2, 0, 14, 0);
        icon.VerticalAlignment = VerticalAlignment.Center;
        grid.Children.Add(icon);
        var info = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(Nx.Label(title, 14, Nx.Text, FontWeight.SemiBold, wrap: true));
        info.Children.Add(Nx.Label(subtitle, 11, Nx.Muted, wrap: true));
        Grid.SetColumn(info, 1); grid.Children.Add(info);
        var chevron = Nx.Icon(Nx.Icons.ChevronRight, Nx.Muted, 20);
        chevron.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(chevron, 2); grid.Children.Add(chevron);
        return Nx.Card(grid, onClick: () =>
        {
            CaptureCurrentPageUiState();
            _settingsSection = section;
            _snapshot.Settings.WindowsLastSettingsSection = section;
            RenderCurrentPage();
        }, padding: 14);
    }

    private StackPanel SettingsSection(string title, string subtitle)
    {
        var stack = new StackPanel { Spacing = 12 };
        stack.Children.Add(Heading(title, subtitle));
        return stack;
    }

    private Control SettingsChoice(string title, IReadOnlyList<string> options, string selected, Func<string, Task> changed)
    {
        var stack = new StackPanel { Spacing = 6 };
        stack.Children.Add(Nx.Label(title, 12, Nx.Muted, FontWeight.SemiBold, wrap: true));
        var items = options.Select(value => new ComboBoxItem { Content = ChoiceLabel(value, title), Tag = value }).ToList();
        var combo = new ComboBox
        {
            ItemsSource = items,
            SelectedItem = items.FirstOrDefault(x => string.Equals(x.Tag?.ToString(), selected, StringComparison.OrdinalIgnoreCase)) ?? items[0],
            HorizontalAlignment = HorizontalAlignment.Stretch,
            MinHeight = 42,
            Padding = new Thickness(10, 7),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line)
        };
        combo.SelectionChanged += async (_, _) =>
        {
            if (combo.SelectedItem is ComboBoxItem item && item.Tag is string value) await changed(value);
        };
        stack.Children.Add(combo);
        return stack;
    }

    private static string ChoiceLabel(string value, string context) => value switch
    {
        "cloudflare" => "Cloudflare", "google" => "Google", "quad9" => "Quad9",
        "https" => "DNS over HTTPS", "tls" => "DNS over TLS", "quic" => "DNS over QUIC", "h3" => "DNS over HTTP/3", "udp" => "Обычный UDP",
        "prefer_ipv4" => "IPv4 предпочтительно", "prefer_ipv6" => "IPv6 предпочтительно", "ipv4_only" => "Только IPv4", "ipv6_only" => "Только IPv6",
        "as_is" => "Без преобразования", "ip_if_non_match" => "IP при несовпадении", "ip_on_demand" => "IP по необходимости",
        "h2mux" => "H2 multiplex", "smux" => "SMux", "yamux" => "Yamux",
        "record" => "TLS record", "hello" => "TLS ClientHello",
        "xudp" => "XUDP", "packetaddr" => "PacketAddr", "disabled" => "Отключено",
        "time" => "По задержке", "name" => "По названию", "numeric" => "Числом", "text" => "Текстом",
        "tcp" => "TCP", "icmp" => "ICMP", "proxy_get" => "Proxy GET", "proxy_head" => "Proxy HEAD",
        "default" => "По умолчанию / избранные", "none" => "Без сортировки", "ping" => "По задержке",
        "double" => "Double · два запроса", "keepalive" => "KeepAlive · соединение открыто",
        "0" when context == "Хранить журнал приложения" => "Не хранить",
        "1" when context == "Хранить журнал приложения" => "1 час",
        "6" when context == "Хранить журнал приложения" => "6 часов",
        "24" when context == "Хранить журнал приложения" => "24 часа",
        "168" when context == "Хранить журнал приложения" => "7 дней",
        "scale" => "Шкала", "both" => "Число + шкала", "dots" => "Точки",
        "all" when context == "Фильтр по задержке" => "Все", "fast" => "≤100 мс", "medium" => "101–200 мс", "slow" => ">200 мс", "untested" => "Без замера",
        "classic" => "Классический", "compact" => "Компактный",
        _ when context == "Размер текста" && double.TryParse(value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var scale) => $"{Math.Round(scale * 100):0}%",
        "dark" => "Тёмная", "light" => "Светлая", "system" => "Как в Windows", "green" => "Зелёная", "dendi" => "Dendy", "amoled" => "AMOLED",
        "all" => "Весь трафик через VPN", "include" => "Только выбранные процессы", "exclude" => "Все, кроме выбранных процессов",
        "proxy" => "Через VPN", "direct" => "Напрямую", "reject" => "Блокировать",
        "basic" => "Базовый", "ru_direct" => "Домены RU/SU напрямую", "tracker_block" => "Блокировка трекеров", "social_proxy" => "Социальные сети через VPN",
        "trace" => "Trace", "debug" => "Debug", "info" => "Info", "warn" => "Warning", "error" => "Error", "fatal" => "Fatal", "panic" => "Panic",
        _ => value
    };

    private TextBox SettingsInput(string value, string placeholder = "") => new()
    {
        Text = value,
        PlaceholderText = placeholder,
        Padding = new Thickness(12, 9),
        MinHeight = 42,
        Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
        VerticalContentAlignment = VerticalAlignment.Center
    };

    private async Task SaveSettingsAndNotify(string title, string message = "Параметры сохранены. Для активного туннеля переподключитесь, чтобы применить изменения.")
    {
        await SaveSnapshotAsync();
        var engineSettingsChanged = title is "DNS" or "TUN" or "Multiplex" or "TLS" or "UDP" or "VLESS" or "Прокси" or "Сеть" or "QUIC" or "Правила" or "Маршрутизация" or "Журналы";
        var selected = SelectedNode();
        if (engineSettingsChanged && _snapshot.Settings.RestartOnSettingsChange &&
            _engineStatus.State == TunnelState.Running && selected is not null && !_busy)
        {
            _busy = true;
            _messageLine.Text = title + ": перезапускаю туннель для применения параметров…";
            RenderCurrentPage();
            try
            {
                await _engine.DisconnectAsync();
                await _engine.ConnectAsync(selected, _snapshot.Settings);
                _messageLine.Text = title + ": параметры применены, VPN переподключён.";
                ShowToast(title + ": настройки применены, VPN переподключён.");
            }
            catch (Exception ex)
            {
                _messageLine.Text = title + ": ошибка перезапуска — " + ex.Message;
                await ShowMessageAsync("Не удалось применить настройки", ex.Message);
            }
            finally
            {
                _busy = false;
                RenderCurrentPage();
            }
            return;
        }
        _messageLine.Text = title + ": " + message;
        ShowToast(title + ": " + message);
    }

    private void BuildTrafficSettings(AppSettings settings)
    {
        var root = SettingsSection("Настройки трафика и ядра", "Параметры DNS, Windows TUN и дополнительных сетевых функций");
        var dns = new StackPanel { Spacing = 10 };
        dns.Children.Add(SectionTitle("DNS"));
        dns.Children.Add(SettingsChoice("DNS-провайдер", ["cloudflare", "google", "quad9"], settings.DnsMode, async v => { settings.DnsMode = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingsChoice("Протокол удалённого DNS", ["https", "tls", "quic", "h3", "udp"], settings.RemoteDnsProtocol, async v => { settings.RemoteDnsProtocol = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingToggle("Предпочитать IPv6", "Использовать IPv6 как приоритет для новых DNS-запросов; ручная стратегия DNS ниже может уточнить режим.", settings.PreferIpv6, async v => { settings.PreferIpv6 = v; settings.DnsStrategy = v ? "prefer_ipv6" : "prefer_ipv4"; await SaveSettingsAndNotify("DNS"); RenderCurrentPage(); }));
        dns.Children.Add(SettingsChoice("Стратегия DNS", ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"], settings.DnsStrategy, async v => { settings.DnsStrategy = v; settings.PreferIpv6 = v is "prefer_ipv6" or "ipv6_only"; await SaveSettingsAndNotify("DNS"); RenderCurrentPage(); }));
        dns.Children.Add(SettingToggle("Локальный DNS", "Использовать системный DNS-резолвер Windows как финальный DNS-сервер sing-box. При активном WFP Kill Switch DNS-запросы вне TUN не проходят; используйте удалённый DNS, если системный резолвер недоступен через VPN.", settings.LocalDnsEnabled, async v => { settings.LocalDnsEnabled = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingToggle("FakeIP DNS", "Включить FakeIP и обратное сопоставление DNS.", settings.FakeDnsEnabled, async v => { settings.FakeDnsEnabled = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingToggle("Использовать DNS из импортированного JSON", "Сохраняет настройку совместимости с Android; активный режим зависит от структуры импортированного профиля.", settings.UseImportedJsonDns, async v => { settings.UseImportedJsonDns = v; await SaveSettingsAndNotify("DNS"); }));
        var remoteAddress = SettingsInput(settings.RemoteDnsAddress, "1.1.1.1");
        var remoteName = SettingsInput(settings.RemoteDnsServerName, "cloudflare-dns.com");
        var bootstrapAddress = SettingsInput(settings.BootstrapDnsAddress, "223.5.5.5");
        var bootstrapName = SettingsInput(settings.BootstrapDnsServerName, "dns.alidns.com");
        dns.Children.Add(Nx.Label("Адрес удалённого DNS", 11, Nx.Muted)); dns.Children.Add(remoteAddress);
        dns.Children.Add(Nx.Label("TLS / HTTPS server name", 11, Nx.Muted)); dns.Children.Add(remoteName);
        dns.Children.Add(Nx.Label("Bootstrap DNS · IP", 11, Nx.Muted)); dns.Children.Add(bootstrapAddress);
        dns.Children.Add(Nx.Label("Bootstrap DNS · server name", 11, Nx.Muted)); dns.Children.Add(bootstrapName);
        dns.Children.Add(ActionButton("Сохранить параметры DNS", async () =>
        {
            settings.RemoteDnsAddress = remoteAddress.Text?.Trim() ?? "1.1.1.1";
            settings.RemoteDnsServerName = remoteName.Text?.Trim() ?? "cloudflare-dns.com";
            settings.BootstrapDnsAddress = bootstrapAddress.Text?.Trim() ?? "223.5.5.5";
            settings.BootstrapDnsServerName = bootstrapName.Text?.Trim() ?? "dns.alidns.com";
            await SaveSettingsAndNotify("DNS");
        }, true));
        root.Children.Add(Card(dns));

        var latency = new StackPanel { Spacing = 8 };
        latency.Children.Add(SectionTitle("ТЕСТОВЫЙ URL ДЛЯ АВТОВЫБОРА СЕРВЕРА"));
        latency.Children.Add(Nx.Label("Отдельный HTTPS URL для проверки доступности через временно запущенный туннель. Не путать с URL на странице «Проверка задержки».", 11, Nx.Muted, wrap: true));
        var latencyUrl = SettingsInput(settings.LatencyTestUrl, "https://www.gstatic.com/generate_204");
        latency.Children.Add(latencyUrl);
        latency.Children.Add(ActionButton("Сохранить URL авто-проверки", async () =>
        {
            if (!Uri.TryCreate(latencyUrl.Text?.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo))
            {
                await ShowMessageAsync("Некорректный URL", "Укажите HTTPS URL без имени пользователя и пароля.");
                return;
            }
            settings.LatencyTestUrl = uri.AbsoluteUri;
            await SaveSettingsAndNotify("Автовыбор сервера");
        }, true));
        root.Children.Add(Card(latency));

        var tun = new StackPanel { Spacing = 10 };
        tun.Children.Add(SectionTitle("TUN И МАРШРУТИЗАЦИЯ"));
        tun.Children.Add(SettingToggle("Обход локальной сети", "Частные IPv4/IPv6-сети будут направляться напрямую.", settings.BypassLan, async v => { settings.BypassLan = v; await SaveSettingsAndNotify("TUN"); }));
        tun.Children.Add(SettingToggle("Sniffing", "Определять домен назначения из проходящего трафика.", settings.SniffingEnabled, async v => { settings.SniffingEnabled = v; await SaveSettingsAndNotify("TUN"); }));
        tun.Children.Add(SettingsChoice("Стратегия доменов", ["as_is", "ip_if_non_match", "ip_on_demand"], settings.DomainStrategy, async v => { settings.DomainStrategy = v; await SaveSettingsAndNotify("TUN"); }));
        var mtu = SettingsInput(settings.Mtu.ToString(), "1400");
        var v4 = SettingsInput(settings.TunIpv4Cidr, "172.19.0.1/30");
        var v6 = SettingsInput(settings.TunIpv6Cidr, "fdfe:dcba:9876::1/126");
        var excludedCidrs = RuleEditor("Исключить IP/CIDR из TUN", settings.ExcludedRouteCidrs);
        tun.Children.Add(Nx.Label("MTU", 11, Nx.Muted)); tun.Children.Add(mtu);
        tun.Children.Add(Nx.Label("IPv4-адрес TUN", 11, Nx.Muted)); tun.Children.Add(v4);
        tun.Children.Add(Nx.Label("IPv6-адрес TUN", 11, Nx.Muted)); tun.Children.Add(v6);
        tun.Children.Add(excludedCidrs.Card);
        tun.Children.Add(ActionButton("Сохранить TUN", async () =>
        {
            if (!int.TryParse(mtu.Text, out var n) || n is < 1280 or > 9000)
            {
                await ShowMessageAsync("Некорректный MTU", "Введите значение от 1280 до 9000 байт.");
                return;
            }
            var ipv4 = v4.Text?.Trim() ?? string.Empty;
            var ipv6 = v6.Text?.Trim() ?? string.Empty;
            if (!IsValidCidr(ipv4, AddressFamily.InterNetwork))
            {
                await ShowMessageAsync("Некорректный IPv4 CIDR", "Укажите IPv4-адрес и префикс от 0 до 32, например 172.19.0.1/30.");
                return;
            }
            if (!IsValidCidr(ipv6, AddressFamily.InterNetworkV6))
            {
                await ShowMessageAsync("Некорректный IPv6 CIDR", "Укажите IPv6-адрес и префикс от 0 до 128, например fdfe:dcba:9876::1/126.");
                return;
            }
            var excluded = ParseLines(excludedCidrs.Input.Text).Distinct(StringComparer.OrdinalIgnoreCase).Take(64).ToList();
            if (excluded.Any(value => !IsValidCidr(value, null)))
            {
                await ShowMessageAsync("Некорректный CIDR", "Каждое исключение должно быть IP-адресом или сетью с корректным префиксом, например 192.168.0.0/16.");
                return;
            }
            settings.Mtu = n;
            settings.TunIpv4Cidr = ipv4;
            settings.TunIpv6Cidr = ipv6;
            settings.ExcludedRouteCidrs = excluded;
            await SaveSettingsAndNotify("TUN");
        }, true));
        root.Children.Add(Card(tun));

        var network = new StackPanel { Spacing = 10 };
        network.Children.Add(SectionTitle("ДОПОЛНИТЕЛЬНЫЕ СЕТЕВЫЕ ФУНКЦИИ"));
        network.Children.Add(SettingToggle("Multiplex", "Мультиплексирование соединений для поддерживаемых протоколов.", settings.MultiplexEnabled, async v => { settings.MultiplexEnabled = v; await SaveSettingsAndNotify("Multiplex"); }));
        network.Children.Add(SettingsChoice("Multiplex protocol", ["h2mux", "smux", "yamux"], settings.MultiplexProtocol, async v => { settings.MultiplexProtocol = v; await SaveSettingsAndNotify("Multiplex"); }));
        var maxMux = SettingsInput(settings.MultiplexMaxConnections.ToString(), "4");
        network.Children.Add(Nx.Label("Максимум соединений multiplex", 11, Nx.Muted)); network.Children.Add(maxMux);
        network.Children.Add(SettingToggle("TLS record fragmentation", "Разделять TLS record для совместимых сценариев обхода фильтрации.", settings.TlsRecordFragment, async v => { settings.TlsRecordFragment = v; await SaveSettingsAndNotify("TLS"); }));
        network.Children.Add(SettingsChoice("Режим TLS fragmentation", ["record", "hello"], settings.TlsFragmentMode, async v => { settings.TlsFragmentMode = v; await SaveSettingsAndNotify("TLS"); }));
        var fallbackDelay = SettingsInput(settings.TlsFragmentFallbackDelayMillis.ToString(), "500");
        network.Children.Add(Nx.Label("TLS fallback delay, мс", 11, Nx.Muted)); network.Children.Add(fallbackDelay);
        network.Children.Add(SettingToggle("UDP fragmentation", "Включить фрагментацию UDP там, где это поддерживает выбранный outbound.", settings.UdpFragmentEnabled, async v => { settings.UdpFragmentEnabled = v; await SaveSettingsAndNotify("UDP"); }));
        network.Children.Add(SettingsChoice("VLESS packet encoding", ["xudp", "packetaddr", "disabled"], settings.VlessPacketEncoding, async v => { settings.VlessPacketEncoding = v; await SaveSettingsAndNotify("VLESS"); }));
        network.Children.Add(SettingToggle("Локальный SOCKS/HTTP proxy", "Поднять локальные прокси-порты вместе с TUN.", settings.LocalProxyEnabled, async v => { settings.LocalProxyEnabled = v; await SaveSettingsAndNotify("Прокси"); }));
        var socks = SettingsInput(settings.LocalSocksPort.ToString(), "10808");
        var http = SettingsInput(settings.LocalHttpPort.ToString(), "10809");
        network.Children.Add(Nx.Label("SOCKS5 порт", 11, Nx.Muted)); network.Children.Add(socks);
        network.Children.Add(Nx.Label("HTTP порт", 11, Nx.Muted)); network.Children.Add(http);
        network.Children.Add(SettingToggle("Разрешить доступ к локальному прокси из LAN", "Открывает прокси для других устройств локальной сети. Требует включённой авторизации.", settings.LocalProxyAllowLan, async v =>
        {
            settings.LocalProxyAllowLan = v;
            if (v) settings.LocalProxyAuthEnabled = true;
            await SaveSettingsAndNotify("Прокси");
            RenderCurrentPage();
        }));
        network.Children.Add(SettingToggle("Авторизация локального прокси", "Защищает SOCKS5 и HTTP proxy именем пользователя и паролем.", settings.LocalProxyAuthEnabled, async v =>
        {
            settings.LocalProxyAuthEnabled = v;
            if (!v) settings.LocalProxyAllowLan = false;
            await SaveSettingsAndNotify("Прокси");
            RenderCurrentPage();
        }));
        var proxyUser = SettingsInput(settings.LocalProxyUsername, "tornex");
        var proxyPassword = new TextBox
        {
            Text = settings.LocalProxyPassword,
            PasswordChar = '●',
            MinHeight = 42,
            Padding = new Thickness(12, 9),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            VerticalContentAlignment = VerticalAlignment.Center
        };
        network.Children.Add(Nx.Label("Логин прокси", 11, Nx.Muted)); network.Children.Add(proxyUser);
        network.Children.Add(Nx.Label("Пароль прокси", 11, Nx.Muted)); network.Children.Add(proxyPassword);
        network.Children.Add(ActionButton("Сохранить сетевые параметры", async () =>
        {
            if (int.TryParse(maxMux.Text, out var m)) settings.MultiplexMaxConnections = Math.Clamp(m, 1, 32);
            if (int.TryParse(socks.Text, out var sp)) settings.LocalSocksPort = Math.Clamp(sp, 1024, 65535);
            if (int.TryParse(http.Text, out var hp)) settings.LocalHttpPort = Math.Clamp(hp, 1024, 65535);
            if (int.TryParse(fallbackDelay.Text, out var delay)) settings.TlsFragmentFallbackDelayMillis = Math.Clamp(delay, 0, 5000);
            settings.LocalProxyUsername = proxyUser.Text?.Trim() ?? settings.LocalProxyUsername;
            if (!string.IsNullOrEmpty(proxyPassword.Text)) settings.LocalProxyPassword = proxyPassword.Text;
            if (settings.LocalProxyAuthEnabled && (string.IsNullOrWhiteSpace(settings.LocalProxyUsername) || string.IsNullOrWhiteSpace(settings.LocalProxyPassword)))
            {
                await ShowMessageAsync("Прокси", "Для включённой авторизации укажите и логин, и пароль.");
                return;
            }
            await SaveSettingsAndNotify("Сеть");
        }, true));
        root.Children.Add(Card(network));
        _pageHost.Children.Add(root);
    }

    private void BuildPingSettings(AppSettings settings)
    {
        var root = SettingsSection("Пинг", "Метод измерения, тайм-аут и проверка активного туннеля");
        var stack = new StackPanel { Spacing = 10 };
        stack.Children.Add(SectionTitle("ТИП ПРОВЕРКИ"));
        stack.Children.Add(SettingsChoice("Метод", ["tcp", "icmp", "proxy_get", "proxy_head"], settings.PingMethod, async value =>
        {
            settings.PingMethod = value;
            await SaveSettingsAndNotify("Проверка");
            RenderCurrentPage();
        }));
        stack.Children.Add(Nx.Label("TCP измеряет установку TCP-соединения с адресом сервера. ICMP использует системный Echo Request Windows и может блокироваться сетью. Proxy GET/HEAD проверяет текущий активный туннель, а не отдельные серверы списка.", 12, Nx.Muted, wrap: true));
        stack.Children.Add(SectionTitle("РЕЖИМ PROXY GET/HEAD"));
        stack.Children.Add(SettingsChoice("Режим запроса", ["default", "double", "keepalive"], settings.PingMode, async value => { settings.PingMode = value; await SaveSettingsAndNotify("Проверка"); }));
        stack.Children.Add(Nx.Label("Double выполняет два запроса и показывает лучший результат. KeepAlive просит HTTP-соединение оставаться открытым; повторное использование соединения зависит от сервера.", 11, Nx.Muted, wrap: true));
        stack.Children.Add(SettingToggle("Проверять серверы при автовыборе", "Измерять время TCP или ICMP при автоматическом выборе наиболее доступного узла.", settings.AutoPingServers, async v => { settings.AutoPingServers = v; await SaveSettingsAndNotify("Проверка"); }));

        var timeout = SettingsInput(settings.PingTimeoutSeconds.ToString(), "5");
        stack.Children.Add(SectionTitle("ТАЙМ-АУТ И URL"));
        stack.Children.Add(Nx.Label("Тайм-аут, секунды (3–30)", 11, Nx.Muted));
        stack.Children.Add(timeout);
        stack.Children.Add(ActionButton("Сохранить тайм-аут", async () =>
        {
            if (!int.TryParse(timeout.Text, out var seconds) || seconds is < 3 or > 30)
            {
                await ShowMessageAsync("Некорректный тайм-аут", "Введите целое число от 3 до 30 секунд.");
                return;
            }
            settings.PingTimeoutSeconds = seconds;
            await SaveSettingsAndNotify("Проверка");
        }, true));
        var url = SettingsInput(settings.PingTestUrl, "https://www.gstatic.com/generate_204");
        stack.Children.Add(Nx.Label("URL теста (только HTTPS)", 11, Nx.Muted));
        stack.Children.Add(url);
        stack.Children.Add(ActionButton("Сохранить URL", async () =>
        {
            if (!Uri.TryCreate(url.Text?.Trim(), UriKind.Absolute, out var uri) || !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo))
            {
                await ShowMessageAsync("Некорректный URL", "Укажите корректный HTTPS URL без имени пользователя и пароля.");
                return;
            }
            settings.PingTestUrl = uri.AbsoluteUri;
            await SaveSettingsAndNotify("Проверка");
        }, false));

        stack.Children.Add(SettingsChoice("Сортировка списка серверов", ["default", "none", "ping", "name"], settings.ServerSortOrder, async value =>
        {
            settings.ServerSortOrder = value;
            settings.PingResultSortOrder = value == "name" ? "name" : "time";
            await SaveSettingsAndNotify("Сортировка");
        }));
        stack.Children.Add(SettingsChoice("Отображение задержки", ["numeric", "scale", "both", "dots"], settings.PingDisplayMode, async value => { settings.PingDisplayMode = value; await SaveSettingsAndNotify("Отображение ping"); RenderCurrentPage(); }));
        stack.Children.Add(SectionTitle("ПРОВЕРКА АКТИВНОГО VPN"));
        stack.Children.Add(Nx.Label("GET/HEAD проверяет текущий активный туннель отдельным HTTPS-запросом. Для проверки конкретных UDP-серверов (Hysteria2/TUIC/WireGuard) используется временный sing-box outbound и реальный запрос через него.", 11, Nx.Muted, wrap: true));
        stack.Children.Add(ActionButton(_tunnelProbeRunning ? "Проверяем…" : "Проверить активный туннель", ProbeCurrentTunnelAsync, true));
        if (!string.IsNullOrWhiteSpace(_tunnelProbeResult))
            stack.Children.Add(Nx.Label(_tunnelProbeResult, 12, _tunnelProbeResult.StartsWith("Ошибка", StringComparison.OrdinalIgnoreCase) ? Nx.Red : Nx.Green, wrap: true));
        root.Children.Add(Card(stack));
        _pageHost.Children.Add(root);
    }

    private void BuildStatisticsSettings()
    {
        var root = SettingsSection("Статистика", "Локальная история VPN-сеансов и трафика · хранение до 90 дней");
        var samples = _historySnapshot.Samples.OrderBy(x => x.At).ToList();
        var sessions = _historySnapshot.Sessions.OrderByDescending(x => x.StartedAt).ToList();
        var cutoff = DateTimeOffset.UtcNow.AddDays(-30);
        var recent = samples.Where(x => x.At >= cutoff).ToList();
        var received = recent.Sum(x => Math.Max(0, x.ReceivedBytes));
        var sent = recent.Sum(x => Math.Max(0, x.SentBytes));
        var activeSessions = sessions.Count(x => x.StartedAt >= cutoff);
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), RowDefinitions = new RowDefinitions("Auto,Auto") };
        AddStat(grid, 0, "ЗАГРУЖЕНО · 30 ДНЕЙ", FormatBytes(received));
        AddStat(grid, 1, "ОТПРАВЛЕНО · 30 ДНЕЙ", FormatBytes(sent));
        AddStat(grid, 0, "СЕАНСОВ · 30 ДНЕЙ", activeSessions.ToString());
        AddStat(grid, 1, "ЗАПИСЕЙ ТРАФИКА", samples.Count.ToString());
        Grid.SetRow(grid.Children[2], 1); Grid.SetRow(grid.Children[3], 1);
        root.Children.Add(Card(grid));

        var traffic = new StackPanel { Spacing = 8 };
        traffic.Children.Add(SectionTitle("ТРАФИК ПО ДНЯМ · ПОСЛЕДНИЕ 30 ДНЕЙ"));
        var daily = samples.Where(x => x.At >= DateTimeOffset.UtcNow.AddDays(-30))
            .GroupBy(x => x.At.ToLocalTime().Date).OrderByDescending(x => x.Key).Take(30).ToList();
        if (daily.Count == 0) traffic.Children.Add(Nx.Label("История появится после работы VPN. Трафик записывается каждые пять минут при активном TUN; завершение сеанса фиксируется отдельно.", 12, Nx.Muted, wrap: true));
        var dailyValues = daily.Select(day => new
        {
            Day = day,
            Down = day.Sum(x => Math.Max(0, x.ReceivedBytes)),
            Up = day.Sum(x => Math.Max(0, x.SentBytes))
        }).ToList();
        var maxDaily = dailyValues.Count == 0 ? 1L : Math.Max(1L, dailyValues.Max(x => x.Down + x.Up));
        foreach (var value in dailyValues)
        {
            var line = new StackPanel { Spacing = 3 };
            line.Children.Add(Nx.Label(value.Day.Key.ToString("dd.MM.yyyy"), 12, Nx.Text, FontWeight.SemiBold));
            line.Children.Add(new ProgressBar
            {
                Minimum = 0, Maximum = maxDaily, Value = value.Down + value.Up,
                Height = 8, Background = Brush(SurfaceHigh), Foreground = Brush(Cyan)
            });
            line.Children.Add(Nx.Label($"↓ {FormatBytes(value.Down)}   ↑ {FormatBytes(value.Up)}", 11, Nx.Muted));
            traffic.Children.Add(line);
        }
        root.Children.Add(Card(traffic));

        var sessionPanel = new StackPanel { Spacing = 8 };
        sessionPanel.Children.Add(SectionTitle("ПОСЛЕДНИЕ VPN-СЕАНСЫ"));
        if (sessions.Count == 0) sessionPanel.Children.Add(Nx.Label("Завершённые VPN-сеансы ещё не записаны.", 12, Nx.Muted));
        foreach (var session in sessions.Take(20))
        {
            var ended = session.EndedAt?.ToLocalTime().ToString("dd.MM.yyyy HH:mm") ?? "ещё идёт";
            var duration = session.Duration;
            var durationText = duration.TotalHours >= 1 ? $"{(int)duration.TotalHours} ч {duration.Minutes} мин" : $"{Math.Max(0, (int)duration.TotalMinutes)} мин";
            sessionPanel.Children.Add(Nx.Label($"{session.ServerName} · {session.StartedAt.ToLocalTime():dd.MM.yyyy HH:mm} — {ended}", 12, Nx.Text, FontWeight.SemiBold, wrap: true));
            sessionPanel.Children.Add(Nx.Label($"{durationText} · ↓ {FormatBytes(session.ReceivedBytes)} · ↑ {FormatBytes(session.SentBytes)}{(string.IsNullOrWhiteSpace(session.EndReason) ? "" : " · " + session.EndReason)}", 10, Nx.Muted, wrap: true));
        }
        root.Children.Add(Card(sessionPanel));
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Данные сохраняются локально в traffic-history.json в каталоге данных Tornex. Хранится до 90 дней; статистика не отправляется на сервер.", 11, Nx.Muted, wrap: true),
            ActionButton("Очистить историю", ClearTrafficHistoryAsync, false))));
        _pageHost.Children.Add(root);
    }

    private void BuildApplicationSettings(AppSettings settings)
    {
        var root = SettingsSection("Настройки приложения", "Поведение Tornex и отображение интерфейса");

        var behaviour = new StackPanel { Spacing = 10 };
        behaviour.Children.Add(SectionTitle("ПОВЕДЕНИЕ И ЗАПУСК"));
        behaviour.Children.Add(SettingToggle("Автоподключение при запуске", "Подключиться к выбранному профилю после открытия Tornex. Это не гарантирует запуск приложения после перезагрузки Windows.", settings.AutoConnectOnLaunch, async v => { settings.AutoConnectOnLaunch = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Перезапуск после изменения настроек", "Перестроить конфигурацию и переподключиться, если VPN был активен.", settings.RestartOnSettingsChange, async v => { settings.RestartOnSettingsChange = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Автоматическое переподключение", "Повторно запускать VPN-ядро после его неожиданного завершения.", settings.AutoReconnect, async v => { settings.AutoReconnect = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Подключаться к последнему выбранному серверу", "Использовать последний выбранный профиль. При отключении выбирается доступный профиль по умолчанию.", settings.ConnectToLastUsed, async v => { settings.ConnectToLastUsed = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Подтверждать удаление", "Запрашивать подтверждение перед удалением конфигурации, сервера или подписки.", settings.ConfirmDelete, async v => { settings.ConfirmDelete = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Прокрутка длинных названий", "Разрешить отображение длинных названий серверов без обрезки.", settings.ScrollLongNames, async v => { settings.ScrollLongNames = v; await SaveSettingsAndNotify("Интерфейс"); RenderCurrentPage(); }));
        behaviour.Children.Add(SettingToggle("Фильтрация профилей по типу сети", "Профили с меткой WIFI показываются в Wi-Fi; LTE/MOBILE — в мобильной сети. Профили без метки остаются видимыми.", settings.FilterProfilesByNetwork, async v => { settings.FilterProfilesByNetwork = v; await SaveSettingsAndNotify("Поведение"); RenderCurrentPage(); }));
        root.Children.Add(Card(behaviour));

        var notifications = new StackPanel { Spacing = 10 };
        notifications.Children.Add(SectionTitle("УВЕДОМЛЕНИЯ И ФОНОВАЯ РАБОТА"));
        notifications.Children.Add(SettingToggle("Показывать скорость в уведомлении", "Показывать входящую и исходящую скорость в статусе и подсказке системного трея Windows.", settings.ShowSpeedInNotification, async v => { settings.ShowSpeedInNotification = v; await SaveSettingsAndNotify("Уведомления"); UpdateTrayMenu(); }));
        notifications.Children.Add(SettingToggle("Скрывать в системный трей", "Кнопка закрытия скрывает TornexVPN в системный трей. Для полного выхода используйте пункт «Выход из TornexVPN» в меню значка.", settings.MinimizeToTray, async v => { settings.MinimizeToTray = v; await SaveSettingsAndNotify("Фоновая работа"); }));
        notifications.Children.Add(SettingToggle("Не выключать экран при активном VPN", "Пока VPN подключён и приложение работает, Windows не будет выключать дисплей по таймеру простоя.", settings.KeepScreenOnWhileConnected, async v => { settings.KeepScreenOnWhileConnected = v; await SaveSettingsAndNotify("Экран"); UpdateDisplayAwakeRequest(); }));
        notifications.Children.Add(Nx.Label("В Windows роль Android foreground service выполняет системный трей. Автозапуск после перезагрузки Windows настраивается отдельно средствами операционной системы.", 11, Nx.Muted, wrap: true));
        root.Children.Add(Card(notifications));

        var subscriptions = new StackPanel { Spacing = 10 };
        subscriptions.Children.Add(SectionTitle("ОБНОВЛЕНИЕ ПОДПИСОК"));
        subscriptions.Children.Add(SettingToggle("Обновлять подписки при запуске", "Запрашивать обновления для включённых подписок после старта приложения.", settings.AutoRefreshOnLaunch, async v => { settings.AutoRefreshOnLaunch = v; await SaveSettingsAndNotify("Подписки"); }));
        subscriptions.Children.Add(SettingToggle("Автообновление по расписанию", "Обновлять включённые подписки с заданным интервалом, пока Tornex запущен.", settings.AutoRefreshSubscriptions, async v => { settings.AutoRefreshSubscriptions = v; _lastAutoRefreshCheckUtc = DateTimeOffset.MinValue; await SaveSettingsAndNotify("Подписки"); }));
        subscriptions.Children.Add(SettingToggle("Показывать сообщение об успешном обновлении", "Показывать результат обновления подписок в строке состояния Tornex.", settings.NotifyOnSubscriptionUpdate, async v => { settings.NotifyOnSubscriptionUpdate = v; await SaveSettingsAndNotify("Подписки"); }));
        subscriptions.Children.Add(SettingToggle("Отправлять HWID в Cookie", "Передавать случайный идентификатор установки в Cookie HWID только при явном согласии.", settings.SendHwidInCookie, async v => { settings.SendHwidInCookie = v; await SaveSettingsAndNotify("Подписки"); }));
        subscriptions.Children.Add(SettingToggle("Разрешать небезопасные TLS-сертификаты", "Отключает проверку сертификатов при загрузке подписок. Используйте только для доверенного источника.", settings.AllowInsecureSubscriptionCertificates, async v => { settings.AllowInsecureSubscriptionCertificates = v; await SaveSettingsAndNotify("Подписки"); }));
        var interval = SettingsInput(Math.Clamp(settings.SubscriptionRefreshIntervalMinutes / 60, 1, 730).ToString(), "24");
        var timeout = SettingsInput(settings.SubscriptionTimeoutSeconds.ToString(), "15");
        var agent = SettingsInput(settings.SubscriptionUserAgent, "TornexVPN/1.0.0 Windows"); agent.MaxLength = 256;
        subscriptions.Children.Add(Nx.Label("Интервал автообновления, часов (1–730)", 11, Nx.Muted)); subscriptions.Children.Add(interval);
        subscriptions.Children.Add(Nx.Label("Тайм-аут запроса, секунд (5–60)", 11, Nx.Muted)); subscriptions.Children.Add(timeout);
        subscriptions.Children.Add(Nx.Label("User-Agent", 11, Nx.Muted)); subscriptions.Children.Add(agent);
        subscriptions.Children.Add(ActionButton("Сохранить параметры подписок", async () =>
        {
            if (!int.TryParse(interval.Text, out var i) || i is < 1 or > 730)
            {
                await ShowMessageAsync("Некорректный интервал", "Введите целое число от 1 до 730 часов."); return;
            }
            if (!int.TryParse(timeout.Text, out var t) || t is < 5 or > 60)
            {
                await ShowMessageAsync("Некорректный тайм-аут", "Введите целое число от 5 до 60 секунд."); return;
            }
            settings.SubscriptionRefreshIntervalMinutes = i * 60;
            settings.SubscriptionTimeoutSeconds = t;
            settings.SubscriptionUserAgent = string.IsNullOrWhiteSpace(agent.Text) ? "TornexVPN/1.0.0 Windows" : agent.Text.Trim().Replace("\r", " ").Replace("\n", " ");
            await SaveSettingsAndNotify("Подписки");
        }, true));
        root.Children.Add(Card(subscriptions));

        var diagnostics = new StackPanel { Spacing = 10 };
        diagnostics.Children.Add(SectionTitle("ПРОВЕРКА ПРИ ЗАПУСКЕ"));
        diagnostics.Children.Add(SettingToggle("Проверять серверы при запуске", "После запуска обновить задержку доступных серверов.", settings.PingOnLaunch, async v => { settings.PingOnLaunch = v; await SaveSettingsAndNotify("Проверка"); }));
        diagnostics.Children.Add(SettingToggle("Проверять серверы при автовыборе", "Измерять доступность узлов при автоматическом выборе сервера.", settings.AutoPingServers, async v => { settings.AutoPingServers = v; await SaveSettingsAndNotify("Проверка"); }));
        root.Children.Add(Card(diagnostics));

        var appearance = new StackPanel { Spacing = 10 };
        appearance.Children.Add(SectionTitle("ТЕМА И ОФОРМЛЕНИЕ"));
        appearance.Children.Add(SettingsChoice("Тема интерфейса", ["dark", "light", "system", "green", "dendi", "amoled"], settings.ThemeMode, async v =>
        {
            settings.ThemeMode = v; ApplyThemeFromSettings(); await SaveSettingsAndNotify("Тема"); RenderCurrentPage();
        }));
        appearance.Children.Add(SettingsChoice("Размер текста", ["0.85", "0.90", "0.95", "1.00", "1.05", "1.10", "1.15", "1.20", "1.25", "1.30"], settings.UiFontScale.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture), async v =>
        {
            if (double.TryParse(v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var scale)) settings.UiFontScale = Math.Clamp(scale, 0.85, 1.30);
            ApplyThemeFromSettings(); await SaveSettingsAndNotify("Размер текста"); RenderCurrentPage();
        }));
        appearance.Children.Add(SettingsChoice("Стиль кнопки подключения", ["classic", "compact"], settings.ConnectionStyle, async v => { settings.ConnectionStyle = v; await SaveSettingsAndNotify("Интерфейс"); RenderCurrentPage(); }));
        appearance.Children.Add(SettingToggle("Закреплять кнопку подключения", "Отображать кнопку подключения в закреплённой области главного экрана.", settings.PinConnectionButton, async v => { settings.PinConnectionButton = v; await SaveSettingsAndNotify("Интерфейс"); }));
        appearance.Children.Add(SettingToggle("Показывать монитор памяти", "Показывать объём рабочей памяти процесса Tornex на главном экране.", settings.ShowMemoryMonitor, async v => { settings.ShowMemoryMonitor = v; await SaveSettingsAndNotify("Интерфейс"); RenderCurrentPage(); }));
        appearance.Children.Add(SettingToggle("Динамический цвет Windows", "Использовать системный цвет выделения Windows как акцент интерфейса (аналог Material You).", settings.MaterialYouEnabled, async v => { settings.MaterialYouEnabled = v; ApplyThemeFromSettings(); await SaveSettingsAndNotify("Цветовая схема"); RenderCurrentPage(); }));
        appearance.Children.Add(Nx.Label("Android использует виброотклик устройства. На обычном ПК нет универсального системного API вибрации мыши и клавиатуры, поэтому функция не имитируется звуком.", 11, Nx.Muted, wrap: true));
        root.Children.Add(Card(appearance));

        var retention = new StackPanel { Spacing = 8 };
        retention.Children.Add(SectionTitle("ХРАНЕНИЕ ЖУРНАЛА"));
        retention.Children.Add(SettingsChoice("Срок хранения событий приложения", ["0", "1", "6", "24", "168"], settings.LogRetentionHours.ToString(), async v =>
        {
            if (int.TryParse(v, out var hours)) settings.LogRetentionHours = hours;
            StartupLog.SetRetentionHours(settings.LogRetentionHours);
            await SaveSettingsAndNotify("Журналы");
        }));
        retention.Children.Add(Nx.Label("Срок ограничивает хранимые события приложения. Журнал ядра sing-box настраивается на отдельной странице диагностики.", 11, Nx.Muted, wrap: true));
        root.Children.Add(Card(retention));
        _pageHost.Children.Add(root);
    }

    private void BuildUrlSettings()
    {
        var root = SettingsSection("Схемы URL и команды", "Внешний импорт и команды управления — эквивалент Android intent/deep-link");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Импорт из Windows", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Label("При регистрации URL-обработчиков Windows сможет открывать в Tornex ссылки профилей, HTTPS-подписки, rule-set, маршруты и команды управления. Также можно импортировать конфигурацию из буфера обмена или файла.", 12, Nx.Muted, wrap: true),
            ActionButton("Импортировать из буфера обмена", ImportFromClipboardAsync, true),
            ActionButton("Импортировать файл", ImportFromFileAsync, false))));

        var registration = new StackPanel { Spacing = 8 };
        registration.Children.Add(SectionTitle("РЕГИСТРАЦИЯ ОБРАБОТЧИКОВ WINDOWS"));
        var registered = UrlProtocolRegistration.GetRegisteredSchemes();
        registration.Children.Add(Nx.Label(
            registered.Count == 0 ? "Схемы ещё не зарегистрированы для текущего пользователя Windows."
                : "Зарегистрированы: " + string.Join(", ", registered), 11, Nx.Muted, wrap: true));
        registration.Children.Add(Nx.Label("Внимание: регистрация может заменить существующий обработчик этих схем в текущей учётной записи Windows. Действие выполняется только после нажатия кнопки и не требует прав администратора.", 10, Nx.Amber, wrap: true));
        registration.Children.Add(ActionButton("Зарегистрировать Android-совместимые URL-схемы", async () =>
        {
            var confirm = await ConfirmAsync("Зарегистрировать URI-обработчики?",
                "Будут зарегистрированы tornex, incy, v2raytun и схемы VLESS/VMess/Trojan/Shadowsocks/Hysteria2/TUIC/AnyTLS. При наличии другого клиента Windows может изменить приложение, открывающее такие ссылки.",
                "Зарегистрировать");
            if (!confirm) return;
            try
            {
                UrlProtocolRegistration.RegisterForCurrentUser();
                await ShowMessageAsync("Регистрация завершена", "URL-схемы зарегистрированы для текущего пользователя Windows. Теперь можно открывать ссылки прямо из браузера и других приложений.");
            }
            catch (Exception ex) { await ShowMessageAsync("Не удалось зарегистрировать схемы", ex.Message); }
            RenderCurrentPage();
        }, true));
        registration.Children.Add(ActionButton("Удалить обработчики Tornex", async () =>
        {
            var confirm = await ConfirmAsync("Удалить URL-обработчики Tornex?", "Будут удалены только те HKCU-обработчики, которые сейчас указывают на TornexVPN.exe или TornexVPN.dll. Обработчики других приложений не затрагиваются.", "Удалить");
            if (!confirm) return;
            try
            {
                UrlProtocolRegistration.UnregisterForCurrentUser();
                await ShowMessageAsync("Обработчики удалены", "Регистрация Tornex для текущего пользователя Windows удалена.");
            }
            catch (Exception ex) { await ShowMessageAsync("Не удалось удалить обработчики", ex.Message); }
            RenderCurrentPage();
        }, false));
        root.Children.Add(Card(registration));

        var imports = new (string Title, string Uri)[]
        {
            ("Импорт конфигурации Tornex", "tornex://import?url={URL_ENCODED}"),
            ("Импорт подписки", "tornex://import?url={HTTPS_URL_ENCODED}"),
            ("Импорт V2RayTun", "v2raytun://import/{CONFIG_KEY}"),
            ("Импорт INCY Base64", "incy://import/{BASE64_TEXT}"),
            ("Добавить подписку INCY", "incy://add/{URL_ENCODED_HTTPS_URL}"),
            ("Импорт rule-set", "v2raytun://import-ruleset/{URL_ENCODED}"),
            ("Импорт правил маршрутизации", "v2raytun://import_route/{BASE64_JSON}"),
            ("Добавить маршруты INCY", "incy://routing/add/{BASE64_JSON}"),
            ("Добавить и применить маршруты INCY", "incy://routing/onadd/{BASE64_JSON}")
        };
        var commands = new (string Title, string Uri)[]
        {
            ("Подключить", "tornex://control/start"), ("Открыть и подключить INCY", "incy://open"),
            ("Подключить INCY", "incy://connect"), ("Отключить", "tornex://control/stop"),
            ("Отключить INCY", "incy://disconnect"), ("Закрыть соединение INCY", "incy://close"),
            ("Перезапустить службу", "tornex://control/restart"), ("Переключить VPN", "tornex://control/toggle"),
            ("Переключить VPN INCY", "incy://toggle"), ("Обновить подписки", "tornex://control/update")
        };
        AddUriRows(root, "ИМПОРТ И КОНФИГУРАЦИИ", imports);
        AddUriRows(root, "УПРАВЛЕНИЕ VPN", commands);
        root.Children.Add(Card(Nx.Label("Ссылки активируются только по явному действию пользователя. URI-команды не создают сетевой интерфейс управления и не открывают удалённый порт.", 11, Nx.Muted, wrap: true)));
        _pageHost.Children.Add(root);
    }

    private void AddUriRows(StackPanel root, string title, IReadOnlyList<(string Title, string Uri)> rows)
    {
        var stack = new StackPanel { Spacing = 8 };
        stack.Children.Add(SectionTitle(title));
        foreach (var (label, uri) in rows)
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            row.Children.Add(Nx.Column(3, Nx.Label(label, 12, Nx.Text, FontWeight.SemiBold), Nx.Label(uri, 10, Nx.Muted, wrap: true)));
            var copy = ActionButton("Копировать", async () => await CopyTextToClipboardAsync(uri), false, compact: true);
            Grid.SetColumn(copy, 1);
            row.Children.Add(copy);
            stack.Children.Add(Card(row, 10));
        }
        root.Children.Add(Card(stack));
    }

    private async Task CopyTextToClipboardAsync(string value)
    {
        var clipboard = GetTopLevel(this)?.Clipboard;
        if (clipboard is null) { await ShowMessageAsync("Буфер обмена", "Буфер обмена Windows недоступен."); return; }
        await clipboard.SetTextAsync(value);
        _messageLine.Text = "Скопировано в буфер обмена: " + value;
    }

    private void BuildTrafficRuleSettings(AppSettings settings)
    {
        var root = SettingsSection("Правила трафика", "Готовые политики и обработка отдельных типов трафика");
        var stack = new StackPanel { Spacing = 10 };
        stack.Children.Add(SectionTitle("ПРЕСЕТ МАРШРУТИЗАЦИИ"));
        stack.Children.Add(SettingToggle("Использовать пресет", "Добавлять выбранный готовый набор к пользовательским правилам.", settings.UseTrafficPreset, async v => { settings.UseTrafficPreset = v; await SaveSettingsAndNotify("Правила"); }));
        stack.Children.Add(SettingsChoice("Пресет", ["basic", "ru_direct", "tracker_block", "social_proxy"], settings.TrafficPresetId, async v => { settings.TrafficPresetId = v; await SaveSettingsAndNotify("Правила"); }));
        stack.Children.Add(SectionTitle("UDP И QUIC"));
        stack.Children.Add(SettingsChoice("Маршрут QUIC", ["proxy", "direct", "reject"], settings.QuicMode, async v => { settings.QuicMode = v; await SaveSettingsAndNotify("QUIC"); }));
        stack.Children.Add(SettingToggle("Блокировать UDP", "Блокировать UDP-трафик на уровне конфигурации маршрутизации.", settings.BlockUdpTraffic, async v => { settings.BlockUdpTraffic = v; await SaveSettingsAndNotify("UDP"); }));
        stack.Children.Add(SettingToggle("Фрагментация UDP", "Включить поддерживаемую ядром фрагментацию UDP.", settings.UdpFragmentEnabled, async v => { settings.UdpFragmentEnabled = v; await SaveSettingsAndNotify("UDP"); }));
        stack.Children.Add(SettingToggle("Обход локальной сети", "Локальные частные подсети маршрутизируются напрямую.", settings.BypassLan, async v => { settings.BypassLan = v; await SaveSettingsAndNotify("Правила"); }));
        root.Children.Add(Card(stack));
        _pageHost.Children.Add(root);
    }

    private void BuildCustomRouteSettings(AppSettings settings)
    {
        var root = SettingsSection("Пользовательские правила и маршрутизация", "Раздельные списки доменов, IP/CIDR и исполняемых файлов Windows");
        root.Children.Add(Card(Nx.Label("Вместо Android package name используются имена процессов Windows, например chrome.exe или telegram.exe. В режиме «Только выбранные» укажите хотя бы один процесс.", 12, Nx.Muted, wrap: true)));
        var mode = SettingsChoice("Область применения VPN", ["all", "include", "exclude"], settings.RoutingMode, async v => { settings.RoutingMode = v; await SaveSettingsAndNotify("Маршрутизация"); RenderCurrentPage(); });
        root.Children.Add(Card(mode));
        var selected = RuleEditor("Через VPN · процессы (.exe)", settings.SelectedPackages);
        var directDomains = RuleEditor("Напрямую · домены", settings.DirectDomains);
        var proxyDomains = RuleEditor("Через VPN · домены", settings.ProxyDomains);
        var blockedDomains = RuleEditor("Блокировать · домены", settings.BlockedDomains);
        var directIp = RuleEditor("Напрямую · IP / CIDR", settings.DirectIpCidrs);
        var blockedIp = RuleEditor("Блокировать · IP / CIDR", settings.BlockedIpCidrs);
        var directProcess = RuleEditor("Напрямую · процессы (.exe)", settings.DirectProcessNames);
        var proxyProcess = RuleEditor("Через VPN · процессы (.exe)", settings.ProxyProcessNames);
        var blockedProcess = RuleEditor("Блокировать · процессы (.exe)", settings.BlockedProcessNames);
        foreach (var editor in new[] { selected, directDomains, proxyDomains, blockedDomains, directIp, blockedIp, directProcess, proxyProcess, blockedProcess }) root.Children.Add(editor.Card);
        root.Children.Add(ActionButton("Сохранить пользовательские правила", async () =>
        {
            settings.SelectedPackages = ParseLines(selected.Input.Text);
            settings.DirectDomains = ParseLines(directDomains.Input.Text);
            settings.ProxyDomains = ParseLines(proxyDomains.Input.Text);
            settings.BlockedDomains = ParseLines(blockedDomains.Input.Text);
            settings.DirectIpCidrs = ParseLines(directIp.Input.Text);
            settings.BlockedIpCidrs = ParseLines(blockedIp.Input.Text);
            settings.DirectProcessNames = ParseLines(directProcess.Input.Text);
            settings.ProxyProcessNames = ParseLines(proxyProcess.Input.Text);
            settings.BlockedProcessNames = ParseLines(blockedProcess.Input.Text);
            await SaveSettingsAndNotify("Маршрутизация");
        }, true));

        var custom = new StackPanel { Spacing = 10 };
        custom.Children.Add(SectionTitle("СЛОЖНЫЕ ПРАВИЛА"));
        foreach (var rule in settings.RouteRules.ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            var info = Nx.Column(3,
                Nx.Label(rule.Name, 13, Nx.Text, FontWeight.SemiBold, wrap: true),
                Nx.Label($"{rule.Outbound} · {rule.Network} · {string.Join(", ", rule.Domains.Take(3))}", 10, Nx.Muted, wrap: true));
            row.Children.Add(info);
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
            actions.Children.Add(ActionButton("Изменить", () => EditCustomRouteRuleAsync(rule), false, compact: true));
            actions.Children.Add(ActionButton("Удалить", async () => { settings.RouteRules.Remove(rule); await SaveSettingsAndNotify("Маршрутизация"); RenderCurrentPage(); }, false, compact: true));
            Grid.SetColumn(actions, 1); row.Children.Add(actions);
            custom.Children.Add(Card(row, 12));
        }
        custom.Children.Add(ActionButton("Добавить правило", AddCustomRouteRuleAsync, true));
        root.Children.Add(Card(custom));
        _pageHost.Children.Add(root);
    }

    private async Task EditCustomRouteRuleAsync(TrafficRouteRule rule)
    {
        var name = await PromptAsync("Название правила", "Введите название", initial: rule.Name);
        if (string.IsNullOrWhiteSpace(name)) return;
        var domains = await PromptAsync("Домены", "По одному домену на строку", initial: string.Join(Environment.NewLine, rule.Domains), multiline: true);
        var cidrs = await PromptAsync("IP / CIDR", "По одной сети на строку", initial: string.Join(Environment.NewLine, rule.IpCidrs), multiline: true);
        var ports = await PromptAsync("Порты", "Например: 80,443 или 1000:2000", initial: rule.Ports);
        var networkIndex = await ChooseAsync("Тип сети", ["Все протоколы", "TCP", "UDP", "ICMP"], rule.Network switch { "tcp" => 1, "udp" => 2, "icmp" => 3, _ => 0 });
        var outboundIndex = await ChooseAsync("Действие", ["Через VPN", "Напрямую", "Блокировать"], rule.Outbound switch { "direct" => 1, "block" => 2, _ => 0 });
        var nextDomains = ParseLines(domains);
        var nextCidrs = ParseLines(cidrs);
        if (nextDomains.Count == 0 && nextCidrs.Count == 0 && string.IsNullOrWhiteSpace(ports) && networkIndex == 0)
        {
            await ShowMessageAsync("Пустое правило", "Добавьте хотя бы один домен, IP/CIDR, порт или выберите тип сети.");
            return;
        }
        rule.Name = name.Trim();
        rule.Domains = nextDomains;
        rule.IpCidrs = nextCidrs;
        rule.Ports = ports?.Trim() ?? "";
        rule.Network = networkIndex switch { 1 => "tcp", 2 => "udp", 3 => "icmp", _ => "all" };
        rule.Outbound = outboundIndex switch { 1 => "direct", 2 => "block", _ => "proxy" };
        await SaveSettingsAndNotify("Маршрутизация");
        RenderCurrentPage();
    }

    private async Task AddCustomRouteRuleAsync()
    {
        var name = await PromptAsync("Новое правило", "Название правила");
        if (string.IsNullOrWhiteSpace(name)) return;
        var domains = await PromptAsync("Домены", "По одному домену на строку", multiline: true);
        var cidrs = await PromptAsync("IP / CIDR", "По одной сети на строку", multiline: true);
        var ports = await PromptAsync("Порты", "Например: 80,443 или 1000:2000");
        var networkIndex = await ChooseAsync("Тип сети", ["Все протоколы", "TCP", "UDP", "ICMP"]);
        var outboundIndex = await ChooseAsync("Действие", ["Через VPN", "Напрямую", "Блокировать"]);
        var rule = new TrafficRouteRule
        {
            Name = name.Trim(), Domains = ParseLines(domains), IpCidrs = ParseLines(cidrs), Ports = ports?.Trim() ?? "",
            Network = networkIndex switch { 1 => "tcp", 2 => "udp", 3 => "icmp", _ => "all" },
            Outbound = outboundIndex switch { 1 => "direct", 2 => "block", _ => "proxy" }
        };
        if (rule.Domains.Count == 0 && rule.IpCidrs.Count == 0 && string.IsNullOrWhiteSpace(rule.Ports) && rule.Network == "all")
        {
            await ShowMessageAsync("Пустое правило", "Добавьте хотя бы один домен, IP/CIDR, порт или выберите тип сети.");
            return;
        }
        _snapshot.Settings.RouteRules.Add(rule);
        await SaveSettingsAndNotify("Маршрутизация");
        RenderCurrentPage();
    }

    private static readonly (string Name, string Tag, string Url, string Outbound)[] CommunityRuleSetCatalog =
    [
        ("Китай · домены напрямую", "geosite-cn", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs", "direct"),
        ("Китай · IP напрямую", "geoip-cn", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs", "direct"),
        ("Реклама и трекеры · блокировать", "geosite-category-ads-all", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs", "block"),
        ("YouTube · через VPN", "geosite-youtube", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/youtube.srs", "proxy"),
        ("Twitter / X · через VPN", "geosite-twitter", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/twitter.srs", "proxy"),
        ("TikTok · через VPN", "geosite-tiktok", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/tiktok.srs", "proxy"),
        ("Telegram · через VPN", "geosite-telegram", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/telegram.srs", "proxy"),
        ("Netflix · через VPN", "geosite-netflix", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/netflix.srs", "proxy"),
        ("Google · через VPN", "geosite-google", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/google.srs", "proxy")
    ];

    private void BuildRemoteRuleSetSettings(AppSettings settings)
    {
        var root = SettingsSection("Rule-set и георесурсы", "Удалённые наборы правил для маршрутизатора sing-box");
        root.Children.Add(Card(Nx.Label("Наборы скачиваются ядром sing-box по URL. Используйте только доверенные источники; tag должен быть уникальным. Поддерживаются бинарные SRS и исходный JSON rule-set.", 12, Nx.Muted, wrap: true)));
        var catalog = new StackPanel { Spacing = 8 };
        catalog.Children.Add(SectionTitle("КАТАЛОГ META CUBEX"));
        foreach (var item in CommunityRuleSetCatalog)
        {
            var exists = settings.RemoteRuleSets.Any(x => x.Tag.Equals(item.Tag, StringComparison.OrdinalIgnoreCase) || x.Url.Equals(item.Url, StringComparison.OrdinalIgnoreCase));
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            row.Children.Add(Nx.Column(3,
                Nx.Label(item.Name, 12, Nx.Text, FontWeight.SemiBold, wrap: true),
                Nx.Label($"{item.Tag} · {item.Outbound.ToUpperInvariant()}", 10, Nx.Muted),
                Nx.Label(item.Url, 9, Nx.Muted, wrap: true)));
            var add = ActionButton(exists ? "Добавлен" : "Добавить", async () =>
            {
                if (settings.RemoteRuleSets.Count >= 20) { await ShowMessageAsync("Лимит rule-set", "В Windows-клиенте разрешено не более 20 удалённых наборов."); return; }
                if (settings.RemoteRuleSets.Any(x => x.Tag.Equals(item.Tag, StringComparison.OrdinalIgnoreCase) || x.Url.Equals(item.Url, StringComparison.OrdinalIgnoreCase))) return;
                settings.RemoteRuleSets.Add(new RemoteRuleSet { Tag = item.Tag, Url = item.Url, Format = "binary", Outbound = item.Outbound });
                await SaveSettingsAndNotify("Rule-set");
                RenderCurrentPage();
            }, false, compact: true);
            add.IsEnabled = !exists && settings.RemoteRuleSets.Count < 20;
            Grid.SetColumn(add, 1); row.Children.Add(add);
            catalog.Children.Add(Card(row, 10));
        }
        root.Children.Add(Card(catalog));
        foreach (var set in settings.RemoteRuleSets.ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
            var details = Nx.Column(3, Nx.Label(set.Tag, 13, Nx.Text, FontWeight.SemiBold), Nx.Label(set.Url, 10, Nx.Muted, wrap: true), Nx.Label($"{set.Format} · {set.Outbound}", 10, Nx.Muted));
            row.Children.Add(details);
            var enabled = new NxSwitch(set.Enabled, true);
            enabled.Changed += async value => { set.Enabled = value; await SaveSettingsAndNotify("Маршрутизация"); };
            Grid.SetColumn(enabled, 1); row.Children.Add(enabled);
            var remove = ActionButton("×", async () => { settings.RemoteRuleSets.Remove(set); await SaveSettingsAndNotify("Маршрутизация"); RenderCurrentPage(); }, false, compact: true);
            Grid.SetColumn(remove, 2); row.Children.Add(remove);
            root.Children.Add(Card(row, 12));
        }
        root.Children.Add(ActionButton("Добавить удалённый rule-set", AddRemoteRuleSetAsync, true));
        _pageHost.Children.Add(root);
    }

    private async Task AddRemoteRuleSetAsync()
    {
        var tag = await PromptAsync("Rule-set tag", "Например: geoip-custom");
        if (string.IsNullOrWhiteSpace(tag)) return;
        var url = await PromptAsync("URL rule-set", "https://example.com/rules.srs");
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            await ShowMessageAsync("Некорректный URL", "Укажите абсолютный HTTP(S)-адрес rule-set.");
            return;
        }
        if (_snapshot.Settings.RemoteRuleSets.Any(x => x.Tag.Equals(tag.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            await ShowMessageAsync("Tag уже существует", "Каждый включённый rule-set должен иметь уникальный tag.");
            return;
        }
        var format = await ChooseAsync("Формат rule-set", ["Бинарный .srs", "Исходный .json"]);
        var action = await ChooseAsync("Действие для совпадений", ["Через VPN", "Напрямую", "Блокировать"]);
        _snapshot.Settings.RemoteRuleSets.Add(new RemoteRuleSet
        {
            Tag = tag.Trim(), Url = uri.ToString(), Format = format == 1 ? "source" : "binary",
            Outbound = action switch { 1 => "direct", 2 => "block", _ => "proxy" }
        });
        await SaveSettingsAndNotify("Маршрутизация");
        RenderCurrentPage();
    }

    private void BuildLogSettings(AppSettings settings)
    {
        StartupLog.SetRetentionHours(settings.LogRetentionHours);
        var root = SettingsSection("Журнал и диагностика", "Диагностика работы VPN-ядра и приложения");
        var stack = new StackPanel { Spacing = 10 };
        stack.Children.Add(SettingsChoice("Уровень логирования sing-box", ["trace", "debug", "info", "warn", "error", "fatal", "panic"], settings.LogLevel, async v => { settings.LogLevel = v; await SaveSettingsAndNotify("Журналы"); }));
        stack.Children.Add(SettingsChoice("Хранить журнал приложения", ["0", "1", "6", "24", "168"], settings.LogRetentionHours.ToString(), async v =>
        {
            if (int.TryParse(v, out var hours)) settings.LogRetentionHours = hours;
            StartupLog.SetRetentionHours(settings.LogRetentionHours);
            await SaveSettingsAndNotify("Журналы");
            RenderCurrentPage();
        }));
        var appLog = new TextBox
        {
            Text = StartupLog.ReadRecent(250), IsReadOnly = true, AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap, Height = 240, FontSize = 10,
            FontFamily = new FontFamily("Consolas"),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1)
        };
        ScrollViewer.SetVerticalScrollBarVisibility(appLog, ScrollBarVisibility.Auto);
        ScrollViewer.SetHorizontalScrollBarVisibility(appLog, ScrollBarVisibility.Auto);
        stack.Children.Add(SectionTitle("ЖУРНАЛ СОБЫТИЙ ПРИЛОЖЕНИЯ"));
        stack.Children.Add(appLog);
        stack.Children.Add(ActionButton("Обновить журнал приложения", () => appLog.Text = StartupLog.ReadRecent(250), false));
        stack.Children.Add(ActionButton("Очистить журнал приложения", async () =>
        {
            if (!await ConfirmAsync("Очистить журнал приложения?", "События запуска и ошибки Tornex будут удалены.")) return;
            StartupLog.Clear(); appLog.Text = "";
        }, false));
        stack.Children.Add(ActionButton("Открыть журнал sing-box", () =>
        {
            Directory.CreateDirectory(_store.DataDirectory);
            if (!File.Exists(_engine.LogPath)) File.WriteAllText(_engine.LogPath, "Tornex VPN · журнал пока пуст.");
            OpenExternal(_engine.LogPath);
        }, true));
        stack.Children.Add(Nx.Label("Журнал приложения: " + StartupLog.LogPath, 10, Nx.Muted, wrap: true));
        stack.Children.Add(Nx.Label("Журнал sing-box: " + _engine.LogPath, 10, Nx.Muted, wrap: true));
        stack.Children.Add(Nx.Label("Каталог данных: " + _store.DataDirectory, 10, Nx.Muted, wrap: true));
        root.Children.Add(Card(stack));
        _pageHost.Children.Add(root);
    }

    private void BuildWindowsSecuritySettings(AppSettings settings)
    {
        var root = SettingsSection("Защита Windows", "Системная блокировка исходящего трафика через Windows Filtering Platform");
        var stack = new StackPanel { Spacing = 10 };
        stack.Children.Add(Nx.Label("WFP Kill Switch разрешает только VPN endpoint, loopback, настроенный DNS bootstrap, системный DHCP и IPv6 Neighbor Discovery, при необходимости локальные сети и интерфейс TornexVPN TUN. DNS-серверы Windows временно открываются только на время разрешения доменного имени VPN endpoint, после чего временные правила удаляются. Остальной IPv4/IPv6 исходящий трафик блокируется на транспортном и IP-уровнях.", 12, Nx.Muted, wrap: true));
        stack.Children.Add(SettingToggle("Блокировать трафик вне VPN (WFP)", "Перед включением должен быть выбран сервер с определяемым IP/портом. Если подключение оборвётся, прямой трафик останется заблокирован, пока WFP не отключён или не восстановлено подключение.", settings.KillSwitchEnabled, SetKillSwitchEnabledAsync));
        stack.Children.Add(Nx.Label(_engine.KillSwitchIsActive
            ? "Состояние: фильтры WFP активны."
            : settings.KillSwitchEnabled ? "Состояние: настройка включена, но фильтры сейчас не активны. Проверьте запуск от администратора и журнал." : "Состояние: выключен.", 12, _engine.KillSwitchIsActive ? Nx.Green : settings.KillSwitchEnabled ? Nx.Amber : Nx.Muted, wrap: true));
        stack.Children.Add(Nx.Label("Важно: текущая реализация использует динамическую WFP-сессию. Windows автоматически удаляет её фильтры при завершении/аварии процесса Tornex. Для защиты даже после аварии приложения нужен отдельный Windows Service и установщик с механизмом восстановления; этот ZIP их не устанавливает.", 11, Nx.Muted, wrap: true));
        stack.Children.Add(Nx.Label("Для разрешения локального доступа можно включить «Обход локальной сети» в разделе «Трафик и движок». DNS-серверы Windows не остаются в постоянном allow-list: краткосрочное разрешение DNS выдаётся только на время определения адреса VPN-сервера.", 11, Nx.Muted, wrap: true));
        root.Children.Add(Card(stack));
        _pageHost.Children.Add(root);
    }

    private void BuildBackupSettings()
    {
        var root = SettingsSection("Резервная копия", "Перенос профилей и подписок между устройствами");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Защищённое хранилище", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Label("Локальные профили защищаются AES-256-GCM, а ключ хранилища оборачивается DPAPI текущей учётной записи Windows. Файл .nxb шифруется отдельным паролем и предназначен для переноса между устройствами.", 12, Nx.Muted, wrap: true),
            ActionButton("Экспортировать .nxb", ExportBackupAsync, true),
            ActionButton("Импортировать .nxb", ImportBackupAsync, false))));
        _pageHost.Children.Add(root);
    }

    private static Control SetGridColumn(Control control, int column)
    {
        Grid.SetColumn(control, column);
        return control;
    }

    private void BuildPermissionSettings()
    {
        var root = SettingsSection("Разрешения Windows", "Доступы и системные компоненты для стабильной работы VPN");
        var elevated = IsCurrentProcessAdministrator();
        var coreExists = File.Exists(_engine.BinaryPath);
        var networkAvailable = NetworkInterface.GetIsNetworkAvailable();

        root.Children.Add(Card(Nx.Column(8,
            new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("*,Auto"),
                Children =
                {
                    Nx.Label("Права администратора", 14, Nx.Text, FontWeight.SemiBold),
                    SetGridColumn(Nx.Pill(elevated ? "Разрешено" : "Не повышен", elevated ? Nx.Green : Nx.Red), 1)
                }
            },
            Nx.Label("Windows требует повышение UAC для создания системного TUN-адаптера, установки маршрутов и управления WFP. В отличие от Android, отдельного диалога разрешения VpnService здесь нет — решение принимает Windows при запуске приложения.", 12, Nx.Muted, wrap: true),
            Nx.Label(elevated ? "Tornex запущен с административными правами." : "Текущий процесс не имеет административных прав. Перезапустите Tornex через «Запуск от имени администратора».", 11, elevated ? Nx.Green : Nx.Amber, wrap: true))));

        root.Children.Add(Card(Nx.Column(8,
            new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("*,Auto"),
                Children =
                {
                    Nx.Label("Сетевое ядро sing-box", 14, Nx.Text, FontWeight.SemiBold),
                    SetGridColumn(Nx.Pill(coreExists ? "Найдено" : "Отсутствует", coreExists ? Nx.Green : Nx.Red), 1)
                }
            },
            Nx.Label(coreExists ? _engine.BinaryPath : "Файл runtime\\sing-box.exe не найден. VPN не сможет запуститься без ядра.", 11, Nx.Muted, wrap: true),
            ActionButton("Открыть папку приложения", () => { OpenShellTarget(AppContext.BaseDirectory); return Task.CompletedTask; }, false))));

        root.Children.Add(Card(Nx.Column(8,
            new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("*,Auto"),
                Children =
                {
                    Nx.Label("Состояние сети", 14, Nx.Text, FontWeight.SemiBold),
                    SetGridColumn(Nx.Pill(networkAvailable ? "Доступна" : "Нет подключения", networkAvailable ? Nx.Green : Nx.Amber), 1)
                }
            },
            Nx.Label("Windows сообщает о наличии хотя бы одного сетевого интерфейса с доступом к сети. Это не заменяет проверку HTTPS через VPN-туннель.", 11, Nx.Muted, wrap: true),
            ActionButton("Открыть параметры сети", () => { OpenShellTarget("ms-settings:network-status"); return Task.CompletedTask; }, false))));

        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Windows Filtering Platform (WFP)", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Pill(_engine.KillSwitchIsActive ? "Фильтры активны" : "Kill Switch отключён", _engine.KillSwitchIsActive ? Nx.Green : Nx.Muted),
            Nx.Label("WFP используется для Kill Switch и ограничения исходящего трафика. Чтобы проверить правила Защитника Windows, откройте системный брандмауэр. Не создавайте параллельные блокирующие правила вручную: они могут нарушить работу VPN.", 12, Nx.Muted, wrap: true),
            ActionButton("Открыть брандмауэр Windows", () => { OpenControlPanel("Microsoft.WindowsDefenderFirewall"); return Task.CompletedTask; }, false))));

        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Уведомления и фоновая работа", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Label("Постоянное уведомление Android заменено значком Tornex в системном трее Windows. Закрытие окна не завершает туннель, когда включено «Сворачивать в системный трей». Автозапуск Windows и разрешения уведомлений управляются операционной системой.", 12, Nx.Muted, wrap: true),
            ActionButton("Параметры уведомлений Windows", () => { OpenShellTarget("ms-settings:notifications"); return Task.CompletedTask; }, false),
            ActionButton("Приложения автозагрузки Windows", () => { OpenShellTarget("ms-settings:startupapps"); return Task.CompletedTask; }, false))));
        _pageHost.Children.Add(root);
    }

    private static bool IsCurrentProcessAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static void OpenControlPanel(string applet)
    {
        try
        {
            Process.Start(new ProcessStartInfo("control.exe") { Arguments = "/name " + applet, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось открыть апплет панели управления: " + applet, ex);
            throw;
        }
    }

    private static void OpenShellTarget(string target)
    {
        try
        {
            Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось открыть системный раздел Windows: " + target, ex);
            throw;
        }
    }

    private void BuildAboutSettings()
    {
        var root = SettingsSection("О программе", "Tornex VPN для Windows");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Tornex VPN", 20, Nx.Text, FontWeight.Bold),
            Nx.Label("Версия 1.0.0", 13, Nx.Muted),
            Nx.Label("Desktop UI: Avalonia 12 · .NET 10 · VPN core: sing-box 1.14.6", 12, Nx.Muted, wrap: true),
            Nx.Label("Windows-версия использует системный TUN и сопоставляет приложения по именам процессов .exe. Android-версия использует Kotlin / Jetpack Compose / VpnService. Экранные разделы и визуальная система унифицированы; различия API платформ остаются.", 12, Nx.Muted, wrap: true),
            Nx.Label("Данные приложения: " + _store.DataDirectory, 10, Nx.Muted, wrap: true))));
        _pageHost.Children.Add(root);
    }

    private (Border Card, TextBox Input) RuleEditor(string title, IEnumerable<string> values)
    {
        var stack = new StackPanel { Spacing = 8 };
        stack.Children.Add(SectionTitle(title));
        var input = new TextBox
        {
            Text = string.Join(Environment.NewLine, values),
            PlaceholderText = "Одна запись на строку",
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 82,
            MaxHeight = 180,
            Padding = new Thickness(12),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            VerticalContentAlignment = VerticalAlignment.Top
        };
        stack.Children.Add(input);
        if (title.Contains("процесс", StringComparison.OrdinalIgnoreCase))
            stack.Children.Add(ActionButton("Выбрать приложения Windows", () => ShowProcessPickerAsync(input), false, compact: true));
        return (Card(stack), input);
    }

    private static IReadOnlyList<WindowsProcessEntry> EnumerateWindowsProcessCatalog()
    {
        if (!OperatingSystem.IsWindows()) return [];
        return WindowsProcessCatalog.Enumerate();
    }

    private async Task ShowProcessPickerAsync(TextBox target)
    {
        if (!OperatingSystem.IsWindows())
        {
            await ShowMessageAsync("Выбор приложений", "Каталог приложений доступен только в Windows.");
            return;
        }

        IReadOnlyList<WindowsProcessEntry> entries;
        try
        {
            entries = await Task.Run(() => EnumerateWindowsProcessCatalog());
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("Выбор приложений", ex.Message);
            return;
        }

        var selected = ParseLines(target.Text).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var content = new StackPanel { Margin = new Thickness(18), Spacing = 10 };
        content.Children.Add(Nx.Label("Приложения Windows", 19, Nx.Text, FontWeight.Bold));
        content.Children.Add(Nx.Label("Выберите исполняемые файлы (.exe), которые будут использовать это правило.", 12, Nx.Muted, wrap: true));
        var search = new TextBox
        {
            PlaceholderText = "Поиск по названию или имени .exe",
            Padding = new Thickness(12, 9),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line),
            VerticalContentAlignment = VerticalAlignment.Center
        };
        content.Children.Add(search);
        var count = Nx.Label("", 10, Nx.Muted, wrap: true);
        content.Children.Add(count);
        var list = new StackPanel { Spacing = 4 };
        var scroll = new ScrollViewer
        {
            Content = list,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Height = 480
        };
        content.Children.Add(scroll);

        void RebuildList()
        {
            list.Children.Clear();
            var query = (search.Text ?? "").Trim();
            var filtered = entries.Where(entry => query.Length == 0 ||
                entry.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                entry.ExecutableName.Contains(query, StringComparison.OrdinalIgnoreCase))
                .Take(250).ToList();

            foreach (var entry in filtered)
            {
                var check = new CheckBox
                {
                    Content = $"{entry.DisplayName}  ·  {entry.ExecutableName}  ·  {entry.Group}",
                    IsChecked = selected.Contains(entry.ExecutableName),
                    Foreground = Brush(Ink),
                    Margin = new Thickness(4, 5),
                    VerticalAlignment = VerticalAlignment.Center
                };
                check.IsCheckedChanged += (_, _) =>
                {
                    if (check.IsChecked == true) selected.Add(entry.ExecutableName);
                    else selected.Remove(entry.ExecutableName);
                    count.Text = $"Выбрано: {selected.Count}. Найдено: {entries.Count}. В списке отображается до 250 совпадений.";
                };
                list.Children.Add(check);
            }
            count.Text = $"Выбрано: {selected.Count}. Найдено: {entries.Count}. В списке отображается до 250 совпадений.";
            if (filtered.Count == 0)
                list.Children.Add(Nx.Label("Приложения не найдены. Проверьте поисковый запрос.", 12, Nx.Muted, wrap: true));
        }
        search.TextChanged += (_, _) => RebuildList();
        RebuildList();

        var actions = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        actions.Children.Add(ActionButton("Отмена", () => CloseInWindowOverlay(false), false, compact: true));
        actions.Children.Add(ActionButton("Добавить выбранные", () =>
        {
            target.Text = string.Join(Environment.NewLine, selected.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
            CloseInWindowOverlay(true);
        }, true, compact: true));
        content.Children.Add(actions);
        await ShowOverlayAsync(content, 680, 780);
    }

    private async Task ShowRouteAppsPickerAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            await ShowMessageAsync("Выбор приложений", "Каталог приложений доступен только в Windows.");
            return;
        }

        IReadOnlyList<WindowsProcessEntry> entries;
        try
        {
            entries = await Task.Run(() => EnumerateWindowsProcessCatalog());
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("Выбор приложений", ex.Message);
            return;
        }

        var selected = _snapshot.Settings.SelectedPackages.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var categoryLabels = new[] { "Все", "Запущенные", "Установленные" };
        var categoryIndex = 0;
        var content = new StackPanel { Spacing = 10 };
        content.Children.Add(Nx.Label("Приложения", 20, Nx.Text, FontWeight.Bold));
        content.Children.Add(Nx.Label(
            "Выберите программы, которые будут участвовать в маршрутизации. В Windows приложения определяются по исполняемому файлу .exe.",
            12, Nx.Muted, wrap: true));
        var categoryBar = new StackPanel();
        content.Children.Add(categoryBar);
        var search = new TextBox
        {
            PlaceholderText = "Поиск по названию или имени .exe",
            Padding = new Thickness(12, 9),
            MinHeight = 42,
            Background = Brush(SurfaceHigh),
            Foreground = Brush(Ink),
            BorderBrush = Brush(Line),
            VerticalContentAlignment = VerticalAlignment.Center
        };
        content.Children.Add(search);
        var count = Nx.Label("", 11, Nx.Muted, wrap: true);
        content.Children.Add(count);
        var list = new StackPanel { Spacing = 5 };
        var scroll = new ScrollViewer
        {
            Content = list,
            Height = 455,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        content.Children.Add(scroll);

        void RebuildList()
        {
            list.Children.Clear();
            var query = (search.Text ?? "").Trim();
            var filtered = entries.Where(entry =>
                    (categoryIndex == 0 ||
                     (categoryIndex == 1 && entry.Group == "Запущенные") ||
                     (categoryIndex == 2 && entry.Group != "Запущенные")) &&
                    (query.Length == 0 ||
                     entry.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                     entry.ExecutableName.Contains(query, StringComparison.OrdinalIgnoreCase)))
                .Take(250).ToList();

            foreach (var entry in filtered)
            {
                var info = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
                info.Children.Add(Nx.Label(entry.DisplayName, 12, Nx.Text, FontWeight.SemiBold, wrap: true));
                info.Children.Add(Nx.Label($"{entry.ExecutableName} · {entry.Group}", 10, Nx.Muted, wrap: true));
                var check = new CheckBox
                {
                    IsChecked = selected.Contains(entry.ExecutableName),
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Center
                };
                check.IsCheckedChanged += (_, _) =>
                {
                    if (check.IsChecked == true) selected.Add(entry.ExecutableName);
                    else selected.Remove(entry.ExecutableName);
                    count.Text = $"Выбрано: {selected.Count} · найдено: {filtered.Count}";
                };
                var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), MinHeight = 54 };
                Grid.SetColumn(info, 0);
                row.Children.Add(info);
                Grid.SetColumn(check, 1);
                row.Children.Add(check);
                list.Children.Add(Nx.Card(row, padding: 10));
            }
            count.Text = $"Выбрано: {selected.Count} · найдено: {filtered.Count}" +
                (filtered.Count >= 250 ? " · показаны первые 250 результатов" : "");
            if (filtered.Count == 0)
                list.Children.Add(Nx.Label("Приложения не найдены. Проверьте поисковый запрос.", 12, Nx.Muted, wrap: true));
        }

        void RebuildCategories()
        {
            categoryBar.Children.Clear();
            categoryBar.Children.Add(Nx.Segmented(categoryLabels, categoryIndex, index =>
            {
                categoryIndex = index;
                RebuildCategories();
                RebuildList();
            }));
        }
        search.TextChanged += (_, _) => RebuildList();
        RebuildCategories();
        RebuildList();

        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8
        };
        actions.Children.Add(ActionButton("Отмена", () => CloseInWindowOverlay(false), false, compact: true));
        actions.Children.Add(ActionButton("Готово", async () =>
        {
            _snapshot.Settings.SelectedPackages = selected
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
                .ToList();
            await SaveSettingsAndNotify("Маршрутизация");
            CloseInWindowOverlay(true);
            RenderCurrentPage();
        }, true, compact: true));
        content.Children.Add(actions);
        await ShowOverlayAsync(content, 680, 780);
    }

    private Control SettingToggle(string title, string description, bool initial, Func<bool, Task> changed) =>
        Nx.SwitchRow(title, description, initial, value => _ = changed(value));

    private void RunUiAction(Func<Task> action, string operation)
    {
        _ = RunUiActionAsync(action, operation);
    }

    private async Task RunUiActionAsync(Func<Task> action, string operation)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            StartupLog.Write(operation + " завершено с ошибкой.", ex);
            ShowToast(operation + ": " + ex.Message, isError: true);
        }
    }

    private static Control MiniActionButton(string glyph, Action onClick, Color tint, double size = 30)
    {
        var button = new Button
        {
            Width = size,
            Height = size,
            MinWidth = size,
            MinHeight = size,
            Padding = new Thickness(0),
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Focusable = true,
            Content = new TextBlock
            {
                Text = glyph,
                FontSize = Nx.ScaleFont(17),
                FontWeight = FontWeight.Medium,
                Foreground = Brush(tint),
                TextAlignment = TextAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            }
        };
        button.Click += (_, _) => onClick();
        button.PointerEntered += (_, _) => button.Opacity = 0.78;
        button.PointerExited += (_, _) => button.Opacity = 1;
        return button;
    }

    private void AddStat(Grid grid, int column, string title, string value)
    {
        var content = new StackPanel { Spacing = 5, Children =
        {
            new TextBlock { Text = title.ToUpperInvariant(), FontSize = Nx.ScaleFont(10), Foreground = Brush(Muted), FontWeight = FontWeight.SemiBold },
            new TextBlock { Text = value, FontSize = Nx.ScaleFont(25), Foreground = Brush(Ink), FontWeight = FontWeight.Bold }
        }};
        var card = Card(content, 16);
        card.Margin = new Thickness(column == 0 ? 0 : 6, 0, column == 2 ? 0 : 6, 0);
        Grid.SetColumn(card, column);
        grid.Children.Add(card);
    }

    private NodeProfile? SelectedNode() => _snapshot.Nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);

    private bool IsNodeAvailable(NodeProfile node)
    {
        var source = _snapshot.Subscriptions.FirstOrDefault(sub => sub.Id == node.SubscriptionId)
            ?? _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(node.Id, StringComparer.Ordinal));
        return source is null || source.Enabled;
    }

    private List<NodeProfile> GetActiveNodes() => _snapshot.Nodes.Where(IsNodeAvailable).ToList();

    private NodeProfile? GetConnectionTarget()
    {
        var activeNodes = GetActiveNodes();
        if (activeNodes.Count == 0) return null;
        return _snapshot.Settings.ConnectToLastUsed
            ? activeNodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId)
            : activeNodes[0];
    }

    private void SelectNode(NodeProfile node)
    {
        _snapshot.SelectedNodeId = node.Id;
        _focusedNodeId = node.Id;
        _focusedSubscriptionId = node.SubscriptionId ??
            _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(node.Id, StringComparer.Ordinal))?.Id;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
        ShowToast($"Выбран сервер: {node.Name}");
    }

    private void ToggleFavorite(NodeProfile node)
    {
        node.Favorite = !node.Favorite;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
        ShowToast(node.Favorite ? "Сервер добавлен в избранное" : "Сервер удалён из избранного");
    }

    private void RemoveSubscription(SubscriptionProfile subscription)
    {
        _snapshot.Subscriptions.Remove(subscription);
        foreach (var node in _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id).ToList())
            node.SubscriptionId = null;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
        ShowToast("Подписка удалена");
    }

    private void RenderCurrentPage() => Navigate(_page);

    private async Task<bool> EnsureNoCompetingVpnConnectionsAsync()
    {
        var activeWindowsVpns = await Task.Run(WindowsVpnConnectionManager.GetActiveRasVpnConnections);
        if (activeWindowsVpns.Count > 0)
        {
            if (!IsVisible || WindowState == Avalonia.Controls.WindowState.Minimized) ShowMainWindow();
            var names = string.Join("\n", activeWindowsVpns.Select(item => "• " + item.Name));
            var confirmed = await ConfirmAsync(
                "Обнаружены другие VPN-подключения",
                "Перед запуском Tornex нужно отключить активные Windows VPN (RAS):\n\n" + names +
                "\n\nОтключить их и продолжить?",
                "Отключить и продолжить");
            if (!confirmed) return false;
            await WindowsVpnConnectionManager.DisconnectRasVpnConnectionsAsync(activeWindowsVpns);
        }

        var thirdPartyAdapters = await Task.Run(WindowsVpnConnectionManager.GetActiveThirdPartyVpnAdapters);
        if (thirdPartyAdapters.Count > 0)
        {
            if (!IsVisible || WindowState == Avalonia.Controls.WindowState.Minimized) ShowMainWindow();
            var adapters = string.Join("\n", thirdPartyAdapters.Select(item => "• " + item));
            await ShowMessageAsync(
                "Обнаружен сторонний VPN-адаптер",
                adapters + "\n\nЭтот интерфейс принадлежит стороннему VPN-клиенту. Windows не предоставляет безопасной универсальной команды для его отключения: выключите VPN в его собственном приложении, затем повторите подключение Tornex.");
            return false;
        }

        return true;
    }

    private async Task ToggleConnectionAsync()
    {
        if (_busy) return;
        if (_engineStatus.State == TunnelState.Paused)
        {
            _busy = true;
            RenderCurrentPage();
            try
            {
                if (await EnsureNoCompetingVpnConnectionsAsync())
                    await _engine.ResumeAsync();
            }
            catch (Exception ex) { await ShowMessageAsync("Не удалось возобновить VPN", ex.Message); }
            finally { _busy = false; RenderCurrentPage(); }
            return;
        }
        if (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting)
        {
            _busy = true;
            try { await _engine.DisconnectAsync(); }
            catch (Exception ex) { await ShowMessageAsync("Отключение", ex.Message); }
            finally { _busy = false; RenderCurrentPage(); }
            return;
        }
        var availableNodes = GetActiveNodes();
        var node = GetConnectionTarget();
        if (node is null)
        {
            var title = availableNodes.Count == 0 ? "Серверы недоступны" : "Сервер не выбран";
            var message = availableNodes.Count == 0
                ? "Нет доступных серверов. Импортируйте профиль или включите подписку."
                : "Сначала выберите сервер на вкладке «Серверы» или отключите подключение к последнему выбранному серверу в настройках.";
            await ShowMessageAsync(title, message);
            Navigate("servers");
            return;
        }
        if (_snapshot.SelectedNodeId != node.Id)
        {
            _snapshot.SelectedNodeId = node.Id;
            await SaveSnapshotAsync();
        }
        _busy = true;
        RenderCurrentPage();
        try
        {
            if (!await EnsureNoCompetingVpnConnectionsAsync()) return;

            await _engine.ConnectAsync(node, _snapshot.Settings);
            _messageLine.Text = "VPN-ядро запущено.";
        }
        catch (Exception ex)
        {
            _messageLine.Text = ex.Message;
            await ShowMessageAsync("Не удалось подключиться", ex.Message);
        }
        finally { _busy = false; RenderCurrentPage(); }
    }

    private async Task ImportFromClipboardAsync()
    {
        try
        {
            var clipboard = GetTopLevel(this)?.Clipboard;
            var value = clipboard is null ? null : await clipboard.TryGetTextAsync();
            if (string.IsNullOrWhiteSpace(value)) value = await PromptAsync("Импорт конфигурации", "Вставьте URI, подписку или sing-box JSON", true);
            if (!string.IsNullOrWhiteSpace(value)) await ImportTextAsync(value, "Импорт");
        }
        catch (Exception ex) { await ShowMessageAsync("Импорт не выполнен", ex.Message); }
    }

    private async Task ImportFromFileAsync()
    {
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Импортировать конфигурацию Tornex",
                AllowMultiple = false,
                FileTypeFilter = [new FilePickerFileType("VPN-профили") { Patterns = ["*.json", "*.conf", "*.txt", "*.uri"] }, FilePickerFileTypes.All]
            });
            if (files.Count == 0) return;
            await ImportFromPathAsync(files[0].Path.LocalPath);
        }
        catch (Exception ex) { await ShowMessageAsync("Импорт файла", ex.Message); }
    }

    private async Task ImportTextAsync(string input, string sourceName)
    {
        var trimmed = input.Trim();
        if (trimmed.StartsWith("tornex-rule-set:", StringComparison.OrdinalIgnoreCase))
        {
            await ImportRuleSetPayloadAsync(trimmed);
            Navigate("routes");
            return;
        }
        if (trimmed.StartsWith("tornex-route:", StringComparison.OrdinalIgnoreCase))
        {
            await ImportRoutePayloadAsync(trimmed);
            Navigate("routes");
            return;
        }
        if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            var duplicate = _snapshot.Subscriptions.FirstOrDefault(x => x.Url.Trim().TrimEnd('/').Equals(trimmed.TrimEnd('/'), StringComparison.OrdinalIgnoreCase));
            if (duplicate is not null) throw new InvalidOperationException($"Эта подписка уже добавлена: {duplicate.Name}.");
            await AddSubscriptionAsync("Подписка из " + sourceName, trimmed);
            return;
        }
        var profiles = ProfileImporter.ParseText(input);
        var remaining = Math.Max(0, 2000 - _snapshot.Nodes.Count);
        profiles = profiles.Take(remaining).ToList();
        if (profiles.Count == 0) throw new InvalidOperationException("Лимит профилей достигнут (2000). Удалите часть серверов.");
        _snapshot.Nodes.AddRange(profiles);
        _snapshot.SelectedNodeId ??= profiles[0].Id;
        await SaveSnapshotAsync();
        _messageLine.Text = $"Импортировано {profiles.Count} профилей из {sourceName}.";
        await ShowMessageAsync("Импорт завершён", $"Добавлено серверов: {profiles.Count}.");
        Navigate("servers");
    }

    private async Task ImportRuleSetPayloadAsync(string payload)
    {
        var urlText = payload[("tornex-rule-set:".Length)..].Trim();
        if (!TryNormalizeHttpsUrl(urlText, out var url))
            throw new FormatException("Rule-set из QR должен содержать корректный HTTPS URL без учётных данных.");
        if (_snapshot.Settings.RemoteRuleSets.Any(x => x.Url.TrimEnd('/').Equals(url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Этот удалённый rule-set уже добавлен.");
        if (_snapshot.Settings.RemoteRuleSets.Count >= 20)
            throw new InvalidOperationException("Достигнут лимит в 20 удалённых rule-set.");

        var item = new RemoteRuleSet
        {
            Tag = "imported-" + Guid.NewGuid().ToString("N")[..8],
            Url = url,
            Format = url.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? "source" : "binary",
            Outbound = "direct",
            Enabled = true
        };
        _snapshot.Settings.RemoteRuleSets.Add(item);
        try
        {
            RoutingPolicyCompiler.BuildRoute(_snapshot.Settings, "proxy");
            await SaveSnapshotAsync();
        }
        catch
        {
            _snapshot.Settings.RemoteRuleSets.Remove(item);
            throw;
        }
        await ShowMessageAsync("Rule-set добавлен", $"Добавлен {item.Tag}. Ядро загрузит его при следующем подключении.");
    }

    private async Task ImportRoutePayloadAsync(string payload)
    {
        var encoded = payload[("tornex-route:".Length)..].Trim();
        if (encoded.Length > 2_000_000) throw new InvalidDataException("QR-маршрутизация превышает допустимый размер.");
        byte[] decoded;
        try
        {
            var base64 = encoded.Replace('-', '+').Replace('_', '/');
            if (base64.Length % 4 == 1) throw new FormatException("Неверная длина Base64.");
            base64 = base64.PadRight(base64.Length + (4 - base64.Length % 4) % 4, '=');
            decoded = Convert.FromBase64String(base64);
        }
        catch (FormatException ex) { throw new FormatException("Некорректная Base64-маршрутизация из QR.", ex); }

        string jsonText;
        try { jsonText = new UTF8Encoding(false, true).GetString(decoded); }
        finally { Array.Clear(decoded); }

        var root = System.Text.Json.Nodes.JsonNode.Parse(jsonText) as System.Text.Json.Nodes.JsonObject
            ?? throw new FormatException("QR маршрутизации должен содержать JSON-объект.");
        var ruleArray = root["rules"] as System.Text.Json.Nodes.JsonArray
            ?? (root["route"] as System.Text.Json.Nodes.JsonObject)?["rules"] as System.Text.Json.Nodes.JsonArray
            ?? throw new FormatException("В JSON QR не найден массив rules или route.rules.");

        var imported = new List<TrafficRouteRule>();
        for (var index = 0; index < Math.Min(ruleArray.Count, 100); index++)
        {
            if (ruleArray[index] is not System.Text.Json.Nodes.JsonObject obj) continue;
            var domains = new List<string>();
            foreach (var (key, prefix) in new[]
            {
                ("domain", "full:"), ("domain_suffix", ""),
                ("domain_keyword", "keyword:"), ("domain_regex", "regexp:")
            })
            {
                foreach (var value in ReadJsonStringArray(obj, key))
                    domains.Add(prefix + value);
            }
            var ips = ReadJsonStringArray(obj, "ip_cidr");
            var ports = ReadJsonStringArray(obj, "port");
            ports.AddRange(ReadJsonStringArray(obj, "port_range").Select(x => x.Replace(':', '-')));
            var networkValues = ReadJsonStringArray(obj, "network");
            var network = networkValues.FirstOrDefault(x => x is "tcp" or "udp") ?? "all";
            var action = obj["action"]?.ToString() ?? "route";
            var outboundValue = obj["outbound"]?.ToString() ?? "";
            var outbound = action.Equals("reject", StringComparison.OrdinalIgnoreCase)
                ? "block" : outboundValue.Equals("direct", StringComparison.OrdinalIgnoreCase) ? "direct" : "proxy";
            var portText = string.Join(",", ports.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (domains.Count == 0 && ips.Count == 0 && portText.Length == 0 && network == "all") continue;
            imported.Add(new TrafficRouteRule
            {
                Name = $"Импортированное правило {index + 1}",
                Domains = domains,
                IpCidrs = ips,
                Ports = portText,
                Network = network,
                Outbound = outbound
            });
        }

        if (imported.Count == 0)
            throw new FormatException("QR не содержит поддерживаемых доменных, IP-, портовых или сетевых правил.");
        var capacity = Math.Max(0, 100 - _snapshot.Settings.RouteRules.Count);
        if (capacity == 0) throw new InvalidOperationException("Достигнут лимит в 100 пользовательских правил маршрутизации.");
        var accepted = imported.Take(capacity).ToList();
        var settings = _snapshot.Settings;
        var previousPreset = settings.UseTrafficPreset;
        settings.RouteRules.AddRange(accepted);
        try
        {
            settings.UseTrafficPreset = false;
            RoutingPolicyCompiler.BuildRoute(settings, "proxy");
        }
        catch
        {
            settings.RouteRules.RemoveAll(x => accepted.Contains(x));
            throw;
        }
        finally { settings.UseTrafficPreset = previousPreset; }
        await SaveSnapshotAsync();
        var truncated = imported.Count - accepted.Count;
        await ShowMessageAsync("Правила импортированы", $"Добавлено правил: {accepted.Count}.{(truncated > 0 ? $" Пропущено из-за лимита: {truncated}." : "")}");
    }

    private static List<string> ReadJsonStringArray(System.Text.Json.Nodes.JsonObject obj, string key) =>
        obj[key] is System.Text.Json.Nodes.JsonArray array
            ? array.Where(x => x is not null).Select(x => x!.ToString().Trim()).Where(x => x.Length > 0).ToList()
            : [];

    private async Task RefreshSubscriptionsOnLaunchAsync()
    {
        if (!_snapshot.Settings.AutoRefreshOnLaunch) return;
        foreach (var subscription in _snapshot.Subscriptions.Where(x => x.Enabled).ToList())
        {
            try { await RefreshSubscriptionDataAsync(subscription); }
            catch (Exception ex) { _messageLine.Text = $"Автообновление «{subscription.Name}»: {ex.Message}"; }
        }
        RenderCurrentPage();
    }

    private async Task AddSubscriptionDialogAsync()
    {
        var url = await PromptAsync("Добавить подписку", "https://example.com/subscription");
        if (string.IsNullOrWhiteSpace(url)) return;
        var name = await PromptAsync("Название подписки", "Моя подписка") ?? "Подписка";
        await AddSubscriptionAsync(name.Trim(), url.Trim());
    }

    private async Task ImportStoreFeedAsync(string name, string url)
    {
        if (_storeImportingUrl is not null || _busy) return;
        _storeImportingUrl = url;
        RenderCurrentPage();
        try
        {
            await AddSubscriptionAsync(name, url, GetStoreDescriptionForUrl(url));
        }
        finally
        {
            _storeImportingUrl = null;
            RenderCurrentPage();
        }
    }

    private static (StoreProfileSource Profile, StoreFeed Feed)? FindStoreFeed(string url)
    {
        foreach (var profile in StoreCatalog.FreeProfiles)
        foreach (var feed in profile.Feeds)
            if (StoreUrlsMatch(url, feed.Url)) return (profile, feed);
        return null;
    }

    private static string? GetStoreDescriptionForUrl(string url)
    {
        var source = FindStoreFeed(url);
        return source is { } match
            ? $"{match.Profile.Description}\nИсточник: {match.Profile.RepositoryUrl}"
            : null;
    }

    private bool PopulateKnownStoreDescriptions()
    {
        var changed = false;
        foreach (var subscription in _snapshot.Subscriptions)
        {
            var source = FindStoreFeed(subscription.Url);
            if (source is not { } match) continue;

            var description = $"{match.Profile.Description}\nИсточник: {match.Profile.RepositoryUrl}";
            if (string.IsNullOrWhiteSpace(subscription.Description))
            {
                subscription.Description = description;
                changed = true;
            }

            if (string.Equals(subscription.Name, match.Feed.Title, StringComparison.OrdinalIgnoreCase))
            {
                subscription.Name = $"{match.Profile.Owner} · {match.Feed.Title}";
                changed = true;
            }
        }
        return changed;
    }

    private static bool StoreUrlsMatch(string left, string right)
    {
        if (string.Equals(left, right, StringComparison.OrdinalIgnoreCase)) return true;
        if (!Uri.TryCreate(left, UriKind.Absolute, out var a) || !Uri.TryCreate(right, UriKind.Absolute, out var b)) return false;
        return string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(a.AbsolutePath.TrimEnd('/'), b.AbsolutePath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase) &&
               string.Equals(a.Query, b.Query, StringComparison.Ordinal);
    }

    private async Task AddSubscriptionAsync(string name, string url, string? description = null)
    {
        try
        {
            SetBusyMessage($"Загружаем {name}…");
            var result = await _subscriptions.FetchAsync(url, _snapshot.Settings.SubscriptionTimeoutSeconds, userAgent: _snapshot.Settings.SubscriptionUserAgent, cookie: GetHwidCookieIfEnabled(null), allowInsecureTls: _snapshot.Settings.AllowInsecureSubscriptionCertificates);
            var sub = new SubscriptionProfile
            {
                Name = name, Url = result.FinalUrl, UpdatedAt = result.DownloadedAt,
                Description = description ?? string.Empty,
                Usage = ParseSubscriptionUsage(result.UserInfo), WebPageUrl = ParseSubscriptionWebPageUrl(result.WebPageUrl)
            };
            var remaining = Math.Max(0, 2000 - _snapshot.Nodes.Count);
            var nodes = result.Profiles.Take(remaining).ToList();
            if (nodes.Count == 0) throw new InvalidOperationException("Подписка не содержит доступных новых профилей или превышен лимит 2000.");
            foreach (var node in nodes) { node.SubscriptionId = sub.Id; sub.NodeIds.Add(node.Id); }
            _snapshot.Nodes.AddRange(nodes);
            _snapshot.Subscriptions.Add(sub);
            _snapshot.SelectedNodeId ??= nodes[0].Id;
            _focusedNodeId = null;
            _focusedSubscriptionId = sub.Id;
            _collapsedSubscriptions.Remove(sub.Id);
            await SaveSnapshotAsync();
            _messageLine.Text = $"Подписка {name}: импортировано {nodes.Count} серверов.";
            await ShowMessageAsync("Подписка добавлена", $"Получено серверов: {nodes.Count}.");
            Navigate("servers");
        }
        catch (Exception ex) { await ShowMessageAsync("Не удалось добавить подписку", ex.Message); }
        finally { _busy = false; }
    }

    private async Task RefreshSubscriptionAsync(SubscriptionProfile subscription)
    {
        try
        {
            SetBusyMessage($"Обновляем {subscription.Name}…");
            var count = await RefreshSubscriptionDataAsync(subscription);
            _subscriptionRetryAfter.Remove(subscription.Id);
            await ShowMessageAsync("Подписка обновлена", $"Получено серверов: {count}.");
            Navigate("servers");
        }
        catch (Exception ex) { await ShowMessageAsync("Обновление подписки", ex.Message); }
        finally { _busy = false; }
    }

    private async Task<SubscriptionFetchResult> FetchSubscriptionAsync(SubscriptionProfile? subscription)
    {
        var settings = _snapshot.Settings;
        var url = subscription?.Url ?? throw new ArgumentNullException(nameof(subscription));
        return await _subscriptions.FetchAsync(url, settings.SubscriptionTimeoutSeconds,
            userAgent: settings.SubscriptionUserAgent,
            cookie: GetHwidCookieIfEnabled(subscription),
            allowInsecureTls: settings.AllowInsecureSubscriptionCertificates || (subscription?.AllowInsecureTls ?? false));
    }

    private string? GetHwidCookieIfEnabled(SubscriptionProfile? subscription)
    {
        if (!_snapshot.Settings.SendHwidInCookie && !(subscription?.SendHwidCookie ?? false)) return null;
        var path = Path.Combine(_store.DataDirectory, "subscription-hwid.txt");
        string token;
        try
        {
            if (File.Exists(path)) token = File.ReadAllText(path).Trim();
            else { token = Guid.NewGuid().ToString("N"); File.WriteAllText(path, token); }
        }
        catch { token = ""; }
        if (token.Length < 16) return null;
        return "HWID=" + token;
    }

    private async Task<int> RefreshSubscriptionDataAsync(SubscriptionProfile subscription)
    {
        if (!_subscriptionsRefreshing.Add(subscription.Id)) return subscription.NodeIds.Count;
        try
        {
            var result = await FetchSubscriptionAsync(subscription);
            if (result.Profiles.Count == 0)
                throw new InvalidOperationException("Подписка вернула пустой список профилей. Старые серверы сохранены.");
            var oldNodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id).ToList();
            var oldByConfig = oldNodes.GroupBy(n => n.RawConfig.Trim(), StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => new Queue<NodeProfile>(g), StringComparer.Ordinal);
            var capacity = Math.Max(0, 2000 - (_snapshot.Nodes.Count - oldNodes.Count));
            if (capacity == 0)
                throw new InvalidOperationException("Достигнут общий лимит в 2000 серверов. Старые серверы подписки сохранены.");
            var replacements = result.Profiles.Take(capacity).ToList();
            var selectedOldId = _snapshot.SelectedNodeId;
            string? selectedReplacementId = null;
            foreach (var node in replacements)
            {
                node.SubscriptionId = subscription.Id;
                if (oldByConfig.TryGetValue(node.RawConfig.Trim(), out var queue) && queue.Count > 0)
                {
                    var previous = queue.Dequeue();
                    node.Id = previous.Id;
                    node.Name = previous.Name;
                    node.Favorite = previous.Favorite;
                    node.AddedAt = previous.AddedAt;
                    node.LastLatencyMs = previous.LastLatencyMs;
                    node.LastProbeStatus = previous.LastProbeStatus;
                    node.LastProbeAt = previous.LastProbeAt;
                    node.LastTunnelLatencyMs = previous.LastTunnelLatencyMs;
                }
                if (oldNodes.Any(old => old.Id == selectedOldId && old.RawConfig.Trim() == node.RawConfig.Trim()))
                    selectedReplacementId = node.Id;
            }
            foreach (var old in oldNodes) _snapshot.Nodes.Remove(old);
            _snapshot.Nodes.AddRange(replacements);
            subscription.NodeIds = replacements.Select(n => n.Id).ToList();
            subscription.UpdatedAt = result.DownloadedAt;
            subscription.Usage = ParseSubscriptionUsage(result.UserInfo);
            subscription.WebPageUrl = ParseSubscriptionWebPageUrl(result.WebPageUrl);
            if (oldNodes.Any(n => n.Id == selectedOldId))
                _snapshot.SelectedNodeId = selectedReplacementId ?? replacements.FirstOrDefault()?.Id ?? _snapshot.Nodes.FirstOrDefault()?.Id;
            foreach (var old in oldNodes.Where(x => !replacements.Any(n => n.Id == x.Id))) _probeSummaries.Remove(old.Id);
            await SaveSnapshotAsync();
            return replacements.Count;
        }
        finally { _subscriptionsRefreshing.Remove(subscription.Id); }
    }

    private async Task RunScheduledRefreshSafelyAsync()
    {
        try
        {
            CheckSubscriptionExpiryNotifications();
            await CheckScheduledSubscriptionsAsync();
        }
        catch (Exception ex) { StartupLog.Write("Ошибка фоновой проверки подписок и их срока действия", ex); }
    }

    private void CheckSubscriptionExpiryNotifications()
    {
        if (!_snapshotLoaded || !OperatingSystem.IsWindows() ||
            Interlocked.Exchange(ref _expiryNotificationCheckRunning, 1) != 0)
            return;

        var subscriptions = _snapshot.Subscriptions.Select(subscription => new SubscriptionProfile
        {
            Id = subscription.Id,
            Name = subscription.Name,
            Enabled = subscription.Enabled,
            Usage = subscription.Usage is null
                ? null
                : new SubscriptionUsage { ExpiresAtEpochSeconds = subscription.Usage.ExpiresAtEpochSeconds }
        }).ToList();
        var dataDirectory = _store.DataDirectory;

        _ = Task.Run(() =>
        {
            try
            {
                WindowsSubscriptionExpiryNotificationService.CheckAndNotify(
                    subscriptions, dataDirectory);
            }
            catch (Exception ex)
            {
                StartupLog.Write("Не удалось проверить сроки действия подписок", ex);
            }
            finally
            {
                Interlocked.Exchange(ref _expiryNotificationCheckRunning, 0);
            }
        });
    }

    private async Task CheckScheduledSubscriptionsAsync()
    {
        if (_scheduleCheckBusy || !_snapshot.Settings.AutoRefreshSubscriptions) return;
        _scheduleCheckBusy = true;
        var changed = false;
        try
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var sub in _snapshot.Subscriptions.Where(x => x.Enabled).ToList())
            {
                var minutes = Math.Clamp(sub.CustomRefreshIntervalMinutes ?? _snapshot.Settings.SubscriptionRefreshIntervalMinutes, 30, 43800);
                if (now - sub.UpdatedAt < TimeSpan.FromMinutes(minutes)) continue;
                if (_subscriptionRetryAfter.TryGetValue(sub.Id, out var retryAt) && now < retryAt) continue;
                try
                {
                    var count = await RefreshSubscriptionDataAsync(sub);
                    changed = true;
                    _subscriptionRetryAfter.Remove(sub.Id);
                    if (_snapshot.Settings.NotifyOnSubscriptionUpdate)
                        _messageLine.Text = $"Подписка обновлена: {sub.Name} · серверов: {count}.";
                }
                catch (Exception ex)
                {
                    _subscriptionRetryAfter[sub.Id] = now.AddMinutes(30);
                    _messageLine.Text = $"Не удалось обновить {sub.Name}: {ex.Message}";
                }
            }
        }
        finally
        {
            _scheduleCheckBusy = false;
            if (changed) RenderCurrentPage();
        }
    }

    private async Task EditSubscriptionAsync(SubscriptionProfile subscription)
    {
        var originalUrl = subscription.Url;
        TextBox Field(string text, string hint = "") => new()
        {
            Text = text, PlaceholderText = hint, MinHeight = 38, Padding = new Thickness(10),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1)
        };
        var name = Field(subscription.Name, "Название"); name.MaxLength = 256;
        var url = Field(subscription.Url, "https://example.com/subscription"); url.MaxLength = 2048;
        var description = Field(subscription.Description, "Описание");
        description.AcceptsReturn = true; description.TextWrapping = TextWrapping.Wrap; description.MinHeight = 68; description.MaxLength = 1000;
        var support = Field(subscription.SupportUrl ?? "", "https://example.com/support"); support.MaxLength = 2048;
        var interval = Field(subscription.CustomRefreshIntervalMinutes?.ToString() ?? "", "Пусто = общий интервал"); interval.MaxLength = 5;
        var enabled = new CheckBox { Content = "Подписка включена", IsChecked = subscription.Enabled, Foreground = Brush(Ink) };
        var pinned = new CheckBox { Content = "Закрепить подписку", IsChecked = subscription.Pinned, Foreground = Brush(Ink) };
        var hide = new CheckBox { Content = "Скрывать серверы из списка", IsChecked = subscription.HideServers, Foreground = Brush(Ink) };
        var showHome = new CheckBox { Content = "Показывать на главном экране", IsChecked = subscription.ShowOnHome, Foreground = Brush(Ink) };
        var insecure = new CheckBox { Content = "Разрешить недоверенный TLS для этой подписки", IsChecked = subscription.AllowInsecureTls, Foreground = Brush(Ink) };
        var hwid = new CheckBox { Content = "Отправлять HWID Cookie этой подписке", IsChecked = subscription.SendHwidCookie, Foreground = Brush(Ink) };
        var error = Nx.Label("", 11, Nx.Red, wrap: true);
        var panel = new StackPanel { Margin = new Thickness(20), Spacing = 9 };
        panel.Children.Add(Nx.Label("Название", 11, Nx.Muted)); panel.Children.Add(name);
        panel.Children.Add(Nx.Label("HTTPS URL", 11, Nx.Muted)); panel.Children.Add(url);
        panel.Children.Add(Nx.Label("Описание", 11, Nx.Muted)); panel.Children.Add(description);
        panel.Children.Add(Nx.Label("Ссылка поддержки", 11, Nx.Muted)); panel.Children.Add(support);
        panel.Children.Add(Nx.Label("Индивидуальный интервал обновления, минут (30–43800)", 11, Nx.Muted)); panel.Children.Add(interval);
        panel.Children.Add(enabled); panel.Children.Add(pinned); panel.Children.Add(hide); panel.Children.Add(showHome);
        panel.Children.Add(insecure); panel.Children.Add(hwid); panel.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        buttons.Children.Add(ActionButton("Отмена", () => CloseInWindowOverlay(false), false));
        buttons.Children.Add(ActionButton("Сохранить", () =>
        {
            var normalizedName = (name.Text ?? "").Trim();
            if (normalizedName.Length == 0) { error.Text = "Введите название подписки."; return; }
            var normalizedUrl = (url.Text ?? "").Trim();
            if (!TryNormalizeHttpsUrl(normalizedUrl, out var validUrl)) { error.Text = "Укажите корректный HTTPS URL без логина и пароля (до 2048 символов)."; return; }
            var supportText = (support.Text ?? "").Trim();
            string? validSupport = null;
            if (supportText.Length > 0)
            {
                if (!TryNormalizeHttpsUrl(supportText, out var parsedSupport)) { error.Text = "Ссылка поддержки должна быть корректным HTTPS URL."; return; }
                validSupport = parsedSupport;
            }
            var customInterval = (interval.Text ?? "").Trim();
            int? parsedInterval = null;
            if (customInterval.Length > 0)
            {
                if (!int.TryParse(customInterval, out var parsed) || parsed is < 30 or > 43800)
                { error.Text = "Интервал должен быть числом от 30 до 43800 минут."; return; }
                parsedInterval = parsed;
            }
            var duplicate = _snapshot.Subscriptions.FirstOrDefault(x => x.Id != subscription.Id && x.Url.TrimEnd('/').Equals(validUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase));
            if (duplicate is not null) { error.Text = "Такая подписка уже существует."; return; }
            subscription.Name = normalizedName;
            subscription.Url = validUrl;
            subscription.Description = (description.Text ?? "").Trim();
            subscription.SupportUrl = validSupport;
            subscription.CustomRefreshIntervalMinutes = parsedInterval;
            subscription.Enabled = enabled.IsChecked == true;
            subscription.Pinned = pinned.IsChecked == true;
            subscription.HideServers = hide.IsChecked == true;
            subscription.ShowOnHome = showHome.IsChecked == true;
            subscription.AllowInsecureTls = insecure.IsChecked == true;
            subscription.SendHwidCookie = hwid.IsChecked == true;
            CloseInWindowOverlay(true);
        }, true));
        panel.Children.Add(buttons);
        var saved = await ShowOverlayAsync(panel, 620, 820) is true;
        if (!saved) return;
        var urlChanged = !string.Equals(originalUrl.TrimEnd('/'), subscription.Url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
        await SaveSnapshotAsync();
        _subscriptionRetryAfter.Remove(subscription.Id);
        RenderCurrentPage();
        if (urlChanged && subscription.Enabled)
        {
            try
            {
                SetBusyMessage($"Загружаем обновлённую подписку {subscription.Name}…");
                var count = await RefreshSubscriptionDataAsync(subscription);
                await ShowMessageAsync("Подписка обновлена", $"Адрес изменён. Получено серверов: {count}.");
            }
            catch (Exception ex) { await ShowMessageAsync("Адрес сохранён, но обновить подписку не удалось", ex.Message); }
            finally { _busy = false; }
            RenderCurrentPage();
        }
    }

    private static bool TryNormalizeHttpsUrl(string value, out string normalized)
    {
        normalized = "";
        if (value.Length > 2048 || !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo)) return false;
        normalized = uri.AbsoluteUri;
        return true;
    }

    private async Task ImportQrImageAsync()
    {
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Загрузить изображение с QR-кодом",
                AllowMultiple = false,
                FileTypeFilter = [new FilePickerFileType("Изображения QR") { Patterns = ["*.png", "*.jpg", "*.jpeg", "*.bmp"] }]
            });
            if (files.Count == 0) return;
            var path = files[0].Path.LocalPath;
            var payload = await Task.Run(() => QrImageDecoder.DecodeFile(path));
            await ImportTextAsync(payload, "QR · " + Path.GetFileName(path));
        }
        catch (Exception ex) { await ShowMessageAsync("Импорт QR-кода", "Не удалось прочитать QR-изображение или импортировать его содержимое.\n" + ex.Message); }
    }

    private async Task RestartVpnAsync()
    {
        if (_engineStatus.State is not (TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting))
        {
            await ShowMessageAsync("Перезапуск VPN", "VPN сейчас не подключён.");
            return;
        }
        var node = SelectedNode();
        if (node is null) { await ShowMessageAsync("Перезапуск VPN", "Не выбран сервер для повторного подключения."); return; }
        if (_busy) return;
        _busy = true; RenderCurrentPage();
        try
        {
            if (!await EnsureNoCompetingVpnConnectionsAsync()) return;
            await _engine.DisconnectAsync();
            await _engine.ConnectAsync(node, _snapshot.Settings);
            _messageLine.Text = "VPN перезапущен.";
        }
        catch (Exception ex) { await ShowMessageAsync("Не удалось перезапустить VPN", ex.Message); }
        finally { _busy = false; RenderCurrentPage(); }
    }

    private async Task OpenServerManagementAsync()
    {
        var action = await ChooseAsync("Управление серверами", [
            "Перезапуск службы",
            "Удалить все конфигурации",
            "Удалить дубликаты конфигов",
            "Удалить нерабочие конфиги",
            "Экспорт всех конфигов в буфер обмена",
            "Проверка доступности конфигов",
            "Время отклика конфигов",
            "Сортировка по результатам теста",
            "Очистить результаты теста",
            "Обновить подписки",
            "Настройки подписок",
            "Отмена"]);
        switch (action)
        {
            case 0: await RestartVpnAsync(); break;
            case 1: await DeleteAllProfilesAsync(); break;
            case 2: await RemoveDuplicateProfilesAsync(); break;
            case 3: await DeleteFailedProfilesAsync(); break;
            case 4: await ExportAllProfilesAsync(); break;
            case 5: await ProbeAllServersAsync(); break;
            case 6:
                _settingsSection = "ping";
                Navigate("settings");
                break;
            case 7:
                _snapshot.Settings.ServerSortOrder = "ping";
                _snapshot.Settings.PingResultSortOrder = "time";
                await SaveSnapshotAsync();
                RenderCurrentPage();
                break;
            case 8: await ClearProbeResultsAsync(); break;
            case 9: await RefreshAllSubscriptionsAsync(); break;
            case 10: await ManageSubscriptionSettingsAsync(); break;
        }
    }

    private async Task ManageSubscriptionSettingsAsync()
    {
        var subscriptions = _snapshot.Subscriptions
            .OrderByDescending(x => x.Pinned)
            .ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        if (subscriptions.Count == 0)
        {
            await ShowMessageAsync("Настройки подписок", "Сначала добавьте собственную подписку через кнопку «Добавить подписку».");
            return;
        }

        var selected = await ChooseAsync("Выберите подписку для настройки", subscriptions
            .Select(x => $"{x.Name} · {(x.Enabled ? "включена" : "отключена")}")
            .Append("Отмена").ToList());
        if (selected < 0 || selected >= subscriptions.Count) return;
        await EditSubscriptionAsync(subscriptions[selected]);
    }

    private async Task ProbeSubscriptionAsync(SubscriptionProfile subscription)
    {
        if (!subscription.Enabled)
        {
            await ShowMessageAsync("Проверка подписки", "Сначала включите эту подписку.");
            return;
        }
        var nodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id, StringComparer.Ordinal)).ToList();
        if (nodes.Count == 0) { await ShowMessageAsync("Проверка подписки", "У подписки пока нет серверов."); return; }
        var completed = 0;
        foreach (var batch in nodes.Chunk(6))
        {
            var results = await Task.WhenAll(batch.Select(async node => (Node: node, Result: await ProbeNodeAsync(node, _snapshot.Settings))));
            foreach (var item in results)
            {
                item.Node.LastLatencyMs = item.Result.Milliseconds;
                item.Node.LastProbeStatus = item.Result.Summary;
                item.Node.LastProbeAt = DateTimeOffset.UtcNow;
                _probeSummaries[item.Node.Id] = item.Result.Summary;
                completed++;
            }
        }
        await SaveSnapshotAsync(); RenderCurrentPage();
        await ShowMessageAsync("Проверка подписки завершена", $"{subscription.Name}: проверено серверов {completed}.");
    }

    private async Task ProbeAllServersAsync(bool showCompletion = true)
    {
        if (_bulkProbeRunning || _bulkRefreshRunning) return;
        var nodes = GetActiveNodes();
        if (nodes.Count == 0)
        {
            if (showCompletion) await ShowMessageAsync("Проверка серверов", "Нет включённых серверов для проверки.");
            return;
        }
        _bulkProbeRunning = true; _bulkProbeComplete = 0; _bulkProbeTotal = nodes.Count; RenderCurrentPage();
        try
        {
            for (var offset = 0; offset < nodes.Count; offset += 6)
            {
                var batch = nodes.Skip(offset).Take(6).ToList();
                var results = await Task.WhenAll(batch.Select(async node => (Node: node, Result: await ProbeNodeAsync(node, _snapshot.Settings))));
                foreach (var item in results)
                {
                    item.Node.LastLatencyMs = item.Result.Milliseconds;
                    item.Node.LastProbeStatus = item.Result.Summary;
                    item.Node.LastProbeAt = DateTimeOffset.UtcNow;
                    _probeSummaries[item.Node.Id] = item.Result.Summary;
                }
                _bulkProbeComplete += batch.Count;
                if (_bulkProgressBar is not null) _bulkProgressBar.Value = _bulkProbeComplete;
                if (_bulkProgressLabel is not null) _bulkProgressLabel.Text = $"Проверено {_bulkProbeComplete} из {_bulkProbeTotal}";
                RenderServerListFromCurrentPageIfVisible();
            }
            _snapshot.Settings.ServerSortOrder = "ping";
            await SaveSnapshotAsync();
            if (showCompletion)
                await ShowMessageAsync("Проверка завершена", $"Проверено серверов: {_bulkProbeComplete}. Список отсортирован по задержке.");
        }
        catch (Exception ex)
        {
            if (showCompletion) await ShowMessageAsync("Массовая проверка", ex.Message);
            else _messageLine.Text = "Не удалось проверить серверы при запуске: " + ex.Message;
        }
        finally { _bulkProbeRunning = false; RenderCurrentPage(); }
    }

    private void RenderServerListFromCurrentPageIfVisible()
    {
        if (_page == "servers") RenderCurrentPage();
    }

    private async Task RemoveDuplicateProfilesAsync()
    {
        var seen = new Dictionary<string, string>(StringComparer.Ordinal);
        var remap = new Dictionary<string, string>(StringComparer.Ordinal);
        var kept = new List<NodeProfile>();
        foreach (var node in _snapshot.Nodes)
        {
            var key = node.RawConfig.Trim();
            if (seen.TryGetValue(key, out var keeperId)) remap[node.Id] = keeperId;
            else { seen[key] = node.Id; kept.Add(node); }
        }
        var removed = _snapshot.Nodes.Count - kept.Count;
        if (removed == 0) { await ShowMessageAsync("Дубликаты", "Дубликаты конфигураций не найдены."); return; }
        _snapshot.Nodes = kept;
        foreach (var sub in _snapshot.Subscriptions)
            sub.NodeIds = sub.NodeIds.Select(id => remap.GetValueOrDefault(id, id)).Where(id => kept.Any(n => n.Id == id)).Distinct(StringComparer.Ordinal).ToList();
        if (_snapshot.SelectedNodeId is not null && remap.TryGetValue(_snapshot.SelectedNodeId, out var newId)) _snapshot.SelectedNodeId = newId;
        foreach (var id in remap.Keys) _probeSummaries.Remove(id);
        await SaveSnapshotAsync(); RenderCurrentPage();
        await ShowMessageAsync("Дубликаты удалены", $"Удалено повторных конфигураций: {removed}.");
    }

    private async Task DeleteFailedProfilesAsync()
    {
        var failed = _snapshot.Nodes.Where(n =>
        {
            var message = _probeSummaries.GetValueOrDefault(n.Id) ?? n.LastProbeStatus;
            return !string.IsNullOrWhiteSpace(message) && IsProbeFailure(message);
        }).ToList();
        if (failed.Count == 0) { await ShowMessageAsync("Нерабочие серверы", "Нет серверов, помеченных как нерабочие. Сначала выполните массовую проверку."); return; }
        var confirm = await ChooseAsync("Удалить нерабочие серверы?", [$"Удалить {failed.Count} серверов", "Отмена"]);
        if (confirm != 0) return;
        var ids = failed.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        if (_snapshot.SelectedNodeId is not null && ids.Contains(_snapshot.SelectedNodeId) &&
            (_engineStatus.State is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting))
            await _engine.DisconnectAsync();
        _snapshot.Nodes.RemoveAll(n => ids.Contains(n.Id));
        foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.RemoveAll(id => ids.Contains(id));
        foreach (var id in ids) _probeSummaries.Remove(id);
        if (_snapshot.SelectedNodeId is not null && ids.Contains(_snapshot.SelectedNodeId)) _snapshot.SelectedNodeId = _snapshot.Nodes.FirstOrDefault()?.Id;
        await SaveSnapshotAsync(); RenderCurrentPage();
        await ShowMessageAsync("Удаление завершено", $"Удалено серверов: {failed.Count}.");
    }

    private async Task ExportAllProfilesAsync()
    {
        if (_snapshot.Nodes.Count == 0) { await ShowMessageAsync("Экспорт серверов", "Список серверов пуст."); return; }
        var text = string.Join("\n\n", _snapshot.Nodes.Select(n => $"# {n.Name}\n{n.RawConfig.Trim()}"));
        var clipboard = GetTopLevel(this)?.Clipboard;
        if (clipboard is null) { await ShowMessageAsync("Экспорт серверов", "Буфер обмена недоступен. Используйте экспорт резервной копии."); return; }
        await clipboard.SetTextAsync(text);
        await ShowMessageAsync("Экспорт завершён", $"В буфер обмена скопировано конфигураций: {_snapshot.Nodes.Count}. В тексте могут содержаться ключи и пароли — не публикуйте его.");
    }

    private async Task ClearProbeResultsAsync()
    {
        _probeSummaries.Clear();
        foreach (var node in _snapshot.Nodes)
        {
            node.LastLatencyMs = null;
            node.LastTunnelLatencyMs = null;
            node.LastProbeStatus = null;
            node.LastProbeAt = null;
        }
        await SaveSnapshotAsync(); RenderCurrentPage();
        await ShowMessageAsync("Проверки очищены", "Результаты ping и статусы доступности удалены.");
    }

    private async Task RefreshAllSubscriptionsAsync()
    {
        if (_bulkProbeRunning || _bulkRefreshRunning) return;
        var subs = _snapshot.Subscriptions.Where(s => s.Enabled).ToList();
        if (subs.Count == 0) { await ShowMessageAsync("Подписки", "Нет включённых подписок для обновления."); return; }
        _bulkRefreshRunning = true; _bulkRefreshComplete = 0; _bulkRefreshTotal = subs.Count;
        RenderCurrentPage();
        var success = 0; var failures = new List<string>();
        try
        {
            foreach (var sub in subs)
            {
                try
                {
                    await RefreshSubscriptionDataAsync(sub);
                    _subscriptionRetryAfter.Remove(sub.Id);
                    success++;
                }
                catch (Exception ex)
                {
                    failures.Add(sub.Name + ": " + ex.Message);
                    _subscriptionRetryAfter[sub.Id] = DateTimeOffset.UtcNow.AddMinutes(30);
                }
                _bulkRefreshComplete++;
                if (_bulkProgressBar is not null) _bulkProgressBar.Value = _bulkRefreshComplete;
                if (_bulkProgressLabel is not null) _bulkProgressLabel.Text = $"Обновлено подписок: {_bulkRefreshComplete} из {_bulkRefreshTotal}";
                if (_page == "servers") RenderCurrentPage();
            }
        }
        finally
        {
            _bulkRefreshRunning = false;
            RenderCurrentPage();
        }
        await ShowMessageAsync("Обновление подписок завершено", $"Успешно: {success} из {subs.Count}." + (failures.Count == 0 ? "" : "\n" + string.Join("\n", failures.Take(5))));
    }

    private async Task DeleteAllProfilesAsync()
    {
        if (_snapshot.Nodes.Count == 0 && _snapshot.Subscriptions.Count == 0) return;
        if (_snapshot.Settings.ConfirmDelete)
        {
            var confirm = await ConfirmAsync("Удалить все серверы и подписки?", "Все профили и подписки будут удалены без возможности отмены.", "Удалить всё");
            if (!confirm) return;
        }
        if (_engineStatus.State is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting)
            await _engine.DisconnectAsync();
        _snapshot.Nodes.Clear(); _snapshot.Subscriptions.Clear(); _snapshot.SelectedNodeId = null; _probeSummaries.Clear();
        await SaveSnapshotAsync(); RenderCurrentPage();
    }

    private async Task LoadTrafficHistoryAsync()
    {
        try
        {
            _historySnapshot = await _history.LoadAsync();
            if (_page == "settings" && _settingsSection == "statistics") Dispatcher.UIThread.Post(RenderCurrentPage);
        }
        catch (Exception ex) { StartupLog.Write("Не удалось загрузить историю трафика", ex); }
    }

    private async Task ClearTrafficHistoryAsync()
    {
        var confirm = await ChooseAsync("Очистить историю статистики?", ["Очистить", "Отмена"]);
        if (confirm != 0) return;
        await _history.ClearAsync();
        _historySnapshot = new TrafficHistorySnapshot();
        _pendingHistoryReceiveBytes = 0; _pendingHistorySendBytes = 0;
        if (_historySessionStartedAt is not null)
        {
            var now = DateTimeOffset.UtcNow;
            _sessionReceivedBytes = 0; _sessionSentBytes = 0;
            _historySessionStartedAt = now;
            await _history.StartSessionAsync(_historySessionServer, now);
            _historySnapshot = await _history.LoadAsync();
        }
        RenderCurrentPage();
    }

    private async Task BeginHistorySessionAsync()
    {
        _sessionReceivedBytes = 0; _sessionSentBytes = 0;
        _lastTrafficReceivedBytes = 0; _lastTrafficSentBytes = 0;
        _pendingHistoryReceiveBytes = 0; _pendingHistorySendBytes = 0;
        _lastHistorySampleUtc = DateTimeOffset.UtcNow;
        _historySessionStartedAt = _engineStatus.ConnectedAt ?? DateTimeOffset.UtcNow;
        _historySessionServer = SelectedNode()?.Name ?? "Сервер";
        try { await _history.StartSessionAsync(_historySessionServer, _historySessionStartedAt.Value); _historySnapshot = await _history.LoadAsync(); }
        catch (Exception ex) { StartupLog.Write("Не удалось начать запись VPN-сеанса", ex); }
    }

    private async Task EndHistorySessionAsync(string reason)
    {
        if (_historySessionStartedAt is null) return;
        try
        {
            var now = DateTimeOffset.UtcNow;
            if (_pendingHistoryReceiveBytes > 0 || _pendingHistorySendBytes > 0)
            {
                await _history.AppendSampleAsync(new TrafficHistorySample
                {
                    At = now, ReceivedBytes = _pendingHistoryReceiveBytes, SentBytes = _pendingHistorySendBytes
                });
                _pendingHistoryReceiveBytes = 0; _pendingHistorySendBytes = 0;
            }
            await _history.EndSessionAsync(now, _sessionReceivedBytes,
                _sessionSentBytes, reason);
            _historySnapshot = await _history.LoadAsync();
        }
        catch (Exception ex) { StartupLog.Write("Не удалось завершить запись VPN-сеанса", ex); }
        _historySessionStartedAt = null;
        if (_page == "settings" && _settingsSection == "statistics") RenderCurrentPage();
    }

    private async Task ShowNodeActionsAsync(NodeProfile node)
    {
        var action = await ChooseAsync($"Сервер: {node.Name}", [
            "Проверить узел", "Подключить к этому серверу", "Переименовать", "Показать QR", "Удалить"]);
        switch (action)
        {
            case 0:
                await ProbeNodeFromListAsync(node);
                break;
            case 1:
                await ConnectToNodeAsync(node);
                break;
            case 2:
                var name = await PromptAsync("Переименовать сервер", "Новое имя", initial: node.Name);
                if (!string.IsNullOrWhiteSpace(name))
                {
                    node.Name = name.Trim();
                    await SaveSnapshotAsync();
                    RenderCurrentPage();
                }
                break;
            case 3:
                await ShowNodeQrAsync(node);
                break;
            case 4:
                var shouldDelete = !_snapshot.Settings.ConfirmDelete ||
                    await ConfirmAsync("Удалить сервер?", $"Сервер «{node.Name}» будет удалён из списка.", "Удалить");
                if (shouldDelete)
                {
                    if (_snapshot.SelectedNodeId == node.Id &&
                        (_engineStatus.State is TunnelState.Running or TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting))
                        await _engine.DisconnectAsync();
                    _snapshot.Nodes.Remove(node);
                    foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.RemoveAll(id => id == node.Id);
                    foreach (var key in _probeSummaries.Keys.Where(key => key == node.Id).ToList()) _probeSummaries.Remove(key);
                    if (_snapshot.SelectedNodeId == node.Id) _snapshot.SelectedNodeId = GetActiveNodes().FirstOrDefault()?.Id;
                    await SaveSnapshotAsync();
                    RenderCurrentPage();
                }
                break;
        }
    }

    private async Task ConnectToNodeAsync(NodeProfile node)
    {
        if (_busy || !IsNodeAvailable(node)) return;
        _snapshot.SelectedNodeId = node.Id;
        await SaveSnapshotAsync();
        _busy = true;
        RenderCurrentPage();
        try
        {
            if (!await EnsureNoCompetingVpnConnectionsAsync()) return;
            if (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting)
                await _engine.DisconnectAsync();
            await _engine.ConnectAsync(node, _snapshot.Settings);
            _messageLine.Text = $"Подключено к серверу «{node.Name}».";
        }
        catch (Exception ex)
        {
            _messageLine.Text = ex.Message;
            await ShowMessageAsync("Не удалось подключиться", ex.Message);
        }
        finally
        {
            _busy = false;
            RenderCurrentPage();
        }
    }

    private async Task<(long Milliseconds, bool TcpReachable, string Summary)> ProbeAutoSelectEndpointAsync(
        NodeProfile node,
        AppSettings settings)
    {
        if (string.IsNullOrWhiteSpace(node.Host))
            throw new InvalidOperationException("У профиля нет отдельного адреса endpoint для прямой проверки.");
        if (node.Port is < 1 or > 65535)
            throw new InvalidOperationException("У профиля некорректный порт endpoint.");

        var udpOnly = UdpOnlyProbeProtocols.Contains(
            node.Protocol.Replace("-", string.Empty, StringComparison.Ordinal));

        using var dnsTimeout = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(AutoSelectTcpTimeoutMilliseconds));
        var dnsWatch = Stopwatch.StartNew();
        await using var temporaryWfpPermit = _engine.KillSwitchIsActive
            ? await _engine.AllowTemporaryProbeEndpointsAsync(node, settings, dnsTimeout.Token)
            : null;

        IPAddress[] addresses;
        try
        {
            addresses = IPAddress.TryParse(node.Host, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(node.Host, dnsTimeout.Token);
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException($"DNS-разрешение endpoint превысило {AutoSelectTcpTimeoutMilliseconds} мс.");
        }
        dnsWatch.Stop();

        var address = addresses
            .OrderByDescending(item => item.AddressFamily == AddressFamily.InterNetwork)
            .FirstOrDefault();
        if (address is null)
            throw new InvalidOperationException("DNS не вернул IP-адрес endpoint.");

        var dnsMilliseconds = Math.Max(1, dnsWatch.ElapsedMilliseconds);
        if (udpOnly)
        {
            return (
                dnsMilliseconds,
                false,
                $"DNS {dnsMilliseconds} мс · UDP-профиль: TCP-проверка неприменима; работоспособность проверит VPN + HTTPS.");
        }

        using var tcpTimeout = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(AutoSelectTcpTimeoutMilliseconds));
        using var client = new TcpClient(address.AddressFamily);
        var tcpWatch = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(address, node.Port, tcpTimeout.Token);
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException($"TCP-подключение к endpoint не установлено за {AutoSelectTcpTimeoutMilliseconds} мс.");
        }
        tcpWatch.Stop();

        var tcpMilliseconds = Math.Max(1, tcpWatch.ElapsedMilliseconds);
        return (
            tcpMilliseconds,
            true,
            $"TCP connect {tcpMilliseconds} мс · DNS {dnsMilliseconds} мс · {address}");
    }

    private const int AutoSelectProbeParallelism = 8;
    private const int AutoSelectTcpTimeoutMilliseconds = 1_200;

    private async Task AutoSelectServerAsync()
    {
        if (_autoSelectRunning || _probeRunning || _bulkProbeRunning || _busy) return;
        var candidates = GetActiveNodes();
        if (candidates.Count == 0)
        {
            await ShowMessageAsync("Нет серверов", "Нет включённых серверов для автовыбора. Добавьте сервер или включите подписку.");
            return;
        }

        var originalSettings = _snapshot.Settings;
        var previousSelectedId = _snapshot.SelectedNodeId;
        AppSettings probeSettings;
        try { probeSettings = CreateTunnelProbeSettings(originalSettings); }
        catch (Exception ex)
        {
            await ShowMessageAsync("Автовыбор сервера", ex.Message);
            return;
        }
        if (!await EnsureNoCompetingVpnConnectionsAsync()) return;

        _autoSelectRunning = true;
        _autoSelectProgress = 0;
        _autoSelectTotal = candidates.Count;
        _busy = true;
        RenderCurrentPage();

        NodeProfile? selected = null;
        long selectedTunnelLatency = 0;
        string? selectedProbeHost = null;
        string? failureReason = null;
        var compatible = new List<NodeProfile>(candidates.Count);

        try
        {
            foreach (var node in candidates)
            {
                try
                {
                    _ = SingBoxConfigFactory.Build(node, probeSettings);
                    compatible.Add(node);
                }
                catch (Exception ex)
                {
                    node.LastProbeStatus = "Конфигурация не поддерживается: " + ex.Message;
                    node.LastProbeAt = DateTimeOffset.UtcNow;
                    _probeSummaries[node.Id] = node.LastProbeStatus;
                }
            }

            if (compatible.Count == 0)
                throw new InvalidOperationException("Нет активных профилей, совместимых с текущим ядром sing-box. Подробности указаны в результатах серверов.");

            // Save old values only as a last-resort fallback if direct probes are filtered.
            var cachedLatencyById = compatible.ToDictionary(node => node.Id, node => node.LastLatencyMs, StringComparer.Ordinal);

            // Stage 1: stop any previous tunnel, then run direct endpoint probes concurrently.
            // WFP temporary endpoint leases preserve Kill Switch protection during the probes.
            await _engine.DisconnectAsync();
            await Task.Delay(150);

            _autoSelectTotal = compatible.Count;
            _autoSelectProgress = 0;
            var endpointResults = new List<(NodeProfile Node, long? Milliseconds, bool TcpReachable, string Summary)>();

            foreach (var batch in compatible.Chunk(AutoSelectProbeParallelism))
            {
                var batchResults = await Task.WhenAll(batch.Select(async node =>
                {
                    try
                    {
                        var probe = await ProbeAutoSelectEndpointAsync(node, probeSettings);
                        return (
                            Node: node,
                            Milliseconds: (long?)probe.Milliseconds,
                            TcpReachable: probe.TcpReachable,
                            Summary: probe.Summary);
                    }
                    catch (Exception ex)
                    {
                        var detail = ex is OperationCanceledException or TimeoutException
                            ? "тайм-аут прямой проверки endpoint"
                            : ex.Message;
                        return (
                            Node: node,
                            Milliseconds: (long?)null,
                            TcpReachable: false,
                            Summary: "Прямая проверка endpoint не прошла: " + detail);
                    }
                }));

                endpointResults.AddRange(batchResults);
                foreach (var result in batchResults)
                {
                    result.Node.LastProbeStatus = result.Summary;
                    result.Node.LastProbeAt = DateTimeOffset.UtcNow;
                    result.Node.LastLatencyMs = result.TcpReachable ? result.Milliseconds : null;
                    _probeSummaries[result.Node.Id] = result.Summary;
                }

                _autoSelectProgress += batchResults.Length;
                RenderCurrentPage();
            }

            // Prefer freshly measured TCP connect times; DNS-only UDP candidates follow them.
            // Cached values are used only to fill gaps or when direct probes all fail.
            var tcpRanked = endpointResults
                .Where(result => result.TcpReachable && result.Milliseconds.HasValue)
                .OrderBy(result => result.Milliseconds ?? long.MaxValue)
                .Select(result => result.Node)
                .ToList();
            var udpRanked = endpointResults
                .Where(result => !result.TcpReachable && result.Milliseconds.HasValue)
                .OrderBy(result => result.Milliseconds ?? long.MaxValue)
                .Select(result => result.Node)
                .ToList();
            var freshlyRankedIds = tcpRanked.Concat(udpRanked)
                .Select(node => node.Id)
                .ToHashSet(StringComparer.Ordinal);
            var cachedFallback = compatible
                .Where(node => !freshlyRankedIds.Contains(node.Id))
                .OrderBy(node => cachedLatencyById[node.Id] ?? long.MaxValue)
                .ToList();
            var prioritized = tcpRanked
                .Concat(udpRanked)
                .Concat(cachedFallback)
                .DistinctBy(node => node.Id)
                .ToList();

            // Keep the full ranked list: eight is the batch size, not a search limit.
            _autoSelectTotal = compatible.Count + prioritized.Count;
            _autoSelectProgress = compatible.Count;
            RenderCurrentPage();

            // Stage 2: validate every ranked candidate in groups of eight. If a group
            // has no working VPN + HTTPS candidate, continue with the next group.
            // When a group has several working candidates, keep the fastest HTTPS result.
            var tested = 0;
            foreach (var batch in prioritized.Chunk(AutoSelectProbeParallelism))
            {
                var batchSuccesses = new List<(NodeProfile Node, long Milliseconds, string Host)>();

                foreach (var node in batch)
                {
                    try
                    {
                        await _engine.ConnectAsync(node, probeSettings);
                        if (_engine.Status.State != TunnelState.Running)
                            throw new InvalidOperationException(_engine.Status.Message);

                        var probe = await ProbeCurrentTunnelHttpWithFallbackAsync(
                            probeSettings,
                            maximumUrls: 2,
                            timeoutSecondsOverride: 2,
                            forceGet: true);

                        node.LastTunnelLatencyMs = probe.Milliseconds;
                        node.LastProbeStatus = $"Через VPN: HTTPS GET {probe.Milliseconds} мс · ответ от {probe.Host}";
                        node.LastProbeAt = DateTimeOffset.UtcNow;
                        _probeSummaries[node.Id] = node.LastProbeStatus;
                        batchSuccesses.Add((node, probe.Milliseconds, probe.Host));
                    }
                    catch (Exception ex)
                    {
                        node.LastProbeStatus = "Ошибка проверки через VPN: " + ex.Message;
                        node.LastProbeAt = DateTimeOffset.UtcNow;
                        _probeSummaries[node.Id] = node.LastProbeStatus;
                    }
                    finally
                    {
                        try
                        {
                            if (_engine.Status.State != TunnelState.Disconnected)
                                await _engine.DisconnectAsync();
                        }
                        catch (Exception ex)
                        {
                            StartupLog.Write("Не удалось остановить пробное VPN-подключение", ex);
                        }

                        tested++;
                        _autoSelectProgress = compatible.Count + tested;
                        RenderCurrentPage();
                    }
                }

                // Reconnect only candidates that passed HTTPS, fastest first.
                // If restoring the user's settings fails for one candidate, try the next
                // successful candidate from this group before moving to the next group.
                foreach (var candidate in batchSuccesses.OrderBy(item => item.Milliseconds))
                {
                    try
                    {
                        await _engine.ConnectAsync(candidate.Node, originalSettings);
                        if (_engine.Status.State != TunnelState.Running)
                            throw new InvalidOperationException(
                                "HTTPS-проверка прошла, но повторное подключение с исходными настройками не удалось: " +
                                _engine.Status.Message);

                        selected = candidate.Node;
                        selectedTunnelLatency = candidate.Milliseconds;
                        selectedProbeHost = candidate.Host;
                        _snapshot.SelectedNodeId = candidate.Node.Id;
                        break;
                    }
                    catch (Exception ex)
                    {
                        candidate.Node.LastProbeStatus =
                            "HTTPS через VPN прошёл, но повторное подключение не удалось: " + ex.Message;
                        candidate.Node.LastProbeAt = DateTimeOffset.UtcNow;
                        _probeSummaries[candidate.Node.Id] = candidate.Node.LastProbeStatus;

                        try
                        {
                            if (_engine.Status.State != TunnelState.Disconnected)
                                await _engine.DisconnectAsync();
                        }
                        catch (Exception disconnectError)
                        {
                            StartupLog.Write("Не удалось остановить VPN после неудачного повторного подключения", disconnectError);
                        }
                    }
                }

                if (selected is not null) break;
            }

            if (selected is null)
                throw new InvalidOperationException(
                    $"Не найден рабочий сервер: ни один из {prioritized.Count} приоритетных кандидатов не прошёл HTTPS-проверку и повторное подключение через собственный VPN-туннель.");

            await SaveSnapshotAsync();
        }
        catch (Exception ex)
        {
            failureReason = "Автовыбор не выполнен: " + ex.Message;
            selected = null;
        }
        finally
        {
            if (selected is null)
            {
                try
                {
                    if (_engine.Status.State != TunnelState.Disconnected)
                        await _engine.DisconnectAsync();
                }
                catch (Exception ex) { StartupLog.Write("Не удалось остановить VPN после неудачного автовыбора", ex); }

                _snapshot.SelectedNodeId = previousSelectedId is not null && _snapshot.Nodes.Any(node => node.Id == previousSelectedId)
                    ? previousSelectedId : null;
            }

            try { await SaveSnapshotAsync(); }
            catch (Exception ex) { StartupLog.Write("Не удалось сохранить результат автовыбора", ex); }
            _autoSelectRunning = false;
            _busy = false;
            RenderCurrentPage();
        }

        if (selected is not null)
            await ShowMessageAsync("Рабочий сервер найден", $"{selected.Name}\nHTTPS GET через VPN: {selectedTunnelLatency} мс\nОтвет от: {selectedProbeHost}. VPN оставлен подключённым.");
        else if (!string.IsNullOrWhiteSpace(failureReason))
            await ShowMessageAsync("Автовыбор сервера", failureReason);
    }

    private static AppSettings CreateTunnelProbeSettings(AppSettings settings)
    {
        var probe = settings.Clone();
        var executableName = Path.GetFileName(Environment.ProcessPath ?? "TornexVPN.exe");
        var selectedProcesses = probe.SelectedPackages;
        switch (RoutingPolicyCompiler.NormalizeMode(probe.RoutingMode))
        {
            case RoutingPolicyCompiler.ModeInclude:
                if (!selectedProcesses.Contains(executableName, StringComparer.OrdinalIgnoreCase))
                {
                    if (selectedProcesses.Count >= 500)
                        throw new InvalidOperationException("Для проверки VPN в режиме «Только выбранные» нужно освободить место в списке процессов (максимум 500).");
                    selectedProcesses.Add(executableName);
                }
                break;
            case RoutingPolicyCompiler.ModeExclude:
                selectedProcesses.RemoveAll(name => name.Equals(executableName, StringComparison.OrdinalIgnoreCase));
                break;
        }
        return probe;
    }

    private static async Task<(long Milliseconds, string Host)> ProbeCurrentTunnelHttpWithFallbackAsync(
        AppSettings settings,
        int maximumUrls = 4,
        int? timeoutSecondsOverride = null,
        bool forceGet = false)
    {
        if (maximumUrls is < 1 or > 4)
            throw new ArgumentOutOfRangeException(nameof(maximumUrls));

        var urls = new[]
        {
            settings.PingTestUrl,
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204"
        }.Where(value => !string.IsNullOrWhiteSpace(value))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(maximumUrls);

        Exception? lastError = null;
        var timeoutSeconds = timeoutSecondsOverride.HasValue
            ? Math.Clamp(timeoutSecondsOverride.Value, 1, 6)
            : Math.Clamp(settings.PingTimeoutSeconds, 1, 6);
        foreach (var url in urls)
        {
            try
            {
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo))
                    throw new InvalidOperationException("URL HTTPS-проверки некорректен.");

                var probeSettings = settings.Clone();
                probeSettings.PingTestUrl = uri.AbsoluteUri;
                probeSettings.PingMethod = forceGet
                    ? "proxy_get"
                    : settings.PingMethod == "proxy_head" ? "proxy_head" : "proxy_get";
                probeSettings.PingMode = forceGet ? "default" : settings.PingMode;
                probeSettings.PingTimeoutSeconds = timeoutSeconds;
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
                var elapsed = await ProbeCurrentTunnelHttpAsync(probeSettings, timeout.Token);
                return (elapsed, uri.Host);
            }
            catch (OperationCanceledException)
            {
                lastError = new TimeoutException($"Тайм-аут HTTPS через VPN: {timeoutSeconds} с.");
            }
            catch (Exception ex) { lastError = ex; }
        }
        if (lastError is TimeoutException timeoutError) throw timeoutError;
        throw new InvalidOperationException(lastError?.Message ?? "Нет HTTPS-ответа через VPN.");
    }
    private async Task ExportSelectedConfigAsync()
    {
        var selected = SelectedNode();
        if (selected is null)
        {
            await ShowMessageAsync("Экспорт", "Сначала выберите сервер.");
            return;
        }
        try
        {
            var config = SingBoxConfigFactory.Build(selected, _snapshot.Settings);
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Экспорт конфигурации sing-box",
                SuggestedFileName = $"Tornex-{string.Join("_", selected.Name.Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries))}.json",
                FileTypeChoices = [new FilePickerFileType("Конфигурация sing-box") { Patterns = ["*.json"] }]
            });
            if (file is null) return;
            await File.WriteAllTextAsync(file.Path.LocalPath, config, new UTF8Encoding(false));
            await ShowMessageAsync("Экспорт завершён", "Windows-конфигурация sing-box сохранена в JSON.");
        }
        catch (Exception ex) { await ShowMessageAsync("Ошибка экспорта", ex.Message); }
    }

    private async Task ExportBackupAsync()
    {
        var password = await PromptAsync("Пароль резервной копии", "Не менее 12 символов", secret: true);
        if (string.IsNullOrEmpty(password)) return;
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Сохранить резервную копию Tornex",
            SuggestedFileName = $"Tornex-backup-{DateTime.Now:yyyyMMdd}.nxb",
            FileTypeChoices = [new FilePickerFileType("Зашифрованная резервная копия") { Patterns = ["*.nxb"] }]
        });
        if (file is null) return;
        try { await _store.SaveAsync(_snapshot); await _store.ExportBackupAsync(file.Path.LocalPath, password); await ShowMessageAsync("Экспорт завершён", "Зашифрованная резервная копия .nxb сохранена."); }
        catch (Exception ex) { await ShowMessageAsync("Ошибка экспорта", ex.Message); }
    }

    private async Task ImportBackupAsync()
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Выбрать резервную копию Tornex", AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("Tornex Backup") { Patterns = ["*.nxb"] }]
        });
        if (files.Count == 0) return;
        await ImportBackupFromPathAsync(files[0].Path.LocalPath);
    }

    private async Task ImportBackupFromPathAsync(string path)
    {
        var info = new FileInfo(path);
        if (info.Length is < 60 or > 4 * 1024 * 1024 + 128)
            throw new InvalidDataException("Размер резервной копии .nxb недопустим.");
        var password = await PromptAsync("Пароль резервной копии", "Введите пароль .nxb", secret: true);
        if (password is null) return;
        try
        {
            await _store.ImportBackupAsync(path, password);
            var restored = await _store.LoadAsync();
            _snapshot.Nodes = restored.Nodes; _snapshot.Subscriptions = restored.Subscriptions;
            _snapshot.Settings = restored.Settings; _snapshot.SelectedNodeId = restored.SelectedNodeId;
            await ShowMessageAsync("Импорт завершён", "Данные из резервной копии восстановлены.");
            Navigate("home");
        }
        catch (Exception ex) { await ShowMessageAsync("Ошибка импорта", ex.Message); }
    }

    private static string FormatBytes(long value)
    {
        string[] units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
        double amount = Math.Max(0, value);
        var index = 0;
        while (amount >= 1024 && index < units.Length - 1) { amount /= 1024; index++; }
        return $"{amount:0.##} {units[index]}";
    }

    private static SubscriptionUsage? ParseSubscriptionUsage(string? header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        var values = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var token in header.Split([';', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = token.IndexOf('=');
            if (separator <= 0) continue;
            var key = token[..separator].Trim();
            if (long.TryParse(token[(separator + 1)..].Trim(), out var number) && number >= 0)
                values[key] = number;
        }
        var upload = values.GetValueOrDefault("upload");
        var download = values.GetValueOrDefault("download");
        var total = values.GetValueOrDefault("total");
        var expire = values.GetValueOrDefault("expire");
        if (!values.ContainsKey("upload") && !values.ContainsKey("download") && !values.ContainsKey("total") && expire <= 0)
            return null;
        return new SubscriptionUsage
        {
            UploadBytes = values.ContainsKey("upload") ? upload : null,
            DownloadBytes = values.ContainsKey("download") ? download : null,
            TotalBytes = values.ContainsKey("total") ? total : null,
            ExpiresAtEpochSeconds = expire > 0 ? expire : null,
            FetchedAt = DateTimeOffset.UtcNow
        };
    }

    private static string? ParseSubscriptionWebPageUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 2048) return null;
        return Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) &&
               uri.Scheme == Uri.UriSchemeHttps && !string.IsNullOrWhiteSpace(uri.Host) &&
               string.IsNullOrEmpty(uri.UserInfo) ? uri.ToString() : null;
    }

    private async Task SaveSnapshotAsync()
    {
        if (!_snapshotLoaded) return;
        try
        {
            await _store.SaveAsync(_snapshot);
            var fingerprint = string.Join("|", _snapshot.Subscriptions
                .OrderBy(x => x.Id, StringComparer.Ordinal)
                .Select(x => $"{x.Id}:{x.Enabled}:{x.Usage?.ExpiresAtEpochSeconds ?? 0L}"));
            if (!string.Equals(fingerprint, _subscriptionExpiryScheduleFingerprint, StringComparison.Ordinal))
            {
                try
                {
                    await WindowsSubscriptionTaskScheduler.SyncAsync(_snapshot);
                    _subscriptionExpiryScheduleFingerprint = fingerprint;
                }
                catch (Exception schedulerException)
                {
                    StartupLog.Write("Не удалось обновить задачу Windows для проверки срока подписок", schedulerException);
                }
            }
        }
        catch (Exception ex)
        {
            _messageLine.Text = "Не удалось сохранить данные: " + ex.Message;
            ShowToast("Не удалось сохранить данные: " + ex.Message, isError: true);
        }
    }

    private void SetBusyMessage(string message)
    {
        _busy = true;
        _messageLine.Text = message;
        UpdateGlobalStatus();
    }

    /// <summary>Android-подобная модальная панель внутри главного окна.</summary>
    private Task<object?> ShowOverlayAsync(Control content, double maxWidth = 560, double maxHeight = 720)
    {
        if (_shellRoot is null) return Task.FromResult<object?>(null);
        if (_overlayLayer is not null) CloseInWindowOverlay(null);

        var completion = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var backdrop = new Border
        {
            Background = Nx.B(Nx.A(Colors.Black, 0.72)),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch
        };
        backdrop.PointerPressed += (_, e) =>
        {
            e.Handled = true;
            CloseInWindowOverlay(null);
        };
        var scroll = new ScrollViewer
        {
            Content = content,
            MaxHeight = Math.Max(220, maxHeight - 38),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        var panel = new Border
        {
            MaxWidth = maxWidth,
            MaxHeight = maxHeight,
            MinWidth = 300,
            Margin = new Thickness(22),
            Padding = new Thickness(20),
            CornerRadius = new CornerRadius(26),
            Background = Nx.B(Nx.Surface),
            BorderBrush = Nx.B(Nx.Line),
            BorderThickness = new Thickness(1),
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Child = scroll
        };
        var layer = new Grid
        {
            Background = Brushes.Transparent,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Focusable = true
        };
        layer.Children.Add(backdrop);
        layer.Children.Add(panel);
        layer.KeyDown += (_, e) =>
        {
            if (e.Key == Avalonia.Input.Key.Escape)
            {
                e.Handled = true;
                CloseInWindowOverlay(null);
            }
        };
        _overlayLayer = layer;
        _overlayCompletion = completion;
        Grid.SetColumn(layer, 0);
        Grid.SetRow(layer, 0);
        Grid.SetColumnSpan(layer, 1);
        Grid.SetRowSpan(layer, 2);
        _shellRoot.Children.Add(layer);
        layer.Focus();
        Nx.AnimateIn(backdrop, 180, 0);
        Nx.AnimateIn(panel, 210, 14);
        return completion.Task;
    }

    private void CloseInWindowOverlay(object? result = null)
    {
        var layer = _overlayLayer;
        _overlayLayer = null;
        if (layer is not null) _shellRoot?.Children.Remove(layer);
        var completion = _overlayCompletion;
        _overlayCompletion = null;
        completion?.TrySetResult(result);
    }

    private async Task<string?> PromptAsync(string title, string hint, bool multiline = false, bool secret = false, string? initial = null)
    {
        var input = new TextBox
        {
            Text = initial ?? "",
            PlaceholderText = hint,
            AcceptsReturn = multiline,
            TextWrapping = multiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
            MinHeight = multiline ? 180 : 42,
            MaxHeight = multiline ? 360 : 42,
            Padding = new Thickness(12),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            PasswordChar = secret ? '●' : '\0',
            VerticalContentAlignment = VerticalAlignment.Center
        };
        var stack = new StackPanel { Spacing = 14 };
        stack.Children.Add(Nx.Label(title, 20, Nx.Text, FontWeight.Bold, wrap: true));
        stack.Children.Add(input);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        buttons.Children.Add(ActionButton("Отмена", () => CloseInWindowOverlay(null), false, compact: true));
        buttons.Children.Add(ActionButton("Продолжить", () => CloseInWindowOverlay(input.Text), true, compact: true));
        stack.Children.Add(buttons);
        var result = await ShowOverlayAsync(stack, 560, multiline ? 520 : 280);
        return result as string;
    }

    private async Task<int> ChooseAsync(string title, IReadOnlyList<string> options, int selectedIndex = 0)
    {
        var stack = new StackPanel { Spacing = 9 };
        stack.Children.Add(Nx.Label(title, 20, Nx.Text, FontWeight.Bold, wrap: true));
        for (var i = 0; i < options.Count; i++)
        {
            var index = i;
            var choice = ActionButton(options[i], () => CloseInWindowOverlay(index), index == selectedIndex);
            choice.HorizontalAlignment = HorizontalAlignment.Stretch;
            stack.Children.Add(choice);
        }
        var result = await ShowOverlayAsync(stack, 520, Math.Min(700, 150 + options.Count * 58));
        return result is int selected ? selected : -1;
    }

    private async Task ShowMessageAsync(string title, string message)
    {
        var stack = new StackPanel { Spacing = 14 };
        stack.Children.Add(Nx.Label(title, 20, Nx.Text, FontWeight.Bold, wrap: true));
        stack.Children.Add(Nx.Label(message, 12, Nx.Muted, wrap: true));
        stack.Children.Add(ActionButton("Понятно", () => CloseInWindowOverlay(true), true));
        await ShowOverlayAsync(stack, 520, 460);
    }

    private async Task<bool> ConfirmAsync(string title, string message, string confirmLabel = "Подтвердить")
    {
        var stack = new StackPanel { Spacing = 14 };
        stack.Children.Add(Nx.Label(title, 20, Nx.Text, FontWeight.Bold, wrap: true));
        stack.Children.Add(Nx.Label(message, 12, Nx.Muted, wrap: true));
        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8
        };
        buttons.Children.Add(ActionButton("Отмена", () => CloseInWindowOverlay(false), false, compact: true));
        buttons.Children.Add(ActionButton(confirmLabel, () => CloseInWindowOverlay(true), true, compact: true));
        stack.Children.Add(buttons);
        return await ShowOverlayAsync(stack, 520, 320) is true;
    }

    private async Task AddConnectionDialogAsync()
    {
        var input = new TextBox
        {
            PlaceholderText = "vless://… или HTTPS-ссылка на подписку",
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 140,
            MaxHeight = 260,
            Padding = new Thickness(12),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            VerticalContentAlignment = VerticalAlignment.Top
        };
        var stack = new StackPanel { Spacing = 12 };
        stack.Children.Add(Nx.Label("Добавить подключение", 21, Nx.Text, FontWeight.Bold));
        stack.Children.Add(Nx.Label("Вставьте ссылку на сервер, список конфигураций или sing-box JSON. Ничего не добавляется автоматически — импорт выполняется только после вашего подтверждения.", 12, Nx.Muted, wrap: true));
        stack.Children.Add(input);
        var actions = new WrapPanel { Orientation = Orientation.Horizontal };
        var cancel = ActionButton("Отмена", () => CloseInWindowOverlay("cancel"), false, compact: true);
        var fromFile = ActionButton("Файл", () => CloseInWindowOverlay("file"), false, compact: true);
        var fromClipboard = ActionButton("Буфер", () => CloseInWindowOverlay("clipboard"), false, compact: true);
        var import = ActionButton("Импортировать", () => CloseInWindowOverlay("text"), true, compact: true);
        foreach (var control in new[] { cancel, fromFile, fromClipboard, import }) actions.Children.Add(control);
        stack.Children.Add(actions);
        var result = await ShowOverlayAsync(stack, 620, 560) as string;
        switch (result)
        {
            case "file": await ImportFromFileAsync(); break;
            case "clipboard": await ImportFromClipboardAsync(); break;
            case "text":
                if (!string.IsNullOrWhiteSpace(input.Text)) await ImportTextAsync(input.Text, "Ручной импорт");
                else await ShowMessageAsync("Пустой импорт", "Вставьте конфигурацию или выберите файл/буфер обмена.");
                break;
        }
    }

    private async Task EditDomainListAsync(string title, IReadOnlyCollection<string> current, Action<List<string>> apply)
    {
        var input = await PromptAsync(title, "Один домен на строку · поддерживаются *.example.com", multiline: true, initial: string.Join(Environment.NewLine, current));
        if (input is null) return;
        var values = ParseLines(input).Take(200).ToList();
        apply(values);
        await SaveSettingsAndNotify("Маршрутизация");
        RenderCurrentPage();
    }

    private async Task ShowNodeQrAsync(NodeProfile node)
    {
        try
        {
            var png = QrCodePngEncoder.Encode(node.RawConfig);
            using var stream = new MemoryStream(png);
            var bitmap = new Bitmap(stream);
            var stack = new StackPanel { Spacing = 12, HorizontalAlignment = HorizontalAlignment.Center };
            stack.Children.Add(Nx.Label(node.Name, 18, Nx.Text, FontWeight.Bold, wrap: true));
            stack.Children.Add(new Border
            {
                Background = Brushes.White,
                CornerRadius = new CornerRadius(18),
                Padding = new Thickness(12),
                Child = new Avalonia.Controls.Image { Source = bitmap, Width = 260, Height = 260, Stretch = Avalonia.Media.Stretch.Uniform }
            });
            stack.Children.Add(Nx.Label("QR содержит конфигурацию сервера и секретные данные профиля. Не публикуйте его и храните безопасно.", 11, Nx.Muted, wrap: true));
            stack.Children.Add(ActionButton("Сохранить PNG", () => SaveNodeQrPngAsync(node), false));
            stack.Children.Add(ActionButton("Готово", () => CloseInWindowOverlay(true), true));
            await ShowOverlayAsync(stack, 400, 500);
        }
        catch (Exception ex) { await ShowMessageAsync("QR-код", ex.Message); }
    }

    private async Task SaveNodeQrPngAsync(NodeProfile node)
    {
        try
        {
            var safeName = string.Join("_", node.Name.Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries));
            if (string.IsNullOrWhiteSpace(safeName)) safeName = "profile";
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Сохранить QR-код профиля",
                SuggestedFileName = $"Tornex-{safeName}-QR.png",
                FileTypeChoices = [new FilePickerFileType("Изображение PNG") { Patterns = ["*.png"] }]
            });
            if (file is null) return;
            var png = QrCodePngEncoder.Encode(node.RawConfig);
            await File.WriteAllBytesAsync(file.Path.LocalPath, png);
            await ShowMessageAsync("QR сохранён", "PNG-файл создан. Он содержит адрес сервера и секретные данные профиля — храните его безопасно.");
        }
        catch (Exception ex) { await ShowMessageAsync("Не удалось сохранить QR", ex.Message); }
    }

    private void OnNetworkChanged(object? sender, EventArgs e) => QueueNetworkFilterRefresh();

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => QueueNetworkFilterRefresh();

    private void QueueNetworkFilterRefresh()
    {
        if (!_snapshot.Settings.FilterProfilesByNetwork) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (_snapshot.Settings.FilterProfilesByNetwork && _page == "servers")
                RenderCurrentPage();
        }, DispatcherPriority.Background);
    }

    private static bool IsValidCidr(string value, AddressFamily? requiredFamily)
    {
        var parts = (value ?? string.Empty).Trim().Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length is < 1 or > 2 || !IPAddress.TryParse(parts[0], out var address)) return false;
        if (requiredFamily is { } family && (address.AddressFamily != family || parts.Length != 2)) return false;
        var maximum = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        return parts.Length == 1 || (int.TryParse(parts[1], out var prefix) && prefix >= 0 && prefix <= maximum);
    }

    private static string? CurrentNetworkProfileType()
    {
        try
        {
            var activeAdapters = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up).ToList();
            if (activeAdapters.Any(adapter => adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211))
                return "wifi";
            if (activeAdapters.Any(adapter =>
            {
                var type = adapter.NetworkInterfaceType.ToString();
                return type.Equals("Wwanpp", StringComparison.OrdinalIgnoreCase) ||
                       type.Equals("Wwanpp2", StringComparison.OrdinalIgnoreCase);
            })) return "mobile";
        }
        catch (NetworkInformationException) { }
        catch (PlatformNotSupportedException) { }
        return null;
    }

    private void UpdateDisplayAwakeRequest(bool forceRelease = false)
    {
        if (!OperatingSystem.IsWindows()) return;
        var keepDisplayOn = !forceRelease && _windowActive &&
            _snapshot.Settings.KeepScreenOnWhileConnected && _engineStatus.State == TunnelState.Running;
        try
        {
            var result = SetThreadExecutionState(EsContinuous | (keepDisplayOn ? EsDisplayRequired : 0));
            if (result == 0)
                StartupLog.Write($"SetThreadExecutionState завершился ошибкой Win32={Marshal.GetLastWin32Error()}.");
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }

    private void OnEngineStatusChanged(EngineStatus status)
    {
        Dispatcher.UIThread.Post(async () =>
        {
            var wasRunning = _engineStatus.State == TunnelState.Running;
            var isRunning = status.State == TunnelState.Running;
            _engineStatus = status;
            if (!isRunning) _lastTrafficSample = null;
            UpdateDisplayAwakeRequest();
            if (!wasRunning && isRunning) await BeginHistorySessionAsync();
            else if (wasRunning && !isRunning) await EndHistorySessionAsync(status.Message);
            UpdateGlobalStatus();
            UpdateTrayMenu();
            RenderCurrentPage();
        });
    }

    private void OnEngineLogLine(string line) => Dispatcher.UIThread.Post(() => _messageLine.Text = line);

    private void UpdateGlobalStatus()
    {
        var color = _engineStatus.State switch
        {
            TunnelState.Running => Green,
            TunnelState.Paused or TunnelState.Starting or TunnelState.Reconnecting => Amber,
            TunnelState.Failed => Red,
            _ => Muted
        };
        _globalStatus.Text = _engineStatus.State switch
        {
            TunnelState.Running => "●  ONLINE",
            TunnelState.Paused => "Ⅱ  PAUSED",
            TunnelState.Starting => "◌  CONNECTING",
            TunnelState.Reconnecting => "◌  RECONNECTING",
            TunnelState.Failed => "●  ERROR",
            _ => "●  OFFLINE"
        };
        _globalStatus.Foreground = Brush(color);
    }

    private static void OpenExternal(string pathOrUrl)
    {
        try { Process.Start(new ProcessStartInfo(pathOrUrl) { UseShellExecute = true }); }
        catch { }
    }

    private static List<string> ParseLines(string? text) => (text ?? "").Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries)
        .Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(256).ToList();

    private static Control Heading(string title, string subtitle) => Nx.ScreenTitle(title, subtitle);

    private static Control SectionTitle(string text) => Nx.SectionLabel(text);

    private static Control ProtocolBadge(string protocol) => Nx.ProtocolBadge(protocol);

    private static Border Pill(string text, Color color) => Nx.Pill(text, color);

    private static Border Card(Control child, double padding = 18) => Nx.Card(child, padding: padding);

    private static Control ActionButton(string text, Action onClick, bool primary, bool compact = false)
    {
        var tint = primary ? Nx.OnBrand : Nx.Text;
        var centeredLabel = new TextBlock
        {
            Text = text,
            FontSize = Nx.ScaleFont(compact ? 11 : 13),
            FontWeight = FontWeight.SemiBold,
            Foreground = Nx.B(tint),
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
            MaxLines = 2
        };
        var buttonContent = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,*"), HorizontalAlignment = HorizontalAlignment.Stretch };
        Grid.SetColumn(centeredLabel, 1);
        buttonContent.Children.Add(centeredLabel);
        var button = new Button
        {
            Content = buttonContent,
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Stretch,
            MinHeight = compact ? 38 : 50,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Focusable = true
        };
        button.Click += (_, _) => onClick();
        button.PointerEntered += (_, _) => button.Opacity = 0.88;
        button.PointerExited += (_, _) => button.Opacity = 1;

        return new Border
        {
            Height = compact ? 38 : 50,
            MinWidth = compact ? 42 : 96,
            CornerRadius = new CornerRadius(compact ? 12 : 16),
            Padding = compact ? new Thickness(12, 0) : new Thickness(18, 0),
            Margin = compact ? new Thickness(0, 0, 6, 0) : new Thickness(0, 0, 8, 0),
            Background = primary ? Nx.Brand() : Nx.B(Nx.SurfaceHigh),
            BorderBrush = Nx.B(primary ? Nx.A(Nx.Violet, 0.55) : Nx.Line),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = button
        };
    }

    private static Control ActionButton(string text, Func<Task> onClick, bool primary, bool compact = false)
    {
        Action clickHandler = () => _ = ExecuteActionSafelyAsync(text, onClick);
        return ActionButton(text, clickHandler, primary, compact);
    }

    private static async Task ExecuteActionSafelyAsync(string actionName, Func<Task> onClick)
    {
        try
        {
            await onClick();
        }
        catch (Exception ex)
        {
            StartupLog.Write($"Ошибка выполнения действия «{actionName}».", ex);
        }
    }

    private static Control Center(Control child) => new Grid { HorizontalAlignment = HorizontalAlignment.Center, Children = { child } };
    private static IBrush Brush(Color color) => new SolidColorBrush(color);
}
