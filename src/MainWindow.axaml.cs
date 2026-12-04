using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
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
    // Все цвета привязаны к текущей палитре Nx, поэтому смена темы затрагивает каждый экран.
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
    private DateTimeOffset _lastAutoRefreshCheckUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastHistorySampleUtc = DateTimeOffset.MinValue;
    private long _lastTrafficReceivedBytes, _lastTrafficSentBytes;
    private long _pendingHistoryReceiveBytes, _pendingHistorySendBytes;
    private long _sessionReceivedBytes, _sessionSentBytes;
    private DateTimeOffset? _historySessionStartedAt;
    private string _historySessionServer = "Сервер";
    private readonly HashSet<string> _subscriptionsRefreshing = new(StringComparer.Ordinal);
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
    private readonly TextBlock _globalStatus = new() { FontSize = 11, FontWeight = FontWeight.SemiBold };
    private readonly TextBlock _messageLine = new() { FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap };
    private readonly Border _navContainer = new();
    private readonly Border _contentHost = new();
    private Grid? _shellRoot;
    private Control? _legacyView;
    private bool _portraitLayout;
    private string _settingsSection = "overview";
    private NxHome? _home;
    private DispatcherTimer? _clock;
    private bool _homeCompact;
    private bool _probeRunning, _autoSelectRunning, _tunnelProbeRunning;
    private string? _probeNodeId;
    private readonly Dictionary<string, string> _probeSummaries = new(StringComparer.Ordinal);
    private string? _tunnelProbeResult;
    private int _autoSelectProgress, _autoSelectTotal;
    private long? _probePingMs;
    private string? _probeSummary;
    private static readonly (string Id, string Label, string Icon)[] NavItems =
    [
        ("home", "Главная", Nx.Icons.Home), ("servers", "Серверы", Nx.Icons.Public), ("store", "Магазин", Nx.Icons.Store),
        ("routes", "Маршруты", Nx.Icons.Tune), ("settings", "Настройки", Nx.Icons.Settings)
    ];
    private string _page = "home";
    private string _serverSearch = "";
    private string _serverProtocolFilter = "all";
    private bool _storePaidSection;
    private readonly HashSet<string> _expandedStoreProfiles = new(StringComparer.Ordinal);
    private readonly HashSet<string> _collapsedStoreProfiles = new(StringComparer.Ordinal);
    private readonly HashSet<string> _collapsedSubscriptions = new(StringComparer.Ordinal);
    private EngineStatus _engineStatus = EngineStatus.Offline;
    private bool _busy;
    private string? _startupError;

    public MainWindow(SecureProfileStore store, SingBoxEngine engine, AppSnapshot snapshot, string? startupError = null)
    {
        StartupLog.Write("MainWindow: вход в конструктор.");
        InitializeComponent();
        StartupLog.Write("MainWindow: InitializeComponent завершён.");

        _store = store;
        _history = new TrafficHistoryStore(store.DataDirectory);
        _ = LoadTrafficHistoryAsync();
        StartupLog.Write("MainWindow: SecureProfileStore назначен.");
        _engine = engine;
        StartupLog.Write("MainWindow: SingBoxEngine назначен.");
        _snapshot = snapshot;
        _serverProtocolFilter = string.IsNullOrWhiteSpace(snapshot.Settings.ServerProtocolFilter)
            ? "all" : snapshot.Settings.ServerProtocolFilter;
        _storePaidSection = snapshot.Settings.StorePaidSection;
        _expandedStoreProfiles.UnionWith(snapshot.Settings.ExpandedStoreProfiles ?? []);
        _collapsedStoreProfiles.UnionWith(snapshot.Settings.CollapsedStoreProfiles ?? []);
        _startupError = startupError;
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
        // Keep the constructor intentionally lightweight. The previous version built the
        // entire visual tree before the desktop lifetime could show the window. If any
        // control/resource initialization stalled, Windows displayed no window at all.
        Content = CreateStartupPlaceholder();
        _engine.StatusChanged += OnEngineStatusChanged;
        _engine.LogLine += OnEngineLogLine;
        if (_startupError is not null)
            _messageLine.Text = "Хранилище не открыто: " + _startupError;
        StartupLog.Write("MainWindow: конструктор завершён; показано стартовое содержимое.");
    }

    private static Control CreateStartupPlaceholder()
    {
        var title = new TextBlock
        {
            Text = "Tornex VPN",
            FontSize = 28,
            FontWeight = FontWeight.Bold,
            Foreground = Brush(Ink),
            HorizontalAlignment = HorizontalAlignment.Center
        };
        var subtitle = new TextBlock
        {
            Text = "Инициализация интерфейса…",
            FontSize = 13,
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
            StartupLog.Write("MainWindow.InitializeShell: интерфейс построен.");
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
            FontSize = 22,
            FontWeight = FontWeight.Bold,
            Foreground = Brush(Red),
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = ex.Message,
            FontSize = 13,
            Foreground = Brush(Ink),
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = "Подробности записаны в startup.log в каталоге AppData\\Local\\TornexVPN.",
            FontSize = 11,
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
        _messageLine.Text = "Локальное хранилище загружено.";
        RenderCurrentPage();
    }

    /// <summary>Keep the window visible and show a useful message if startup loading fails.</summary>
    public void SetStartupError(string error)
    {
        _startupError = error;
        _messageLine.Text = "Хранилище не открыто: " + error;
        RenderCurrentPage();
    }

    public async Task RefreshSubscriptionsAfterStartupAsync()
    {
        await RefreshSubscriptionsOnLaunchAsync();
        if (_snapshot.Settings.AutoConnectOnLaunch && SelectedNode() is not null)
            await ToggleConnectionAsync();
    }

    private void BuildShell()
    {
        StartupLog.Write("BuildShell: применение палитры и адаптивная оболочка.");
        ApplyThemeFromSettings();
        Background = Nx.B(Nx.Bg);

        _shellRoot = new Grid { Background = Nx.B(Nx.Bg) };
        Grid.SetColumn(_navContainer, 0);
        _shellRoot.Children.Add(_navContainer);
        Grid.SetColumn(_contentHost, 1);
        _shellRoot.Children.Add(_contentHost);

        // Все разделы используют один scroll-host и одинаковую ширину контента, как Android.
        // В отличие от прежнего Windows-макета здесь нет второй глобальной шапки над экранами.
        _pageHost.HorizontalAlignment = HorizontalAlignment.Stretch;
        _pageHost.MaxWidth = 760;
        var pageFrame = new Border
        {
            MaxWidth = 760,
            HorizontalAlignment = HorizontalAlignment.Center,
            Child = _pageHost
        };
        var scroll = new ScrollViewer
        {
            Content = pageFrame,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Margin = new Thickness(20, 8, 20, 28)
        };
        _legacyView = scroll;
        _contentHost.Child = scroll;
        Content = _shellRoot;

        UpdateResponsiveShell(force: true);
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
        Navigate("home");
        UpdateGlobalStatus();
        StartupLog.Write("BuildShell: оболочка готова.");
    }

    /// <summary>
    /// Поведение навигации совпадает с Android: боковая панель в альбомной ориентации,
    /// нижняя панель в портретной. Размеры окна пользователя не привязаны к фиксированному макету.
    /// </summary>
    private void UpdateResponsiveShell(bool force = false)
    {
        if (_shellRoot is null) return;
        var width = ClientSize.Width > 0 ? ClientSize.Width : Bounds.Width;
        var height = ClientSize.Height > 0 ? ClientSize.Height : Bounds.Height;
        var portrait = height > width;
        if (!force && portrait == _portraitLayout) return;
        _portraitLayout = portrait;

        _shellRoot.ColumnDefinitions.Clear();
        _shellRoot.RowDefinitions.Clear();
        if (portrait)
        {
            _shellRoot.ColumnDefinitions.Add(new ColumnDefinition(1, GridUnitType.Star));
            _shellRoot.RowDefinitions.Add(new RowDefinition(1, GridUnitType.Star));
            _shellRoot.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            Grid.SetRow(_contentHost, 0); Grid.SetColumn(_contentHost, 0);
            Grid.SetRow(_navContainer, 1); Grid.SetColumn(_navContainer, 0);
            _navContainer.HorizontalAlignment = HorizontalAlignment.Stretch;
            _navContainer.VerticalAlignment = VerticalAlignment.Bottom;
        }
        else
        {
            _shellRoot.ColumnDefinitions.Add(new ColumnDefinition(GridLength.Auto));
            _shellRoot.ColumnDefinitions.Add(new ColumnDefinition(1, GridUnitType.Star));
            _shellRoot.RowDefinitions.Add(new RowDefinition(1, GridUnitType.Star));
            Grid.SetRow(_navContainer, 0); Grid.SetColumn(_navContainer, 0);
            Grid.SetRow(_contentHost, 0); Grid.SetColumn(_contentHost, 1);
            _navContainer.HorizontalAlignment = HorizontalAlignment.Left;
            _navContainer.VerticalAlignment = VerticalAlignment.Stretch;
        }
        RebuildNav();
    }

    private void ApplyThemeFromSettings()
    {
        var mode = _snapshot.Settings.ThemeMode ?? "dark";
        var systemDark = ActualThemeVariant != Avalonia.Styling.ThemeVariant.Light;
        Nx.ApplyPalette(mode switch { "light" => false, "system" => systemDark, _ => true }, mode);
        Background = Nx.B(Nx.Bg);
        if (_shellRoot is not null) _shellRoot.Background = Nx.B(Nx.Bg);
    }

    private void RebuildNav()
    {
        var index = Array.FindIndex(NavItems, x => x.Id == _page);
        var items = NavItems.Select(x => new Nx.NavItem(x.Label, x.Icon)).ToList();
        // Не перестраиваем визуальное дерево прямо внутри Button.Click.
        // Отложенный переход исключает удаление кнопки, пока Avalonia ещё обрабатывает её событие.
        Action<int> select = i =>
        {
            if (i < 0 || i >= NavItems.Length) return;
            RequestNavigate(NavItems[i].Id);
        };
        _navContainer.Child = _portraitLayout
            ? Nx.BottomNav(items, Math.Max(0, index), select)
            : Nx.SideNav(items, Math.Max(0, index), select);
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
                // Последний рубеж: ошибка навигации не должна молча завершать приложение.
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
        _page = page;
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
                _homeCompact = !_portraitLayout;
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
            StartupLog.Write($"Navigate: раздел '{page}' построен.");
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
            ProbeSummary = _probeSummary,
            SelectedPingMs = _probePingMs ?? selected?.LastLatencyMs,
            SelectedProbeRunning = _probeRunning,
            AutoSelectRunning = _autoSelectRunning,
            AutoSelectProgress = _autoSelectProgress,
            AutoSelectTotal = _autoSelectTotal,
            AutoSelectAvailable = _snapshot.Nodes.Count > 0,
            ScrollLongNames = _snapshot.Settings.ScrollLongNames,
            ConnectionStyle = _snapshot.Settings.ConnectionStyle,
            PinConnectionButton = _snapshot.Settings.PinConnectionButton,
            ShowMemoryMonitor = _snapshot.Settings.ShowMemoryMonitor,
            ForceCompact = _homeCompact,
            OnConnect = () => _ = ToggleConnectionAsync(),
            OnAutoSelect = () => _ = AutoSelectServerAsync(),
            OnImport = () => _ = ImportFromClipboardAsync(),
            OnImportFile = () => _ = ImportFromFileAsync(),
            OnOpenServers = () => RequestNavigate("servers"),
            OnOpenSelectedServer = _ => RequestNavigate("servers"),
            OnOpenSubscription = _ => RequestNavigate("servers"),
            OnProbeSelected = () => _ = ProbeSelectedAsync(),
            OnExportSelected = () => _ = ExportSelectedConfigAsync()
        };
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
        var method = _snapshot.Settings.PingMethod;
        if (method is "proxy_get" or "proxy_head")
        {
            await ShowMessageAsync("Проверка через VPN", "Proxy GET/HEAD измеряет текущий активный туннель, а не отдельный сервер. Откройте Настройки → Проверка задержки и нажмите «Проверить активный туннель».");
            return;
        }

        _probeRunning = true;
        _probeNodeId = node.Id;
        _probeSummary = null;
        RenderCurrentPage();
        try
        {
            var result = await ProbeNodeAsync(node, _snapshot.Settings);
            _probePingMs = result.Milliseconds;
            node.LastLatencyMs = result.Milliseconds;
            node.LastProbeStatus = result.Summary;
            node.LastProbeAt = DateTimeOffset.UtcNow;
            _probeSummary = result.Summary;
            _probeSummaries[node.Id] = result.Summary;
            await SaveSnapshotAsync();
        }
        finally
        {
            _probeRunning = false;
            _probeNodeId = null;
            RenderCurrentPage();
        }
    }

    private static bool IsProbeFailure(string summary) =>
        summary.Contains("ошибка", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("недоступ", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("таймаут", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("timeout", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("не ответил", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("некорректный порт", StringComparison.OrdinalIgnoreCase) ||
        summary.Contains("нет адреса", StringComparison.OrdinalIgnoreCase);

    private static readonly HashSet<string> UdpOnlyProbeProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "HYSTERIA2", "HY2", "TUIC", "WIREGUARD"
    };

    private static async Task<(long? Milliseconds, string Summary)> ProbeNodeAsync(NodeProfile node, AppSettings settings)
    {
        if (string.IsNullOrWhiteSpace(node.Host)) return (null, "У профиля нет адреса сервера");
        if (node.Port is < 1 or > 65535) return (null, "Некорректный порт сервера");
        var timeoutMs = Math.Clamp(settings.PingTimeoutSeconds, 3, 30) * 1000;

        if (settings.PingMethod == "icmp")
        {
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

        if (UdpOnlyProbeProtocols.Contains(node.Protocol))
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
                var started = Stopwatch.GetTimestamp();
                var addresses = await Dns.GetHostAddressesAsync(node.Host, cts.Token);
                var ms = Math.Max(1, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                var address = addresses.FirstOrDefault()?.ToString() ?? "IP не найден";
                return (null, $"DNS {ms} мс · {address}; UDP-порт TCP-тестом не проверяется");
            }
            catch (Exception ex) { return (null, "Ошибка DNS: " + ex.Message); }
        }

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
        StartupLog.Write("PAGE[servers:1] заголовок.");
        var measuredCount = _snapshot.Nodes.Count(n => n.LastLatencyMs is > 0 || n.LastProbeAt is not null);
        var header = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        header.Children.Add(Heading("Серверы", $"{_snapshot.Nodes.Count} серверов · {_snapshot.Subscriptions.Count} подписок · замеров: {measuredCount}"));
        var managementButton = ActionButton("⋮", OpenServerManagementAsync, false, compact: true);
        managementButton.VerticalAlignment = VerticalAlignment.Top;
        Grid.SetColumn(managementButton, 1);
        header.Children.Add(managementButton);
        _pageHost.Children.Add(header);
        StartupLog.Write("PAGE[servers:2] заголовок и меню управления добавлены.");

        // Android parity: two rows of import actions, followed by one full-width probe button.
        var actions = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            RowDefinitions = new RowDefinitions("Auto,Auto,Auto"),
            ColumnSpacing = 8,
            RowSpacing = 8
        };
        AddActionCell(actions, ActionButton("＋  Добавить", ImportTextDialogAsync, true), 0, 0);
        AddActionCell(actions, ActionButton("▱  Файл", ImportFromFileAsync, false), 1, 0);
        AddActionCell(actions, ActionButton("▣  Буфер", ImportFromClipboardAsync, false), 0, 1);
        AddActionCell(actions, ActionButton("▦  QR из изображения", ImportQrImageAsync, false), 1, 1);
        var probeAllButton = ActionButton(_bulkProbeRunning ? "Проверяем…" : $"⌕  Проверить все серверы ({_snapshot.Nodes.Count})", ProbeAllServersAsync, true);
        Grid.SetColumnSpan(probeAllButton, 2);
        AddActionCell(actions, probeAllButton, 0, 2);
        _pageHost.Children.Add(actions);
        StartupLog.Write("PAGE[servers:3] панель импорта и проверки добавлена.");
        if (_bulkProbeRunning || _bulkRefreshRunning)
        {
            var progress = new StackPanel { Spacing = 6 };
            var complete = _bulkRefreshRunning ? _bulkRefreshComplete : _bulkProbeComplete;
            var total = _bulkRefreshRunning ? _bulkRefreshTotal : _bulkProbeTotal;
            var caption = _bulkRefreshRunning ? "Обновлено подписок" : "Проверено серверов";
            _bulkProgressLabel = Nx.Label($"{caption}: {complete} из {total}", 11, Nx.Muted);
            _bulkProgressBar = new ProgressBar { Minimum = 0, Maximum = Math.Max(1, total), Value = complete, Height = 8 };
            progress.Children.Add(_bulkProgressLabel);
            progress.Children.Add(_bulkProgressBar);
            _pageHost.Children.Add(Nx.Card(progress, padding: 12));
        }
        else { _bulkProgressBar = null; _bulkProgressLabel = null; }

        var list = new StackPanel { Spacing = 10 };
        StartupLog.Write("PAGE[servers:5] создание поискового поля.");
        var search = Nx.SearchField(_serverSearch, value =>
        {
            _serverSearch = value;
            StartupLog.Write("SERVERLIST[search] обновление списка после ввода запроса.");
            RenderServerList(list);
        }, "Поиск по названию, адресу или протоколу…", Nx.Icons.Search);
        _pageHost.Children.Add(search);
        StartupLog.Write("PAGE[servers:6] поиск добавлен.");
        var activeFilters = (_serverProtocolFilter != "all" ? 1 : 0)
            + (_snapshot.Settings.ServerSortOrder != "none" ? 1 : 0)
            + (_snapshot.Settings.ServerPingFilter != "all" ? 1 : 0);
        var filterRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        var filterButton = ActionButton("☷  Фильтр серверов", OpenServerFilterDialogAsync, false);
        filterRow.Children.Add(filterButton);
        var activeFilterPill = Nx.Pill($"Активно: {activeFilters}", activeFilters > 0 ? Nx.Cyan : Nx.Muted);
        activeFilterPill.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(activeFilterPill, 1);
        filterRow.Children.Add(activeFilterPill);
        _pageHost.Children.Add(filterRow);
        StartupLog.Write($"PAGE[servers:7] фильтр серверов добавлен; active={activeFilters}.");
        StartupLog.Write("PAGE[servers:8] RenderServerList: начальный вызов.");
        RenderServerList(list);
        StartupLog.Write($"PAGE[servers:8a] RenderServerList завершён; items={list.Children.Count}; nodes={_snapshot.Nodes.Count}; subs={_snapshot.Subscriptions.Count}.");
        _pageHost.Children.Add(list);

        StartupLog.Write("PAGE[servers:8b] подписки и их серверы строятся внутри общего списка.");
    }

    private async Task OpenServerFilterDialogAsync()
    {
        var dialog = new Window
        {
            Title = "Фильтр серверов",
            Width = 620,
            Height = 650,
            MinWidth = 480,
            MinHeight = 500,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Brush(Bg),
            CanResize = true
        };
        var panel = new StackPanel { Margin = new Thickness(20), Spacing = 14 };

        Control ChipRow(string title, IReadOnlyList<(string Key, string Label)> choices,
            Func<string> current, Action<string> changed, bool saveSnapshot)
        {
            var group = new StackPanel { Spacing = 7 };
            group.Children.Add(Nx.Label(title, 13, Nx.Text, FontWeight.SemiBold));
            var chips = new WrapPanel { Orientation = Orientation.Horizontal };
            foreach (var choice in choices)
            {
                var selected = string.Equals(current(), choice.Key, StringComparison.OrdinalIgnoreCase);
                chips.Children.Add(ActionButton(choice.Label, async () =>
                {
                    changed(choice.Key);
                    if (saveSnapshot) await SaveSnapshotAsync();
                    Rebuild();
                }, selected, compact: true));
            }
            group.Children.Add(chips);
            return group;
        }

        void Rebuild()
        {
            panel.Children.Clear();
            panel.Children.Add(Nx.Label("Фильтр серверов", 21, Nx.Text, FontWeight.Bold));
            panel.Children.Add(ChipRow("Протокол",
            [
                ("all", "Все"), ("vless", "VLESS"), ("vmess", "VMess"), ("trojan", "Trojan"),
                ("shadowsocks", "Shadowsocks"), ("hysteria2", "Hysteria2"), ("tuic", "TUIC"),
                ("wireguard", "WireGuard"), ("anytls", "AnyTLS"), ("socks", "SOCKS"), ("other", "Другие")
            ], () => _serverProtocolFilter, value =>
            {
                _serverProtocolFilter = value;
                _snapshot.Settings.ServerProtocolFilter = value;
            }, true));
            panel.Children.Add(ChipRow("Сортировка",
            [
                ("none", "Без сортировки"), ("ping", "По пингу"), ("name", "По алфавиту"), ("default", "Избранные")
            ], () => _snapshot.Settings.ServerSortOrder, value =>
            {
                _snapshot.Settings.ServerSortOrder = value;
                _snapshot.Settings.PingResultSortOrder = value == "name" ? "name" : "time";
            }, true));
            panel.Children.Add(ChipRow("Задержка",
            [
                ("all", "Все"), ("fast", "≤100 мс"), ("medium", "101–200 мс"), ("slow", ">200 мс"), ("untested", "Без замера")
            ], () => _snapshot.Settings.ServerPingFilter, value => _snapshot.Settings.ServerPingFilter = value, true));
            panel.Children.Add(Nx.Label("Для TCP отображается время установки соединения. Для UDP проверяется DNS; этот результат не выдаётся за ping.", 11, Nx.Muted, wrap: true));
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
            buttons.Children.Add(ActionButton("Сбросить", async () =>
            {
                _serverProtocolFilter = "all";
                _snapshot.Settings.ServerProtocolFilter = "all";
                _snapshot.Settings.ServerSortOrder = "none";
                _snapshot.Settings.PingResultSortOrder = "time";
                _snapshot.Settings.ServerPingFilter = "all";
                await SaveSnapshotAsync();
                Rebuild();
            }, false));
            buttons.Children.Add(ActionButton("Готово", () => dialog.Close(true), true));
            panel.Children.Add(buttons);
        }

        Rebuild();
        dialog.Content = new ScrollViewer
        {
            Content = panel,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        await dialog.ShowDialog<bool>(this);
        RenderCurrentPage();
    }

    private void RenderServerList(StackPanel list)
    {
        StartupLog.Write($"SERVERLIST[0] вход; nodes={_snapshot.Nodes.Count}; subscriptions={_snapshot.Subscriptions.Count}.");
        list.Children.Clear();
        var subscriptionsById = _snapshot.Subscriptions.ToDictionary(x => x.Id, StringComparer.Ordinal);
        var currentNetworkType = DetectCurrentPhysicalNetworkType();
        var nodesQuery = _snapshot.Nodes.Where(n =>
        {
            SubscriptionProfile? owner = null;
            if (n.SubscriptionId is { } subscriptionId) subscriptionsById.TryGetValue(subscriptionId, out owner);
            owner ??= _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(n.Id));
            if (owner is not null && (!owner.Enabled || owner.HideServers)) return false;
            return string.IsNullOrWhiteSpace(_serverSearch) ||
                n.Name.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
                n.Host.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
                n.Protocol.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase);
        });
        var searchedCount = nodesQuery.Count();
        if (_snapshot.Settings.FilterProfilesByNetwork && (currentNetworkType is "wifi" or "mobile"))
            nodesQuery = nodesQuery.Where(n => MatchesCurrentNetworkProfile(n.Name, currentNetworkType));
        nodesQuery = nodesQuery.Where(n =>
        {
            var protocol = (n.Protocol ?? "").ToLowerInvariant().Replace("_", "").Replace("-", "");
            return _serverProtocolFilter switch
            {
                "vless" => protocol == "vless",
                "vmess" => protocol == "vmess",
                "trojan" => protocol == "trojan",
                "shadowsocks" => protocol is "ss" or "shadowsocks",
                "hysteria2" => protocol is "hysteria2" or "hy2",
                "tuic" => protocol == "tuic",
                "wireguard" => protocol == "wireguard",
                "anytls" => protocol == "anytls",
                "socks" => protocol is "socks" or "socks5",
                "other" => protocol is not ("vless" or "vmess" or "trojan" or "ss" or "shadowsocks" or "hysteria2" or "hy2" or "tuic" or "wireguard" or "anytls" or "socks" or "socks5"),
                _ => true
            };
        });
        nodesQuery = _snapshot.Settings.ServerPingFilter switch
        {
            "fast" => nodesQuery.Where(n => n.LastLatencyMs is <= 100),
            "medium" => nodesQuery.Where(n => n.LastLatencyMs is >= 101 and <= 200),
            "slow" => nodesQuery.Where(n => n.LastLatencyMs is > 200),
            "untested" => nodesQuery.Where(n => n.LastLatencyMs is null),
            _ => nodesQuery
        };
        var nodes = _snapshot.Settings.ServerSortOrder switch
        {
            "none" => nodesQuery.ToList(),
            "ping" => nodesQuery.OrderBy(n => n.LastLatencyMs ?? long.MaxValue).ThenByDescending(n => n.Favorite).ThenBy(n => n.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            "name" => nodesQuery.OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            _ => nodesQuery.OrderByDescending(n => n.Favorite).ThenBy(n => n.Name, StringComparer.OrdinalIgnoreCase).ToList()
        };
        StartupLog.Write($"SERVERLIST[1] фильтрация/сортировка завершена; visibleNodes={nodes.Count}; searched={searchedCount}; network={currentNetworkType}; filterByNetwork={_snapshot.Settings.FilterProfilesByNetwork}.");

        if (_snapshot.Subscriptions.Count > 0)
        {
            list.Children.Add(SectionTitle("ПОДПИСКИ И ИХ СЕРВЕРЫ"));
            foreach (var subscription in _snapshot.Subscriptions.OrderByDescending(x => x.Pinned).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
            {
                var ownedAll = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id)).ToList();
                var ownedVisible = nodes.Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id)).ToList();
                var collapsed = _snapshot.Settings.AllowCollapseSubscriptions && !subscription.KeepExpanded && _collapsedSubscriptions.Contains(subscription.Id);
                var content = new StackPanel { Spacing = 9 };
                var header = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 9 };
                var disclosure = ActionButton(subscription.HideServers ? "›" : collapsed ? "›" : "⌄", async () =>
                {
                    if (subscription.HideServers)
                    {
                        subscription.HideServers = false;
                        await SaveSnapshotAsync();
                    }
                    else if (_snapshot.Settings.AllowCollapseSubscriptions && !subscription.KeepExpanded)
                    {
                        if (collapsed) _collapsedSubscriptions.Remove(subscription.Id);
                        else _collapsedSubscriptions.Add(subscription.Id);
                    }
                    RenderCurrentPage();
                }, false, compact: true);
                disclosure.VerticalAlignment = VerticalAlignment.Center;
                header.Children.Add(disclosure);

                var titleStack = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
                titleStack.Children.Add(Nx.Label(subscription.Name + (subscription.Pinned ? "  ★" : ""), 14, Nx.Text, FontWeight.SemiBold, maxLines: 1, ellipsis: true));
                var intervalLabel = subscription.CustomRefreshIntervalMinutes is > 0
                    ? $"интервал {subscription.CustomRefreshIntervalMinutes} мин"
                    : $"общий интервал {Math.Max(15, _snapshot.Settings.SubscriptionRefreshIntervalMinutes)} мин";
                var checkedCount = ownedAll.Count(n => n.LastLatencyMs is > 0 || n.LastProbeAt is not null);
                titleStack.Children.Add(Nx.Label($"{ownedAll.Count} конфигураций · {(subscription.Enabled ? "активна" : "отключена")} · {checkedCount}/{ownedAll.Count} проверено · {intervalLabel}", 10, Nx.Muted, wrap: true));
                titleStack.Children.Add(Nx.Label($"Обновлено {subscription.UpdatedAt.ToLocalTime():dd.MM.yyyy HH:mm} · {(subscription.HideServers ? "серверы скрыты" : "серверы видны")}", 10, Nx.Muted));
                Grid.SetColumn(titleStack, 1); header.Children.Add(titleStack);

                var topActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
                topActions.Children.Add(ActionButton(subscription.Enabled ? "Вкл." : "Выкл.", async () =>
                {
                    subscription.Enabled = !subscription.Enabled;
                    await SaveSnapshotAsync();
                    await SyncSubscriptionTaskScheduleAsync();
                    RenderCurrentPage();
                }, subscription.Enabled, compact: true));
                topActions.Children.Add(ActionButton(subscription.Pinned ? "★" : "☆", async () =>
                {
                    subscription.Pinned = !subscription.Pinned;
                    await SaveSnapshotAsync();
                    RenderCurrentPage();
                }, false, compact: true));
                topActions.Children.Add(ActionButton("⋯", () => OpenSubscriptionActionsAsync(subscription), false, compact: true));
                Grid.SetColumn(topActions, 2); header.Children.Add(topActions);
                content.Children.Add(header);

                if (!string.IsNullOrWhiteSpace(subscription.Description))
                    content.Children.Add(Nx.Label(subscription.Description, 10, Nx.Muted, maxLines: 3, ellipsis: true, wrap: true));
                var usage = NxHome.UsageDetails(subscription.Usage, subscription.WebPageUrl, compact: true);
                if (usage is not null) content.Children.Add(usage);

                var subControls = new WrapPanel { Orientation = Orientation.Horizontal };
                subControls.Children.Add(ActionButton("Изменить", () => EditSubscriptionAsync(subscription), false, compact: true));
                subControls.Children.Add(ActionButton("Проверить серверы", () => ProbeSubscriptionAsync(subscription), false, compact: true));
                subControls.Children.Add(ActionButton("Обновить", () => RefreshSubscriptionAsync(subscription), false, compact: true));
                subControls.Children.Add(ActionButton(subscription.HideServers ? "Показать серверы" : "Скрыть серверы", async () =>
                {
                    subscription.HideServers = !subscription.HideServers;
                    await SaveSnapshotAsync();
                    RenderCurrentPage();
                }, false, compact: true));
                if (!string.IsNullOrWhiteSpace(subscription.SupportUrl))
                    subControls.Children.Add(ActionButton("Поддержка ↗", () => OpenExternal(subscription.SupportUrl), false, compact: true));
                subControls.Children.Add(ActionButton("Удалить подписку", () => DeleteSubscriptionAsync(subscription), false, compact: true));
                content.Children.Add(subControls);

                if (subscription.HideServers)
                {
                    content.Children.Add(Nx.Label("Серверы скрыты. Нажмите «Показать серверы», чтобы вернуть их в список.", 11, Nx.Amber, wrap: true));
                }
                else if (!subscription.Enabled)
                {
                    content.Children.Add(Nx.Label("Подписка отключена; её серверы не участвуют в выборе и подключении.", 11, Nx.Muted, wrap: true));
                }
                else if (collapsed)
                {
                    content.Children.Add(Nx.Label($"Список свёрнут · {ownedAll.Count} серверов", 11, Nx.Muted));
                }
                else if (ownedVisible.Count == 0)
                {
                    content.Children.Add(Nx.Label("В этой подписке нет серверов, соответствующих текущему поиску и фильтрам.", 11, Nx.Muted, wrap: true));
                }
                else
                {
                    var childNodes = new StackPanel { Spacing = 7, Margin = new Thickness(18, 2, 0, 0) };
                    foreach (var node in ownedVisible) childNodes.Children.Add(BuildServerNodeCard(node));
                    content.Children.Add(childNodes);
                }
                list.Children.Add(Nx.Card(content, borderColor: subscription.Pinned ? Nx.Violet : Nx.Line, padding: 14));
            }
        }

        var subscriptionNodeIds = _snapshot.Subscriptions.SelectMany(sub => sub.NodeIds).ToHashSet(StringComparer.Ordinal);
        var standaloneNodes = nodes.Where(n =>
            (n.SubscriptionId is null && !subscriptionNodeIds.Contains(n.Id)) ||
            (n.SubscriptionId is not null && !subscriptionsById.ContainsKey(n.SubscriptionId) && !subscriptionNodeIds.Contains(n.Id)))
            .ToList();
        if (standaloneNodes.Count > 0)
        {
            if (_snapshot.Subscriptions.Count > 0) list.Children.Add(SectionTitle("ОТДЕЛЬНЫЕ СЕРВЕРЫ"));
            foreach (var node in standaloneNodes) list.Children.Add(BuildServerNodeCard(node));
        }

        if (_snapshot.Nodes.Count == 0 && _snapshot.Subscriptions.Count == 0)
        {
            var empty = new StackPanel { Spacing = 6 };
            empty.Children.Add(Nx.Label("Список серверов пуст", 17, Nx.Text, FontWeight.SemiBold));
            empty.Children.Add(Nx.Label("Добавьте конфигурацию из буфера обмена, файла, QR-изображения или HTTPS-подписки.", 12, Nx.Muted, wrap: true));
            list.Children.Add(Nx.Card(empty));
        }
        else
        {
            var eligibleCount = _snapshot.Nodes.Count(n =>
            {
                SubscriptionProfile? owner = null;
                if (n.SubscriptionId is { } id) subscriptionsById.TryGetValue(id, out owner);
                owner ??= _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(n.Id));
                return owner is null || (owner.Enabled && !owner.HideServers);
            });
            if (eligibleCount > 0 && nodes.Count == 0)
            {
                var emptyMessage = _snapshot.Settings.FilterProfilesByNetwork && searchedCount > 0 && (currentNetworkType is "wifi" or "mobile")
                    ? currentNetworkType == "wifi"
                        ? "Нет конфигураций для текущей сети (Wi-Fi). Отключите фильтр сети или добавьте профиль с тегом WIFI."
                        : "Нет конфигураций для мобильной сети. Отключите фильтр сети или добавьте профиль с тегом LTE или MOBILE."
                    : "Нет серверов, соответствующих поиску и фильтрам. Измените запрос или сбросьте фильтр.";
                list.Children.Add(Nx.Card(Nx.Label(emptyMessage, 12, Nx.Muted, wrap: true)));
            }
        }
        StartupLog.Write($"SERVERLIST[4] построено; visibleNodes={nodes.Count}; subscriptions={_snapshot.Subscriptions.Count}; elements={list.Children.Count}.");
    }

    private static string DetectCurrentPhysicalNetworkType()
    {
        try
        {
            var active = NetworkInterface.GetAllNetworkInterfaces()
                .Where(x => x.OperationalStatus == OperationalStatus.Up &&
                    x.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
                .ToList();
            if (active.Any(x => x.NetworkInterfaceType is NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2)) return "mobile";
            if (active.Any(x => x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)) return "wifi";
            if (active.Any(x => x.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet)) return "ethernet";
        }
        catch (Exception ex) { StartupLog.Write("Не удалось определить тип физической сети Windows", ex); }
        return "other";
    }

    private static bool MatchesCurrentNetworkProfile(string profileName, string currentNetworkType)
    {
        if (currentNetworkType is not ("wifi" or "mobile")) return true; // Ethernet/other have no matching Android network tag.
        var tags = System.Text.RegularExpressions.Regex.Matches(
                profileName ?? string.Empty,
                @"(?i)(?:^|[^A-Z0-9])(LTE|MOBILE|WIFI)(?:$|[^A-Z0-9])")
            .Cast<System.Text.RegularExpressions.Match>()
            .Select(match => match.Groups[1].Value.ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);
        if (tags.Count == 0) return true;
        return currentNetworkType == "wifi" ? tags.Contains("WIFI") : tags.Contains("LTE") || tags.Contains("MOBILE");
    }

    private Control BuildServerNodeCard(NodeProfile node)
    {
        var selected = node.Id == _snapshot.SelectedNodeId;
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
        var protocolBadge = Nx.ProtocolBadge(node.Protocol);
        protocolBadge.VerticalAlignment = VerticalAlignment.Center;
        grid.Children.Add(protocolBadge);

        var text = new StackPanel { Spacing = 4, Margin = new Thickness(12, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
        var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        title.Children.Add(Nx.Label(node.Name, 14, Nx.Text, FontWeight.SemiBold, maxLines: 1, ellipsis: true));
        if (node.Favorite) title.Children.Add(Nx.Pill("★", Nx.Amber));
        if (node.LastLatencyMs is > 0) title.Children.Add(PingIndicator(node.LastLatencyMs.Value, _snapshot.Settings.PingDisplayMode));
        text.Children.Add(title);
        text.Children.Add(Nx.Label($"{node.EndpointLabel}  ·  {node.Protocol}", 11, Nx.Muted, maxLines: 1, ellipsis: true));
        if (_probeRunning && _probeNodeId == node.Id)
            text.Children.Add(Nx.Label("Проверяем узел…", 10, Nx.Amber));
        else
        {
            var probeSummary = _probeSummaries.GetValueOrDefault(node.Id) ?? node.LastProbeStatus;
            if (!string.IsNullOrWhiteSpace(probeSummary))
                text.Children.Add(Nx.Label(probeSummary, 10, IsProbeFailure(probeSummary) ? Nx.Red : Nx.Muted, maxLines: 2, ellipsis: true));
        }
        if (selected) text.Children.Add(Nx.Pill("ВЫБРАН", Nx.Cyan));
        Grid.SetColumn(text, 1); grid.Children.Add(text);

        var controls = new StackPanel { Spacing = 5, Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        controls.Children.Add(ActionButton(selected ? "Выбран" : "Выбрать", () => SelectNode(node), selected, compact: true));
        controls.Children.Add(ActionButton("Пинг", () => ProbeNodeFromListAsync(node), false, compact: true));
        controls.Children.Add(ActionButton(node.Favorite ? "★" : "☆", () => ToggleFavorite(node), false, compact: true));
        controls.Children.Add(ActionButton("⋯", () => ShowNodeActionsAsync(node), false, compact: true));
        Grid.SetColumn(controls, 2); grid.Children.Add(controls);

        return Nx.Card(grid, onClick: () => SelectNode(node), borderColor: selected ? Nx.Violet : Nx.Line, padding: 12);
    }

    private static void AddActionCell(Grid grid, Control control, int column, int row)
    {
        Grid.SetColumn(control, column);
        Grid.SetRow(control, row);
        grid.Children.Add(control);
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
        StartupLog.Write("STORE[0] построение магазина.");
        _pageHost.Children.Add(Heading("Магазин подписок", "Бесплатные источники и платные предложения"));

        var tabs = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        tabs.Children.Add(ActionButton($"Бесплатные · {StoreCatalog.FreeProfiles.Count}", async () =>
        {
            _storePaidSection = false;
            _snapshot.Settings.StorePaidSection = false;
            await SaveSnapshotAsync();
            RenderCurrentPage();
        }, !_storePaidSection));
        tabs.Children.Add(ActionButton($"Платные · {StoreCatalog.PaidOffers.Count}", async () =>
        {
            _storePaidSection = true;
            _snapshot.Settings.StorePaidSection = true;
            await SaveSnapshotAsync();
            RenderCurrentPage();
        }, _storePaidSection));
        _pageHost.Children.Add(tabs);

        var warning = new StackPanel { Spacing = 8 };
        warning.Children.Add(Nx.Label("Важное предупреждение", 14, Nx.Amber, FontWeight.SemiBold));
        warning.Children.Add(Nx.Label(
            "Бесплатные подписки публикуются сторонними авторами. Tornex не владеет этими серверами, не контролирует их операторов и не гарантирует доступность, конфиденциальность или безопасность. Добавляйте только те источники, которым доверяете. Не передавайте через неизвестные узлы пароли, платёжные данные и другую чувствительную информацию; используйте HTTPS и сквозное шифрование. Ответственность за выбор и использование сторонней подписки несёт пользователь.",
            11, Nx.Muted, wrap: true));
        warning.Children.Add(Nx.Label(
            "Перед добавлением Tornex проверяет HTTPS-ссылку и наличие распознаваемых конфигураций. Если URL недоступен, сервер вернул ошибку, файл пустой или формат не поддерживается, подписка не будет добавлена.",
            11, Nx.Muted, wrap: true));
        _pageHost.Children.Add(Nx.Card(warning, padding: 14, borderColor: Nx.A(Nx.Amber, 0.45), container: Nx.A(Nx.Amber, 0.07)));

        if (!_storePaidSection)
        {
            _pageHost.Children.Add(SectionTitle("БЕСПЛАТНЫЕ ПОДПИСКИ"));

            foreach (var profile in StoreCatalog.FreeProfiles)
            {
                var group = new StackPanel { Spacing = 10 };
                var ownerHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
                var owner = Nx.Label(profile.Owner, 17, Nx.Text, FontWeight.Bold);
                owner.VerticalAlignment = VerticalAlignment.Center;
                ownerHeader.Children.Add(owner);
                var count = Nx.Pill("1 репозиторий", Nx.Violet);
                count.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(count, 1);
                ownerHeader.Children.Add(count);
                group.Children.Add(ownerHeader);

                var repository = new StackPanel { Spacing = 8 };
                var repoHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
                var repoInfo = new StackPanel { Spacing = 3 };
                repoInfo.Children.Add(Nx.Label(profile.Repository.Split('/').Last(), 14, Nx.Text, FontWeight.SemiBold));
                repoInfo.Children.Add(Nx.Label(profile.Repository, 10, Nx.Muted, wrap: true));
                Grid.SetColumn(repoInfo, 0);
                repoHeader.Children.Add(repoInfo);
                var sourceCount = Nx.Pill(profile.Feeds.Count.ToString(), Nx.Green);
                Grid.SetColumn(sourceCount, 1);
                repoHeader.Children.Add(sourceCount);
                repository.Children.Add(repoHeader);
                repository.Children.Add(Nx.Label(profile.Description, 11, Nx.Muted, wrap: true));

                var links = new WrapPanel { Orientation = Orientation.Horizontal };
                links.Children.Add(ActionButton("Профиль GitHub ↗", () => OpenExternal(profile.ProfileUrl), false, compact: true));
                links.Children.Add(ActionButton("Репозиторий ↗", () => OpenExternal(profile.RepositoryUrl), false, compact: true));
                if (!string.IsNullOrWhiteSpace(profile.RelatedProjectUrl))
                    links.Children.Add(ActionButton("Связанный проект ↗", () => OpenExternal(profile.RelatedProjectUrl), false, compact: true));
                repository.Children.Add(links);

                var expanded = _expandedStoreProfiles.Contains(profile.Repository) || (profile.Feeds.Count <= 4 && !_collapsedStoreProfiles.Contains(profile.Repository));
                var visibleFeeds = expanded ? profile.Feeds : profile.Feeds.Take(3).ToList();
                foreach (var feed in visibleFeeds)
                {
                    var feedRow = new Grid
                    {
                        ColumnDefinitions = new ColumnDefinitions("*,Auto"),
                        ColumnSpacing = 10,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    var feedInfo = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
                    feedInfo.Children.Add(Nx.Label(feed.Title, 12, Nx.Text, FontWeight.SemiBold, wrap: true));
                    if (!string.IsNullOrWhiteSpace(feed.Note))
                        feedInfo.Children.Add(Nx.Label(feed.Note, 10, feed.UnavailableReason is null ? Nx.Muted : Nx.Amber, wrap: true));
                    if (feed.UnavailableReason is not null)
                        feedInfo.Children.Add(Nx.Label(feed.UnavailableReason, 10, Nx.Amber, wrap: true));
                    Grid.SetColumn(feedInfo, 0);
                    feedRow.Children.Add(feedInfo);

                    Control action;
                    if (!string.IsNullOrWhiteSpace(feed.UnavailableReason))
                    {
                        var blocked = new StackPanel { Spacing = 4, HorizontalAlignment = HorizontalAlignment.Center };
                        blocked.Children.Add(Nx.Pill("НЕ ИМПОРТИРУЕТСЯ", Nx.Amber));
                        blocked.Children.Add(ActionButton("Открыть Raw ↗", () => OpenExternal(feed.Url), false, compact: true));
                        action = blocked;
                    }
                    else
                    {
                        action = ActionButton("Добавить", () => AddSubscriptionAsync($"{profile.Owner} · {feed.Title}", feed.Url), true, compact: true);
                    }
                    Grid.SetColumn(action, 1);
                    feedRow.Children.Add(action);
                    repository.Children.Add(new Border
                    {
                        BorderBrush = Nx.B(Nx.Line),
                        BorderThickness = new Thickness(0, 0, 0, 1),
                        Padding = new Thickness(0, 8, 0, 8),
                        Child = feedRow
                    });
                }

                if (profile.Feeds.Count > 3)
                {
                    repository.Children.Add(ActionButton(
                        expanded ? "Свернуть список" : $"Показать все подписки ({profile.Feeds.Count})",
                        async () =>
                        {
                            if (expanded)
                            {
                                _expandedStoreProfiles.Remove(profile.Repository);
                                _collapsedStoreProfiles.Add(profile.Repository);
                            }
                            else
                            {
                                _collapsedStoreProfiles.Remove(profile.Repository);
                                _expandedStoreProfiles.Add(profile.Repository);
                            }
                            _snapshot.Settings.ExpandedStoreProfiles = _expandedStoreProfiles.OrderBy(x => x, StringComparer.Ordinal).ToList();
                            _snapshot.Settings.CollapsedStoreProfiles = _collapsedStoreProfiles.OrderBy(x => x, StringComparer.Ordinal).ToList();
                            await SaveSnapshotAsync();
                            RenderCurrentPage();
                        }, false));
                }

                group.Children.Add(Nx.Card(repository, padding: 13));
                _pageHost.Children.Add(Nx.Card(group, padding: 13));
            }
        }
        else
        {
            _pageHost.Children.Add(SectionTitle("ПЛАТНЫЕ ПОДПИСКИ"));
            foreach (var offer in StoreCatalog.PaidOffers)
            {
                var details = new StackPanel { Spacing = 5, VerticalAlignment = VerticalAlignment.Center };
                details.Children.Add(Nx.Label(offer.Title, 15, Nx.Text, FontWeight.SemiBold));
                details.Children.Add(Nx.Label(offer.Note, 11, Nx.Muted, wrap: true));
                var cardContent = new StackPanel { Spacing = 10 };
                cardContent.Children.Add(details);
                cardContent.Children.Add(ActionButton("Открыть в Telegram", () => OpenExternal(offer.Url), true));
                _pageHost.Children.Add(Nx.Card(cardContent, padding: 16));
            }
            _pageHost.Children.Add(Nx.Label(
                "Покупка и условия платной услуги оформляются у стороннего поставщика. Tornex не принимает оплату и не выступает продавцом.",
                10, Nx.Muted, wrap: true));
        }
        StartupLog.Write($"STORE[1] магазин построен; section={(_storePaidSection ? "paid" : "free")}; owners={StoreCatalog.FreeProfiles.Count}; feeds={StoreCatalog.FreeProfiles.Sum(x => x.Feeds.Count)}; paid={StoreCatalog.PaidOffers.Count}.");
    }

    private void BuildRoutesPage()
    {
        _pageHost.Children.Add(Heading("Маршруты", "Приложения, домены, IP-адреса и DNS"));
        var note = new TextBlock
        {
            Text = "Настройте, какой трафик идёт через VPN, напрямую или блокируется. В Windows Android-пакеты заменены именами процессов (.exe); правила применяются к системному TUN через sing-box.",
            FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Left
        };
        _pageHost.Children.Add(Card(note));
        var killSwitchNotice = new StackPanel { Spacing = 6 };
        killSwitchNotice.Children.Add(Nx.Label("Kill Switch Windows", 13, Nx.Amber, FontWeight.SemiBold));
        killSwitchNotice.Children.Add(Nx.Label("В Android блокировку трафика при остановке VPN обеспечивает системная функция «Постоянная VPN / Блокировать соединения без VPN». В этой сборке Windows аналог через WFP/Windows Firewall пока не реализован. Не считайте VPN-защиту активной при выключенном туннеле.", 11, Nx.Muted, wrap: true));
        _pageHost.Children.Add(Nx.Card(killSwitchNotice, borderColor: Nx.A(Nx.Amber, 0.45), container: Nx.A(Nx.Amber, 0.07)));

        _pageHost.Children.Add(Card(SettingsChoice("Область применения VPN", ["all", "include", "exclude"], _snapshot.Settings.RoutingMode, async value =>
        {
            _snapshot.Settings.RoutingMode = value;
            await SaveSettingsAndNotify("Маршрутизация");
            RenderCurrentPage();
        })));

        var platformOptions = new StackPanel { Spacing = 9 };
        platformOptions.Children.Add(Nx.Label("Сетевое поведение", 13, Nx.Text, FontWeight.SemiBold));
        var bypassLan = new CheckBox
        {
            Content = "Обход LAN · частные IPv4/IPv6-сети направлять напрямую",
            IsChecked = _snapshot.Settings.BypassLan,
            Foreground = Brush(Ink),
            VerticalAlignment = VerticalAlignment.Center
        };
        bypassLan.Click += async (_, _) =>
        {
            _snapshot.Settings.BypassLan = bypassLan.IsChecked == true;
            await SaveSettingsAndNotify("Маршрутизация");
        };
        platformOptions.Children.Add(bypassLan);
        var autoReconnect = new CheckBox
        {
            Content = "Автопереподключение после неожиданной остановки ядра",
            IsChecked = _snapshot.Settings.AutoReconnect,
            Foreground = Brush(Ink),
            VerticalAlignment = VerticalAlignment.Center
        };
        autoReconnect.Click += async (_, _) =>
        {
            _snapshot.Settings.AutoReconnect = autoReconnect.IsChecked == true;
            await SaveSettingsAndNotify("Маршрутизация");
        };
        platformOptions.Children.Add(autoReconnect);
        platformOptions.Children.Add(Nx.Label("Обход LAN сохраняет доступ к локальным устройствам и частным подсетям, не отправляя их в VPN.", 10, Nx.Muted, wrap: true));
        _pageHost.Children.Add(Card(platformOptions));

        _pageHost.Children.Add(Card(SettingsChoice("Зашифрованный DNS · DoH-провайдер", ["cloudflare", "google", "quad9"], _snapshot.Settings.DnsMode, async value =>
        {
            _snapshot.Settings.DnsMode = value;
            (_snapshot.Settings.RemoteDnsAddress, _snapshot.Settings.RemoteDnsServerName) = value switch
            {
                "google" => ("8.8.8.8", "dns.google"),
                "quad9" => ("9.9.9.9", "dns.quad9.net"),
                _ => ("1.1.1.1", "cloudflare-dns.com")
            };
            await SaveSettingsAndNotify("DNS");
        })));
        _pageHost.Children.Add(Nx.Label("DNS-провайдер выбирается так же, как в Android: Cloudflare, Google или Quad9. DNS применяется при следующем запуске или переподключении туннеля.", 10, Nx.Muted, wrap: true));

        var selectedProcesses = RuleEditor("Только выбранные процессы (.exe)", _snapshot.Settings.SelectedPackages);
        selectedProcesses.Input.MinHeight = 104;
        selectedProcesses.Input.AcceptsReturn = true;
        var selectApps = ActionButton("Выбрать приложения Windows…", async () =>
        {
            var existing = ParseLines(selectedProcesses.Input.Text)
                .Select(Path.GetFileName)
                .Where(x => !string.IsNullOrWhiteSpace(x))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var chosen = await ShowWindowsProcessPickerAsync(existing);
            if (chosen is null) return;
            selectedProcesses.Input.Text = string.Join(Environment.NewLine, chosen.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        }, true);
        var clearApps = ActionButton("Очистить", () => selectedProcesses.Input.Text = "", false, compact: true);
        if (_snapshot.Settings.RoutingMode is "include" or "exclude")
        {
            var appActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            appActions.Children.Add(selectApps);
            appActions.Children.Add(clearApps);
            var appSelection = new StackPanel { Spacing = 8, Children =
            {
                Nx.Label($"Выбрано процессов: {ParseLines(selectedProcesses.Input.Text).Count}", 12, Nx.Cyan, FontWeight.SemiBold),
                appActions,
                selectedProcesses.Card,
                Nx.Label("Каталог объединяет видимые запущенные приложения и ярлыки меню «Пуск». В правила передаётся имя .exe; приложения Microsoft Store без отдельного исполняемого файла могут не отображаться.", 10, Nx.Muted, wrap: true)
            } };
            _pageHost.Children.Add(Card(appSelection));
            if (_snapshot.Settings.RoutingMode == "include" && ParseLines(selectedProcesses.Input.Text).Count == 0)
                _pageHost.Children.Add(Nx.Card(Nx.Label("Выберите хотя бы один .exe, иначе режим «Только выбранные» не направит трафик через VPN.", 11, Nx.Amber, wrap: true), borderColor: Nx.A(Nx.Amber, 0.4)));
        }

        var directDomains = RuleEditor("Напрямую · домены (до 200)", string.Join(Environment.NewLine, _snapshot.Settings.DirectDomains));
        var proxyDomains = RuleEditor("Через VPN · домены (до 200)", string.Join(Environment.NewLine, _snapshot.Settings.ProxyDomains));
        var blockedDomains = RuleEditor("Блокировать · домены (до 200)", string.Join(Environment.NewLine, _snapshot.Settings.BlockedDomains));
        var directIp = RuleEditor("Напрямую · IP / CIDR", _snapshot.Settings.DirectIpCidrs);
        var blockedIp = RuleEditor("Блокировать · IP / CIDR", _snapshot.Settings.BlockedIpCidrs);
        var directProcess = RuleEditor("Напрямую · процессы (.exe)", _snapshot.Settings.DirectProcessNames);
        var proxyProcess = RuleEditor("Через VPN · процессы (.exe)", _snapshot.Settings.ProxyProcessNames);
        var blockedProcess = RuleEditor("Блокировать · процессы (.exe)", _snapshot.Settings.BlockedProcessNames);
        _pageHost.Children.Add(Nx.Label("Доменные правила применяются также к поддоменам. Максимум 200 доменов на категорию. Для распознавания доменов в HTTPS/QUIC может потребоваться Sniffing в настройках трафика.", 10, Nx.Muted, wrap: true));
        if (!_snapshot.Settings.SniffingEnabled && (_snapshot.Settings.DirectDomains.Count + _snapshot.Settings.ProxyDomains.Count + _snapshot.Settings.BlockedDomains.Count > 0))
            _pageHost.Children.Add(Nx.Card(Nx.Label("Внимание: Sniffing отключён. Часть доменных правил может не совпадать с соединениями.", 11, Nx.Amber, wrap: true), borderColor: Nx.A(Nx.Amber, 0.4)));
        foreach (var editor in new[] { directDomains, proxyDomains, blockedDomains, directIp, blockedIp, directProcess, proxyProcess, blockedProcess })
            _pageHost.Children.Add(editor.Card);

        _pageHost.Children.Add(ActionButton("Сохранить правила маршрутизации", async () =>
        {
            try
            {
                var direct = RoutingPolicyCompiler.ParseDomainLines(directDomains.Input.Text ?? "");
                var proxy = RoutingPolicyCompiler.ParseDomainLines(proxyDomains.Input.Text ?? "");
                var blocked = RoutingPolicyCompiler.ParseDomainLines(blockedDomains.Input.Text ?? "");
                var overlap = direct.Intersect(proxy, StringComparer.OrdinalIgnoreCase).ToList();
                if (overlap.Count > 0)
                    throw new FormatException($"Домен {overlap[0]} одновременно указан для обхода и VPN. Удалите его из одного списка.");
                _snapshot.Settings.SelectedPackages = RoutingPolicyCompiler.NormalizeProcessNames(ParseLines(selectedProcesses.Input.Text));
                _snapshot.Settings.DirectDomains = direct;
                _snapshot.Settings.ProxyDomains = proxy;
                _snapshot.Settings.BlockedDomains = blocked;
                _snapshot.Settings.DirectIpCidrs = ParseLines(directIp.Input.Text);
                _snapshot.Settings.BlockedIpCidrs = ParseLines(blockedIp.Input.Text);
                _snapshot.Settings.DirectProcessNames = RoutingPolicyCompiler.NormalizeProcessNames(ParseLines(directProcess.Input.Text));
                _snapshot.Settings.ProxyProcessNames = RoutingPolicyCompiler.NormalizeProcessNames(ParseLines(proxyProcess.Input.Text));
                _snapshot.Settings.BlockedProcessNames = RoutingPolicyCompiler.NormalizeProcessNames(ParseLines(blockedProcess.Input.Text));
                await SaveSettingsAndNotify("Маршрутизация", "Правила сохранены.");
                await ShowMessageAsync("Маршруты", "Правила сохранены.");
            }
            catch (Exception ex) { await ShowMessageAsync("Некорректные правила", ex.Message); }
        }, true));
    }

    private async Task<HashSet<string>?> ShowWindowsProcessPickerAsync(IReadOnlySet<string> alreadySelected)
    {
        IReadOnlyList<WindowsProcessEntry> entries;
        try
        {
            entries = await Task.Run(WindowsProcessCatalog.Enumerate);
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось получить каталог приложений Windows", ex);
            await ShowMessageAsync("Выбор приложений", "Не удалось получить список процессов и ярлыков меню «Пуск»: " + ex.Message);
            return null;
        }

        var selected = alreadySelected.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var dialog = new Window
        {
            Title = "Приложения Windows",
            Width = 720,
            Height = 760,
            MinWidth = 540,
            MinHeight = 520,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Brush(Bg),
            CanResize = true
        };
        var root = new StackPanel { Margin = new Thickness(18), Spacing = 10 };
        root.Children.Add(Nx.Label("Выбор приложений", 20, Nx.Text, FontWeight.Bold));
        var selectedCount = Nx.Label($"Выбрано: {selected.Count}", 12, Nx.Cyan, FontWeight.SemiBold);
        root.Children.Add(selectedCount);

        var search = new TextBox
        {
            PlaceholderText = "Поиск по названию или имени .exe…",
            MinHeight = 40,
            Padding = new Thickness(12, 8),
            Background = Brush(SurfaceHigh),
            Foreground = Brush(Ink),
            BorderBrush = Brush(Line),
            BorderThickness = new Thickness(1)
        };
        root.Children.Add(search);

        var category = new ComboBox
        {
            ItemsSource = new[] { "Все приложения", "Запущенные", "Меню Пуск", "Установленные" },
            SelectedIndex = 0,
            MinHeight = 38,
            Background = Brush(SurfaceHigh),
            Foreground = Brush(Ink)
        };
        root.Children.Add(category);

        var list = new StackPanel { Spacing = 6 };
        var scroll = new ScrollViewer
        {
            Content = list,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            MinHeight = 260,
            MaxHeight = 500
        };
        root.Children.Add(scroll);
        root.Children.Add(Nx.Label("Каталог объединяет запущенные приложения, ярлыки меню «Пуск» и зарегистрированные Win32-программы. Правило sing-box использует имя .exe. UWP-приложения Microsoft Store без отдельного доступного .exe не поддерживаются этим типом правила.", 10, Nx.Muted, wrap: true));

        void RenderEntries()
        {
            list.Children.Clear();
            var query = search.Text?.Trim() ?? "";
            var selectedCategory = category.SelectedIndex;
            var filtered = entries.Where(entry =>
                (selectedCategory == 0 || (selectedCategory == 1 && entry.Group == "Запущенные") || (selectedCategory == 2 && entry.Group == "Меню Пуск") || (selectedCategory == 3 && entry.Group == "Установленные")) &&
                (query.Length == 0 || entry.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) || entry.ExecutableName.Contains(query, StringComparison.OrdinalIgnoreCase)))
                .Take(500)
                .ToList();

            if (filtered.Count == 0)
            {
                list.Children.Add(Nx.Label(entries.Count == 0
                    ? "Не найдено доступных Win32-приложений. Запустите нужное приложение или проверьте ярлыки меню «Пуск»."
                    : "По этому запросу ничего не найдено.", 12, Nx.Muted, wrap: true));
                return;
            }

            foreach (var entry in filtered)
            {
                var checkbox = new CheckBox
                {
                    Content = $"{entry.DisplayName}\n{entry.ExecutableName} · {entry.Group}",
                    IsChecked = selected.Contains(entry.ExecutableName),
                    Foreground = Brush(Ink),
                    VerticalAlignment = VerticalAlignment.Center,
                    Padding = new Thickness(8, 6)
                };
                checkbox.Click += (_, _) =>
                {
                    if (checkbox.IsChecked == true) selected.Add(entry.ExecutableName);
                    else selected.Remove(entry.ExecutableName);
                    selectedCount.Text = $"Выбрано: {selected.Count}";
                };
                list.Children.Add(Nx.Card(checkbox, padding: 4));
            }
            if (entries.Count > filtered.Count)
                list.Children.Add(Nx.Label($"Показано {filtered.Count} из {entries.Count}. Уточните поиск, чтобы найти остальные приложения.", 10, Nx.Muted));
        }

        search.TextChanged += (_, _) => RenderEntries();
        category.SelectionChanged += (_, _) => RenderEntries();
        RenderEntries();

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        buttons.Children.Add(ActionButton("Отмена", () => dialog.Close(false), false));
        buttons.Children.Add(ActionButton("Применить", () => dialog.Close(true), true));
        root.Children.Add(buttons);
        dialog.Content = new ScrollViewer { Content = root, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var accepted = await dialog.ShowDialog<bool>(this);
        return accepted ? selected : null;
    }

    private void BuildSettingsPage()
    {
        var settings = _snapshot.Settings;
        if (_settingsSection == "overview")
        {
            _pageHost.Children.Add(Heading("Настройки", "Все параметры клиента в единой структуре, как в Android-версии"));
            _pageHost.Children.Add(SettingsLink("Трафик и движок", "DNS, TUN, локальный прокси, multiplex и фрагментация", Nx.Icons.Router, "traffic"));
            _pageHost.Children.Add(SettingsLink("Проверка задержки", "Метод и таймаут проверки серверов", Nx.Icons.Speed, "ping"));
            _pageHost.Children.Add(SettingsLink("Статистика", "Состояние сессии, профили и объём данных", Nx.Icons.Speed, "statistics"));
            _pageHost.Children.Add(SettingsLink("Настройки приложения", "Тема, интерфейс, поведение при запуске и подключении", Nx.Icons.Settings, "app"));
            _pageHost.Children.Add(SettingsLink("URL-схемы и импорт", "Импорт конфигураций, файлов и ссылок в Windows", Nx.Icons.Public, "url"));
            _pageHost.Children.Add(SettingsLink("Правила трафика", "Пресеты, QUIC и обработка UDP", Nx.Icons.Tune, "traffic-rules"));
            _pageHost.Children.Add(SettingsLink("Пользовательские правила", "Домены, IP/CIDR, порты и процессы Windows", Nx.Icons.FolderOpen, "route-rules"));
            _pageHost.Children.Add(SettingsLink("Rule-set и георесурсы", "Удалённые списки правил sing-box", Nx.Icons.Public, "geo"));
            _pageHost.Children.Add(SettingsLink("Журналы", "Уровень логирования, срок хранения и журнал ядра", Nx.Icons.FolderOpen, "logs"));
            _pageHost.Children.Add(SettingsLink("Резервная копия", "Зашифрованный экспорт и восстановление .nxb", Nx.Icons.Lock, "backup"));
            _pageHost.Children.Add(SettingsLink("Разрешения Windows", "Права администратора и системный TUN-адаптер", Nx.Icons.Shield, "permissions"));
            _pageHost.Children.Add(SettingsLink("О программе", "Версия, движок и сведения о совместимости", Nx.Icons.Settings, "about"));
            return;
        }

        _pageHost.Children.Add(ActionButton("‹  Все настройки", () => { _settingsSection = "overview"; RenderCurrentPage(); }, false));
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
        return Nx.Card(grid, onClick: () => { _settingsSection = section; RenderCurrentPage(); }, padding: 14);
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
        "all" => "Все",
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "shadowsocks" => "Shadowsocks",
        "hysteria2" => "Hysteria2",
        "tuic" => "TUIC",
        "wireguard" => "WireGuard",
        "anytls" => "AnyTLS",
        "socks" => "SOCKS",
        "other" => "Другие",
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
        "scale" => "Шкала", "both" => "Число + шкала", "dots" => "Точки",
        "all" when context == "Фильтр по задержке" => "Все", "all" when context == "Протокол" => "Все протоколы", "fast" => "≤100 мс", "medium" => "101–200 мс", "slow" => ">200 мс", "untested" => "Без замера",
        "classic" => "Классический", "compact" => "Компактный",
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
    }

    private void BuildTrafficSettings(AppSettings settings)
    {
        var root = SettingsSection("Трафик и движок", "Параметры DNS, Windows TUN и дополнительных сетевых функций");
        var dns = new StackPanel { Spacing = 10 };
        dns.Children.Add(SectionTitle("DNS"));
        dns.Children.Add(SettingsChoice("DNS-провайдер", ["cloudflare", "google", "quad9"], settings.DnsMode, async v => { settings.DnsMode = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingsChoice("Протокол удалённого DNS", ["https", "tls", "quic", "h3", "udp"], settings.RemoteDnsProtocol, async v => { settings.RemoteDnsProtocol = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingsChoice("Стратегия DNS", ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"], settings.DnsStrategy, async v => { settings.DnsStrategy = v; await SaveSettingsAndNotify("DNS"); }));
        dns.Children.Add(SettingToggle("Локальный DNS", "Использовать системный DNS-резолвер Windows как финальный DNS-сервер sing-box.", settings.LocalDnsEnabled, async v => { settings.LocalDnsEnabled = v; await SaveSettingsAndNotify("DNS"); }));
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
            if (int.TryParse(mtu.Text, out var n)) settings.Mtu = Math.Clamp(n, 1280, 9000);
            settings.TunIpv4Cidr = v4.Text?.Trim() ?? settings.TunIpv4Cidr;
            settings.TunIpv6Cidr = v6.Text?.Trim() ?? settings.TunIpv6Cidr;
            settings.ExcludedRouteCidrs = ParseLines(excludedCidrs.Input.Text);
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
        var root = SettingsSection("Проверка задержки", "Метод измерения, тайм-аут и проверка активного туннеля");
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
        stack.Children.Add(Nx.Label("GET/HEAD отправляется через обычный сетевой маршрут Windows. При подключённом Tornex TUN-трафик клиента проходит через активный туннель.", 11, Nx.Muted, wrap: true));
        stack.Children.Add(ActionButton(_tunnelProbeRunning ? "Проверяем…" : "Проверить активный туннель", ProbeCurrentTunnelAsync, true));
        if (!string.IsNullOrWhiteSpace(_tunnelProbeResult))
            stack.Children.Add(Nx.Label(_tunnelProbeResult, 12, _tunnelProbeResult.StartsWith("Ошибка", StringComparison.OrdinalIgnoreCase) ? Nx.Red : Nx.Green, wrap: true));
        root.Children.Add(Card(stack));
        _pageHost.Children.Add(root);
    }

    private void BuildStatisticsSettings()
    {
        var root = SettingsSection("Историческая статистика", "Локальная история VPN-сеансов и трафика · хранение до 90 дней");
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
        var root = SettingsSection("Настройки приложения", "Поведение клиента и оформление интерфейса");
        var appearance = new StackPanel { Spacing = 10 };
        appearance.Children.Add(SectionTitle("ОФОРМЛЕНИЕ"));
        appearance.Children.Add(SettingsChoice("Тема", ["dark", "light", "system", "green", "dendi", "amoled"], settings.ThemeMode, async v =>
        {
            settings.ThemeMode = v; ApplyThemeFromSettings(); await SaveSettingsAndNotify("Тема"); RenderCurrentPage();
        }));
        appearance.Children.Add(SettingsChoice("Стиль кнопки подключения", ["classic", "compact"], settings.ConnectionStyle, async v => { settings.ConnectionStyle = v; await SaveSettingsAndNotify("Интерфейс"); RenderCurrentPage(); }));
        appearance.Children.Add(SettingToggle("Закреплять кнопку подключения", "Отображать кнопку подключения на главном экране в закреплённой области.", settings.PinConnectionButton, async v => { settings.PinConnectionButton = v; await SaveSettingsAndNotify("Интерфейс"); }));
        appearance.Children.Add(SettingToggle("Показывать монитор памяти", "Показывать доступный системный индикатор памяти на главном экране.", settings.ShowMemoryMonitor, async v => { settings.ShowMemoryMonitor = v; await SaveSettingsAndNotify("Интерфейс"); }));
        appearance.Children.Add(SettingToggle("Прокручивать длинные названия", "Включить прокрутку длинных названий профилей вместо обрезки.", settings.ScrollLongNames, async v => { settings.ScrollLongNames = v; await SaveSettingsAndNotify("Интерфейс"); }));
        root.Children.Add(Card(appearance));

        var behaviour = new StackPanel { Spacing = 10 };
        behaviour.Children.Add(SectionTitle("ПОВЕДЕНИЕ"));
        behaviour.Children.Add(SettingToggle("Автоматическое переподключение", "Перезапускать sing-box после неожиданного завершения ядра.", settings.AutoReconnect, async v => { settings.AutoReconnect = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Подключаться при запуске", "Автоматически запускать VPN после открытия клиента.", settings.AutoConnectOnLaunch, async v => { settings.AutoConnectOnLaunch = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Автоматически переподключать VPN после изменения параметров", "Перезапускать активный sing-box при изменении DNS, TUN, правил и сетевых параметров.", settings.RestartOnSettingsChange, async v => { settings.RestartOnSettingsChange = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Подтверждать удаление", "Запрашивать подтверждение перед удалением профиля или подписки.", settings.ConfirmDelete, async v => { settings.ConfirmDelete = v; await SaveSettingsAndNotify("Поведение"); }));
        behaviour.Children.Add(SettingToggle("Обновлять подписки при запуске", "Запрашивать обновления для включённых подписок после старта.", settings.AutoRefreshOnLaunch, async v => { settings.AutoRefreshOnLaunch = v; await SaveSettingsAndNotify("Подписки"); }));
        behaviour.Children.Add(SettingToggle("Автообновление по расписанию", "Обновлять включённые подписки, пока Tornex запущен. Приложение должно оставаться открытым.", settings.AutoRefreshSubscriptions, async v => { settings.AutoRefreshSubscriptions = v; _lastAutoRefreshCheckUtc = DateTimeOffset.MinValue; await SaveSettingsAndNotify("Подписки"); }));
        behaviour.Children.Add(SettingToggle("Показывать сообщение об успешном обновлении", "Отображать результат автообновления в строке состояния Tornex.", settings.NotifyOnSubscriptionUpdate, async v => { settings.NotifyOnSubscriptionUpdate = v; await SaveSettingsAndNotify("Подписки"); }));
        behaviour.Children.Add(SettingToggle("Отправлять HWID в Cookie", "Передавать случайный ID установки в Cookie HWID только при явном согласии.", settings.SendHwidInCookie, async v => { settings.SendHwidInCookie = v; await SaveSettingsAndNotify("Подписки"); }));
        behaviour.Children.Add(SettingToggle("Разрешать небезопасные TLS-сертификаты подписок", "Отключает проверку сертификатов при загрузке подписок. Используйте только для доверенного источника.", settings.AllowInsecureSubscriptionCertificates, async v => { settings.AllowInsecureSubscriptionCertificates = v; await SaveSettingsAndNotify("Подписки"); }));
        root.Children.Add(Card(behaviour));

        var sub = new StackPanel { Spacing = 10 };
        sub.Children.Add(SectionTitle("ОБНОВЛЕНИЕ ПОДПИСОК"));
        var interval = SettingsInput(Math.Clamp(settings.SubscriptionRefreshIntervalMinutes / 60, 1, 730).ToString(), "24");
        var timeout = SettingsInput(settings.SubscriptionTimeoutSeconds.ToString(), "15");
        var agent = SettingsInput(settings.SubscriptionUserAgent, "TornexVPN/1.1.1 Windows"); agent.MaxLength = 256;
        sub.Children.Add(Nx.Label("Общий интервал автообновления, часов (1–730)", 11, Nx.Muted)); sub.Children.Add(interval);
        sub.Children.Add(Nx.Label("Для отдельной подписки можно задать собственный интервал в её редакторе. Он имеет приоритет над общим.", 10, Nx.Muted, wrap: true));
        sub.Children.Add(Nx.Label("Таймаут запроса, секунд", 11, Nx.Muted)); sub.Children.Add(timeout);
        sub.Children.Add(Nx.Label("User-Agent", 11, Nx.Muted)); sub.Children.Add(agent);
        sub.Children.Add(ActionButton("Сохранить настройки подписок", async () =>
        {
            if (!int.TryParse(interval.Text, out var i) || i is < 1 or > 730)
            {
                await ShowMessageAsync("Некорректный интервал", "Введите целое число от 1 до 730 часов.");
                return;
            }
            settings.SubscriptionRefreshIntervalMinutes = i * 60;
            if (!int.TryParse(timeout.Text, out var t) || t is < 5 or > 60)
            {
                await ShowMessageAsync("Некорректный тайм-аут", "Введите целое число от 5 до 60 секунд.");
                return;
            }
            settings.SubscriptionTimeoutSeconds = t;
            settings.SubscriptionUserAgent = string.IsNullOrWhiteSpace(agent.Text) ? "TornexVPN/1.1.1 Windows" : agent.Text.Trim().Replace("\r", " ").Replace("\n", " ");
            await SaveSettingsAndNotify("Подписки");
        }, true));
        root.Children.Add(Card(sub));
        _pageHost.Children.Add(root);
    }

    private void BuildUrlSettings()
    {
        var root = SettingsSection("URL-схемы и импорт", "Импорт ссылок и файлов в настольной версии");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Windows-импорт", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Label("Клиент поддерживает импорт из буфера обмена и импорт файлов через системный диалог. URI-схемы Android (например, intent/deep link) здесь не регистрируются: для Windows требуется отдельная установка обработчика в реестре или через установщик.", 12, Nx.Muted, wrap: true),
            ActionButton("Импортировать из буфера обмена", ImportFromClipboardAsync, true),
            ActionButton("Импортировать файл", ImportFromFileAsync, false))));
        _pageHost.Children.Add(root);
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
        var root = SettingsSection("Пользовательские правила", "Раздельные списки доменов, IP/CIDR и исполняемых файлов Windows");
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

    private void BuildRemoteRuleSetSettings(AppSettings settings)
    {
        var root = SettingsSection("Rule-set и георесурсы", "Удалённые наборы правил для маршрутизатора sing-box");
        root.Children.Add(Card(Nx.Label("Наборы скачиваются ядром sing-box по URL. Используйте только доверенные источники; tag должен быть уникальным.", 12, Nx.Muted, wrap: true)));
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
        var root = SettingsSection("Журналы", "Диагностика работы VPN-ядра и приложения");
        var stack = new StackPanel { Spacing = 10 };
        stack.Children.Add(SettingsChoice("Уровень логирования sing-box", ["trace", "debug", "info", "warn", "error", "fatal", "panic"], settings.LogLevel, async v => { settings.LogLevel = v; await SaveSettingsAndNotify("Журналы"); }));
        stack.Children.Add(ActionButton("Открыть журнал sing-box", () =>
        {
            Directory.CreateDirectory(_store.DataDirectory);
            if (!File.Exists(_engine.LogPath)) File.WriteAllText(_engine.LogPath, "Tornex VPN · журнал пока пуст.");
            OpenExternal(_engine.LogPath);
        }, true));
        stack.Children.Add(Nx.Label("Файл: " + _engine.LogPath, 10, Nx.Muted, wrap: true));
        stack.Children.Add(Nx.Label("Каталог данных: " + _store.DataDirectory, 10, Nx.Muted, wrap: true));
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

    private void BuildPermissionSettings()
    {
        var root = SettingsSection("Разрешения Windows", "Доступ к TUN-адаптеру и системным маршрутам");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Запуск от имени администратора", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Pill("Требуется для TUN", Nx.Amber),
            Nx.Label("Приложение собрано с манифестом requireAdministrator: Windows должна показывать запрос UAC при запуске. Это необходимо для создания TUN-адаптера и изменения системных маршрутов.", 12, Nx.Muted, wrap: true),
            Nx.Label("Если окно UAC было отменено или политика организации запрещает повышение прав, VPN-туннель не сможет запуститься. Android-разрешения VPN/уведомлений здесь неприменимы.", 12, Nx.Muted, wrap: true))));
        _pageHost.Children.Add(root);
    }

    private void BuildAboutSettings()
    {
        var root = SettingsSection("О программе", "Tornex VPN для Windows");
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Tornex VPN", 20, Nx.Text, FontWeight.Bold),
            Nx.Label("Версия 1.1.1", 13, Nx.Muted),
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
        return (Card(stack), input);
    }

    private Control SettingToggle(string title, string description, bool initial, Func<bool, Task> changed) =>
        Nx.SwitchRow(title, description, initial, value => _ = changed(value));

    private void AddStat(Grid grid, int column, string title, string value)
    {
        var content = new StackPanel { Spacing = 5, Children =
        {
            new TextBlock { Text = title.ToUpperInvariant(), FontSize = 10, Foreground = Brush(Muted), FontWeight = FontWeight.SemiBold },
            new TextBlock { Text = value, FontSize = 25, Foreground = Brush(Ink), FontWeight = FontWeight.Bold }
        }};
        var card = Card(content, 16);
        card.Margin = new Thickness(column == 0 ? 0 : 6, 0, column == 2 ? 0 : 6, 0);
        Grid.SetColumn(card, column);
        grid.Children.Add(card);
    }

    private NodeProfile? SelectedNode() => _snapshot.Nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);

    private void SelectNode(NodeProfile node)
    {
        _snapshot.SelectedNodeId = node.Id;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
    }

    private void ToggleFavorite(NodeProfile node)
    {
        node.Favorite = !node.Favorite;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
    }

    private async Task OpenSubscriptionActionsAsync(SubscriptionProfile subscription)
    {
        var action = await ChooseAsync($"Подписка: {subscription.Name}",
        [
            "Обновить подписку", "Проверить серверы", "Редактировать",
            subscription.Enabled ? "Отключить подписку" : "Включить подписку",
            subscription.Pinned ? "Открепить" : "Закрепить",
            subscription.HideServers ? "Показать серверы" : "Скрыть серверы",
            subscription.ShowOnHome ? "Скрыть с главной" : "Показывать на главной",
            subscription.KeepExpanded ? "Разрешить сворачивание" : "Не сворачивать",
            "Удалить подписку", "Отмена"
        ]);
        switch (action)
        {
            case 0: await RefreshSubscriptionAsync(subscription); break;
            case 1: await ProbeSubscriptionAsync(subscription); break;
            case 2: await EditSubscriptionAsync(subscription); break;
            case 3: subscription.Enabled = !subscription.Enabled; await SaveSnapshotAsync(); await SyncSubscriptionTaskScheduleAsync(); RenderCurrentPage(); break;
            case 4: subscription.Pinned = !subscription.Pinned; await SaveSnapshotAsync(); RenderCurrentPage(); break;
            case 5: subscription.HideServers = !subscription.HideServers; await SaveSnapshotAsync(); RenderCurrentPage(); break;
            case 6: subscription.ShowOnHome = !subscription.ShowOnHome; await SaveSnapshotAsync(); RenderCurrentPage(); break;
            case 7: subscription.KeepExpanded = !subscription.KeepExpanded; await SaveSnapshotAsync(); RenderCurrentPage(); break;
            case 8: await DeleteSubscriptionAsync(subscription); break;
        }
    }

    private async Task DeleteSubscriptionAsync(SubscriptionProfile subscription)
    {
        var confirm = await ChooseAsync($"Удалить подписку «{subscription.Name}»?",
            ["Удалить подписку и все её серверы", "Отмена"]);
        if (confirm != 0) return;

        var removedIds = _snapshot.Nodes
            .Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id))
            .Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        if (_snapshot.SelectedNodeId is not null && removedIds.Contains(_snapshot.SelectedNodeId) &&
            (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting))
        {
            await _engine.DisconnectAsync();
        }

        _snapshot.Nodes.RemoveAll(n => removedIds.Contains(n.Id));
        _snapshot.Subscriptions.Remove(subscription);
        _subscriptionRetryAfter.Remove(subscription.Id);
        foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.RemoveAll(id => removedIds.Contains(id));
        foreach (var id in removedIds) _probeSummaries.Remove(id);
        if (_snapshot.SelectedNodeId is not null && removedIds.Contains(_snapshot.SelectedNodeId))
            _snapshot.SelectedNodeId = _snapshot.Nodes.FirstOrDefault()?.Id;
        await SaveSnapshotAsync();
        await SyncSubscriptionTaskScheduleAsync();
        RenderCurrentPage();
        await ShowMessageAsync("Подписка удалена", $"Удалено серверов: {removedIds.Count}.");
    }

    private void RenderCurrentPage() => Navigate(_page);

    private async Task ToggleConnectionAsync()
    {
        if (_busy) return;
        if (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting)
        {
            _busy = true;
            try { await _engine.DisconnectAsync(); }
            catch (Exception ex) { await ShowMessageAsync("Отключение", ex.Message); }
            finally { _busy = false; RenderCurrentPage(); }
            return;
        }
        var node = SelectedNode();
        if (node is null)
        {
            await ShowMessageAsync("Сервер не выбран", "Сначала импортируйте или выберите VPN-сервер.");
            Navigate("servers");
            return;
        }
        _busy = true;
        RenderCurrentPage();
        try
        {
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

    private async Task ImportTextDialogAsync()
    {
        try
        {
            var value = await PromptAsync("Добавить подключение", "Вставьте ссылку сервера, несколько ссылок (по одной на строку), HTTPS-подписку или JSON", true);
            if (!string.IsNullOrWhiteSpace(value)) await ImportTextAsync(value, "Добавление");
        }
        catch (Exception ex) { await ShowMessageAsync("Импорт не выполнен", ex.Message); }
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
            var path = files[0].Path.LocalPath;
            var text = await File.ReadAllTextAsync(path);
            await ImportTextAsync(text, Path.GetFileName(path));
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

    private async Task SyncSubscriptionTaskScheduleAsync()
    {
        try
        {
            await WindowsSubscriptionTaskScheduler.SyncAsync(_snapshot);
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось синхронизировать задачу фонового обновления подписок", ex);
            _messageLine.Text = "Не удалось обновить задачу фонового обновления: " + ex.Message;
        }
    }

    private async Task AddSubscriptionDialogAsync()
    {
        var url = await PromptAsync("Добавить подписку", "https://example.com/subscription");
        if (string.IsNullOrWhiteSpace(url)) return;
        var name = await PromptAsync("Название подписки", "Моя подписка") ?? "Подписка";
        await AddSubscriptionAsync(name.Trim(), url.Trim());
    }

    private async Task AddSubscriptionAsync(string name, string url)
    {
        try
        {
            SetBusyMessage($"Загружаем {name}…");
            var result = await _subscriptions.FetchAsync(url, _snapshot.Settings.SubscriptionTimeoutSeconds, userAgent: _snapshot.Settings.SubscriptionUserAgent, cookie: GetHwidCookieIfEnabled(null), allowInsecureTls: _snapshot.Settings.AllowInsecureSubscriptionCertificates);
            var sub = new SubscriptionProfile
            {
                Name = name, Url = result.FinalUrl, UpdatedAt = result.DownloadedAt,
                Usage = ParseSubscriptionUsage(result.UserInfo), WebPageUrl = ParseSubscriptionWebPageUrl(result.WebPageUrl)
            };
            var remaining = Math.Max(0, 2000 - _snapshot.Nodes.Count);
            var nodes = result.Profiles.Take(remaining).ToList();
            if (nodes.Count == 0) throw new InvalidOperationException("Подписка не содержит доступных новых профилей или превышен лимит 2000.");
            foreach (var node in nodes) { node.SubscriptionId = sub.Id; sub.NodeIds.Add(node.Id); }
            _snapshot.Nodes.AddRange(nodes);
            _snapshot.Subscriptions.Add(sub);
            _snapshot.SelectedNodeId ??= nodes[0].Id;
            await SaveSnapshotAsync();
            await SyncSubscriptionTaskScheduleAsync();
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
            var oldNodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id)).ToList();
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
        try { await CheckScheduledSubscriptionsAsync(); }
        catch (Exception ex) { StartupLog.Write("Ошибка планировщика подписок", ex); }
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
                var minutes = Math.Clamp(sub.CustomRefreshIntervalMinutes ?? _snapshot.Settings.SubscriptionRefreshIntervalMinutes, 15, 43800);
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
                    // Avoid retrying a broken URL every minute; next attempt is in 30 minutes.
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
        var dialog = new Window
        {
            Title = "Настройки подписки", Width = 560, Height = 760, MinWidth = 480,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg), CanResize = true
        };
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
        var keepExpanded = new CheckBox { Content = "Не сворачивать список серверов", IsChecked = subscription.KeepExpanded, Foreground = Brush(Ink) };
        var insecure = new CheckBox { Content = "Разрешить недоверенный TLS для этой подписки", IsChecked = subscription.AllowInsecureTls, Foreground = Brush(Ink) };
        var hwid = new CheckBox { Content = "Отправлять HWID Cookie этой подписке", IsChecked = subscription.SendHwidCookie, Foreground = Brush(Ink) };
        var error = Nx.Label("", 11, Nx.Red, wrap: true);
        var panel = new StackPanel { Margin = new Thickness(20), Spacing = 9 };
        panel.Children.Add(Nx.Label("Название", 11, Nx.Muted)); panel.Children.Add(name);
        panel.Children.Add(Nx.Label("HTTPS URL", 11, Nx.Muted)); panel.Children.Add(url);
        panel.Children.Add(Nx.Label("Описание", 11, Nx.Muted)); panel.Children.Add(description);
        panel.Children.Add(Nx.Label("Ссылка поддержки", 11, Nx.Muted)); panel.Children.Add(support);
        panel.Children.Add(Nx.Label("Индивидуальный интервал обновления, минут (15–43800)", 11, Nx.Muted)); panel.Children.Add(interval);
        panel.Children.Add(enabled); panel.Children.Add(pinned); panel.Children.Add(hide); panel.Children.Add(showHome); panel.Children.Add(keepExpanded);
        panel.Children.Add(insecure); panel.Children.Add(hwid); panel.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        buttons.Children.Add(ActionButton("Отмена", () => dialog.Close(), false));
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
                if (!int.TryParse(customInterval, out var parsed) || parsed is < 15 or > 43800)
                { error.Text = "Интервал должен быть числом от 15 до 43800 минут."; return; }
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
            subscription.KeepExpanded = keepExpanded.IsChecked == true;
            subscription.AllowInsecureTls = insecure.IsChecked == true;
            subscription.SendHwidCookie = hwid.IsChecked == true;
            dialog.Close(true);
        }, true));
        panel.Children.Add(buttons);
        dialog.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var saved = await dialog.ShowDialog<bool>(this);
        if (!saved) return;
        var urlChanged = !string.Equals(originalUrl.TrimEnd('/'), subscription.Url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
        await SaveSnapshotAsync();
        await SyncSubscriptionTaskScheduleAsync();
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
        if (_engineStatus.State is not (TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting))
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
            "Перезапуск службы", "Удалить все конфигурации", "Удалить дубликаты конфигов", "Удалить нерабочие конфиги",
            "Экспорт всех конфигов в буфер обмена", "Проверка доступности конфигов", "Время отклика конфигов",
            "Сортировка по результатам теста", "Очистить результаты теста", "Обновить подписки", "Настройки подписок", "Отмена"]);
        switch (action)
        {
            case 0: await RestartVpnAsync(); break;
            case 1: await DeleteAllProfilesAsync(); break;
            case 2: await RemoveDuplicateProfilesAsync(); break;
            case 3: await DeleteFailedProfilesAsync(); break;
            case 4: await ExportAllProfilesAsync(); break;
            case 5: await ProbeAllServersAsync(); break;
            case 6: await ProbeAllServersAsync(); break;
            case 7:
                _snapshot.Settings.ServerSortOrder = "ping";
                _snapshot.Settings.PingResultSortOrder = "time";
                await SaveSnapshotAsync(); RenderCurrentPage(); break;
            case 8: await ClearProbeResultsAsync(); break;
            case 9: await RefreshAllSubscriptionsAsync(); break;
            case 10: await OpenSubscriptionSettingsAsync(); break;
        }
    }

    private async Task OpenSubscriptionSettingsAsync()
    {
        var settings = _snapshot.Settings;
        var autoLaunch = new CheckBox { Content = "Обновлять подписки при запуске", IsChecked = settings.AutoRefreshOnLaunch, Foreground = Brush(Ink) };
        var autoSchedule = new CheckBox { Content = "Автообновление по расписанию (в том числе после закрытия окна)", IsChecked = settings.AutoRefreshSubscriptions, Foreground = Brush(Ink) };
        var notify = new CheckBox { Content = "Показывать сообщение об успешном обновлении", IsChecked = settings.NotifyOnSubscriptionUpdate, Foreground = Brush(Ink) };
        var hwid = new CheckBox { Content = "Отправлять HWID в Cookie", IsChecked = settings.SendHwidInCookie, Foreground = Brush(Ink) };
        var allowTls = new CheckBox { Content = "Разрешать недоверенные TLS-сертификаты", IsChecked = settings.AllowInsecureSubscriptionCertificates, Foreground = Brush(Ink) };
        var interval = SettingsInput(Math.Clamp(settings.SubscriptionRefreshIntervalMinutes / 60, 1, 730).ToString(), "24");
        var timeout = SettingsInput(settings.SubscriptionTimeoutSeconds.ToString(), "15");
        var agent = SettingsInput(settings.SubscriptionUserAgent, "TornexVPN/1.1.1 Windows");
        var warning = Nx.Label("Windows Task Scheduler запускает скрытую проверку каждые 15 минут даже после закрытия окна. Обновляются только подписки, чей индивидуальный или общий интервал уже истёк; задача выполняется в сеансе вошедшего пользователя и пропускается, если Tornex уже открыт.", 10, Nx.Muted, wrap: true);
        var error = Nx.Label("", 11, Nx.Red, wrap: true);
        var panel = new StackPanel { Margin = new Thickness(20), Spacing = 10 };
        panel.Children.Add(Nx.Label("Настройки подписок", 18, Nx.Text, FontWeight.Bold));
        panel.Children.Add(autoLaunch); panel.Children.Add(autoSchedule); panel.Children.Add(notify); panel.Children.Add(hwid); panel.Children.Add(allowTls);
        panel.Children.Add(Nx.Label("Общий интервал, часов (1–730)", 11, Nx.Muted)); panel.Children.Add(interval);
        panel.Children.Add(Nx.Label("Тайм-аут запроса, секунд (5–60)", 11, Nx.Muted)); panel.Children.Add(timeout);
        panel.Children.Add(Nx.Label("User-Agent", 11, Nx.Muted)); panel.Children.Add(agent);
        panel.Children.Add(warning); panel.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        var dialog = new Window { Title = "Настройки подписок", Width = 560, Height = 680, MinWidth = 480, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg), CanResize = true };
        buttons.Children.Add(ActionButton("Отмена", () => dialog.Close(false), false));
        buttons.Children.Add(ActionButton("Сохранить", async () =>
        {
            if (!int.TryParse(interval.Text, out var hours) || hours is < 1 or > 730) { error.Text = "Интервал должен быть от 1 до 730 часов."; return; }
            if (!int.TryParse(timeout.Text, out var seconds) || seconds is < 5 or > 60) { error.Text = "Тайм-аут должен быть от 5 до 60 секунд."; return; }
            settings.AutoRefreshOnLaunch = autoLaunch.IsChecked == true;
            settings.AutoRefreshSubscriptions = autoSchedule.IsChecked == true;
            settings.NotifyOnSubscriptionUpdate = notify.IsChecked == true;
            settings.SendHwidInCookie = hwid.IsChecked == true;
            settings.AllowInsecureSubscriptionCertificates = allowTls.IsChecked == true;
            settings.SubscriptionRefreshIntervalMinutes = hours * 60;
            settings.SubscriptionTimeoutSeconds = seconds;
            settings.SubscriptionUserAgent = string.IsNullOrWhiteSpace(agent.Text) ? "TornexVPN/1.1.1 Windows" : agent.Text.Trim().Replace("\r", " ").Replace("\n", " ");
            _lastAutoRefreshCheckUtc = DateTimeOffset.MinValue;
            await SaveSnapshotAsync();
            try
            {
                await WindowsSubscriptionTaskScheduler.SyncAsync(_snapshot);
                _messageLine.Text = settings.AutoRefreshSubscriptions
                    ? "Фоновое обновление зарегистрировано в Планировщике заданий Windows."
                    : "Фоновое обновление отключено.";
            }
            catch (Exception ex)
            {
                StartupLog.Write("Не удалось обновить задачу Windows Task Scheduler", ex);
                error.Text = "Не удалось зарегистрировать фоновое обновление: " + ex.Message;
            }
            dialog.Close(true);
        }, true));
        panel.Children.Add(buttons);
        dialog.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        if (await dialog.ShowDialog<bool>(this)) RenderCurrentPage();
    }

    private async Task ProbeSubscriptionAsync(SubscriptionProfile subscription)
    {
        if (!subscription.Enabled)
        {
            await ShowMessageAsync("Проверка подписки", "Сначала включите эту подписку.");
            return;
        }
        var nodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id || subscription.NodeIds.Contains(n.Id)).ToList();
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

    private async Task ProbeAllServersAsync()
    {
        if (_bulkProbeRunning || _bulkRefreshRunning) return;
        var nodes = _snapshot.Nodes.Where(n =>
        {
            var owner = n.SubscriptionId is { } id
                ? _snapshot.Subscriptions.FirstOrDefault(s => s.Id == id)
                : _snapshot.Subscriptions.FirstOrDefault(s => s.NodeIds.Contains(n.Id));
            return owner is null || owner.Enabled;
        }).ToList();
        if (nodes.Count == 0) { await ShowMessageAsync("Проверка серверов", "Нет включённых серверов для проверки."); return; }
        if (_snapshot.Settings.PingMethod is "proxy_get" or "proxy_head")
        { await ShowMessageAsync("Проверка серверов", "Для массовой проверки узлов выберите TCP или ICMP. GET/HEAD проверяет только активный VPN-туннель."); return; }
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
            await ShowMessageAsync("Проверка завершена", $"Проверено серверов: {_bulkProbeComplete}. Список отсортирован по задержке.");
        }
        catch (Exception ex) { await ShowMessageAsync("Массовая проверка", ex.Message); }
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
            (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting))
            await _engine.DisconnectAsync();
        _snapshot.Nodes.RemoveAll(n => ids.Contains(n.Id));
        foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.RemoveAll(id => ids.Contains(id));
        // Delete empty subscription groups too, matching Android's cleanup after failed-profile removal.
        _snapshot.Subscriptions.RemoveAll(sub =>
            !_snapshot.Nodes.Any(node => node.SubscriptionId == sub.Id || sub.NodeIds.Contains(node.Id)));
        foreach (var id in ids) _probeSummaries.Remove(id);
        if (_snapshot.SelectedNodeId is not null && ids.Contains(_snapshot.SelectedNodeId)) _snapshot.SelectedNodeId = _snapshot.Nodes.FirstOrDefault()?.Id;
        await SaveSnapshotAsync();
        await SyncSubscriptionTaskScheduleAsync();
        RenderCurrentPage();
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
        foreach (var node in _snapshot.Nodes) { node.LastLatencyMs = null; node.LastProbeStatus = null; node.LastProbeAt = null; }
        await SaveSnapshotAsync(); RenderCurrentPage();
        await ShowMessageAsync("Проверки очищены", "Результаты ping и статусы доступности удалены.");
    }

    private async Task RefreshAllSubscriptionsAsync()
    {
        if (_bulkProbeRunning || _bulkRefreshRunning) return;
        var subs = _snapshot.Subscriptions.ToList();
        if (subs.Count == 0) { await ShowMessageAsync("Подписки", "Нет подписок для обновления."); return; }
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
        var confirm = await ChooseAsync("Удалить все серверы и подписки?", ["Удалить всё", "Отмена"]);
        if (confirm != 0) return;
        if (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting)
            await _engine.DisconnectAsync();
        _snapshot.Nodes.Clear(); _snapshot.Subscriptions.Clear(); _snapshot.SelectedNodeId = null; _probeSummaries.Clear();
        await SaveSnapshotAsync();
        await SyncSubscriptionTaskScheduleAsync();
        RenderCurrentPage();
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
        var action = await ChooseAsync($"Сервер: {node.Name}", ["Подключить к этому серверу", "Переименовать", "Показать QR", "Удалить"]);
        if (action == 0)
        {
            _snapshot.SelectedNodeId = node.Id;
            await SaveSnapshotAsync();
            if (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting)
                await _engine.DisconnectAsync();
            await ToggleConnectionAsync();
        }
        else if (action == 1)
        {
            var name = await PromptAsync("Переименовать сервер", node.Name);
            if (!string.IsNullOrWhiteSpace(name)) { node.Name = name.Trim(); await SaveSnapshotAsync(); RenderCurrentPage(); }
        }
        else if (action == 2)
        {
            await ShowNodeQrAsync(node);
        }
        else if (action == 3)
        {
            var confirm = await ChooseAsync("Удалить сервер?", ["Удалить", "Отмена"]);
            if (confirm == 0)
            {
                var isActive = _snapshot.SelectedNodeId == node.Id &&
                    (_engineStatus.State is TunnelState.Running or TunnelState.Starting or TunnelState.Reconnecting);
                if (isActive) await _engine.DisconnectAsync();
                _snapshot.Nodes.Remove(node);
                if (_snapshot.SelectedNodeId == node.Id) _snapshot.SelectedNodeId = _snapshot.Nodes.FirstOrDefault()?.Id;
                foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.Remove(node.Id);
                _probeSummaries.Remove(node.Id);
                await SaveSnapshotAsync(); RenderCurrentPage();
            }
        }
    }

    private async Task ShowNodeQrAsync(NodeProfile node)
    {
        if (string.IsNullOrWhiteSpace(node.RawConfig))
        {
            await ShowMessageAsync("QR-профиль", "У этого сервера нет исходной конфигурации для QR-кода.");
            return;
        }

        Bitmap? bitmap = null;
        try
        {
            var png = QrCodePngEncoder.Encode(node.RawConfig, 640);
            bitmap = new Bitmap(new MemoryStream(png));
            var dialog = new Window
            {
                Title = "QR-профиль: " + node.Name,
                Width = 430,
                Height = 560,
                MinWidth = 390,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Background = Brush(Bg),
                CanResize = false
            };
            var content = new StackPanel { Margin = new Thickness(20), Spacing = 12, HorizontalAlignment = HorizontalAlignment.Stretch };
            content.Children.Add(new TextBlock { Text = "QR-профиль: " + node.Name, FontSize = 18, FontWeight = FontWeight.Bold, Foreground = Brush(Ink), TextWrapping = TextWrapping.Wrap });
            content.Children.Add(new Border
            {
                Background = Brushes.White,
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(10),
                HorizontalAlignment = HorizontalAlignment.Center,
                Child = new Image { Source = bitmap, Width = 280, Height = 280, Stretch = Avalonia.Media.Stretch.Uniform }
            });
            content.Children.Add(new TextBlock
            {
                Text = "QR содержит адрес сервера и секретные данные профиля. Не публикуйте его и не отправляйте посторонним.",
                FontSize = 11, Foreground = Brush(Red), TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center
            });
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
            buttons.Children.Add(ActionButton("Закрыть", () => dialog.Close(), false));
            buttons.Children.Add(ActionButton("Сохранить PNG", async () =>
            {
                var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
                {
                    Title = "Сохранить QR-профиль",
                    SuggestedFileName = $"tornex-{string.Join("_", node.Name.Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries))}.png",
                    FileTypeChoices = [new FilePickerFileType("PNG image") { Patterns = ["*.png"] }]
                });
                if (file is null) return;
                await File.WriteAllBytesAsync(file.Path.LocalPath, png);
                await ShowMessageAsync("QR сохранён", "PNG-файл содержит секретные данные профиля. Храните его безопасно.");
            }, true));
            content.Children.Add(buttons);
            dialog.Content = content;
            await dialog.ShowDialog(this);
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось создать QR сервера", ex);
            await ShowMessageAsync("Ошибка QR", "Не удалось создать QR-код: " + ex.Message);
        }
        finally { bitmap?.Dispose(); }
    }

    private async Task AutoSelectServerAsync()
    {
        if (_autoSelectRunning || _bulkProbeRunning || _probeRunning) return;

        var candidates = _snapshot.Nodes.Where(node =>
        {
            var owner = _snapshot.Subscriptions.FirstOrDefault(sub => sub.Id == node.SubscriptionId)
                ?? _snapshot.Subscriptions.FirstOrDefault(sub => sub.NodeIds.Contains(node.Id));
            return owner is null || owner.Enabled;
        }).DistinctBy(node => node.Id).ToList();

        if (candidates.Count == 0)
        {
            await ShowMessageAsync("Нет доступных серверов", "Добавьте сервер или включите хотя бы одну подписку.");
            return;
        }

        var previousSelectedId = _snapshot.SelectedNodeId;
        var wasConnected = _engine.Status.State is TunnelState.Running or TunnelState.Reconnecting;
        var previousNode = previousSelectedId is null ? null : _snapshot.Nodes.FirstOrDefault(x => x.Id == previousSelectedId);
        _autoSelectRunning = true;
        _autoSelectProgress = 0;
        _autoSelectTotal = candidates.Count;
        RenderCurrentPage();

        NodeProfile? selected = null;
        long selectedRtt = 0;
        Exception? lastFailure = null;
        try
        {
            // Android sorts by previous endpoint measurements, validates each candidate,
            // then tests candidates through a real temporary VPN tunnel in small batches.
            var compatible = new List<NodeProfile>(candidates.Count);
            foreach (var node in candidates)
            {
                try
                {
                    _ = SingBoxConfigFactory.Build(node, _snapshot.Settings);
                    compatible.Add(node);
                }
                catch (Exception ex)
                {
                    _probeSummaries[node.Id] = "Конфигурация не поддерживается: " + ex.Message;
                }
            }

            if (compatible.Count == 0)
                throw new InvalidOperationException("Среди активных серверов нет конфигураций, совместимых с текущим sing-box.");

            var ordered = compatible
                .OrderBy(node => node.LastLatencyMs ?? long.MaxValue)
                .ThenByDescending(node => node.Favorite)
                .ThenBy(node => node.Name, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
            _autoSelectTotal = ordered.Count;

            if (_engine.Status.State is not TunnelState.Disconnected)
                await _engine.DisconnectAsync();

            foreach (var batch in ordered.Chunk(8))
            {
                var batchResults = new List<(NodeProfile Node, long Rtt)>();
                foreach (var node in batch)
                {
                    _autoSelectProgress++;
                    _probeSummaries[node.Id] = "Проверяем реальный VPN-туннель…";
                    RenderCurrentPage();
                    try
                    {
                        await _engine.ConnectAsync(node, _snapshot.Settings);
                        if (_engine.Status.State != TunnelState.Running)
                            throw new InvalidOperationException(_engine.Status.Message);

                        var rtt = await ProbeTunnelWithFallbackAsync(_snapshot.Settings, CancellationToken.None);
                        node.LastLatencyMs = rtt;
                        node.LastProbeAt = DateTimeOffset.UtcNow;
                        node.LastProbeStatus = $"HTTPS через VPN: {rtt} мс";
                        _probeSummaries[node.Id] = node.LastProbeStatus;
                        batchResults.Add((node, rtt));
                    }
                    catch (Exception ex)
                    {
                        lastFailure = ex;
                        _probeSummaries[node.Id] = "VPN не прошёл проверку: " + ex.Message;
                        node.LastProbeAt = DateTimeOffset.UtcNow;
                        node.LastProbeStatus = _probeSummaries[node.Id];
                    }
                    finally
                    {
                        try { await _engine.DisconnectAsync(); }
                        catch (Exception stopError) { throw new InvalidOperationException("Не удалось подтвердить остановку пробного VPN. Автовыбор прерван.", stopError); }
                    }
                }

                // Match Android: test up to eight candidates ordered by known endpoint RTT,
                // then pick the lowest HTTPS RTT from the first batch with a working tunnel.
                if (batchResults.Count > 0)
                {
                    var best = batchResults.OrderBy(x => x.Rtt).First();
                    selected = best.Node;
                    selectedRtt = best.Rtt;
                    break;
                }
            }

            if (selected is null)
                throw new InvalidOperationException("Ни один сервер не прошёл запуск VPN и HTTPS-проверку через туннель. " + (lastFailure?.Message ?? "Нет успешного HTTPS-ответа."));

            // Leave the chosen node connected, and verify it once more after the final start.
            await _engine.ConnectAsync(selected, _snapshot.Settings);
            if (_engine.Status.State != TunnelState.Running)
                throw new InvalidOperationException("Выбранный сервер не смог повторно запустить VPN-туннель.");
            selectedRtt = await ProbeTunnelWithFallbackAsync(_snapshot.Settings, CancellationToken.None);
            _snapshot.SelectedNodeId = selected.Id;
            _probePingMs = selectedRtt;
            selected.LastLatencyMs = selectedRtt;
            selected.LastProbeAt = DateTimeOffset.UtcNow;
            selected.LastProbeStatus = $"HTTPS через VPN: {selectedRtt} мс";
            await SaveSnapshotAsync();
            await ShowMessageAsync("Рабочий сервер найден", $"{selected.Name}\nHTTPS через активный VPN: {selectedRtt} мс.\n\nТуннель оставлен подключённым.");
        }
        catch (Exception ex)
        {
            StartupLog.Write("Автовыбор сервера через пробные VPN-туннели завершился ошибкой", ex);
            try { await _engine.DisconnectAsync(); } catch (Exception stopError) { StartupLog.Write("Не удалось остановить пробный VPN после ошибки автовыбора", stopError); }

            _snapshot.SelectedNodeId = previousSelectedId;
            await SaveSnapshotAsync();
            if (wasConnected && previousNode is not null)
            {
                try
                {
                    await _engine.ConnectAsync(previousNode, _snapshot.Settings);
                    await ShowMessageAsync("Автовыбор не выполнен", ex.Message + "\n\nПредыдущее VPN-подключение восстановлено.");
                }
                catch (Exception restoreError)
                {
                    StartupLog.Write("Не удалось восстановить предыдущее VPN-подключение после неудачного автовыбора", restoreError);
                    await ShowMessageAsync("Автовыбор не выполнен", ex.Message + "\n\nНе удалось восстановить предыдущее подключение: " + restoreError.Message);
                }
            }
            else
            {
                await ShowMessageAsync("Автовыбор не выполнен", ex.Message);
            }
        }
        finally
        {
            _autoSelectRunning = false;
            RenderCurrentPage();
        }
    }

    private static async Task<long> ProbeTunnelWithFallbackAsync(AppSettings settings, CancellationToken cancellationToken)
    {
        var urls = new[]
        {
            settings.PingTestUrl,
            "https://www.gstatic.com/generate_204",
            "https://connectivitycheck.gstatic.com/generate_204",
            "https://www.cloudflare.com/cdn-cgi/trace"
        }.Where(url => !string.IsNullOrWhiteSpace(url)).Distinct(StringComparer.OrdinalIgnoreCase);

        Exception? lastError = null;
        foreach (var url in urls)
        {
            var probeSettings = settings.Clone();
            probeSettings.PingTestUrl = url;
            probeSettings.PingMethod = settings.PingMethod == "proxy_head" ? "proxy_head" : "proxy_get";
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(settings.PingTimeoutSeconds, 3, 10)));
                return await ProbeCurrentTunnelHttpAsync(probeSettings, timeout.Token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                lastError = ex;
            }
        }
        throw new HttpRequestException("Не удалось получить HTTPS-ответ через активный VPN-туннель по резервным адресам.", lastError);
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
        var password = await PromptAsync("Пароль резервной копии", "Введите пароль .nxb", secret: true);
        if (password is null) return;
        try
        {
            await _store.ImportBackupAsync(files[0].Path.LocalPath, password);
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
        try { await _store.SaveAsync(_snapshot); }
        catch (Exception ex) { _messageLine.Text = "Не удалось сохранить данные: " + ex.Message; }
    }

    private void SetBusyMessage(string message)
    {
        _busy = true;
        _messageLine.Text = message;
        UpdateGlobalStatus();
    }

    private async Task<string?> PromptAsync(string title, string hint, bool multiline = false, bool secret = false, string? initial = null)
    {
        var input = new TextBox
        {
            Text = initial ?? "",
            PlaceholderText = hint,
            AcceptsReturn = multiline,
            TextWrapping = multiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
            MinHeight = multiline ? 180 : 40,
            MaxHeight = multiline ? 360 : 42,
            Padding = new Thickness(12),
            Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            PasswordChar = secret ? '●' : '\0',
            VerticalContentAlignment = VerticalAlignment.Center
        };
        var dialog = new Window { Title = title, Width = 520, Height = multiline ? 360 : 230, MinWidth = 420, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg), CanResize = multiline };
        var stack = new StackPanel { Margin = new Thickness(20), Spacing = 14 };
        stack.Children.Add(new TextBlock { Text = title, FontSize = 19, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        stack.Children.Add(input);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        var cancel = ActionButton("Отмена", () => dialog.Close(null), false);
        var accept = ActionButton("Продолжить", () => dialog.Close(input.Text), true);
        buttons.Children.Add(cancel); buttons.Children.Add(accept); stack.Children.Add(buttons);
        dialog.Content = stack;
        return await dialog.ShowDialog<string?>(this);
    }

    private async Task<int> ChooseAsync(string title, IReadOnlyList<string> options, int selectedIndex = 0)
    {
        var dialog = new Window { Title = title, Width = 420, Height = Math.Min(380, 150 + options.Count * 58), MinWidth = 360, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg), SizeToContent = SizeToContent.Height };
        var stack = new StackPanel { Margin = new Thickness(20), Spacing = 10 };
        stack.Children.Add(new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        var answer = -1;
        for (var i = 0; i < options.Count; i++)
        {
            var index = i;
            stack.Children.Add(ActionButton(options[i], () => { answer = index; dialog.Close(); }, index == selectedIndex));
        }
        dialog.Content = stack;
        await dialog.ShowDialog(this);
        return answer;
    }

    private async Task ShowMessageAsync(string title, string message)
    {
        var dialog = new Window { Title = title, Width = 460, SizeToContent = SizeToContent.Height, MinWidth = 380, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg) };
        var stack = new StackPanel { Margin = new Thickness(20), Spacing = 14 };
        stack.Children.Add(new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        stack.Children.Add(new TextBlock { Text = message, FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        stack.Children.Add(ActionButton("Понятно", () => dialog.Close(), true));
        dialog.Content = stack;
        await dialog.ShowDialog(this);
    }

    private void OnEngineStatusChanged(EngineStatus status)
    {
        Dispatcher.UIThread.Post(async () =>
        {
            var wasRunning = _engineStatus.State == TunnelState.Running;
            var isRunning = status.State == TunnelState.Running;
            _engineStatus = status;
            if (!wasRunning && isRunning) await BeginHistorySessionAsync();
            else if (wasRunning && !isRunning) await EndHistorySessionAsync(status.Message);
            UpdateGlobalStatus();
            RenderCurrentPage();
        });
    }

    private void OnEngineLogLine(string line) => Dispatcher.UIThread.Post(() => _messageLine.Text = line);

    private void UpdateGlobalStatus()
    {
        var color = _engineStatus.State switch
        {
            TunnelState.Running => Green,
            TunnelState.Starting or TunnelState.Reconnecting => Amber,
            TunnelState.Failed => Red,
            _ => Muted
        };
        _globalStatus.Text = _engineStatus.State switch
        {
            TunnelState.Running => "●  ONLINE",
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
        var button = new Button
        {
            Content = new TextBlock
            {
                Text = text,
                FontSize = compact ? 11 : 13,
                FontWeight = FontWeight.SemiBold,
                Foreground = Nx.B(tint),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                TextAlignment = TextAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            },
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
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
        // Важно: не передавать лямбду напрямую в перегруженный ActionButton.
        // Expression-lambda с Task мог снова выбрать Func<Task>-перегрузку и вызвать
        // бесконечную рекурсию до StackOverflowException. Явный Action гарантирует
        // переход в синхронную перегрузку.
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
            // Асинхронные обработчики кнопок не должны превращаться в необработанные
            // fire-and-forget исключения. Полный стек остаётся в startup.log.
            StartupLog.Write($"Ошибка выполнения действия «{actionName}».", ex);
        }
    }

    private static Control Center(Control child) => new Grid { HorizontalAlignment = HorizontalAlignment.Center, Children = { child } };
    private static IBrush Brush(Color color) => new SolidColorBrush(color);
}
