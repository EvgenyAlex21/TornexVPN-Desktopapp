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
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using TornexVPN.Desktop.Core;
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
    private EngineStatus _engineStatus = EngineStatus.Offline;
    private bool _busy;
    private string? _startupError;

    public MainWindow(SecureProfileStore store, SingBoxEngine engine, AppSnapshot snapshot, string? startupError = null)
    {
        StartupLog.Write("MainWindow: вход в конструктор.");
        InitializeComponent();
        StartupLog.Write("MainWindow: InitializeComponent завершён.");

        _store = store;
        StartupLog.Write("MainWindow: SecureProfileStore назначен.");
        _engine = engine;
        StartupLog.Write("MainWindow: SingBoxEngine назначен.");
        _snapshot = snapshot;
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
            _home?.Tick();
            if (_home is null || _engineStatus.State != TunnelState.Running || _engine.Traffic is not { } monitor) return;
            var sample = await monitor.SampleAsync();
            if (sample is null || _home is null) return;
            _home.UpdateTraffic(new TrafficUiState
            {
                Available = true, Source = "clash-api",
                ReceivedBytes = sample.ReceivedBytes, SentBytes = sample.SentBytes,
                ReceiveBytesPerSecond = sample.ReceiveBytesPerSecond, SendBytesPerSecond = sample.SendBytesPerSecond
            });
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
        Action<int> select = i => Navigate(NavItems[i].Id);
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

    private void Navigate(string page)
    {
        StartupLog.Write($"Navigate: начало построения раздела '{page}'.");
        _page = page;
        ApplyThemeFromSettings();
        RebuildNav();
        var accent = _engineStatus.State switch
        {
            TunnelState.Running => Nx.Green,
            TunnelState.Starting or TunnelState.Reconnecting => Nx.Amber,
            TunnelState.Failed => Nx.Red,
            _ => Nx.Violet
        };
        _contentHost.Background = Nx.AccentWash(accent);
        try
        {
            if (page == "home")
            {
                // В Android главный экран становится компактным в альбомной ориентации.
                _homeCompact = !_portraitLayout;
                _home = new NxHome(CreateHomeContext());
                _contentHost.Child = _home.Build();
            }
            else
            {
                _home = null;
                _pageHost.Children.Clear();
                switch (page)
                {
                    case "servers": BuildServersPage(); break;
                    case "store": BuildStorePage(); break;
                    case "routes": BuildRoutesPage(); break;
                    case "settings": BuildSettingsPage(); break;
                    default: throw new ArgumentOutOfRangeException(nameof(page), page, "Неизвестный раздел интерфейса.");
                }
                _contentHost.Child = _legacyView;
            }
            StartupLog.Write($"Navigate: раздел '{page}' построен.");
        }
        catch (Exception ex)
        {
            StartupLog.Write($"Ошибка построения раздела '{page}'", ex);
            _home = null;
            _pageHost.Children.Clear();
            _pageHost.Children.Add(Nx.Label("Не удалось открыть раздел", 21, Nx.Red, FontWeight.Bold, wrap: true));
            _pageHost.Children.Add(Nx.Label($"Раздел: {page}\n{ex.Message}", 13, Nx.Text, wrap: true));
            _pageHost.Children.Add(ActionButton("Повторить", () => Navigate(page), true));
            _contentHost.Child = _legacyView;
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
            OnOpenServers = () => Navigate("servers"),
            OnOpenSelectedServer = _ => Navigate("servers"),
            OnOpenSubscription = _ => Navigate("servers"),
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
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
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
        _pageHost.Children.Add(Heading("Серверы", "Профили, подписки и проверка доступности"));

        var stats = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*") , ColumnSpacing = 10 };
        AddStat(stats, 0, "Серверы", _snapshot.Nodes.Count.ToString());
        AddStat(stats, 1, "Подписки", _snapshot.Subscriptions.Count.ToString());
        AddStat(stats, 2, "Избранное", _snapshot.Nodes.Count(n => n.Favorite).ToString());
        _pageHost.Children.Add(stats);

        var actions = new WrapPanel { Orientation = Orientation.Horizontal, ItemWidth = double.NaN, ItemHeight = double.NaN };
        actions.Children.Add(ActionButton("Импорт из буфера", ImportFromClipboardAsync, true));
        actions.Children.Add(ActionButton("Импорт файла", ImportFromFileAsync, false));
        actions.Children.Add(ActionButton("Добавить подписку", AddSubscriptionDialogAsync, false));
        _pageHost.Children.Add(actions);

        var list = new StackPanel { Spacing = 10 };
        var search = Nx.SearchField(_serverSearch, value =>
        {
            _serverSearch = value;
            RenderServerList(list);
        }, "Поиск по названию, адресу или протоколу…", Nx.Icons.Search);
        _pageHost.Children.Add(search);
        var listControls = new StackPanel { Spacing = 8 };
        listControls.Children.Add(SettingsChoice("Сортировка", ["default", "none", "ping", "name"], _snapshot.Settings.ServerSortOrder, async value =>
        {
            _snapshot.Settings.ServerSortOrder = value;
            _snapshot.Settings.PingResultSortOrder = value == "name" ? "name" : "time";
            await SaveSnapshotAsync(); RenderServerList(list);
        }));
        listControls.Children.Add(SettingsChoice("Фильтр по задержке", ["all", "fast", "medium", "slow", "untested"], _snapshot.Settings.ServerPingFilter, async value =>
        {
            _snapshot.Settings.ServerPingFilter = value;
            await SaveSnapshotAsync(); RenderServerList(list);
        }));
        _pageHost.Children.Add(listControls);
        RenderServerList(list);
        _pageHost.Children.Add(list);

        var subs = new StackPanel { Spacing = 10 };
        subs.Children.Add(SectionTitle("ПОДПИСКИ"));
        if (_snapshot.Subscriptions.Count == 0)
        {
            subs.Children.Add(Nx.Label("Подписок пока нет. Добавьте URL подписки по HTTPS или выберите источник в Магазине.", 12, Nx.Muted, wrap: true));
        }
        foreach (var subscription in _snapshot.Subscriptions.OrderByDescending(x => x.Pinned))
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
            var info = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
            info.Children.Add(Nx.Label(subscription.Name, 14, Nx.Text, FontWeight.SemiBold));
            info.Children.Add(Nx.Label($"{subscription.NodeIds.Count} серверов · обновлено {subscription.UpdatedAt.ToLocalTime():dd.MM.yyyy HH:mm}", 10, Nx.Muted));
            Grid.SetColumn(info, 0); row.Children.Add(info);
            var refresh = ActionButton("Обновить", () => RefreshSubscriptionAsync(subscription), false, compact: true);
            Grid.SetColumn(refresh, 1); row.Children.Add(refresh);
            var remove = ActionButton("Удалить", () => RemoveSubscription(subscription), false, compact: true);
            Grid.SetColumn(remove, 2); row.Children.Add(remove);
            subs.Children.Add(Nx.Card(row, padding: 14));
        }
        _pageHost.Children.Add(Nx.Card(subs));
    }

    private void RenderServerList(StackPanel list)
    {
        list.Children.Clear();
        var nodesQuery = _snapshot.Nodes.Where(n => string.IsNullOrWhiteSpace(_serverSearch) ||
            n.Name.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
            n.Host.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
            n.Protocol.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase));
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
        if (nodes.Count == 0)
        {
            var empty = new StackPanel { Spacing = 6 };
            empty.Children.Add(Nx.Label(_snapshot.Nodes.Count == 0 ? "Список серверов пуст" : "Ничего не найдено", 17, Nx.Text, FontWeight.SemiBold));
            empty.Children.Add(Nx.Label("Добавьте конфигурацию из буфера обмена, файла или подписки.", 12, Nx.Muted, wrap: true));
            list.Children.Add(Nx.Card(empty));
            return;
        }
        foreach (var node in nodes)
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
            else if (_probeSummaries.TryGetValue(node.Id, out var probeSummary))
                text.Children.Add(Nx.Label(probeSummary, 10, probeSummary.StartsWith("Ошибка", StringComparison.OrdinalIgnoreCase) || probeSummary.Contains("недоступен", StringComparison.OrdinalIgnoreCase) || probeSummary.Contains("Таймаут", StringComparison.OrdinalIgnoreCase) ? Nx.Red : Nx.Muted, maxLines: 2, ellipsis: true));
            if (selected) text.Children.Add(Nx.Pill("ВЫБРАН", Nx.Cyan));
            Grid.SetColumn(text, 1); grid.Children.Add(text);

            var controls = new StackPanel { Spacing = 6, Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            controls.Children.Add(ActionButton(selected ? "Выбран" : "Выбрать", () => SelectNode(node), selected, compact: true));
            controls.Children.Add(ActionButton("Пинг", () => ProbeNodeFromListAsync(node), false, compact: true));
            controls.Children.Add(ActionButton(node.Favorite ? "★" : "☆", () => ToggleFavorite(node), false, compact: true));
            controls.Children.Add(ActionButton("⋯", () => ShowNodeActionsAsync(node), false, compact: true));
            Grid.SetColumn(controls, 2); grid.Children.Add(controls);

            var border = Nx.Card(grid, onClick: () => SelectNode(node), borderColor: selected ? Nx.Violet : Nx.Line, padding: 14);
            list.Children.Add(border);
        }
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
        _pageHost.Children.Add(Heading("Магазин", "Каталог публичных подписок и внешних VPN-сервисов"));
        _pageHost.Children.Add(Card(new StackPanel { Spacing = 6, Children =
        {
            Pill("БЕСПЛАТНЫЕ ИСТОЧНИКИ", Cyan),
            new TextBlock { Text = "Публичные списки конфигураций", FontSize = 19, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) },
            new TextBlock { Text = "Источники перенесены из каталога Android-клиента. Перед добавлением проверяйте конфигурации и доверяйте только тем подпискам, происхождение которых вам известно.", FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap }
        }}));
        foreach (var profile in StoreCatalog.FreeProfiles)
        {
            var group = new StackPanel { Spacing = 9 };
            var top = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            var info = new StackPanel { Spacing = 3 };
            info.Children.Add(new TextBlock { Text = profile.Owner, FontSize = 16, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
            info.Children.Add(new TextBlock { Text = profile.Repository, FontSize = 10, Foreground = Brush(Cyan) });
            Grid.SetColumn(info, 0); top.Children.Add(info);
            var count = Pill($"{profile.Feeds.Count} списков", Violet);
            Grid.SetColumn(count, 1); top.Children.Add(count);
            group.Children.Add(top);
            group.Children.Add(new TextBlock { Text = profile.Description, FontSize = 11, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
            foreach (var feed in profile.Feeds)
            {
                var feedRow = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
                var feedInfo = new StackPanel { Spacing = 2 };
                feedInfo.Children.Add(new TextBlock { Text = feed.Title, FontSize = 12, Foreground = Brush(Ink), FontWeight = FontWeight.SemiBold });
                if (!string.IsNullOrWhiteSpace(feed.Note)) feedInfo.Children.Add(new TextBlock { Text = feed.Note, FontSize = 10, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
                Grid.SetColumn(feedInfo, 0); feedRow.Children.Add(feedInfo);
                var add = ActionButton("Добавить", () => AddSubscriptionAsync(feed.Title, feed.Url), true, compact: true);
                Grid.SetColumn(add, 1); feedRow.Children.Add(add);
                group.Children.Add(feedRow);
            }
            _pageHost.Children.Add(Card(group, 16));
        }
        _pageHost.Children.Add(SectionTitle("ПЛАТНЫЕ И ВНЕШНИЕ СЕРВИСЫ"));
        foreach (var offer in StoreCatalog.PaidOffers)
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            var detail = new StackPanel { Spacing = 3, Children =
            {
                new TextBlock { Text = offer.Title, Foreground = Brush(Ink), FontSize = 14, FontWeight = FontWeight.SemiBold },
                new TextBlock { Text = offer.Note, Foreground = Brush(Muted), FontSize = 11 }
            }};
            row.Children.Add(detail);
            var open = ActionButton("Открыть ↗", () => OpenExternal(offer.Url), false, compact: true);
            Grid.SetColumn(open, 1); row.Children.Add(open);
            _pageHost.Children.Add(Card(row, 14));
        }
    }

    private void BuildRoutesPage()
    {
        _pageHost.Children.Add(Heading("Маршруты", "Настройте, какой трафик идёт через VPN, напрямую или блокируется"));
        var note = new TextBlock { Text = "Правила применяются к Windows TUN через sing-box. Android-фильтры по package name на Windows не переносятся; используйте имена исполняемых процессов (.exe).", FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap };
        _pageHost.Children.Add(Card(note));
        var routingMode = SettingsChoice("Область применения VPN", ["all", "include", "exclude"], _snapshot.Settings.RoutingMode, async value =>
        {
            _snapshot.Settings.RoutingMode = value;
            await SaveSettingsAndNotify("Маршрутизация");
        });
        _pageHost.Children.Add(Card(routingMode));
        var selectedProcesses = RuleEditor("Только выбранные процессы (.exe)", _snapshot.Settings.SelectedPackages);
        var directDomains = RuleEditor("Напрямую · домены", _snapshot.Settings.DirectDomains);
        var proxyDomains = RuleEditor("Через VPN · домены", _snapshot.Settings.ProxyDomains);
        var blockedDomains = RuleEditor("Блокировать · домены", _snapshot.Settings.BlockedDomains);
        var directIp = RuleEditor("Напрямую · IP / CIDR", _snapshot.Settings.DirectIpCidrs);
        var blockedIp = RuleEditor("Блокировать · IP / CIDR", _snapshot.Settings.BlockedIpCidrs);
        var directProcess = RuleEditor("Напрямую · процессы (.exe)", _snapshot.Settings.DirectProcessNames);
        var proxyProcess = RuleEditor("Через VPN · процессы (.exe)", _snapshot.Settings.ProxyProcessNames);
        var blockedProcess = RuleEditor("Блокировать · процессы (.exe)", _snapshot.Settings.BlockedProcessNames);
        _pageHost.Children.Add(selectedProcesses.Card);
        _pageHost.Children.Add(directDomains.Card);
        _pageHost.Children.Add(proxyDomains.Card);
        _pageHost.Children.Add(blockedDomains.Card);
        _pageHost.Children.Add(directIp.Card);
        _pageHost.Children.Add(blockedIp.Card);
        _pageHost.Children.Add(directProcess.Card);
        _pageHost.Children.Add(proxyProcess.Card);
        _pageHost.Children.Add(blockedProcess.Card);
        _pageHost.Children.Add(ActionButton("Сохранить правила маршрутизации", async () =>
        {
            _snapshot.Settings.SelectedPackages = ParseLines(selectedProcesses.Input.Text);
            _snapshot.Settings.DirectDomains = ParseLines(directDomains.Input.Text);
            _snapshot.Settings.ProxyDomains = ParseLines(proxyDomains.Input.Text);
            _snapshot.Settings.BlockedDomains = ParseLines(blockedDomains.Input.Text);
            _snapshot.Settings.DirectIpCidrs = ParseLines(directIp.Input.Text);
            _snapshot.Settings.BlockedIpCidrs = ParseLines(blockedIp.Input.Text);
            _snapshot.Settings.DirectProcessNames = ParseLines(directProcess.Input.Text);
            _snapshot.Settings.ProxyProcessNames = ParseLines(proxyProcess.Input.Text);
            _snapshot.Settings.BlockedProcessNames = ParseLines(blockedProcess.Input.Text);
            await SaveSettingsAndNotify("Маршрутизация", "Правила сохранены.");
            await ShowMessageAsync("Маршруты", "Правила сохранены.");
        }, true));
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
        "all" when context == "Фильтр по задержке" => "Все", "fast" => "≤100 мс", "medium" => "101–200 мс", "slow" => ">200 мс", "untested" => "Без замера",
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
        var root = SettingsSection("Статистика", "Состояние текущего клиента и доступные данные");
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), RowDefinitions = new RowDefinitions("Auto,Auto") };
        AddStat(grid, 0, "Серверы", _snapshot.Nodes.Count.ToString());
        AddStat(grid, 1, "Подписки", _snapshot.Subscriptions.Count.ToString());
        AddStat(grid, 0, "Состояние", _engineStatus.State switch { TunnelState.Running => "ONLINE", TunnelState.Starting => "START", TunnelState.Reconnecting => "RETRY", TunnelState.Failed => "ERROR", _ => "OFFLINE" });
        AddStat(grid, 1, "Выбранный сервер", SelectedNode()?.Name ?? "Не выбран");
        Grid.SetRow(grid.Children[2], 1); Grid.SetRow(grid.Children[3], 1);
        root.Children.Add(Card(grid));
        root.Children.Add(Card(Nx.Column(8,
            Nx.Label("Текущая скорость и объём трафика", 14, Nx.Text, FontWeight.SemiBold),
            Nx.Label("Онлайн-график входящего и исходящего трафика находится на главном экране и обновляется во время активного TUN-сеанса. Исторический график после перезапуска Windows-клиент пока не хранит.", 12, Nx.Muted, wrap: true),
            ActionButton("Открыть главный экран", () => Navigate("home"), true))));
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
        behaviour.Children.Add(SettingToggle("Разрешать небезопасные TLS-сертификаты подписок", "Отключает проверку сертификатов при загрузке подписок. Используйте только для доверенного источника.", settings.AllowInsecureSubscriptionCertificates, async v => { settings.AllowInsecureSubscriptionCertificates = v; await SaveSettingsAndNotify("Подписки"); }));
        root.Children.Add(Card(behaviour));

        var sub = new StackPanel { Spacing = 10 };
        sub.Children.Add(SectionTitle("ОБНОВЛЕНИЕ ПОДПИСОК"));
        var interval = SettingsInput(settings.SubscriptionRefreshIntervalMinutes.ToString(), "1440");
        var timeout = SettingsInput(settings.SubscriptionTimeoutSeconds.ToString(), "15");
        var agent = SettingsInput(settings.SubscriptionUserAgent, "TornexVPN/1.1.1 Windows");
        sub.Children.Add(Nx.Label("Интервал автообновления, минут", 11, Nx.Muted)); sub.Children.Add(interval);
        sub.Children.Add(Nx.Label("Таймаут запроса, секунд", 11, Nx.Muted)); sub.Children.Add(timeout);
        sub.Children.Add(Nx.Label("User-Agent", 11, Nx.Muted)); sub.Children.Add(agent);
        sub.Children.Add(ActionButton("Сохранить настройки подписок", async () =>
        {
            if (int.TryParse(interval.Text, out var i)) settings.SubscriptionRefreshIntervalMinutes = Math.Clamp(i, 30, 43800);
            if (int.TryParse(timeout.Text, out var t)) settings.SubscriptionTimeoutSeconds = Math.Clamp(t, 5, 60);
            settings.SubscriptionUserAgent = string.IsNullOrWhiteSpace(agent.Text) ? "TornexVPN/1.1.1 Windows" : agent.Text.Trim();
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

    private void RemoveSubscription(SubscriptionProfile subscription)
    {
        _snapshot.Subscriptions.Remove(subscription);
        foreach (var node in _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id).ToList())
            node.SubscriptionId = null;
        _ = SaveSnapshotAsync();
        RenderCurrentPage();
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

    private async Task RefreshSubscriptionsOnLaunchAsync()
    {
        if (!_snapshot.Settings.AutoRefreshOnLaunch) return;
        foreach (var subscription in _snapshot.Subscriptions.Where(x => x.Enabled).ToList())
        {
            try
            {
                var result = await _subscriptions.FetchAsync(subscription.Url, _snapshot.Settings.SubscriptionTimeoutSeconds);
                var oldNodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id).ToList();
                var capacity = Math.Max(0, 2000 - (_snapshot.Nodes.Count - oldNodes.Count));
                var replacement = result.Profiles.Take(capacity).ToList();
                foreach (var old in oldNodes) _snapshot.Nodes.Remove(old);
                foreach (var node in replacement)
                {
                    node.SubscriptionId = subscription.Id;
                    _snapshot.Nodes.Add(node);
                }
                subscription.NodeIds = replacement.Select(n => n.Id).ToList();
                subscription.UpdatedAt = result.DownloadedAt;
                subscription.Usage = ParseSubscriptionUsage(result.UserInfo);
                subscription.WebPageUrl = ParseSubscriptionWebPageUrl(result.WebPageUrl);
                if (_snapshot.SelectedNodeId is not null && oldNodes.Any(n => n.Id == _snapshot.SelectedNodeId))
                    _snapshot.SelectedNodeId = replacement.FirstOrDefault()?.Id;
            }
            catch (Exception ex)
            {
                _messageLine.Text = $"Автообновление «{subscription.Name}»: {ex.Message}";
            }
        }
        await SaveSnapshotAsync();
        RenderCurrentPage();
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
            var result = await _subscriptions.FetchAsync(url, _snapshot.Settings.SubscriptionTimeoutSeconds);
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
            var result = await _subscriptions.FetchAsync(subscription.Url, _snapshot.Settings.SubscriptionTimeoutSeconds);
            var oldNodes = _snapshot.Nodes.Where(n => n.SubscriptionId == subscription.Id).ToList();
            var replacement = result.Profiles.Take(2000 - (_snapshot.Nodes.Count - oldNodes.Count)).ToList();
            foreach (var old in oldNodes) _snapshot.Nodes.Remove(old);
            foreach (var node in replacement) { node.SubscriptionId = subscription.Id; _snapshot.Nodes.Add(node); }
            subscription.NodeIds = replacement.Select(n => n.Id).ToList();
            subscription.UpdatedAt = result.DownloadedAt;
            subscription.Usage = ParseSubscriptionUsage(result.UserInfo);
            subscription.WebPageUrl = ParseSubscriptionWebPageUrl(result.WebPageUrl);
            if (_snapshot.SelectedNodeId is not null && oldNodes.Any(n => n.Id == _snapshot.SelectedNodeId))
                _snapshot.SelectedNodeId = replacement.FirstOrDefault()?.Id;
            await SaveSnapshotAsync();
            await ShowMessageAsync("Подписка обновлена", $"Получено серверов: {replacement.Count}.");
            Navigate("servers");
        }
        catch (Exception ex) { await ShowMessageAsync("Обновление подписки", ex.Message); }
        finally { _busy = false; }
    }

    private async Task ShowNodeActionsAsync(NodeProfile node)
    {
        var action = await ChooseAsync($"Сервер: {node.Name}", ["Подключить к этому серверу", "Переименовать", "Удалить"]);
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
            var confirm = await ChooseAsync("Удалить сервер?", ["Удалить", "Отмена"]);
            if (confirm == 0)
            {
                _snapshot.Nodes.Remove(node);
                if (_snapshot.SelectedNodeId == node.Id) _snapshot.SelectedNodeId = _snapshot.Nodes.FirstOrDefault()?.Id;
                foreach (var sub in _snapshot.Subscriptions) sub.NodeIds.Remove(node.Id);
                await SaveSnapshotAsync(); RenderCurrentPage();
            }
        }
    }

    private async Task AutoSelectServerAsync()
    {
        if (_autoSelectRunning) return;
        if (_snapshot.Nodes.Count == 0) { await ShowMessageAsync("Нет серверов", "Сначала импортируйте профили."); return; }
        if (_snapshot.Settings.PingMethod is "proxy_get" or "proxy_head")
        {
            await ShowMessageAsync("Автовыбор сервера", "Proxy GET/HEAD измеряет активный туннель, а не отдельные узлы. Для автовыбора выберите TCP или ICMP в настройках проверки.");
            return;
        }
        if (!_snapshot.Settings.AutoPingServers)
        {
            var first = _snapshot.Nodes.OrderByDescending(x => x.Favorite).ThenBy(x => x.Name).First();
            _snapshot.SelectedNodeId = first.Id;
            await SaveSnapshotAsync();
            await ShowMessageAsync("Сервер выбран", $"{first.Name}\nАвтоматическая проверка отключена в настройках.");
            RenderCurrentPage();
            return;
        }
        var candidates = _snapshot.Nodes.Take(60).ToList();
        _autoSelectRunning = true; _autoSelectProgress = 0; _autoSelectTotal = candidates.Count;
        RenderCurrentPage();
        var results = new List<(NodeProfile Node, long Ms)>();
        try
        {
            foreach (var batch in candidates.Chunk(6))
            {
                _autoSelectProgress += batch.Length;
                RenderCurrentPage();
                var batchResults = await Task.WhenAll(batch.Select(async node =>
                {
                    var result = await ProbeNodeAsync(node, _snapshot.Settings);
                    return (Node: node, Result: result);
                }));
                foreach (var item in batchResults)
                {
                    item.Node.LastLatencyMs = item.Result.Milliseconds;
                    _probeSummaries[item.Node.Id] = item.Result.Summary;
                    if (item.Result.Milliseconds is > 0) results.Add((item.Node, item.Result.Milliseconds.Value));
                }
            }
        }
        finally { _autoSelectRunning = false; }
        var fastest = results.OrderBy(x => x.Ms).FirstOrDefault();
        if (fastest.Node is null)
        {
            var methodLabel = _snapshot.Settings.PingMethod.Equals("icmp", StringComparison.OrdinalIgnoreCase) ? "ICMP" : "TCP";
            await ShowMessageAsync("Автовыбор", $"Не удалось получить успешный {methodLabel}-ответ ни от одного сервера. Для UDP-протоколов при TCP-методе выполняется только DNS-проверка.");
        }
        else
        {
            _snapshot.SelectedNodeId = fastest.Node.Id;
            _probePingMs = fastest.Ms;
            await SaveSnapshotAsync();
            var methodLabel = _snapshot.Settings.PingMethod.Equals("icmp", StringComparison.OrdinalIgnoreCase) ? "ICMP" : "TCP";
            await ShowMessageAsync("Сервер выбран", $"{fastest.Node.Name}\n{methodLabel}: {fastest.Ms} мс\n\nЭто проверка доступности узла, а не измерение скорости VPN-трафика.");
        }
        RenderCurrentPage();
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
        Dispatcher.UIThread.Post(() => { _engineStatus = status; UpdateGlobalStatus(); RenderCurrentPage(); });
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
        return ActionButton(text, () => _ = onClick(), primary, compact);
    }

    private static Control Center(Control child) => new Grid { HorizontalAlignment = HorizontalAlignment.Center, Children = { child } };
    private static IBrush Brush(Color color) => new SolidColorBrush(color);
}
