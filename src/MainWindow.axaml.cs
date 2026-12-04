using System.Diagnostics;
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

namespace TornexVPN.Desktop;

public sealed partial class MainWindow : Window
{
    private static readonly Color Bg = Color.Parse("#07080D");
    private static readonly Color Surface = Color.Parse("#11131C");
    private static readonly Color SurfaceHigh = Color.Parse("#181B27");
    private static readonly Color Line = Color.Parse("#242839");
    private static readonly Color Ink = Color.Parse("#F2F3F8");
    private static readonly Color Muted = Color.Parse("#8A90A6");
    private static readonly Color Violet = Color.Parse("#8B7BFF");
    private static readonly Color Cyan = Color.Parse("#22D3EE");
    private static readonly Color Green = Color.Parse("#34D399");
    private static readonly Color Amber = Color.Parse("#FBBF24");
    private static readonly Color Red = Color.Parse("#FB7185");

    private readonly SecureProfileStore _store;
    private readonly SingBoxEngine _engine;
    private readonly SubscriptionClient _subscriptions = new();
    private readonly AppSnapshot _snapshot;
    private readonly StackPanel _pageHost = new() { Spacing = 16 };
    private readonly StackPanel _navHost = new() { Spacing = 8 };
    private readonly TextBlock _globalStatus = new() { FontSize = 11, FontWeight = FontWeight.SemiBold };
    private readonly TextBlock _messageLine = new() { FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap };
    private readonly Dictionary<string, Button> _navButtons = new(StringComparer.Ordinal);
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

    public Task RefreshSubscriptionsAfterStartupAsync() => RefreshSubscriptionsOnLaunchAsync();

    private void BuildShell()
    {
        StartupLog.Write("BuildShell: этап A — создание корневой сетки.");
        var root = new Grid
        {
            Background = Brush(Bg),
            ColumnDefinitions = new ColumnDefinitions
            {
                new ColumnDefinition(88, GridUnitType.Pixel),
                new ColumnDefinition(1, GridUnitType.Star)
            }
        };

        StartupLog.Write("BuildShell: этап B — корневая сетка создана; подготовка логотипа.");
        var railContent = new StackPanel { Spacing = 7, Margin = new Thickness(5, 10, 5, 10) };
        StartupLog.Write("BuildShell: перед декодированием логотипа.");
        var logoImage = LoadLogo();
        StartupLog.Write($"BuildShell: логотип обработан (есть изображение: {logoImage is not null}).");
        var logo = new Border
        {
            Width = 48, Height = 48, CornerRadius = new CornerRadius(15),
            Background = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = [new GradientStop(Violet, 0), new GradientStop(Cyan, 1)]
            },
            Child = new Image { Source = logoImage, Width = 34, Height = 34, Stretch = Stretch.Uniform }
        };
        railContent.Children.Add(Center(logo));
        railContent.Children.Add(new Border { Height = 1, Background = Brush(Line), Margin = new Thickness(5, 6, 5, 7) });
        _navHost.HorizontalAlignment = HorizontalAlignment.Stretch;
        foreach (var (id, icon, title) in new[]
        {
            ("home", "⌂", "Главная"), ("servers", "◎", "Серверы"), ("store", "▦", "Магазин"),
            ("routes", "⇄", "Маршруты"), ("settings", "⚙", "Настройки")
        })
        {
            var button = new Button
            {
                Height = 58,
                Padding = new Thickness(3),
                HorizontalContentAlignment = HorizontalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center,
                Background = Brush(Color.Parse("#2E8B7BFF")),
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Content = new StackPanel
                {
                    Spacing = 3,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    Children =
                    {
                        new TextBlock { Text = icon, FontSize = 22, HorizontalAlignment = HorizontalAlignment.Center, Foreground = Brush(Ink) },
                        new TextBlock { Text = title, FontSize = 9, HorizontalAlignment = HorizontalAlignment.Center, Foreground = Brush(Muted) }
                    }
                }
            };
            button.Click += (_, _) => Navigate(id);
            _navButtons[id] = button;
            _navHost.Children.Add(button);
        }
        railContent.Children.Add(_navHost);
        StartupLog.Write("BuildShell: этап C — панель навигации создана.");
        var rail = new Border
        {
            Background = Brush(Color.Parse("#F2141622")),
            BorderBrush = Brush(Line),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(24),
            Margin = new Thickness(5, 10, 5, 10),
            Child = new ScrollViewer { Content = railContent, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }
        };
        Grid.SetColumn(rail, 0);
        root.Children.Add(rail);
        StartupLog.Write("BuildShell: этап D — боковая панель добавлена.");

        var content = new Grid { RowDefinitions = new RowDefinitions { new RowDefinition(GridLength.Auto), new RowDefinition(1, GridUnitType.Star) } };
        var header = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) },
            Margin = new Thickness(28, 18, 28, 12)
        };
        var brand = new StackPanel { Spacing = 2 };
        brand.Children.Add(new TextBlock { Text = "Tornex", FontSize = 19, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        brand.Children.Add(new TextBlock { Text = "SECURE CONNECTION · WINDOWS", FontSize = 9, LetterSpacing = 1.5, Foreground = Brush(Muted) });
        header.Children.Add(brand);
        var statusPill = new Border
        {
            Background = Brush(SurfaceHigh), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(40), Padding = new Thickness(12, 7), VerticalAlignment = VerticalAlignment.Center,
            Child = _globalStatus
        };
        Grid.SetColumn(statusPill, 1);
        header.Children.Add(statusPill);
        content.Children.Add(header);

        var scroll = new ScrollViewer
        {
            Content = _pageHost,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Margin = new Thickness(28, 4, 28, 24)
        };
        Grid.SetRow(scroll, 1);
        content.Children.Add(scroll);
        Grid.SetColumn(content, 1);
        root.Children.Add(content);
        StartupLog.Write("BuildShell: этап E — центральная область добавлена.");
        Content = root;
        StartupLog.Write("BuildShell: этап F — корневое содержимое назначено; построение главной страницы.");
        Navigate("home");
        StartupLog.Write("BuildShell: этап G — главная страница построена; обновление статуса.");
        UpdateGlobalStatus();
        StartupLog.Write("BuildShell: этап H — завершено.");
    }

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
        foreach (var pair in _navButtons)
        {
            pair.Value.Background = Brush(pair.Key == page ? Color.Parse("#2E8B7BFF") : Colors.Transparent);
            pair.Value.BorderBrush = Brushes.Transparent;
        }
        _pageHost.Children.Clear();
        switch (page)
        {
            case "servers": BuildServersPage(); break;
            case "store": BuildStorePage(); break;
            case "routes": BuildRoutesPage(); break;
            case "settings": BuildSettingsPage(); break;
            default:
                StartupLog.Write("Navigate: вызов BuildHomePage.");
                BuildHomePage();
                StartupLog.Write("Navigate: BuildHomePage завершён.");
                break;
        }
        StartupLog.Write($"Navigate: раздел '{page}' построен; элементов: {_pageHost.Children.Count}.");
    }

    private void BuildHomePage()
    {
        var selected = SelectedNode();
        var statusTitle = _engineStatus.State switch
        {
            TunnelState.Running => "Защищённое соединение активно",
            TunnelState.Starting => "Подключаемся к серверу…",
            TunnelState.Reconnecting => "Переподключение…",
            TunnelState.Failed => "Не удалось подключиться",
            _ => "Ваш интернет под контролем"
        };
        var statusColor = _engineStatus.State switch
        {
            TunnelState.Running => Green,
            TunnelState.Starting or TunnelState.Reconnecting => Amber,
            TunnelState.Failed => Red,
            _ => Violet
        };

        _pageHost.Children.Add(Heading("Главная", "Управляйте подключением и выбранным сервером"));
        var heroGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) },
            RowDefinitions = new RowDefinitions { new RowDefinition(GridLength.Auto), new RowDefinition(GridLength.Auto) }
        };
        var heroInfo = new StackPanel { Spacing = 10, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 4, 22, 8) };
        heroInfo.Children.Add(Pill(_engineStatus.State == TunnelState.Running ? "ONLINE" : _engineStatus.State == TunnelState.Failed ? "ERROR" : _engineStatus.State == TunnelState.Starting ? "WAIT" : "OFFLINE", statusColor));
        heroInfo.Children.Add(new TextBlock { Text = statusTitle, FontSize = 25, FontWeight = FontWeight.Bold, Foreground = Brush(Ink), TextWrapping = TextWrapping.Wrap });
        heroInfo.Children.Add(new TextBlock { Text = _engineStatus.Message, FontSize = 13, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap, MaxWidth = 540 });
        if (!string.IsNullOrWhiteSpace(_startupError))
            heroInfo.Children.Add(new TextBlock { Text = "Хранилище: " + _startupError, FontSize = 12, Foreground = Brush(Red), TextWrapping = TextWrapping.Wrap });
        var selectedText = selected is null ? "Сервер не выбран" : $"{selected.Name}  ·  {selected.EndpointLabel}";
        heroInfo.Children.Add(new TextBlock { Text = selectedText, FontSize = 12, Foreground = Brush(Cyan), TextWrapping = TextWrapping.Wrap });
        Grid.SetColumn(heroInfo, 0);
        heroGrid.Children.Add(heroInfo);

        var power = new Button
        {
            Width = 154, Height = 154, CornerRadius = new CornerRadius(80),
            Background = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = [new GradientStop(_engineStatus.State == TunnelState.Running ? Green : Violet, 0), new GradientStop(Cyan, 1)]
            },
            BorderThickness = new Thickness(0),
            Content = new StackPanel { Spacing = 4, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                Children =
                {
                    new TextBlock { Text = "⏻", FontSize = 52, Foreground = Brush(Color.Parse("#0B0820")), HorizontalAlignment = HorizontalAlignment.Center },
                    new TextBlock { Text = _engineStatus.State == TunnelState.Running ? "ОТКЛЮЧИТЬ" : "ПОДКЛЮЧИТЬ", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = Brush(Color.Parse("#0B0820")), HorizontalAlignment = HorizontalAlignment.Center }
                } }
        };
        power.Click += async (_, _) => await ToggleConnectionAsync();
        Grid.SetColumn(power, 1);
        heroGrid.Children.Add(power);
        var hero = Card(heroGrid, 24);
        hero.BorderBrush = Brush(statusColor == Violet ? Line : statusColor);
        _pageHost.Children.Add(hero);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        actions.Children.Add(ActionButton("⚡  Автовыбор быстрого сервера", AutoSelectServerAsync, false));
        actions.Children.Add(ActionButton("＋  Добавить сервер", () => Navigate("servers"), false));
        _pageHost.Children.Add(actions);

        if (selected is not null)
        {
            var selectedCard = new StackPanel { Spacing = 12 };
            var head = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            head.Children.Add(SectionTitle("ВЫБРАННЫЙ СЕРВЕР"));
            var edit = ActionButton("Все серверы  →", () => Navigate("servers"), false, compact: true);
            Grid.SetColumn(edit, 1); head.Children.Add(edit); selectedCard.Children.Add(head);
            var nodeRow = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(GridLength.Auto), new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            nodeRow.Children.Add(ProtocolBadge(selected.Protocol));
            var details = new StackPanel { Spacing = 4, Margin = new Thickness(12, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
            details.Children.Add(new TextBlock { Text = selected.Name, FontSize = 16, FontWeight = FontWeight.SemiBold, Foreground = Brush(Ink) });
            details.Children.Add(new TextBlock { Text = selected.EndpointLabel, FontSize = 12, Foreground = Brush(Muted) });
            Grid.SetColumn(details, 1); nodeRow.Children.Add(details);
            var select = ActionButton("Выбрать", () => Navigate("servers"), false, compact: true);
            Grid.SetColumn(select, 2); nodeRow.Children.Add(select);
            selectedCard.Children.Add(nodeRow);
            _pageHost.Children.Add(Card(selectedCard));
        }
        else
        {
            _pageHost.Children.Add(Card(new StackPanel { Spacing = 10, Children =
            {
                new TextBlock { Text = "Пока нет серверов", FontSize = 19, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) },
                new TextBlock { Text = "Импортируйте ссылку VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS или sing-box JSON.", FontSize = 13, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap },
                ActionButton("Импортировать конфигурацию", ImportFromClipboardAsync, true)
            }}));
        }

        var stats = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(1, GridUnitType.Star) } };
        AddStat(stats, 0, "Серверы", _snapshot.Nodes.Count.ToString());
        AddStat(stats, 1, "Подписки", _snapshot.Subscriptions.Count.ToString());
        AddStat(stats, 2, "Избранное", _snapshot.Nodes.Count(n => n.Favorite).ToString());
        _pageHost.Children.Add(stats);

        var traffic = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(1, GridUnitType.Star) } };
        var download = Card(new StackPanel { Spacing = 5, Children =
        {
            new TextBlock { Text = "↓  ЗАГРУЗКА", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = Brush(Cyan) },
            new TextBlock { Text = "—", FontSize = 25, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) },
            new TextBlock { Text = "Счётчик трафика ещё не подключён", FontSize = 10, Foreground = Brush(Muted) }
        }});
        traffic.Children.Add(download);
        var upload = Card(new StackPanel { Spacing = 5, Children =
        {
            new TextBlock { Text = "↑  ОТДАЧА", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = Brush(Violet) },
            new TextBlock { Text = "—", FontSize = 25, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) },
            new TextBlock { Text = "Счётчик трафика ещё не подключён", FontSize = 10, Foreground = Brush(Muted) }
        }});
        Grid.SetColumn(upload, 1); traffic.Children.Add(upload);
        _pageHost.Children.Add(traffic);

        foreach (var subscription in _snapshot.Subscriptions.Where(x => x.Enabled && x.ShowOnHome).OrderByDescending(x => x.Pinned))
        {
            var subCard = new StackPanel { Spacing = 8 };
            var subHead = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            var subInfo = new StackPanel { Spacing = 3 };
            subInfo.Children.Add(new TextBlock { Text = subscription.Name, FontSize = 14, FontWeight = FontWeight.SemiBold, Foreground = Brush(Ink) });
            subInfo.Children.Add(new TextBlock { Text = $"{subscription.NodeIds.Count} серверов · обновлено {subscription.UpdatedAt.ToLocalTime():dd.MM.yyyy HH:mm}", FontSize = 10, Foreground = Brush(Muted) });
            subHead.Children.Add(subInfo);
            if (subscription.Pinned)
            {
                var pinned = Pill("ЗАКРЕПЛЕНО", Violet);
                Grid.SetColumn(pinned, 1);
                subHead.Children.Add(pinned);
            }
            subCard.Children.Add(subHead);
            if (!string.IsNullOrWhiteSpace(subscription.Description))
                subCard.Children.Add(new TextBlock { Text = subscription.Description, FontSize = 11, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
            if (subscription.Usage is { } usage)
            {
                var usageParts = new List<string>();
                if (usage.TotalBytes is long total) usageParts.Add("Лимит " + FormatBytes(total));
                if (usage.UploadBytes is long uploaded) usageParts.Add("Отправлено " + FormatBytes(uploaded));
                if (usage.DownloadBytes is long downloaded) usageParts.Add("Получено " + FormatBytes(downloaded));
                if (usage.ExpiresAtEpochSeconds is long expiry && expiry > 0)
                {
                    try { usageParts.Add("До " + DateTimeOffset.FromUnixTimeSeconds(expiry).ToLocalTime().ToString("dd.MM.yyyy")); }
                    catch (ArgumentOutOfRangeException) { }
                }
                if (usageParts.Count > 0)
                    subCard.Children.Add(new TextBlock { Text = string.Join("  ·  ", usageParts), FontSize = 10, Foreground = Brush(Cyan), TextWrapping = TextWrapping.Wrap });
            }
            if (!string.IsNullOrWhiteSpace(subscription.WebPageUrl))
                subCard.Children.Add(ActionButton("Страница подписки ↗", () => OpenExternal(subscription.WebPageUrl!), false, compact: true));
            var subActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            subActions.Children.Add(ActionButton("Обновить", () => RefreshSubscriptionAsync(subscription), false, compact: true));
            subActions.Children.Add(ActionButton("Серверы", () => Navigate("servers"), false, compact: true));
            subCard.Children.Add(subActions);
            _pageHost.Children.Add(Card(subCard, 14));
        }

        _pageHost.Children.Add(ActionButton("Экспорт конфигурации sing-box", ExportSelectedConfigAsync, true));
        _pageHost.Children.Add(new TextBlock { Text = "Диагностика: " + _messageLine.Text, FontSize = 11, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
    }

    private void BuildServersPage()
    {
        _pageHost.Children.Add(Heading("Серверы", "Импортируйте профили и управляйте списком подключений"));
        var actions = new WrapPanel { Orientation = Orientation.Horizontal };
        actions.Children.Add(ActionButton("＋  Импорт из буфера", ImportFromClipboardAsync, true));
        actions.Children.Add(ActionButton("Импорт файла", ImportFromFileAsync, false));
        actions.Children.Add(ActionButton("Добавить подписку", AddSubscriptionDialogAsync, false));
        _pageHost.Children.Add(actions);
        var list = new StackPanel { Spacing = 10 };
        var search = new TextBox { Text = _serverSearch, PlaceholderText = "Поиск по названию, адресу или протоколу…", Padding = new Thickness(14, 11), Background = Brush(Surface), Foreground = Brush(Ink), BorderBrush = Brush(Line), BorderThickness = new Thickness(1) };
        search.TextChanged += (_, _) => { _serverSearch = search.Text ?? ""; RenderServerList(list); };
        _pageHost.Children.Add(search);
        RenderServerList(list);
        _pageHost.Children.Add(list);
        var subs = new StackPanel { Spacing = 10 };
        subs.Children.Add(SectionTitle("ПОДПИСКИ"));
        if (_snapshot.Subscriptions.Count == 0)
            subs.Children.Add(new TextBlock { Text = "Подписок пока нет. Добавьте URL подписки по HTTPS или выберите источник в Магазине.", Foreground = Brush(Muted), FontSize = 12, TextWrapping = TextWrapping.Wrap });
        foreach (var subscription in _snapshot.Subscriptions)
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Auto) } };
            var info = new StackPanel { Spacing = 3 };
            info.Children.Add(new TextBlock { Text = subscription.Name, Foreground = Brush(Ink), FontWeight = FontWeight.SemiBold });
            info.Children.Add(new TextBlock { Text = $"{subscription.NodeIds.Count} серверов · обновлено {subscription.UpdatedAt.ToLocalTime():dd.MM.yyyy HH:mm}", Foreground = Brush(Muted), FontSize = 11 });
            row.Children.Add(info);
            var refresh = ActionButton("Обновить", () => RefreshSubscriptionAsync(subscription), false, compact: true);
            Grid.SetColumn(refresh, 1); row.Children.Add(refresh);
            var remove = ActionButton("Удалить", () => RemoveSubscription(subscription), false, compact: true);
            Grid.SetColumn(remove, 2); row.Children.Add(remove);
            subs.Children.Add(Card(row, 14));
        }
        _pageHost.Children.Add(Card(subs));
    }

    private void RenderServerList(StackPanel list)
    {
        list.Children.Clear();
        var nodes = _snapshot.Nodes.Where(n => string.IsNullOrWhiteSpace(_serverSearch) ||
            n.Name.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
            n.Host.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
            n.Protocol.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase)).OrderByDescending(n => n.Favorite).ThenBy(n => n.Name).ToList();
        if (nodes.Count == 0)
        {
            list.Children.Add(Card(new StackPanel { Spacing = 6, Children =
            {
                new TextBlock { Text = _snapshot.Nodes.Count == 0 ? "Список серверов пуст" : "Ничего не найдено", FontSize = 17, FontWeight = FontWeight.SemiBold, Foreground = Brush(Ink) },
                new TextBlock { Text = "Добавьте конфигурацию из буфера обмена, файла или подписки.", FontSize = 12, Foreground = Brush(Muted) }
            }}));
            return;
        }
        foreach (var node in nodes)
        {
            var selected = node.Id == _snapshot.SelectedNodeId;
            var grid = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(GridLength.Auto), new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
            grid.Children.Add(ProtocolBadge(node.Protocol));
            var text = new StackPanel { Spacing = 4, Margin = new Thickness(12, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children =
            {
                new TextBlock { Text = node.Name, FontSize = 14, FontWeight = FontWeight.SemiBold, Foreground = Brush(Ink), TextTrimming = TextTrimming.CharacterEllipsis },
                node.Favorite ? Pill("★", Amber) : new TextBlock { Text = "" }
            }});
            text.Children.Add(new TextBlock { Text = $"{node.EndpointLabel}  ·  {node.Protocol}", FontSize = 11, Foreground = Brush(Muted) });
            if (selected) text.Children.Add(Pill("ВЫБРАН", Cyan));
            Grid.SetColumn(text, 1); grid.Children.Add(text);
            var controls = new StackPanel { Spacing = 6, Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            controls.Children.Add(ActionButton(selected ? "Выбран" : "Выбрать", () => SelectNode(node), selected, compact: true));
            controls.Children.Add(ActionButton(node.Favorite ? "★" : "☆", () => ToggleFavorite(node), false, compact: true));
            controls.Children.Add(ActionButton("⋯", () => ShowNodeActionsAsync(node), false, compact: true));
            Grid.SetColumn(controls, 2); grid.Children.Add(controls);
            var border = Card(grid, 14);
            border.BorderBrush = Brush(selected ? Violet : Line);
            list.Children.Add(border);
        }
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
        var directDomains = RuleEditor("Напрямую · домены", _snapshot.Settings.DirectDomains);
        var proxyDomains = RuleEditor("Через VPN · домены", _snapshot.Settings.ProxyDomains);
        var blockedDomains = RuleEditor("Блокировать · домены", _snapshot.Settings.BlockedDomains);
        var directIp = RuleEditor("Напрямую · IP / CIDR", _snapshot.Settings.DirectIpCidrs);
        var blockedIp = RuleEditor("Блокировать · IP / CIDR", _snapshot.Settings.BlockedIpCidrs);
        var directProcess = RuleEditor("Напрямую · процессы (.exe)", _snapshot.Settings.DirectProcessNames);
        var proxyProcess = RuleEditor("Через VPN · процессы (.exe)", _snapshot.Settings.ProxyProcessNames);
        var blockedProcess = RuleEditor("Блокировать · процессы (.exe)", _snapshot.Settings.BlockedProcessNames);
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
            _snapshot.Settings.DirectDomains = ParseLines(directDomains.Input.Text);
            _snapshot.Settings.ProxyDomains = ParseLines(proxyDomains.Input.Text);
            _snapshot.Settings.BlockedDomains = ParseLines(blockedDomains.Input.Text);
            _snapshot.Settings.DirectIpCidrs = ParseLines(directIp.Input.Text);
            _snapshot.Settings.BlockedIpCidrs = ParseLines(blockedIp.Input.Text);
            _snapshot.Settings.DirectProcessNames = ParseLines(directProcess.Input.Text);
            _snapshot.Settings.ProxyProcessNames = ParseLines(proxyProcess.Input.Text);
            _snapshot.Settings.BlockedProcessNames = ParseLines(blockedProcess.Input.Text);
            await SaveSnapshotAsync();
            await ShowMessageAsync("Маршруты", "Правила сохранены. Для активного туннеля переподключитесь, чтобы применить новую конфигурацию.");
        }, true));
    }

    private void BuildSettingsPage()
    {
        _pageHost.Children.Add(Heading("Настройки", "Поведение VPN-движка, DNS, подключение и резервные копии"));
        var settings = _snapshot.Settings;
        var general = new StackPanel { Spacing = 12 };
        general.Children.Add(SectionTitle("ПОДКЛЮЧЕНИЕ И МАРШРУТИЗАЦИЯ"));
        general.Children.Add(SettingToggle("Автоматическое переподключение", "Повторно запускать sing-box после неожиданного завершения ядра с увеличивающейся паузой.", settings.AutoReconnect, async v => { settings.AutoReconnect = v; await SaveSnapshotAsync(); }));
        general.Children.Add(SettingToggle("Обход локальной сети", "Частные IPv4/IPv6-сети направляются напрямую, минуя VPN.", settings.BypassLan, async v => { settings.BypassLan = v; await SaveSnapshotAsync(); }));
        general.Children.Add(SettingToggle("Определение протокола (sniffing)", "Разрешить sing-box определять домен назначения из трафика.", settings.SniffingEnabled, async v => { settings.SniffingEnabled = v; await SaveSnapshotAsync(); }));
        general.Children.Add(SettingToggle("Проверять серверы при автовыборе", "Измерять TCP-доступность узлов при нажатии «Автовыбор быстрого сервера».", settings.AutoPingServers, async v => { settings.AutoPingServers = v; await SaveSnapshotAsync(); }));
        general.Children.Add(SettingToggle("Автообновление подписок при запуске", "Обновлять включённые подписки после открытия главного окна.", settings.AutoRefreshOnLaunch, async v => { settings.AutoRefreshOnLaunch = v; await SaveSnapshotAsync(); }));
        _pageHost.Children.Add(Card(general));

        var dns = new StackPanel { Spacing = 10 };
        dns.Children.Add(SectionTitle("DNS И TUN"));
        dns.Children.Add(new TextBlock { Text = "DNS-провайдер", FontSize = 12, Foreground = Brush(Muted) });
        var dnsSelect = new ComboBox { ItemsSource = new[] { "cloudflare", "google" }, SelectedItem = settings.DnsMode, MinWidth = 180, HorizontalAlignment = HorizontalAlignment.Left };
        dns.Children.Add(dnsSelect);
        dns.Children.Add(new TextBlock { Text = "DNS strategy", FontSize = 12, Foreground = Brush(Muted) });
        var strategy = new ComboBox { ItemsSource = new[] { "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only" }, SelectedItem = settings.DnsStrategy, MinWidth = 180, HorizontalAlignment = HorizontalAlignment.Left };
        dns.Children.Add(strategy);
        dns.Children.Add(new TextBlock { Text = "MTU", FontSize = 12, Foreground = Brush(Muted) });
        var mtu = new TextBox { Text = settings.Mtu.ToString(), Width = 180, HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(10), Background = Brush(SurfaceHigh), Foreground = Brush(Ink), BorderBrush = Brush(Line) };
        dns.Children.Add(mtu);
        dns.Children.Add(ActionButton("Сохранить DNS и TUN", async () =>
        {
            settings.DnsMode = dnsSelect.SelectedItem?.ToString() == "google" ? "google" : "cloudflare";
            settings.DnsStrategy = strategy.SelectedItem?.ToString() ?? "prefer_ipv4";
            if (int.TryParse(mtu.Text, out var value)) settings.Mtu = Math.Clamp(value, 1280, 9000);
            await SaveSnapshotAsync();
            await ShowMessageAsync("Настройки сохранены", "Новые параметры будут применены при следующем подключении.");
        }, true));
        _pageHost.Children.Add(Card(dns));

        var storage = new StackPanel { Spacing = 10 };
        storage.Children.Add(SectionTitle("БЕЗОПАСНОСТЬ И РЕЗЕРВНЫЕ КОПИИ"));
        storage.Children.Add(new TextBlock { Text = "Профили зашифрованы AES-256-GCM. Ключ шифрования защищён DPAPI текущей учётной записи Windows. Резервная копия .nxb шифруется отдельным паролем.", FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        var backupButtons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        backupButtons.Children.Add(ActionButton("Экспорт .nxb", ExportBackupAsync, true));
        backupButtons.Children.Add(ActionButton("Импорт .nxb", ImportBackupAsync, false));
        storage.Children.Add(backupButtons);
        storage.Children.Add(ActionButton("Открыть журнал sing-box", () =>
        {
            Directory.CreateDirectory(_store.DataDirectory);
            if (!File.Exists(_engine.LogPath)) File.WriteAllText(_engine.LogPath, "Tornex VPN · журнал пока пуст.");
            OpenExternal(_engine.LogPath);
        }, false));
        storage.Children.Add(new TextBlock { Text = "Каталог данных: " + _store.DataDirectory, FontSize = 10, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        _pageHost.Children.Add(Card(storage));

        var about = new StackPanel { Spacing = 6 };
        about.Children.Add(SectionTitle("О ПРОГРАММЕ"));
        about.Children.Add(new TextBlock { Text = "Tornex VPN для Windows · версия 1.1.1", FontSize = 13, Foreground = Brush(Ink), FontWeight = FontWeight.SemiBold });
        about.Children.Add(new TextBlock { Text = "Windows UI: Avalonia · VPN core: sing-box 1.14.6 · Android counterpart: Kotlin / Jetpack Compose / libbox.", FontSize = 11, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        _pageHost.Children.Add(Card(about));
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

    private Control SettingToggle(string title, string description, bool initial, Func<bool, Task> changed)
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions { new ColumnDefinition(1, GridUnitType.Star), new ColumnDefinition(GridLength.Auto) } };
        var info = new StackPanel { Spacing = 3 };
        info.Children.Add(new TextBlock { Text = title, FontSize = 13, Foreground = Brush(Ink), FontWeight = FontWeight.SemiBold });
        info.Children.Add(new TextBlock { Text = description, FontSize = 11, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        grid.Children.Add(info);
        var toggle = new ToggleSwitch { IsChecked = initial, VerticalAlignment = VerticalAlignment.Center };
        toggle.IsCheckedChanged += async (_, _) => await changed(toggle.IsChecked == true);
        Grid.SetColumn(toggle, 1); grid.Children.Add(toggle);
        return grid;
    }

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
        if (_snapshot.Nodes.Count == 0) { await ShowMessageAsync("Нет серверов", "Сначала импортируйте профили."); return; }
        if (!_snapshot.Settings.AutoPingServers)
        {
            var first = _snapshot.Nodes.OrderByDescending(x => x.Favorite).ThenBy(x => x.Name).First();
            _snapshot.SelectedNodeId = first.Id;
            await SaveSnapshotAsync();
            await ShowMessageAsync("Сервер выбран", $"{first.Name}\nTCP-тест отключён в настройках.");
            RenderCurrentPage();
            return;
        }
        var results = new List<(NodeProfile Node, long Ms)>();
        foreach (var node in _snapshot.Nodes.Take(60))
        {
            if (string.IsNullOrWhiteSpace(node.Host) || node.Port is < 1 or > 65535) continue;
            try
            {
                using var client = new TcpClient();
                var started = Stopwatch.GetTimestamp();
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2.5));
                await client.ConnectAsync(node.Host, node.Port, cts.Token);
                var ms = (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                node.LastLatencyMs = ms;
                results.Add((node, ms));
            }
            catch { node.LastLatencyMs = null; }
        }
        var fastest = results.OrderBy(x => x.Ms).FirstOrDefault();
        if (fastest.Node is null) await ShowMessageAsync("Автовыбор", "Не удалось проверить доступность ни одного сервера по TCP.");
        else
        {
            _snapshot.SelectedNodeId = fastest.Node.Id;
            await SaveSnapshotAsync();
            await ShowMessageAsync("Сервер выбран", $"{fastest.Node.Name}\nTCP: {fastest.Ms} мс\n\nЭто проверка TCP-доступности узла, не измерение скорости VPN-трафика.");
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

    private async Task<string?> PromptAsync(string title, string hint, bool multiline = false, bool secret = false)
    {
        var input = new TextBox
        {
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

    private async Task<int> ChooseAsync(string title, IReadOnlyList<string> options)
    {
        var dialog = new Window { Title = title, Width = 420, Height = Math.Min(380, 150 + options.Count * 58), MinWidth = 360, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Brush(Bg), SizeToContent = SizeToContent.Height };
        var stack = new StackPanel { Margin = new Thickness(20), Spacing = 10 };
        stack.Children.Add(new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        var answer = -1;
        for (var i = 0; i < options.Count; i++)
        {
            var index = i;
            stack.Children.Add(ActionButton(options[i], () => { answer = index; dialog.Close(); }, index == 0));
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

    private static StackPanel Heading(string title, string subtitle)
    {
        var stack = new StackPanel { Spacing = 4, Margin = new Thickness(0, 4, 0, 4) };
        stack.Children.Add(new TextBlock { Text = title, FontSize = 28, FontWeight = FontWeight.Bold, Foreground = Brush(Ink) });
        stack.Children.Add(new TextBlock { Text = subtitle, FontSize = 12, Foreground = Brush(Muted), TextWrapping = TextWrapping.Wrap });
        return stack;
    }

    private static TextBlock SectionTitle(string text) => new() { Text = text.ToUpperInvariant(), FontSize = 10, FontWeight = FontWeight.SemiBold, LetterSpacing = 1.2, Foreground = Brush(Muted) };

    private static Border ProtocolBadge(string protocol) => new()
    {
        Width = 48, Height = 48, CornerRadius = new CornerRadius(14), Background = Brush(SurfaceHigh), BorderBrush = Brush(Line), BorderThickness = new Thickness(1),
        Child = new TextBlock { Text = protocol.ToUpperInvariant().Length > 4 ? protocol[..4].ToUpperInvariant() : protocol.ToUpperInvariant(), FontSize = 10, FontWeight = FontWeight.Bold, Foreground = Brush(Cyan), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
    };

    private static Border Pill(string text, Color color) => new()
    {
        CornerRadius = new CornerRadius(50), Background = new SolidColorBrush(Color.FromArgb(34, color.R, color.G, color.B)),
        Padding = new Thickness(9, 4), HorizontalAlignment = HorizontalAlignment.Left,
        Child = new TextBlock { Text = text, FontSize = 9, FontWeight = FontWeight.Bold, Foreground = Brush(color), LetterSpacing = 0.6 }
    };

    private static Border Card(Control child, double padding = 18) => new()
    {
        Background = Brush(Surface), BorderBrush = Brush(Line), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(22),
        Padding = new Thickness(padding), Child = child
    };

    private static Button CreateActionButton(string text, bool primary, bool compact)
    {
        return new Button
        {
            Content = text,
            Padding = compact ? new Thickness(10, 7) : new Thickness(16, 11),
            Margin = new Thickness(0, 0, 8, 0),
            Background = primary ? new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative), EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = [new GradientStop(Violet, 0), new GradientStop(Cyan, 1)]
            } : Brush(SurfaceHigh),
            Foreground = primary ? Brush(Color.Parse("#0B0820")) : Brush(Ink),
            BorderBrush = Brush(primary ? Violet : Line),
            BorderThickness = new Thickness(1),
            FontWeight = FontWeight.SemiBold,
            FontSize = compact ? 10 : 12,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center
        };
    }

    private static Button ActionButton(string text, Action onClick, bool primary, bool compact = false)
    {
        var button = CreateActionButton(text, primary, compact);
        button.Click += (_, _) => onClick();
        return button;
    }

    private static Button ActionButton(string text, Func<Task> onClick, bool primary, bool compact = false)
    {
        // Do not delegate through the ActionButton overloads: an expression lambda
        // returning Task can bind to Func<Task> again and recurse until StackOverflow.
        var button = CreateActionButton(text, primary, compact);
        button.Click += async (_, _) =>
        {
            try
            {
                await onClick();
            }
            catch (Exception ex)
            {
                StartupLog.Write($"Ошибка обработчика кнопки '{text}'", ex);
            }
        };
        return button;
    }

    private static Control Center(Control child) => new Grid { HorizontalAlignment = HorizontalAlignment.Center, Children = { child } };
    private static IBrush Brush(Color color) => new SolidColorBrush(color);
}
