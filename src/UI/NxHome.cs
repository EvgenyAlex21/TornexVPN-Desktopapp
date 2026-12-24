using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using TornexVPN.Desktop.Core;

namespace TornexVPN.Desktop.UI;

/// <summary>Эквивалент Android TrafficUiState.</summary>
internal sealed class TrafficUiState
{
    public bool Available { get; set; }
    public long ReceivedBytes { get; set; }
    public long SentBytes { get; set; }
    public long ReceiveBytesPerSecond { get; set; }
    public long SendBytesPerSecond { get; set; }
    public string Source { get; set; } = "none";
}

/// <summary>Все входные данные и действия экрана «Главная» (параметры Android HomeScreen).</summary>
internal sealed class HomeContext
{
    public AppSnapshot Snapshot { get; set; } = new();
    public EngineStatus Status { get; set; } = EngineStatus.Offline;
    public string Message { get; set; } = "";
    public string? DisplayNodeId { get; set; }
    public TrafficUiState Traffic { get; set; } = new();
    public string? ProbeSummary { get; set; }
    public long? SelectedPingMs { get; set; }
    public long? SelectedTunnelPingMs { get; set; }
    public long? LatencyMs { get; set; }
    public bool SelectedProbeRunning { get; set; }
    public bool AutoSelectRunning { get; set; }
    public int AutoSelectProgress { get; set; }
    public int AutoSelectTotal { get; set; }
    public bool AutoSelectAvailable { get; set; }
    public bool ScrollLongNames { get; set; }
    public string ConnectionStyle { get; set; } = "classic";
    public bool PinConnectionButton { get; set; } = true;
    public bool ShowMemoryMonitor { get; set; }
    public bool IsBusy { get; set; }
    /// <summary>Android переключается на compact в ландшафте; на ПК — при низком окне.</summary>
    public bool ForceCompact { get; set; }

    public Action OnConnect { get; set; } = () => { };
    public Action OnAutoSelect { get; set; } = () => { };
    public Action OnImport { get; set; } = () => { };
    public Action OnImportFile { get; set; } = () => { };
    public Action OnOpenServers { get; set; } = () => { };
    public Action<NodeProfile> OnOpenSelectedServer { get; set; } = _ => { };
    public Action<string> OnOpenSubscription { get; set; } = _ => { };
    public Action OnProbeSelected { get; set; } = () => { };
    public Action OnExportSelected { get; set; } = () => { };
}

/// <summary>Экран «Главная». Структура, тексты, размеры и порядок блоков — как в Android HomeScreen.</summary>
internal sealed class NxHome
{
    private static Color? _lastAccent;
    private HomeContext _ctx;
    private TextBlock? _duration;
    private TextBlock? _durationCaption;
    private TextBlock? _connectionTitle;
    private TextBlock? _connectionSubtitle;
    private TextBlock? _statusLabel;
    private Border? _statusPill;
    private PowerButton? _powerButton;
    private Button? _autoSelectButton;
    private Border? _autoSelectSurface;
    private Spinner? _autoSelectSpinner;
    private Control? _autoSelectIcon;
    private TextBlock? _autoSelectLabel;
    private Border? _selectedCardHost;
    private string? _selectedCardSignature;
    private TextBlock? _memory;
    private TextBlock? _downRate, _downTotal, _upRate, _upTotal;
    private ScrollViewer? _scrollViewer;
    public double ScrollOffset => _scrollViewer?.Offset.Y ?? 0;

    public void RestoreScrollOffset(double value)
    {
        if (_scrollViewer is null || !double.IsFinite(value)) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (_scrollViewer is null) return;
            var max = Math.Max(0, _scrollViewer.Extent.Height - _scrollViewer.Viewport.Height);
            _scrollViewer.Offset = new Vector(_scrollViewer.Offset.X, Math.Clamp(value, 0, max));
        }, DispatcherPriority.Background);
    }

    public NxHome(HomeContext ctx) => _ctx = ctx;

    private bool Connected => _ctx.Status.State == TunnelState.Running;
    private bool Paused => _ctx.Status.State == TunnelState.Paused;
    private bool Starting => _ctx.Status.State is TunnelState.Starting or TunnelState.Reconnecting;
    private bool Failed => _ctx.Status.State == TunnelState.Failed;

    public Color Accent => Connected ? Nx.Green : Starting || Paused ? Nx.Amber : Failed ? Nx.Red : Nx.Violet;

    /// <summary>Вызывается раз в секунду из окна: обновляет таймер подключения и память без пересборки.</summary>
    public void Tick()
    {
        if (_duration != null && _ctx.Status.ConnectedAt is { } since)
            _duration.Text = Nx.FormatDuration(DateTimeOffset.UtcNow - since);
        if (_memory != null)
        {
            var mb = System.Diagnostics.Process.GetCurrentProcess().WorkingSet64 / (1024 * 1024);
            _memory.Text = $"{mb} МБ";
        }
    }

    private NodeProfile? DisplayedNode => _ctx.Snapshot.Nodes.FirstOrDefault(n => n.Id == _ctx.DisplayNodeId)
        ?? _ctx.Snapshot.Nodes.FirstOrDefault(n => n.Id == _ctx.Snapshot.SelectedNodeId);

    private static string StatusText(EngineStatus status) => status.State switch
    {
        TunnelState.Running => "ONLINE",
        TunnelState.Paused => "PAUSED",
        TunnelState.Starting or TunnelState.Reconnecting => "WAIT",
        TunnelState.Failed => "ERROR",
        _ => "OFFLINE"
    };

    private static string ConnectionTitle(EngineStatus status) => status.State switch
    {
        TunnelState.Running => "Подключено",
        TunnelState.Paused => "Приостановлено",
        TunnelState.Starting or TunnelState.Reconnecting => "Подключение…",
        TunnelState.Failed => "Не удалось подключиться",
        _ => "Не подключено"
    };

    private string ConnectionSubtitle()
    {
        if (Connected) return "Системный туннель создан";
        if (Paused) return "VPN остановлен временно. Нажмите, чтобы возобновить.";
        if (Starting) return "Запускаем ядро sing-box";
        if (Failed) return "Нажмите кнопку, чтобы повторить";
        return DisplayedNode is null
            ? (_ctx.Snapshot.Nodes.Count > 0 ? "Выберите сервер во вкладке «Серверы»" : "Сначала добавьте сервер")
            : "Нажмите, чтобы подключиться";
    }

    private string SelectedCardKey(NodeProfile? node) => node is null
        ? "empty|" + _ctx.Snapshot.Nodes.Count
        : string.Join("|", node.Id, _ctx.Status.State, _ctx.LatencyMs, node.LastLatencyMs, node.LastTunnelLatencyMs,
            _ctx.ProbeSummary, _ctx.SelectedProbeRunning, _ctx.SelectedPingMs, _ctx.SelectedTunnelPingMs);

    /// <summary>Apply connection/probe progress changes to existing controls; this deliberately avoids rebuilding the page.</summary>
    public void UpdateContext(HomeContext context)
    {
        var previousStatus = _ctx.Status.State;
        var previousTraffic = _ctx.Traffic;
        _ctx = context;

        if (Connected && !_ctx.Traffic.Available && previousTraffic.Available)
            _ctx.Traffic = previousTraffic;

        _powerButton?.UpdateState(Connected, Starting, Failed, Paused, !context.IsBusy);
        if (_powerButton is not null) _lastAccent = _powerButton.CurrentAccent;
        if (_connectionTitle is not null) _connectionTitle.Text = ConnectionTitle(context.Status);
        if (_connectionSubtitle is not null) _connectionSubtitle.Text = ConnectionSubtitle();
        if (_durationCaption is not null) _durationCaption.IsVisible = Connected;
        if (_duration is not null)
        {
            _duration.IsVisible = Connected;
            _duration.Text = Connected && context.Status.ConnectedAt is { } since
                ? Nx.FormatDuration(DateTimeOffset.UtcNow - since) : "00:00:00";
        }

        var accent = Accent;
        if (_statusPill is not null)
        {
            _statusPill.Background = Nx.B(Nx.A(accent, 0.14));
            _statusPill.BorderBrush = Brushes.Transparent;
        }
        if (_statusLabel is not null)
        {
            _statusLabel.Text = StatusText(context.Status);
            _statusLabel.Foreground = Nx.B(accent);
        }

        if (_autoSelectLabel is not null)
            _autoSelectLabel.Text = context.AutoSelectRunning
                ? $"Проверяем серверы: {context.AutoSelectProgress}/{context.AutoSelectTotal}"
                : "Автовыбор быстрого сервера";
        if (_autoSelectSpinner is not null) _autoSelectSpinner.IsVisible = context.AutoSelectRunning;
        if (_autoSelectIcon is not null) _autoSelectIcon.IsVisible = !context.AutoSelectRunning;
        if (_autoSelectButton is not null) _autoSelectButton.IsEnabled = context.AutoSelectAvailable && !context.AutoSelectRunning;
        if (_autoSelectSurface is not null)
        {
            _autoSelectSurface.Background = Nx.B(context.AutoSelectAvailable && !context.AutoSelectRunning ? Nx.Surface : Nx.A(Nx.Surface, 0.6));
            _autoSelectSurface.BorderBrush = Nx.B(context.AutoSelectAvailable && !context.AutoSelectRunning ? Nx.Line : Nx.A(Nx.Line, 0.5));
        }

        var displayed = DisplayedNode;
        var cardKey = SelectedCardKey(displayed);
        if (_selectedCardHost is not null && !string.Equals(cardKey, _selectedCardSignature, StringComparison.Ordinal))
        {
            _selectedCardHost.Child = displayed is null ? BuildEmptyServerCard() : BuildSelectedCard(displayed);
            _selectedCardSignature = cardKey;
        }

        UpdateTraffic(_ctx.Traffic);
        if (previousStatus != context.Status.State || context.Status.ConnectedAt is not null) Tick();
    }

    public Control Build()
    {
        var selected = _ctx.Snapshot.Nodes.FirstOrDefault(n => n.Id == _ctx.DisplayNodeId)
            ?? _ctx.Snapshot.Nodes.FirstOrDefault(n => n.Id == _ctx.Snapshot.SelectedNodeId);
        var compact = _ctx.ConnectionStyle == "compact" || _ctx.ForceCompact;

        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        root.Children.Add(BuildTopBar());

        var items = new StackPanel { Spacing = 14, HorizontalAlignment = HorizontalAlignment.Stretch };

        if (_ctx.PinConnectionButton)
        {
            var panel = BuildConnectionPanel(compact, selected != null);
            panel.Margin = new Thickness(20, 0, 20, 2);
            panel.MaxWidth = 1040;
            Grid.SetRow(panel, 1);
            root.Children.Add(panel);
        }
        else
        {
            items.Children.Add(BuildConnectionPanel(compact, selected != null));
        }

        items.Children.Add(BuildAutoSelectButton());

        if (Failed && !string.IsNullOrWhiteSpace(_ctx.Message))
        {
            var errorColumn = new StackPanel();
            errorColumn.Children.Add(Nx.Label("Что пошло не так", 12, Nx.Red, FontWeight.Bold));
            var msg = Nx.Label(_ctx.Message, 12, Nx.Text, wrap: true);
            msg.Margin = new Thickness(0, 6, 0, 0);
            errorColumn.Children.Add(msg);
            items.Children.Add(Nx.Card(errorColumn, borderColor: Nx.A(Nx.Red, 0.45), container: Nx.A(Nx.Red, 0.07)));
        }

        _selectedCardHost = new Border
        {
            Background = Brushes.Transparent,
            Child = selected == null ? BuildEmptyServerCard() : BuildSelectedCard(selected)
        };
        _selectedCardSignature = SelectedCardKey(selected);
        items.Children.Add(_selectedCardHost);

        var traffic = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 12 };
        var tr = _ctx.Traffic;
        var live = Connected && tr.Available;
        var down = TrafficTile("Загрузка", Nx.Icons.ArrowDownward, Nx.Cyan, RateOrDash(live, tr.ReceiveBytesPerSecond), live ? Nx.FormatBytes(tr.ReceivedBytes) : null, out _downRate, out _downTotal);
        var up = TrafficTile("Отдача", Nx.Icons.ArrowUpward, Nx.Violet, RateOrDash(live, tr.SendBytesPerSecond), live ? Nx.FormatBytes(tr.SentBytes) : null, out _upRate, out _upTotal);
        Grid.SetColumn(up, 1);
        traffic.Children.Add(down);
        traffic.Children.Add(up);
        items.Children.Add(traffic);

        if (_ctx.ShowMemoryMonitor) items.Children.Add(BuildMemoryCard());

        var stats = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*"), ColumnSpacing = 12 };
        var s1 = StatTile("Серверы", _ctx.Snapshot.Nodes.Count.ToString());
        var s2 = StatTile("Подписки", _ctx.Snapshot.Subscriptions.Count.ToString());
        var s3 = StatTile("Избранное", _ctx.Snapshot.Nodes.Count(n => n.Favorite).ToString());
        Grid.SetColumn(s2, 1); Grid.SetColumn(s3, 2);
        stats.Children.Add(s1); stats.Children.Add(s2); stats.Children.Add(s3);
        items.Children.Add(stats);

        foreach (var sub in _ctx.Snapshot.Subscriptions.Where(s => s.ShowOnHome).OrderByDescending(s => s.Pinned))
            items.Children.Add(BuildSubscriptionCard(sub));

        items.Children.Add(Nx.GhostButton("Экспорт конфигурации sing-box", _ctx.OnExportSelected, Nx.Icons.Lock, enabled: selected != null));

        var holder = new Border
        {
            Padding = new Thickness(20, _ctx.PinConnectionButton ? 4 : 8, 20, 28),
            Child = new Border { MaxWidth = 1040, HorizontalAlignment = HorizontalAlignment.Center, Child = items }
        };
        var scroll = new ScrollViewer
        {
            Content = holder,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled
        };
        _scrollViewer = scroll;
        Grid.SetRow(scroll, 2);
        root.Children.Add(scroll);
        return root;
    }

    private Control BuildTopBar()
    {
        var logo = new Border
        {
            Width = 34, Height = 34, CornerRadius = new CornerRadius(11), Background = Nx.Brand(),
            Child = Nx.Icon(Nx.Icons.Shield, Nx.OnBrand, 20)
        };
        ((Control)logo.Child!).HorizontalAlignment = HorizontalAlignment.Center;
        ((Control)logo.Child!).VerticalAlignment = VerticalAlignment.Center;

        var status = StatusText(_ctx.Status);
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), Margin = new Thickness(20, 6) };
        var title = Nx.Label("Tornex", 20, Nx.Text, FontWeight.Bold);
        title.Margin = new Thickness(10, 0, 0, 0);
        title.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(title, 1);
        _statusPill = Nx.Pill(status, Accent);
        _statusLabel = _statusPill.Child as TextBlock;
        _statusPill.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(_statusPill, 2);
        grid.Children.Add(logo); grid.Children.Add(title); grid.Children.Add(_statusPill);
        return new Border { Background = Nx.B(Nx.A(Nx.Bg, 0.98)), Child = grid };
    }

    private StackPanel BuildConnectionPanel(bool compact, bool hasSelectedServer)
    {
        var panel = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
        _durationCaption = Nx.Label("Время подключения", 12, Nx.Muted);
        _durationCaption.HorizontalAlignment = HorizontalAlignment.Center;
        _durationCaption.IsVisible = Connected;
        panel.Children.Add(_durationCaption);
        _duration = Nx.Label(
            Connected && _ctx.Status.ConnectedAt is { } since ? Nx.FormatDuration(DateTimeOffset.UtcNow - since) : "00:00:00",
            compact ? 18 : 22, Nx.Text, FontWeight.SemiBold, letterSpacing: 3);
        _duration.HorizontalAlignment = HorizontalAlignment.Center;
        _duration.Margin = new Thickness(0, 0, 0, 8);
        _duration.IsVisible = Connected;
        panel.Children.Add(_duration);

        _powerButton = new PowerButton(Connected, Starting, Failed, compact, _lastAccent, Paused);
        _lastAccent = _powerButton.CurrentAccent;
        _powerButton.IsEnabled = !_ctx.IsBusy;
        _powerButton.Clicked += () => _ctx.OnConnect();
        panel.Children.Add(_powerButton);

        _connectionTitle = Nx.Label(ConnectionTitle(_ctx.Status), compact ? 20 : 24, Nx.Text, FontWeight.Bold);
        _connectionTitle.HorizontalAlignment = HorizontalAlignment.Center;
        panel.Children.Add(_connectionTitle);

        _connectionSubtitle = Nx.Label(ConnectionSubtitle(), 13, Nx.Muted);
        _connectionSubtitle.HorizontalAlignment = HorizontalAlignment.Center;
        _connectionSubtitle.Margin = new Thickness(0, 4, 0, 0);
        panel.Children.Add(_connectionSubtitle);
        return panel;
    }

    private Control BuildAutoSelectButton()
    {
        var running = _ctx.AutoSelectRunning;
        var tint = _ctx.AutoSelectAvailable && !running ? Nx.Text : Nx.Muted;
        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Spacing = 8
        };
        _autoSelectSpinner = new Spinner(18, tint) { IsVisible = running };
        _autoSelectIcon = Nx.Icon(Nx.Icons.Speed, tint, 18);
        _autoSelectIcon.IsVisible = !running;
        _autoSelectLabel = Nx.Label(
            running ? $"Проверяем серверы: {_ctx.AutoSelectProgress}/{_ctx.AutoSelectTotal}" : "Автовыбор быстрого сервера",
            13, tint, FontWeight.SemiBold, wrap: true, maxLines: 2);
        _autoSelectLabel.HorizontalAlignment = HorizontalAlignment.Center;
        _autoSelectLabel.TextAlignment = TextAlignment.Center;
        row.Children.Add(_autoSelectSpinner);
        row.Children.Add(_autoSelectIcon);
        row.Children.Add(_autoSelectLabel);
        var centered = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,*"), HorizontalAlignment = HorizontalAlignment.Stretch };
        Grid.SetColumn(row, 1);
        centered.Children.Add(row);
        _autoSelectSurface = new Border
        {
            Height = 48,
            CornerRadius = new CornerRadius(16),
            Padding = new Thickness(16, 0),
            Background = Nx.B(_ctx.AutoSelectAvailable && !running ? Nx.Surface : Nx.A(Nx.Surface, 0.6)),
            BorderBrush = Nx.B(_ctx.AutoSelectAvailable && !running ? Nx.Line : Nx.A(Nx.Line, 0.5)),
            BorderThickness = new Thickness(1),
            Child = centered
        };
        _autoSelectButton = new Button
        {
            Content = _autoSelectSurface,
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            IsEnabled = _ctx.AutoSelectAvailable && !running
        };
        _autoSelectButton.Click += (_, _) => _ctx.OnAutoSelect();
        return _autoSelectButton;
    }

    private Control BuildSelectedCard(NodeProfile selected)
    {
        var column = new StackPanel();

        var head = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto,Auto") };
        var badge = Nx.ProtocolBadge(selected.Protocol);
        var info = new StackPanel { Margin = new Thickness(12, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(Nx.Label(selected.Name, 16, Nx.Text, FontWeight.SemiBold, maxLines: 1, ellipsis: true));
        info.Children.Add(Nx.Label(selected.EndpointLabel, 12, Nx.Muted, maxLines: 1, ellipsis: true));
        Grid.SetColumn(info, 1);
        head.Children.Add(badge); head.Children.Add(info);
        if (Connected && _ctx.LatencyMs is > 0 and var latency)
        {
            var pill = Nx.Pill($"VPN {latency} мс", Nx.Green);
            pill.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(pill, 2);
            head.Children.Add(pill);
        }
        var chevron = Nx.Icon(Nx.Icons.ChevronRight, Nx.Muted, 24);
        chevron.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(chevron, 3);
        head.Children.Add(chevron);
        column.Children.Add(head);

        var probeRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 8, 0, 0), VerticalAlignment = VerticalAlignment.Center };
        var probeContent = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, VerticalAlignment = VerticalAlignment.Center };
        if (_ctx.SelectedProbeRunning) probeContent.Children.Add(new Spinner(14, Nx.Cyan));
        probeContent.Children.Add(Nx.Label(_ctx.SelectedProbeRunning ? "Проверка…" : "Проверить", 14, Nx.Cyan, FontWeight.SemiBold));
        probeRow.Children.Add(Nx.TextButton(probeContent, _ctx.OnProbeSelected, enabled: !_ctx.SelectedProbeRunning));
        if (_ctx.SelectedPingMs is > 0 and var ping)
            probeRow.Children.Add(Nx.Pill($"Узел {ping} мс", Nx.Green));
        if (_ctx.SelectedTunnelPingMs is > 0 and var tunnel)
        {
            var inner = new StackPanel { Spacing = 1 };
            var l1 = Nx.Label("Через VPN", 9, Nx.Cyan, FontWeight.SemiBold); l1.HorizontalAlignment = HorizontalAlignment.Center;
            var l2 = Nx.Label($"{tunnel} мс", 10, Nx.Cyan, FontWeight.Bold); l2.HorizontalAlignment = HorizontalAlignment.Center;
            inner.Children.Add(l1); inner.Children.Add(l2);
            probeRow.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(50), Background = Nx.B(Nx.A(Nx.Cyan, 0.14)),
                Padding = new Thickness(10, 5), Child = inner
            });
        }
        if (!string.IsNullOrWhiteSpace(_ctx.ProbeSummary))
            probeRow.Children.Add(Nx.Label(_ctx.ProbeSummary!, 10, Nx.Muted, maxLines: 1, ellipsis: true));
        column.Children.Add(probeRow);

        if (_ctx.SelectedPingMs != null || _ctx.SelectedTunnelPingMs != null)
            column.Children.Add(Nx.Label("Узел — TCP/ICMP до адреса сервера; «Через VPN» — полный HTTPS-запрос через активный туннель.", 9, Nx.Muted, wrap: true));
        if (Connected && _ctx.LatencyMs == null)
            column.Children.Add(Nx.Label("Задержка через активный VPN ещё не измерена", 10, Nx.Muted));

        return Nx.Card(column, onClick: () => _ctx.OnOpenSelectedServer(selected));
    }

    private Control BuildEmptyServerCard()
    {
        var hasServers = _ctx.Snapshot.Nodes.Count > 0;
        var column = new StackPanel();
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
        var iconBox = new Border
        {
            Width = 44, Height = 44, CornerRadius = new CornerRadius(14), Background = Nx.B(Nx.A(Nx.Violet, 0.14)),
            Child = Nx.Icon(Nx.Icons.Router, Nx.Violet, 24)
        };
        ((Control)iconBox.Child!).HorizontalAlignment = HorizontalAlignment.Center;
        ((Control)iconBox.Child!).VerticalAlignment = VerticalAlignment.Center;
        head.Children.Add(iconBox);
        var texts = new StackPanel { VerticalAlignment = VerticalAlignment.Center, MaxWidth = 520 };
        texts.Children.Add(Nx.Label(hasServers ? "Сервер не выбран" : "Серверов пока нет", 16, Nx.Text, FontWeight.SemiBold));
        texts.Children.Add(Nx.Label(
            hasServers ? "Выберите сервер во вкладке «Серверы», чтобы подключиться или проверить его."
                       : "Ссылка, подписка или файл конфигурации", 12, Nx.Muted, wrap: true));
        head.Children.Add(texts);
        column.Children.Add(head);

        var buttons = new StackPanel { Spacing = 8, Margin = new Thickness(0, 14, 0, 0) };
        if (hasServers)
            buttons.Children.Add(Nx.PrimaryButton("Открыть список серверов", _ctx.OnOpenServers, Nx.Icons.Router));
        else
        {
            buttons.Children.Add(Nx.PrimaryButton("Добавить сервер или подписку", _ctx.OnImport, Nx.Icons.Add));
            buttons.Children.Add(Nx.GhostButton("Импорт из файла", _ctx.OnImportFile, Nx.Icons.FolderOpen));
        }
        column.Children.Add(buttons);
        return Nx.Card(column);
    }

    private static string RateOrDash(bool live, long bytesPerSecond) => live ? Nx.FormatRate(bytesPerSecond) : "—";

    /// <summary>Обновляет плитки трафика на месте (без пересборки страницы).</summary>
    public void UpdateTraffic(TrafficUiState tr)
    {
        _ctx.Traffic = tr;
        var live = Connected && tr.Available;
        if (_downRate != null) _downRate.Text = RateOrDash(live, tr.ReceiveBytesPerSecond);
        if (_upRate != null) _upRate.Text = RateOrDash(live, tr.SendBytesPerSecond);
        if (_downTotal != null) _downTotal.Text = live ? $"Всего {Nx.FormatBytes(tr.ReceivedBytes)}" : "Нет данных";
        if (_upTotal != null) _upTotal.Text = live ? $"Всего {Nx.FormatBytes(tr.SentBytes)}" : "Нет данных";
    }

    private static Border TrafficTile(string title, string icon, Color color, string rate, string? total, out TextBlock rateBlock, out TextBlock totalBlock)
    {
        var col = new StackPanel();
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        var circle = new Border
        {
            Width = 26, Height = 26, CornerRadius = new CornerRadius(13), Background = Nx.B(Nx.A(color, 0.15)),
            Child = Nx.Icon(icon, color, 15)
        };
        ((Control)circle.Child!).HorizontalAlignment = HorizontalAlignment.Center;
        ((Control)circle.Child!).VerticalAlignment = VerticalAlignment.Center;
        head.Children.Add(circle);
        var t = Nx.Label(title, 12, Nx.Muted); t.VerticalAlignment = VerticalAlignment.Center;
        head.Children.Add(t);
        col.Children.Add(head);
        var r = Nx.Label(rate, 18, Nx.Text, FontWeight.Bold, maxLines: 1); r.Margin = new Thickness(0, 10, 0, 0);
        col.Children.Add(r);
        var tt = Nx.Label(total != null ? $"Всего {total}" : "Нет данных", 11, Nx.Muted); tt.Margin = new Thickness(0, 2, 0, 0);
        col.Children.Add(tt);
        rateBlock = r; totalBlock = tt;
        return Nx.Card(col);
    }

    private static Border StatTile(string title, string value)
    {
        var col = new StackPanel();
        col.Children.Add(Nx.Label(value, 22, Nx.Text, FontWeight.Bold));
        col.Children.Add(Nx.Label(title, 11, Nx.Muted));
        return Nx.Card(col, padding: 14);
    }

    private Control BuildMemoryCard()
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        var left = new StackPanel();
        left.Children.Add(Nx.Label("Память приложения", 14, Nx.Text, FontWeight.SemiBold));
        left.Children.Add(Nx.Label("Windows Working Set · обновление каждые 5 секунд", 10, Nx.Muted));
        grid.Children.Add(left);
        _memory = Nx.Label("—", 18, Nx.Cyan, FontWeight.Bold);
        _memory.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(_memory, 1);
        grid.Children.Add(_memory);
        Tick();
        return Nx.Card(grid);
    }

    private Control BuildSubscriptionCard(SubscriptionProfile sub)
    {
        var column = new StackPanel();
        var head = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        var left = new StackPanel();
        left.Children.Add(Nx.Label(sub.Name, 14, Nx.Text, FontWeight.SemiBold));
        left.Children.Add(Nx.Label($"{sub.NodeIds.Count} серверов", 11, Nx.Muted));
        head.Children.Add(left);
        if (sub.Pinned)
        {
            var pill = Nx.Pill("ЗАКРЕПЛЕНО", Nx.Violet);
            pill.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(pill, 1);
            head.Children.Add(pill);
        }
        column.Children.Add(head);
        var usage = UsageDetails(sub.Usage, sub.WebPageUrl, compact: true);
        if (usage != null) column.Children.Add(usage);
        if (!string.IsNullOrWhiteSpace(sub.Description))
        {
            var d = Nx.Label(sub.Description, 11, Nx.Text, maxLines: 3, ellipsis: true, wrap: true);
            d.Margin = new Thickness(0, 4, 0, 0);
            column.Children.Add(d);
        }
        if (!string.IsNullOrWhiteSpace(sub.SupportUrl))
        {
            var s = Nx.Label($"Страница поддержки: {sub.SupportUrl}", 10, Nx.Cyan, maxLines: 1, ellipsis: true);
            s.Margin = new Thickness(0, 6, 0, 0);
            column.Children.Add(s);
        }
        return Nx.Card(column, onClick: () => _ctx.OnOpenSubscription(sub.Id));
    }

    /// <summary>Эквивалент SubscriptionUsageDetails (NxRoutingSettings.kt).</summary>
    public static Control? UsageDetails(SubscriptionUsage? usage, string? webPageUrl, bool compact = false)
    {
        if (usage == null && string.IsNullOrWhiteSpace(webPageUrl)) return null;
        var col = new StackPanel { Spacing = 4, Margin = new Thickness(compact ? 4 : 0, compact ? 2 : 8, 0, 0) };
        if (usage != null)
        {
            var total = usage.TotalBytes;
            var bothKnown = usage.UploadBytes != null && usage.DownloadBytes != null;
            long? used = null;
            if (bothKnown)
            {
                var up = usage.UploadBytes ?? 0; var dn = usage.DownloadBytes ?? 0;
                used = long.MaxValue - up < dn ? long.MaxValue : up + dn;
            }
            if (total is > 0 && used != null)
                col.Children.Add(Nx.LinearProgress((double)used.Value / total.Value));
            var quota =
                total is > 0 && used != null
                    ? $"Использовано {Nx.FormatBytes(used.Value)} из {Nx.FormatBytes(total.Value)} · осталось {Nx.FormatBytes(Math.Max(0, total.Value - used.Value))}"
                : total is > 0 ? $"Лимит {Nx.FormatBytes(total.Value)} · провайдер не передал использование"
                : usage.UploadBytes != null || usage.DownloadBytes != null
                    ? $"↑ {(usage.UploadBytes is { } u ? Nx.FormatBytes(u) : "—")} · ↓ {(usage.DownloadBytes is { } d ? Nx.FormatBytes(d) : "—")}"
                : "Лимит трафика не указан";
            col.Children.Add(Nx.Label(quota, 11, Nx.Muted, wrap: true));
            if (usage.ExpiresAtEpochSeconds is { } expires)
            {
                try
                {
                    var date = DateTimeOffset.FromUnixTimeSeconds(expires).ToLocalTime().ToString("dd.MM.yyyy HH:mm");
                    var expired = expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    col.Children.Add(Nx.Label(expired ? $"Подписка истекла: {date}" : $"Действует до {date}", 11, expired ? Nx.Red : Nx.Muted));
                }
                catch (ArgumentOutOfRangeException) { }
            }
        }
        else if (!compact)
        {
            col.Children.Add(Nx.Label("Провайдер не передал данные лимита", 11, Nx.Muted));
        }
        if (!string.IsNullOrWhiteSpace(webPageUrl))
        {
            string label;
            try { var uri = new Uri(webPageUrl); label = uri.Host + (uri.AbsolutePath is { Length: > 1 } p ? p : ""); }
            catch (UriFormatException) { label = webPageUrl; }
            if (label.Length > 160) label = label[..160];
            col.Children.Add(Nx.Label(compact ? label : $"Страница подписки: {label}", compact ? 10 : 11, Nx.Muted, maxLines: 1, ellipsis: true));
        }
        return col;
    }
}
