using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Forms = System.Windows.Forms;
using Drawing = System.Drawing;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Data;
using TornexVPN.Desktop.Dialogs;
using TornexVPN.Desktop.Services;

namespace TornexVPN.Desktop;

public partial class MainWindow : Window
{
    private readonly EncryptedStore _store = new();
    private readonly CoreInstaller _coreInstaller = new();
    private readonly SubscriptionService _subscriptionsService = new();
    private readonly EndpointProbeService _endpointProbe = new();
    private readonly TunnelDiagnosticsService _tunnelDiagnostics = new();
    private readonly VpnEngine _engine = new();
    private readonly ObservableCollection<NodeProfile> _nodes = [];
    private readonly ObservableCollection<SubscriptionProfile> _subscriptions = [];
    private AppSnapshot _snapshot = new();
    private ICollectionView? _nodesView;
    private bool _initialized;
    private bool _allowClose;
    private bool _isClosing;
    private bool _isProbingEndpoints;
    private bool _isAutoUpdatingSubscriptions;
    private bool _forceExit;
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayConnectionItem;
    private Drawing.Icon? _trayDrawingIcon;
    private readonly DispatcherTimer _subscriptionUpdateTimer = new() { Interval = TimeSpan.FromMinutes(15) };
    private CancellationTokenSource? _subscriptionUpdateCts;
    private NodeProfile? _activeNode;
    private CancellationTokenSource? _reconnectCts;
    private string _currentPage = "home";
    private NodeProfile? _selectedNode;

    public ICollectionView? NodesView => _nodesView;
    public ObservableCollection<SubscriptionProfile> Subscriptions => _subscriptions;

    public IReadOnlyList<ChecklistItem> ImplementedItems { get; } =
    [
        new("Системный трей", "Сворачивание окна, восстановление из значка и меню управления VPN."),
        new("Управление туннелем из трея", "Отключение VPN и безопасный выход с остановкой sing-box и восстановлением proxy."),
        new("Автозапуск вместе с Windows", "Регистрация через Планировщик заданий с повышенными правами вместо UAC на каждом входе."),
        new("Автообновление подписок", "Периодическое обновление подписок, пока приложение работает в окне или трее."),
        new("Настраиваемый интервал", "Период 6, 12, 24 или 48 часов и сохранение времени последнего запуска."),
        new("Информация о лимитах подписки", "Отображение использованного трафика, общего лимита и срока действия из subscription-userinfo."),
        new("Экран готовности и чек-лист", "Отдельный раздел с процентом задач разработки и списком оставшихся возможностей."),
        new("Совместимость настроек", "Новые параметры имеют значения по умолчанию и не требуют ручной миграции старого vault.")
    ];

    public IReadOnlyList<ChecklistItem> RemainingItems { get; } =
    [
        new("Удалённые rule-set", "Экран источников, безопасная загрузка .srs, проверка и обновление наборов правил."),
        new("Отдельный Windows Kill Switch", "Независимые правила WFP/Firewall с безопасным восстановлением после аварии."),
        new("Настоящий VPN RTT и url-test", "Проверка handshake/запроса через туннель и автоматический выбор узла по реальной задержке."),
        new("Живая статистика трафика", "Скорость загрузки/отдачи и счётчики сессии из локального API sing-box."),
        new("QR-коды", "Импорт и экспорт конфигураций через QR."),
        new("Установщик и обновлятор", "Подписанный MSI/MSIX, проверка подписи обновлений и безопасное обновление клиента."),
        new("Дополнительные форматы Xray", "Отдельная реализация XHTTP/splithttp и остальных неподдерживаемых схем с валидацией.")
    ];

    private const int ReleaseScopeTaskCount = 8; // Functional work items in the v1.4.0 milestone; QA is tracked separately.
    public int ReleaseProgress => (int)Math.Round(Math.Min(ImplementedItems.Count, ReleaseScopeTaskCount) * 100d / ReleaseScopeTaskCount);
    public string ReleaseProgressText => $"{ReleaseProgress}%";

    public MainWindow()
    {
        InitializeComponent();
        try
        {
            AppPaths.EnsureDirectories();
            SystemProxyService.RestoreIfStale();
            _snapshot = _store.Load();
            _snapshot.Nodes ??= [];
            _snapshot.Subscriptions ??= [];
            _snapshot.Settings ??= new AppSettings();
            _snapshot.Settings.DirectDomains ??= [];
            _snapshot.Settings.ProxyDomains ??= [];
            _snapshot.Settings.BlockedDomains ??= [];
            _snapshot.Settings.RouteRules ??= [];
            _snapshot.Settings.QuicMode ??= "proxy";
            if (_snapshot.Nodes.Any(n => n is null) || _snapshot.Subscriptions.Any(s => s is null))
                throw new InvalidDataException("Локальное хранилище содержит пустые записи профиля или подписки. Данные не перезаписывались.");
            foreach (var node in _snapshot.Nodes) _nodes.Add(node);
            foreach (var subscription in _snapshot.Subscriptions) { subscription.NodeIds ??= []; _subscriptions.Add(subscription); }
            _nodesView = CollectionViewSource.GetDefaultView(_nodes);
            _nodesView.Filter = FilterNode;
            _nodesView.Refresh();
            DataContext = this;
            _engine.LogReceived += AppendLog;
            _engine.StateChanged += OnEngineStateChanged;
            LoadSettingsToUi();
            _selectedNode = _nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);
            UpdateConnectionHeadline();
            UpdateServerCount();
            UpdateCoreStatus();
            _initialized = true;
            AppendLog("Tornex VPN Windows 1.4.0 запущен.");
            AppendLog("Локальное хранилище защищено DPAPI для текущей учётной записи Windows.");
            _subscriptionUpdateTimer.Tick += SubscriptionUpdateTimer_Tick;
            ConfigureSubscriptionUpdateTimer();
            ConfigureTrayIcon();
            if (_snapshot.Settings.AutoUpdateSubscriptions)
                Dispatcher.BeginInvoke(new Action(() => _ = CheckAutomaticSubscriptionUpdatesAsync()));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Tornex VPN — ошибка хранилища", MessageBoxButton.OK, MessageBoxImage.Error);
            _allowClose = true;
            Close();
        }
    }

    private bool FilterNode(object item)
    {
        if (item is not NodeProfile node) return false;
        var query = SearchBox?.Text?.Trim();
        if (string.IsNullOrWhiteSpace(query)) return true;
        return node.Name.Contains(query, StringComparison.OrdinalIgnoreCase) || node.Protocol.Contains(query, StringComparison.OrdinalIgnoreCase) || node.Host.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private void Navigate(string page, string title, string subtitle)
    {
        _currentPage = page;
        HomePage.Visibility = page == "home" ? Visibility.Visible : Visibility.Collapsed;
        ServersPage.Visibility = page == "servers" ? Visibility.Visible : Visibility.Collapsed;
        SubscriptionsPage.Visibility = page == "subscriptions" ? Visibility.Visible : Visibility.Collapsed;
        RoutingPage.Visibility = page == "routing" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = page == "settings" ? Visibility.Visible : Visibility.Collapsed;
        RoadmapPage.Visibility = page == "roadmap" ? Visibility.Visible : Visibility.Collapsed;
        LogsPage.Visibility = page == "logs" ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = title;
        PageSubtitle.Text = subtitle;
        foreach (var button in new[] { NavHome, NavServers, NavSubs, NavRouting, NavSettings, NavRoadmap, NavLogs })
        {
            button.Background = new SolidColorBrush(Color.FromRgb(23, 34, 56));
            button.BorderBrush = (Brush)FindResource("BorderBrush2");
        }
        var active = page switch { "home" => NavHome, "servers" => NavServers, "subscriptions" => NavSubs, "routing" => NavRouting, "settings" => NavSettings, "roadmap" => NavRoadmap, _ => NavLogs };
        active.Background = new SolidColorBrush(Color.FromRgb(28, 48, 72));
        active.BorderBrush = new SolidColorBrush(Color.FromRgb(45, 82, 103));
        if (page == "servers") UpdateServerCount();
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => Navigate("home", "Обзор", "Состояние соединения и быстрый доступ к серверам");
    private void NavServers_Click(object sender, RoutedEventArgs e) => Navigate("servers", "Серверы", "Импортируйте профили, управляйте узлами и выбирайте маршрут подключения");
    private void NavSubs_Click(object sender, RoutedEventArgs e) => Navigate("subscriptions", "Подписки", "Управляйте источниками серверов и обновляйте их содержимое");
    private void NavRouting_Click(object sender, RoutedEventArgs e) => Navigate("routing", "Маршрутизация", "Системный TUN и опциональный прокси Windows");
    private void NavSettings_Click(object sender, RoutedEventArgs e) => Navigate("settings", "Настройки", "Параметры DNS, сетевого интерфейса и локального прокси");
    private void NavRoadmap_Click(object sender, RoutedEventArgs e) => Navigate("roadmap", "Готовность", "Прогресс реализации функций и оставшийся план Tornex VPN");
    private void NavLogs_Click(object sender, RoutedEventArgs e) => Navigate("logs", "Журнал событий", "События интерфейса и диагностика sing-box");

    private async void InstallCore_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.IsRunning)
        {
            MessageBox.Show(this, "Перед установкой или переустановкой ядра отключите VPN.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        InstallCoreButton.IsEnabled = false;
        var progress = new Progress<string>(message => { FooterStatus.Text = message; AppendLog(message); });
        try
        {
            await _coreInstaller.InstallAsync(progress);
            UpdateCoreStatus();
            MessageBox.Show(this, $"sing-box {CoreInstaller.PinnedVersion} установлен. Можно импортировать профиль и подключаться.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            AppendLog("Установка ядра: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось установить sing-box", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { InstallCoreButton.IsEnabled = true; }
    }

    private async void Connect_Click(object sender, RoutedEventArgs e)
    {
        _reconnectCts?.Cancel();
        if (_engine.IsRunning)
        {
            try
            {
                await _engine.StopAsync();
                _activeNode = null;
                SafeRestoreSystemProxy();
                UpdateConnectionUi(false, null);
                FooterStatus.Text = "VPN отключён.";
            }
            catch (Exception ex)
            {
                AppendLog("Не удалось отключить VPN: " + ex.Message);
                UpdateConnectionUi(_engine.IsRunning, _activeNode);
                MessageBox.Show(this, ex.Message, "Не удалось отключить VPN", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            return;
        }
        var node = _selectedNode ?? NodesGrid.SelectedItem as NodeProfile ?? HomeNodesGrid.SelectedItem as NodeProfile;
        if (node is null)
        {
            MessageBox.Show(this, "Сначала выберите сервер.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            Navigate("servers", "Серверы", "Выберите профиль для подключения");
            return;
        }
        if (!_coreInstaller.IsInstalled)
        {
            MessageBox.Show(this, "Ядро sing-box ещё не установлено. Нажмите «Установить ядро» в верхней части окна.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (_coreInstaller.GetInstalledVersion() is null)
        {
            MessageBox.Show(this, "Файл sing-box.exe найден, но команда `sing-box version` не выполняется. Переустановите ядро через кнопку в верхней части окна.", "Tornex VPN — проверка ядра", MessageBoxButton.OK, MessageBoxImage.Warning);
            UpdateCoreStatus();
            return;
        }
        try
        {
            _snapshot.SelectedNodeId = node.Id;
            SaveSnapshot();
            var settings = ReadSettingsFromUi();
            _activeNode = node;
            if (settings.EnableSystemProxy) SystemProxyService.Enable(settings.MixedProxyPort);
            else SystemProxyService.Restore();
            await _engine.StartAsync(node, settings);
            UpdateConnectionUi(true, node);
            FooterStatus.Text = "Ядро запущено; сквозная проверка трафика не выполнялась.";
        }
        catch (Exception ex)
        {
            _activeNode = null;
            SafeRestoreSystemProxy();
            UpdateConnectionUi(false, null);
            AppendLog("Подключение не запущено: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось подключиться", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ImportText_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new PromptWindow("Импорт конфигурации", "Вставьте одну или несколько ссылок, sing-box JSON или WireGuard .conf.") { Owner = this };
        if (dialog.ShowDialog() == true) ImportText(dialog.Value);
    }

    private void ImportClipboard_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!Clipboard.ContainsText()) throw new InvalidOperationException("В буфере обмена нет текста.");
            ImportText(Clipboard.GetText());
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Импорт из буфера обмена", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void ImportFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Импорт конфигурации Tornex VPN",
            Filter = "Конфигурации VPN (*.txt;*.json;*.conf)|*.txt;*.json;*.conf|Все файлы (*.*)|*.*",
            Multiselect = true
        };
        if (dialog.ShowDialog(this) != true) return;
        foreach (var file in dialog.FileNames)
        {
            try { ImportText(File.ReadAllText(file), Path.GetFileNameWithoutExtension(file)); }
            catch (Exception ex) { AppendLog($"{Path.GetFileName(file)}: {ex.Message}"); }
        }
    }

    private void ImportText(string text, string? fallbackName = null)
    {
        try
        {
            var parsed = ProfileParser.ParseText(text);
            var added = 0;
            foreach (var profile in parsed)
            {
                if (!string.IsNullOrWhiteSpace(fallbackName) && parsed.Count == 1 && (profile.Name.Contains(profile.Host) || profile.Name.StartsWith("JSON", StringComparison.OrdinalIgnoreCase)))
                    profile.Name = fallbackName;
                var existing = _nodes.FirstOrDefault(n => n.RawConfig == profile.RawConfig);
                if (existing is not null) continue;
                _nodes.Add(profile); added++;
            }
            SaveSnapshot();
            RefreshNodeView();
            UpdateServerCount();
            AppendLog($"Импорт завершён: получено {parsed.Count}, добавлено {added} профилей.");
            if (added > 0) { _selectedNode = _nodes.LastOrDefault(n => parsed.Any(p => p.RawConfig == n.RawConfig)); NodesGrid.SelectedItem = _selectedNode; }
            FooterStatus.Text = $"Импортировано профилей: {added}";
        }
        catch (Exception ex)
        {
            AppendLog("Ошибка импорта: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Ошибка импорта", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void AddSubscription_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new PromptWindow("Добавить подписку", "Укажите HTTPS-ссылку на подписку. Ответ будет загружен и разобран сразу.", "https://") { Owner = this };
        if (dialog.ShowDialog() != true) return;
        if (!Uri.TryCreate(dialog.Value.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != "https")
        {
            MessageBox.Show(this, "Разрешены только HTTPS-ссылки.", "Подписка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var subscription = new SubscriptionProfile { Name = uri.Host, Url = uri.ToString() };
        _subscriptions.Add(subscription);
        UpdateServerCount();
        try
        {
            await RefreshSubscriptionAsync(subscription);
            SaveSnapshot();
            AppendLog($"Добавлена подписка {subscription.Name}: {subscription.NodeIds.Count} профилей.");
        }
        catch (Exception ex)
        {
            _subscriptions.Remove(subscription);
            UpdateServerCount();
            AppendLog("Подписка не добавлена: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось загрузить подписку", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void RefreshSubscription_Click(object sender, RoutedEventArgs e)
    {
        if (SubscriptionsGrid.SelectedItem is not SubscriptionProfile subscription) { MessageBox.Show(this, "Выберите подписку."); return; }
        try { await RefreshSubscriptionAsync(subscription); SaveSnapshot(); AppendLog($"Обновлена подписка {subscription.Name}: {subscription.NodeIds.Count} профилей."); }
        catch (Exception ex) { AppendLog("Ошибка обновления подписки: " + ex.Message); MessageBox.Show(this, ex.Message, "Обновление подписки", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private async void RefreshAllSubscriptions_Click(object sender, RoutedEventArgs e)
    {
        foreach (var subscription in _subscriptions.ToList())
        {
            try { await RefreshSubscriptionAsync(subscription); AppendLog($"Обновлена подписка {subscription.Name}."); }
            catch (Exception ex) { AppendLog($"{subscription.Name}: {ex.Message}"); }
        }
        SaveSnapshot(); FooterStatus.Text = "Обновление подписок завершено.";
    }

    private async Task RefreshSubscriptionAsync(SubscriptionProfile subscription, CancellationToken cancellationToken = default)
    {
        FooterStatus.Text = $"Загрузка {subscription.Name}…";
        var fetched = await _subscriptionsService.FetchAsync(subscription.Url, cancellationToken);
        if (!_subscriptions.Contains(subscription)) return;
        var selectedId = _selectedNode?.Id;
        var previouslySelected = _selectedNode;
        var previous = _nodes.Where(n => n.SubscriptionId == subscription.Id).ToList();
        foreach (var old in previous) _nodes.Remove(old);
        var nextIds = new List<string>();
        foreach (var candidate in fetched.Nodes)
        {
            var old = previous.FirstOrDefault(n => n.RawConfig == candidate.RawConfig);
            candidate.Id = old?.Id ?? Guid.NewGuid().ToString("N");
            candidate.Name = old?.Name ?? candidate.Name;
            candidate.Favorite = old?.Favorite ?? false;
            candidate.SubscriptionId = subscription.Id;
            _nodes.Add(candidate); nextIds.Add(candidate.Id);
        }
        subscription.NodeIds = nextIds;
        subscription.UpdatedAt = DateTime.Now;
        subscription.UploadBytes = fetched.UploadBytes;
        subscription.DownloadBytes = fetched.DownloadBytes;
        subscription.TotalBytes = fetched.TotalBytes;
        subscription.ExpiresAt = fetched.ExpiresAt;
        if (selectedId is not null && previous.Any(n => n.Id == selectedId))
        {
            _selectedNode = _nodes.FirstOrDefault(n => n.Id == selectedId)
                ?? _nodes.FirstOrDefault(n => n.SubscriptionId == subscription.Id && string.Equals(n.Name, previouslySelected?.Name, StringComparison.OrdinalIgnoreCase))
                ?? _nodes.FirstOrDefault(n => n.SubscriptionId == subscription.Id);
            NodesGrid.SelectedItem = _selectedNode;
            HomeNodesGrid.SelectedItem = _selectedNode;
        }
        RefreshNodeView(); UpdateServerCount();
        SubscriptionsGrid.Items.Refresh();
    }

    private void RemoveSubscription_Click(object sender, RoutedEventArgs e)
    {
        if (SubscriptionsGrid.SelectedItem is not SubscriptionProfile subscription) return;
        if (_engine.IsRunning && _activeNode?.SubscriptionId == subscription.Id)
        {
            MessageBox.Show(this, "Нельзя удалить источник активного VPN-профиля. Сначала отключите туннель.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (MessageBox.Show(this, $"Удалить подписку «{subscription.Name}» и связанные серверы?", "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var removedIds = _nodes.Where(n => n.SubscriptionId == subscription.Id).Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var node in _nodes.Where(n => n.SubscriptionId == subscription.Id).ToList()) _nodes.Remove(node);
        if (_selectedNode is not null && removedIds.Contains(_selectedNode.Id)) _selectedNode = null;
        _subscriptions.Remove(subscription); SaveSnapshot(); RefreshNodeView(); UpdateServerCount();
    }

    private void NodesGrid_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (sender is System.Windows.Controls.DataGrid grid && grid.SelectedItem is NodeProfile node)
        {
            _selectedNode = node;
            if (_snapshot is not null) _snapshot.SelectedNodeId = node.Id;
            UpdateConnectionHeadline();
        }
    }

    private void NodesGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is System.Windows.Controls.DataGrid grid && grid.SelectedItem is NodeProfile node)
        {
            _selectedNode = node;
            if (!_engine.IsRunning) Connect_Click(sender, e);
        }
    }

    private async void ProbeSelectedNode_Click(object sender, RoutedEventArgs e)
    {
        var node = SelectedGridNode();
        if (node is null)
        {
            MessageBox.Show(this, "Выберите сервер для проверки.", "Проверка endpoint", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (_engine.IsRunning)
        {
            MessageBox.Show(this, "Для независимой проверки endpoint сначала отключите VPN-туннель.", "Проверка endpoint", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (_isProbingEndpoints) return;
        _isProbingEndpoints = true;
        if (sender is System.Windows.Controls.Button button) button.IsEnabled = false;
        ProbeAllButton.IsEnabled = false;
        try
        {
            var result = await _endpointProbe.ProbeAsync(node);
            ApplyEndpointProbeResult(node, result);
            FooterStatus.Text = result.Kind == EndpointProbeKind.TcpReachable
                ? $"TCP endpoint доступен: {result.TcpConnectMilliseconds} мс. Это не VPN RTT."
                : $"DNS разрешён: {result.DnsMilliseconds} мс. UDP-порт не проверялся.";
            AppendLog($"Проверка {node.Endpoint}: {node.TcpLatencyDisplay}; {result.Note} IP={result.ResolvedAddress}.");
        }
        catch (Exception ex)
        {
            node.SetTcpProbeFailure(ex.Message);
            AppendLog($"Проверка {node.Endpoint}: {ex.Message}");
            FooterStatus.Text = "Проверка endpoint не пройдена. Подробности — во всплывающей подсказке и журнале.";
        }
        finally
        {
            _isProbingEndpoints = false;
            if (sender is System.Windows.Controls.Button restoreButton) restoreButton.IsEnabled = !_engine.IsRunning;
            ProbeAllButton.IsEnabled = !_engine.IsRunning && _nodes.Count > 0;
            SelectFastestButton.IsEnabled = _nodes.Any(n => n.LastTcpLatencyMs.HasValue);
        }
    }

    private async void ProbeAllNodes_Click(object sender, RoutedEventArgs e)
    {
        if (_nodes.Count == 0)
        {
            FooterStatus.Text = "Сначала импортируйте хотя бы один профиль.";
            return;
        }
        if (_engine.IsRunning)
        {
            MessageBox.Show(this, "Для независимой проверки endpoint сначала отключите VPN-туннель.", "Проверка endpoint", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (_isProbingEndpoints) return;

        _isProbingEndpoints = true;
        ProbeAllButton.IsEnabled = false;
        SelectFastestButton.IsEnabled = false;
        FooterStatus.Text = $"Проверяем { _nodes.Count } endpoint…";
        var targets = _nodes.ToArray();
        var completed = 0;
        var tcpReachable = 0;
        var dnsOnly = 0;
        var failed = 0;
        using var concurrency = new SemaphoreSlim(5, 5);
        try
        {
            var tasks = targets.Select(async node =>
            {
                await concurrency.WaitAsync();
                try
                {
                    try
                    {
                        var result = await _endpointProbe.ProbeAsync(node);
                        await Dispatcher.InvokeAsync(() => ApplyEndpointProbeResult(node, result));
                        if (result.Kind == EndpointProbeKind.TcpReachable) Interlocked.Increment(ref tcpReachable);
                        else Interlocked.Increment(ref dnsOnly);
                    }
                    catch (Exception ex)
                    {
                        await Dispatcher.InvokeAsync(() => node.SetTcpProbeFailure(ex.Message));
                        Interlocked.Increment(ref failed);
                    }
                }
                finally
                {
                    concurrency.Release();
                    var count = Interlocked.Increment(ref completed);
                    await Dispatcher.InvokeAsync(() => { FooterStatus.Text = $"Проверка endpoint: {count}/{targets.Length}…"; });
                }
            }).ToArray();

            await Task.WhenAll(tasks);
            SaveSnapshot();
            var fastest = targets.Where(n => n.LastTcpLatencyMs.HasValue).OrderBy(n => n.LastTcpLatencyMs).FirstOrDefault();
            SelectFastestButton.IsEnabled = fastest is not null;
            FooterStatus.Text = $"Проверка завершена: TCP доступен {tcpReachable}, DNS-only {dnsOnly}, ошибок {failed}. TCP connect-time — не VPN RTT.";
            AppendLog($"Пакетная проверка endpoint завершена: TCP {tcpReachable}, DNS-only {dnsOnly}, ошибок {failed}.");
        }
        finally
        {
            _isProbingEndpoints = false;
            ProbeAllButton.IsEnabled = !_engine.IsRunning && _nodes.Count > 0;
        }
    }

    private static void ApplyEndpointProbeResult(NodeProfile node, EndpointProbeResult result)
    {
        if (result.Kind == EndpointProbeKind.TcpReachable)
        {
            node.SetTcpProbeResult(
                (int)Math.Min(result.DnsMilliseconds, int.MaxValue),
                (int)Math.Min(result.TcpConnectMilliseconds ?? 0, int.MaxValue),
                result.ResolvedAddress);
        }
        else
        {
            node.SetDnsOnlyProbeResult((int)Math.Min(result.DnsMilliseconds, int.MaxValue), result.ResolvedAddress);
        }
    }

    private void SelectFastestNode_Click(object sender, RoutedEventArgs e)
    {
        var fastest = _nodes.Where(n => n.LastTcpLatencyMs.HasValue)
            .OrderBy(n => n.LastTcpLatencyMs)
            .FirstOrDefault();
        if (fastest is null)
        {
            MessageBox.Show(this, "Нет успешных TCP-проверок. Нажмите «Проверить все» или проверьте TCP-профили отдельно. Для UDP-профилей TCP-тест неприменим.", "Быстрый сервер", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        _selectedNode = fastest;
        _snapshot.SelectedNodeId = fastest.Id;
        NodesGrid.SelectedItem = fastest;
        HomeNodesGrid.SelectedItem = fastest;
        SaveSnapshot();
        UpdateConnectionHeadline();
        FooterStatus.Text = $"Выбран {fastest.Name}: TCP connect {fastest.LastTcpLatencyMs} мс. Это не измерение VPN RTT.";
        AppendLog($"Выбран профиль с минимальным TCP connect-time: {fastest.Name} ({fastest.LastTcpLatencyMs} мс).");
    }

    private void RenameNode_Click(object sender, RoutedEventArgs e)
    {
        var node = SelectedGridNode();
        if (node is null)
        {
            MessageBox.Show(this, "Выберите сервер для переименования.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dialog = new PromptWindow("Переименовать сервер", "Новое имя будет сохранено локально и сохранится при обновлении подписки.", node.Name) { Owner = this };
        if (dialog.ShowDialog() != true) return;
        var name = dialog.Value.Trim();
        if (name.Length > 120)
        {
            MessageBox.Show(this, "Имя сервера не должно превышать 120 символов.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        node.Name = name;
        SaveSnapshot();
        RefreshNodeView();
        UpdateConnectionHeadline();
        AppendLog($"Переименован сервер: {node.Name}.");
    }

    private void ToggleFavorite_Click(object sender, RoutedEventArgs e)
    {
        var node = SelectedGridNode(); if (node is null) return;
        node.Favorite = !node.Favorite; SaveSnapshot(); RefreshNodeView();
    }

    private void RemoveNode_Click(object sender, RoutedEventArgs e)
    {
        var node = SelectedGridNode(); if (node is null) return;
        if (_engine.IsRunning && _activeNode?.Id == node.Id)
        {
            MessageBox.Show(this, "Нельзя удалить активный VPN-профиль. Сначала отключите туннель.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (MessageBox.Show(this, $"Удалить сервер «{node.Name}»?", "Удаление профиля", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        if (node.SubscriptionId is not null)
        {
            var sub = _subscriptions.FirstOrDefault(s => s.Id == node.SubscriptionId);
            sub?.NodeIds.Remove(node.Id);
        }
        _nodes.Remove(node); _selectedNode = null; SaveSnapshot(); RefreshNodeView(); UpdateServerCount();
    }

    private NodeProfile? SelectedGridNode() => NodesGrid.SelectedItem as NodeProfile ?? HomeNodesGrid.SelectedItem as NodeProfile ?? _selectedNode;

    private void SearchBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) => RefreshNodeView();
    private void RefreshNodeView() { _nodesView?.Refresh(); UpdateServerCount(); }
    private void UpdateServerCount()
    {
        if (ServerCountText is not null)
            ServerCountText.Text = $"{_nodes.Count} серверов · {_nodes.Count(n => n.Favorite)} в избранном";
        if (ProbeAllButton is not null) ProbeAllButton.IsEnabled = _nodes.Count > 0 && !_engine.IsRunning && !_isProbingEndpoints;
        if (SelectFastestButton is not null) SelectFastestButton.IsEnabled = _nodes.Any(n => n.LastTcpLatencyMs.HasValue) && !_engine.IsRunning;
        var visibleCount = _nodesView?.Cast<NodeProfile>().Count() ?? _nodes.Count;
        var noVisibleNodes = visibleCount == 0;
        if (HomeEmptyState is not null)
        {
            HomeEmptyState.Visibility = noVisibleNodes ? Visibility.Visible : Visibility.Collapsed;
            HomeEmptyTitle.Text = _nodes.Count == 0 ? "Список серверов пока пуст" : "По текущему поиску серверы не найдены";
            HomeEmptySubtitle.Text = _nodes.Count == 0
                ? "Добавьте ссылку, файл конфигурации или HTTPS-подписку."
                : "Очистите строку поиска на вкладке «Серверы» или измените запрос.";
        }
        if (ServersEmptyState is not null)
        {
            ServersEmptyState.Visibility = noVisibleNodes ? Visibility.Visible : Visibility.Collapsed;
            ServersEmptyTitle.Text = _nodes.Count == 0 ? "Добавьте первый сервер" : "Совпадений не найдено";
            ServersEmptySubtitle.Text = _nodes.Count == 0
                ? "Вставьте VLESS/VMess/Trojan-ссылку, импортируйте файл или добавьте подписку."
                : "Измените поисковый запрос или очистите поле поиска.";
        }
        if (SubscriptionsEmptyState is not null)
            SubscriptionsEmptyState.Visibility = _subscriptions.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void LoadSettingsToUi()
    {
        var s = _snapshot.Settings;
        SelectCombo(DnsProviderBox, s.DnsProvider);
        SelectCombo(DnsStrategyBox, s.DnsStrategy);
        SelectCombo(QuicModeBox, s.QuicMode);
        MtuBox.Text = s.Mtu.ToString(CultureInfo.InvariantCulture);
        ProxyPortBox.Text = s.MixedProxyPort.ToString(CultureInfo.InvariantCulture);
        SystemProxyCheck.IsChecked = s.EnableSystemProxy;
        AutoReconnectCheck.IsChecked = s.AutoReconnect;
        MinimizeToTrayCheck.IsChecked = s.MinimizeToTray;
        LaunchAtLoginCheck.IsChecked = s.LaunchAtLogin;
        AutoUpdateSubscriptionsCheck.IsChecked = s.AutoUpdateSubscriptions;
        SelectCombo(SubscriptionUpdateIntervalBox, Math.Clamp(s.SubscriptionUpdateIntervalHours, 6, 48).ToString(CultureInfo.InvariantCulture));
        BypassLanCheck.IsChecked = s.BypassLan;
        DirectDomainsBox.Text = string.Join(Environment.NewLine, s.DirectDomains);
        ProxyDomainsBox.Text = string.Join(Environment.NewLine, s.ProxyDomains);
        BlockedDomainsBox.Text = string.Join(Environment.NewLine, s.BlockedDomains);
        RefreshRouteRulesCount();
    }

    private void RefreshRouteRulesCount()
    {
        if (RouteRulesCountText is not null)
        {
            var count = _snapshot.Settings.RouteRules?.Count ?? 0;
            RouteRulesCountText.Text = count == 0 ? "Пользовательские правила не добавлены." : $"Пользовательских правил: {count}";
        }
    }

    private void ManageRouteRules_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.IsRunning)
        {
            MessageBox.Show(this, "Для изменения правил сначала отключите VPN. Новые правила применяются при следующем запуске туннеля.", "Маршрутизация", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dialog = new RouteRulesWindow(_snapshot.Settings.RouteRules) { Owner = this };
        if (dialog.ShowDialog() != true) return;
        _snapshot.Settings.RouteRules = dialog.ResultRules.ToList();
        RefreshRouteRulesCount();
        SaveSnapshot();
        FooterStatus.Text = $"Сохранено пользовательских правил: {_snapshot.Settings.RouteRules.Count}.";
        AppendLog($"Пользовательские правила маршрутизации обновлены: {_snapshot.Settings.RouteRules.Count}.");
    }

    private static void SelectCombo(System.Windows.Controls.ComboBox combo, string value)
    {
        combo.SelectedItem = combo.Items.OfType<System.Windows.Controls.ComboBoxItem>().FirstOrDefault(i =>
            string.Equals(i.Tag?.ToString(), value, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(i.Content?.ToString(), value, StringComparison.OrdinalIgnoreCase)) ?? combo.Items[0];
    }

    private AppSettings ReadSettingsFromUi()
    {
        var mtu = int.TryParse(MtuBox.Text, out var m) && m is >= 576 and <= 9000 ? m : 1400;
        var port = int.TryParse(ProxyPortBox.Text, out var p) && p is >= 1 and <= 65535 ? p : 10808;
        return new AppSettings
        {
            DnsProvider = (DnsProviderBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString() ?? "Cloudflare",
            DnsStrategy = (DnsStrategyBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Content?.ToString() ?? "prefer_ipv4",
            QuicMode = (QuicModeBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Tag?.ToString() ?? "proxy",
            Mtu = mtu, MixedProxyPort = port, EnableSystemProxy = SystemProxyCheck.IsChecked == true,
            BypassLan = BypassLanCheck.IsChecked == true,
            DirectDomains = ParseDomainLines(DirectDomainsBox.Text),
            ProxyDomains = ParseDomainLines(ProxyDomainsBox.Text),
            BlockedDomains = ParseDomainLines(BlockedDomainsBox.Text),
            RouteRules = _snapshot.Settings.RouteRules ?? [],
            AutoReconnect = AutoReconnectCheck.IsChecked == true,
            MinimizeToTray = MinimizeToTrayCheck.IsChecked == true,
            LaunchAtLogin = LaunchAtLoginCheck.IsChecked == true,
            AutoUpdateSubscriptions = AutoUpdateSubscriptionsCheck.IsChecked == true,
            SubscriptionUpdateIntervalHours = int.TryParse((SubscriptionUpdateIntervalBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Tag?.ToString(), out var refreshHours) && (refreshHours == 6 || refreshHours == 12 || refreshHours == 24 || refreshHours == 48) ? refreshHours : 24,
            LastAutomaticSubscriptionUpdateUtc = _snapshot.Settings.LastAutomaticSubscriptionUpdateUtc,
            LogLevel = _snapshot.Settings.LogLevel,
            TunIPv4 = _snapshot.Settings.TunIPv4, TunIPv6 = _snapshot.Settings.TunIPv6
        };
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(MtuBox.Text, out var mtu) || mtu is < 576 or > 9000)
        { MessageBox.Show(this, "MTU должен быть числом от 576 до 9000."); return; }
        if (!int.TryParse(ProxyPortBox.Text, out var port) || port is < 1 or > 65535)
        { MessageBox.Show(this, "Порт должен быть числом от 1 до 65535."); return; }
        try
        {
            var settings = ReadSettingsFromUi();
            // Validate and canonicalize domain lists before storing them.
            _ = SingBoxConfigBuilder.NormalizeDomainList(settings.DirectDomains);
            _ = SingBoxConfigBuilder.NormalizeDomainList(settings.ProxyDomains);
            _ = SingBoxConfigBuilder.NormalizeDomainList(settings.BlockedDomains);
            _ = RoutingPolicyCompiler.Compile(settings.RouteRules, "proxy");
            _snapshot.Settings = settings;
            SaveSnapshot();
            try
            {
                await WindowsStartupService.SetEnabledAsync(settings.LaunchAtLogin);
                AppendLog(settings.LaunchAtLogin ? "Автозапуск Tornex зарегистрирован в Планировщике заданий." : "Автозапуск Tornex отключён.");
            }
            catch (Exception startupError)
            {
                LaunchAtLoginCheck.IsChecked = false;
                _snapshot.Settings.LaunchAtLogin = false;
                SaveSnapshot();
                throw new InvalidOperationException("Остальные настройки сохранены, но параметр автозапуска не применён: " + startupError.Message, startupError);
            }
            ConfigureTrayIcon();
            ConfigureSubscriptionUpdateTimer();
            if (settings.AutoUpdateSubscriptions) _ = CheckAutomaticSubscriptionUpdatesAsync();
            FooterStatus.Text = "Настройки сохранены.";
            AppendLog("Параметры сети, автозапуска, трея и расписания подписок сохранены. Изменения сетевой конфигурации применяются при следующем запуске туннеля.");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Некорректные правила маршрутизации", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private static List<string> ParseDomainLines(string? text) => (text ?? string.Empty)
        .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private void ExportBackup_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Сохранить резервную копию Tornex",
            Filter = "Зашифрованная резервная копия Tornex (*.nxb)|*.nxb",
            DefaultExt = ".nxb",
            AddExtension = true,
            FileName = $"Tornex-backup-{DateTime.Now:yyyyMMdd}.nxb"
        };
        if (dialog.ShowDialog(this) != true) return;
        var passwordDialog = new PasswordPromptWindow("Парольная фраза backup", "Создайте фразу не короче 12 символов. Она понадобится для восстановления копии на любом компьютере.", confirm: true, requireStrong: true) { Owner = this };
        if (passwordDialog.ShowDialog() != true) return;
        byte[]? encrypted = null;
        try
        {
            SaveSnapshot();
            encrypted = EncryptedBackupService.Encrypt(_snapshot, passwordDialog.Password);
            var temp = dialog.FileName + ".tmp";
            File.WriteAllBytes(temp, encrypted);
            File.Move(temp, dialog.FileName, overwrite: true);
            AppendLog("Создана зашифрованная резервная копия .nxb.");
            MessageBox.Show(this, "Резервная копия успешно создана. Парольная фраза не сохраняется в приложении — не потеряйте её.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            AppendLog("Ошибка экспорта backup: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось создать backup", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { if (encrypted is not null) CryptographicOperations.ZeroMemory(encrypted); }
    }

    private async void ImportBackup_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.IsRunning || _reconnectCts is not null)
        {
            MessageBox.Show(this, "Перед восстановлением резервной копии отключите VPN и дождитесь завершения автоподключения.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var dialog = new OpenFileDialog
        {
            Title = "Открыть резервную копию Tornex",
            Filter = "Зашифрованная резервная копия Tornex (*.nxb)|*.nxb|Все файлы (*.*)|*.*",
            Multiselect = false
        };
        if (dialog.ShowDialog(this) != true) return;
        if (new FileInfo(dialog.FileName).Length > 32L * 1024 * 1024 + 128)
        {
            MessageBox.Show(this, "Резервная копия превышает 32 МБ.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var passwordDialog = new PasswordPromptWindow("Восстановление backup", "Введите парольную фразу, заданную при создании файла .nxb.", confirm: false, requireStrong: false) { Owner = this };
        if (passwordDialog.ShowDialog() != true) return;
        byte[]? bytes = null;
        try
        {
            bytes = File.ReadAllBytes(dialog.FileName);
            var imported = EncryptedBackupService.Decrypt(bytes, passwordDialog.Password);
            var choice = MessageBox.Show(this,
                $"Восстановить резервную копию? Текущее содержимое Tornex будет заменено.\n\nПрофилей: {imported.Nodes.Count}\nПодписок: {imported.Subscriptions.Count}",
                "Подтверждение восстановления", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (choice != MessageBoxResult.Yes) return;
            _snapshot = imported;
            _nodes.Clear();
            foreach (var node in _snapshot.Nodes) _nodes.Add(node);
            _subscriptions.Clear();
            foreach (var subscription in _snapshot.Subscriptions) _subscriptions.Add(subscription);
            LoadSettingsToUi();
            _selectedNode = _nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);
            NodesGrid.SelectedItem = _selectedNode;
            HomeNodesGrid.SelectedItem = _selectedNode;
            RefreshNodeView();
            UpdateServerCount();
            SaveSnapshot();
            try
            {
                await WindowsStartupService.SetEnabledAsync(_snapshot.Settings.LaunchAtLogin);
            }
            catch (Exception startupError)
            {
                _snapshot.Settings.LaunchAtLogin = false;
                LaunchAtLoginCheck.IsChecked = false;
                SaveSnapshot();
                AppendLog("Резервная копия восстановлена, но автозапуск не применён: " + startupError.Message);
            }
            ConfigureTrayIcon();
            ConfigureSubscriptionUpdateTimer();
            if (_snapshot.Settings.AutoUpdateSubscriptions) _ = CheckAutomaticSubscriptionUpdatesAsync();
            AppendLog("Резервная копия .nxb восстановлена.");
            MessageBox.Show(this, "Данные Tornex успешно восстановлены.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            AppendLog("Ошибка импорта backup: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось восстановить backup", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
    }

    private void SettingChanged(object sender, RoutedEventArgs e)
    {
        if (!_initialized) return;
        _snapshot.Settings.EnableSystemProxy = SystemProxyCheck.IsChecked == true;
        _snapshot.Settings.AutoReconnect = AutoReconnectCheck.IsChecked == true;
        _snapshot.Settings.MinimizeToTray = MinimizeToTrayCheck.IsChecked == true;
        _snapshot.Settings.LaunchAtLogin = LaunchAtLoginCheck.IsChecked == true;
        _snapshot.Settings.AutoUpdateSubscriptions = AutoUpdateSubscriptionsCheck.IsChecked == true;
        if (int.TryParse((SubscriptionUpdateIntervalBox.SelectedItem as System.Windows.Controls.ComboBoxItem)?.Tag?.ToString(), out var hours) && hours is 6 or 12 or 24 or 48)
            _snapshot.Settings.SubscriptionUpdateIntervalHours = hours;
    }

    private void ConfigureSubscriptionUpdateTimer()
    {
        if (_snapshot.Settings.AutoUpdateSubscriptions)
        {
            if (!_subscriptionUpdateTimer.IsEnabled) _subscriptionUpdateTimer.Start();
        }
        else _subscriptionUpdateTimer.Stop();
    }

    private void SubscriptionUpdateTimer_Tick(object? sender, EventArgs e) => _ = CheckAutomaticSubscriptionUpdatesAsync();

    private async Task CheckAutomaticSubscriptionUpdatesAsync()
    {
        if (!_initialized || _isClosing || _isAutoUpdatingSubscriptions || !_snapshot.Settings.AutoUpdateSubscriptions || _subscriptions.Count == 0) return;
        var intervalHours = _snapshot.Settings.SubscriptionUpdateIntervalHours is 6 or 12 or 24 or 48
            ? _snapshot.Settings.SubscriptionUpdateIntervalHours : 24;
        var now = DateTimeOffset.UtcNow;
        var last = _snapshot.Settings.LastAutomaticSubscriptionUpdateUtc;
        if (last.HasValue && now - last.Value < TimeSpan.FromHours(intervalHours)) return;

        _isAutoUpdatingSubscriptions = true;
        var cancellation = new CancellationTokenSource();
        _subscriptionUpdateCts = cancellation;
        var updated = 0;
        var failed = 0;
        try
        {
            FooterStatus.Text = "Автоматическое обновление подписок…";
            AppendLog($"Начато автоматическое обновление подписок (интервал {intervalHours} ч.).");
            foreach (var subscription in _subscriptions.ToList())
            {
                if (_isClosing) break;
                try
                {
                    await RefreshSubscriptionAsync(subscription, cancellation.Token);
                    updated++;
                    AppendLog($"Автоматически обновлена подписка {subscription.Name}: {subscription.NodeIds.Count} профилей.");
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    failed++;
                    AppendLog($"Автообновление {subscription.Name}: {ex.Message}");
                }
            }
            if (cancellation.IsCancellationRequested || _isClosing) return;
            _snapshot.Settings.LastAutomaticSubscriptionUpdateUtc = now;
            SaveSnapshot();
            FooterStatus.Text = $"Подписки обновлены: {updated}; ошибок: {failed}.";
            AppendLog($"Автообновление подписок завершено: успешно {updated}, с ошибками {failed}.");
        }
        finally
        {
            if (ReferenceEquals(_subscriptionUpdateCts, cancellation)) _subscriptionUpdateCts = null;
            cancellation.Dispose();
            _isAutoUpdatingSubscriptions = false;
        }
    }

    private void ConfigureTrayIcon()
    {
        if (!_snapshot.Settings.MinimizeToTray)
        {
            if (_trayIcon is not null) _trayIcon.Visible = false;
            return;
        }

        try
        {
            if (_trayIcon is null)
            {
                var menu = new Forms.ContextMenuStrip();
                var openItem = new Forms.ToolStripMenuItem("Открыть Tornex");
                openItem.Click += (_, _) => Dispatcher.BeginInvoke(new Action(RestoreFromTray));
                _trayConnectionItem = new Forms.ToolStripMenuItem("Отключить VPN");
                _trayConnectionItem.Click += TrayDisconnect_Click;
                var exitItem = new Forms.ToolStripMenuItem("Выход");
                exitItem.Click += TrayExit_Click;
                menu.Items.Add(openItem);
                menu.Items.Add(_trayConnectionItem);
                menu.Items.Add(new Forms.ToolStripSeparator());
                menu.Items.Add(exitItem);

                try
                {
                    var iconResource = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/tornex.ico"));
                    if (iconResource is not null)
                    {
                        using var stream = iconResource.Stream;
                        using var loadedIcon = new Drawing.Icon(stream);
                        _trayDrawingIcon = (Drawing.Icon)loadedIcon.Clone();
                    }
                }
                catch (Exception iconError)
                {
                    AppendLog("Не удалось загрузить фирменный значок трея; используется системный значок: " + iconError.Message);
                }

                _trayIcon = new Forms.NotifyIcon
                {
                    Icon = _trayDrawingIcon ?? Drawing.SystemIcons.Application,
                    Text = "Tornex VPN",
                    ContextMenuStrip = menu,
                    Visible = true
                };
                _trayIcon.MouseDoubleClick += (_, args) =>
                {
                    if (args.Button == Forms.MouseButtons.Left) Dispatcher.BeginInvoke(new Action(RestoreFromTray));
                };
            }
            _trayIcon.Visible = true;
            UpdateTrayMenu();
        }
        catch (Exception trayError)
        {
            AppendLog("Системный трей недоступен: " + trayError.Message);
            if (_trayIcon is not null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }
            _trayDrawingIcon?.Dispose();
            _trayDrawingIcon = null;
        }
    }

    private void UpdateTrayMenu()
    {
        if (_trayConnectionItem is null) return;
        _trayConnectionItem.Text = _engine.IsRunning ? "Отключить VPN" : "VPN не подключён";
        _trayConnectionItem.Enabled = _engine.IsRunning;
        if (_trayIcon is not null) _trayIcon.Text = _engine.IsRunning ? "Tornex VPN — подключено" : "Tornex VPN";
    }

    private void HideToTray()
    {
        if (!_snapshot.Settings.MinimizeToTray) return;
        ConfigureTrayIcon();
        // If Windows has no available notification area, keep the regular window/taskbar path usable.
        if (_trayIcon is null || !_trayIcon.Visible) return;
        Hide();
        FooterStatus.Text = "Tornex продолжает работать в системном трее.";
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
        Focus();
    }

    private void MainWindow_StateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Minimized && _snapshot.Settings.MinimizeToTray && _trayIcon?.Visible == true)
            HideToTray();
    }

    private async void TrayDisconnect_Click(object? sender, EventArgs e)
    {
        if (!_engine.IsRunning) return;
        try
        {
            await _engine.StopAsync();
            _activeNode = null;
            SafeRestoreSystemProxy();
            UpdateConnectionUi(false, null);
            FooterStatus.Text = "VPN отключён из системного трея.";
            AppendLog("VPN отключён через меню системного трея.");
        }
        catch (Exception ex)
        {
            AppendLog("Не удалось отключить VPN из трея: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Tornex VPN — отключение", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void TrayExit_Click(object? sender, EventArgs e)
    {
        _forceExit = true;
        Dispatcher.BeginInvoke(new Action(() =>
        {
            RestoreFromTray();
            Close();
        }));
    }

    protected override void OnContentRendered(EventArgs e)
    {
        base.OnContentRendered(e);
        if (Environment.GetCommandLineArgs().Any(arg => string.Equals(arg, "--startup", StringComparison.OrdinalIgnoreCase)))
        {
            if (_snapshot.Settings.MinimizeToTray) HideToTray();
            else WindowState = WindowState.Minimized;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _subscriptionUpdateTimer.Stop();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
        _trayDrawingIcon?.Dispose();
        _trayDrawingIcon = null;
        base.OnClosed(e);
    }

    private void UpdateCoreStatus()
    {
        var installed = _coreInstaller.IsInstalled;
        var detected = installed ? _coreInstaller.GetInstalledVersion() : null;
        CoreStatusText.Text = !installed ? "Ядро не установлено" : detected is null ? "Ядро найдено, проверка не пройдена" : detected;
        CoreVersionText.Text = !installed ? "Не установлено" : detected ?? "Не удалось запустить";
        CoreDot.Fill = detected is not null ? new SolidColorBrush(Color.FromRgb(66, 220, 203)) : new SolidColorBrush(Color.FromRgb(209, 147, 73));
        InstallCoreButton.Content = installed ? "↻  Переустановить ядро" : "↓  Установить ядро";
        UpdateConnectionHeadline();
    }

    private void OnEngineStateChanged(bool running, string status)
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            if (!running) SafeRestoreSystemProxy();
            UpdateConnectionUi(running, running ? _activeNode ?? _selectedNode : null);
            UpdateTrayMenu();
            FooterStatus.Text = status;
            AppendLog(status);
            if (!running && status.StartsWith("Ядро завершилось", StringComparison.Ordinal) && !_isClosing && _activeNode is not null && _snapshot.Settings.AutoReconnect &&
                (_reconnectCts is null || _reconnectCts.IsCancellationRequested))
                _ = AutoReconnectAsync(_activeNode);
        }));
    }

    private async Task AutoReconnectAsync(NodeProfile node)
    {
        _reconnectCts?.Cancel();
        var cts = new CancellationTokenSource();
        _reconnectCts = cts;
        try
        {
            for (var attempt = 1; attempt <= 3; attempt++)
            {
                await Task.Delay(TimeSpan.FromSeconds(attempt * 2), cts.Token);
                if (cts.IsCancellationRequested || _isClosing || _engine.IsRunning) return;
                var settings = ReadSettingsFromUi();
                try
                {
                    FooterStatus.Text = $"Повторное подключение: попытка {attempt} из 3…";
                    AppendLog($"Автоподключение: попытка {attempt} из 3.");
                    if (settings.EnableSystemProxy) SystemProxyService.Enable(settings.MixedProxyPort);
                    await _engine.StartAsync(node, settings, cts.Token);
                    if (!cts.IsCancellationRequested && !_isClosing)
                    {
                        UpdateConnectionUi(true, node);
                        FooterStatus.Text = "Соединение восстановлено после сбоя ядра.";
                        AppendLog("Автоматическое переподключение выполнено.");
                    }
                    return;
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested) { return; }
                catch (Exception ex)
                {
                    SafeRestoreSystemProxy();
                    AppendLog($"Автоподключение {attempt}/3 не удалось: {ex.Message}");
                }
            }
            FooterStatus.Text = "Автоподключение не удалось. Повторите вручную.";
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (ReferenceEquals(_reconnectCts, cts)) _reconnectCts = null;
            cts.Dispose();
        }
    }

    private void UpdateConnectionUi(bool connected, NodeProfile? node)
    {
        ConnectButton.Content = connected ? "Отключиться" : "Подключиться";
        TrafficCheckButton.IsEnabled = connected;
        ProbeAllButton.IsEnabled = !connected && _nodes.Count > 0 && !_isProbingEndpoints;
        SelectFastestButton.IsEnabled = !connected && _nodes.Any(n => n.LastTcpLatencyMs.HasValue);
        ConnectionHeadline.Text = connected ? "Туннель запущен." : "Ваше подключение.\nВаши правила.";
        ConnectionDescription.Text = connected ? $"Активный профиль: {node?.Name ?? "выбранный сервер"}. Проверьте прохождение трафика отдельным тестом." : "Выберите сервер и запустите туннель.";
        SidebarStatusText.Text = connected ? "Ядро запущено" : "Не подключено";
        SidebarStatusDot.Fill = connected ? new SolidColorBrush(Color.FromRgb(66, 220, 203)) : new SolidColorBrush(Color.FromRgb(131, 146, 168));
        UpdateConnectionHeadline();
        UpdateTrayMenu();
    }

    private void UpdateConnectionHeadline()
    {
        if (_engine.IsRunning) return;
        if (!_coreInstaller.IsInstalled)
        {
            ConnectionHeadline.Text = "Настройте Tornex VPN.";
            ConnectionDescription.Text = "Шаг 1. Установите sing-box. Шаг 2. Добавьте сервер или HTTPS-подписку.";
            return;
        }
        var node = _selectedNode;
        if (node is null)
        {
            ConnectionHeadline.Text = "Добавьте первый сервер.";
            ConnectionDescription.Text = "Вставьте VLESS/VMess/Trojan-ссылку, импортируйте конфигурацию или добавьте подписку.";
            return;
        }
        ConnectionHeadline.Text = "Ваше подключение.\nВаши правила.";
        ConnectionDescription.Text = $"Выбран сервер: {node.Name} · {node.Endpoint}";
    }

    private async void TrafficCheck_Click(object sender, RoutedEventArgs e)
    {
        if (!_engine.IsRunning)
        {
            FooterStatus.Text = "Сначала запустите VPN-туннель.";
            return;
        }
        TrafficCheckButton.IsEnabled = false;
        TrafficCheckButton.Content = "Проверяем…";
        FooterStatus.Text = "Проверка HTTPS-доступа и внешнего IP через сетевой стек Windows…";
        try
        {
            var result = await _tunnelDiagnostics.CheckAsync();
            var location = string.IsNullOrWhiteSpace(result.CountryCode) ? string.Empty : $" · {result.CountryCode}";
            FooterStatus.Text = $"HTTPS доступен · {result.ElapsedMilliseconds} мс · внешний IP: {result.PublicIp}{location}";
            AppendLog($"Сетевая проверка: HTTPS доступен за {result.ElapsedMilliseconds} мс; внешний IP {result.PublicIp}{location}. Запрос выполнен без системного прокси; это не комплексный тест утечек.");
        }
        catch (Exception ex)
        {
            FooterStatus.Text = "Сетевая проверка не пройдена. Подробности — в журнале.";
            AppendLog("Сетевая проверка: " + ex.Message);
            MessageBox.Show(this, "Не удалось получить ответ от диагностического HTTPS-сервера через сетевой стек Windows. Это может означать проблему с маршрутом, DNS, подключением к серверу или блокировку самого тестового адреса.\n\n" + ex.Message,
                "Проверка интернет-доступа", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            TrafficCheckButton.Content = "Проверить интернет и внешний IP";
            TrafficCheckButton.IsEnabled = _engine.IsRunning;
        }
    }

    private void SafeRestoreSystemProxy()
    {
        try { SystemProxyService.Restore(); }
        catch (Exception ex) { AppendLog("Не удалось восстановить системный proxy Windows: " + ex.Message); }
    }

    private void SaveSnapshot()
    {
        _snapshot.Nodes = _nodes.ToList();
        _snapshot.Subscriptions = _subscriptions.ToList();
        _snapshot.SelectedNodeId = _selectedNode?.Id;
        if (_initialized) _snapshot.Settings = ReadSettingsFromUi();
        _store.Save(_snapshot);
    }

    private void AppendLog(string message)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(() => AppendLog(message))); return; }
        if (LogBox is null) return;
        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
        if (LogBox.LineCount > 1500)
        {
            var lines = LogBox.Text.Split('\n');
            LogBox.Text = string.Join('\n', lines.Skip(lines.Length - 1200));
        }
        LogBox.ScrollToEnd();
    }

    private void ClearLogs_Click(object sender, RoutedEventArgs e) => LogBox.Clear();
    private void CopyLogs_Click(object sender, RoutedEventArgs e) { try { Clipboard.SetText(LogBox.Text); FooterStatus.Text = "Журнал скопирован."; } catch { } }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_allowClose) return;
        if (!_forceExit && _snapshot.Settings.MinimizeToTray && _trayIcon?.Visible == true)
        {
            e.Cancel = true;
            HideToTray();
            AppendLog("Окно скрыто в системный трей; VPN и фоновые обновления продолжают работать.");
            return;
        }
        e.Cancel = true;
        if (_isClosing) return;
        _isClosing = true;
        try
        {
            _reconnectCts?.Cancel();
            _subscriptionUpdateCts?.Cancel();
            _subscriptionUpdateTimer.Stop();
            await _engine.StopAsync();
            SafeRestoreSystemProxy();
            SaveSnapshot();
            _allowClose = true;
            _engine.Dispose();
            Close();
        }
        catch (Exception ex)
        {
            _isClosing = false;
            AppendLog("Завершение: " + ex.Message);
            MessageBox.Show(this, "Не удалось корректно остановить сетевое ядро. Окно оставлено открытым, чтобы вы могли повторить отключение.\n\n" + ex.Message,
                "Tornex VPN — остановка", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
