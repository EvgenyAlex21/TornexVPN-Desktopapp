using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Net;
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
    private readonly XrayCoreInstaller _xrayCoreInstaller = new();
    private readonly RemoteRuleSetService _remoteRuleSetService = new();
    private readonly TrafficMonitorService _trafficMonitor = new();
    private readonly UpdateService _updateService = new();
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
    private bool _isMeasuringVpnRtt;
    private bool _isAutoUpdatingSubscriptions;
    private bool _isAutoUpdatingRuleSets;
    private bool _forceExit;
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayConnectionItem;
    private Drawing.Icon? _trayDrawingIcon;
    private readonly DispatcherTimer _subscriptionUpdateTimer = new() { Interval = TimeSpan.FromMinutes(15) };
    private readonly DispatcherTimer _ruleSetUpdateTimer = new() { Interval = TimeSpan.FromMinutes(15) };
    private readonly DispatcherTimer _connectionDurationTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private DateTimeOffset? _connectionStartedAt;
    private CancellationTokenSource? _subscriptionUpdateCts;
    private CancellationTokenSource? _ruleSetUpdateCts;
    private NodeProfile? _activeNode;
    private CancellationTokenSource? _reconnectCts;
    private string _currentPage = "home";
    private NodeProfile? _selectedNode;

    public ICollectionView? NodesView => _nodesView;
    public ObservableCollection<SubscriptionProfile> Subscriptions => _subscriptions;

    public IReadOnlyList<ChecklistItem> ImplementedItems { get; } =
    [
        new("Android-style Windows UI", "Главная панель Android Tornex с выбранным сервером, трафиком, счётчиками и подписками; отдельный список профилей, компактная навигация и постоянная правая панель подключения."),
        new("Windows Kill Switch через WFP", "Постоянные IPv4/IPv6 ALE_AUTH_CONNECT block filters, разрешения Tornex/sing-box/Xray/loopback и команда аварийного восстановления.") ,
        new("Удалённые Rule Sets", "HTTPS-загрузка, проверка binary/source, SHA-256, atomic replace, расписание и подключение локальных наборов к route rules."),
        new("Настоящий VPN RTT", "Последовательный запуск каждого профиля как системного TUN и измерение HTTPS round-trip через Windows network stack с фиксацией внешнего IP."),
        new("Живая статистика трафика", "Локальный WebSocket Clash API /traffic, скорость upload/download и интегрированные счётчики сессии."),
        new("QR-импорт и экспорт", "Чтение QR из PNG/JPEG/BMP и экспорт выбранного профиля в PNG QR.") ,
        new("Xray transport bridge", "Xray-core sidecar для XHTTP/splithttp и KCP; Xray JSON сохраняется как нативная конфигурация и проксируется через локальный SOCKS в sing-box TUN."),
        new("Установщик Windows", "Inno Setup x64, elevated install, ярлыки, обновление приложения и снятие WFP-фильтров при удалении."),
        new("Проверяемый канал обновлений", "HTTPS manifest, SHA-256, закреплённый Authenticode thumbprint, проверка подписи и запуск обновляющего установщика.")
    ];

    public IReadOnlyList<ChecklistItem> RemainingItems { get; } =
    [
        new("Сертификат издателя", "Нужен собственный code-signing сертификат PFX/Windows Certificate Store с закрытым ключом; он не создаётся и не хранится в исходниках."),
        new("Публичный канал обновлений", "Нужно разместить подписанный TornexVPN-Setup-2.1.0.exe и JSON-манифест на собственном HTTPS-домене/GitHub Releases, затем указать URL и thumbprint в настройках."),
        new("Сборка и системная приёмка Windows", "Требуется компиляция на Windows 10/11, проверка WFP на тестовой машине, TUN/DNS/IPv4/IPv6, sleep/resume, crash recovery и различные VPN-протоколы."),
        new("Подписание и распространение release", "В текущей среде нет твоего сертификата издателя, поэтому скрипт подписи готов, но готовый EXE/Setup не может быть выдан за подписанный.")
    ];

    private const int ReleaseScopeTaskCount = 9; // 8 core functions + the Android-style Windows UI; QA and publisher credentials remain external gates.
    public int ReleaseProgress => (int)Math.Round(Math.Min(ImplementedItems.Count, ReleaseScopeTaskCount) * 100d / ReleaseScopeTaskCount);
    public string ReleaseProgressText => $"{ReleaseProgress}%";

    public MainWindow()
    {
        StartupDiagnostics.Write("MainWindow constructor: InitializeComponent starting.");
        InitializeComponent();
        StartupDiagnostics.Write("MainWindow constructor: InitializeComponent completed.");
        try
        {
            StartupDiagnostics.Write("MainWindow initialization: preparing application directories.");
            AppPaths.EnsureDirectories();
            StartupDiagnostics.Write("MainWindow initialization: restoring a stale system proxy backup if present.");
            SystemProxyService.RestoreIfStale();
            StartupDiagnostics.Write("MainWindow initialization: loading encrypted profile vault.");
            _snapshot = _store.Load();
            _snapshot.Nodes ??= [];
            _snapshot.Subscriptions ??= [];
            _snapshot.Settings ??= new AppSettings();
            _snapshot.Settings.DirectDomains ??= [];
            _snapshot.Settings.ProxyDomains ??= [];
            _snapshot.Settings.BlockedDomains ??= [];
            _snapshot.Settings.RouteRules ??= [];
            _snapshot.Settings.RemoteRuleSets ??= [];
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
            _trafficMonitor.LogReceived += AppendLog;
            _trafficMonitor.StatsChanged += OnTrafficStatsChanged;
            StartupDiagnostics.Write("MainWindow initialization: binding data and loading settings into UI.");
            LoadSettingsToUi();
            _selectedNode = _nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);
            if (_selectedNode is not null)
            {
                NodesGrid.SelectedItem = _selectedNode;
            }
            UpdateConnectionHeadline();
            UpdateServerCount();
            UpdateCoreStatus();
            _initialized = true;
            AppendLog("Tornex VPN Windows 2.1.0 запущен.");
            AppendLog("Локальное хранилище защищено DPAPI для текущей учётной записи Windows.");
            _subscriptionUpdateTimer.Tick += SubscriptionUpdateTimer_Tick;
            _ruleSetUpdateTimer.Tick += RuleSetUpdateTimer_Tick;
            _connectionDurationTimer.Tick += (_, _) => RefreshConnectionDuration();
            _connectionDurationTimer.Start();
            ConfigureSubscriptionUpdateTimer();
            ConfigureRuleSetUpdateTimer();
            StartupDiagnostics.Write("MainWindow initialization: configuring timers and tray icon.");
            ConfigureTrayIcon();
            UpdateRemoteRuleSetCount();
            if (_snapshot.Settings.AutoUpdateSubscriptions)
                Dispatcher.BeginInvoke(new Action(() => _ = CheckAutomaticSubscriptionUpdatesAsync()));
            if ((_snapshot.Settings.RemoteRuleSets?.Any(x => x.Enabled) ?? false))
                Dispatcher.BeginInvoke(new Action(() => _ = CheckAutomaticRuleSetUpdatesAsync()));
        }
        catch (Exception ex)
        {
            StartupDiagnostics.WriteException("MainWindow initialization", ex);
            // Do not Close() an unshown Window from its constructor. Let App.OnStartup
            // display the fatal error and log path instead of trying to Show a closed window.
            throw;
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
        SearchBox.Visibility = page == "servers" ? Visibility.Visible : Visibility.Collapsed;
        foreach (var button in new[] { NavHome, NavServers, NavSubs, NavRouting, NavSettings, NavRoadmap, NavLogs })
        {
            button.Background = new SolidColorBrush(Color.FromRgb(17, 22, 34));
            button.BorderBrush = new SolidColorBrush(Color.FromRgb(32, 40, 57));
            button.Foreground = (Brush)FindResource("MutedBrush");
        }
        var active = page switch { "home" => NavHome, "servers" => NavServers, "subscriptions" => NavSubs, "routing" => NavRouting, "settings" => NavSettings, "roadmap" => NavRoadmap, _ => NavLogs };
        active.Background = new SolidColorBrush(Color.FromRgb(37, 33, 63));
        active.BorderBrush = new SolidColorBrush(Color.FromRgb(90, 77, 138));
        active.Foreground = (Brush)FindResource("AccentBrush");
        if (page == "servers") UpdateServerCount();
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => Navigate("home", "Главная", "Ваше подключение и конфигурации");
    private void NavServers_Click(object sender, RoutedEventArgs e) => Navigate("servers", "Серверы", "Импортируйте профили, управляйте узлами и выбирайте маршрут подключения");
    private void NavSubs_Click(object sender, RoutedEventArgs e) => Navigate("subscriptions", "Магазин", "Подписки и источники конфигураций");
    private void NavRouting_Click(object sender, RoutedEventArgs e) => Navigate("routing", "Маршруты", "Правила трафика, приложения и удалённые Rule Sets");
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
        var node = _selectedNode ?? NodesGrid.SelectedItem as NodeProfile;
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
            if (XrayCoreConfigBuilder.RequiresXrayCore(node))
            {
                if (!_xrayCoreInstaller.IsInstalled || _xrayCoreInstaller.GetInstalledVersion() is null)
                {
                    var install = MessageBox.Show(this, "Профиль использует Xray-транспорт (XHTTP/KCP) или полный Xray JSON. Установить официальное Xray-core сейчас?\n\nАрхив будет получен из официального GitHub Releases с проверкой опубликованного SHA-256.", "Требуется Xray-core", MessageBoxButton.YesNo, MessageBoxImage.Question);
                    if (install != MessageBoxResult.Yes) return;
                    ConnectButton.IsEnabled = false;
                    try
                    {
                        await _xrayCoreInstaller.InstallAsync(new Progress<string>(message => { FooterStatus.Text = message; AppendLog(message); }));
                        if (WfpKillSwitchService.IsEnabled()) WfpKillSwitchService.RefreshXrayApplicationPermit();
                    }
                    finally { ConnectButton.IsEnabled = true; }
                }
            }
            _activeNode = node;
            if (settings.KillSwitchEnabled)
                WfpKillSwitchService.Enable(); // Pre-tunnel lock: physical egress remains blocked while the TUN adapter is being created.
            if (settings.EnableSystemProxy) SystemProxyService.Enable(settings.MixedProxyPort);
            else SystemProxyService.Restore();
            await _engine.StartAsync(node, settings);
            if (settings.KillSwitchEnabled)
                WfpKillSwitchService.Enable(settings.TunIPv4); // Permit application flows only when WFP selects the TUN next-hop.
            UpdateConnectionUi(true, node);
            FooterStatus.Text = "Ядро запущено; сквозная проверка трафика не выполнялась.";
        }
        catch (Exception ex)
        {
            if (_engine.IsRunning)
            {
                try { await _engine.StopAsync(); }
                catch (Exception stopError) { AppendLog("Ошибка остановки после сбоя подключения: " + stopError.Message); }
            }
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

    private void ImportQr_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Импорт QR-кода VPN", Filter = "Изображения QR (*.png;*.jpg;*.jpeg;*.bmp)|*.png;*.jpg;*.jpeg;*.bmp|Все файлы (*.*)|*.*" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var payload = QrCodeService.DecodeImage(dialog.FileName);
            ImportText(payload, Path.GetFileNameWithoutExtension(dialog.FileName));
            AppendLog("Конфигурация прочитана из QR-кода.");
        }
        catch (Exception ex) { AppendLog("QR-импорт: " + ex.Message); MessageBox.Show(this, ex.Message, "QR-импорт", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void ExportQr_Click(object sender, RoutedEventArgs e)
    {
        var node = SelectedGridNode();
        if (node is null) { MessageBox.Show(this, "Выберите профиль для экспорта в QR."); return; }
        var dialog = new SaveFileDialog { Title = "Экспорт профиля в QR", Filter = "PNG image (*.png)|*.png", DefaultExt = ".png", AddExtension = true, FileName = $"{SafeFileName(node.Name)}.png" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var bytes = QrCodeService.CreatePng(node.RawConfig);
            File.WriteAllBytes(dialog.FileName, bytes);
            FooterStatus.Text = "QR-код экспортирован.";
            AppendLog($"Профиль «{node.Name}» экспортирован в QR PNG.");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "QR-экспорт", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private static string SafeFileName(string value)
    {
        var invalid = Path.GetInvalidFileNameChars().ToHashSet();
        var safe = new string((value ?? "Tornex-profile").Select(c => invalid.Contains(c) ? '_' : c).ToArray()).Trim();
        return safe.Length == 0 ? "Tornex-profile" : safe[..Math.Min(safe.Length, 80)];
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
        }
        else if (_selectedNode is null)
        {
            _selectedNode = _nodes.FirstOrDefault(n => n.SubscriptionId == subscription.Id) ?? _nodes.FirstOrDefault();
            _snapshot.SelectedNodeId = _selectedNode?.Id;
            NodesGrid.SelectedItem = _selectedNode;
        }
        RefreshNodeView();
        UpdateConnectionHeadline();
        UpdateServerCount();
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
        if (sender is not System.Windows.Controls.DataGrid grid || grid.SelectedItem is not NodeProfile node) return;
        _selectedNode = node;
        if (_snapshot is not null) _snapshot.SelectedNodeId = node.Id;
        UpdateConnectionHeadline();
        UpdateServerCount();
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
        SaveSnapshot();
        UpdateConnectionHeadline();
        UpdateServerCount();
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

    private NodeProfile? SelectedGridNode() => _selectedNode ?? NodesGrid.SelectedItem as NodeProfile;

    private void SearchBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) => RefreshNodeView();
    private void RefreshNodeView() { _nodesView?.Refresh(); UpdateServerCount(); }
    private void UpdateServerCount()
    {
        var favorites = _nodes.Count(n => n.Favorite);
        if (ServerCountText is not null)
            ServerCountText.Text = $"{_nodes.Count} серверов · {favorites} в избранном";
        if (HomeServerCountText is not null)
            HomeServerCountText.Text = $"{_nodes.Count} конфигураций · {favorites} в избранном";
        if (HomeServersStat is not null) HomeServersStat.Text = _nodes.Count.ToString(CultureInfo.InvariantCulture);
        if (HomeSubscriptionsStat is not null) HomeSubscriptionsStat.Text = _subscriptions.Count.ToString(CultureInfo.InvariantCulture);
        if (HomeFavoritesStat is not null) HomeFavoritesStat.Text = favorites.ToString(CultureInfo.InvariantCulture);

        if (ProbeAllButton is not null) ProbeAllButton.IsEnabled = _nodes.Count > 0 && !_engine.IsRunning && !_isProbingEndpoints;
        if (SelectFastestButton is not null) SelectFastestButton.IsEnabled = _nodes.Any(n => n.LastTcpLatencyMs.HasValue) && !_engine.IsRunning;
        if (HomeAutoSelectButton is not null) HomeAutoSelectButton.IsEnabled = _nodes.Count > 0 && !_engine.IsRunning && !_isMeasuringVpnRtt;

        var visibleCount = _nodesView?.Cast<NodeProfile>().Count() ?? _nodes.Count;
        var noVisibleNodes = visibleCount == 0;
        var hasSelected = _selectedNode is not null && _nodes.Any(n => n.Id == _selectedNode.Id);

        if (HomeSelectedCard is not null)
            HomeSelectedCard.Visibility = hasSelected ? Visibility.Visible : Visibility.Collapsed;
        if (HomeEmptyState is not null)
        {
            HomeEmptyState.Visibility = hasSelected ? Visibility.Collapsed : Visibility.Visible;
            if (_nodes.Count == 0)
            {
                HomeEmptyTitle.Text = "Серверов пока нет";
                HomeEmptySubtitle.Text = "Добавьте ссылку, подписку или файл конфигурации.";
            }
            else
            {
                HomeEmptyTitle.Text = "Сервер не выбран";
                HomeEmptySubtitle.Text = "Выберите конфигурацию во вкладке «Серверы», чтобы подключиться или проверить её.";
            }
        }
        if (HomeSubscriptionsEmpty is not null)
            HomeSubscriptionsEmpty.Visibility = _subscriptions.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        if (ServersEmptyState is not null)
        {
            ServersEmptyState.Visibility = noVisibleNodes ? Visibility.Visible : Visibility.Collapsed;
            ServersEmptyTitle.Text = _nodes.Count == 0 ? "Добавьте первый сервер" : "Совпадений не найдено";
            ServersEmptySubtitle.Text = _nodes.Count == 0
                ? "Вставьте VLESS/VMess/Trojan-ссылку, импортируйте файл или добавьте подписку."
                : "Измените поисковый запрос или очистите поле поиска.";
        }

        UpdateHomeSelectedCard();
    }

    private void UpdateHomeSelectedCard()
    {
        if (HomeSelectedName is null) return;
        var preferredNode = _engine.IsRunning && _activeNode is not null ? _activeNode : _selectedNode;
        var node = preferredNode is not null ? _nodes.FirstOrDefault(n => n.Id == preferredNode.Id) : null;
        if (node is null)
        {
            HomeSelectedName.Text = "Выберите конфигурацию";
            HomeSelectedEndpoint.Text = "—";
            HomeSelectedProtocol.Text = "VPN";
            HomeSelectedTcpText.Text = "Проверка не выполнялась";
            HomeSelectedVpnRttText.Text = "—";
            return;
        }

        HomeSelectedName.Text = node.Name;
        HomeSelectedEndpoint.Text = node.Endpoint;
        HomeSelectedProtocol.Text = node.Protocol.ToUpperInvariant();
        HomeSelectedTcpText.Text = node.TcpLatencyDisplay;
        HomeSelectedVpnRttText.Text = node.VpnRttDisplay;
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
        KillSwitchCheck.IsChecked = WfpKillSwitchService.IsEnabled();
        UpdateManifestUrlBox.Text = s.UpdateManifestUrl ?? string.Empty;
        UpdatePublisherThumbprintBox.Text = s.UpdatePublisherThumbprint ?? string.Empty;
        SelectCombo(SubscriptionUpdateIntervalBox, (s.SubscriptionUpdateIntervalHours is 6 or 12 or 24 or 48 ? s.SubscriptionUpdateIntervalHours : 24).ToString(CultureInfo.InvariantCulture));
        BypassLanCheck.IsChecked = s.BypassLan;
        DirectDomainsBox.Text = string.Join(Environment.NewLine, s.DirectDomains);
        ProxyDomainsBox.Text = string.Join(Environment.NewLine, s.ProxyDomains);
        BlockedDomainsBox.Text = string.Join(Environment.NewLine, s.BlockedDomains);
        RefreshRouteRulesCount();
        UpdateRemoteRuleSetCount();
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

    private void UpdateRemoteRuleSetCount()
    {
        if (RemoteRuleSetsCountText is null) return;
        var all = _snapshot.Settings.RemoteRuleSets ?? [];
        var enabled = all.Count(x => x.Enabled);
        var loaded = all.Count(x => x.Enabled && File.Exists(x.FilePath));
        RemoteRuleSetsCountText.Text = $"Удалённые Rule Sets: {enabled} включено · {loaded} загружено";
    }

    private void ManageRemoteRuleSets_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.IsRunning)
        {
            MessageBox.Show(this, "Перед изменением Rule Sets отключите VPN. Файлы и правила будут применены при следующем запуске туннеля.", "Remote Rule Sets", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var current = _snapshot.Settings.RemoteRuleSets ?? [];
        var dialog = new RemoteRuleSetsWindow(current) { Owner = this };
        if (dialog.ShowDialog() != true) return;
        var retained = dialog.Result.ToList();
        var retainedIds = retained.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var removed in current.Where(x => !retainedIds.Contains(x.Id)))
        {
            try { if (File.Exists(removed.FilePath)) File.Delete(removed.FilePath); } catch (Exception ex) { AppendLog("Не удалось удалить локальный Rule Set: " + ex.Message); }
        }
        _snapshot.Settings.RemoteRuleSets = retained;
        UpdateRemoteRuleSetCount();
        SaveSnapshot();
        ConfigureRuleSetUpdateTimer();
        FooterStatus.Text = $"Rule Sets сохранены: {retained.Count(x => x.Enabled)} включено.";
        AppendLog($"Remote Rule Sets сохранены: {retained.Count} всего, {retained.Count(x => x.Enabled)} включено.");
    }

    private void ConfigureRuleSetUpdateTimer()
    {
        if ((_snapshot.Settings.RemoteRuleSets?.Any(x => x.Enabled) ?? false))
        {
            if (!_ruleSetUpdateTimer.IsEnabled) _ruleSetUpdateTimer.Start();
        }
        else _ruleSetUpdateTimer.Stop();
    }

    private void RuleSetUpdateTimer_Tick(object? sender, EventArgs e) => _ = CheckAutomaticRuleSetUpdatesAsync();

    private async Task CheckAutomaticRuleSetUpdatesAsync()
    {
        if (!_initialized || _isClosing || _engine.IsRunning || _isAutoUpdatingRuleSets || !(_snapshot.Settings.RemoteRuleSets?.Any(x => x.Enabled) ?? false)) return;
        _isAutoUpdatingRuleSets = true;
        var cts = new CancellationTokenSource();
        _ruleSetUpdateCts = cts;
        try
        {
            var progress = new Progress<string>(message => { FooterStatus.Text = message; AppendLog(message); });
            var updated = await _remoteRuleSetService.UpdateDueAsync(_snapshot.Settings.RemoteRuleSets, progress, cts.Token);
            if (updated > 0)
            {
                SaveSnapshot();
                UpdateRemoteRuleSetCount();
                FooterStatus.Text = $"Rule Sets обновлены: {updated}. Для применения правил перезапустите VPN.";
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (Exception ex) { AppendLog("Автообновление Rule Sets: " + ex.Message); FooterStatus.Text = "Ошибка автообновления Rule Sets; подробности в журнале."; }
        finally
        {
            if (ReferenceEquals(_ruleSetUpdateCts, cts)) _ruleSetUpdateCts = null;
            cts.Dispose();
            _isAutoUpdatingRuleSets = false;
        }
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
            RemoteRuleSets = _snapshot.Settings.RemoteRuleSets ?? [],
            KillSwitchEnabled = KillSwitchCheck.IsChecked == true,
            UpdateManifestUrl = UpdateManifestUrlBox.Text.Trim(),
            UpdatePublisherThumbprint = UpdatePublisherThumbprintBox.Text.Trim(),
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
            var currentlyEnabled = WfpKillSwitchService.IsEnabled();
            if (settings.KillSwitchEnabled)
            {
                if (!currentlyEnabled)
                {
                    var confirmation = MessageBox.Show(this,
                        "ВНИМАНИЕ: будет установлен постоянный fail-closed Kill Switch. До запуска туннеля обычные приложения не смогут выходить в сеть; после создания TUN им будет разрешён только next-hop через виртуальный VPN-интерфейс. Прямой выход через физическую сеть останется заблокирован. Фильтры переживают аварию/перезагрузку.\n\nОтключить можно в настройках Tornex или командой TornexVPN.exe --disable-killswitch. Включить?",
                        "Включение Windows Kill Switch", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                    if (confirmation != MessageBoxResult.Yes) { KillSwitchCheck.IsChecked = false; settings.KillSwitchEnabled = false; }
                    else WfpKillSwitchService.Enable(_engine.IsRunning ? settings.TunIPv4 : null);
                }
                else if (_engine.IsRunning) WfpKillSwitchService.Enable(settings.TunIPv4);
            }
            else if (currentlyEnabled) WfpKillSwitchService.Disable();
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
            ConfigureRuleSetUpdateTimer();
            if (settings.AutoUpdateSubscriptions) _ = CheckAutomaticSubscriptionUpdatesAsync();
            if (settings.RemoteRuleSets.Any(x => x.Enabled)) _ = CheckAutomaticRuleSetUpdatesAsync();
            FooterStatus.Text = "Настройки сохранены.";
            AppendLog("Параметры сети, автозапуска, трея и расписания подписок сохранены. Изменения сетевой конфигурации применяются при следующем запуске туннеля.");
        }
        catch (Exception ex)
        {
            KillSwitchCheck.IsChecked = WfpKillSwitchService.IsEnabled();
            _snapshot.Settings.KillSwitchEnabled = KillSwitchCheck.IsChecked == true;
            MessageBox.Show(this, ex.Message, "Не удалось сохранить настройки", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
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
            StartupDiagnostics.Write("MainWindow initialization: binding data and loading settings into UI.");
            LoadSettingsToUi();
            _selectedNode = _nodes.FirstOrDefault(n => n.Id == _snapshot.SelectedNodeId);
            NodesGrid.SelectedItem = _selectedNode;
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
        _snapshot.Settings.KillSwitchEnabled = KillSwitchCheck.IsChecked == true;
        _snapshot.Settings.UpdateManifestUrl = UpdateManifestUrlBox.Text.Trim();
        _snapshot.Settings.UpdatePublisherThumbprint = UpdatePublisherThumbprintBox.Text.Trim();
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
        _ruleSetUpdateTimer.Stop();
        _ = _trafficMonitor.DisposeAsync();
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
        var xray = _xrayCoreInstaller.IsInstalled ? _xrayCoreInstaller.GetInstalledVersion() : null;
        CoreVersionText.Text = (!installed ? "sing-box: нет" : "sing-box: " + (detected ?? "ошибка")) + Environment.NewLine + "Xray: " + (xray ?? "не установлен");
        CoreDot.Fill = detected is not null ? new SolidColorBrush(Color.FromRgb(52, 211, 153)) : new SolidColorBrush(Color.FromRgb(209, 147, 73));
        if (CoreDockDot is not null) CoreDockDot.Fill = CoreDot.Fill;
        InstallCoreButton.Content = installed ? "↻  Переустановить ядро" : "↓  Установить ядро";
        UpdateConnectionHeadline();
    }

    private void OnEngineStateChanged(bool running, string status)
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            if (!running) { SafeRestoreSystemProxy(); _trafficMonitor.Stop(); }
            else if (_engine.ControllerPort > 0 && !string.IsNullOrWhiteSpace(_engine.ControllerSecret)) _trafficMonitor.Start(_engine.ControllerPort, _engine.ControllerSecret);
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
                    if (XrayCoreConfigBuilder.RequiresXrayCore(node) && WfpKillSwitchService.IsEnabled())
                        WfpKillSwitchService.RefreshXrayApplicationPermit();
                    if (settings.KillSwitchEnabled) WfpKillSwitchService.Enable();
                    if (settings.EnableSystemProxy) SystemProxyService.Enable(settings.MixedProxyPort);
                    await _engine.StartAsync(node, settings, cts.Token);
                    if (settings.KillSwitchEnabled) WfpKillSwitchService.Enable(settings.TunIPv4);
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

    private void OnTrafficStatsChanged(TrafficStats stats)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(() => OnTrafficStatsChanged(stats))); return; }
        DownloadRateText.Text = stats.DownloadRateDisplay;
        UploadRateText.Text = stats.UploadRateDisplay;
        TrafficTotalText.Text = stats.TotalDisplay;
    }

    private async void MeasureBestVpnRtt_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.IsRunning || _isMeasuringVpnRtt || _nodes.Count == 0)
        {
            MessageBox.Show(this, _nodes.Count == 0 ? "Сначала импортируйте профили." : "Для VPN RTT отключите текущий VPN и дождитесь завершения другой диагностики.", "VPN RTT", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var answer = MessageBox.Show(this,
            "Tornex по очереди установит каждый профиль как системный VPN, выполнит реальный HTTPS round-trip через Windows TUN, проверит внешний IP и отключит профиль перед следующим. Это временно меняет системный маршрут и может прерывать текущие соединения. Метрика — HTTP round-trip, не ICMP ping. Продолжить?",
            "Измерение реального VPN RTT", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;

        _isMeasuringVpnRtt = true;
        MeasureVpnRttButton.IsEnabled = false;
        if (HomeAutoSelectButton is not null) HomeAutoSelectButton.IsEnabled = false;
        var candidates = _nodes.ToArray();
        var completed = 0;
        var successful = 0;
        NodeProfile? fastest = null;
        try
        {
            foreach (var node in candidates)
            {
                if (_isClosing) break;
                FooterStatus.Text = $"VPN RTT: {node.Name} · {completed + 1}/{candidates.Length}…";
                AppendLog($"VPN RTT: запуск профиля {node.Name}.");
                var settings = ReadSettingsFromUi();
                var started = false;
                try
                {
                    if (XrayCoreConfigBuilder.RequiresXrayCore(node) && (!_xrayCoreInstaller.IsInstalled || _xrayCoreInstaller.GetInstalledVersion() is null))
                    {
                        await _xrayCoreInstaller.InstallAsync(new Progress<string>(message => { FooterStatus.Text = message; AppendLog(message); }));
                        if (WfpKillSwitchService.IsEnabled()) WfpKillSwitchService.RefreshXrayApplicationPermit();
                    }
                    if (settings.KillSwitchEnabled) WfpKillSwitchService.Enable();
                    if (settings.EnableSystemProxy) SystemProxyService.Enable(settings.MixedProxyPort); else SystemProxyService.Restore();
                    _activeNode = node;
                    await _engine.StartAsync(node, settings);
                    started = true;
                    if (settings.KillSwitchEnabled) WfpKillSwitchService.Enable(settings.TunIPv4);
                    await Task.Delay(900); // Give the virtual route and DNS hijack time to settle.
                    var tunnelCheck = await _tunnelDiagnostics.CheckAsync();
                    var rtt = (int)Math.Clamp(tunnelCheck.ElapsedMilliseconds, 1, int.MaxValue);
                    node.SetVpnRttResult(rtt);
                    successful++;
                    if (fastest is null || rtt < fastest.LastVpnRttMs.GetValueOrDefault(int.MaxValue)) fastest = node;
                    AppendLog($"VPN HTTP round-trip {node.Name}: {rtt} мс; внешний IP через системный TUN: {tunnelCheck.PublicIp}{(string.IsNullOrWhiteSpace(tunnelCheck.CountryCode) ? string.Empty : " · " + tunnelCheck.CountryCode)}.");
                }
                catch (Exception ex)
                {
                    node.SetVpnRttResult(null);
                    AppendLog($"VPN RTT {node.Name}: не удалось измерить: {ex.Message}");
                }
                finally
                {
                    if (started || _engine.IsRunning)
                    {
                        try { await _engine.StopAsync(); }
                        catch (Exception ex) { AppendLog("Не удалось завершить диагностический туннель: " + ex.Message); throw; }
                    }
                    _activeNode = null;
                    SafeRestoreSystemProxy();
                    UpdateConnectionUi(false, null);
                }
                completed++;
            }
            SaveSnapshot();
            if (fastest is null)
            {
                FooterStatus.Text = $"VPN RTT не измерен ни для одного профиля ({completed}/{candidates.Length}).";
                MessageBox.Show(this, "Ни один профиль не прошёл VPN RTT-проверку. Проверьте конфигурации и журнал.", "VPN RTT", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            _selectedNode = fastest;
            _snapshot.SelectedNodeId = fastest.Id;
            NodesGrid.SelectedItem = fastest;
            UpdateConnectionHeadline();
            FooterStatus.Text = $"Лучший VPN RTT: {fastest.Name} · {fastest.LastVpnRttMs} мс. Успешно {successful}/{completed}.";
            AppendLog($"Автовыбор завершён: {fastest.Name} ({fastest.LastVpnRttMs} мс), успешных {successful}/{completed}.");
            if (MessageBox.Show(this, $"Минимальная измеренная задержка: {fastest.Name} — {fastest.LastVpnRttMs} мс. Подключиться к этому узлу?", "Лучший VPN-сервер", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
                Connect_Click(this, new RoutedEventArgs());
        }
        catch (Exception ex)
        {
            AppendLog("Измерение VPN RTT прервано: " + ex.Message);
            MessageBox.Show(this, ex.Message, "VPN RTT", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _isMeasuringVpnRtt = false;
            MeasureVpnRttButton.IsEnabled = !_engine.IsRunning && _nodes.Count > 0;
            if (HomeAutoSelectButton is not null) HomeAutoSelectButton.IsEnabled = !_engine.IsRunning && _nodes.Count > 0;
            UpdateServerCount();
            SafeRestoreSystemProxy();
        }
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        var manifestUrl = UpdateManifestUrlBox.Text.Trim();
        var thumbprint = UpdatePublisherThumbprintBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(manifestUrl) || string.IsNullOrWhiteSpace(thumbprint))
        {
            MessageBox.Show(this, "Сначала укажите HTTPS URL JSON-манифеста и закреплённый thumbprint сертификата издателя.", "Канал обновлений", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var button = sender as System.Windows.Controls.Button;
        if (button is not null) button.IsEnabled = false;
        try
        {
            var progress = new Progress<string>(message => { FooterStatus.Text = message; AppendLog(message); });
            var manifest = await _updateService.GetManifestAsync(manifestUrl);
            var current = typeof(MainWindow).Assembly.GetName().Version ?? new Version(2, 0, 0);
            var offered = Version.Parse(manifest.Version);
            if (offered <= current)
            {
                MessageBox.Show(this, $"Установлена версия {current}; доступная версия {offered}. Обновление не требуется.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (MessageBox.Show(this, $"Доступна Tornex VPN {manifest.Version}.\n\n{manifest.ReleaseNotes}\n\nЗагрузить и проверить установщик?", "Обновление Tornex VPN", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            var update = await _updateService.DownloadAndVerifyAsync(manifest, thumbprint, progress);
            if (MessageBox.Show(this, "SHA-256 и подпись издателя проверены. Tornex закроется, затем запустится установщик обновления. Продолжить?", "Обновление проверено", MessageBoxButton.YesNo, MessageBoxImage.Information) != MessageBoxResult.Yes) return;
            await _engine.StopAsync();
            _trafficMonitor.Stop();
            SafeRestoreSystemProxy();
            SaveSnapshot();
            UpdateService.LaunchInstallerAndExit(update);
            _allowClose = true;
            _engine.Dispose();
            Close();
        }
        catch (Exception ex)
        {
            AppendLog("Проверка/установка обновления: " + ex.Message);
            MessageBox.Show(this, ex.Message, "Не удалось обновить Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { if (button is not null) button.IsEnabled = true; }
    }

    private void DisableKillSwitch_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Удалить постоянные фильтры Tornex Kill Switch и восстановить обычный исходящий сетевой доступ Windows?", "Отключение Kill Switch", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            WfpKillSwitchService.Disable();
            KillSwitchCheck.IsChecked = false;
            _snapshot.Settings.KillSwitchEnabled = false;
            SaveSnapshot();
            FooterStatus.Text = "Windows Kill Switch отключён.";
            AppendLog("Постоянные WFP-фильтры Tornex удалены.");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Не удалось отключить Kill Switch", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private void UpdateConnectionUi(bool connected, NodeProfile? node)
    {
        if (connected) _connectionStartedAt ??= DateTimeOffset.Now;
        else _connectionStartedAt = null;
        ConnectButton.Content = connected ? "Ⅱ" : "⏻";
        ConnectButton.ToolTip = connected ? "Отключить VPN" : "Подключить VPN";
        ConnectButton.Background = connected
            ? new SolidColorBrush(Color.FromRgb(52, 211, 153))
            : new SolidColorBrush(Color.FromRgb(139, 123, 255));
        ConnectButton.BorderBrush = ConnectButton.Background;
        ConnectionStateText.Text = connected ? "Подключено" : "Не подключено";
        ConnectionStateText.Foreground = connected
            ? new SolidColorBrush(Color.FromRgb(52, 211, 153))
            : new SolidColorBrush(Color.FromRgb(242, 243, 248));
        TrafficCheckButton.IsEnabled = connected;
        ProbeAllButton.IsEnabled = !connected && _nodes.Count > 0 && !_isProbingEndpoints;
        SelectFastestButton.IsEnabled = !connected && _nodes.Any(n => n.LastTcpLatencyMs.HasValue);
        MeasureVpnRttButton.IsEnabled = !connected && _nodes.Count > 0 && !_isMeasuringVpnRtt;
        if (HomeAutoSelectButton is not null) HomeAutoSelectButton.IsEnabled = !connected && _nodes.Count > 0 && !_isMeasuringVpnRtt;
        SidebarStatusText.Text = connected ? "ONLINE" : "OFFLINE";
        SidebarStatusDot.Fill = connected ? new SolidColorBrush(Color.FromRgb(52, 211, 153)) : new SolidColorBrush(Color.FromRgb(131, 146, 168));
        RefreshConnectionDuration();
        if (connected)
        {
            ConnectionHeadline.Text = node?.Name ?? "Туннель активен";
            ConnectionDescription.Text = node is null ? "Системный туннель sing-box запущен." : $"{node.Protocol} · {node.Endpoint}";
        }
        else UpdateConnectionHeadline();
        UpdateTrayMenu();
    }

    private void RefreshConnectionDuration()
    {
        if (ConnectionDurationText is null) return;
        if (!_engine.IsRunning || _connectionStartedAt is null)
        {
            ConnectionDurationText.Text = "—";
            return;
        }
        var elapsed = DateTimeOffset.Now - _connectionStartedAt.Value;
        ConnectionDurationText.Text = elapsed.TotalHours >= 100
            ? $"{(int)elapsed.TotalDays:00}:{elapsed.Hours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}"
            : $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
    }

    private void UpdateConnectionHeadline()
    {
        UpdateHomeSelectedCard();
        if (_engine.IsRunning) return;
        var node = _selectedNode;
        if (!_coreInstaller.IsInstalled)
        {
            ConnectionHeadline.Text = "Ядро не установлено";
            ConnectionDescription.Text = "Установите sing-box, чтобы запускать системный TUN.";
            return;
        }
        if (node is null)
        {
            ConnectionHeadline.Text = "Выберите конфигурацию";
            ConnectionDescription.Text = "Импортируйте ссылку, файл или HTTPS-подписку.";
            return;
        }
        ConnectionHeadline.Text = node.Name;
        ConnectionDescription.Text = $"{node.Protocol} · {node.Endpoint}";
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
            _ruleSetUpdateCts?.Cancel();
            _subscriptionUpdateTimer.Stop();
            _ruleSetUpdateTimer.Stop();
            _connectionDurationTimer.Stop();
            await _engine.StopAsync();
            _trafficMonitor.Stop();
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
