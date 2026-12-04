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
    private readonly TcpProbeService _tcpProbe = new();
    private readonly VpnEngine _engine = new();
    private readonly ObservableCollection<NodeProfile> _nodes = [];
    private readonly ObservableCollection<SubscriptionProfile> _subscriptions = [];
    private AppSnapshot _snapshot = new();
    private ICollectionView? _nodesView;
    private bool _initialized;
    private bool _allowClose;
    private bool _isClosing;
    private NodeProfile? _activeNode;
    private CancellationTokenSource? _reconnectCts;
    private string _currentPage = "home";
    private NodeProfile? _selectedNode;

    public ICollectionView? NodesView => _nodesView;
    public ObservableCollection<SubscriptionProfile> Subscriptions => _subscriptions;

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
            AppendLog("Tornex VPN Windows запущен.");
            AppendLog("Локальное хранилище защищено DPAPI для текущей учётной записи Windows.");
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
        LogsPage.Visibility = page == "logs" ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = title;
        PageSubtitle.Text = subtitle;
        foreach (var button in new[] { NavHome, NavServers, NavSubs, NavRouting, NavSettings, NavLogs })
        {
            button.Background = new SolidColorBrush(Color.FromRgb(23, 34, 56));
            button.BorderBrush = (Brush)FindResource("BorderBrush2");
        }
        var active = page switch { "home" => NavHome, "servers" => NavServers, "subscriptions" => NavSubs, "routing" => NavRouting, "settings" => NavSettings, _ => NavLogs };
        active.Background = new SolidColorBrush(Color.FromRgb(28, 48, 72));
        active.BorderBrush = new SolidColorBrush(Color.FromRgb(45, 82, 103));
        if (page == "servers") UpdateServerCount();
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => Navigate("home", "Обзор", "Состояние соединения и быстрый доступ к серверам");
    private void NavServers_Click(object sender, RoutedEventArgs e) => Navigate("servers", "Серверы", "Импортируйте профили, управляйте узлами и выбирайте маршрут подключения");
    private void NavSubs_Click(object sender, RoutedEventArgs e) => Navigate("subscriptions", "Подписки", "Управляйте источниками серверов и обновляйте их содержимое");
    private void NavRouting_Click(object sender, RoutedEventArgs e) => Navigate("routing", "Маршрутизация", "Системный TUN и опциональный прокси Windows");
    private void NavSettings_Click(object sender, RoutedEventArgs e) => Navigate("settings", "Настройки", "Параметры DNS, сетевого интерфейса и локального прокси");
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
        try
        {
            await RefreshSubscriptionAsync(subscription);
            SaveSnapshot();
            AppendLog($"Добавлена подписка {subscription.Name}: {subscription.NodeIds.Count} профилей.");
        }
        catch (Exception ex)
        {
            _subscriptions.Remove(subscription);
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

    private async Task RefreshSubscriptionAsync(SubscriptionProfile subscription)
    {
        FooterStatus.Text = $"Загрузка {subscription.Name}…";
        var fetched = await _subscriptionsService.FetchAsync(subscription.Url);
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
            MessageBox.Show(this, "Выберите сервер для проверки.", "TCP-проверка", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (sender is System.Windows.Controls.Button button) button.IsEnabled = false;
        try
        {
            var milliseconds = await _tcpProbe.ProbeAsync(node);
            node.SetTcpProbeResult((int)Math.Min(milliseconds, int.MaxValue));
            AppendLog($"TCP endpoint {node.Endpoint}: соединение установлено за {milliseconds} мс.");
            FooterStatus.Text = $"TCP endpoint доступен: {milliseconds} мс. Это не проверка VPN-аутентификации.";
        }
        catch (Exception ex)
        {
            node.SetTcpProbeFailure(ex.Message);
            AppendLog($"TCP endpoint {node.Endpoint}: {ex.Message}");
            FooterStatus.Text = "TCP endpoint не прошёл проверку.";
        }
        finally { if (sender is System.Windows.Controls.Button restoreButton) restoreButton.IsEnabled = true; }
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
    private void UpdateServerCount() => ServerCountText.Text = $"{_nodes.Count} серверов · {_nodes.Count(n => n.Favorite)} в избранном";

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
        BypassLanCheck.IsChecked = s.BypassLan;
        DirectDomainsBox.Text = string.Join(Environment.NewLine, s.DirectDomains);
        ProxyDomainsBox.Text = string.Join(Environment.NewLine, s.ProxyDomains);
        BlockedDomainsBox.Text = string.Join(Environment.NewLine, s.BlockedDomains);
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
            AutoReconnect = AutoReconnectCheck.IsChecked == true, LogLevel = _snapshot.Settings.LogLevel,
            TunIPv4 = _snapshot.Settings.TunIPv4, TunIPv6 = _snapshot.Settings.TunIPv6
        };
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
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
            _snapshot.Settings = settings;
            SaveSnapshot();
            FooterStatus.Text = "Настройки сохранены.";
            AppendLog("Параметры сети и правила маршрутизации сохранены. Новые параметры применяются при следующем запуске туннеля.");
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

    private void ImportBackup_Click(object sender, RoutedEventArgs e)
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
    }

    private void UpdateCoreStatus()
    {
        var installed = _coreInstaller.IsInstalled;
        CoreStatusText.Text = installed ? $"sing-box {CoreInstaller.PinnedVersion}" : "Ядро не установлено";
        CoreVersionText.Text = installed ? $"v{CoreInstaller.PinnedVersion}" : "Не установлено";
        CoreDot.Fill = installed ? new SolidColorBrush(Color.FromRgb(66, 220, 203)) : new SolidColorBrush(Color.FromRgb(131, 146, 168));
        InstallCoreButton.Content = installed ? "↻  Переустановить ядро" : "↓  Установить ядро";
    }

    private void OnEngineStateChanged(bool running, string status)
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            if (!running) SafeRestoreSystemProxy();
            UpdateConnectionUi(running, running ? _activeNode ?? _selectedNode : null);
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
        ConnectionHeadline.Text = connected ? "Туннель запущен." : "Ваше подключение.\nВаши правила.";
        ConnectionDescription.Text = connected ? $"Активный профиль: {node?.Name ?? "выбранный сервер"}. Трафик автоматически не проверялся." : "Выберите сервер и запустите туннель.";
        SidebarStatusText.Text = connected ? "Ядро запущено" : "Не подключено";
        SidebarStatusDot.Fill = connected ? new SolidColorBrush(Color.FromRgb(66, 220, 203)) : new SolidColorBrush(Color.FromRgb(131, 146, 168));
        UpdateConnectionHeadline();
    }

    private void UpdateConnectionHeadline()
    {
        if (_engine.IsRunning) return;
        var node = _selectedNode;
        if (node is not null) ConnectionDescription.Text = $"Выбран сервер: {node.Name} · {node.Endpoint}";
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
        e.Cancel = true;
        if (_isClosing) return;
        _isClosing = true;
        try
        {
            _reconnectCts?.Cancel();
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
