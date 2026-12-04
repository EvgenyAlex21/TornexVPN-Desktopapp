using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;

namespace TornexVPN.Desktop.Data;

public sealed class NodeProfile : INotifyPropertyChanged
{
    private bool _favorite;
    private string _name = "Новый сервер";
    private string? _subscriptionId;
    private int? _lastTcpLatencyMs;
    private int? _lastDnsLatencyMs;
    private string? _lastTcpProbeError;
    private string _endpointProbeDisplay = "—";
    private string _lastProbeDetails = "Проверка ещё не выполнялась.";
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get => _name; set { if (_name == value) return; _name = value; OnPropertyChanged(); OnPropertyChanged(nameof(Initials)); } }
    public string Protocol { get; set; } = "VLESS";
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; }
    public string RawConfig { get; set; } = string.Empty;
    public string? SubscriptionId { get => _subscriptionId; set { _subscriptionId = value; OnPropertyChanged(); } }
    public bool Favorite { get => _favorite; set { if (_favorite == value) return; _favorite = value; OnPropertyChanged(); OnPropertyChanged(nameof(FavoriteDisplay)); } }
    [JsonIgnore] public string FavoriteDisplay => Favorite ? "Да" : "Нет";
    [JsonIgnore] public int? LastTcpLatencyMs { get => _lastTcpLatencyMs; private set { _lastTcpLatencyMs = value; OnPropertyChanged(); OnPropertyChanged(nameof(TcpLatencyDisplay)); } }
    [JsonIgnore] public int? LastDnsLatencyMs { get => _lastDnsLatencyMs; private set { _lastDnsLatencyMs = value; OnPropertyChanged(); } }
    [JsonIgnore] public string? LastTcpProbeError { get => _lastTcpProbeError; private set { _lastTcpProbeError = value; OnPropertyChanged(); OnPropertyChanged(nameof(TcpLatencyDisplay)); OnPropertyChanged(nameof(EndpointProbeDisplay)); } }
    [JsonIgnore] public string TcpLatencyDisplay => _endpointProbeDisplay;
    [JsonIgnore] public string EndpointProbeDisplay { get => _endpointProbeDisplay; private set { _endpointProbeDisplay = value; OnPropertyChanged(); OnPropertyChanged(nameof(TcpLatencyDisplay)); } }
    [JsonIgnore] public string LastProbeDetails { get => _lastProbeDetails; private set { _lastProbeDetails = value; OnPropertyChanged(); } }
    public DateTime AddedAt { get; set; } = DateTime.UtcNow;
    public string Endpoint => string.IsNullOrWhiteSpace(Host) ? Protocol : $"{Host}:{Port}";
    public void SetTcpProbeResult(int dnsMilliseconds, int connectMilliseconds, string address)
    {
        LastTcpProbeError = null;
        LastDnsLatencyMs = dnsMilliseconds;
        LastTcpLatencyMs = connectMilliseconds;
        EndpointProbeDisplay = $"TCP {connectMilliseconds} ms";
        LastProbeDetails = $"Адрес: {address}\nDNS: {dnsMilliseconds} ms\nTCP connect: {connectMilliseconds} ms\nЭто не проверка VPN-аутентификации или полной задержки через туннель.";
    }

    public void SetDnsOnlyProbeResult(int dnsMilliseconds, string address)
    {
        LastTcpProbeError = null;
        LastDnsLatencyMs = dnsMilliseconds;
        LastTcpLatencyMs = null;
        EndpointProbeDisplay = $"DNS {dnsMilliseconds} ms · UDP";
        LastProbeDetails = $"Адрес: {address}\nDNS: {dnsMilliseconds} ms\nUDP-порт не проверялся: обычное TCP-подключение не подходит для Hysteria2, TUIC и WireGuard.";
    }

    public void SetTcpProbeFailure(string message)
    {
        LastTcpLatencyMs = null;
        LastDnsLatencyMs = null;
        LastTcpProbeError = message;
        EndpointProbeDisplay = "Ошибка проверки";
        LastProbeDetails = message;
    }
    public string Initials => string.IsNullOrWhiteSpace(Name) ? "TV" : new string(Name.Trim().Take(2).Select(char.ToUpperInvariant).ToArray());

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class SubscriptionProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Подписка";
    public string Url { get; set; } = string.Empty;
    public DateTime UpdatedAt { get; set; }
    public List<string> NodeIds { get; set; } = [];
    public long? UploadBytes { get; set; }
    public long? DownloadBytes { get; set; }
    public long? TotalBytes { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }

    [JsonIgnore]
    public string UsageDisplay
    {
        get
        {
            if (TotalBytes is not > 0) return "Не указано";
            var uploaded = Math.Max(0, UploadBytes ?? 0);
            var downloaded = Math.Max(0, DownloadBytes ?? 0);
            var used = uploaded > long.MaxValue - downloaded ? long.MaxValue : uploaded + downloaded;
            var percent = Math.Clamp((double)used / TotalBytes.Value * 100d, 0d, 999d);
            return $"{FormatBytes(used)} / {FormatBytes(TotalBytes.Value)} ({percent:0}%)";
        }
    }

    [JsonIgnore]
    public string ExpiryDisplay => ExpiresAt is null
        ? "Не указано"
        : ExpiresAt.Value <= DateTimeOffset.Now
            ? $"Истекла {ExpiresAt.Value.ToLocalTime():dd.MM.yyyy}"
            : ExpiresAt.Value.ToLocalTime().ToString("dd.MM.yyyy HH:mm");

    private static string FormatBytes(long value)
    {
        string[] units = ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"];
        double amount = Math.Max(0, value);
        var unit = 0;
        while (amount >= 1024 && unit < units.Length - 1) { amount /= 1024; unit++; }
        return $"{amount:0.##} {units[unit]}";
    }
}

public sealed class TrafficRouteRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новое правило";
    public List<string> Domains { get; set; } = [];
    public List<string> IpCidrs { get; set; } = [];
    public List<string> ProcessPaths { get; set; } = [];
    public string Ports { get; set; } = string.Empty;
    public string Network { get; set; } = "all";
    public string Outbound { get; set; } = "proxy";
}

public sealed class AppSettings
{
    public string DnsProvider { get; set; } = "Cloudflare";
    public string DnsStrategy { get; set; } = "prefer_ipv4";
    public string QuicMode { get; set; } = "proxy";
    public bool BypassLan { get; set; } = true;
    public List<string> DirectDomains { get; set; } = [];
    public List<string> ProxyDomains { get; set; } = [];
    public List<string> BlockedDomains { get; set; } = [];
    public List<TrafficRouteRule> RouteRules { get; set; } = [];
    public int Mtu { get; set; } = 1400;
    public string TunIPv4 { get; set; } = "172.19.0.1/30";
    public string TunIPv6 { get; set; } = "fdfe:dcba:9876::1/126";
    public int MixedProxyPort { get; set; } = 10808;
    public bool EnableSystemProxy { get; set; }
    public bool AutoReconnect { get; set; }
    public bool MinimizeToTray { get; set; }
    public bool LaunchAtLogin { get; set; }
    public bool AutoUpdateSubscriptions { get; set; }
    public int SubscriptionUpdateIntervalHours { get; set; } = 24;
    public DateTimeOffset? LastAutomaticSubscriptionUpdateUtc { get; set; }
    public string LogLevel { get; set; } = "info";
}

public sealed class AppSnapshot
{
    public List<NodeProfile> Nodes { get; set; } = [];
    public List<SubscriptionProfile> Subscriptions { get; set; } = [];
    public AppSettings Settings { get; set; } = new();
    public string? SelectedNodeId { get; set; }
}

public static class AppPaths
{
    public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TornexVPN");
    public static string CoreDirectory => Path.Combine(Root, "core");
    public static string CoreExecutable => Path.Combine(CoreDirectory, "sing-box.exe");
    public static string RuntimeDirectory => Path.Combine(Root, "runtime");
    public static string VaultFile => Path.Combine(Root, "vault.dat");
    public static string ProxyBackupFile => Path.Combine(Root, "proxy-state.dat");
    public static void EnsureDirectories()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(CoreDirectory);
        Directory.CreateDirectory(RuntimeDirectory);
    }
}

public sealed record ChecklistItem(string Title, string Description);
