using System.Text.Json.Serialization;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core;

public sealed class NodeProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новый сервер";
    public string Protocol { get; set; } = "JSON";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string RawConfig { get; set; } = "";
    public bool Favorite { get; set; }
    public string? SubscriptionId { get; set; }
    public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.UtcNow;
    public long? LastLatencyMs { get; set; }

    [JsonIgnore]
    public string EndpointLabel => string.IsNullOrWhiteSpace(Host) ? "Конфигурация sing-box" : $"{Host}:{Port}";
}

public sealed class SubscriptionUsage
{
    public long? UploadBytes { get; set; }
    public long? DownloadBytes { get; set; }
    public long? TotalBytes { get; set; }
    public long? ExpiresAtEpochSeconds { get; set; }
    public DateTimeOffset FetchedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class SubscriptionProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Подписка";
    public string Url { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<string> NodeIds { get; set; } = [];
    public SubscriptionUsage? Usage { get; set; }
    public bool Pinned { get; set; }
    public bool HideServers { get; set; }
    public bool ShowOnHome { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public string Description { get; set; } = "";
    public string? WebPageUrl { get; set; }
    public string? SupportUrl { get; set; }
    // Preserve Android subscription metadata not yet represented by the Windows UI.
    public JsonObject? AdditionalAndroidFields { get; set; }
}

public sealed class AppSettings
{
    public string ThemeMode { get; set; } = "dark";
    public string RoutingMode { get; set; } = "all";
    public bool AutoRefreshSubscriptions { get; set; }
    public int SubscriptionRefreshIntervalMinutes { get; set; } = 1440;
    public string DnsMode { get; set; } = "cloudflare";
    public string DnsStrategy { get; set; } = "prefer_ipv4";
    public string LogLevel { get; set; } = "warn";
    public bool AutoReconnect { get; set; } = true;
    public bool BypassLan { get; set; } = true;
    public bool SniffingEnabled { get; set; } = true;
    public bool AutoRefreshOnLaunch { get; set; }
    public bool AutoPingServers { get; set; } = true;
    public bool ConfirmDelete { get; set; } = true;
    public int Mtu { get; set; } = 1400;
    public string TunIpv4Cidr { get; set; } = "172.19.0.1/30";
    public string TunIpv6Cidr { get; set; } = "fdfe:dcba:9876::1/126";
    public List<string> DirectDomains { get; set; } = [];
    public List<string> ProxyDomains { get; set; } = [];
    public List<string> BlockedDomains { get; set; } = [];
    public List<string> DirectIpCidrs { get; set; } = [];
    public List<string> BlockedIpCidrs { get; set; } = [];
    public List<string> DirectProcessNames { get; set; } = [];
    public List<string> ProxyProcessNames { get; set; } = [];
    public List<string> BlockedProcessNames { get; set; } = [];
    public string LatencyTestUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public int SubscriptionTimeoutSeconds { get; set; } = 15;
    public System.Text.Json.Nodes.JsonObject? AdditionalAndroidSettings { get; set; }
}

public sealed class AppSnapshot
{
    public List<NodeProfile> Nodes { get; set; } = [];
    public List<SubscriptionProfile> Subscriptions { get; set; } = [];
    public AppSettings Settings { get; set; } = new();
    public string? SelectedNodeId { get; set; }
}

public enum TunnelState
{
    Disconnected,
    Starting,
    Running,
    Reconnecting,
    Failed
}

public sealed record EngineStatus(TunnelState State, string Message, DateTimeOffset? ConnectedAt = null)
{
    public static EngineStatus Offline { get; } = new(TunnelState.Disconnected, "Отключено");
}
