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
    public string? LastProbeStatus { get; set; }
    public DateTimeOffset? LastProbeAt { get; set; }
    public long? LastTunnelLatencyMs { get; set; }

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
    public bool AllowInsecureTls { get; set; }
    public bool SendHwidCookie { get; set; }
    public bool KeepExpanded { get; set; }
    public int? CustomRefreshIntervalMinutes { get; set; }
    // Preserve Android subscription metadata not yet represented by the Windows UI.
    public JsonObject? AdditionalAndroidFields { get; set; }
}

public sealed class TrafficRouteRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string Name { get; set; } = "";
    public List<string> Domains { get; set; } = [];
    public List<string> IpCidrs { get; set; } = [];
    public string Ports { get; set; } = "";
    public string Network { get; set; } = "all";
    public string Outbound { get; set; } = "proxy";
}

public sealed class RemoteRuleSet
{
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string Tag { get; set; } = "";
    public string Url { get; set; } = "";
    public string Format { get; set; } = "binary";
    public string Outbound { get; set; } = "direct";
    public bool Enabled { get; set; } = true;
}

/// <summary>Полный аналог Android AppSettings (имена JSON-ключей — camelCase от имён свойств).</summary>
public sealed class AppSettings
{
    public string DnsMode { get; set; } = "cloudflare";
    public string RoutingMode { get; set; } = "all";
    public List<string> SelectedPackages { get; set; } = [];
    public List<string> DirectDomains { get; set; } = [];
    public List<string> ProxyDomains { get; set; } = [];
    public List<string> BlockedDomains { get; set; } = [];
    public bool AutoReconnect { get; set; } = true;
    public bool BypassLan { get; set; } = true;
    /// <summary>Windows WFP outbound kill switch (dynamic session, removed automatically when Tornex exits).</summary>
    public bool KillSwitchEnabled { get; set; }
    /// <summary>Desktop equivalent of Android VPN foreground service remaining alive when its activity closes.</summary>
    public bool MinimizeToTray { get; set; } = true;
    public bool AutoRefreshSubscriptions { get; set; }
    public bool AutoPingServers { get; set; }
    public string ServerSortOrder { get; set; } = "default";
    public string ServerProtocolFilter { get; set; } = "all";
    public string ServerPingFilter { get; set; } = "all";
    // UI preferences mirrored from Android SharedPreferences (store section/list expansion).
    public bool StorePaidSection { get; set; }
    public List<string> ExpandedStoreProfiles { get; set; } = [];
    public List<string> CollapsedStoreProfiles { get; set; } = [];
    // Persistent desktop UI state. These values live in the encrypted vault so page,
    // filters, subscription expansion and scroll positions survive navigation/restarts.
    public List<string> CollapsedSubscriptionIds { get; set; } = [];
    public string WindowsLastVisitedPage { get; set; } = "home";
    public string WindowsLastSettingsSection { get; set; } = "overview";
    public string WindowsServerSearchQuery { get; set; } = "";
    public Dictionary<string, double> WindowsPageScrollOffsets { get; set; } = new(StringComparer.Ordinal);
    public string LatencyTestUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public bool AutoRefreshOnLaunch { get; set; }
    public int SubscriptionRefreshIntervalMinutes { get; set; } = 1440;
    public bool NotifyOnSubscriptionUpdate { get; set; }
    public string SubscriptionUserAgent { get; set; } = "TornexVPN/1.1.1 Windows";
    /// <summary>Android: subscriptionRequestTimeoutSeconds.</summary>
    public int SubscriptionTimeoutSeconds { get; set; } = 15;
    public bool SendHwidInCookie { get; set; }
    public bool PingOnLaunch { get; set; }
    public bool ConnectToLastUsed { get; set; } = true;
    public bool AllowCollapseSubscriptions { get; set; } = true;
    public string PingMethod { get; set; } = "tcp";
    public string PingMode { get; set; } = "default";
    public int PingTimeoutSeconds { get; set; } = 5;
    public string PingTestUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public string PingResultSortOrder { get; set; } = "time";
    public string PingDisplayMode { get; set; } = "numeric";
    public double UiFontScale { get; set; } = 1.0;
    public bool SniffingEnabled { get; set; } = true;
    public int Mtu { get; set; } = 1400;
    public string TunIpv4Cidr { get; set; } = "172.19.0.1/30";
    public string TunIpv6Cidr { get; set; } = "fdfe:dcba:9876::1/126";
    public string DnsStrategy { get; set; } = "prefer_ipv4";
    public bool PreferIpv6 { get; set; }
    public bool MultiplexEnabled { get; set; }
    public string MultiplexProtocol { get; set; } = "h2mux";
    public int MultiplexMaxConnections { get; set; } = 4;
    public bool TlsRecordFragment { get; set; }
    public int TlsFragmentFallbackDelayMillis { get; set; } = 500;
    public string DomainStrategy { get; set; } = "as_is";
    public string LogLevel { get; set; } = "warn";
    public bool AutoConnectOnLaunch { get; set; }
    public bool RestartOnSettingsChange { get; set; } = true;
    public bool ShowSpeedInNotification { get; set; } = true;
    public bool ScrollLongNames { get; set; }
    public bool FilterProfilesByNetwork { get; set; }
    public List<TrafficRouteRule> RouteRules { get; set; } = [];
    public List<RemoteRuleSet> RemoteRuleSets { get; set; } = [];
    public bool UseTrafficPreset { get; set; }
    public string TrafficPresetId { get; set; } = "basic";
    public bool LocalDnsEnabled { get; set; }
    public bool FakeDnsEnabled { get; set; }
    public bool UseImportedJsonDns { get; set; }
    public string RemoteDnsProtocol { get; set; } = "https";
    public string RemoteDnsAddress { get; set; } = "1.1.1.1";
    public string RemoteDnsServerName { get; set; } = "cloudflare-dns.com";
    public string BootstrapDnsAddress { get; set; } = "223.5.5.5";
    public string BootstrapDnsServerName { get; set; } = "dns.alidns.com";
    public bool LocalProxyEnabled { get; set; }
    public bool LocalProxyAllowLan { get; set; }
    public bool LocalProxyAuthEnabled { get; set; } = true;
    public int LocalSocksPort { get; set; } = 10808;
    public int LocalHttpPort { get; set; } = 10809;
    public string LocalProxyUsername { get; set; } = "tornex";
    public string LocalProxyPassword { get; set; } = Guid.NewGuid().ToString("N");
    public string QuicMode { get; set; } = "proxy";
    public bool BlockUdpTraffic { get; set; }
    public List<string> ExcludedRouteCidrs { get; set; } = [];
    public string TlsFragmentMode { get; set; } = "record";
    public string VlessPacketEncoding { get; set; } = "xudp";
    public bool UdpFragmentEnabled { get; set; }
    public bool ConfirmDelete { get; set; } = true;
    public bool AllowInsecureSubscriptionCertificates { get; set; }
    public string ThemeMode { get; set; } = "dark";
    public bool MaterialYouEnabled { get; set; }
    public string ConnectionStyle { get; set; } = "classic";
    public bool PinConnectionButton { get; set; } = true;
    public bool HapticsEnabled { get; set; } = true;
    public bool ShowMemoryMonitor { get; set; }
    public bool KeepScreenOnWhileConnected { get; set; }
    public int LogRetentionHours { get; set; } = 168;

    // Windows-специфичные расширения (Android эти ключи игнорирует).
    public List<string> DirectIpCidrs { get; set; } = [];
    public List<string> BlockedIpCidrs { get; set; } = [];
    public List<string> DirectProcessNames { get; set; } = [];
    public List<string> ProxyProcessNames { get; set; } = [];
    public List<string> BlockedProcessNames { get; set; } = [];

    /// <summary>Неизвестные ключи, сохраняемые без потерь при обратном экспорте в Android.</summary>
    public System.Text.Json.Nodes.JsonObject? AdditionalAndroidSettings { get; set; }

    public AppSettings Clone()
    {
        var json = SettingsCodec.Write(this);
        return SettingsCodec.Read(json);
    }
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
    Paused,
    Reconnecting,
    Failed
}

public sealed record EngineStatus(TunnelState State, string Message, DateTimeOffset? ConnectedAt = null)
{
    public static EngineStatus Offline { get; } = new(TunnelState.Disconnected, "Отключено");
}
