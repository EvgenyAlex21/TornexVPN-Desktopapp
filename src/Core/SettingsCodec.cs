using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Двусторонний кодек AppSettings ⇄ JSON формата Android (EncryptedProfileStore).
/// Список допустимых значений и диапазоны клампов совпадают с Android decodeSnapshot().
/// </summary>
public static class SettingsCodec
{
    private sealed record Field(string Key, Action<AppSettings, JsonObject> Write, Action<AppSettings, JsonObject> Read);

    private static string Str(JsonObject o, string k, string d) => o[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : d;
    private static bool Bool(JsonObject o, string k, bool d) => o[k] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : d;
    private static int Int(JsonObject o, string k, int d)
    {
        if (o[k] is not JsonValue v) return d;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<long>(out var l)) return (int)Math.Clamp(l, int.MinValue, int.MaxValue);
        if (v.TryGetValue<double>(out var dd)) return (int)dd;
        return d;
    }
    private static double Dbl(JsonObject o, string k, double d) => o[k] is JsonValue v && v.TryGetValue<double>(out var x) ? x : d;
    private static JsonArray Arr(IEnumerable<string> v) => new(v.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    private static List<string> List(JsonObject o, string k, int limit, Func<string, string>? map = null) =>
        o[k] is JsonArray a
            ? a.Take(limit).Select(x => x is JsonValue v && v.TryGetValue<string>(out var s) ? s.Trim() : "")
                .Select(x => map?.Invoke(x) ?? x).Where(x => x.Length > 0).Distinct().ToList()
            : [];
    private static string OneOf(string value, string fallback, params string[] allowed) =>
        allowed.Contains(value) ? value : fallback;

    private static string NormalizeAndroidPackageId(string value) =>
        System.Text.RegularExpressions.Regex.IsMatch(
            value,
            "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
            ? value
            : "";

    private static string NormalizeWindowsProcessName(string value)
    {
        var normalized = value.Trim();
        return normalized.Length is >= 1 and <= 255 &&
               !normalized.StartsWith('.') &&
               normalized.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) < 0
            ? normalized
            : "";
    }

    private static List<string> NormalizeWindowsProcessNames(IEnumerable<string> values) =>
        values.Select(NormalizeWindowsProcessName)
            .Where(value => value.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static bool IsLegacyWindowsExeName(string value)
    {
        if (!value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || value.Length <= 4)
            return false;
        return !value[..^4].Contains('.');
    }

    private static string NormalizeAndroidDomain(string value)
    {
        var normalized = value.Trim().ToLowerInvariant();
        return System.Text.RegularExpressions.Regex.IsMatch(
            normalized,
            "^([a-z0-9-]+\\.)*[a-z0-9-]+$")
            ? normalized
            : "";
    }

    private static string NormalizeHttpsProbeUrl(string value)
    {
        var candidate = value;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !string.IsNullOrEmpty(uri.UserInfo))
            return "https://www.gstatic.com/generate_204";
        return candidate.Length > 2048 ? candidate[..2048] : candidate;
    }

    private static Field S(string key, Func<AppSettings, string> get, Action<AppSettings, string> set, string def, Func<string, string>? norm = null) =>
        new(key, (s, j) => j[key] = get(s), (s, j) => set(s, norm?.Invoke(Str(j, key, def)) ?? Str(j, key, def)));
    private static Field B(string key, Func<AppSettings, bool> get, Action<AppSettings, bool> set, bool def) =>
        new(key, (s, j) => j[key] = get(s), (s, j) => set(s, Bool(j, key, def)));
    private static Field I(string key, Func<AppSettings, int> get, Action<AppSettings, int> set, int def, int min = int.MinValue, int max = int.MaxValue) =>
        new(key, (s, j) => j[key] = Math.Clamp(get(s), min, max), (s, j) => set(s, Math.Clamp(Int(j, key, def), min, max)));
    private static Field L(string key, Func<AppSettings, List<string>> get, Action<AppSettings, List<string>> set, int limit, Func<string, string>? map = null) =>
        new(key, (s, j) => j[key] = Arr(get(s).Distinct().Take(limit)), (s, j) => set(s, List(j, key, limit, map)));

    private static readonly Field[] Fields =
    [
        S("dnsMode", s => s.DnsMode, (s, v) => s.DnsMode = v, "cloudflare", v => OneOf(v.Trim().ToLowerInvariant(), "cloudflare", "google", "quad9")),
        S("routingMode", s => s.RoutingMode, (s, v) => s.RoutingMode = v, "all", v => v.Trim().ToLowerInvariant() switch
        {
            "include" or "only_selected" or "только выбранные" => "include",
            "exclude" or "исключить выбранные" => "exclude",
            _ => "all"
        }),
        new("selectedPackages",
            (s, j) => j["selectedPackages"] = Arr(s.SelectedPackages.Distinct().Take(500)),
            (s, j) =>
            {
                var values = List(j, "selectedPackages", 500, NormalizeAndroidPackageId);
                var isWindowsSnapshot = j.ContainsKey("windowsLastVisitedPage") ||
                    j.ContainsKey("windowsDirectProcessNames") || j.ContainsKey("windowsProxyProcessNames") ||
                    j.ContainsKey("windowsBlockedProcessNames") || j.ContainsKey("windowsDirectIpCidrs");
                var hasSplitProcessField = j.ContainsKey("windowsSelectedProcessNames");
                var migrated = !hasSplitProcessField && isWindowsSnapshot
                    ? values.Where(IsLegacyWindowsExeName).ToList()
                    : [];
                s.SelectedPackages = values.Except(migrated, StringComparer.Ordinal).ToList();
                if (migrated.Count > 0)
                    s.WindowsSelectedProcessNames = NormalizeWindowsProcessNames(s.WindowsSelectedProcessNames.Concat(migrated));
            }),
        new("windowsSelectedProcessNames",
            (s, j) => j["windowsSelectedProcessNames"] = Arr(NormalizeWindowsProcessNames(s.WindowsSelectedProcessNames)),
            (s, j) =>
            {
                if (j.ContainsKey("windowsSelectedProcessNames"))
                    s.WindowsSelectedProcessNames = NormalizeWindowsProcessNames(List(j, "windowsSelectedProcessNames", 500));
            }),
        L("directDomains", s => s.DirectDomains, (s, v) => s.DirectDomains = v, 200, NormalizeAndroidDomain),
        L("proxyDomains", s => s.ProxyDomains, (s, v) => s.ProxyDomains = v, 200, NormalizeAndroidDomain),
        L("blockedDomains", s => s.BlockedDomains, (s, v) => s.BlockedDomains = v, 200, NormalizeAndroidDomain),
        B("autoReconnect", s => s.AutoReconnect, (s, v) => s.AutoReconnect = v, true),
        B("bypassLan", s => s.BypassLan, (s, v) => s.BypassLan = v, true),
        B("windowsKillSwitchEnabled", s => s.KillSwitchEnabled, (s, v) => s.KillSwitchEnabled = v, false),
        B("autoRefreshSubscriptions", s => s.AutoRefreshSubscriptions, (s, v) => s.AutoRefreshSubscriptions = v, false),
        B("autoPingServers", s => s.AutoPingServers, (s, v) => s.AutoPingServers = v, false),
        S("serverSortOrder", s => s.ServerSortOrder, (s, v) => s.ServerSortOrder = v, "default", v => OneOf(v.Trim().ToLowerInvariant(), "default", "none", "ping", "name")),
        S("windowsServerProtocolFilter", s => s.ServerProtocolFilter, (s, v) => s.ServerProtocolFilter = v, "all", v => OneOf(v.Trim().ToLowerInvariant(), "all", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "anytls", "socks", "other")),
        B("windowsStorePaidSection", s => s.StorePaidSection, (s, v) => s.StorePaidSection = v, false),
        L("windowsExpandedStoreProfiles", s => s.ExpandedStoreProfiles, (s, v) => s.ExpandedStoreProfiles = v, 32),
        L("windowsCollapsedStoreProfiles", s => s.CollapsedStoreProfiles, (s, v) => s.CollapsedStoreProfiles = v, 32),
        L("windowsCollapsedSubscriptionIds", s => s.CollapsedSubscriptionIds, (s, v) => s.CollapsedSubscriptionIds = v, 500),
        S("windowsLastVisitedPage", s => s.WindowsLastVisitedPage, (s, v) => s.WindowsLastVisitedPage = v, "home", v => OneOf(v, "home", "home", "servers", "store", "routes", "settings")),
        S("windowsLastSettingsSection", s => s.WindowsLastSettingsSection, (s, v) => s.WindowsLastSettingsSection = v, "overview", v => Trim(v, 64)),
        new("windowsServerSearchQuery", (s, j) => j["windowsServerSearchQuery"] = s.WindowsServerSearchQuery, (s, j) => s.WindowsServerSearchQuery = Trim(Str(j, "windowsServerSearchQuery", ""), 256)),
        new("windowsPageScrollOffsets", (s, j) =>
        {
            var offsets = new JsonObject();
            foreach (var pair in s.WindowsPageScrollOffsets.Take(16))
                if (!string.IsNullOrWhiteSpace(pair.Key)) offsets[pair.Key] = Math.Clamp(pair.Value, 0, 1_000_000);
            j["windowsPageScrollOffsets"] = offsets;
        }, (s, j) =>
        {
            s.WindowsPageScrollOffsets = new Dictionary<string, double>(StringComparer.Ordinal);
            if (j["windowsPageScrollOffsets"] is JsonObject offsets)
                foreach (var pair in offsets.Take(16))
                    if (pair.Value is JsonValue value && value.TryGetValue<double>(out var number) && double.IsFinite(number))
                        s.WindowsPageScrollOffsets[pair.Key] = Math.Clamp(number, 0, 1_000_000);
        }),
        S("serverPingFilter", s => s.ServerPingFilter, (s, v) => s.ServerPingFilter = v, "all", v => OneOf(v.Trim().ToLowerInvariant(), "all", "fast", "medium", "slow", "untested")),
        new("latencyTestUrl",
            (s, j) => j["latencyTestUrl"] = s.LatencyTestUrl,
            (s, j) => s.LatencyTestUrl = NormalizeHttpsProbeUrl(Str(j, "latencyTestUrl", "https://www.gstatic.com/generate_204"))),
        B("autoRefreshOnLaunch", s => s.AutoRefreshOnLaunch, (s, v) => s.AutoRefreshOnLaunch = v, false),
        I("subscriptionRefreshIntervalMinutes", s => s.SubscriptionRefreshIntervalMinutes, (s, v) => s.SubscriptionRefreshIntervalMinutes = v, 1440, 30, 43800),
        B("notifyOnSubscriptionUpdate", s => s.NotifyOnSubscriptionUpdate, (s, v) => s.NotifyOnSubscriptionUpdate = v, false),
        new("subscriptionUserAgent",
            (s, j) => j["subscriptionUserAgent"] = Trim(s.SubscriptionUserAgent, 256),
            (s, j) =>
            {
                var value = Str(j, "subscriptionUserAgent", "TornexVPN/1.1.0 Windows")
                    .Replace('\r', ' ').Replace('\n', ' ').Trim();
                s.SubscriptionUserAgent = value.Length == 0
                    ? "TornexVPN/1.1.0 Windows"
                    : Trim(value, 256);
            }),
        I("subscriptionRequestTimeoutSeconds", s => s.SubscriptionTimeoutSeconds, (s, v) => s.SubscriptionTimeoutSeconds = v, 15, 5, 60),
        B("sendHwidInCookie", s => s.SendHwidInCookie, (s, v) => s.SendHwidInCookie = v, false),
        B("pingOnLaunch", s => s.PingOnLaunch, (s, v) => s.PingOnLaunch = v, false),
        B("connectToLastUsed", s => s.ConnectToLastUsed, (s, v) => s.ConnectToLastUsed = v, true),
        B("allowCollapseSubscriptions", s => s.AllowCollapseSubscriptions, (s, v) => s.AllowCollapseSubscriptions = v, true),
        S("pingMethod", s => s.PingMethod, (s, v) => s.PingMethod = v, "tcp"),
        S("pingMode", s => s.PingMode, (s, v) => s.PingMode = v, "default"),
        I("pingTimeoutSeconds", s => s.PingTimeoutSeconds, (s, v) => s.PingTimeoutSeconds = v, 5, 3, 30),
        new("pingTestUrl",
            (s, j) => j["pingTestUrl"] = s.PingTestUrl,
            (s, j) => s.PingTestUrl = NormalizeHttpsProbeUrl(Str(j, "pingTestUrl", "https://www.gstatic.com/generate_204"))),
        S("pingResultSortOrder", s => s.PingResultSortOrder, (s, v) => s.PingResultSortOrder = v, "time", v => OneOf(v, "time", "time", "name")),
        S("pingDisplayMode", s => s.PingDisplayMode, (s, v) => s.PingDisplayMode = v, "numeric"),
        new("uiFontScale", (s, j) => j["uiFontScale"] = Math.Clamp(s.UiFontScale, 0.85, 1.3), (s, j) => s.UiFontScale = Math.Clamp(Dbl(j, "uiFontScale", 1.0), 0.85, 1.3)),
        B("sniffingEnabled", s => s.SniffingEnabled, (s, v) => s.SniffingEnabled = v, true),
        I("mtu", s => s.Mtu, (s, v) => s.Mtu = v, 1400, 1280, 9000),
        new("tunIpv4Cidr",
            (s, j) => j["tunIpv4Cidr"] = Trim(s.TunIpv4Cidr, 64),
            (s, j) => { var value = Trim(Str(j, "tunIpv4Cidr", "172.19.0.1/30"), 64); s.TunIpv4Cidr = string.IsNullOrWhiteSpace(value) ? "172.19.0.1/30" : value; }),
        new("tunIpv6Cidr",
            (s, j) => j["tunIpv6Cidr"] = Trim(s.TunIpv6Cidr, 64),
            (s, j) => { var value = Trim(Str(j, "tunIpv6Cidr", "fdfe:dcba:9876::1/126"), 64); s.TunIpv6Cidr = string.IsNullOrWhiteSpace(value) ? "fdfe:dcba:9876::1/126" : value; }),
        S("dnsStrategy", s => s.DnsStrategy, (s, v) => s.DnsStrategy = v, "prefer_ipv4"),
        B("preferIpv6", s => s.PreferIpv6, (s, v) => s.PreferIpv6 = v, false),
        B("multiplexEnabled", s => s.MultiplexEnabled, (s, v) => s.MultiplexEnabled = v, false),
        S("multiplexProtocol", s => s.MultiplexProtocol, (s, v) => s.MultiplexProtocol = v, "h2mux"),
        I("multiplexMaxConnections", s => s.MultiplexMaxConnections, (s, v) => s.MultiplexMaxConnections = v, 4, 1, 32),
        B("tlsRecordFragment", s => s.TlsRecordFragment, (s, v) => s.TlsRecordFragment = v, false),
        I("tlsFragmentFallbackDelayMillis", s => s.TlsFragmentFallbackDelayMillis, (s, v) => s.TlsFragmentFallbackDelayMillis = v, 500, 100, 5000),
        S("domainStrategy", s => s.DomainStrategy, (s, v) => s.DomainStrategy = v, "as_is", v => OneOf(v, "as_is", "as_is", "ip_if_non_match", "ip_on_demand")),
        S("logLevel", s => s.LogLevel, (s, v) => s.LogLevel = v, "warn", v => OneOf(v, "warn", "trace", "debug", "info", "warn", "error", "fatal", "panic")),
        B("autoConnectOnLaunch", s => s.AutoConnectOnLaunch, (s, v) => s.AutoConnectOnLaunch = v, false),
        B("restartOnSettingsChange", s => s.RestartOnSettingsChange, (s, v) => s.RestartOnSettingsChange = v, true),
        B("showSpeedInNotification", s => s.ShowSpeedInNotification, (s, v) => s.ShowSpeedInNotification = v, true),
        B("scrollLongNames", s => s.ScrollLongNames, (s, v) => s.ScrollLongNames = v, false),
        B("filterProfilesByNetwork", s => s.FilterProfilesByNetwork, (s, v) => s.FilterProfilesByNetwork = v, false),
        B("useTrafficPreset", s => s.UseTrafficPreset, (s, v) => s.UseTrafficPreset = v, false),
        S("trafficPresetId", s => Trim(s.TrafficPresetId, 64), (s, v) => s.TrafficPresetId = Trim(v, 64), "basic"),
        B("localDnsEnabled", s => s.LocalDnsEnabled, (s, v) => s.LocalDnsEnabled = v, false),
        B("fakeDnsEnabled", s => s.FakeDnsEnabled, (s, v) => s.FakeDnsEnabled = v, false),
        B("useImportedJsonDns", s => s.UseImportedJsonDns, (s, v) => s.UseImportedJsonDns = v, false),
        S("remoteDnsProtocol", s => s.RemoteDnsProtocol, (s, v) => s.RemoteDnsProtocol = v, "https", v => OneOf(v, "https", "https", "tls", "quic", "h3", "udp")),
        new("remoteDnsAddress", (s, j) => j["remoteDnsAddress"] = Trim(s.RemoteDnsAddress, 253),
            (s, j) => s.RemoteDnsAddress = Trim(Str(j, "remoteDnsAddress", Str(j, "dnsMode", "cloudflare") switch { "google" => "8.8.8.8", "quad9" => "9.9.9.9", _ => "1.1.1.1" }), 253)),
        new("remoteDnsServerName", (s, j) => j["remoteDnsServerName"] = Trim(s.RemoteDnsServerName, 253),
            (s, j) =>
            {
                var v = Trim(Str(j, "remoteDnsServerName", Str(j, "dnsMode", "cloudflare") switch { "google" => "dns.google", "quad9" => "dns.quad9.net", _ => "cloudflare-dns.com" }), 253);
                s.RemoteDnsServerName = string.IsNullOrWhiteSpace(v) ? "cloudflare-dns.com" : v;
            }),
        S("bootstrapDnsAddress", s => Trim(s.BootstrapDnsAddress, 64), (s, v) => s.BootstrapDnsAddress = Trim(v, 64), "223.5.5.5"),
        new("bootstrapDnsServerName", (s, j) => j["bootstrapDnsServerName"] = Trim(s.BootstrapDnsServerName, 253),
            (s, j) => { var v = Trim(Str(j, "bootstrapDnsServerName", "dns.alidns.com"), 253); s.BootstrapDnsServerName = string.IsNullOrWhiteSpace(v) ? "dns.alidns.com" : v; }),
        B("localProxyEnabled", s => s.LocalProxyEnabled, (s, v) => s.LocalProxyEnabled = v, false),
        B("localProxyAllowLan", s => s.LocalProxyAllowLan, (s, v) => s.LocalProxyAllowLan = v, false),
        B("localProxyAuthEnabled", s => s.LocalProxyAuthEnabled, (s, v) => s.LocalProxyAuthEnabled = v, true),
        I("localSocksPort", s => s.LocalSocksPort, (s, v) => s.LocalSocksPort = v, 10808, 1024, 65535),
        I("localHttpPort", s => s.LocalHttpPort, (s, v) => s.LocalHttpPort = v, 10809, 1024, 65535),
        new("localProxyUsername", (s, j) => j["localProxyUsername"] = Trim(s.LocalProxyUsername, 64),
            (s, j) => { var v = Trim(new string(Str(j, "localProxyUsername", "tornex").Where(c => !char.IsWhiteSpace(c)).ToArray()), 64); s.LocalProxyUsername = v.Length == 0 ? "tornex" : v; }),
        new("localProxyPassword", (s, j) => j["localProxyPassword"] = Trim(s.LocalProxyPassword, 128),
            (s, j) => { var v = Str(j, "localProxyPassword", ""); s.LocalProxyPassword = v.Length is >= 16 and <= 128 ? v : Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N")[..4]; }),
        S("quicMode", s => s.QuicMode, (s, v) => s.QuicMode = v, "proxy", v => OneOf(v, "proxy", "proxy", "direct", "reject")),
        B("blockUdpTraffic", s => s.BlockUdpTraffic, (s, v) => s.BlockUdpTraffic = v, false),
        L("excludedRouteCidrs", s => s.ExcludedRouteCidrs, (s, v) => s.ExcludedRouteCidrs = v, 64, v => IsCidr(v) ? v : ""),
        S("tlsFragmentMode", s => s.TlsFragmentMode, (s, v) => s.TlsFragmentMode = v, "record", v => OneOf(v, "record", "record", "hello")),
        S("vlessPacketEncoding", s => s.VlessPacketEncoding, (s, v) => s.VlessPacketEncoding = v, "xudp", v => OneOf(v, "xudp", "xudp", "packetaddr", "disabled")),
        B("udpFragmentEnabled", s => s.UdpFragmentEnabled, (s, v) => s.UdpFragmentEnabled = v, false),
        B("confirmDelete", s => s.ConfirmDelete, (s, v) => s.ConfirmDelete = v, true),
        B("allowInsecureSubscriptionCertificates", s => s.AllowInsecureSubscriptionCertificates, (s, v) => s.AllowInsecureSubscriptionCertificates = v, false),
        S("themeMode", s => s.ThemeMode, (s, v) => s.ThemeMode = v, "dark", v => OneOf(v, "dark", "system", "dark", "light", "green", "dendi", "amoled")),
        B("materialYouEnabled", s => s.MaterialYouEnabled, (s, v) => s.MaterialYouEnabled = v, false),
        S("connectionStyle", s => s.ConnectionStyle, (s, v) => s.ConnectionStyle = v, "classic", v => OneOf(v, "classic", "classic", "compact")),
        B("pinConnectionButton", s => s.PinConnectionButton, (s, v) => s.PinConnectionButton = v, true),
        B("hapticsEnabled", s => s.HapticsEnabled, (s, v) => s.HapticsEnabled = v, true),
        B("showMemoryMonitor", s => s.ShowMemoryMonitor, (s, v) => s.ShowMemoryMonitor = v, false),
        B("keepScreenOnWhileConnected", s => s.KeepScreenOnWhileConnected, (s, v) => s.KeepScreenOnWhileConnected = v, false),
        new("logRetentionHours", (s, j) => j["logRetentionHours"] = s.LogRetentionHours,
            (s, j) => { var v = Int(j, "logRetentionHours", 168); s.LogRetentionHours = v is 0 or 1 or 6 or 24 or 168 ? v : 168; }),
        L("windowsDirectIpCidrs", s => s.DirectIpCidrs, (s, v) => s.DirectIpCidrs = v, 200),
        L("windowsBlockedIpCidrs", s => s.BlockedIpCidrs, (s, v) => s.BlockedIpCidrs = v, 200),
        L("windowsDirectProcessNames", s => s.DirectProcessNames, (s, v) => s.DirectProcessNames = v, 200),
        L("windowsProxyProcessNames", s => s.ProxyProcessNames, (s, v) => s.ProxyProcessNames = v, 200),
        L("windowsBlockedProcessNames", s => s.BlockedProcessNames, (s, v) => s.BlockedProcessNames = v, 200),
    ];

    private static string Trim(string value, int max) => value.Length > max ? value[..max] : value;

    private static bool IsCidr(string value)
    {
        var parts = value.Split('/');
        if (parts.Length > 2 || !System.Net.IPAddress.TryParse(parts[0], out var ip)) return false;
        if (parts.Length == 1) return true;
        var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        return int.TryParse(parts[1], out var prefix) && prefix >= 0 && prefix <= max;
    }

    private static readonly Func<string, bool> HostPattern = _ => true;

    public static JsonObject Write(AppSettings settings)
    {
        var json = settings.AdditionalAndroidSettings?.DeepClone() as JsonObject ?? new JsonObject();
        foreach (var field in Fields) field.Write(settings, json);

        json["localProxyAllowLan"] = settings.LocalProxyAllowLan &&
            settings.LocalProxyEnabled && settings.LocalProxyAuthEnabled;
        json["routeRules"] = new JsonArray(settings.RouteRules.Take(100).Select(r => (JsonNode?)new JsonObject
        {
            ["id"] = r.Id, ["name"] = r.Name,
            ["domains"] = Arr(r.Domains.Take(50)), ["ipCidrs"] = Arr(r.IpCidrs.Take(50)),
            ["ports"] = r.Ports, ["network"] = r.Network, ["outbound"] = r.Outbound
        }).ToArray());
        json["remoteRuleSets"] = new JsonArray(settings.RemoteRuleSets.Take(20).Select(r => (JsonNode?)new JsonObject
        {
            ["id"] = r.Id, ["tag"] = r.Tag, ["url"] = r.Url, ["format"] = r.Format, ["outbound"] = r.Outbound, ["enabled"] = r.Enabled
        }).ToArray());
        return json;
    }

    public static AppSettings Read(JsonObject json)
    {
        var settings = new AppSettings { AdditionalAndroidSettings = (JsonObject)json.DeepClone() };
        foreach (var field in Fields) field.Read(settings, json);

        if (!settings.LocalProxyEnabled || !settings.LocalProxyAuthEnabled)
            settings.LocalProxyAllowLan = false;

        if (settings.ServerSortOrder == "default" && settings.PingResultSortOrder == "name") settings.ServerSortOrder = "name";

        if (json["routeRules"] is JsonArray rules)
            foreach (var item in rules.Take(100).OfType<JsonObject>())
            {
                var id = Str(item, "id", "");
                settings.RouteRules.Add(new TrafficRouteRule
                {
                    Id = string.IsNullOrWhiteSpace(id) ? Guid.NewGuid().ToString() : id,
                    Name = Trim(Str(item, "name", ""), 128),
                    Domains = (item["domains"] as JsonArray)?.Take(50).Select(x => Trim(x?.GetValue<string>() ?? "", 253)).ToList() ?? [],
                    IpCidrs = (item["ipCidrs"] as JsonArray)?.Take(50).Select(x => Trim(x?.GetValue<string>() ?? "", 253)).ToList() ?? [],
                    Ports = Trim(Str(item, "ports", ""), 128),
                    Network = OneOf(Str(item, "network", "all"), "all", "all", "tcp", "udp", "icmp"),
                    Outbound = OneOf(Str(item, "outbound", "proxy"), "proxy", "proxy", "direct", "block")
                });
            }
        if (json["remoteRuleSets"] is JsonArray sets)
            foreach (var item in sets.Take(20).OfType<JsonObject>())
            {
                var url = Str(item, "url", "");
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo)) continue;
                var tag = Str(item, "tag", "");
                if (!System.Text.RegularExpressions.Regex.IsMatch(tag, "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")) continue;
                var id = Str(item, "id", "");
                settings.RemoteRuleSets.Add(new RemoteRuleSet
                {
                    Id = string.IsNullOrWhiteSpace(id) ? Guid.NewGuid().ToString() : id,
                    Tag = tag, Url = Trim(url, 2048),
                    Format = OneOf(Str(item, "format", "binary"), "binary", "binary", "source"),
                    Outbound = OneOf(Str(item, "outbound", "direct"), "direct", "proxy", "direct", "block"),
                    Enabled = Bool(item, "enabled", true)
                });
            }
        return settings;
    }
}
