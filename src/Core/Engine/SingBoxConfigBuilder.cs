using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>Параметры, зависящие от окружения Windows (папка данных и опциональный Clash API для статистики).</summary>
public sealed record BuildOptions(string? DataDirectory = null, int? ClashApiPort = null, string? ClashApiSecret = null);

public static class VpnLatencyConfig
{
    public const string GroupTag = "tornex-urltest";
    public const string ProxyTag = "proxy";
    public const string TestUrl = "https://www.gstatic.com/generate_204";

    public static JsonObject Outbound(string proxyTag = ProxyTag, string testUrl = TestUrl) => new JsonObject()
        .Put("type", "urltest").Put("tag", GroupTag).Put("outbounds", J.ArrOf(proxyTag)).Put("url", testUrl)
        .Put("interval", "30s").Put("tolerance", 50).Put("idle_timeout", "5m").Put("interrupt_exist_connections", false);
}

/// <summary>
/// Перенос Android SingBoxConfigBuilder на Windows. Логика сборки outbound/DNS/маршрутов идентична;
/// отличия только там, где Android-форк sing-box использует собственные поля (см. комментарии «Windows:»).
/// </summary>
public static class SingBoxConfigBuilder
{
    private const string ProxyTag = "proxy";
    private const string DnsTag = "remote-dns";
    public const string TunInterfaceName = "TornexVPN";

    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static string Build(NodeProfile profile, AppSettings settings, BuildOptions? options = null)
    {
        options ??= new BuildOptions();
        var raw = profile.RawConfig.Trim();
        JsonObject config;
        if (raw.StartsWith('{')) config = BuildCustomJson(raw, settings, options);
        else if (profile.Protocol.Equals("WireGuard", StringComparison.OrdinalIgnoreCase) || WireGuardConfig.LooksLikeWireGuard(raw))
            config = BuildWireGuard(raw, settings, options);
        else config = BuildFromLink(raw, settings, options);

        var json = config.ToJsonString(WriteOptions);
        J.Require(json.Length <= 2_500_000, "Итоговая конфигурация превышает безопасный размер 2,5 МБ.");
        return json;
    }

    // ── Ссылка (vless://, trojan://, …) ────────────────────────────────────────────────────
    private static JsonObject BuildFromLink(string raw, AppSettings settings, BuildOptions options)
    {
        var outbound = BuildOutbound(raw);
        ApplyAdvancedOutboundOptions(outbound, settings);
        var inbounds = new JsonArray { BuildTunInbound(settings) };
        AddLocalProxyInbounds(inbounds, settings);
        var outbounds = new JsonArray
        {
            outbound,
            new JsonObject().Put("type", "direct").Put("tag", "direct"),
            new JsonObject().Put("type", "block").Put("tag", "block"),
            VpnLatencyConfig.Outbound(ProxyTag, settings.LatencyTestUrl)
        };
        var dns = BuildDnsConfig(settings, VpnLatencyConfig.GroupTag);
        var route = RoutingPolicyCompiler.BuildRoute(settings, VpnLatencyConfig.GroupTag)
            .Put("default_domain_resolver", "bootstrap-dns").Put("auto_detect_interface", true);
        var root = new JsonObject()
            .Put("log", LogSection(settings)).Put("dns", dns).Put("inbounds", inbounds)
            .Put("outbounds", outbounds).Put("route", route);
        ApplyExperimental(root, settings, options, forceCache: false);
        return root;
    }

    private static JsonObject LogSection(AppSettings settings) => new JsonObject().Put("level", settings.LogLevel).Put("timestamp", true);

    // ── WireGuard ──────────────────────────────────────────────────────────────────────────
    private static JsonObject BuildWireGuard(string raw, AppSettings settings, BuildOptions options)
    {
        var config = WireGuardConfig.Parse(raw);
        const string endpointTag = "wireguard-ep";
        var peers = new JsonArray();
        foreach (var peer in config.Peers)
        {
            var item = new JsonObject().Put("address", peer.EndpointHost).Put("port", peer.EndpointPort)
                .Put("public_key", peer.PublicKey).Put("allowed_ips", J.ArrOf(peer.AllowedIps));
            if (peer.PreSharedKey != null) item.Put("pre_shared_key", peer.PreSharedKey);
            if (peer.KeepaliveSeconds is { } keepalive) item.Put("persistent_keepalive_interval", keepalive);
            if (peer.Reserved.Count > 0) item.Put("reserved", J.ArrOf(peer.Reserved));
            peers.Add(item);
        }
        var endpoint = new JsonObject().Put("type", "wireguard").Put("tag", endpointTag).Put("system", false)
            .Put("mtu", config.Mtu).Put("address", J.ArrOf(config.Addresses)).Put("private_key", config.PrivateKey).Put("peers", peers);
        var resolvers = config.DnsServers.Select((server, index) => new JsonObject()
            .Put("type", "udp").Put("tag", $"wg-dns-{index}").Put("server", server).Put("server_port", 53).Put("detour", endpointTag)).ToList();
        var dns = BuildDnsConfig(settings, endpointTag, resolvers);
        var inbounds = new JsonArray { BuildTunInbound(settings) };
        AddLocalProxyInbounds(inbounds, settings);
        var outbounds = new JsonArray
        {
            new JsonObject().Put("type", "direct").Put("tag", "direct"),
            new JsonObject().Put("type", "block").Put("tag", "block")
        };
        var route = RoutingPolicyCompiler.BuildRoute(settings, endpointTag, "direct")
            .Put("default_domain_resolver", "bootstrap-dns").Put("auto_detect_interface", true);
        var root = new JsonObject()
            .Put("log", LogSection(settings)).Put("dns", dns).Put("inbounds", inbounds)
            .Put("endpoints", new JsonArray { endpoint }).Put("outbounds", outbounds).Put("route", route);
        ApplyExperimental(root, settings, options, forceCache: false);
        return root;
    }

    // ── experimental: cache_file + clash_api ───────────────────────────────────────────────
    private static void ApplyExperimental(JsonObject config, AppSettings settings, BuildOptions options, bool forceCache)
    {
        var needsCache = forceCache || settings.RemoteRuleSets.Any(x => x.Enabled) || settings.FakeDnsEnabled;
        var needsApi = options.ClashApiPort is > 0;
        if (!needsCache && !needsApi) return;
        J.Require(config["experimental"] is null || config["experimental"] is JsonObject, "В custom JSON параметр experimental должен быть JSON-объектом");
        var experimental = config.Obj("experimental") ?? new JsonObject();
        config["experimental"] = experimental;
        if (needsCache)
        {
            J.Require(experimental["cache_file"] is null || experimental["cache_file"] is JsonObject, "В custom JSON параметр experimental.cache_file должен быть JSON-объектом");
            var cache = experimental.Obj("cache_file") ?? new JsonObject();
            experimental["cache_file"] = cache;
            cache.Put("enabled", true);
            // Windows: рабочий каталог sing-box.exe может быть недоступен для записи — кэш кладём в папку данных.
            if (!string.IsNullOrWhiteSpace(options.DataDirectory)) cache.Put("path", Path.Combine(options.DataDirectory, "cache.db"));
            if (settings.FakeDnsEnabled) cache.Put("store_fakeip", true);
        }
        if (needsApi)
        {
            var api = experimental.Obj("clash_api") ?? new JsonObject();
            experimental["clash_api"] = api;
            api.Put("external_controller", $"127.0.0.1:{options.ClashApiPort}");
            if (!string.IsNullOrEmpty(options.ClashApiSecret)) api.Put("secret", options.ClashApiSecret);
        }
    }

    // ── TUN ────────────────────────────────────────────────────────────────────────────────
    private static JsonObject BuildTunInbound(AppSettings settings)
    {
        var processes = RoutingPolicyCompiler.NormalizeProcessNames(settings.SelectedPackages);
        if (RoutingPolicyCompiler.NormalizeMode(settings.RoutingMode) == RoutingPolicyCompiler.ModeInclude)
            J.Require(processes.Count > 0, "Режим «Только выбранные» требует хотя бы одного выбранного приложения");
        ValidateTunCidr(settings.TunIpv4Cidr, 4);
        ValidateTunCidr(settings.TunIpv6Cidr, 16);
        var tun = new JsonObject().Put("type", "tun").Put("tag", "tun-in");
        ApplyWindowsTun(tun, settings);
        foreach (var cidr in settings.ExcludedRouteCidrs.Where(IpLiteral.IsValidCidr).Take(64))
        {
            var key = cidr.Contains(':') ? "route_exclude_address" : "route_exclude_address";
            var list = tun.Arr(key) ?? new JsonArray();
            list.Add(cidr);
            tun[key] = list;
        }
        return tun;
    }

    /// <summary>Windows: нет include_package/dns_mode; интерфейс называется TornexVPN, strict_route включён.</summary>
    private static void ApplyWindowsTun(JsonObject tun, AppSettings settings)
    {
        foreach (var key in new[] { "include_package", "exclude_package", "include_android_user", "platform", "dns_mode" }) tun.Remove(key);
        tun.Put("interface_name", TunInterfaceName)
            .Put("address", J.ArrOf(settings.TunIpv4Cidr, settings.TunIpv6Cidr))
            .Put("mtu", Math.Clamp(settings.Mtu, 1280, 9000))
            .Put("auto_route", true).Put("strict_route", true);
    }

    private static void ValidateTunCidr(string value, int expectedBytes)
    {
        J.Require(value.Length is >= 3 and <= 64 && value.Count(c => c == '/') == 1, "Некорректный CIDR TUN");
        var ip = IpLiteral.Parse(value[..value.IndexOf('/')]);
        J.Require(int.TryParse(value[(value.IndexOf('/') + 1)..], out var prefix), "Некорректная маска CIDR TUN");
        J.Require(IpLiteral.ByteLength(ip) == expectedBytes && prefix >= 0 && prefix <= expectedBytes * 8,
            expectedBytes == 4 ? "Некорректный IPv4 CIDR TUN" : "Некорректный IPv6 CIDR TUN");
    }

    private static void EnsureDualStackTunAddresses(JsonObject inbound)
    {
        J.Require(inbound["address"] is null || inbound["address"] is JsonArray, "Адреса TUN должны быть массивом IPv4/IPv6 CIDR");
        var addresses = new List<string>();
        bool hasV4 = false, hasV6 = false;
        foreach (var node in inbound.Arr("address") ?? [])
        {
            var value = (node is JsonValue v ? v.ToString() : "").Trim();
            J.Require(value.Length > 0, "В адресах TUN найден пустой CIDR");
            var slash = value.LastIndexOf('/');
            J.Require(slash > 0 && slash < value.Length - 1, $"Некорректный CIDR в TUN: {value}");
            var ip = IpLiteral.Parse(value[..slash]);
            J.Require(int.TryParse(value[(slash + 1)..], out var prefix), $"Некорректная маска CIDR в TUN: {value}");
            if (IpLiteral.ByteLength(ip) == 4) { J.Require(prefix is >= 0 and <= 32, $"Некорректная IPv4-маска в TUN: {value}"); hasV4 = true; }
            else { J.Require(prefix is >= 0 and <= 128, $"Некорректная IPv6-маска в TUN: {value}"); hasV6 = true; }
            addresses.Add(value);
        }
        if (!hasV4) addresses.Add("172.19.0.1/30");
        if (!hasV6) addresses.Add("fdfe:dcba:9876::1/126");
        inbound["address"] = J.ArrOf(addresses);
    }

    // ── Локальные прокси ───────────────────────────────────────────────────────────────────
    private static void AddLocalProxyInbounds(JsonArray inbounds, AppSettings s)
    {
        if (!s.LocalProxyEnabled) return;
        J.Require(s.LocalSocksPort is >= 1024 and <= 65535 && s.LocalHttpPort is >= 1024 and <= 65535 && s.LocalSocksPort != s.LocalHttpPort,
            "Порты SOCKS5 и HTTP должны быть разными и находиться в диапазоне 1024–65535");
        J.Require(!s.LocalProxyAllowLan || s.LocalProxyAuthEnabled, "Доступ к прокси из локальной сети требует авторизации");
        var usedPorts = inbounds.Objects().Select(x => x.Int("listen_port")).Where(p => p is >= 1 and <= 65535).ToHashSet();
        J.Require(!usedPorts.Contains(s.LocalSocksPort) && !usedPorts.Contains(s.LocalHttpPort), "Порт локального прокси уже занят другим inbound");
        var usedTags = inbounds.Objects().Select(x => x.Str("tag")).Where(x => x.Length > 0).ToHashSet();
        J.Require(!usedTags.Contains("tornex-socks-in") && !usedTags.Contains("tornex-http-in"), "В custom JSON уже заняты служебные tags локальных прокси Tornex");
        var listen = s.LocalProxyAllowLan ? "0.0.0.0" : "127.0.0.1";
        void Add(string tag, string type, int port)
        {
            var inbound = new JsonObject().Put("type", type).Put("tag", tag).Put("listen", listen).Put("listen_port", port).Put("reuse_addr", true);
            if (s.LocalProxyAuthEnabled)
                inbound.Put("users", new JsonArray { new JsonObject().Put("username", s.LocalProxyUsername).Put("password", s.LocalProxyPassword) });
            inbounds.Add(inbound);
        }
        Add("tornex-socks-in", "socks", s.LocalSocksPort);
        Add("tornex-http-in", "http", s.LocalHttpPort);
    }

    // ── Продвинутые параметры outbound ─────────────────────────────────────────────────────
    private static void ApplyAdvancedOutboundOptions(JsonObject outbound, AppSettings s)
    {
        var type = outbound.Str("type");
        if (type is "direct" or "block" or "dns" or "selector" or "urltest") return;
        if (s.MultiplexEnabled)
            outbound["multiplex"] = new JsonObject().Put("enabled", true).Put("protocol", s.MultiplexProtocol)
                .Put("max_connections", s.MultiplexMaxConnections).Put("padding", false);
        else outbound.Remove("multiplex");
        if (s.UdpFragmentEnabled) outbound.Put("udp_fragment", true); else outbound.Remove("udp_fragment");
        if (type == "vless")
        {
            // Windows: официальное ядро не знает поле encryption (значение "none" — поведение по умолчанию).
            if (outbound.Str("encryption") is "none" or "") outbound.Remove("encryption");
            if (s.VlessPacketEncoding == "disabled") outbound.Remove("packet_encoding");
            else outbound.Put("packet_encoding", s.VlessPacketEncoding);
        }
        if (s.TlsRecordFragment && outbound.Obj("tls") is { } tls && tls.Bool("enabled"))
            tls.Put("fragment", s.TlsFragmentMode == "hello").Put("record_fragment", s.TlsFragmentMode == "record")
                .Put("fragment_fallback_delay", $"{s.TlsFragmentFallbackDelayMillis}ms");
    }

    // ── DNS ────────────────────────────────────────────────────────────────────────────────
    private static JsonObject BuildDnsConfig(AppSettings s, string detourTag, List<JsonObject>? overrideResolvers = null)
    {
        var servers = new JsonArray { BootstrapDnsServer(s) };
        string remoteTag;
        if (overrideResolvers is { Count: > 0 })
        {
            foreach (var r in overrideResolvers) servers.Add(r);
            remoteTag = overrideResolvers[0].Str("tag");
        }
        else { servers.Add(RemoteDnsServer(s, detourTag)); remoteTag = DnsTag; }
        var finalTag = remoteTag;
        if (s.LocalDnsEnabled)
        {
            servers.Add(new JsonObject().Put("type", "local").Put("tag", "local-dns"));
            finalTag = "local-dns";
        }
        var dns = new JsonObject().Put("servers", servers).Put("final", finalTag).Put("strategy", s.DnsStrategy);
        if (s.FakeDnsEnabled)
        {
            servers.Add(FakeIpDnsServer("fakeip"));
            dns.Put("rules", new JsonArray { new JsonObject().Put("query_type", J.ArrOf("A", "AAAA")).Put("action", "route").Put("server", "fakeip") })
                .Put("reverse_mapping", true);
        }
        return dns;
    }

    private static readonly Regex HostName = new("^[A-Za-z0-9.-]{1,253}$", RegexOptions.Compiled);

    private static JsonObject BootstrapDnsServer(AppSettings s, string tag = "bootstrap-dns")
    {
        var address = s.BootstrapDnsAddress.Trim();
        IpLiteral.Parse(address);
        J.Require(HostName.IsMatch(s.BootstrapDnsServerName), "Некорректное TLS-имя bootstrap DNS");
        return new JsonObject().Put("type", "tls").Put("tag", tag).Put("server", address).Put("server_port", 853)
            .Put("tls", new JsonObject().Put("enabled", true).Put("server_name", s.BootstrapDnsServerName));
    }

    private static JsonObject RemoteDnsServer(AppSettings s, string detourTag, string tag = DnsTag)
    {
        var (providerAddress, providerName) = s.DnsMode.Trim().ToLowerInvariant() switch
        {
            "google" => ("8.8.8.8", "dns.google"),
            "quad9" => ("9.9.9.9", "dns.quad9.net"),
            _ => ("1.1.1.1", "cloudflare-dns.com")
        };
        var legacy = s.RemoteDnsAddress == "1.1.1.1" && s.RemoteDnsServerName == "cloudflare-dns.com" && s.DnsMode != "cloudflare";
        var address = (legacy ? providerAddress : s.RemoteDnsAddress).Trim();
        IpLiteral.Parse(address);
        var name = (legacy ? providerName : s.RemoteDnsServerName).Trim();
        J.Require(HostName.IsMatch(name), "Некорректное TLS-имя удалённого DNS");
        var protocol = s.RemoteDnsProtocol;
        J.Require(protocol is "https" or "tls" or "quic" or "h3" or "udp", "Неподдерживаемый транспорт DNS");
        var server = new JsonObject().Put("type", protocol).Put("tag", tag).Put("server", address)
            .Put("server_port", protocol switch { "https" or "h3" => 443, "tls" or "quic" => 853, _ => 53 })
            .Put("detour", detourTag);
        if (protocol is "https" or "tls" or "quic" or "h3")
            server.Put("tls", new JsonObject().Put("enabled", true).Put("server_name", name));
        if (protocol is "https" or "h3") server.Put("path", "/dns-query");
        return server;
    }

    private static JsonObject FakeIpDnsServer(string tag) => new JsonObject()
        .Put("type", "fakeip").Put("tag", tag).Put("inet4_range", "198.18.0.0/15").Put("inet6_range", "2001:2::/48");

    private static void AddFakeIpRouteRule(JsonObject route, string finalOutbound)
    {
        var rules = new JsonArray { new JsonObject().Put("ip_cidr", J.ArrOf("198.18.0.0/15", "2001:2::/48")).Put("action", "route").Put("outbound", finalOutbound) };
        foreach (var existing in route.Arr("rules") ?? []) rules.Add(existing?.DeepClone());
        route["rules"] = rules;
    }

    private static string UniqueTag(string baseTag, HashSet<string> used)
    {
        if (used.Add(baseTag)) return baseTag;
        var suffix = 2;
        while (!used.Add($"{baseTag}-{suffix}")) suffix++;
        return $"{baseTag}-{suffix}";
    }

    // ── Пользовательский JSON ──────────────────────────────────────────────────────────────
    private static JsonObject BuildCustomJson(string raw, AppSettings settings, BuildOptions options)
    {
        var supplied = JsonNode.Parse(raw) as JsonObject ?? throw new FormatException("Профиль не содержит JSON-конфигурацию sing-box.");
        var normalized = supplied;
        if (XrayConfigConverter.IsXray(supplied))
            normalized = JsonNode.Parse(XrayConfigConverter.Convert(supplied).RawConfig) as JsonObject
                ?? throw new FormatException("Не удалось преобразовать Xray JSON.");
        return ApplyRoutingToCustomConfig(normalized, settings, options);
    }

    private static readonly string[] AndroidOnlyRuleKeys = ["package_name", "package_name_regex", "android_user", "user_id", "include_package", "exclude_package"];
    private static readonly HashSet<string> RouteMatchKeys =
    [
        "inbound", "ip_version", "network", "auth_user", "protocol", "client", "domain", "domain_suffix", "domain_keyword",
        "domain_regex", "geosite", "source_geoip", "geoip", "source_ip_cidr", "ip_cidr", "source_ip_is_private", "ip_is_private",
        "source_port", "source_port_range", "port", "port_range", "process_name", "process_path", "process_path_regex", "user",
        "user_group", "wifi_ssid", "wifi_bssid", "rule_set", "network_type", "network_is_expensive", "network_is_constrained",
        "interface_type", "special_protocol", "clash_mode", "domain_resolver", "query_type"
    ];

    private static bool HasRoutingMatcher(JsonObject rule)
    {
        var direct = RouteMatchKeys.Any(key =>
        {
            if (!rule.Has(key)) return false;
            return rule[key] switch
            {
                JsonArray a => a.Count > 0,
                JsonObject o => o.Count > 0,
                JsonValue v when v.TryGetValue<string>(out var str) => !string.IsNullOrWhiteSpace(str),
                _ => true
            };
        });
        return direct || rule.Arr("rules").Objects().Any(HasRoutingMatcher);
    }

    private static JsonObject ApplyRoutingToCustomConfig(JsonObject config, AppSettings settings, BuildOptions options)
    {
        var outbounds = config.Arr("outbounds")
            ?? throw new FormatException("Для запуска требуется sing-box JSON с массивом outbounds; Xray JSON должен пройти конвертацию в поддерживаемый формат");
        J.Require(outbounds.Count > 0 && outbounds.Objects().Any(x => x.Has("type")),
            "Для запуска требуется sing-box JSON с массивом outbounds и полями type; Xray JSON должен пройти конвертацию в поддерживаемый формат");

        // Сгенерированные правила ссылаются на direct/block; в пользовательском JSON их может не быть.
        if (!outbounds.Objects().Any(x => x.Str("tag") == "direct")) outbounds.Add(new JsonObject().Put("type", "direct").Put("tag", "direct"));
        if (!outbounds.Objects().Any(x => x.Str("tag") == "block")) outbounds.Add(new JsonObject().Put("type", "block").Put("tag", "block"));

        J.Require(config["inbounds"] is null || config["inbounds"] is JsonArray, "В custom JSON параметр inbounds должен быть массивом");
        var inbounds = config.Arr("inbounds") ?? new JsonArray();
        config["inbounds"] = inbounds;

        var processes = RoutingPolicyCompiler.NormalizeProcessNames(settings.SelectedPackages);
        var mode = RoutingPolicyCompiler.NormalizeMode(settings.RoutingMode);
        if (mode == RoutingPolicyCompiler.ModeInclude)
            J.Require(processes.Count > 0, "Режим «Только выбранные» требует хотя бы одного выбранного приложения");

        // Windows: если TUN нет в профиле — добавляем (Android требует его в JSON).
        var tunInbounds = inbounds.Objects().Where(x => x.Str("type") == "tun").ToList();
        if (tunInbounds.Count == 0)
        {
            var created = new JsonObject().Put("type", "tun").Put("tag", "tun-in");
            inbounds.Insert(0, created);
            tunInbounds.Add(created);
        }
        ValidateTunCidr(settings.TunIpv4Cidr, 4);
        ValidateTunCidr(settings.TunIpv6Cidr, 16);
        foreach (var inbound in tunInbounds)
        {
            var stack = inbound.Str("stack").Trim().ToLowerInvariant();
            if (stack.Length == 0 || stack == "mixed") inbound.Remove("stack");
            EnsureDualStackTunAddresses(inbound);
            ApplyWindowsTun(inbound, settings);
            if (inbound.Str("tag").Length == 0) inbound["tag"] = "tun-in";
        }

        J.Require(config["route"] is null || config["route"] is JsonObject, "В custom JSON параметр route должен быть JSON-объектом");
        J.Require(config["log"] is null || config["log"] is JsonObject, "В custom JSON параметр log должен быть JSON-объектом");
        var log = config.Obj("log") ?? new JsonObject();
        config["log"] = log;
        log.Put("level", settings.LogLevel).Put("timestamp", true);
        var route = config.Obj("route") ?? new JsonObject();
        config["route"] = route;
        var endpoints = config.Arr("endpoints") ?? new JsonArray();

        bool IsVpnOutboundTag(string tag) =>
            outbounds.Objects().Any(x => x.Str("tag") == tag && x.Str("type") is not ("direct" or "block" or "dns"))
            || endpoints.Objects().Any(x => x.Str("tag") == tag && x.Str("type").Length > 0);

        foreach (var collection in new[] { outbounds, endpoints })
            foreach (var entry in collection.Objects())
                if (entry.Obj("tls") is { } tls)
                    J.Require(!tls.Bool("insecure"), $"TLS-проверка сертификата отключена в элементе '{entry.Str("tag")}'. Импорт отклонён");

        var configuredFinal = route.Str("final") is { Length: > 0 } f && IsVpnOutboundTag(f) ? f : null;
        var finalTag = configuredFinal
            ?? outbounds.Objects().FirstOrDefault(x => x.Str("type") is not ("direct" or "block" or "dns") && x.Str("tag").Length > 0)?.Str("tag")
            ?? endpoints.Objects().FirstOrDefault(x => x.Str("type").Length > 0 && x.Str("tag").Length > 0)?.Str("tag")
            ?? throw new FormatException("В custom JSON не найден исходящий VPN outbound или endpoint");

        var finalOutbound = outbounds.Objects().FirstOrDefault(x => x.Str("tag") == finalTag);
        var finalType = finalOutbound?.Str("type").ToLowerInvariant() ?? "";
        if (finalOutbound != null && finalType is not ("direct" or "block" or "dns" or "selector" or "urltest"))
        {
            J.Require(!outbounds.Objects().Any(x => x.Str("tag") == VpnLatencyConfig.GroupTag),
                $"В custom JSON уже занят служебный tag {VpnLatencyConfig.GroupTag}; переименуйте его для включения RTT");
            outbounds.Add(VpnLatencyConfig.Outbound(finalTag, settings.LatencyTestUrl));
            finalTag = VpnLatencyConfig.GroupTag;
        }

        // Windows: правила, зависящие от Android, вычищаем (package_name и т.п.).
        var existingRules = route.Arr("rules") ?? new JsonArray();
        J.Require(route["rules"] is null || route["rules"] is JsonArray, "В custom JSON параметр route.rules должен быть массивом");
        for (var i = existingRules.Count - 1; i >= 0; i--)
        {
            if (existingRules[i] is not JsonObject item) throw new FormatException($"route.rules[{i}] должен быть JSON-объектом");
            var hadAndroidKey = false;
            foreach (var key in AndroidOnlyRuleKeys) hadAndroidKey |= item.Remove(key);
            var isActionRule = item.Str("action") is "sniff" or "resolve" or "hijack-dns" or "route-options";
            if (hadAndroidKey && !isActionRule && !HasRoutingMatcher(item)) existingRules.RemoveAt(i);
        }
        for (var index = 0; index < existingRules.Count; index++)
        {
            var rule = (JsonObject)existingRules[index]!;
            J.Require(!(rule.Str("outbound") == "direct" && !HasRoutingMatcher(rule)),
                "В custom JSON обнаружено правило direct без условий: оно отправляло бы весь трафик в обход VPN");
        }

        var finalIsEndpoint = endpoints.Objects().Any(x => x.Str("tag") == finalTag);
        var ruleSetDetour = finalIsEndpoint ? "direct" : finalTag;
        if (route.Arr("rule_set") is { } originalForClient && !route.Has("default_http_client"))
            foreach (var item in originalForClient.Objects())
                if (item.Str("type") == "remote" && !item.Has("http_client"))
                    item.Put("http_client", new JsonObject().Put("detour", ruleSetDetour));

        var generated = RoutingPolicyCompiler.BuildRoute(settings, finalTag, ruleSetDetour);
        var windowsFinal = generated.Str("final");
        var merged = new JsonArray();
        foreach (var rule in generated.Arr("rules") ?? []) merged.Add(rule?.DeepClone());
        foreach (var rule in existingRules) merged.Add(rule?.DeepClone());
        route["rules"] = merged;

        if (generated.Arr("rule_set") is { Count: > 0 } generatedSets)
        {
            var mergedSets = new JsonArray();
            var tags = new HashSet<string>();
            foreach (var original in route.Arr("rule_set").Objects())
            {
                var tag = original.Str("tag");
                J.Require(tag.Length > 0 && tags.Add(tag), "В custom JSON обнаружен пустой или повторяющийся tag rule-set");
                mergedSets.Add(original.DeepClone());
            }
            foreach (var g in generatedSets.Objects())
            {
                J.Require(tags.Add(g.Str("tag")), $"Tag rule-set '{g.Str("tag")}' уже используется в custom JSON; выберите другой tag в настройках Tornex");
                mergedSets.Add(g.DeepClone());
            }
            route["rule_set"] = mergedSets;
        }

        foreach (var outbound in outbounds.Objects()) ApplyAdvancedOutboundOptions(outbound, settings);
        route.Put("final", windowsFinal).Put("auto_detect_interface", true);
        AddLocalProxyInbounds(inbounds, settings);
        var bootstrapTag = ApplyEncryptedDnsToCustomConfig(config, finalTag, settings);
        route.Put("default_domain_resolver", bootstrapTag);
        ApplyExperimental(config, settings, options, forceCache: route.Arr("rule_set") is { Count: > 0 });
        return config;
    }

    private static string ApplyEncryptedDnsToCustomConfig(JsonObject config, string finalTag, AppSettings settings)
    {
        J.Require(config["dns"] is null || config["dns"] is JsonObject, "В custom JSON параметр dns должен быть JSON-объектом");
        var dns = config.Obj("dns") ?? new JsonObject();
        config["dns"] = dns;
        J.Require(dns["servers"] is null || dns["servers"] is JsonArray, "В custom JSON параметр dns.servers должен быть массивом");
        var servers = dns.Arr("servers") ?? new JsonArray();
        var usedTags = new HashSet<string>();
        foreach (var key in new[] { "inbounds", "outbounds", "endpoints" })
            foreach (var item in config.Arr(key).Objects())
                if (item.Str("tag") is { Length: > 0 } t) usedTags.Add(t);

        // Reserve every imported server tag before generating our bootstrap tag. DNS
        // upstreams addressed by hostname need an explicit resolver; relying on the
        // Windows system resolver would fail closed under WFP and could leak DNS.
        for (var index = 0; index < servers.Count; index++)
        {
            var server = servers[index] as JsonObject ?? throw new FormatException($"dns.servers[{index}] должен быть JSON-объектом");
            var tag = server.Str("tag").Trim();
            if (tag.Length == 0)
            {
                tag = UniqueTag($"tornex-imported-dns-{index}", usedTags);
                server.Put("tag", tag);
            }
            else J.Require(usedTags.Add(tag), $"Повторяющийся DNS tag '{tag}' в custom JSON");
        }
        var bootstrapTag = UniqueTag("tornex-bootstrap-dot", usedTags);
        for (var index = 0; index < servers.Count; index++)
        {
            var server = (JsonObject)servers[index]!;
            var type = server.Str("type").Trim().ToLowerInvariant();
            J.Require(type is "udp" or "tcp" or "tls" or "https" or "quic" or "h3" or "hosts" or "fakeip" or "local",
                $"Неподдерживаемый DNS-тип '{type}' в custom JSON. Разрешены UDP/TCP, DoT/DoH/DoQ/DoH3, hosts, local и fakeip");
            var tag = server.Str("tag").Trim();
            if (type is "udp" or "tcp" or "tls" or "https" or "quic" or "h3")
            {
                var host = server.Str("server").Trim();
                J.Require(host.Length > 0, $"У внешнего DNS-сервера '{tag}' отсутствует server");
                if (!IPAddress.TryParse(host, out _) && !server.Has("domain_resolver"))
                    server.Put("domain_resolver", bootstrapTag);
                if (type is "tls" or "https" or "quic" or "h3")
                {
                    J.Require(server["tls"] is null || server["tls"] is JsonObject, $"Параметр tls у DNS-сервера '{tag}' должен быть JSON-объектом");
                    var tls = server.Obj("tls") ?? new JsonObject();
                    J.Require(!tls.Bool("insecure"), $"DNS '{tag}' отключает проверку TLS-сертификата; небезопасная конфигурация отклонена");
                    tls.Put("enabled", true).Put("insecure", false);
                    if (tls.Str("server_name").Trim().Length == 0) tls.Put("server_name", host);
                    server.Put("tls", tls);
                }
                server.Put("detour", finalTag);
            }
        }

        servers.Add(BootstrapDnsServer(settings, bootstrapTag));

        if (settings.UseImportedJsonDns)
        {
            J.Require(servers.Count > 1, "Включено «Использовать DNS из JSON», но импортированный JSON не содержит dns.servers");
            var imported = servers.Objects().Select(x => x.Str("tag")).Where(t => t.Length > 0 && t != bootstrapTag).ToList();
            var requested = dns.Str("final").Trim();
            var finalDns = requested.Length > 0 ? requested : imported.FirstOrDefault() ?? "";
            J.Require(finalDns.Length > 0 && imported.Contains(finalDns), "dns.final должен ссылаться на существующий сервер из импортированного JSON");
            dns.Put("servers", servers).Put("final", finalDns);
            return bootstrapTag;
        }

        var remoteTag = UniqueTag("tornex-remote-dns", usedTags);
        servers.Add(RemoteDnsServer(settings, finalTag, remoteTag));
        var finalDnsTag = remoteTag;
        if (settings.LocalDnsEnabled)
        {
            var localTag = UniqueTag("tornex-local-dns", usedTags);
            servers.Add(new JsonObject().Put("type", "local").Put("tag", localTag));
            finalDnsTag = localTag;
        }
        if (settings.FakeDnsEnabled)
        {
            var fakeTag = UniqueTag("tornex-fakeip", usedTags);
            servers.Add(FakeIpDnsServer(fakeTag));
            var rules = new JsonArray { new JsonObject().Put("query_type", J.ArrOf("A", "AAAA")).Put("action", "route").Put("server", fakeTag) };
            foreach (var existing in dns.Arr("rules") ?? []) rules.Add(existing?.DeepClone());
            dns.Put("rules", rules).Put("reverse_mapping", true);
            AddFakeIpRouteRule(config.Obj("route") ?? new JsonObject(), finalTag);
        }
        dns.Put("servers", servers).Put("final", finalDnsTag).Put("strategy", settings.DnsStrategy);
        return bootstrapTag;
    }

    // ── Outbound из ссылки ─────────────────────────────────────────────────────────────────
    private static JsonObject BuildOutbound(string raw)
    {
        var scheme = raw.Contains("://") ? raw[..raw.IndexOf("://", StringComparison.Ordinal)].ToLowerInvariant() : "";
        J.Require(scheme.Length > 0, "Неизвестный формат ссылки сервера");
        if (scheme == "vmess") return BuildVmess(raw);
        if (scheme is "vless" or "trojan" or "ss" or "socks" or "socks5" or "hy2" or "hysteria2" or "tuic" or "anytls")
        {
            var uri = scheme == "ss" ? ParseShadowsocks(raw) : ParsedUri.Parse(raw);
            J.Require(uri.Host.Length > 0 && uri.Port is >= 1 and <= 65535, "В ссылке отсутствует адрес сервера или порт");
            return scheme switch
            {
                "vless" => BuildVless(uri),
                "trojan" => BuildTrojan(uri),
                "ss" => BuildShadowsocks(uri),
                "socks" or "socks5" => BuildSocks(uri),
                "tuic" => BuildTuic(uri),
                "anytls" => BuildAnyTls(uri),
                _ => BuildHysteria2(uri)
            };
        }
        throw new FormatException($"Протокол {scheme} пока нельзя преобразовать в sing-box");
    }

    private static JsonObject BaseOutbound(string type, ParsedUri uri) =>
        new JsonObject().Put("type", type).Put("tag", ProxyTag).Put("server", uri.Host).Put("server_port", uri.Port);

    private static string Dec(string v) => ParsedUri.Decode(v);
    private static string Q(Dictionary<string, string> q, string key) => q.TryGetValue(key, out var v) ? v : "";
    private static bool Truthy(Dictionary<string, string> q, string key) => Q(q, key) is "1" or "true";

    private static JsonObject BuildVless(ParsedUri uri)
    {
        var userId = Dec(uri.RawUserInfo);
        J.Require(userId.Length > 0, "В VLESS-ссылке отсутствует UUID");
        var q = uri.Query();
        var result = BaseOutbound("vless", uri).Put("uuid", userId);
        if (Q(q, "flow").Length > 0) result.Put("flow", Q(q, "flow"));
        AddTls(result, uri.Host, q, Q(q, "security").ToLowerInvariant() is "tls" or "reality");
        AddTransport(result, Q(q, "type").Length > 0 ? Q(q, "type") : Q(q, "network"), Q(q, "path"), Q(q, "host"),
            Q(q, "serviceName").Length > 0 ? Q(q, "serviceName") : Q(q, "service_name"));
        return result;
    }

    private static JsonObject BuildVmess(string raw)
    {
        var encoded = raw["vmess://".Length..];
        var hash = encoded.IndexOf('#'); if (hash >= 0) encoded = encoded[..hash];
        var qi = encoded.IndexOf('?'); if (qi >= 0) encoded = encoded[..qi];
        var decoded = DecodeBase64(encoded) ?? throw new FormatException("Некорректная Base64-ссылка VMess");
        var data = JsonNode.Parse(Encoding.UTF8.GetString(decoded)) as JsonObject ?? throw new FormatException("Некорректная Base64-ссылка VMess");
        var host = data.Str("add").Trim();
        var port = data.Int("port", -1);
        var uuid = data.Str("id").Trim();
        J.Require(host.Length > 0 && port is >= 1 and <= 65535 && uuid.Length > 0, "В VMess отсутствуют обязательные параметры");
        var result = new JsonObject().Put("type", "vmess").Put("tag", ProxyTag).Put("server", host).Put("server_port", port)
            .Put("uuid", uuid).Put("security", data.Str("scy").Length > 0 ? data.Str("scy") : "auto").Put("alter_id", data.Int("aid"));
        if (data.Str("tls").Equals("tls", StringComparison.OrdinalIgnoreCase))
        {
            var q = new Dictionary<string, string>
            {
                ["sni"] = data.Str("sni").Length > 0 ? data.Str("sni") : data.Str("host"),
                ["fp"] = data.Str("fp"), ["alpn"] = data.Str("alpn")
            };
            AddTls(result, host, q, true);
        }
        AddTransport(result, data.Str("net").Length > 0 ? data.Str("net") : "tcp", data.Str("path"), data.Str("host"), data.Str("path"));
        return result;
    }

    private static JsonObject BuildTrojan(ParsedUri uri)
    {
        var password = Dec(uri.RawUserInfo);
        J.Require(password.Length > 0, "В Trojan-ссылке отсутствует пароль");
        var q = uri.Query();
        var result = BaseOutbound("trojan", uri).Put("password", password);
        AddTls(result, uri.Host, q, true);
        AddTransport(result, Q(q, "type").Length > 0 ? Q(q, "type") : Q(q, "network"), Q(q, "path"), Q(q, "host"),
            Q(q, "serviceName").Length > 0 ? Q(q, "serviceName") : Q(q, "service_name"));
        return result;
    }

    private static ParsedUri ParseShadowsocks(string raw)
    {
        var body = raw["ss://".Length..];
        var hash = body.IndexOf('#');
        var withoutFragment = hash >= 0 ? body[..hash] : body;
        var qi = withoutFragment.IndexOf('?');
        var query = qi >= 0 ? withoutFragment[(qi + 1)..] : "";
        var authority = qi >= 0 ? withoutFragment[..qi] : withoutFragment;
        string userInfo, hostPort;
        if (!authority.Contains('@'))
        {
            var decoded = DecodeBase64(authority) ?? throw new FormatException("Некорректная Base64-ссылка Shadowsocks");
            var text = Encoding.UTF8.GetString(decoded);
            var at = text.LastIndexOf('@');
            J.Require(at > 0, "Некорректная Base64-ссылка Shadowsocks");
            userInfo = text[..at]; hostPort = text[(at + 1)..];
        }
        else
        {
            var at = authority.LastIndexOf('@');
            userInfo = authority[..at]; hostPort = authority[(at + 1)..];
            if (!Dec(userInfo).Contains(':'))
            {
                var decoded = DecodeBase64(userInfo) ?? throw new FormatException("Некорректные данные авторизации Shadowsocks");
                userInfo = Encoding.UTF8.GetString(decoded);
            }
        }
        var parsed = ParsedUri.Parse($"ss://x@{hostPort}{(query.Length > 0 ? "?" + query : "")}");
        // Данные авторизации передаём «как есть» (уже раскодированы), потому что пароль может содержать спецсимволы.
        return new ParsedUri { Scheme = "ss", RawUserInfo = Uri.EscapeDataString(userInfo), Host = parsed.Host, Port = parsed.Port, RawQuery = parsed.RawQuery };
    }

    private static JsonObject BuildShadowsocks(ParsedUri uri)
    {
        var userInfo = Dec(uri.RawUserInfo);
        string credentials;
        if (userInfo.Contains(':')) credentials = userInfo;
        else
        {
            var decoded = DecodeBase64(userInfo) ?? throw new FormatException("Некорректные данные авторизации Shadowsocks");
            credentials = Encoding.UTF8.GetString(decoded);
        }
        var colon = credentials.IndexOf(':');
        var method = colon >= 0 ? credentials[..colon] : credentials;
        var password = colon >= 0 ? credentials[(colon + 1)..] : "";
        J.Require(method.Length > 0 && password.Length > 0, "В Shadowsocks-ссылке отсутствуют метод шифрования или пароль");
        return BaseOutbound("shadowsocks", uri).Put("method", method).Put("password", password);
    }

    private static JsonObject BuildSocks(ParsedUri uri)
    {
        var result = BaseOutbound("socks", uri);
        var userInfo = Dec(uri.RawUserInfo);
        if (userInfo.Length > 0)
        {
            var colon = userInfo.IndexOf(':');
            result.Put("username", colon >= 0 ? userInfo[..colon] : userInfo);
            if (colon >= 0) result.Put("password", userInfo[(colon + 1)..]);
        }
        return result;
    }

    private static readonly Regex Duration = new(@"^(?:[0-9]+(?:\.[0-9]+)?(?:ns|us|µs|ms|s|m|h))+$", RegexOptions.Compiled);

    private static JsonObject BuildTuic(ParsedUri uri)
    {
        var credentials = Dec(uri.RawUserInfo);
        var colon = credentials.IndexOf(':');
        var uuid = colon >= 0 ? credentials[..colon] : credentials;
        var password = colon >= 0 ? credentials[(colon + 1)..] : "";
        J.Require(uuid.Length > 0 && password.Length > 0, "В TUIC-ссылке ожидаются UUID и пароль");
        var q = uri.Query();
        var congestion = Q(q, "congestion_control").Length > 0 ? Q(q, "congestion_control") : "cubic";
        J.Require(congestion is "cubic" or "new_reno" or "bbr", "Неизвестный congestion_control для TUIC");
        var relay = Q(q, "udp_relay_mode").Length > 0 ? Q(q, "udp_relay_mode") : "native";
        J.Require(relay is "native" or "quic", "Неизвестный udp_relay_mode для TUIC");
        var result = BaseOutbound("tuic", uri).Put("uuid", uuid).Put("password", password)
            .Put("congestion_control", congestion).Put("udp_relay_mode", relay)
            .Put("zero_rtt_handshake", Truthy(q, "zero_rtt_handshake") || Truthy(q, "zero_rtt"));
        if (Q(q, "heartbeat").Length > 0)
        {
            J.Require(Duration.IsMatch(Q(q, "heartbeat")), "Некорректный heartbeat для TUIC");
            result.Put("heartbeat", Q(q, "heartbeat"));
        }
        AddTls(result, uri.Host, q, true);
        return result;
    }

    private static JsonObject BuildAnyTls(ParsedUri uri)
    {
        var password = Dec(uri.RawUserInfo);
        J.Require(password.Length > 0, "В AnyTLS-ссылке отсутствует пароль");
        var q = uri.Query();
        var result = BaseOutbound("anytls", uri).Put("password", password);
        foreach (var key in new[] { "idle_session_check_interval", "idle_session_timeout" })
            if (Q(q, key).Length > 0)
            {
                J.Require(Duration.IsMatch(Q(q, key)), $"Некорректный {key} для AnyTLS");
                result.Put(key, Q(q, key));
            }
        if (Q(q, "min_idle_session").Length > 0)
        {
            J.Require(int.TryParse(Q(q, "min_idle_session"), out var count) && count is >= 0 and <= 1000, "Некорректный min_idle_session для AnyTLS");
            result.Put("min_idle_session", int.Parse(Q(q, "min_idle_session")));
        }
        AddTls(result, uri.Host, q, true);
        return result;
    }

    private static JsonObject BuildHysteria2(ParsedUri uri)
    {
        var q = uri.Query();
        var password = Dec(uri.RawUserInfo);
        J.Require(password.Length > 0, "В Hysteria2-ссылке отсутствует пароль");
        var result = BaseOutbound("hysteria2", uri).Put("password", password);
        var obfsType = Q(q, "obfs");
        var obfsPassword = Q(q, "obfs-password");
        if (obfsType.Length > 0)
        {
            J.Require(obfsPassword.Length > 0, "Для obfs указан тип, но отсутствует obfs-password");
            result.Put("obfs", new JsonObject().Put("type", obfsType).Put("password", obfsPassword));
        }
        AddTls(result, uri.Host, q, true);
        return result;
    }

    private static void AddTls(JsonObject target, string fallbackHost, Dictionary<string, string> q, bool enabled)
    {
        if (!enabled) return;
        J.Require(!Truthy(q, "allowInsecure") && !Truthy(q, "allow_insecure") && !Truthy(q, "insecure"),
            "Ссылка отключает проверку TLS-сертификата; Tornex отклоняет такое подключение");
        var serverName = Q(q, "sni").Length > 0 ? Q(q, "sni") : Q(q, "serverName").Length > 0 ? Q(q, "serverName") : fallbackHost;
        var tls = new JsonObject().Put("enabled", true).Put("server_name", serverName).Put("insecure", false);
        var alpn = Q(q, "alpn").Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        if (alpn.Count > 0) tls.Put("alpn", J.ArrOf(alpn));
        var fingerprint = Q(q, "fp").Length > 0 ? Q(q, "fp") : Q(q, "fingerprint");
        if (fingerprint.Length > 0) tls.Put("utls", new JsonObject().Put("enabled", true).Put("fingerprint", fingerprint));
        if (Q(q, "security").ToLowerInvariant() == "reality")
        {
            var publicKey = Q(q, "pbk").Length > 0 ? Q(q, "pbk") : Q(q, "publicKey");
            var shortId = Q(q, "sid").Length > 0 ? Q(q, "sid") : Q(q, "shortId");
            J.Require(DecodeBase64(publicKey)?.Length == 32, "Для Reality нужен корректный публичный ключ pbk (32 байта Base64URL)");
            J.Require(shortId.Length <= 16 && shortId.Length % 2 == 0 && shortId.All(Uri.IsHexDigit), "Некорректный Reality shortId: ожидается до 16 шестнадцатеричных символов");
            tls.Put("reality", new JsonObject().Put("enabled", true).Put("public_key", publicKey).Put("short_id", shortId.ToLowerInvariant()));
        }
        target.Put("tls", tls);
    }

    private static void AddTransport(JsonObject target, string? rawType, string? path, string? host, string? serviceName)
    {
        var type = (rawType ?? "").ToLowerInvariant();
        if (type.Length == 0 || type is "tcp" or "raw") return;
        var transport = type switch
        {
            "ws" => new JsonObject().Put("type", "ws"),
            "grpc" => new JsonObject().Put("type", "grpc"),
            "http" or "h2" => new JsonObject().Put("type", "http"),
            "httpupgrade" => new JsonObject().Put("type", "httpupgrade"),
            "quic" => new JsonObject().Put("type", "quic"),
            "xhttp" or "splithttp" => throw new FormatException(
                "Транспорт XHTTP (Xray/splithttp) не поддерживается стандартным ядром sing-box в этой сборке. " +
                "Он не будет автоматически заменён на HTTP Upgrade, поскольку это другой протокол. " +
                "Для этого узла требуется Xray или сборка sing-box с поддержкой XHTTP."),
            _ => throw new FormatException($"Транспорт {type} пока не поддержан конвертером")
        };
        if (!string.IsNullOrWhiteSpace(path)) transport.Put("path", path);
        switch (type)
        {
            case "grpc" when !string.IsNullOrWhiteSpace(serviceName): transport.Put("service_name", serviceName); break;
            case "http" or "h2" when !string.IsNullOrWhiteSpace(host):
                transport.Put("host", J.ArrOf(host!.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0))); break;
            case "httpupgrade" when !string.IsNullOrWhiteSpace(host): transport.Put("host", host); break;
            case "ws" when !string.IsNullOrWhiteSpace(host): transport.Put("headers", new JsonObject().Put("Host", host)); break;
        }
        target.Put("transport", transport);
    }

    private static byte[]? DecodeBase64(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var normalized = value.Replace('-', '+').Replace('_', '/');
        normalized = normalized.PadRight(normalized.Length + (4 - normalized.Length % 4) % 4, '=');
        try { return Convert.FromBase64String(normalized); } catch (FormatException) { return null; }
    }
}
