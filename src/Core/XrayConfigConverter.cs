using System.Net;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Core.Engine;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Conservative converter for common Xray client JSON profiles.
/// Unsupported routing, transport and global features are rejected instead of being silently dropped.
/// </summary>
public static class XrayConfigConverter
{
    public static bool IsXray(JsonObject source) => source["outbounds"] is JsonArray outbounds &&
        outbounds.OfType<JsonObject>().Any(x => x["protocol"] is JsonValue && x["type"] is null);

    public static NodeProfile Convert(JsonObject source)
    {
        if (!IsXray(source)) throw new FormatException("JSON не содержит outbound-структуру Xray.");
        RejectUnknownNonEmpty(source, ["log", "inbounds", "outbounds", "routing", "remarks", "name", "version", "dns", "policy", "stats", "api", "metrics", "fakedns", "reverse", "observatory", "burstObservatory"], "Xray config");
        RequireObjectOrNull(source, "log", "Xray log");
        RequireStringOrNull(source, "remarks", "Xray remarks");
        RequireStringOrNull(source, "name", "Xray name");
        RequireArrayOrNull(source, "inbounds", "Xray inbounds");
        var logLevel = ConvertLogLevel(source["log"] as JsonObject);
        var localInboundsReplaced = ValidateAndIgnoreLoopbackInbounds(source["inbounds"] as JsonArray);
        foreach (var key in new[] { "policy", "stats", "api", "metrics", "fakedns", "reverse", "observatory", "burstObservatory" })
            if (IsNonEmpty(source[key])) throw new NotSupportedException($"Xray JSON содержит глобальный раздел '{key}', который пока нельзя безопасно перенести в клиентский профиль.");
        RequireObjectOrNull(source, "dns", "Xray DNS");

        var xrayOutbounds = source["outbounds"] as JsonArray ?? throw new FormatException("В Xray JSON отсутствует массив outbounds.");
        if (xrayOutbounds.Count is < 1 or > 64) throw new FormatException("Xray JSON должен содержать от 1 до 64 outbound-элементов.");
        var converted = new JsonArray();
        var tags = new HashSet<string>(StringComparer.Ordinal);
        var host = ""; var port = 0; var protocol = "Xray"; string? proxyTag = null;
        for (var index = 0; index < xrayOutbounds.Count; index++)
        {
            var item = xrayOutbounds[index] as JsonObject ?? throw new FormatException($"Xray outbounds[{index}] должен быть объектом.");
            var outbound = ConvertOutbound(item, index, out var itemHost, out var itemPort, out var itemProtocol);
            if (outbound is null) continue;
            var tag = (string?)outbound["tag"] ?? "";
            if (tag.Length == 0 || !tags.Add(tag)) throw new FormatException("Xray содержит пустые или повторяющиеся outbound-теги.");
            converted.Add(outbound);
            if (proxyTag is null && (string?)outbound["type"] is not "direct" and not "block")
            {
                proxyTag = tag; host = itemHost; port = itemPort; protocol = itemProtocol;
            }
        }
        if (proxyTag is null) throw new FormatException("В Xray JSON отсутствует поддерживаемый VPN-outbound.");
        if (!tags.Contains("direct")) converted.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
        if (!tags.Contains("block")) converted.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });
        var blockTags = converted.OfType<JsonObject>()
            .Where(x => string.Equals((string?)x["type"], "block", StringComparison.Ordinal))
            .Select(x => (string?)x["tag"]).OfType<string>()
            .Where(x => !string.IsNullOrWhiteSpace(x)).ToHashSet(StringComparer.Ordinal);
        var orderedOutbounds = new JsonArray();
        var defaultOutbound = converted.OfType<JsonObject>().First(x => string.Equals((string?)x["tag"], proxyTag, StringComparison.Ordinal));
        orderedOutbounds.Add(defaultOutbound.DeepClone());
        foreach (var outbound in converted.OfType<JsonObject>().Where(x => !string.Equals((string?)x["tag"], proxyTag, StringComparison.Ordinal)))
            orderedOutbounds.Add(outbound.DeepClone());
        converted = orderedOutbounds;

        if (tags.Contains(VpnLatencyConfig.GroupTag))
            throw new FormatException($"Xray outbound tag '{VpnLatencyConfig.GroupTag}' конфликтует со встроенной группой проверки задержки.");

        var route = new JsonObject { ["auto_detect_interface"] = true, ["final"] = proxyTag };
        RequireObjectOrNull(source, "routing", "Xray routing");
        var routing = source["routing"] as JsonObject;
        if (routing is not null)
        {
            RejectUnknownNonEmpty(routing, ["domainStrategy", "rules", "balancers"], "Xray routing");
            RequireArrayOrNull(routing, "rules", "Xray routing.rules");
            RequireArrayOrNull(routing, "balancers", "Xray routing.balancers");
            RequireStringOrNull(routing, "domainStrategy", "Xray routing.domainStrategy");
            var strategy = (string?)routing["domainStrategy"];
            if (!string.IsNullOrWhiteSpace(strategy) && !strategy.Equals("AsIs", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException($"Xray routing.domainStrategy='{strategy}' пока не поддерживается.");
            if (routing["balancers"] is JsonArray balancers && balancers.Count > 0)
                throw new NotSupportedException("Xray balancers не поддерживаются; импортируйте отдельные узлы вместо балансировщика.");
            var routeTags = new HashSet<string>(tags, StringComparer.Ordinal) { "direct", "block" };
            route["rules"] = ConvertRoutingRules(routing["rules"] as JsonArray, routeTags, blockTags);
        }

        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = logLevel, ["timestamp"] = true },
            ["dns"] = ConvertDns(source["dns"] as JsonObject, proxyTag),
            ["inbounds"] = new JsonArray(new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["address"] = new JsonArray("172.19.0.1/30", "fdfe:dcba:9876::1/126"), ["mtu"] = 1400, ["auto_route"] = true, ["dns_mode"] = "hijack" }),
            ["outbounds"] = converted,
            ["route"] = route
        };
        var displayName = (string?)source["remarks"] ?? (string?)source["name"] ?? $"{protocol} · {host}:{port}";
        if (localInboundsReplaced) displayName += " · локальные inbound Xray не импортированы; настройте прокси Tornex отдельно";
        return new NodeProfile { Name = displayName, Protocol = protocol, Host = host, Port = port, RawConfig = config.ToJsonString() };
    }

    private static bool ValidateAndIgnoreLoopbackInbounds(JsonArray? inbounds)
    {
        if (inbounds is null || inbounds.Count == 0) return false;
        if (inbounds.Count > 16) throw new FormatException("Xray JSON: разрешено не более 16 локальных inbound-элементов.");
        var ports = new HashSet<int>();
        foreach (var item in inbounds)
        {
            var inbound = item as JsonObject ?? throw new FormatException("Каждый Xray inbound должен быть JSON-объектом.");
            RequireStringOrNull(inbound, "protocol", "Xray inbound.protocol");
            RequireStringOrNull(inbound, "listen", "Xray inbound.listen");
            RequireStringOrNull(inbound, "tag", "Xray inbound.tag");
            RejectUnknownNonEmpty(inbound, ["protocol", "listen", "port", "tag", "settings", "streamSettings", "sniffing", "allocate", "domainOverride"], "Xray inbound");
            var protocol = ((string?)inbound["protocol"] ?? "").Trim().ToLowerInvariant();
            if (protocol is not "socks" and not "http")
                throw new NotSupportedException($"Xray inbound '{protocol}' не поддерживается. Для Windows разрешены только локальные SOCKS/HTTP входящие.");
            var listen = ((string?)inbound["listen"] ?? "127.0.0.1").Trim().Trim('[', ']');
            if (listen is not "127.0.0.1" and not "::1" and not "localhost")
                throw new NotSupportedException($"Xray inbound '{protocol}' слушает не loopback-адрес '{listen}'. Удалённые/сетевые входящие отклонены для предотвращения непреднамеренного открытия порта в LAN.");
            var port = ReadPort(inbound["port"]);
            if (!ports.Add(port)) throw new FormatException($"Xray inbounds используют повторяющийся локальный порт {port}.");
            RequireObjectOrNull(inbound, "settings", $"Xray inbound '{protocol}'.settings");
            if (IsNonEmpty(inbound["streamSettings"]))
                throw new NotSupportedException($"Xray inbound '{protocol}' использует streamSettings/TLS, которые клиентский Windows TUN не переносит.");
            if (IsNonEmpty(inbound["sniffing"]) || IsNonEmpty(inbound["allocate"]) || IsNonEmpty(inbound["domainOverride"]))
                throw new NotSupportedException($"Xray inbound '{protocol}' содержит sniffing/allocate/domainOverride. Эти параметры нельзя молча отбросить.");
            var settings = inbound["settings"] as JsonObject;
            if (settings is null) continue;
            if (protocol == "socks")
            {
                RejectUnknownNonEmpty(settings, ["auth", "accounts", "udp", "ip", "userLevel"], "Xray SOCKS inbound.settings");
                var auth = ((string?)settings["auth"] ?? "noauth").Trim().ToLowerInvariant();
                if (auth is not "noauth" and not "password") throw new NotSupportedException("Xray SOCKS inbound поддерживает auth только noauth/password.");
                if (settings["accounts"] is JsonArray accounts)
                {
                    if (accounts.Count > 32) throw new FormatException("Слишком много учётных записей в Xray SOCKS inbound.");
                    foreach (var account in accounts.OfType<JsonObject>())
                    {
                        RejectUnknownNonEmpty(account, ["user", "pass"], "Xray SOCKS inbound account");
                        RequireStringOrNull(account, "user", "Xray SOCKS inbound account.user");
                        RequireStringOrNull(account, "pass", "Xray SOCKS inbound account.pass");
                        if (string.IsNullOrWhiteSpace((string?)account["user"]) || string.IsNullOrWhiteSpace((string?)account["pass"]))
                            throw new FormatException("Xray SOCKS inbound account должен содержать user и pass.");
                    }
                }
                RequireBooleanOrNull(settings, "udp", "Xray SOCKS inbound.settings.udp");
                if (settings["udp"] is JsonValue udp && udp.TryGetValue<bool>(out var enabled) && enabled)
                    throw new NotSupportedException("Xray SOCKS inbound с UDP association не переносится как входящий proxy. Используйте встроенный TUN или локальный SOCKS Tornex.");
            }
            else
            {
                RejectUnknownNonEmpty(settings, ["accounts", "allowTransparent", "userLevel"], "Xray HTTP inbound.settings");
                if (settings["allowTransparent"] is JsonValue transparent && transparent.TryGetValue<bool>(out var allow) && allow)
                    throw new NotSupportedException("Прозрачный Xray HTTP inbound не поддерживается в Windows-клиенте.");
                if (settings["accounts"] is JsonArray accounts)
                {
                    if (accounts.Count > 32) throw new FormatException("Слишком много учётных записей в Xray HTTP inbound.");
                    foreach (var account in accounts.OfType<JsonObject>())
                    {
                        RejectUnknownNonEmpty(account, ["user", "pass"], "Xray HTTP inbound account");
                        RequireStringOrNull(account, "user", "Xray HTTP inbound account.user");
                        RequireStringOrNull(account, "pass", "Xray HTTP inbound account.pass");
                        if (string.IsNullOrWhiteSpace((string?)account["user"]) || string.IsNullOrWhiteSpace((string?)account["pass"]))
                            throw new FormatException("Xray HTTP inbound account должен содержать user и pass.");
                    }
                }
            }
        }
        // Xray inbounds are client-side listeners, not server connectivity. Tornex uses its
        // own TUN and optional local listeners; validated Xray listeners are not imported.
        return true;
    }

    private static JsonObject ConvertDns(JsonObject? source, string proxyTag)
    {
        if (source is null)
            return DefaultDns(proxyTag);

        RejectUnknownNonEmpty(source, ["servers", "hosts", "queryStrategy", "disableCache", "useSystemHosts"], "Xray DNS");
        RequireArrayOrNull(source, "servers", "Xray DNS.servers");
        RequireObjectOrNull(source, "hosts", "Xray DNS.hosts");
        RequireStringOrNull(source, "queryStrategy", "Xray DNS.queryStrategy");
        RequireBooleanOrNull(source, "disableCache", "Xray DNS.disableCache");
        RequireBooleanOrNull(source, "useSystemHosts", "Xray DNS.useSystemHosts");

        var strategy = ((string?)source["queryStrategy"] ?? "UseIP").Trim();
        var dns = new JsonObject { ["servers"] = new JsonArray() };
        if (strategy.Equals("UseIPv4", StringComparison.OrdinalIgnoreCase)) dns["strategy"] = "ipv4_only";
        else if (strategy.Equals("UseIPv6", StringComparison.OrdinalIgnoreCase)) dns["strategy"] = "ipv6_only";
        else if (strategy.Equals("UseSystem", StringComparison.OrdinalIgnoreCase))
            throw new NotSupportedException("Xray DNS.queryStrategy=UseSystem зависит от наличия IPv4/IPv6 default gateway. sing-box не повторяет эту динамическую семантику; выберите UseIP, UseIPv4 или UseIPv6.");
        else if (!strategy.Equals("UseIP", StringComparison.OrdinalIgnoreCase))
            throw new NotSupportedException($"Xray DNS.queryStrategy '{strategy}' не поддерживается.");
        if ((bool?)source["disableCache"] == true) dns["disable_cache"] = true;

        var servers = (JsonArray)dns["servers"]!;
        var serverTags = new HashSet<string>(StringComparer.Ordinal);
        var dnsRules = new JsonArray();
        var fallbackResolverCount = 0;
        string? fallbackResolverTag = null;
        var hasDomainSpecificResolver = false;
        if (source["servers"] is JsonArray xrayServers)
        {
            if (xrayServers.Count > 16) throw new FormatException("Xray DNS поддерживает не более 16 upstream-серверов в одном профиле.");
            for (var index = 0; index < xrayServers.Count; index++)
            {
                var item = xrayServers[index];
                string address; int? explicitPort = null; JsonArray? domains = null; bool skipFallback = false;
                string? requestedTag = null; string? requestedStrategy = null;
                if (item is JsonValue value && value.TryGetValue<string>(out var text)) address = text;
                else if (item is JsonObject entry)
                {
                    RejectUnknownNonEmpty(entry, ["address", "port", "domains", "skipFallback", "tag", "expectedIPs", "expectIPs", "unexpectedIPs", "clientIP", "queryStrategy", "timeoutMs", "disableCache", "serveStale", "finalQuery", "id"], $"Xray DNS.servers[{index}]");
                    RequireStringOrNull(entry, "address", $"Xray DNS.servers[{index}].address");
                    RequireStringOrNull(entry, "tag", $"Xray DNS.servers[{index}].tag");
                    RequireBooleanOrNull(entry, "skipFallback", $"Xray DNS.servers[{index}].skipFallback");
                    RequireArrayOrNull(entry, "domains", $"Xray DNS.servers[{index}].domains");
                    RequireStringOrNull(entry, "queryStrategy", $"Xray DNS.servers[{index}].queryStrategy");
                    if (IsNonEmpty(entry["expectedIPs"]) || IsNonEmpty(entry["expectIPs"]) || IsNonEmpty(entry["unexpectedIPs"]) ||
                        IsNonEmpty(entry["clientIP"]) || IsNonEmpty(entry["timeoutMs"]) ||
                        IsNonEmpty(entry["disableCache"]) || IsNonEmpty(entry["serveStale"]) || IsNonEmpty(entry["finalQuery"]) || IsNonEmpty(entry["id"]))
                        throw new NotSupportedException($"Xray DNS.servers[{index}] содержит IP-фильтры, клиентские подсети, timeout или fallback-параметры, для которых нет эквивалентного поведения в импортируемом sing-box DNS.");
                    address = (string?)entry["address"] ?? "";
                    if (entry["port"] is not null) explicitPort = ReadPort(entry["port"]);
                    domains = entry["domains"] as JsonArray;
                    skipFallback = (bool?)entry["skipFallback"] == true;
                    requestedTag = (string?)entry["tag"];
                    requestedStrategy = (string?)entry["queryStrategy"];
                }
                else throw new FormatException($"Xray DNS.servers[{index}] должен быть строкой или объектом.");

                var tag = string.IsNullOrWhiteSpace(requestedTag) ? $"xray-dns-{index}" : requestedTag!.Trim();
                if (tag.Length > 64 || !tag.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
                    throw new FormatException($"Некорректный tag Xray DNS: '{tag}'.");
                if (!serverTags.Add(tag)) throw new FormatException($"Повторяющийся tag Xray DNS '{tag}'.");
                var converted = ConvertDnsServerAddress(address, explicitPort, tag, proxyTag);
                servers.Add(converted);
                var hasDomains = domains is { Count: > 0 };
                if (skipFallback && !hasDomains)
                    throw new NotSupportedException($"Xray DNS.servers[{index}].skipFallback=true требует domains.");
                if (hasDomains)
                {
                    hasDomainSpecificResolver = true;
                    if (!skipFallback && xrayServers.Count > 1)
                        throw new NotSupportedException($"Xray DNS.servers[{index}] с domains должен иметь skipFallback=true, если в списке несколько серверов. Иначе Xray fallback-порядок нельзя точно воспроизвести.");
                }
                // sing-box has one final DNS server. Xray's ordered fallback chain for
                // multiple unscoped servers cannot be represented by that single final.
                if (!hasDomains || !skipFallback)
                {
                    fallbackResolverCount++;
                    fallbackResolverTag = tag;
                    if (fallbackResolverCount > 1)
                        throw new NotSupportedException("В Xray DNS задано несколько upstream-серверов без domains/skipFallback. Их порядок fallback нельзя точно перенести в sing-box с одним final DNS-сервером.");
                }
                if (requestedStrategy is not null)
                {
                    var serverStrategy = ConvertXrayDnsStrategy(requestedStrategy, $"Xray DNS.servers[{index}].queryStrategy");
                    if (serverStrategy is not null && !hasDomains)
                        throw new NotSupportedException($"Xray DNS.servers[{index}].queryStrategy можно перенести только вместе с domains.");
                    if (serverStrategy == "ipv4_only" && strategy.Equals("UseIPv6", StringComparison.OrdinalIgnoreCase) ||
                        serverStrategy == "ipv6_only" && strategy.Equals("UseIPv4", StringComparison.OrdinalIgnoreCase))
                        throw new NotSupportedException($"Xray DNS.servers[{index}].queryStrategy противоречит глобальному DNS.queryStrategy.");
                }
                if (hasDomains)
                {
                    var serverStrategy = requestedStrategy is null ? null : ConvertXrayDnsStrategy(requestedStrategy, $"Xray DNS.servers[{index}].queryStrategy");
                    foreach (var matcher in BuildDnsDomainMatcher(domains!, $"Xray DNS.servers[{index}].domains"))
                    {
                        matcher["action"] = "route";
                        matcher["server"] = tag;
                        if (serverStrategy is not null) matcher["strategy"] = serverStrategy;
                        dnsRules.Add(matcher);
                    }
                }
            }
        }

        if (hasDomainSpecificResolver && fallbackResolverCount == 0)
            throw new NotSupportedException("В Xray DNS заданы только серверы с domains и skipFallback=true, но нет final/fallback DNS-сервера для остальных доменов.");

        var predefinedHosts = new JsonObject();
        if (source["hosts"] is JsonObject hosts)
        {
            if (hosts.Count > 1024) throw new FormatException("Xray DNS.hosts содержит более 1024 записей.");
            foreach (var (domain, value) in hosts)
            {
                var host = ValidateHost(domain, "Xray DNS.hosts");
                if (value is JsonValue single && single.TryGetValue<string>(out var ipText))
                {
                    if (!IPAddress.TryParse(ipText, out _)) throw new FormatException($"Xray DNS.hosts['{domain}'] должен содержать IP-адрес.");
                    predefinedHosts[host] = ipText;
                }
                else if (value is JsonArray ipArray)
                {
                    var mapped = new JsonArray();
                    foreach (var address in ReadStringArray(ipArray, $"Xray DNS.hosts['{domain}']"))
                    {
                        if (!IPAddress.TryParse(address, out _)) throw new FormatException($"Xray DNS.hosts['{domain}'] должен содержать IP-адреса.");
                        mapped.Add(address);
                    }
                    if (mapped.Count == 0) throw new FormatException($"Xray DNS.hosts['{domain}'] не содержит IP-адресов.");
                    predefinedHosts[host] = mapped;
                }
                else throw new FormatException($"Xray DNS.hosts['{domain}'] должен быть IP-адресом или массивом IP-адресов.");
            }
        }
        var useSystemHosts = (bool?)source["useSystemHosts"] == true;
        if (predefinedHosts.Count > 0 || useSystemHosts)
        {
            var hostsTag = "xray-hosts";
            if (!serverTags.Add(hostsTag)) hostsTag = "xray-hosts-local";
            var hostsServer = new JsonObject { ["type"] = "hosts", ["tag"] = hostsTag };
            if (predefinedHosts.Count > 0) hostsServer["predefined"] = predefinedHosts;
            servers.Add(hostsServer);
            dnsRules.Insert(0, new JsonObject { ["preferred_by"] = "hosts", ["action"] = "route", ["server"] = hostsTag });
        }

        if (servers.Count == 0) return DefaultDns(proxyTag);
        // If a profile defines only hosts records, keep a real system DNS fallback for
        // names not present in the hosts table instead of making that table final.
        var hasNetworkUpstream = servers.OfType<JsonObject>().Any(x => (string?)x["type"] is not "hosts" and not "fakeip");
        if (!hasNetworkUpstream)
        {
            var localTag = "xray-local-fallback";
            while (!serverTags.Add(localTag)) localTag += "-1";
            servers.Add(new JsonObject { ["type"] = "local", ["tag"] = localTag });
        }
        if (dnsRules.Count > 0) dns["rules"] = dnsRules;
        var finalServer = fallbackResolverTag is null
            ? null
            : servers.OfType<JsonObject>().FirstOrDefault(x => string.Equals((string?)x["tag"], fallbackResolverTag, StringComparison.Ordinal));
        finalServer ??= servers.OfType<JsonObject>().FirstOrDefault(x => (string?)x["type"] == "local");
        finalServer ??= servers.OfType<JsonObject>().FirstOrDefault(x => (string?)x["type"] is not "hosts" and not "fakeip");
        finalServer ??= servers.OfType<JsonObject>().First();
        dns["final"] = (string?)finalServer["tag"];
        return dns;
    }

    private static JsonObject DefaultDns(string proxyTag) => new()
    {
        ["servers"] = new JsonArray
        {
            new JsonObject { ["type"] = "https", ["tag"] = "remote", ["server"] = "1.1.1.1", ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }, ["detour"] = proxyTag },
            new JsonObject { ["type"] = "local", ["tag"] = "local" }
        },
        ["final"] = "remote", ["strategy"] = "prefer_ipv4"
    };

    private static string? ConvertXrayDnsStrategy(string strategy, string label)
    {
        return strategy.Trim().ToLowerInvariant() switch
        {
            "useip" => null,
            "useipv4" => "ipv4_only",
            "useipv6" => "ipv6_only",
            "usesystem" => throw new NotSupportedException($"{label}=UseSystem зависит от системных default gateway и не имеет точного эквивалента в sing-box."),
            _ => throw new NotSupportedException($"{label}='{strategy}' не поддерживается.")
        };
    }

    private static JsonObject ConvertDnsServerAddress(string address, int? explicitPort, string tag, string proxyTag)
    {
        if (string.IsNullOrWhiteSpace(address)) throw new FormatException($"Xray DNS '{tag}' не содержит address.");
        address = address.Trim();
        if (address.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            if (explicitPort is not null) throw new FormatException($"Xray DNS '{tag}': port нельзя задавать для localhost.");
            return new JsonObject { ["type"] = "local", ["tag"] = tag };
        }

        string type; string server; int port; string path = "/dns-query";
        if (address.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.Query))
                throw new FormatException($"Некорректный URL DNS-сервера Xray '{address}'.");
            type = uri.Scheme.ToLowerInvariant() switch
            {
                "udp" => "udp", "tcp" => "tcp", "tls" => "tls", "quic" => "quic", "https" => "https", "h3" => "h3",
                _ => throw new NotSupportedException($"Схема DNS '{uri.Scheme}' не поддерживается в sing-box DNS.")
            };
            server = ValidateHost(uri.Host, $"Xray DNS '{tag}'");
            port = !uri.IsDefaultPort && uri.Port > 0 ? uri.Port : type switch { "tls" or "quic" => 853, "https" or "h3" => 443, _ => 53 };
            if (type is "https" or "h3") path = string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/" ? "/dns-query" : uri.AbsolutePath;
            else if (uri.AbsolutePath is not "" and not "/") throw new FormatException($"Xray DNS '{tag}': путь URL допустим только для DoH/DoH3.");
            if (explicitPort is not null) throw new FormatException($"Xray DNS '{tag}': port внутри URL уже задан; удалите отдельное поле port.");
        }
        else
        {
            type = "udp";
            int? addressPort = null;
            if (!IPAddress.TryParse(address, out _) && (address.StartsWith("[", StringComparison.Ordinal) || address.Count(c => c == ':') == 1))
            {
                if (!Uri.TryCreate("udp://" + address, UriKind.Absolute, out var hostPortUri) ||
                    !string.IsNullOrEmpty(hostPortUri.UserInfo) || hostPortUri.AbsolutePath != "/" ||
                    !string.IsNullOrEmpty(hostPortUri.Query) || !string.IsNullOrEmpty(hostPortUri.Fragment))
                    throw new FormatException($"Некорректный адрес DNS-сервера Xray '{address}'.");
                server = ValidateHost(hostPortUri.Host, $"Xray DNS '{tag}'");
                if (!hostPortUri.IsDefaultPort && hostPortUri.Port > 0) addressPort = hostPortUri.Port;
            }
            else server = ValidateHost(address, $"Xray DNS '{tag}'");
            if (explicitPort is not null && addressPort is not null)
                throw new FormatException($"Xray DNS '{tag}': порт указан и в address, и в поле port.");
            port = explicitPort ?? addressPort ?? 53;
        }
        if (port is < 1 or > 65535) throw new FormatException($"Xray DNS '{tag}': порт вне диапазона 1–65535.");
        var result = new JsonObject { ["type"] = type, ["tag"] = tag, ["server"] = server, ["server_port"] = port, ["detour"] = proxyTag };
        if (type is "tls" or "quic" or "https" or "h3")
        {
            var tls = new JsonObject { ["enabled"] = true, ["server_name"] = server };
            result["tls"] = tls;
        }
        if (type is "https" or "h3") result["path"] = path;
        return result;
    }

    private static IEnumerable<JsonObject> BuildDnsDomainMatcher(JsonArray domains, string label)
    {
        var full = new List<string>(); var suffix = new List<string>(); var keyword = new List<string>(); var regex = new List<string>();
        foreach (var value in ReadStringArray(domains, label))
        {
            var item = value.Trim();
            if (item.Length == 0) throw new FormatException($"{label} содержит пустое значение.");
            if (item.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase) || item.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException($"{label}: geo-ссылки Xray требуют geo-базу и не могут быть перенесены автоматически.");
            if (item.StartsWith("full:", StringComparison.OrdinalIgnoreCase)) full.Add(ValidateHost(item[5..], label));
            else if (item.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) suffix.Add(ValidateHost(item[7..], label));
            else if (item.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase)) keyword.Add(item[8..]);
            else if (item.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase)) regex.Add(item[7..]);
            else suffix.Add(ValidateHost(item, label));
        }
        if (full.Count > 0) yield return new JsonObject { ["domain"] = ToArray(full) };
        if (suffix.Count > 0) yield return new JsonObject { ["domain_suffix"] = ToArray(suffix) };
        if (keyword.Count > 0) yield return new JsonObject { ["domain_keyword"] = ToArray(keyword) };
        if (regex.Count > 0) yield return new JsonObject { ["domain_regex"] = ToArray(regex) };
        if (full.Count + suffix.Count + keyword.Count + regex.Count == 0) throw new FormatException($"{label} не содержит корректных доменов.");
    }

    private static string ConvertLogLevel(JsonObject? log)
    {
        if (log is null) return "warn";
        RejectUnknownNonEmpty(log, ["loglevel", "access", "error", "dnsLog", "maskAddress"], "Xray log");
        RequireStringOrNull(log, "loglevel", "Xray log.loglevel");
        RequireStringOrNull(log, "access", "Xray log.access");
        RequireStringOrNull(log, "error", "Xray log.error");
        RequireBooleanOrNull(log, "dnsLog", "Xray log.dnsLog");
        RequireStringOrNull(log, "maskAddress", "Xray log.maskAddress");
        if (!string.IsNullOrWhiteSpace((string?)log["access"]) || !string.IsNullOrWhiteSpace((string?)log["error"]) ||
            (bool?)log["dnsLog"] == true || !string.IsNullOrWhiteSpace((string?)log["maskAddress"]))
            throw new NotSupportedException("Пути файлов журналов Xray, dnsLog и maskAddress нельзя безопасно перенести в профиль sing-box.");
        var level = ((string?)log["loglevel"] ?? "warning").Trim().ToLowerInvariant();
        return level switch
        {
            "debug" => "debug",
            "info" => "info",
            "warning" or "warn" => "warn",
            "error" => "error",
            _ => throw new NotSupportedException($"Xray loglevel '{level}' не поддерживается.")
        };
    }

    private static void EnsureDefaultLevelOnly(JsonObject source, string label)
    {
        if (source["level"] is null) return;
        if (source["level"] is not JsonValue value || !value.TryGetValue<int>(out var level))
            throw new FormatException($"{label}.level должен быть целым числом.");
        if (level != 0)
            throw new NotSupportedException($"{label}.level={level} использует Xray policy level, который не имеет прямого эквивалента в профиле sing-box.");
    }

    private static JsonObject? ConvertOutbound(JsonObject source, int index, out string host, out int port, out string protocolLabel)
    {
        host = ""; port = 0;
        RequireStringOrNull(source, "protocol", $"Xray outbounds[{index}].protocol");
        RequireStringOrNull(source, "tag", $"Xray outbounds[{index}].tag");
        var protocol = ((string?)source["protocol"] ?? "").Trim().ToLowerInvariant();
        protocolLabel = protocol.ToUpperInvariant();
        var tag = ((string?)source["tag"] ?? "").Trim();
        if (tag.Length == 0) tag = $"xray-{index}";
        if ((tag == "direct" && protocol != "freedom") || (tag == "block" && protocol != "blackhole"))
            throw new NotSupportedException($"Xray outbound tag '{tag}' зарезервирован в sing-box и конфликтует с типом '{protocol}'. Переименуйте tag в исходном Xray JSON.");
        RejectUnknownNonEmpty(source, ["protocol", "settings", "tag", "streamSettings", "proxySettings", "mux", "sockopt", "sendThrough", "domainStrategy", "mark", "bindToDevice"], $"Xray outbound '{tag}'");
        foreach (var key in new[] { "mux", "sockopt", "proxySettings", "sendThrough", "domainStrategy", "mark", "bindToDevice" })
            if (IsNonEmpty(source[key])) throw new NotSupportedException($"Xray outbound '{tag}' использует '{key}', который пока не переносится.");

        if (protocol is "freedom" or "blackhole")
        {
            if (IsNonEmpty(source["settings"]) || IsNonEmpty(source["streamSettings"]))
                throw new NotSupportedException($"Xray outbound '{tag}' содержит дополнительные параметры для {protocol}, которые не переносятся.");
            return new JsonObject { ["type"] = protocol == "freedom" ? "direct" : "block", ["tag"] = tag };
        }
        if (protocol is not "vless" and not "vmess" and not "trojan" and not "shadowsocks" and not "socks")
            throw new NotSupportedException($"Xray outbound '{tag}' использует неподдерживаемый протокол '{protocol}'.");

        var settings = source["settings"] as JsonObject ?? throw new FormatException($"В Xray outbound '{tag}' отсутствует settings-объект.");
        RequireObjectOrNull(source, "streamSettings", $"Xray outbound '{tag}'.streamSettings");
        var outbound = new JsonObject { ["type"] = protocol, ["tag"] = tag };
        if (protocol is "vless" or "vmess")
        {
            RejectUnknownNonEmpty(settings, ["vnext"], $"Xray outbound '{tag}'.settings");
            var servers = settings["vnext"] as JsonArray ?? throw new FormatException($"В Xray '{protocol}' outbound '{tag}' отсутствует vnext.");
            if (servers.Count != 1) throw new NotSupportedException($"Xray outbound '{tag}': поддерживается один vnext endpoint.");
            var endpoint = servers[0] as JsonObject ?? throw new FormatException("Xray vnext endpoint должен быть объектом.");
            RejectUnknownNonEmpty(endpoint, ["address", "port", "users"], $"Xray outbound '{tag}'.vnext[0]");
            RequireStringOrNull(endpoint, "address", $"Xray outbound '{tag}'.vnext[0].address");
            host = ValidateHost((string?)endpoint["address"] ?? "", tag);
            port = ReadPort(endpoint["port"]);
            var users = endpoint["users"] as JsonArray ?? throw new FormatException($"В Xray outbound '{tag}' отсутствует users.");
            if (users.Count != 1) throw new NotSupportedException($"Xray outbound '{tag}': поддерживается один user на endpoint.");
            var user = users[0] as JsonObject ?? throw new FormatException("Xray user должен быть объектом.");
            var userFields = protocol == "vless"
                ? new[] { "id", "encryption", "flow", "level", "email" }
                : new[] { "id", "alterId", "security", "level", "email" };
            RejectUnknownNonEmpty(user, userFields, "Xray user");
            RequireStringOrNull(user, "id", "Xray user.id");
            if (protocol == "vless")
            {
                RequireStringOrNull(user, "encryption", "Xray user.encryption");
                RequireStringOrNull(user, "flow", "Xray user.flow");
            }
            else RequireStringOrNull(user, "security", "Xray user.security");
            RequireStringOrNull(user, "email", "Xray user.email");
            EnsureDefaultLevelOnly(user, "Xray user");
            var uuid = (string?)user["id"] ?? "";
            if (string.IsNullOrWhiteSpace(uuid)) throw new FormatException($"В Xray outbound '{tag}' отсутствует UUID.");
            outbound["server"] = host; outbound["server_port"] = port; outbound["uuid"] = uuid;
            if (protocol == "vless")
            {
                var encryption = (string?)user["encryption"] ?? "none";
                if (encryption != "none") throw new NotSupportedException($"Xray VLESS encryption '{encryption}' не поддерживается.");
                outbound["encryption"] = encryption;
                var flow = (string?)user["flow"];
                if (!string.IsNullOrWhiteSpace(flow))
                {
                    if (flow != "xtls-rprx-vision") throw new NotSupportedException($"Xray VLESS flow '{flow}' не поддерживается.");
                    outbound["flow"] = flow;
                }
            }
            else
            {
                var alterId = ReadInt(user["alterId"], 0);
                if (alterId < 0) throw new FormatException("Xray VMess alterId не может быть отрицательным.");
                var security = (string?)user["security"] ?? "auto";
                if (security is not "auto" and not "none" and not "zero" and not "aes-128-gcm" and not "chacha20-poly1305")
                    throw new NotSupportedException($"Xray VMess security '{security}' не поддерживается.");
                outbound["alter_id"] = alterId; outbound["security"] = security;
            }
        }
        else
        {
            RejectUnknownNonEmpty(settings, ["servers"], $"Xray outbound '{tag}'.settings");
            var servers = settings["servers"] as JsonArray ?? throw new FormatException($"В Xray '{protocol}' outbound '{tag}' отсутствует servers.");
            if (servers.Count != 1) throw new NotSupportedException($"Xray outbound '{tag}': поддерживается один server.");
            var endpoint = servers[0] as JsonObject ?? throw new FormatException("Xray server должен быть объектом.");
            var allowed = protocol switch
            {
                "trojan" => new[] { "address", "port", "password", "level", "email" },
                "shadowsocks" => new[] { "address", "port", "method", "password", "level", "email" },
                _ => new[] { "address", "port", "users", "level", "email" }
            };
            RejectUnknownNonEmpty(endpoint, allowed, $"Xray outbound '{tag}'.servers[0]");
            RequireStringOrNull(endpoint, "address", $"Xray outbound '{tag}'.server.address");
            RequireStringOrNull(endpoint, "email", $"Xray outbound '{tag}'.server.email");
            EnsureDefaultLevelOnly(endpoint, $"Xray outbound '{tag}'.server");
            if (!string.IsNullOrWhiteSpace((string?)endpoint["email"]))
                throw new NotSupportedException($"Xray outbound '{tag}': поле email является метаданными Xray и не переносится в профиль sing-box.");
            host = ValidateHost((string?)endpoint["address"] ?? "", tag); port = ReadPort(endpoint["port"]);
            outbound["server"] = host; outbound["server_port"] = port;
            if (protocol == "trojan")
            {
                RequireStringOrNull(endpoint, "password", $"Xray outbound '{tag}'.password");
                outbound["password"] = RequiredString(endpoint, "password");
            }
            else if (protocol == "shadowsocks")
            {
                RequireStringOrNull(endpoint, "method", $"Xray outbound '{tag}'.method");
                RequireStringOrNull(endpoint, "password", $"Xray outbound '{tag}'.password");
                outbound["method"] = RequiredString(endpoint, "method");
                outbound["password"] = RequiredString(endpoint, "password");
            }
            else
            {
                RequireArrayOrNull(endpoint, "users", $"Xray outbound '{tag}'.servers[0].users");
                if (endpoint["users"] is JsonArray users && users.Count > 0)
                {
                    if (users.Count != 1) throw new NotSupportedException("Xray SOCKS: поддерживается один пользователь.");
                    var user = users[0] as JsonObject ?? throw new FormatException("Xray SOCKS user должен быть объектом.");
                    RejectUnknownNonEmpty(user, ["user", "pass"], "Xray SOCKS user");
                    RequireStringOrNull(user, "user", "Xray SOCKS user.user");
                    RequireStringOrNull(user, "pass", "Xray SOCKS user.pass");
                    if (!string.IsNullOrWhiteSpace((string?)user["user"])) outbound["username"] = (string?)user["user"];
                    if (!string.IsNullOrWhiteSpace((string?)user["pass"])) outbound["password"] = (string?)user["pass"];
                }
            }
        }
        AttachStreamSettings(outbound, source["streamSettings"] as JsonObject, host);
        return outbound;
    }

    private static void AttachStreamSettings(JsonObject outbound, JsonObject? stream, string server)
    {
        if (stream is null) return;
        RejectUnknownNonEmpty(stream, ["network", "security", "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings", "tlsSettings", "realitySettings"], "Xray streamSettings");
        foreach (var key in new[] { "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings", "tlsSettings", "realitySettings" })
            RequireObjectOrNull(stream, key, $"Xray streamSettings.{key}");
        RequireStringOrNull(stream, "network", "Xray streamSettings.network");
        RequireStringOrNull(stream, "security", "Xray streamSettings.security");
        var network = ((string?)stream["network"] ?? "tcp").Trim().ToLowerInvariant();
        HashSet<string> expectedTransportSettings = network switch
        {
            "tcp" or "raw" => new HashSet<string>(StringComparer.Ordinal) { "tcpSettings" },
            "ws" => new HashSet<string>(StringComparer.Ordinal) { "wsSettings" },
            "grpc" => new HashSet<string>(StringComparer.Ordinal) { "grpcSettings" },
            "http" or "h2" => new HashSet<string>(StringComparer.Ordinal) { "httpSettings", "h2Settings" },
            _ => new HashSet<string>(StringComparer.Ordinal)
        };
        foreach (var key in new[] { "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings" })
            if (!expectedTransportSettings.Contains(key) && IsNonEmpty(stream[key]))
                throw new NotSupportedException($"Xray streamSettings.{key} задан, но не используется транспортом '{network}'; импорт остановлен, чтобы не потерять параметры.");
        switch (network)
        {
            case "tcp": case "raw":
                if (stream["tcpSettings"] is JsonObject tcp)
                {
                    RejectUnknownNonEmpty(tcp, ["header"], "Xray tcpSettings");
                    RequireObjectOrNull(tcp, "header", "Xray tcpSettings.header");
                    if (tcp["header"] is JsonObject header)
                    {
                        RejectUnknownNonEmpty(header, ["type"], "Xray tcpSettings.header");
                        var type = (string?)header["type"];
                        if (!string.IsNullOrWhiteSpace(type) && type != "none") throw new NotSupportedException("Xray TCP header obfuscation пока не поддерживается.");
                    }
                }
                break;
            case "ws":
                var ws = stream["wsSettings"] as JsonObject ?? new JsonObject();
                RejectUnknownNonEmpty(ws, ["path", "headers"], "Xray wsSettings");
                RequireStringOrNull(ws, "path", "Xray wsSettings.path");
                var transport = new JsonObject { ["type"] = "ws" };
                if (!string.IsNullOrWhiteSpace((string?)ws["path"])) transport["path"] = (string?)ws["path"];
                RequireObjectOrNull(ws, "headers", "Xray wsSettings.headers");
                if (ws["headers"] is JsonObject headers)
                {
                    RejectUnknownNonEmpty(headers, ["Host"], "Xray wsSettings.headers");
                    RequireStringOrNull(headers, "Host", "Xray wsSettings.headers.Host");
                    var host = (string?)headers["Host"];
                    if (!string.IsNullOrWhiteSpace(host)) transport["headers"] = new JsonObject { ["Host"] = host };
                }
                outbound["transport"] = transport;
                break;
            case "grpc":
                var grpc = stream["grpcSettings"] as JsonObject ?? new JsonObject();
                RejectUnknownNonEmpty(grpc, ["serviceName", "authority"], "Xray grpcSettings");
                RequireStringOrNull(grpc, "serviceName", "Xray grpcSettings.serviceName");
                RequireStringOrNull(grpc, "authority", "Xray grpcSettings.authority");
                if (!string.IsNullOrWhiteSpace((string?)grpc["authority"])) throw new NotSupportedException("Xray gRPC authority пока не поддерживается.");
                outbound["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = (string?)grpc["serviceName"] ?? "" };
                break;
            case "http": case "h2":
                if (stream["httpSettings"] is JsonObject && stream["h2Settings"] is JsonObject) throw new FormatException("Xray одновременно задаёт httpSettings и h2Settings.");
                var http = stream["httpSettings"] as JsonObject ?? stream["h2Settings"] as JsonObject ?? new JsonObject();
                RejectUnknownNonEmpty(http, ["path", "host"], "Xray httpSettings");
                RequireStringOrNull(http, "path", "Xray httpSettings.path");
                RequireArrayOrNull(http, "host", "Xray httpSettings.host");
                if (http["host"] is JsonArray hostValues) _ = ReadStringArray(hostValues, "Xray httpSettings.host");
                var httpTransport = new JsonObject { ["type"] = "http" };
                if (!string.IsNullOrWhiteSpace((string?)http["path"])) httpTransport["path"] = (string?)http["path"];
                if (http["host"] is JsonArray hosts && hosts.Count > 0) httpTransport["host"] = hosts.DeepClone();
                else if (http["host"] is JsonValue) throw new FormatException("Xray httpSettings.host должен быть массивом.");
                outbound["transport"] = httpTransport;
                break;
            case "xhttp": case "splithttp":
                throw new NotSupportedException("XHTTP/splithttp не поддерживается стандартным sing-box 1.14.6; транспорт не будет подменён на другой.");
            default: throw new NotSupportedException($"Xray transport '{network}' пока не поддерживается.");
        }

        var security = ((string?)stream["security"] ?? "").Trim().ToLowerInvariant();
        if (security is "" or "none")
        {
            if (IsNonEmpty(stream["tlsSettings"]) || IsNonEmpty(stream["realitySettings"]))
                throw new NotSupportedException("Xray содержит tlsSettings/realitySettings при security=none; параметры не будут молча отброшены.");
            return;
        }
        if (security == "tls")
        {
            var tlsSettings = stream["tlsSettings"] as JsonObject ?? new JsonObject();
            RejectUnknownNonEmpty(tlsSettings, ["allowInsecure", "serverName", "alpn", "utlsSettings"], "Xray tlsSettings");
            RequireBooleanOrNull(tlsSettings, "allowInsecure", "Xray tlsSettings.allowInsecure");
            RequireStringOrNull(tlsSettings, "serverName", "Xray tlsSettings.serverName");
            RequireArrayOrNull(tlsSettings, "alpn", "Xray tlsSettings.alpn");
            if (tlsSettings["alpn"] is JsonArray alpnValues && ReadStringArray(alpnValues, "Xray tlsSettings.alpn").Any(string.IsNullOrWhiteSpace))
                throw new FormatException("Xray tlsSettings.alpn не должен содержать пустые строки.");
            RequireObjectOrNull(tlsSettings, "utlsSettings", "Xray tlsSettings.utlsSettings");
            if (IsNonEmpty(stream["realitySettings"])) throw new NotSupportedException("Xray realitySettings заданы вместе с security=tls; лишние параметры не будут проигнорированы.");
            if ((bool?)tlsSettings["allowInsecure"] == true) throw new NotSupportedException($"Xray TLS для '{server}' отключает проверку сертификата; импорт остановлен.");
            var serverName = ValidateHost((string?)tlsSettings["serverName"] ?? server, "TLS serverName");
            var tls = new JsonObject { ["enabled"] = true, ["server_name"] = serverName, ["insecure"] = false };
            if (tlsSettings["alpn"] is JsonArray alpn) tls["alpn"] = alpn.DeepClone();
            if (tlsSettings["utlsSettings"] is JsonObject utls)
            {
                RejectUnknownNonEmpty(utls, ["fingerprint"], "Xray tlsSettings.utlsSettings");
                RequireStringOrNull(utls, "fingerprint", "Xray tlsSettings.utlsSettings.fingerprint");
                var fp = (string?)utls["fingerprint"];
                if (!string.IsNullOrWhiteSpace(fp)) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
            }
            outbound["tls"] = tls;
            return;
        }
        if (security == "reality")
        {
            if (IsNonEmpty(stream["tlsSettings"])) throw new NotSupportedException("Xray tlsSettings заданы вместе с security=reality; лишние параметры не будут проигнорированы.");
            var reality = stream["realitySettings"] as JsonObject ?? throw new FormatException($"В Xray Reality для '{server}' отсутствует realitySettings.");
            RejectUnknownNonEmpty(reality, ["publicKey", "shortId", "fingerprint", "serverName", "show", "spiderX"], "Xray realitySettings");
            foreach (var key in new[] { "publicKey", "shortId", "fingerprint", "serverName", "spiderX" })
                RequireStringOrNull(reality, key, $"Xray realitySettings.{key}");
            RequireBooleanOrNull(reality, "show", "Xray realitySettings.show");
            if ((bool?)reality["show"] == true || !string.IsNullOrWhiteSpace((string?)reality["spiderX"])) throw new NotSupportedException("Xray Reality show/spiderX не переносятся.");
            var publicKey = (string?)reality["publicKey"] ?? "";
            byte[] decoded;
            try { decoded = System.Convert.FromBase64String(publicKey.Replace('-', '+').Replace('_', '/').PadRight(publicKey.Length + (4 - publicKey.Length % 4) % 4, '=')); }
            catch { throw new FormatException("Некорректный Reality publicKey."); }
            if (decoded.Length != 32) throw new FormatException("Reality publicKey должен содержать 32 байта.");
            var shortId = ((string?)reality["shortId"] ?? "").ToLowerInvariant();
            if (shortId.Length > 16 || shortId.Length % 2 != 0 || shortId.Any(c => !Uri.IsHexDigit(c))) throw new FormatException("Некорректный Reality shortId.");
            var tls = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = ValidateHost((string?)reality["serverName"] ?? server, "Reality serverName"),
                ["insecure"] = false,
                ["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = publicKey, ["short_id"] = shortId },
                ["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = (string?)reality["fingerprint"] ?? "chrome" }
            };
            outbound["tls"] = tls;
            return;
        }
        if (IsNonEmpty(stream["tlsSettings"]) || IsNonEmpty(stream["realitySettings"]))
            throw new NotSupportedException($"Xray streamSettings содержит настройки TLS/Reality, но security='{security}'. Параметры не будут молча отброшены.");
        throw new NotSupportedException($"Xray stream security '{security}' не поддерживается.");
    }

    private static JsonArray ConvertRoutingRules(JsonArray? source, HashSet<string> tags, HashSet<string> blockTags)
    {
        var result = new JsonArray();
        if (source is null) return result;
        if (source.Count > 512) throw new FormatException("В Xray routing слишком много правил.");
        for (var index = 0; index < source.Count; index++)
        {
            var rule = source[index] as JsonObject ?? throw new FormatException($"Xray routing.rules[{index}] должен быть объектом.");
            RequireStringOrNull(rule, "type", $"Xray routing.rules[{index}].type");
            RequireStringOrNull(rule, "outboundTag", $"Xray routing.rules[{index}].outboundTag");
            RequireStringOrNull(rule, "balancerTag", $"Xray routing.rules[{index}].balancerTag");
            if (!string.IsNullOrWhiteSpace((string?)rule["type"]) && !((string?)rule["type"])!.Equals("field", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException("Поддерживаются только Xray routing rules типа field.");
            if (!string.IsNullOrWhiteSpace((string?)rule["balancerTag"])) throw new NotSupportedException("Xray routing balancerTag не поддерживается.");
            RejectUnknownNonEmpty(rule, ["type", "outboundTag", "balancerTag", "inboundTag", "source", "user", "attrs", "network", "protocol", "port", "domain", "ip"], $"Xray routing.rules[{index}]");
            foreach (var key in new[] { "inboundTag", "user", "attrs" })
                if (IsNonEmpty(rule[key])) throw new NotSupportedException($"Xray routing.rules[{index}] содержит неподдерживаемое условие '{key}'.");
            var target = (string?)rule["outboundTag"] ?? "";
            if (!tags.Contains(target)) throw new FormatException($"Xray routing.rules[{index}] ссылается на неизвестный outboundTag '{target}'.");

            var baseMatcher = new JsonObject();
            AddStringMatcher(baseMatcher, rule["network"], "network");
            AddStringMatcher(baseMatcher, rule["protocol"], "protocol");
            var dimensions = new List<List<JsonObject>>();
            var ports = BuildPortAlternatives(rule["port"]);
            var domains = BuildDomainAlternatives(rule["domain"]);
            var ips = BuildIpAlternatives(rule["ip"]);
            var sources = BuildSourceIpAlternatives(rule["source"]);
            if (ports is not null) dimensions.Add(ports);
            if (domains is not null) dimensions.Add(domains);
            if (ips is not null) dimensions.Add(ips);
            if (sources is not null) dimensions.Add(sources);
            if (!baseMatcher.Any() && dimensions.Count == 0)
                throw new FormatException($"Xray routing.rules[{index}] не содержит условий, которые можно перенести.");

            // Xray's values inside each domain/ip/port field are ORed. sing-box splits
            // some of those into distinct keys that are ANDed, so expand alternatives
            // into separate ordered rules to preserve the source matching semantics.
            var expanded = new List<JsonObject> { (JsonObject)baseMatcher.DeepClone() };
            foreach (var alternatives in dimensions)
            {
                var next = new List<JsonObject>();
                foreach (var current in expanded)
                foreach (var alternative in alternatives)
                {
                    var copy = (JsonObject)current.DeepClone();
                    foreach (var pair in alternative) copy[pair.Key] = pair.Value?.DeepClone();
                    next.Add(copy);
                    if (next.Count > 2048) throw new FormatException("Xray routing после сохранения OR-семантики расширяется более чем в 2048 правил.");
                }
                expanded = next;
            }

            foreach (var converted in expanded)
            {
                if (blockTags.Contains(target)) converted["action"] = "reject";
                else { converted["action"] = "route"; converted["outbound"] = target; }
                result.Add(converted);
                if (result.Count > 8192) throw new FormatException("Xray routing расширяется более чем в 8192 sing-box rules.");
            }
        }
        return result;
    }

    private static void AddStringMatcher(JsonObject target, JsonNode? value, string key)
    {
        if (value is null) return;
        var values = value switch
        {
            JsonArray array => ReadStringArray(array, $"Xray routing.{key}"),
            JsonValue json when json.TryGetValue<string>(out var text) => text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            _ => throw new FormatException($"Xray routing.{key} должен быть строкой или массивом строк.")
        };
        values = values.Select(x => x.Trim().ToLowerInvariant()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (values.Length == 0) throw new FormatException($"Xray routing.{key} не содержит значений.");
        if (key == "network" && values.Any(x => x is not "tcp" and not "udp")) throw new NotSupportedException("Xray network matcher поддерживает только tcp/udp.");
        target[key] = new JsonArray(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    }

    private static List<JsonObject>? BuildPortAlternatives(JsonNode? value)
    {
        if (value is null) return null;
        var tokenText = value is JsonValue json && json.TryGetValue<string>(out var text)
            ? text
            : value is JsonValue number && (number.TryGetValue<int>(out _) || number.TryGetValue<long>(out _))
                ? value.ToString()
                : throw new FormatException("Xray routing.port должен быть числом или строкой с портами/диапазонами.");
        var tokens = tokenText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0) throw new FormatException("Xray routing.port не содержит портов.");
        var ports = new JsonArray(); var ranges = new JsonArray();
        foreach (var token in tokens)
        {
            if (token.Contains('-'))
            {
                var parts = token.Split('-', 2);
                if (!int.TryParse(parts[0], out var start) || !int.TryParse(parts[1], out var end) || start < 1 || end < start || end > 65535)
                    throw new FormatException("Некорректный диапазон портов в Xray routing.");
                ranges.Add($"{start}:{end}");
            }
            else
            {
                if (!int.TryParse(token, out var port) || port is < 1 or > 65535)
                    throw new FormatException("Некорректный порт в Xray routing.");
                ports.Add(port);
            }
        }
        var alternatives = new List<JsonObject>(2);
        if (ports.Count > 0) alternatives.Add(new JsonObject { ["port"] = ports.Count == 1 ? ports[0]!.DeepClone() : ports.DeepClone() });
        if (ranges.Count > 0) alternatives.Add(new JsonObject { ["port_range"] = ranges });
        return alternatives;
    }

    private static List<JsonObject>? BuildDomainAlternatives(JsonNode? value)
    {
        if (value is null) return null;
        if (value is not JsonArray domains) throw new FormatException("Xray domain matcher должен быть массивом.");
        var exact = new List<string>(); var suffix = new List<string>(); var keyword = new List<string>(); var regex = new List<string>();
        foreach (var itemValue in ReadStringArray(domains, "Xray domain matcher"))
        {
            var item = itemValue.Trim();
            if (item.Length == 0) throw new FormatException("Xray domain matcher содержит пустое значение.");
            if (item.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase)) throw new NotSupportedException("Xray geosite-правила требуют geo-базу и пока не переносятся.");
            if (item.StartsWith("full:", StringComparison.OrdinalIgnoreCase)) exact.Add(item[5..]);
            else if (item.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) suffix.Add(item[7..]);
            else if (item.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase)) keyword.Add(item[8..]);
            else if (item.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase)) regex.Add(item[7..]);
            else suffix.Add(item);
        }
        var alternatives = new List<JsonObject>(4);
        if (exact.Count > 0) alternatives.Add(new JsonObject { ["domain"] = ToArray(exact) });
        if (suffix.Count > 0) alternatives.Add(new JsonObject { ["domain_suffix"] = ToArray(suffix) });
        if (keyword.Count > 0) alternatives.Add(new JsonObject { ["domain_keyword"] = ToArray(keyword) });
        if (regex.Count > 0) alternatives.Add(new JsonObject { ["domain_regex"] = ToArray(regex) });
        if (alternatives.Count == 0) throw new FormatException("Xray domain matcher не содержит поддерживаемых доменов.");
        return alternatives;
    }

    private static List<JsonObject>? BuildSourceIpAlternatives(JsonNode? value)
    {
        if (value is null) return null;
        var values = value switch
        {
            JsonArray array => ReadStringArray(array, "Xray source matcher"),
            JsonValue json when json.TryGetValue<string>(out var text) => text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            _ => throw new FormatException("Xray source matcher должен быть строкой или массивом строк.")
        };
        var cidrs = new List<string>();
        var privateOnly = false;
        foreach (var itemValue in values)
        {
            var item = itemValue.Trim();
            if (item.Length == 0) throw new FormatException("Xray source matcher содержит пустое значение.");
            if (item.Equals("geoip:private", StringComparison.OrdinalIgnoreCase)) { privateOnly = true; continue; }
            if (item.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) || item.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException("Xray source geoip/ext правила требуют geo-базу и пока не переносятся.");
            cidrs.Add(NormalizeCidr(item));
        }
        var alternatives = new List<JsonObject>(2);
        if (privateOnly) alternatives.Add(new JsonObject { ["source_ip_is_private"] = true });
        if (cidrs.Count > 0) alternatives.Add(new JsonObject { ["source_ip_cidr"] = ToArray(cidrs) });
        if (alternatives.Count == 0) throw new FormatException("Xray source matcher не содержит поддерживаемых адресов.");
        return alternatives;
    }

    private static List<JsonObject>? BuildIpAlternatives(JsonNode? value)
    {
        if (value is null) return null;
        if (value is not JsonArray ips) throw new FormatException("Xray ip matcher должен быть массивом.");
        var cidrs = new List<string>(); var privateOnly = false;
        foreach (var itemValue in ReadStringArray(ips, "Xray ip matcher"))
        {
            var item = itemValue.Trim();
            if (item.Length == 0) throw new FormatException("Xray ip matcher содержит пустое значение.");
            if (item.Equals("geoip:private", StringComparison.OrdinalIgnoreCase)) { privateOnly = true; continue; }
            if (item.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) || item.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException("Xray geoip/ext IP rules требуют geo-базу и пока не переносятся.");
            cidrs.Add(NormalizeCidr(item));
        }
        var alternatives = new List<JsonObject>(2);
        if (privateOnly) alternatives.Add(new JsonObject { ["ip_is_private"] = true });
        if (cidrs.Count > 0) alternatives.Add(new JsonObject { ["ip_cidr"] = ToArray(cidrs) });
        if (alternatives.Count == 0) throw new FormatException("Xray ip matcher не содержит поддерживаемых IP-адресов.");
        return alternatives;
    }

    private static string[] ReadStringArray(JsonArray array, string label)
    {
        var values = new List<string>(array.Count);
        foreach (var item in array)
        {
            if (item is not JsonValue value || !value.TryGetValue<string>(out var text))
                throw new FormatException($"{label} должен содержать только строки.");
            values.Add(text);
        }
        return values.ToArray();
    }

    private static void RequireObjectOrNull(JsonObject source, string key, string label)
    {
        if (source[key] is not null && source[key] is not JsonObject)
            throw new FormatException($"{label} должен быть JSON-объектом.");
    }

    private static void RequireArrayOrNull(JsonObject source, string key, string label)
    {
        if (source[key] is not null && source[key] is not JsonArray)
            throw new FormatException($"{label} должен быть массивом.");
    }

    private static void RequireStringOrNull(JsonObject source, string key, string label)
    {
        if (source[key] is not null && (source[key] is not JsonValue value || !value.TryGetValue<string>(out _)))
            throw new FormatException($"{label} должен быть строкой.");
    }

    private static void RequireBooleanOrNull(JsonObject source, string key, string label)
    {
        if (source[key] is not null && (source[key] is not JsonValue value || !value.TryGetValue<bool>(out _)))
            throw new FormatException($"{label} должен быть логическим значением.");
    }

    private static JsonArray ToArray(IEnumerable<string> values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    private static bool IsNonEmpty(JsonNode? value) => value switch
    {
        null => false,
        JsonObject obj => obj.Count > 0,
        JsonArray array => array.Count > 0,
        JsonValue json => json.ToJsonString() is not "null" and not "\"\"" and not "false" and not "0",
        _ => false
    };

    private static void RejectUnknownNonEmpty(JsonObject source, IEnumerable<string> allowed, string label)
    {
        var accepted = new HashSet<string>(allowed, StringComparer.Ordinal);
        foreach (var pair in source)
            if (!accepted.Contains(pair.Key) && IsNonEmpty(pair.Value)) throw new NotSupportedException($"{label} содержит неподдерживаемый параметр '{pair.Key}'; он не будет молча отброшен.");
    }

    private static string RequiredString(JsonObject source, string key)
    {
        var value = (string?)source[key];
        if (string.IsNullOrWhiteSpace(value)) throw new FormatException($"Отсутствует обязательный параметр '{key}'.");
        return value;
    }

    private static int ReadPort(JsonNode? value)
    {
        if (value is not JsonValue number || !number.TryGetValue<int>(out var port))
            throw new FormatException("Порт Xray должен быть целым числом JSON.");
        if (port is < 1 or > 65535) throw new FormatException("Порт Xray должен быть в диапазоне 1–65535.");
        return port;
    }

    private static int ReadInt(JsonNode? value, int fallback)
    {
        if (value is null) return fallback;
        if (value is JsonValue json && json.TryGetValue<int>(out var parsed)) return parsed;
        throw new FormatException("Xray alterId должен быть целым числом.");
    }

    private static string ValidateHost(string host, string label)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253 || host.Any(char.IsWhiteSpace) || host.Any(c => "/\\@?#".Contains(c)))
            throw new FormatException($"Некорректное имя сервера в {label}.");
        if (IPAddress.TryParse(host, out _)) return host;
        try
        {
            var ascii = new System.Globalization.IdnMapping().GetAscii(host);
            if (ascii.Length > 253 || ascii.TrimEnd('.').Split('.').Any(x => x.Length is < 1 or > 63)) throw new FormatException();
            return ascii;
        }
        catch { throw new FormatException($"Некорректное доменное имя в {label}."); }
    }

    private static string NormalizeCidr(string value)
    {
        var parts = value.Split('/', 2);
        if (!IPAddress.TryParse(parts[0], out var ip)) throw new FormatException("Некорректный IP matcher в Xray routing.");
        var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        var prefix = parts.Length == 1 ? max : int.TryParse(parts[1], out var parsed) ? parsed : -1;
        if (prefix < 0 || prefix > max) throw new FormatException("Некорректная маска IP matcher в Xray routing.");
        return $"{ip}/{prefix}";
    }
}
