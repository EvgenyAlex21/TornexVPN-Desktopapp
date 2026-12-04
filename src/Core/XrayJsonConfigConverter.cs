using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Strict Xray outbound-only JSON converter. Unsupported non-empty settings are rejected instead
/// of silently discarded, because dropping transport/security/routing settings can change privacy
/// and connectivity characteristics.
/// </summary>
public static class XrayJsonConfigConverter
{
    private static readonly HashSet<string> SupportedProtocols = new(StringComparer.OrdinalIgnoreCase)
        { "vless", "vmess", "trojan", "shadowsocks", "socks" };

    public static bool IsXray(JsonObject source) => source["outbounds"] is JsonArray outbounds &&
        outbounds.OfType<JsonObject>().Any(item => !string.IsNullOrWhiteSpace(S(item, "protocol")) && item["type"] is null);

    public static JsonObject Convert(JsonObject source)
    {
        if (!IsXray(source)) throw new FormatException("JSON не содержит outbound-структуры Xray.");
        RejectUnsupportedKeys(source,
            ["log", "inbounds", "outbounds", "routing", "remarks", "name", "version", "dns", "policy", "stats", "api", "metrics", "fakedns", "reverse", "observatory", "burstObservatory"],
            "Xray config");

        if (source["inbounds"] is not null && source["inbounds"] is not JsonArray)
            throw new FormatException("Xray inbounds должен быть массивом.");
        if (source["inbounds"] is JsonArray inbounds && inbounds.Count > 0)
            throw new FormatException("Входящие Xray inbounds не переносятся в клиентский профиль. Импортируйте только исходящие узлы.");
        foreach (var global in new[] { "dns", "policy", "stats", "api", "metrics", "fakedns", "reverse", "observatory", "burstObservatory" })
            if (source.TryGetPropertyValue(global, out var value) && IsNonEmpty(value))
                throw new FormatException($"Xray JSON содержит глобальный раздел '{global}', который нельзя безопасно перенести автоматически. Используйте отдельные узлы или нативный sing-box JSON.");

        if (source["outbounds"] is not JsonArray xrayOutbounds || xrayOutbounds.Count is < 1 or > 64)
            throw new FormatException("Xray JSON должен содержать от 1 до 64 outbound-элементов.");

        var routing = source["routing"] as JsonObject;
        if (source["routing"] is not null && routing is null) throw new FormatException("Xray routing должен быть JSON-объектом.");
        if (routing is not null)
        {
            RejectUnsupportedKeys(routing, ["domainStrategy", "rules", "balancers"], "Xray routing");
            var domainStrategy = S(routing, "domainStrategy");
            if (domainStrategy.Length > 0 && !domainStrategy.Equals("AsIs", StringComparison.OrdinalIgnoreCase))
                throw new FormatException($"Xray routing.domainStrategy='{domainStrategy}' пока не поддерживается без изменения поведения DNS.");
            if (routing["balancers"] is not null && routing["balancers"] is not JsonArray)
                throw new FormatException("Xray routing.balancers должен быть массивом.");
            if (routing["balancers"] is JsonArray balancers && balancers.Count > 0)
                throw new FormatException("Xray balancers не поддерживаются. Импортируйте отдельные узлы вместо балансировщика.");
            if (routing["rules"] is not null && routing["rules"] is not JsonArray)
                throw new FormatException("Xray routing.rules должен быть массивом.");
        }

        var convertedOutbounds = new JsonArray();
        var tags = new HashSet<string>(StringComparer.Ordinal);
        for (var index = 0; index < xrayOutbounds.Count; index++)
        {
            if (xrayOutbounds[index] is not JsonObject outbound)
                throw new FormatException($"Xray outbounds[{index}] должен быть JSON-объектом.");
            var converted = ConvertOutbound(outbound, index);
            var tag = S(converted, "tag");
            if (tag.Length == 0 || !tags.Add(tag)) throw new FormatException("В Xray JSON обнаружены пустые или повторяющиеся outbound-теги.");
            convertedOutbounds.Add(converted);
        }

        if (convertedOutbounds.Count == 0) throw new FormatException("В Xray JSON не найдено поддерживаемых исходящих серверов.");
        var directExisting = convertedOutbounds.OfType<JsonObject>().FirstOrDefault(item => S(item, "tag") == "direct");
        if (directExisting is not null && S(directExisting, "type") != "direct")
            throw new FormatException("Xray outbound с тегом 'direct' должен иметь протокол freedom.");
        if (directExisting is null)
        {
            convertedOutbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
            tags.Add("direct");
        }
        var blockExisting = convertedOutbounds.OfType<JsonObject>().FirstOrDefault(item => S(item, "tag") == "block");
        if (blockExisting is not null && S(blockExisting, "type") != "block")
            throw new FormatException("Xray outbound с тегом 'block' должен иметь протокол blackhole.");
        if (blockExisting is null)
        {
            convertedOutbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });
            tags.Add("block");
        }
        var proxy = convertedOutbounds.OfType<JsonObject>().FirstOrDefault(item => S(item, "type") is not ("direct" or "block"));
        if (proxy is null) throw new FormatException("В Xray JSON отсутствует VPN-outbound.");
        var proxyTag = S(proxy, "tag");

        var routeRules = ConvertRoutingRules(routing, tags);
        var result = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
            ["outbounds"] = convertedOutbounds,
            ["route"] = new JsonObject { ["rules"] = routeRules, ["final"] = proxyTag }
        };
        return result;
    }

    private static JsonObject ConvertOutbound(JsonObject source, int index)
    {
        RejectUnsupportedKeys(source,
            ["protocol", "settings", "tag", "streamSettings", "proxySettings", "mux", "sockopt", "sendThrough", "domainStrategy", "mark", "bindToDevice"],
            $"Xray outbound[{index}]");
        RejectNonEmptyFields(source, ["proxySettings", "mux", "sockopt", "sendThrough", "domainStrategy", "mark", "bindToDevice"], $"Xray outbound[{index}]");
        var protocol = S(source, "protocol").Trim().ToLowerInvariant();
        var tag = S(source, "tag").Trim();
        if (tag.Length == 0) tag = $"xray-{index}";
        if (protocol is "freedom" or "blackhole")
        {
            RejectNonEmptyFields(source, ["settings", "streamSettings"], $"Xray outbound '{tag}'");
            return new JsonObject { ["type"] = protocol == "freedom" ? "direct" : "block", ["tag"] = tag };
        }
        if (!SupportedProtocols.Contains(protocol)) throw new FormatException($"Xray outbound '{tag}' использует неподдерживаемый протокол '{protocol}'.");
        if (source["settings"] is not JsonObject settings) throw new FormatException($"В Xray outbound '{tag}' отсутствует корректный settings-объект.");
        if (source["streamSettings"] is not null && source["streamSettings"] is not JsonObject)
            throw new FormatException($"Xray outbound '{tag}'.streamSettings должен быть объектом.");

        JsonObject result;
        string server;
        if (protocol is "vless" or "vmess")
        {
            RejectUnsupportedKeys(settings, ["vnext"], $"Xray outbound '{tag}'.settings");
            if (settings["vnext"] is not JsonArray servers || servers.Count != 1)
                throw new FormatException($"Xray outbound '{tag}': поддерживается ровно один vnext endpoint.");
            if (servers[0] is not JsonObject endpoint) throw new FormatException($"Xray outbound '{tag}'.vnext[0] должен быть объектом.");
            RejectUnsupportedKeys(endpoint, ["address", "port", "users"], $"Xray outbound '{tag}'.vnext[0]");
            if (endpoint["users"] is not JsonArray users || users.Count != 1 || users[0] is not JsonObject user)
                throw new FormatException($"Xray outbound '{tag}': поддерживается ровно один user на endpoint.");
            RejectUnsupportedKeys(user, ["id", "encryption", "flow", "level", "security", "alterId"], $"Xray outbound '{tag}'.user");
            server = ValidateServerHost(S(endpoint, "address"), tag);
            var port = Int(endpoint, "port");
            var uuid = S(user, "id").Trim();
            if (port is < 1 or > 65535 || uuid.Length == 0) throw new FormatException($"В Xray outbound '{tag}' отсутствует корректный адрес, порт или UUID.");
            result = new JsonObject { ["type"] = protocol, ["tag"] = tag, ["server"] = server, ["server_port"] = port, ["uuid"] = uuid };
            if (protocol == "vless")
            {
                var encryption = S(user, "encryption");
                if (encryption.Length == 0) encryption = "none";
                if (encryption != "none") throw new FormatException($"Xray VLESS encryption '{encryption}' не поддерживается.");
                result["encryption"] = encryption;
                var flow = S(user, "flow");
                if (flow.Length > 0)
                {
                    if (flow != "xtls-rprx-vision") throw new FormatException($"Xray VLESS flow '{flow}' не поддерживается.");
                    result["flow"] = flow;
                }
            }
            else
            {
                var alterId = user["alterId"] is null ? 0 : Int(user, "alterId");
                if (alterId < 0) throw new FormatException("Xray VMess alterId не может быть отрицательным.");
                var security = S(user, "security");
                if (security.Length == 0) security = "auto";
                if (security is not ("auto" or "none" or "zero" or "aes-128-gcm" or "chacha20-poly1305"))
                    throw new FormatException($"Xray VMess security '{security}' не поддерживается.");
                result["alter_id"] = alterId;
                result["security"] = security;
            }
        }
        else
        {
            RejectUnsupportedKeys(settings, ["servers"], $"Xray outbound '{tag}'.settings");
            if (settings["servers"] is not JsonArray servers || servers.Count != 1 || servers[0] is not JsonObject endpoint)
                throw new FormatException($"Xray outbound '{tag}': поддерживается ровно один server на outbound.");
            var allowedEndpoint = protocol switch
            {
                "trojan" => new[] { "address", "port", "password", "level", "email" },
                "shadowsocks" => new[] { "address", "port", "method", "password", "level", "email" },
                _ => new[] { "address", "port", "users", "level", "email" }
            };
            RejectUnsupportedKeys(endpoint, allowedEndpoint, $"Xray outbound '{tag}'.servers[0]");
            server = ValidateServerHost(S(endpoint, "address"), tag);
            var port = Int(endpoint, "port");
            if (port is < 1 or > 65535) throw new FormatException($"В Xray outbound '{tag}' отсутствует корректный порт.");
            result = new JsonObject { ["type"] = protocol, ["tag"] = tag, ["server"] = server, ["server_port"] = port };
            if (protocol == "trojan")
            {
                var password = S(endpoint, "password");
                if (password.Length == 0) throw new FormatException($"В Xray Trojan outbound '{tag}' отсутствует пароль.");
                result["password"] = password;
            }
            else if (protocol == "shadowsocks")
            {
                var method = S(endpoint, "method"); var password = S(endpoint, "password");
                if (method.Length == 0 || password.Length == 0) throw new FormatException($"В Xray Shadowsocks outbound '{tag}' отсутствует method или password.");
                result["method"] = method; result["password"] = password;
            }
            else if (endpoint["users"] is JsonArray users && users.Count > 0)
            {
                if (users.Count != 1 || users[0] is not JsonObject user) throw new FormatException($"Xray SOCKS outbound '{tag}': поддерживается один пользователь.");
                RejectUnsupportedKeys(user, ["user", "pass"], $"Xray outbound '{tag}'.user");
                var username = S(user, "user"); var password = S(user, "pass");
                if (username.Length > 0) result["username"] = username;
                if (password.Length > 0) result["password"] = password;
            }
        }

        AttachStreamSettings(result, source["streamSettings"] as JsonObject, server);
        return result;
    }

    private static void AttachStreamSettings(JsonObject outbound, JsonObject? stream, string server)
    {
        if (stream is null) return;
        RejectUnsupportedKeys(stream,
            ["method", "network", "security", "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings", "tlsSettings", "realitySettings"],
            "Xray streamSettings");
        foreach (var key in new[] { "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings", "tlsSettings", "realitySettings" })
            if (stream[key] is not null && stream[key] is not JsonObject)
                throw new FormatException($"Xray streamSettings.{key} должен быть объектом.");

        var method = S(stream, "method").Trim().ToLowerInvariant();
        var legacyNetwork = S(stream, "network").Trim().ToLowerInvariant();
        if (method.Length > 0 && legacyNetwork.Length > 0 && !NormalizeTransportName(method).Equals(NormalizeTransportName(legacyNetwork), StringComparison.OrdinalIgnoreCase))
            throw new FormatException("Xray streamSettings содержит конфликтующие поля method и network.");
        var network = method.Length > 0 ? method : legacyNetwork;
        if (network.Length == 0) network = "tcp";
        network = NormalizeTransportName(network);
        switch (network)
        {
            case "tcp": case "raw":
            {
                RejectNonEmptyFields(stream, ["wsSettings", "grpcSettings", "httpSettings", "h2Settings"], "Xray streamSettings для TCP");
                if (stream["tcpSettings"] is JsonObject tcp)
                {
                    RejectUnsupportedKeys(tcp, ["header"], "Xray tcpSettings");
                    if (tcp["header"] is not null && tcp["header"] is not JsonObject)
                        throw new FormatException("Xray tcpSettings.header должен быть объектом.");
                    if (tcp["header"] is JsonObject header)
                    {
                        RejectUnsupportedKeys(header, ["type"], "Xray tcpSettings.header");
                        var headerType = S(header, "type");
                        if (headerType.Length > 0 && headerType != "none") throw new FormatException("Xray TCP header obfuscation пока не поддерживается.");
                    }
                }
                break;
            }
            case "ws":
            {
                RejectNonEmptyFields(stream, ["tcpSettings", "grpcSettings", "httpSettings", "h2Settings"], "Xray streamSettings для WebSocket");
                var settings = stream["wsSettings"] as JsonObject ?? new JsonObject();
                RejectUnsupportedKeys(settings, ["path", "headers"], "Xray wsSettings");
                if (settings["headers"] is not null && settings["headers"] is not JsonObject) throw new FormatException("Xray wsSettings.headers должен быть объектом.");
                var headers = settings["headers"] as JsonObject;
                if (headers is not null) RejectUnsupportedKeys(headers, ["Host"], "Xray wsSettings.headers");
                var transport = new JsonObject { ["type"] = "ws" };
                var path = S(settings, "path"); if (path.Length > 0) transport["path"] = path;
                var host = S(headers, "Host"); if (host.Length > 0) transport["headers"] = new JsonObject { ["Host"] = host };
                outbound["transport"] = transport;
                break;
            }
            case "grpc":
            {
                RejectNonEmptyFields(stream, ["tcpSettings", "wsSettings", "httpSettings", "h2Settings"], "Xray streamSettings для gRPC");
                var settings = stream["grpcSettings"] as JsonObject ?? new JsonObject();
                RejectUnsupportedKeys(settings, ["serviceName", "authority"], "Xray grpcSettings");
                if (S(settings, "authority").Length > 0) throw new FormatException("Xray gRPC authority пока не поддерживается.");
                var transport = new JsonObject { ["type"] = "grpc" };
                var service = S(settings, "serviceName"); if (service.Length > 0) transport["service_name"] = service;
                outbound["transport"] = transport;
                break;
            }
            case "http": case "h2":
            {
                RejectNonEmptyFields(stream, ["tcpSettings", "wsSettings", "grpcSettings"], "Xray streamSettings для HTTP/2");
                if (stream["httpSettings"] is not null && stream["h2Settings"] is not null)
                    throw new FormatException("Xray одновременно задаёт httpSettings и h2Settings; выберите один формат.");
                var settings = (stream["httpSettings"] ?? stream["h2Settings"]) as JsonObject ?? new JsonObject();
                RejectUnsupportedKeys(settings, ["path", "host"], "Xray httpSettings");
                var transport = new JsonObject { ["type"] = "http" };
                var path = S(settings, "path"); if (path.Length > 0) transport["path"] = path;
                if (settings["host"] is not null && settings["host"] is not JsonArray) throw new FormatException("Xray httpSettings.host должен быть массивом.");
                if (settings["host"] is JsonArray hosts)
                {
                    if (hosts.Count > 32 || hosts.Any(x => x is not JsonValue)) throw new FormatException("Xray httpSettings.host содержит некорректный список.");
                    transport["host"] = hosts.DeepClone();
                }
                outbound["transport"] = transport;
                break;
            }
            case "xhttp": case "splithttp":
                throw new FormatException("Транспорт XHTTP (Xray/splithttp) не поддерживается стандартным ядром sing-box в этой сборке. Он не будет заменён на HTTP Upgrade, поскольку это другой протокол. Для узла требуется Xray или ядро с поддержкой XHTTP.");
            default: throw new FormatException($"Xray transport '{network}' пока не поддерживается.");
        }

        var security = S(stream, "security").Trim().ToLowerInvariant();
        if (security is "" or "none")
        {
            if (stream["tlsSettings"] is JsonObject tlsSettingsUnused && tlsSettingsUnused.Count > 0)
                throw new FormatException("Xray streamSettings содержит tlsSettings, но security не включён; импорт остановлен, чтобы не потерять параметры.");
            if (stream["realitySettings"] is JsonObject realityUnused && realityUnused.Count > 0)
                throw new FormatException("Xray streamSettings содержит realitySettings, но security не установлен в reality.");
            return;
        }
        switch (security)
        {
            case "tls":
            {
                RejectNonEmptyFields(stream, ["realitySettings"], "Xray streamSettings TLS");
                var settings = stream["tlsSettings"] as JsonObject ?? new JsonObject();
                RejectUnsupportedKeys(settings, ["allowInsecure", "serverName", "alpn", "utlsSettings"], "Xray tlsSettings");
                if (settings["utlsSettings"] is not null && settings["utlsSettings"] is not JsonObject) throw new FormatException("Xray tlsSettings.utlsSettings должен быть объектом.");
                if (settings["alpn"] is not null && settings["alpn"] is not JsonArray) throw new FormatException("Xray tlsSettings.alpn должен быть массивом.");
                if (settings["allowInsecure"] is not null && settings["allowInsecure"] is not JsonValue boolNode)
                    throw new FormatException("Xray tlsSettings.allowInsecure должен быть boolean.");
                var allowInsecure = Bool(settings, "allowInsecure");
                if (settings["allowInsecure"] is JsonValue configuredBoolean && !configuredBoolean.TryGetValue<bool>(out _))
                    throw new FormatException("Xray tlsSettings.allowInsecure должен быть boolean.");
                if (allowInsecure) throw new FormatException($"Xray TLS '{server}' отключает проверку сертификата; такой импорт отклонён.");
                var serverName = ValidateServerHost(First(S(settings, "serverName"), server), "TLS serverName");
                var tls = new JsonObject { ["enabled"] = true, ["server_name"] = serverName, ["insecure"] = false };
                if (settings["alpn"] is JsonArray alpn && alpn.Count > 0)
                {
                    if (alpn.Any(x => x is not JsonValue)) throw new FormatException("Xray TLS ALPN должен содержать строки.");
                    tls["alpn"] = alpn.DeepClone();
                }
                if (settings["utlsSettings"] is JsonObject utlsSettings)
                {
                    RejectUnsupportedKeys(utlsSettings, ["fingerprint"], "Xray tlsSettings.utlsSettings");
                    var fingerprint = S(utlsSettings, "fingerprint");
                    if (fingerprint.Length > 0) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fingerprint };
                }
                outbound["tls"] = tls;
                return;
            }
            case "reality":
            {
                RejectNonEmptyFields(stream, ["tlsSettings"], "Xray streamSettings Reality");
                if (stream["realitySettings"] is not JsonObject reality) throw new FormatException($"В Xray Reality для '{server}' отсутствует realitySettings.");
                RejectUnsupportedKeys(reality, ["publicKey", "shortId", "fingerprint", "serverName", "show", "spiderX"], "Xray realitySettings");
                RejectNonEmptyFields(reality, ["show", "spiderX"], "Xray realitySettings");
                var publicKey = S(reality, "publicKey").Trim();
                var decoded = TryBase64(publicKey);
                if (decoded is null || decoded.Length != 32) throw new FormatException($"Reality publicKey для '{server}' должен содержать 32 байта в Base64/Base64URL.");
                var shortId = S(reality, "shortId").Trim().ToLowerInvariant();
                if (shortId.Length > 16 || shortId.Length % 2 != 0 || shortId.Any(c => !Uri.IsHexDigit(c)))
                    throw new FormatException($"Некорректный Reality shortId у '{server}'.");
                var serverName = ValidateServerHost(First(S(reality, "serverName"), server), "Reality serverName");
                var fingerprint = S(reality, "fingerprint"); if (fingerprint.Length == 0) fingerprint = "chrome";
                outbound["tls"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["server_name"] = serverName,
                    ["insecure"] = false,
                    ["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = publicKey, ["short_id"] = shortId },
                    ["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fingerprint }
                };
                return;
            }
            default: throw new FormatException($"Xray stream security '{security}' не поддерживается.");
        }
    }

    private static string NormalizeTransportName(string value) => value.Trim().ToLowerInvariant() switch
    {
        "raw" => "raw",
        "websocket" => "ws",
        "mkcp" => "mkcp",
        "splithttp" => "xhttp",
        _ => value.Trim().ToLowerInvariant()
    };

    private static JsonArray ConvertRoutingRules(JsonObject? routing, HashSet<string> knownTags)
    {
        var sourceRules = routing?["rules"] as JsonArray;
        var result = new JsonArray();
        if (sourceRules is null) return result;
        if (sourceRules.Count > 512) throw new FormatException("В Xray routing слишком много правил (максимум 512).");
        for (var index = 0; index < sourceRules.Count; index++)
        {
            if (sourceRules[index] is not JsonObject source) throw new FormatException($"Xray routing.rules[{index}] должен быть JSON-объектом.");
            var type = S(source, "type"); if (type.Length == 0) type = "field";
            if (type != "field") throw new FormatException($"Xray routing.rules[{index}]: поддерживаются только правила типа field.");
            if (S(source, "balancerTag").Length > 0) throw new FormatException($"Xray routing.rules[{index}] использует balancerTag, который не поддерживается.");
            RejectUnsupportedKeys(source, ["type", "outboundTag", "balancerTag", "inboundTag", "source", "user", "attrs", "network", "protocol", "port", "domain", "ip"], $"Xray routing.rules[{index}]");
            foreach (var key in new[] { "inboundTag", "source", "user", "attrs" })
                if (source.TryGetPropertyValue(key, out var value) && IsNonEmpty(value))
                    throw new FormatException($"Xray routing.rules[{index}] содержит условие '{key}', которое нельзя безопасно перенести в клиентский профиль.");
            var target = S(source, "outboundTag").Trim();
            if (target.Length == 0 || !knownTags.Contains(target)) throw new FormatException($"Xray routing.rules[{index}] ссылается на неизвестный outboundTag '{target}'.");

            var rule = new JsonObject { ["action"] = "route", ["outbound"] = target };
            AddStringArray(rule, source, "network", "network", onlyTcpUdp: true);
            AddStringArray(rule, source, "protocol", "protocol");
            AddPortMatcher(rule, source["port"]);
            AddDomainMatchers(rule, source["domain"]);
            AddIpMatchers(rule, source["ip"]);
            if (rule.Count <= 2) throw new FormatException($"Xray routing.rules[{index}] не содержит поддерживаемого условия.");
            result.Add(rule);
        }
        return result;
    }

    private static void AddStringArray(JsonObject target, JsonObject source, string sourceKey, string targetKey, bool onlyTcpUdp = false)
    {
        if (source[sourceKey] is null) return;
        var values = source[sourceKey] switch
        {
            JsonArray array => array.Select(x => x?.ToString() ?? string.Empty).ToList(),
            JsonValue value when value.TryGetValue<string>(out var text) => text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(),
            _ => throw new FormatException($"Xray routing.{sourceKey} имеет неподдерживаемый тип.")
        };
        values = values.Select(x => x.Trim().ToLowerInvariant()).Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        if (values.Count == 0) return;
        if (onlyTcpUdp && values.Any(x => x is not ("tcp" or "udp"))) throw new FormatException("Xray network matcher поддерживает только tcp/udp.");
        target[targetKey] = StringArray(values);
    }

    private static void AddPortMatcher(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        if (value is JsonValue scalar && scalar.TryGetValue<int>(out var single))
        {
            if (single is < 1 or > 65535) throw new FormatException("Xray port вне допустимого диапазона.");
            target["port"] = single;
            return;
        }
        var text = value.ToString();
        if (text.Length == 0) return;
        var ports = new SortedSet<int>(); var ranges = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var item in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var bounds = item.Split('-', 2);
            if (bounds.Length == 1)
            {
                if (!int.TryParse(bounds[0], out var port) || port is < 1 or > 65535) throw new FormatException($"Некорректный порт в Xray routing: {item}");
                ports.Add(port);
            }
            else
            {
                if (!int.TryParse(bounds[0], out var start) || !int.TryParse(bounds[1], out var end) || start is < 1 or > 65535 || end < start || end > 65535)
                    throw new FormatException($"Некорректный диапазон портов в Xray routing: {item}");
                ranges.Add($"{start}:{end}");
            }
        }
        if (ports.Count + ranges.Count > 32) throw new FormatException("В Xray routing допускается не более 32 портов и диапазонов на правило.");
        if (ports.Count == 1 && ranges.Count == 0) target["port"] = ports.Min;
        else
        {
            if (ports.Count > 0) target["port"] = new JsonArray(ports.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
            if (ranges.Count > 0) target["port_range"] = StringArray(ranges);
        }
    }

    private static void AddDomainMatchers(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        if (value is not JsonArray domains) throw new FormatException("Xray routing.rules[].domain должен быть массивом.");
        var full = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var suffix = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var keyword = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var regex = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var item in domains)
        {
            var raw = item?.ToString().Trim() ?? string.Empty; if (raw.Length == 0) continue;
            if (raw.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase)) throw new FormatException("Xray geosite-правила требуют отдельные geo/rule-set базы и пока не конвертируются.");
            if (raw.StartsWith("full:", StringComparison.OrdinalIgnoreCase)) full.Add(RoutingPolicyCompiler.NormalizeDomain(raw[5..]));
            else if (raw.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) suffix.Add(RoutingPolicyCompiler.NormalizeDomain(raw[7..]));
            else if (raw.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase)) keyword.Add(raw[8..].Trim().ToLowerInvariant());
            else if (raw.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase)) regex.Add(raw[7..]);
            else suffix.Add(RoutingPolicyCompiler.NormalizeDomain(raw));
        }
        if (keyword.Any(x => x.Length is < 1 or > 64 || x.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '.')))) throw new FormatException("Некорректное Xray keyword домена.");
        foreach (var pattern in regex)
        {
            if (pattern.Length is < 1 or > 128) throw new FormatException("Xray domain regexp слишком длинный.");
            try { _ = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)); }
            catch (ArgumentException ex) { throw new FormatException("Некорректное Xray domain regexp: " + ex.Message); }
        }
        if (full.Count > 0) target["domain"] = StringArray(full);
        if (suffix.Count > 0) target["domain_suffix"] = StringArray(suffix);
        if (keyword.Count > 0) target["domain_keyword"] = StringArray(keyword);
        if (regex.Count > 0) target["domain_regex"] = StringArray(regex);
    }

    private static void AddIpMatchers(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        if (value is not JsonArray ips) throw new FormatException("Xray routing.rules[].ip должен быть массивом.");
        var cidrs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase); var privateOnly = false;
        foreach (var item in ips)
        {
            var raw = item?.ToString().Trim() ?? string.Empty; if (raw.Length == 0) continue;
            if (raw.Equals("geoip:private", StringComparison.OrdinalIgnoreCase)) { privateOnly = true; continue; }
            if (raw.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) || raw.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
                throw new FormatException("Xray geoip/ext правила требуют внешние geo-базы и не переносятся автоматически. Поддерживается CIDR и geoip:private.");
            cidrs.Add(RoutingPolicyCompiler.NormalizeCidr(raw));
        }
        if (privateOnly) target["ip_is_private"] = true;
        if (cidrs.Count > 0) target["ip_cidr"] = StringArray(cidrs);
    }

    private static void RejectUnsupportedKeys(JsonObject source, IEnumerable<string> allowed, string label)
    {
        var set = new HashSet<string>(allowed, StringComparer.Ordinal);
        foreach (var pair in source)
            if (!set.Contains(pair.Key) && IsNonEmpty(pair.Value))
                throw new FormatException($"{label} содержит неподдерживаемый параметр '{pair.Key}'; он не может быть безопасно отброшен.");
    }

    private static void RejectNonEmptyFields(JsonObject source, IEnumerable<string> fields, string label)
    {
        foreach (var key in fields)
            if (source.TryGetPropertyValue(key, out var value) && IsNonEmpty(value))
                throw new FormatException($"{label} использует '{key}', который пока не поддерживается.");
    }

    private static bool IsNonEmpty(JsonNode? value)
    {
        if (value is null) return false;
        if (value is JsonObject obj) return obj.Count > 0;
        if (value is JsonArray array) return array.Count > 0;
        if (value is JsonValue scalar)
        {
            if (scalar.TryGetValue<string>(out var text)) return !string.IsNullOrWhiteSpace(text);
            if (scalar.TryGetValue<bool>(out var boolean)) return boolean;
            if (scalar.TryGetValue<double>(out var number)) return number != 0;
        }
        return true;
    }

    private static string ValidateServerHost(string value, string label)
    {
        var host = value.Trim();
        if (host.Length is < 1 or > 253 || host.Any(c => char.IsWhiteSpace(c) || c is '/' or '\\' or '@' or '?' or '#'))
            throw new FormatException($"{label}: некорректное имя сервера.");
        if (IPAddress.TryParse(host.Trim('[', ']'), out _)) return host.Trim('[', ']');
        if (host.Contains(':')) throw new FormatException($"{label}: некорректный IPv6-адрес.");
        string ascii;
        try { ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host).ToLowerInvariant(); }
        catch (ArgumentException) { throw new FormatException($"{label}: некорректное доменное имя."); }
        if (ascii.Length > 253 || ascii.TrimEnd('.').Split('.').Any(part => part.Length is < 1 or > 63 || !char.IsLetterOrDigit(part[0]) || !char.IsLetterOrDigit(part[^1])))
            throw new FormatException($"{label}: некорректное доменное имя.");
        return ascii;
    }

    private static byte[]? TryBase64(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var value = text.Trim().Replace('-', '+').Replace('_', '/');
        value += new string('=', (4 - value.Length % 4) % 4);
        try { return System.Convert.FromBase64String(value); } catch { return null; }
    }

    private static JsonArray StringArray(IEnumerable<string> values) =>
        new(values.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());

    private static string S(JsonObject? obj, string key) => obj?[key]?.ToString() ?? string.Empty;
    private static int Int(JsonObject obj, string key) => int.TryParse(S(obj, key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : -1;
    private static bool Bool(JsonObject obj, string key) => bool.TryParse(S(obj, key), out var value) && value;
    private static string First(string first, string fallback) => first.Length > 0 ? first : fallback;
}
