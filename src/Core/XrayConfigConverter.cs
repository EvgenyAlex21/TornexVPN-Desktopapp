using System.Net;
using System.Text.Json.Nodes;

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
        if (source["inbounds"] is JsonArray inbounds && inbounds.Count > 0)
            throw new NotSupportedException("Входящие Xray inbounds не переносятся в клиентский профиль. Импортируйте только исходящие узлы.");
        foreach (var key in new[] { "dns", "policy", "stats", "api", "metrics", "fakedns", "reverse", "observatory", "burstObservatory" })
            if (IsNonEmpty(source[key])) throw new NotSupportedException($"Xray JSON содержит глобальный раздел '{key}', который нельзя безопасно перенести в клиентский профиль.");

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

        var route = new JsonObject { ["auto_detect_interface"] = true, ["final"] = proxyTag };
        var routing = source["routing"] as JsonObject;
        if (routing is not null)
        {
            RejectUnknownNonEmpty(routing, ["domainStrategy", "rules", "balancers"], "Xray routing");
            var strategy = (string?)routing["domainStrategy"];
            if (!string.IsNullOrWhiteSpace(strategy) && !strategy.Equals("AsIs", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException($"Xray routing.domainStrategy='{strategy}' пока не поддерживается.");
            if (routing["balancers"] is JsonArray balancers && balancers.Count > 0)
                throw new NotSupportedException("Xray balancers не поддерживаются; импортируйте отдельные узлы вместо балансировщика.");
            route["rules"] = ConvertRoutingRules(routing["rules"] as JsonArray, tags);
        }

        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    new JsonObject { ["type"] = "https", ["tag"] = "remote", ["server"] = "1.1.1.1", ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }, ["detour"] = proxyTag },
                    new JsonObject { ["type"] = "local", ["tag"] = "local" }
                },
                ["final"] = "remote", ["strategy"] = "prefer_ipv4"
            },
            ["inbounds"] = new JsonArray(new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["address"] = new JsonArray("172.19.0.1/30", "fdfe:dcba:9876::1/126"), ["mtu"] = 1400, ["auto_route"] = true, ["dns_mode"] = "hijack" }),
            ["outbounds"] = converted,
            ["route"] = route
        };
        var displayName = (string?)source["remarks"] ?? (string?)source["name"] ?? $"{protocol} · {host}:{port}";
        return new NodeProfile { Name = displayName, Protocol = protocol, Host = host, Port = port, RawConfig = config.ToJsonString() };
    }

    private static JsonObject? ConvertOutbound(JsonObject source, int index, out string host, out int port, out string protocolLabel)
    {
        host = ""; port = 0;
        var protocol = ((string?)source["protocol"] ?? "").Trim().ToLowerInvariant();
        protocolLabel = protocol.ToUpperInvariant();
        var tag = ((string?)source["tag"] ?? "").Trim();
        if (tag.Length == 0) tag = $"xray-{index}";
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
        var outbound = new JsonObject { ["type"] = protocol, ["tag"] = tag };
        if (protocol is "vless" or "vmess")
        {
            RejectUnknownNonEmpty(settings, ["vnext"], $"Xray outbound '{tag}'.settings");
            var servers = settings["vnext"] as JsonArray ?? throw new FormatException($"В Xray '{protocol}' outbound '{tag}' отсутствует vnext.");
            if (servers.Count != 1) throw new NotSupportedException($"Xray outbound '{tag}': поддерживается один vnext endpoint.");
            var endpoint = servers[0] as JsonObject ?? throw new FormatException("Xray vnext endpoint должен быть объектом.");
            RejectUnknownNonEmpty(endpoint, ["address", "port", "users"], $"Xray outbound '{tag}'.vnext[0]");
            host = ValidateHost((string?)endpoint["address"] ?? "", tag);
            port = ReadPort(endpoint["port"]);
            var users = endpoint["users"] as JsonArray ?? throw new FormatException($"В Xray outbound '{tag}' отсутствует users.");
            if (users.Count != 1) throw new NotSupportedException($"Xray outbound '{tag}': поддерживается один user на endpoint.");
            var user = users[0] as JsonObject ?? throw new FormatException("Xray user должен быть объектом.");
            RejectUnknownNonEmpty(user, ["id", "encryption", "flow", "level", "security", "alterId"], "Xray user");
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
            host = ValidateHost((string?)endpoint["address"] ?? "", tag); port = ReadPort(endpoint["port"]);
            outbound["server"] = host; outbound["server_port"] = port;
            if (protocol == "trojan") outbound["password"] = RequiredString(endpoint, "password");
            else if (protocol == "shadowsocks")
            {
                outbound["method"] = RequiredString(endpoint, "method");
                outbound["password"] = RequiredString(endpoint, "password");
            }
            else if (endpoint["users"] is JsonArray users && users.Count > 0)
            {
                if (users.Count != 1) throw new NotSupportedException("Xray SOCKS: поддерживается один пользователь.");
                var user = users[0] as JsonObject ?? throw new FormatException("Xray SOCKS user должен быть объектом.");
                RejectUnknownNonEmpty(user, ["user", "pass"], "Xray SOCKS user");
                if (!string.IsNullOrWhiteSpace((string?)user["user"])) outbound["username"] = (string?)user["user"];
                if (!string.IsNullOrWhiteSpace((string?)user["pass"])) outbound["password"] = (string?)user["pass"];
            }
        }
        AttachStreamSettings(outbound, source["streamSettings"] as JsonObject, host);
        return outbound;
    }

    private static void AttachStreamSettings(JsonObject outbound, JsonObject? stream, string server)
    {
        if (stream is null) return;
        RejectUnknownNonEmpty(stream, ["network", "security", "tcpSettings", "wsSettings", "grpcSettings", "httpSettings", "h2Settings", "tlsSettings", "realitySettings"], "Xray streamSettings");
        var network = ((string?)stream["network"] ?? "tcp").ToLowerInvariant();
        switch (network)
        {
            case "tcp": case "raw":
                if (stream["tcpSettings"] is JsonObject tcp)
                {
                    RejectUnknownNonEmpty(tcp, ["header"], "Xray tcpSettings");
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
                var transport = new JsonObject { ["type"] = "ws" };
                if (!string.IsNullOrWhiteSpace((string?)ws["path"])) transport["path"] = (string?)ws["path"];
                if (ws["headers"] is JsonObject headers)
                {
                    RejectUnknownNonEmpty(headers, ["Host"], "Xray wsSettings.headers");
                    var host = (string?)headers["Host"];
                    if (!string.IsNullOrWhiteSpace(host)) transport["headers"] = new JsonObject { ["Host"] = host };
                }
                outbound["transport"] = transport;
                break;
            case "grpc":
                var grpc = stream["grpcSettings"] as JsonObject ?? new JsonObject();
                RejectUnknownNonEmpty(grpc, ["serviceName", "authority"], "Xray grpcSettings");
                if (!string.IsNullOrWhiteSpace((string?)grpc["authority"])) throw new NotSupportedException("Xray gRPC authority пока не поддерживается.");
                outbound["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = (string?)grpc["serviceName"] ?? "" };
                break;
            case "http": case "h2":
                if (stream["httpSettings"] is JsonObject && stream["h2Settings"] is JsonObject) throw new FormatException("Xray одновременно задаёт httpSettings и h2Settings.");
                var http = stream["httpSettings"] as JsonObject ?? stream["h2Settings"] as JsonObject ?? new JsonObject();
                RejectUnknownNonEmpty(http, ["path", "host"], "Xray httpSettings");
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

        var security = ((string?)stream["security"] ?? "").ToLowerInvariant();
        if (security is "" or "none") return;
        if (security == "tls")
        {
            var tlsSettings = stream["tlsSettings"] as JsonObject ?? new JsonObject();
            RejectUnknownNonEmpty(tlsSettings, ["allowInsecure", "serverName", "alpn", "utlsSettings"], "Xray tlsSettings");
            if ((bool?)tlsSettings["allowInsecure"] == true) throw new NotSupportedException($"Xray TLS для '{server}' отключает проверку сертификата; импорт остановлен.");
            var serverName = ValidateHost((string?)tlsSettings["serverName"] ?? server, "TLS serverName");
            var tls = new JsonObject { ["enabled"] = true, ["server_name"] = serverName, ["insecure"] = false };
            if (tlsSettings["alpn"] is JsonArray alpn) tls["alpn"] = alpn.DeepClone();
            if (tlsSettings["utlsSettings"] is JsonObject utls)
            {
                RejectUnknownNonEmpty(utls, ["fingerprint"], "Xray tlsSettings.utlsSettings");
                var fp = (string?)utls["fingerprint"];
                if (!string.IsNullOrWhiteSpace(fp)) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
            }
            outbound["tls"] = tls;
            return;
        }
        if (security == "reality")
        {
            var reality = stream["realitySettings"] as JsonObject ?? throw new FormatException($"В Xray Reality для '{server}' отсутствует realitySettings.");
            RejectUnknownNonEmpty(reality, ["publicKey", "shortId", "fingerprint", "serverName", "show", "spiderX"], "Xray realitySettings");
            if (!string.IsNullOrWhiteSpace((string?)reality["show"]) || !string.IsNullOrWhiteSpace((string?)reality["spiderX"])) throw new NotSupportedException("Xray Reality show/spiderX не переносятся.");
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
        throw new NotSupportedException($"Xray stream security '{security}' не поддерживается.");
    }

    private static JsonArray ConvertRoutingRules(JsonArray? source, HashSet<string> tags)
    {
        var result = new JsonArray();
        if (source is null) return result;
        if (source.Count > 512) throw new FormatException("В Xray routing слишком много правил.");
        for (var index = 0; index < source.Count; index++)
        {
            var rule = source[index] as JsonObject ?? throw new FormatException($"Xray routing.rules[{index}] должен быть объектом.");
            if (((string?)rule["type"] ?? "field") != "field") throw new NotSupportedException("Поддерживаются только Xray routing rules типа field.");
            if (!string.IsNullOrWhiteSpace((string?)rule["balancerTag"])) throw new NotSupportedException("Xray routing balancerTag не поддерживается.");
            RejectUnknownNonEmpty(rule, ["type", "outboundTag", "balancerTag", "inboundTag", "source", "user", "attrs", "network", "protocol", "port", "domain", "ip"], $"Xray routing.rules[{index}]");
            foreach (var key in new[] { "inboundTag", "source", "user", "attrs" })
                if (IsNonEmpty(rule[key])) throw new NotSupportedException($"Xray routing.rules[{index}] содержит неподдерживаемое условие '{key}'.");
            var target = (string?)rule["outboundTag"] ?? "";
            if (!tags.Contains(target)) throw new FormatException($"Xray routing.rules[{index}] ссылается на неизвестный outboundTag '{target}'.");
            var converted = new JsonObject();
            AddStringMatcher(converted, rule["network"], "network");
            AddStringMatcher(converted, rule["protocol"], "protocol");
            AddPortMatcher(converted, rule["port"]);
            AddDomainMatchers(converted, rule["domain"]);
            AddIpMatchers(converted, rule["ip"]);
            if (!converted.Any()) throw new FormatException($"Xray routing.rules[{index}] не содержит условий, которые можно перенести.");
            if (target == "block") converted["action"] = "reject";
            else { converted["action"] = "route"; converted["outbound"] = target; }
            result.Add(converted);
        }
        return result;
    }

    private static void AddStringMatcher(JsonObject target, JsonNode? value, string key)
    {
        if (value is null) return;
        var values = value is JsonArray array ? array.Select(x => x?.ToString() ?? "").ToArray() : [value.ToString()];
        values = values.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (values.Length == 0) return;
        if (key == "network" && values.Any(x => x is not "tcp" and not "udp")) throw new NotSupportedException("Xray network matcher поддерживает только tcp/udp.");
        target[key] = new JsonArray(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    }

    private static void AddPortMatcher(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        var tokens = value.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var ports = new JsonArray(); var ranges = new JsonArray();
        foreach (var token in tokens)
        {
            if (token.Contains('-'))
            {
                var parts = token.Split('-', 2);
                if (!int.TryParse(parts[0], out var start) || !int.TryParse(parts[1], out var end) || start < 1 || end < start || end > 65535) throw new FormatException("Некорректный диапазон портов в Xray routing.");
                ranges.Add($"{start}:{end}");
            }
            else
            {
                if (!int.TryParse(token, out var port) || port is < 1 or > 65535) throw new FormatException("Некорректный порт в Xray routing.");
                ports.Add(port);
            }
        }
        if (ports.Count == 1 && ranges.Count == 0) target["port"] = ports[0]!.DeepClone();
        else
        {
            if (ports.Count > 0) target["port"] = ports;
            if (ranges.Count > 0) target["port_range"] = ranges;
        }
    }

    private static void AddDomainMatchers(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        if (value is not JsonArray domains) throw new FormatException("Xray domain matcher должен быть массивом.");
        var exact = new List<string>(); var suffix = new List<string>(); var keyword = new List<string>(); var regex = new List<string>();
        foreach (var node in domains)
        {
            var item = node?.ToString().Trim() ?? "";
            if (item.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase)) throw new NotSupportedException("Xray geosite-правила требуют geo-базу и пока не переносятся.");
            if (item.StartsWith("full:")) exact.Add(item[5..]);
            else if (item.StartsWith("domain:")) suffix.Add(item[7..]);
            else if (item.StartsWith("keyword:")) keyword.Add(item[8..]);
            else if (item.StartsWith("regexp:")) regex.Add(item[7..]);
            else suffix.Add(item);
        }
        if (exact.Count > 0) target["domain"] = ToArray(exact);
        if (suffix.Count > 0) target["domain_suffix"] = ToArray(suffix);
        if (keyword.Count > 0) target["domain_keyword"] = ToArray(keyword);
        if (regex.Count > 0) target["domain_regex"] = ToArray(regex);
    }

    private static void AddIpMatchers(JsonObject target, JsonNode? value)
    {
        if (value is null) return;
        if (value is not JsonArray ips) throw new FormatException("Xray ip matcher должен быть массивом.");
        var cidrs = new List<string>(); var privateOnly = false;
        foreach (var node in ips)
        {
            var item = node?.ToString() ?? "";
            if (item == "geoip:private") { privateOnly = true; continue; }
            if (item.StartsWith("geoip:") || item.StartsWith("ext:")) throw new NotSupportedException("Xray geoip/ext IP rules требуют geo-базу и пока не переносятся.");
            cidrs.Add(NormalizeCidr(item));
        }
        if (privateOnly) target["ip_is_private"] = true;
        if (cidrs.Count > 0) target["ip_cidr"] = ToArray(cidrs);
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
        var port = int.TryParse(value?.ToString(), out var parsed) ? parsed : 0;
        if (port is < 1 or > 65535) throw new FormatException("Порт Xray должен быть в диапазоне 1–65535.");
        return port;
    }

    private static int ReadInt(JsonNode? value, int fallback) => int.TryParse(value?.ToString(), out var parsed) ? parsed : fallback;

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
