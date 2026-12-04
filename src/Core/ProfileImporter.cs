using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core;

/// <summary>Import layer for the profile URI formats used by the Android client.</summary>
public static class ProfileImporter
{
    private const int MaxBytes = 1_500_000;
    private const int MaxProfiles = 2_000;
    private static readonly HashSet<string> Schemes = new(StringComparer.OrdinalIgnoreCase)
    { "vless", "vmess", "trojan", "ss", "socks", "socks5", "hy2", "hysteria2", "tuic", "anytls" };

    public static List<NodeProfile> ParseText(string input)
    {
        var text = input.Trim().TrimStart('\uFEFF').Trim();
        if (string.IsNullOrWhiteSpace(text)) throw new FormatException("Вставьте ссылку, JSON или содержимое подписки.");
        if (Encoding.UTF8.GetByteCount(text) > MaxBytes) throw new FormatException("Импортируемый текст превышает лимит 1,5 МБ.");

        if (text.StartsWith('{') || text.StartsWith('[')) return ParseJson(text);
        if (text.StartsWith("[Interface]", StringComparison.OrdinalIgnoreCase))
            return [ParseWireGuard(text)];

        var lines = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';')).ToList();
        if (lines.Count == 1 && !HasScheme(lines[0]))
        {
            var decoded = TryBase64(lines[0]);
            if (decoded is not null)
            {
                var candidate = Encoding.UTF8.GetString(decoded).Trim();
                if (candidate.Contains("://") || candidate.StartsWith('{') || candidate.StartsWith('['))
                    lines = candidate.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                        .Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';')).ToList();
            }
        }
        if (lines.Count > MaxProfiles) throw new FormatException($"В одном импорте допускается не более {MaxProfiles} профилей.");

        var result = new List<NodeProfile>();
        var errors = new List<string>();
        for (var index = 0; index < lines.Count; index++)
        {
            try { result.Add(ParseLink(lines[index])); }
            catch (Exception ex) { errors.Add($"Строка {index + 1}: {ex.Message}"); }
        }
        if (result.Count == 0) throw new FormatException(errors.FirstOrDefault() ?? "Поддерживаемые конфигурации не найдены.");
        return result.GroupBy(x => x.RawConfig, StringComparer.Ordinal).Select(x => x.First()).ToList();
    }

    public static NodeProfile ParseLink(string raw)
    {
        var link = raw.Trim();
        var separator = link.IndexOf("://", StringComparison.Ordinal);
        if (separator <= 0) throw new FormatException("Некорректная ссылка: отсутствует схема.");
        var scheme = link[..separator].ToLowerInvariant();
        if (!Schemes.Contains(scheme)) throw new FormatException($"Неподдерживаемая схема: {scheme}.");
        return scheme == "vmess" ? ParseVmess(link) : ParseUri(link, scheme);
    }

    private static List<NodeProfile> ParseJson(string text)
    {
        var root = JsonNode.Parse(text) ?? throw new FormatException("JSON пустой.");
        if (root is JsonArray array)
        {
            if (array.Count is < 1 or > MaxProfiles) throw new FormatException("JSON-массив должен содержать от 1 до 2000 профилей.");
            return array.Select((node, i) => NodeFromJson(node as JsonObject ?? throw new FormatException($"JSON-профиль {i + 1} должен быть объектом."), $"JSON-профиль {i + 1}")).ToList();
        }
        var obj = (JsonObject)root;
        if (obj["configs"] is JsonArray configs)
        {
            if (configs.Count is < 1 or > MaxProfiles) throw new FormatException("configs должен содержать от 1 до 2000 профилей.");
            return configs.Select((node, i) => NodeFromJson(node as JsonObject ?? throw new FormatException($"configs[{i}] должен быть объектом."), $"JSON-профиль {i + 1}")).ToList();
        }
        if (XrayConfigConverter.IsXray(obj)) return [XrayConfigConverter.Convert(obj)];
        if (obj["protocol"] is JsonValue && obj["settings"] is JsonObject)
            throw new NotSupportedException("Обнаружен одиночный Xray outbound. Импортируйте полный Xray client JSON с массивом outbounds.");
        return [NodeFromJson(obj, "Пользовательская JSON-конфигурация")];
    }

    private static NodeProfile NodeFromJson(JsonObject source, string fallbackName)
    {
        JsonObject config;
        if (source["outbounds"] is JsonArray || source["endpoints"] is JsonArray)
        {
            config = (JsonObject)source.DeepClone();
            if (config["inbounds"] is not JsonArray) config["inbounds"] = new JsonArray();
            var outbounds = config["outbounds"] as JsonArray ?? new JsonArray();
            var candidate = outbounds.OfType<JsonObject>().FirstOrDefault(o => !new[] { "direct", "block", "dns" }.Contains((string?)o["type"] ?? "", StringComparer.OrdinalIgnoreCase));
            var endpoint = (config["endpoints"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
            if (candidate is null && endpoint is null)
                throw new FormatException("В sing-box JSON отсутствует VPN-outbound или endpoint.");
            var primary = candidate ?? endpoint;
            var name = (string?)config["remarks"] ?? (string?)config["name"] ?? (string?)primary?["tag"] ?? fallbackName;
            var (host, port) = ReadEndpoint(primary);
            return MakeNode(name, (string?)primary?["type"] ?? "JSON", host, port, config);
        }

        if (source["type"] is JsonValue && source["server"] is JsonValue)
        {
            var outbound = (JsonObject)source.DeepClone();
            outbound["tag"] ??= "proxy";
            config = NewConfig(outbound);
            var (host, port) = ReadEndpoint(outbound);
            return MakeNode((string?)source["tag"] ?? $"{host}:{port}", (string?)source["type"] ?? "JSON", host, port, config);
        }
        throw new FormatException("JSON не похож на sing-box config или outbound.");
    }

    private static NodeProfile ParseWireGuard(string text)
    {
        var interfaceValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var peers = new List<Dictionary<string, string>>();
        Dictionary<string, string>? current = null;
        foreach (var rawLine in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var section = line[1..^1].Trim();
                current = section.Equals("Interface", StringComparison.OrdinalIgnoreCase)
                    ? interfaceValues
                    : section.Equals("Peer", StringComparison.OrdinalIgnoreCase) ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) : null;
                if (section.Equals("Peer", StringComparison.OrdinalIgnoreCase)) peers.Add(current!);
                continue;
            }
            var equals = line.IndexOf('=');
            if (equals <= 0 || current is null) continue;
            var key = line[..equals].Trim();
            var value = line[(equals + 1)..].Split('#', 2)[0].Trim();
            current[key] = value;
        }

        string Required(Dictionary<string, string> source, string key)
        {
            if (!source.TryGetValue(key, out var value) || string.IsNullOrWhiteSpace(value))
                throw new FormatException($"WireGuard: отсутствует обязательный параметр {key}.");
            return value;
        }

        var privateKey = Required(interfaceValues, "PrivateKey");
        var addresses = SplitCsv(Required(interfaceValues, "Address"));
        var mtu = interfaceValues.TryGetValue("MTU", out var mtuText) && int.TryParse(mtuText, out var parsedMtu) ? Math.Clamp(parsedMtu, 576, 9000) : 1408;
        if (peers.Count == 0) throw new FormatException("WireGuard: не найдена секция [Peer].");

        var peersJson = new JsonArray();
        string? endpointHost = null;
        var endpointPort = 0;
        foreach (var peer in peers)
        {
            var (host, port) = ParseHostPort(Required(peer, "Endpoint"));
            endpointHost ??= host;
            if (endpointPort == 0) endpointPort = port;
            var peerObject = new JsonObject
            {
                ["address"] = host,
                ["port"] = port,
                ["public_key"] = Required(peer, "PublicKey"),
                ["allowed_ips"] = new JsonArray(SplitCsv(Required(peer, "AllowedIPs")).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray())
            };
            if (peer.TryGetValue("PresharedKey", out var preshared) && !string.IsNullOrWhiteSpace(preshared)) peerObject["pre_shared_key"] = preshared;
            if (peer.TryGetValue("PersistentKeepalive", out var keepalive) && int.TryParse(keepalive, out var seconds) && seconds > 0) peerObject["persistent_keepalive_interval"] = seconds;
            peersJson.Add(peerObject);
        }

        var endpoint = new JsonObject
        {
            ["type"] = "wireguard", ["tag"] = "proxy", ["system"] = false,
            ["address"] = new JsonArray(addresses.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()),
            ["private_key"] = privateKey, ["mtu"] = mtu, ["peers"] = peersJson
        };
        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    new JsonObject { ["type"] = "https", ["tag"] = "remote", ["server"] = "1.1.1.1", ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }, ["detour"] = "proxy" },
                    new JsonObject { ["type"] = "local", ["tag"] = "local" }
                },
                ["final"] = "remote", ["strategy"] = "prefer_ipv4"
            },
            ["inbounds"] = new JsonArray(new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["address"] = new JsonArray("172.19.0.1/30", "fdfe:dcba:9876::1/126"), ["mtu"] = 1400, ["auto_route"] = true, ["strict_route"] = true, ["dns_mode"] = "hijack" }),
            ["outbounds"] = new JsonArray(new JsonObject { ["type"] = "direct", ["tag"] = "direct" }, new JsonObject { ["type"] = "block", ["tag"] = "block" }),
            ["endpoints"] = new JsonArray(endpoint),
            ["route"] = new JsonObject { ["auto_detect_interface"] = true, ["final"] = "proxy" }
        };
        if (interfaceValues.TryGetValue("DNS", out var dnsValue))
        {
            var servers = SplitCsv(dnsValue);
            // Interface DNS is retained as metadata for a future per-profile DNS chooser; the secure default remains DoH.
            config["remarks"] = "WireGuard · DNS " + string.Join(", ", servers);
        }
        var name = interfaceValues.GetValueOrDefault("Name", $"WireGuard · {endpointHost}:{endpointPort}");
        return MakeNode(name, "WireGuard", endpointHost ?? "", endpointPort, config);
    }

    private static List<string> SplitCsv(string value) => value.Split(',', StringSplitOptions.RemoveEmptyEntries)
        .Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static (string Host, int Port) ParseHostPort(string value)
    {
        value = value.Trim();
        string host; string portText;
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            if (close <= 1 || close + 2 >= value.Length || value[close + 1] != ':') throw new FormatException($"Некорректный WireGuard Endpoint: {value}");
            host = value[1..close]; portText = value[(close + 2)..];
        }
        else
        {
            var colon = value.LastIndexOf(':');
            if (colon <= 0 || value[..colon].Contains(':')) throw new FormatException($"IPv6 Endpoint должен быть заключён в квадратные скобки: {value}");
            host = value[..colon]; portText = value[(colon + 1)..];
        }
        if (!int.TryParse(portText, out var port) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(host))
            throw new FormatException($"Некорректный WireGuard Endpoint: {value}");
        return (host, port);
    }

    private static NodeProfile ParseVmess(string link)
    {
        var encoded = link["vmess://".Length..].Split('#', '?')[0];
        var bytes = TryBase64(encoded) ?? throw new FormatException("Некорректная Base64-ссылка VMess.");
        var vmess = JsonNode.Parse(Encoding.UTF8.GetString(bytes)) as JsonObject ?? throw new FormatException("VMess-профиль не содержит JSON-объект.");
        var host = (string?)vmess["add"] ?? "";
        var port = ParsePort((string?)vmess["port"] ?? vmess["port"]?.ToJsonString() ?? "");
        var uuid = (string?)vmess["id"] ?? "";
        if (host.Length == 0 || port == 0 || uuid.Length == 0) throw new FormatException("В VMess отсутствует адрес, порт или UUID.");

        var outbound = new JsonObject
        {
            ["type"] = "vmess", ["tag"] = "proxy", ["server"] = host, ["server_port"] = port,
            ["uuid"] = uuid, ["alter_id"] = TryInt(vmess["aid"], 0),
            ["security"] = (string?)vmess["scy"] ?? "auto"
        };
        AttachVmessTls(outbound, vmess);
        AttachVmessTransport(outbound, vmess);
        var config = NewConfig(outbound);
        var name = (string?)vmess["ps"] ?? $"{host}:{port}";
        return MakeNode(name, "VMess", host, port, config);
    }

    private static NodeProfile ParseUri(string link, string scheme)
    {
        if (scheme == "ss") link = NormalizeShadowsocks(link);
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri)) throw new FormatException("Не удалось разобрать URI-ссылку.");
        var host = uri.Host.Trim('[', ']');
        var port = uri.Port;
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535) throw new FormatException("В ссылке отсутствует корректный адрес сервера или порт.");
        var query = ParseQuery(uri.Query);
        var user = Uri.UnescapeDataString(uri.UserInfo ?? "");
        var name = uri.Fragment.Length > 1 ? Uri.UnescapeDataString(uri.Fragment[1..]) : $"{host}:{port}";

        var type = scheme switch
        {
            "socks" or "socks5" => "socks",
            "hy2" or "hysteria2" => "hysteria2",
            _ => scheme
        };
        var outbound = new JsonObject { ["type"] = type, ["tag"] = "proxy", ["server"] = host, ["server_port"] = port };

        switch (scheme)
        {
            case "vless":
            case "vmess":
                outbound["uuid"] = user.Split(':')[0];
                outbound["encryption"] = query.GetValueOrDefault("encryption", "none");
                if (query.TryGetValue("flow", out var flow) && !string.IsNullOrWhiteSpace(flow)) outbound["flow"] = flow;
                AttachTls(outbound, query, scheme == "vless");
                AttachTransport(outbound, query);
                break;
            case "trojan":
            case "anytls":
            case "hysteria2":
                var secret = user;
                if (secret.Contains(':') && scheme == "hysteria2") secret = secret[(secret.IndexOf(':') + 1)..];
                outbound["password"] = query.GetValueOrDefault("password", secret);
                if (scheme is "trojan" or "anytls" or "hysteria2") AttachTls(outbound, query, false);
                if (scheme == "hysteria2")
                {
                    if (query.TryGetValue("obfs", out var obfs) && obfs.Length > 0)
                        outbound["obfs"] = new JsonObject { ["type"] = obfs, ["password"] = query.GetValueOrDefault("obfs-password", "") };
                    if (query.TryGetValue("upmbps", out var up) && int.TryParse(up, out var upVal)) outbound["up_mbps"] = upVal;
                    if (query.TryGetValue("downmbps", out var down) && int.TryParse(down, out var downVal)) outbound["down_mbps"] = downVal;
                }
                break;
            case "ss":
                var credentials = user;
                if (!credentials.Contains(':')) throw new FormatException("В Shadowsocks не указан метод шифрования и пароль.");
                outbound["method"] = credentials[..credentials.IndexOf(':')];
                outbound["password"] = credentials[(credentials.IndexOf(':') + 1)..];
                break;
            case "socks":
            case "socks5":
                if (user.Contains(':'))
                {
                    outbound["username"] = user[..user.IndexOf(':')];
                    outbound["password"] = user[(user.IndexOf(':') + 1)..];
                }
                break;
            case "tuic":
                var parts = user.Split(':', 2);
                if (parts.Length != 2) throw new FormatException("В TUIC должны быть указаны UUID и пароль.");
                outbound["uuid"] = parts[0];
                outbound["password"] = parts[1];
                outbound["congestion_control"] = query.GetValueOrDefault("congestion_control", "bbr");
                outbound["udp_relay_mode"] = query.GetValueOrDefault("udp_relay_mode", "native");
                outbound["zero_rtt_handshake"] = query.GetValueOrDefault("zero_rtt_handshake", "false").Equals("true", StringComparison.OrdinalIgnoreCase);
                AttachTls(outbound, query, false);
                break;
        }

        var config = NewConfig(outbound);
        return MakeNode(name, type.ToUpperInvariant(), host, port, config);
    }

    private static JsonObject NewConfig(JsonObject proxy) => new()
    {
        ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
        ["dns"] = new JsonObject
        {
            ["servers"] = new JsonArray
            {
                new JsonObject { ["type"] = "https", ["tag"] = "remote", ["server"] = "1.1.1.1", ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "cloudflare-dns.com" }, ["detour"] = "proxy" },
                new JsonObject { ["type"] = "local", ["tag"] = "local" }
            },
            ["final"] = "remote",
            ["strategy"] = "prefer_ipv4"
        },
        ["inbounds"] = new JsonArray
        {
            new JsonObject { ["type"] = "tun", ["tag"] = "tun-in", ["address"] = new JsonArray("172.19.0.1/30", "fdfe:dcba:9876::1/126"), ["mtu"] = 1400, ["auto_route"] = true, ["dns_mode"] = "hijack" }
        },
        ["outbounds"] = new JsonArray
        {
            proxy,
            new JsonObject { ["type"] = "direct", ["tag"] = "direct" },
            new JsonObject { ["type"] = "block", ["tag"] = "block" }
        },
        ["route"] = new JsonObject { ["auto_detect_interface"] = true, ["final"] = "proxy" }
    };

    private static void AttachTls(JsonObject outbound, Dictionary<string, string> q, bool allowReality)
    {
        var security = q.GetValueOrDefault("security", "");
        var tls = security.Equals("tls", StringComparison.OrdinalIgnoreCase) || security.Equals("reality", StringComparison.OrdinalIgnoreCase) || q.ContainsKey("sni") || q.ContainsKey("alpn");
        if (!tls) return;
        var tlsObj = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = q.GetValueOrDefault("sni", q.GetValueOrDefault("host", "")),
            ["insecure"] = q.GetValueOrDefault("allowInsecure", "false").Equals("true", StringComparison.OrdinalIgnoreCase)
        };
        if (q.TryGetValue("alpn", out var alpn)) tlsObj["alpn"] = new JsonArray(alpn.Split(',').Select(x => (JsonNode?)JsonValue.Create(x.Trim())).ToArray());
        if (q.TryGetValue("fp", out var fp) && fp.Length > 0)
            tlsObj["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
        if (allowReality && security.Equals("reality", StringComparison.OrdinalIgnoreCase))
        {
            var publicKey = q.GetValueOrDefault("pbk", "");
            if (publicKey.Length == 0) throw new FormatException("Для VLESS Reality отсутствует параметр pbk (public key).");
            tlsObj["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = publicKey, ["short_id"] = q.GetValueOrDefault("sid", "") };
        }
        outbound["tls"] = tlsObj;
    }

    private static void AttachTransport(JsonObject outbound, Dictionary<string, string> q)
    {
        var network = q.GetValueOrDefault("type", "tcp").ToLowerInvariant();
        var path = q.GetValueOrDefault("path", "/");
        if (network == "ws")
        {
            var headers = new JsonObject();
            if (q.TryGetValue("host", out var host) && host.Length > 0) headers["Host"] = host;
            outbound["transport"] = new JsonObject { ["type"] = "ws", ["path"] = path, ["headers"] = headers };
        }
        else if (network == "grpc") outbound["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = q.GetValueOrDefault("serviceName", path.Trim('/')) };
        else if (network == "httpupgrade") outbound["transport"] = new JsonObject { ["type"] = "httpupgrade", ["host"] = q.GetValueOrDefault("host", ""), ["path"] = path };
        else if (network is not "tcp" and not "raw" and not "") throw new NotSupportedException($"Transport '{network}' пока не поддержан Windows-импортёром.");
    }

    private static void AttachVmessTls(JsonObject outbound, JsonObject vmess)
    {
        var security = ((string?)vmess["tls"] ?? "").ToLowerInvariant();
        if (security is "tls" or "reality")
        {
            var tls = new JsonObject { ["enabled"] = true, ["server_name"] = (string?)vmess["sni"] ?? (string?)vmess["host"] ?? "", ["insecure"] = false };
            if (!string.IsNullOrWhiteSpace((string?)vmess["fp"])) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = (string?)vmess["fp"] };
            outbound["tls"] = tls;
        }
    }

    private static void AttachVmessTransport(JsonObject outbound, JsonObject vmess)
    {
        var network = ((string?)vmess["net"] ?? "tcp").ToLowerInvariant();
        var path = (string?)vmess["path"] ?? "/";
        if (network == "ws")
        {
            var headers = new JsonObject();
            if (!string.IsNullOrWhiteSpace((string?)vmess["host"])) headers["Host"] = (string?)vmess["host"];
            outbound["transport"] = new JsonObject { ["type"] = "ws", ["path"] = path, ["headers"] = headers };
        }
        else if (network == "grpc") outbound["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = path.Trim('/') };
        else if (network is not "tcp" and not "") throw new NotSupportedException($"VMess transport '{network}' пока не поддержан.");
    }

    private static string NormalizeShadowsocks(string link)
    {
        var body = link["ss://".Length..];
        var fragment = body.IndexOf('#');
        var suffix = fragment >= 0 ? body[fragment..] : "";
        var core = fragment >= 0 ? body[..fragment] : body;
        if (core.Contains('@'))
        {
            var at = core.LastIndexOf('@');
            var user = core[..at];
            if (!user.Contains(':'))
            {
                var decoded = TryBase64(user) ?? throw new FormatException("Некорректная Base64-авторизация Shadowsocks.");
                core = Encoding.UTF8.GetString(decoded) + core[at..];
            }
        }
        else
        {
            var decoded = TryBase64(core) ?? throw new FormatException("Некорректная Base64-ссылка Shadowsocks.");
            core = Encoding.UTF8.GetString(decoded);
        }
        return "ss://" + core + suffix;
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = item.Split('=', 2);
            var key = Uri.UnescapeDataString(pair[0].Replace('+', ' '));
            var value = pair.Length > 1 ? Uri.UnescapeDataString(pair[1].Replace('+', ' ')) : "";
            result[key] = value;
        }
        return result;
    }

    private static (string Host, int Port) ReadEndpoint(JsonObject? outbound)
    {
        if (outbound is null) return ("", 0);
        var host = (string?)outbound["server"] ?? "";
        var port = TryInt(outbound["server_port"], 0);
        if ((string?)outbound["type"] == "wireguard" && outbound["peers"] is JsonArray peers && peers.OfType<JsonObject>().FirstOrDefault() is { } peer)
        {
            host = (string?)peer["address"] ?? host;
            port = TryInt(peer["port"], port);
        }
        return (host, port);
    }

    private static NodeProfile MakeNode(string name, string protocol, string host, int port, JsonObject config)
    {
        var raw = config.ToJsonString(new JsonSerializerOptions { WriteIndented = false });
        if (Encoding.UTF8.GetByteCount(raw) > 1_048_576) throw new FormatException("Одна JSON-конфигурация превышает 1 МиБ.");
        return new NodeProfile { Name = string.IsNullOrWhiteSpace(name) ? $"{host}:{port}" : name.Trim()[..Math.Min(name.Trim().Length, 256)], Protocol = protocol, Host = host, Port = port, RawConfig = raw };
    }

    private static bool HasScheme(string line) => line.Contains("://", StringComparison.Ordinal) && Schemes.Contains(line[..line.IndexOf("://", StringComparison.Ordinal)]);
    private static byte[]? TryBase64(string text)
    {
        var clean = text.Trim().Replace('-', '+').Replace('_', '/');
        clean = clean.PadRight(clean.Length + (4 - clean.Length % 4) % 4, '=');
        try { return Convert.FromBase64String(clean); } catch { return null; }
    }
    private static int ParsePort(string s) => int.TryParse(s.Trim('"'), out var p) && p is >= 1 and <= 65535 ? p : 0;
    private static int TryInt(JsonNode? n, int fallback) => int.TryParse(n?.ToString(), out var value) ? value : fallback;
}
