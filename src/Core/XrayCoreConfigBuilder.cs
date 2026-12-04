using System.Text;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Core;

/// <summary>Builds native Xray client configs for transports not supported by the current sing-box engine.</summary>
public static class XrayCoreConfigBuilder
{
    private static readonly HashSet<string> XrayOnlyTransports = new(StringComparer.OrdinalIgnoreCase)
        { "xhttp", "splithttp", "kcp", "mkcp" };

    public static bool RequiresXrayCore(NodeProfile profile)
    {
        if (profile.Protocol.Equals("Xray JSON", StringComparison.OrdinalIgnoreCase)) return true;
        var raw = profile.RawConfig.Trim();
        if (raw.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
        {
            var encoded = raw["vmess://".Length..].Split('#', '?')[0];
            var vmessBytes = ProfileParser.TryBase64(encoded);
            if (vmessBytes is null) return false;
            var json = JsonNode.Parse(Encoding.UTF8.GetString(vmessBytes)) as JsonObject;
            var network = json?["net"]?.ToString() ?? "tcp";
            return XrayOnlyTransports.Contains(network);
        }
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return false;
        var query = ProfileParser.Query(uri);
        var transport = query.GetValueOrDefault("type") ?? query.GetValueOrDefault("network") ?? "tcp";
        return XrayOnlyTransports.Contains(transport);
    }

    public static bool RequiresXrayJsonConfig(JsonObject root)
    {
        if (root["outbounds"] is not JsonArray outbounds) return false;
        foreach (var outbound in outbounds.OfType<JsonObject>())
        {
            if (string.IsNullOrWhiteSpace(outbound["protocol"]?.ToString())) continue;
            var stream = outbound["streamSettings"] as JsonObject;
            var network = stream?["method"]?.ToString();
            if (string.IsNullOrWhiteSpace(network)) network = stream?["network"]?.ToString();
            if (XrayOnlyTransports.Contains(network ?? "tcp")) return true;
        }
        return false;
    }

    public static string Build(NodeProfile profile, int localSocksPort)
    {
        if (localSocksPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(localSocksPort));
        JsonObject root;
        if (profile.Protocol.Equals("Xray JSON", StringComparison.OrdinalIgnoreCase))
        {
            root = JsonNode.Parse(profile.RawConfig)?.AsObject() ?? throw new FormatException("Некорректный Xray JSON.");
            ValidateNativeXrayJson(root);
        }
        else root = BuildFromShareLink(profile.RawConfig);

        root["log"] ??= new JsonObject { ["loglevel"] = "warning" };
        // Never preserve inbound listeners from an imported Xray document. A client profile
        // must not accidentally expose a server port (e.g. 0.0.0.0:443) on the user's PC.
        root["inbounds"] = new JsonArray(new JsonObject
        {
            ["tag"] = "tornex-socks",
            ["listen"] = "127.0.0.1",
            ["port"] = localSocksPort,
            ["protocol"] = "socks",
            ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = true, ["ip"] = "127.0.0.1" },
            ["sniffing"] = new JsonObject { ["enabled"] = true, ["destOverride"] = new JsonArray("http", "tls", "quic") }
        });
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private static JsonObject BuildFromShareLink(string raw)
    {
        if (raw.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase)) return BuildVmess(raw);
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) throw new FormatException("Некорректная Xray-ссылка.");
        var scheme = uri.Scheme.ToLowerInvariant();
        if (scheme is not ("vless" or "trojan")) throw new FormatException($"Xray transport fallback пока поддерживает VLESS/VMess/Trojan; схема {scheme} не поддерживается.");
        var query = ProfileParser.Query(uri);
        var network = query.GetValueOrDefault("type") ?? query.GetValueOrDefault("network") ?? "tcp";
        if (!XrayOnlyTransports.Contains(network)) throw new FormatException("Эта ссылка не требует Xray-core fallback.");
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port is < 1 or > 65535) throw new FormatException("В Xray-ссылке отсутствуют сервер или порт.");

        JsonObject outbound;
        if (scheme == "vless")
        {
            var uuid = ProfileParser.Decode(uri.UserInfo);
            if (!Guid.TryParse(uuid, out _)) throw new FormatException("VLESS UUID некорректен.");
            var user = new JsonObject { ["id"] = uuid, ["encryption"] = query.GetValueOrDefault("encryption") ?? "none" };
            var flow = query.GetValueOrDefault("flow");
            if (!string.IsNullOrWhiteSpace(flow)) user["flow"] = flow;
            outbound = new JsonObject
            {
                ["tag"] = "proxy", ["protocol"] = "vless",
                ["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject { ["address"] = uri.Host, ["port"] = uri.Port, ["users"] = new JsonArray(user) }) }
            };
        }
        else
        {
            var password = ProfileParser.Decode(uri.UserInfo);
            if (password.Length == 0) throw new FormatException("В Trojan-ссылке отсутствует пароль.");
            outbound = new JsonObject
            {
                ["tag"] = "proxy", ["protocol"] = "trojan",
                ["settings"] = new JsonObject { ["servers"] = new JsonArray(new JsonObject { ["address"] = uri.Host, ["port"] = uri.Port, ["password"] = password }) }
            };
        }
        outbound["streamSettings"] = BuildStreamSettings(uri.Host, query, network);
        return MakeRoot(outbound);
    }

    private static JsonObject BuildVmess(string raw)
    {
        var encoded = raw["vmess://".Length..].Split('#', '?')[0];
        var source = JsonNode.Parse(ProfileParser.TryBase64(encoded) ?? throw new FormatException("Некорректная VMess Base64."))?.AsObject()
                     ?? throw new FormatException("Некорректный VMess JSON.");
        string S(string key) => source[key]?.ToString() ?? string.Empty;
        if (!int.TryParse(S("port"), out var port) || port is < 1 or > 65535 || S("add").Length == 0 || !Guid.TryParse(S("id"), out _))
            throw new FormatException("VMess: отсутствуют корректные параметры сервера или UUID.");
        var network = S("net").Length == 0 ? "tcp" : S("net");
        if (!XrayOnlyTransports.Contains(network)) throw new FormatException("Эта VMess-ссылка не требует Xray-core fallback.");
        var user = new JsonObject { ["id"] = S("id"), ["alterId"] = int.TryParse(S("aid"), out var alterId) ? alterId : 0, ["security"] = S("scy").Length == 0 ? "auto" : S("scy") };
        var outbound = new JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = "vmess",
            ["settings"] = new JsonObject { ["vnext"] = new JsonArray(new JsonObject { ["address"] = S("add"), ["port"] = port, ["users"] = new JsonArray(user) }) }
        };
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["type"] = network, ["host"] = S("host"), ["path"] = S("path"), ["mode"] = S("mode"), ["security"] = S("tls"), ["sni"] = S("sni"), ["fp"] = S("fp"), ["alpn"] = S("alpn"), ["headerType"] = S("type"), ["seed"] = S("seed"), ["mtu"] = S("mtu"), ["tti"] = S("tti"), ["extra"] = S("extra")
        };
        outbound["streamSettings"] = BuildStreamSettings(S("add"), query, network);
        return MakeRoot(outbound);
    }

    private static JsonObject BuildStreamSettings(string address, IReadOnlyDictionary<string, string> query, string network)
    {
        var normalizedNetwork = network.Equals("splithttp", StringComparison.OrdinalIgnoreCase) ? "xhttp"
            : network.Equals("kcp", StringComparison.OrdinalIgnoreCase) || network.Equals("mkcp", StringComparison.OrdinalIgnoreCase) ? "mkcp"
            : network.ToLowerInvariant();
        // Xray's current schema calls this field `method`; `network` is a legacy alias.
        var stream = new JsonObject { ["method"] = normalizedNetwork };
        var security = query.GetValueOrDefault("security") ?? "none";
        if (security.Equals("tls", StringComparison.OrdinalIgnoreCase))
        {
            var tls = new JsonObject { ["serverName"] = First(query, "sni", "serverName", "host") is { Length: > 0 } sni ? sni : address, ["allowInsecure"] = false };
            var fp = First(query, "fp", "fingerprint");
            if (fp.Length > 0) tls["fingerprint"] = fp;
            var alpn = First(query, "alpn");
            if (alpn.Length > 0) tls["alpn"] = new JsonArray(alpn.Split(',').Select(x => JsonValue.Create(x.Trim())).ToArray());
            stream["security"] = "tls";
            stream["tlsSettings"] = tls;
        }
        else if (security.Equals("reality", StringComparison.OrdinalIgnoreCase))
        {
            var publicKey = First(query, "pbk", "publicKey");
            var shortId = First(query, "sid", "shortId");
            if (ProfileParser.TryBase64(publicKey)?.Length != 32 || shortId.Length > 16 || shortId.Length % 2 != 0 || shortId.Any(c => !Uri.IsHexDigit(c)))
                throw new FormatException("Xray REALITY требует корректные pbk и sid.");
            stream["security"] = "reality";
            stream["realitySettings"] = new JsonObject
            {
                ["show"] = false,
                ["serverName"] = First(query, "sni", "serverName", "host") is { Length: > 0 } sni ? sni : address,
                ["fingerprint"] = First(query, "fp", "fingerprint") is { Length: > 0 } fp ? fp : "chrome",
                ["publicKey"] = publicKey,
                ["shortId"] = shortId,
                ["spiderX"] = First(query, "spx", "spiderX")
            };
        }
        else if (!string.IsNullOrWhiteSpace(security) && !security.Equals("none", StringComparison.OrdinalIgnoreCase))
            throw new FormatException($"Неподдерживаемый тип Xray security: {security}.");

        if (normalizedNetwork == "xhttp")
        {
            var xhttp = new JsonObject
            {
                ["host"] = First(query, "host", "authority"),
                ["path"] = First(query, "path") is { Length: > 0 } path ? path : "/",
                ["mode"] = First(query, "mode") is { Length: > 0 } mode ? mode : "auto"
            };
            var extra = First(query, "extra");
            if (extra.Length > 0)
            {
                JsonNode? extraNode;
                try { extraNode = JsonNode.Parse(extra); }
                catch (System.Text.Json.JsonException)
                {
                    var decoded = ProfileParser.TryBase64(extra) ?? throw new FormatException("Параметр XHTTP extra должен быть JSON-объектом.");
                    extraNode = JsonNode.Parse(Encoding.UTF8.GetString(decoded));
                }
                if (extraNode is not JsonObject) throw new FormatException("Параметр XHTTP extra должен быть JSON-объектом.");
                xhttp["extra"] = extraNode;
            }
            stream["xhttpSettings"] = xhttp;
        }
        else if (normalizedNetwork == "mkcp")
        {
            var headerType = First(query, "headerType", "type");
            var kcp = new JsonObject
            {
                ["mtu"] = ParseInt(First(query, "mtu"), 1350, 576, 1500),
                ["tti"] = ParseInt(First(query, "tti"), 50, 10, 100),
                ["uplinkCapacity"] = 12,
                ["downlinkCapacity"] = 100,
                ["congestion"] = false,
                ["readBufferSize"] = 2,
                ["writeBufferSize"] = 2,
                ["header"] = new JsonObject { ["type"] = headerType.Length == 0 ? "none" : headerType }
            };
            var seed = First(query, "seed");
            if (seed.Length > 0) kcp["seed"] = seed;
            stream["kcpSettings"] = kcp;
        }
        return stream;
    }

    private static JsonObject MakeRoot(JsonObject outbound) => new()
    {
        ["log"] = new JsonObject { ["loglevel"] = "warning" },
        ["outbounds"] = new JsonArray(outbound, new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" })
    };

    private static void ValidateNativeXrayJson(JsonObject root)
    {
        if (root["outbounds"] is not JsonArray outbounds || outbounds.Count == 0)
            throw new FormatException("Xray JSON должен содержать outbounds.");
        if (root["routing"] is JsonObject routing && routing["rules"] is JsonArray rules)
        {
            foreach (var rule in rules.OfType<JsonObject>())
            {
                var inboundTag = rule["inboundTag"];
                var hasInboundTag = inboundTag is JsonArray inboundTags ? inboundTags.Count > 0
                    : inboundTag is JsonValue value && value.TryGetValue<string>(out var text) && !string.IsNullOrWhiteSpace(text);
                if (hasInboundTag)
                    throw new FormatException("Xray JSON содержит routing.rules.inboundTag. Такие серверные inbound-правила нельзя безопасно перенести в клиентский SOCKS-inbound Tornex.");
            }
        }
        var proxyOutbounds = outbounds.OfType<JsonObject>().Where(x => !new[] { "freedom", "blackhole", "dns", "loopback" }.Contains(x["protocol"]?.ToString(), StringComparer.OrdinalIgnoreCase)).ToList();
        if (proxyOutbounds.Count == 0) throw new FormatException("В Xray JSON не найден прокси outbound.");
        if (proxyOutbounds.All(x => x["protocol"]?.ToString() is not ("vless" or "vmess" or "trojan" or "shadowsocks" or "socks" or "http")))
            throw new FormatException("Xray JSON не содержит известный клиентский outbound.");
    }

    private static string First(IReadOnlyDictionary<string, string> query, params string[] keys)
    {
        foreach (var key in keys) if (query.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value)) return value;
        return string.Empty;
    }
    private static int ParseInt(string value, int fallback, int minimum, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        if (!int.TryParse(value, out var parsed))
            throw new FormatException($"Значение '{value}' должно быть целым числом.");
        if (parsed < minimum || parsed > maximum)
            throw new FormatException($"Значение {parsed} находится вне допустимого диапазона {minimum}–{maximum}.");
        return parsed;
    }

}
