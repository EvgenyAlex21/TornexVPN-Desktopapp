using System.Text;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Core;

public static class ProfileParser
{
    private static readonly HashSet<string> Schemes = new(StringComparer.OrdinalIgnoreCase)
        { "vless", "vmess", "trojan", "ss", "socks", "socks5", "hy2", "hysteria2", "tuic", "anytls" };
    private const int MaxProfiles = 2000;
    private const int MaxImportBytes = 1_500_000;

    public static IReadOnlyList<NodeProfile> ParseText(string input)
    {
        var text = input.Trim().TrimStart('\uFEFF').Trim();
        if (text.Length == 0) throw new FormatException("Вставьте ссылку или текст подписки");
        if (Encoding.UTF8.GetByteCount(text) > MaxImportBytes) throw new FormatException("Импорт превышает 1,5 МБ");
        var firstLine = text.Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';'));
        if (string.Equals(firstLine, "[Interface]", StringComparison.OrdinalIgnoreCase))
        {
            var wg = WireGuardConfigParser.Parse(text);
            var peer = wg.Peers[0];
            return [new NodeProfile { Name = $"WireGuard · {peer.EndpointHost}", Protocol = "WireGuard", Host = peer.EndpointHost, Port = peer.EndpointPort, RawConfig = text }];
        }
        if (text.StartsWith('{') || text.StartsWith('[')) return ParseJson(text);
        var lines = text.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';')).ToList();
        if (lines.Count == 1 && !HasScheme(lines[0]))
        {
            var decoded = TryBase64(lines[0]);
            if (decoded is not null)
            {
                var decodedText = Encoding.UTF8.GetString(decoded);
                var decodedLines = decodedText.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';')).ToList();
                if (decodedLines.Count > 0) lines = decodedLines;
            }
        }
        if (lines.Count > MaxProfiles) throw new FormatException($"В одном импорте допускается не более {MaxProfiles} профилей");
        var result = new List<NodeProfile>();
        var errors = new List<string>();
        for (var i = 0; i < lines.Count; i++)
        {
            try { result.Add(ParseLink(lines[i])); }
            catch (Exception ex) { errors.Add($"Строка {i + 1}: {ex.Message}"); }
        }
        if (result.Count == 0) throw new FormatException(errors.FirstOrDefault() ?? "Не найдены поддерживаемые ссылки");
        return result.GroupBy(x => x.RawConfig, StringComparer.Ordinal).Select(g => g.First()).ToList();
    }

    public static NodeProfile ParseLink(string raw)
    {
        var text = raw.Trim();
        var scheme = text.Split("://", 2, StringSplitOptions.None)[0].ToLowerInvariant();
        if (!Schemes.Contains(scheme)) throw new FormatException($"Неподдерживаемая схема: {scheme}");
        if (scheme == "vmess") return ParseVmess(text);
        var normalized = scheme == "ss" ? NormalizeShadowsocks(text) : text;
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri)) throw new FormatException("Не удалось разобрать URI-ссылку");
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port is < 1 or > 65535) throw new FormatException("В ссылке отсутствует корректный адрес сервера или порт");
        var protocol = scheme switch
        {
            "vless" => "VLESS", "trojan" => "Trojan", "ss" => "Shadowsocks", "socks" or "socks5" => "SOCKS5",
            "hy2" or "hysteria2" => "Hysteria2", "tuic" => "TUIC", "anytls" => "AnyTLS", _ => scheme.ToUpperInvariant()
        };
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        if (string.IsNullOrWhiteSpace(name)) name = $"{uri.Host}:{uri.Port}";
        return new NodeProfile { Name = name, Protocol = protocol, Host = uri.Host, Port = uri.Port, RawConfig = text };
    }

    private static NodeProfile ParseVmess(string raw)
    {
        var encoded = raw["vmess://".Length..].Split('#', '?')[0];
        var json = JsonNode.Parse(TryBase64(encoded) ?? throw new FormatException("Некорректная Base64-ссылка VMess"))?.AsObject()
                   ?? throw new FormatException("Некорректный JSON VMess");
        var host = S(json, "add");
        var port = Int(json, "port");
        if (host.Length == 0 || port is < 1 or > 65535 || S(json, "id").Length == 0) throw new FormatException("В VMess отсутствуют обязательные параметры");
        var name = S(json, "ps");
        return new NodeProfile { Name = name.Length == 0 ? $"{host}:{port}" : name, Protocol = "VMess", Host = host, Port = port, RawConfig = raw };
    }

    private static IReadOnlyList<NodeProfile> ParseJson(string text)
    {
        JsonNode root;
        try { root = JsonNode.Parse(text) ?? throw new FormatException("Пустой JSON"); }
        catch (System.Text.Json.JsonException ex) { throw new FormatException("Некорректный JSON: " + ex.Message); }
        var profiles = new List<NodeProfile>();
        if (root is JsonArray array)
        {
            if (array.Count is < 1 or > MaxProfiles) throw new FormatException("JSON-массив должен содержать от 1 до 2000 элементов");
            foreach (var item in array) profiles.Add(NodeFromJson(item?.AsObject() ?? throw new FormatException("Элемент JSON должен быть объектом"), "JSON profile"));
        }
        else if (root is JsonObject obj && obj["configs"] is JsonArray configs)
        {
            if (configs.Count is < 1 or > MaxProfiles) throw new FormatException("configs должен содержать от 1 до 2000 элементов");
            foreach (var item in configs) profiles.Add(NodeFromJson(item?.AsObject() ?? throw new FormatException("Элемент configs должен быть объектом"), "JSON profile"));
        }
        else profiles.Add(NodeFromJson(root.AsObject(), "Пользовательский JSON"));
        return profiles.GroupBy(x => x.RawConfig, StringComparer.Ordinal).Select(g => g.First()).ToList();
    }

    private static NodeProfile NodeFromJson(JsonObject obj, string fallback)
    {
        var containsXrayOutbound = obj["outbounds"] is JsonArray xrayItems &&
            xrayItems.OfType<JsonObject>().Any(item => item.ContainsKey("protocol") && !item.ContainsKey("type"));
        if (containsXrayOutbound)
        {
            if (XrayCoreConfigBuilder.RequiresXrayJsonConfig(obj))
            {
                var nativeOutbound = obj["outbounds"]!.AsArray().OfType<JsonObject>()
                    .FirstOrDefault(item => item["protocol"] is not null && item["protocol"]?.ToString() is not ("freedom" or "blackhole" or "dns" or "loopback"));
                var settings = nativeOutbound?["settings"] as JsonObject;
                var vnext = settings?["vnext"]?[0] as JsonObject;
                var server = vnext?["address"]?.ToString() ?? settings?["servers"]?[0]?["address"]?.ToString() ?? string.Empty;
                var portText = vnext?["port"]?.ToString() ?? settings?["servers"]?[0]?["port"]?.ToString();
                var xrayJsonName = S(obj, "remarks");
                if (xrayJsonName.Length == 0) xrayJsonName = S(obj, "name");
                if (xrayJsonName.Length == 0) xrayJsonName = "Xray JSON";
                var xrayJsonPort = int.TryParse(portText, out var parsedXrayPort) ? parsedXrayPort : 0;
                return new NodeProfile { Name = xrayJsonName, Protocol = "Xray JSON", Host = server, Port = xrayJsonPort, RawConfig = obj.ToJsonString() };
            }
            var converted = XrayJsonConfigConverter.Convert(obj);
            var convertedOutbound = converted["outbounds"]?.AsArray().OfType<JsonObject>()
                .FirstOrDefault(item => S(item, "type") is not ("direct" or "block"));
            if (convertedOutbound is null) throw new FormatException("После конвертации Xray не найден VPN-outbound.");
            var xrayHost = S(convertedOutbound, "server");
            var xrayPort = Int(convertedOutbound, "server_port");
            var xrayName = S(obj, "remarks");
            if (xrayName.Length == 0) xrayName = S(obj, "name");
            if (xrayName.Length == 0) xrayName = S(convertedOutbound, "tag");
            if (xrayName.Length == 0) xrayName = "Xray JSON";
            return new NodeProfile { Name = xrayName, Protocol = "JSON", Host = xrayHost, Port = xrayPort, RawConfig = converted.ToJsonString() };
        }
        var outbound = obj["outbounds"] is JsonArray outbounds
            ? outbounds.OfType<JsonObject>().FirstOrDefault(o => !new[] { "direct", "block", "dns", "selector", "urltest" }.Contains(S(o, "type")))
                ?? outbounds.OfType<JsonObject>().FirstOrDefault(o => S(o, "type") is "selector" or "urltest")
            : obj;
        if (outbound is null || S(outbound, "type").Length == 0) throw new FormatException("Не найден поддерживаемый sing-box outbound");
        var host = S(outbound, "server");
        var port = Int(outbound, "server_port");
        var name = S(obj, "name");
        if (name.Length == 0) name = S(obj, "remarks");
        if (name.Length == 0) name = S(outbound, "tag");
        if (name.Length == 0) name = fallback;
        return new NodeProfile { Name = name, Protocol = "JSON", Host = host, Port = port, RawConfig = obj.ToJsonString() };
    }

    public static Dictionary<string, string> Query(Uri uri)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            var key = Decode(pair[0]);
            result[key] = pair.Length > 1 ? Decode(pair[1]) : "";
        }
        return result;
    }

    public static string Decode(string value) => Uri.UnescapeDataString(value.Replace("+", "%2B"));
    public static byte[]? TryBase64(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var normalized = value.Trim().Replace('-', '+').Replace('_', '/');
        normalized += new string('=', (4 - normalized.Length % 4) % 4);
        try { return Convert.FromBase64String(normalized); } catch { return null; }
    }

    private static string NormalizeShadowsocks(string raw)
    {
        var body = raw["ss://".Length..];
        var fragment = body.IndexOf('#');
        var frag = fragment >= 0 ? body[fragment..] : "";
        var noFrag = fragment >= 0 ? body[..fragment] : body;
        var queryAt = noFrag.IndexOf('?');
        var query = queryAt >= 0 ? noFrag[queryAt..] : "";
        var authority = queryAt >= 0 ? noFrag[..queryAt] : noFrag;
        if (!authority.Contains('@'))
        {
            var decoded = TryBase64(authority) ?? throw new FormatException("Некорректная Base64-строка Shadowsocks");
            return "ss://" + Encoding.UTF8.GetString(decoded) + query + frag;
        }
        var user = authority[..authority.IndexOf('@')];
        if (!Decode(user).Contains(':'))
        {
            var decoded = TryBase64(user) ?? throw new FormatException("Некорректные данные авторизации Shadowsocks");
            return "ss://" + Encoding.UTF8.GetString(decoded) + "@" + authority[(authority.IndexOf('@') + 1)..] + query + frag;
        }
        return raw;
    }

    private static bool HasScheme(string line) => Schemes.Contains(line.Split("://", 2, StringSplitOptions.None)[0]);
    private static string S(JsonNode? n, string key) => n is JsonObject o ? o[key]?.ToString() ?? "" : "";
    private static int Int(JsonNode? n, string key) => int.TryParse(S(n, key), out var value) ? value : n is JsonObject o && o[key] is JsonValue v && v.TryGetValue<int>(out var i) ? i : 0;
}
