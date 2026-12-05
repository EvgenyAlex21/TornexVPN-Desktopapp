using System.Text;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Core.Engine;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Перенос Android ProfileParser. Профили хранятся ровно так же, как на Android: исходная ссылка (rawConfig),
/// текст WireGuard или JSON с protocol="JSON" — это делает резервные копии .nxb совместимыми в обе стороны.
/// </summary>
public static class ProfileImporter
{
    private const int MaxImportedProfiles = 2_000;
    private static readonly HashSet<string> SupportedSchemes = new(StringComparer.Ordinal)
    { "vless", "vmess", "trojan", "ss", "socks", "socks5", "hy2", "hysteria2", "tuic", "anytls" };

    public static List<NodeProfile> ParseText(string input)
    {
        var text = input.Trim().TrimStart('\uFEFF').Trim();
        if (text.Length == 0) throw new FormatException("Вставьте ссылку или текст подписки");
        if (Encoding.UTF8.GetByteCount(text) > 1_500_000) throw new FormatException("Импортируемый текст превышает лимит 1,5 МБ");

        var firstLine = text.Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';'));
        if (string.Equals(firstLine, "[Interface]", StringComparison.OrdinalIgnoreCase))
        {
            var wireGuard = WireGuardConfigParser.Parse(text);
            var peer = wireGuard.Peers[0];
            return [new NodeProfile { Name = $"WireGuard · {peer.EndpointHost}", Protocol = "WireGuard", Host = peer.EndpointHost, Port = peer.EndpointPort, RawConfig = text }];
        }

        if (text.StartsWith('{') || text.StartsWith('[')) return ParseJsonProfiles(text);

        var lines = SplitLines(text);
        if (lines.Count == 0) throw new FormatException("В подписке нет конфигураций");
        var candidates = lines;
        if (lines.Count == 1 && !HasKnownScheme(lines[0]))
        {
            var decoded = DecodeBase64(lines[0]);
            if (decoded != null) candidates = SplitLines(Encoding.UTF8.GetString(decoded));
        }
        if (candidates.Count > MaxImportedProfiles) throw new FormatException($"В одном импорте допускается не более {MaxImportedProfiles} конфигураций");

        var parsed = new List<NodeProfile>();
        var errors = new List<string>();
        for (var i = 0; i < candidates.Count; i++)
        {
            try { parsed.Add(ParseLink(candidates[i])); }
            catch (Exception ex) { errors.Add($"Строка {i + 1}: {(string.IsNullOrWhiteSpace(ex.Message) ? "не удалось разобрать" : ex.Message)}"); }
        }
        if (parsed.Count == 0) throw new FormatException(errors.FirstOrDefault() ?? "Не найдены поддерживаемые ссылки");
        return parsed.GroupBy(x => x.RawConfig, StringComparer.Ordinal).Select(g => g.First()).ToList();
    }

    private static List<string> SplitLines(string text) =>
        text.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith('#') && !x.StartsWith(';')).ToList();

    private static List<NodeProfile> ParseJsonProfiles(string text)
    {
        var root = JsonNode.Parse(text) ?? throw new FormatException("JSON пустой.");
        JsonArray? configs = root is JsonArray array ? array : (root as JsonObject)?["configs"] as JsonArray;
        if (configs != null)
        {
            if (configs.Count is < 1 or > MaxImportedProfiles)
                throw new FormatException($"JSON-подписка должна содержать от 1 до {MaxImportedProfiles} конфигураций");
            var result = new List<NodeProfile>();
            for (var i = 0; i < configs.Count; i++)
            {
                var item = configs[i] as JsonObject ?? throw new FormatException($"JSON-профиль {i + 1} должен быть объектом");
                result.Add(NodeFromJson(NormalizeJsonProfile(item), $"JSON-профиль {i + 1}"));
            }
            return result.GroupBy(x => x.RawConfig, StringComparer.Ordinal).Select(g => g.First()).ToList();
        }
        var obj = root as JsonObject ?? throw new FormatException("JSON должен быть объектом или массивом конфигураций");
        return [NodeFromJson(NormalizeJsonProfile(obj), "Пользовательская JSON-конфигурация")];
    }

    private static JsonObject NormalizeJsonProfile(JsonObject source)
    {
        if (XrayConfigConverter.IsXray(source))
        {
            var converted = XrayConfigConverter.Convert(source);
            var normalized = JsonNode.Parse(converted.RawConfig) as JsonObject
                ?? throw new FormatException("Не удалось нормализовать Xray JSON в формат sing-box.");
            normalized["remarks"] = converted.Name;
            return normalized;
        }
        if (source.Has("protocol") && source.Has("settings"))
        {
            var wrapped = new JsonObject().Put("outbounds", new JsonArray { source.DeepClone() });
            var converted = XrayConfigConverter.Convert(wrapped);
            var normalized = JsonNode.Parse(converted.RawConfig) as JsonObject
                ?? throw new FormatException("Не удалось нормализовать Xray outbound в формат sing-box.");
            normalized["remarks"] = converted.Name;
            return normalized;
        }
        if (source.Has("type") && source.Has("server"))
        {
            var outbound = (JsonObject)source.DeepClone();
            if (outbound.Str("tag").Trim().Length == 0) outbound.Put("tag", "proxy");
            return new JsonObject()
                .Put("inbounds", new JsonArray { DefaultTunInbound() })
                .Put("outbounds", new JsonArray
                {
                    outbound,
                    new JsonObject().Put("type", "direct").Put("tag", "direct"),
                    new JsonObject().Put("type", "block").Put("tag", "block")
                })
                .Put("route", new JsonObject().Put("final", outbound.Str("tag")));
        }

        var outbounds = source["outbounds"] as JsonArray;
        if (outbounds is not { Count: >= 1 and <= 64 }) throw new FormatException("В sing-box JSON должен быть массив outbounds с 1–64 элементами");
        if (!outbounds.Objects().Any(o => o.Str("type").Trim().Length > 0))
            throw new FormatException("В sing-box JSON не найдено ни одного outbound с полем type");
        if (source["inbounds"] is not null && source["inbounds"] is not JsonArray)
            throw new FormatException("В sing-box JSON массив inbounds имеет неверный тип");
        var inbounds = source.Arr("inbounds") ?? new JsonArray();
        source["inbounds"] = inbounds;
        if (!inbounds.Objects().Any(i => i.Str("type") == "tun")) inbounds.Add(DefaultTunInbound());
        return source;
    }

    private static JsonObject DefaultTunInbound() => new JsonObject()
        .Put("type", "tun").Put("tag", "tun-in")
        .Put("address", J.ArrOf("172.19.0.1/30", "fdfe:dcba:9876::1/126"))
        .Put("mtu", 1400).Put("auto_route", true);

    private static NodeProfile NodeFromJson(JsonObject json, string fallbackName)
    {
        var first = json.Arr("outbounds").Objects().FirstOrDefault();
        var settings = first?.Obj("settings");
        var vnext = settings?.Arr("vnext").Objects().FirstOrDefault();
        var servers = settings?.Arr("servers").Objects().FirstOrDefault();
        string Pick(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) ?? "";
        var host = Pick(first?.Str("server"), vnext?.Str("address"), servers?.Str("address"));
        var port = new[] { first?.Int("server_port") ?? 0, vnext?.Int("port") ?? 0, servers?.Int("port") ?? 0 }.FirstOrDefault(p => p > 0);
        var name = Pick(json.Str("remarks"), json.Str("name"), first?.Str("tag"), fallbackName);
        // Для sing-box endpoints (WireGuard и др.) адрес берём из первой пары.
        if (host.Length == 0 && json.Arr("endpoints").Objects().FirstOrDefault() is { } endpoint)
        {
            var peer = endpoint.Arr("peers").Objects().FirstOrDefault();
            host = peer?.Str("address") ?? "";
            port = peer?.Int("port") ?? 0;
        }
        // remarks/name are UI metadata, not sing-box schema properties. They are used
        // to label the profile but must not be sent to sing-box as unknown root fields.
        var rawConfig = (JsonObject)json.DeepClone();
        rawConfig.Remove("remarks");
        rawConfig.Remove("name");
        var raw = rawConfig.ToJsonString();
        if (Encoding.UTF8.GetByteCount(raw) > 1_048_576) throw new FormatException("Одна JSON-конфигурация превышает 1 МиБ");
        return new NodeProfile
        {
            Name = Truncate(name, 256), Protocol = "JSON", Host = Truncate(host, 253), Port = Math.Clamp(port, 0, 65535), RawConfig = raw
        };
    }

    public static NodeProfile ParseLink(string raw)
    {
        var link = raw.Trim();
        if (link.Length == 0) throw new FormatException("Пустая ссылка");
        var idx = link.IndexOf("://", StringComparison.Ordinal);
        var scheme = idx > 0 ? link[..idx].ToLowerInvariant() : "";
        if (!SupportedSchemes.Contains(scheme))
            throw new FormatException($"Неподдерживаемый тип ссылки: {(scheme.Length == 0 ? "неизвестно" : scheme)}");
        var node = scheme == "vmess" ? ParseVmess(link) : ParseUriLink(link, scheme);
        // Полная проверка ссылки теми же правилами, что при подключении (TLS, Reality, транспорты и т.д.).
        ValidateLink(node);
        return node;
    }

    private static void ValidateLink(NodeProfile node)
    {
        try { SingBoxConfigBuilder.Build(node, new AppSettings()); }
        catch (FormatException ex) when (IsLinkProblem(ex.Message)) { throw; }
        catch (FormatException) { /* ошибки, зависящие от настроек (напр. режим маршрутизации), не относятся к самой ссылке */ }
    }

    private static bool IsLinkProblem(string message) =>
        !message.Contains("Режим «Только выбранные»") && !message.Contains("порт");

    private static NodeProfile ParseVmess(string raw)
    {
        var encoded = raw["vmess://".Length..];
        var hash = encoded.IndexOf('#'); if (hash >= 0) encoded = encoded[..hash];
        var q = encoded.IndexOf('?'); if (q >= 0) encoded = encoded[..q];
        var bytes = DecodeBase64(encoded) ?? throw new FormatException("Некорректная Base64-ссылка VMess");
        var json = JsonNode.Parse(Encoding.UTF8.GetString(bytes)) as JsonObject ?? throw new FormatException("Некорректная Base64-ссылка VMess");
        var host = json.Str("add").Trim();
        var port = json.Int("port", -1);
        if (host.Length == 0 || port is < 1 or > 65535) throw new FormatException("В VMess отсутствует корректный адрес сервера или порт");
        var name = json.Str("ps").Trim().Length > 0 ? json.Str("ps") : $"{host}:{port}";
        return new NodeProfile { Name = name, Protocol = "VMess", Host = host, Port = port, RawConfig = raw };
    }

    private static NodeProfile ParseUriLink(string raw, string scheme)
    {
        var uri = scheme == "ss" ? ParseShadowsocksForImport(raw) : ParsedUri.Parse(raw);
        if (uri.Host.Length == 0) throw new FormatException("В ссылке не найден адрес сервера");
        if (uri.Port is < 1 or > 65535) throw new FormatException("В ссылке не указан корректный порт");
        var protocol = scheme switch
        {
            "vless" => "VLESS", "trojan" => "Trojan", "ss" => "Shadowsocks", "socks" or "socks5" => "SOCKS5",
            "hy2" or "hysteria2" => "Hysteria2", "tuic" => "TUIC", "anytls" => "AnyTLS", _ => scheme.ToUpperInvariant()
        };
        var fragmentSource = scheme == "ss" ? FragmentOf(raw) : uri.RawFragment;
        var displayName = ParsedUri.Decode(fragmentSource);
        return new NodeProfile
        {
            Name = Truncate(string.IsNullOrWhiteSpace(displayName) ? $"{uri.Host}:{uri.Port}" : displayName, 256),
            Protocol = protocol, Host = uri.Host, Port = uri.Port, RawConfig = raw
        };
    }

    private static string FragmentOf(string raw) { var h = raw.IndexOf('#'); return h >= 0 ? raw[(h + 1)..] : ""; }

    private static ParsedUri ParseShadowsocksForImport(string raw)
    {
        var body = raw["ss://".Length..];
        var h = body.IndexOf('#');
        var before = h >= 0 ? body[..h] : body;
        var qi = before.IndexOf('?');
        var query = qi >= 0 ? before[(qi + 1)..] : "";
        var authority = qi >= 0 ? before[..qi] : before;
        string hostPort;
        if (!authority.Contains('@'))
        {
            var decoded = DecodeBase64(authority) ?? throw new FormatException("Некорректная Base64-строка Shadowsocks");
            var text = Encoding.UTF8.GetString(decoded);
            var at = text.LastIndexOf('@');
            if (at <= 0) throw new FormatException("Некорректная Base64-строка Shadowsocks");
            hostPort = text[(at + 1)..];
        }
        else
        {
            var userInfo = authority[..authority.LastIndexOf('@')];
            if (!ParsedUri.Decode(userInfo).Contains(':') && DecodeBase64(userInfo) == null)
                throw new FormatException("Некорректные данные авторизации Shadowsocks");
            hostPort = authority[(authority.LastIndexOf('@') + 1)..];
        }
        return ParsedUri.Parse($"ss://x@{hostPort}{(query.Length > 0 ? "?" + query : "")}");
    }

    private static bool HasKnownScheme(string value)
    {
        var i = value.IndexOf("://", StringComparison.Ordinal);
        return i > 0 && SupportedSchemes.Contains(value[..i].ToLowerInvariant());
    }

    private static byte[]? DecodeBase64(string value)
    {
        var clean = new string(value.Where(c => !char.IsWhiteSpace(c)).ToArray()).TrimEnd('=');
        if (clean.Length == 0) return null;
        var padded = clean.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + (4 - padded.Length % 4) % 4, '=');
        try { return Convert.FromBase64String(padded); } catch (FormatException) { return null; }
    }

    private static string Truncate(string value, int max) => value.Length > max ? value[..max] : value;
}
