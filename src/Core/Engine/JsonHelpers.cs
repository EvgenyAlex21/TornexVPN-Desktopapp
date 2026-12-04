using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>Аналоги org.json (optString/optJSONObject/…) для System.Text.Json.Nodes.</summary>
internal static class J
{
    public static string Str(this JsonObject o, string key) => o[key] is JsonValue v ? v.ToString() : "";
    public static bool Bool(this JsonObject o, string key, bool fallback = false) =>
        o[key] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : fallback;
    public static int Int(this JsonObject o, string key, int fallback = 0)
    {
        if (o[key] is not JsonValue v) return fallback;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<long>(out var l)) return (int)l;
        if (v.TryGetValue<double>(out var d)) return (int)d;
        return v.TryGetValue<string>(out var s) && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : fallback;
    }
    public static JsonObject? Obj(this JsonObject o, string key) => o[key] as JsonObject;
    public static JsonArray? Arr(this JsonObject o, string key) => o[key] as JsonArray;
    public static bool Has(this JsonObject o, string key) => o.ContainsKey(key) && o[key] is not null;
    public static IEnumerable<JsonObject> Objects(this JsonArray? a) => a?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>();

    public static JsonArray ArrOf(IEnumerable<string> values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    public static JsonArray ArrOf(IEnumerable<int> values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    public static JsonArray ArrOf(params string[] values) => ArrOf((IEnumerable<string>)values);

    /// <summary>Эквивалент JSONObject.put(key, value) — для цепочек.</summary>
    public static JsonObject Put(this JsonObject o, string key, JsonNode? value) { o[key] = value; return o; }
    public static JsonObject Put(this JsonObject o, string key, string value) { o[key] = value; return o; }
    public static JsonObject Put(this JsonObject o, string key, bool value) { o[key] = value; return o; }
    public static JsonObject Put(this JsonObject o, string key, int value) { o[key] = value; return o; }

    public static void Require(bool condition, string message)
    {
        if (!condition) throw new FormatException(message);
    }
}

/// <summary>Строгий разбор IP-литералов (в отличие от IPAddress.TryParse, не принимает «1» как 0.0.0.1).</summary>
internal static class IpLiteral
{
    public static IPAddress? TryParse(string value)
    {
        var text = value.Trim();
        if (text.Length == 0 || text.Contains('%')) return null;
        if (text.StartsWith('[') && text.EndsWith(']')) text = text[1..^1];
        if (!text.Contains('.') && !text.Contains(':')) return null;
        if (text.Contains('.') && !text.Contains(':') && text.Split('.').Length != 4) return null;
        return IPAddress.TryParse(text, out var ip) ? ip : null;
    }

    public static IPAddress Parse(string value) =>
        TryParse(value) ?? throw new FormatException($"Некорректный IP-адрес: {value}");

    public static int ByteLength(IPAddress ip) => ip.GetAddressBytes().Length;

    public static bool IsValidCidr(string value)
    {
        if (value.Count(c => c == '/') != 1) return false;
        var host = value[..value.IndexOf('/')];
        if (!int.TryParse(value[(value.IndexOf('/') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)) return false;
        var ip = TryParse(host);
        return ip != null && prefix >= 0 && prefix <= (ByteLength(ip) == 4 ? 32 : 128);
    }
}

/// <summary>Минимальный разбор URI вида scheme://[userinfo@]host[:port][/path][?query][#fragment] без ограничений System.Uri.</summary>
internal sealed class ParsedUri
{
    public string Scheme { get; init; } = "";
    public string RawUserInfo { get; init; } = "";
    public string Host { get; init; } = "";
    public int Port { get; init; } = -1;
    public string RawQuery { get; init; } = "";
    public string RawFragment { get; init; } = "";

    public static ParsedUri Parse(string raw)
    {
        var text = raw.Trim();
        var schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0) throw new FormatException("Неизвестный формат ссылки сервера");
        var scheme = text[..schemeEnd].ToLowerInvariant();
        var rest = text[(schemeEnd + 3)..];
        var hash = rest.IndexOf('#');
        var fragment = hash >= 0 ? rest[(hash + 1)..] : "";
        if (hash >= 0) rest = rest[..hash];
        var query = "";
        var q = rest.IndexOf('?');
        if (q >= 0) { query = rest[(q + 1)..]; rest = rest[..q]; }
        var slash = rest.IndexOf('/');
        var authority = slash >= 0 ? rest[..slash] : rest;
        var at = authority.LastIndexOf('@');
        var userInfo = at >= 0 ? authority[..at] : "";
        var hostPort = at >= 0 ? authority[(at + 1)..] : authority;
        string host; var port = -1;
        if (hostPort.StartsWith('['))
        {
            var close = hostPort.IndexOf(']');
            if (close < 0) throw new FormatException("Некорректный IPv6-адрес в ссылке");
            host = hostPort[1..close];
            if (close + 1 < hostPort.Length && hostPort[close + 1] == ':' && !int.TryParse(hostPort[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port)) port = -1;
        }
        else
        {
            var colon = hostPort.LastIndexOf(':');
            if (colon >= 0)
            {
                host = hostPort[..colon];
                if (!int.TryParse(hostPort[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port)) port = -1;
            }
            else host = hostPort;
        }
        return new ParsedUri { Scheme = scheme, RawUserInfo = userInfo, Host = host, Port = port, RawQuery = query, RawFragment = fragment };
    }

    public static string Decode(string value)
    {
        try { return Uri.UnescapeDataString(value); } catch { return value; }
    }

    public Dictionary<string, string> Query()
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in RawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = item.IndexOf('=');
            var key = Decode(eq >= 0 ? item[..eq] : item);
            var value = eq >= 0 ? Decode(item[(eq + 1)..]) : "";
            result[key] = value;
        }
        return result;
    }
}
