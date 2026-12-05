using System.Text;

namespace TornexVPN.Desktop.Core;

/// <summary>Windows parser for the same external activation schemes accepted by Android MainActivity.</summary>
public sealed record ProtocolActivation(string? ImportText, string? ControlAction)
{
    private const int MaxEncodedLength = 2_000_000;
    private const int MaxDecodedBytes = 1_500_000;

    public static ProtocolActivation Parse(string argument)
    {
        var raw = (argument ?? string.Empty).Trim();
        if (raw.Length == 0) return new(null, null);

        if (IsShareScheme(raw)) return new(raw, null);
        if (raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return new(raw, null);
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return new(null, null);

        var scheme = uri.Scheme.ToLowerInvariant();
        if (scheme is not ("tornex" or "incy" or "v2raytun")) return new(null, null);
        var host = uri.Host.ToLowerInvariant();
        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(Uri.UnescapeDataString).ToArray();

        if (scheme == "incy")
        {
            if (host is "connect" or "open") return new(null, "start");
            if (host is "disconnect" or "close") return new(null, "stop");
            if (host == "toggle") return new(null, "toggle");
            if (host == "import")
            {
                var encoded = Query(uri, "base64") ?? EncodedPathRemainder(uri) ?? Query(uri, "text") ?? Query(uri, "url");
                return new(DecodeIncy(encoded) ?? raw, null);
            }
            if (host == "add")
            {
                var value = Query(uri, "url") ?? EncodedPathRemainder(uri);
                return new(value?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true ? value : raw, null);
            }
            if (host == "routing" && (segments.FirstOrDefault()?.ToLowerInvariant() is "add" or "onadd"))
            {
                var encoded = Query(uri, "base64") ?? EncodedPathAfterFirstSegment(uri);
                var decoded = DecodeIncy(encoded);
                if (decoded is null) return new(raw, null);
                var normalized = decoded.Trim();
                if (normalized.StartsWith("{", StringComparison.Ordinal) || normalized.StartsWith("[", StringComparison.Ordinal))
                    return new(ToRoutePayload(normalized), null);
                return new(string.IsNullOrWhiteSpace(encoded) ? raw : "tornex-route:" + encoded, null);
            }
        }

        if (host == "control" && (scheme == "tornex" || scheme == "v2raytun"))
        {
            var action = segments.FirstOrDefault()?.ToLowerInvariant();
            if (action is "start" or "stop" or "restart" or "update" or "toggle")
                return new(null, action);
        }

        if (host == "import")
        {
            var value = Query(uri, "url") ?? Query(uri, "text") ?? EncodedPathRemainder(uri);
            return new(string.IsNullOrWhiteSpace(value) ? raw : value, null);
        }
        if (host is "import-ruleset" or "import_ruleset")
        {
            var value = Query(uri, "url") ?? EncodedPathRemainder(uri);
            return new(string.IsNullOrWhiteSpace(value) ? raw : "tornex-rule-set:" + value, null);
        }
        if (host is "import_route" or "import-route")
        {
            var value = Query(uri, "base64") ?? EncodedPathRemainder(uri);
            return new(string.IsNullOrWhiteSpace(value) ? raw : "tornex-route:" + value, null);
        }
        return new(raw, null);
    }

    public static string ToRoutePayload(string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        var base64 = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Array.Clear(bytes);
        return "tornex-route:" + base64;
    }

    private static string? DecodeIncy(string? value)
    {
        var encoded = value?.Trim();
        if (string.IsNullOrEmpty(encoded)) return null;
        if (encoded.Length > MaxEncodedLength) throw new InvalidDataException("Слишком большой импортируемый профиль.");
        try
        {
            var base64 = encoded.Replace('-', '+').Replace('_', '/');
            if (base64.Length % 4 == 1) throw new FormatException("Неверная длина Base64.");
            base64 = base64.PadRight(base64.Length + (4 - base64.Length % 4) % 4, '=');
            var bytes = Convert.FromBase64String(base64);
            try
            {
                if (bytes.Length > MaxDecodedBytes) throw new InvalidDataException("Слишком большой импортируемый профиль.");
                var decoded = new UTF8Encoding(false, true).GetString(bytes);
                return string.IsNullOrWhiteSpace(decoded) ? null : decoded;
            }
            finally { Array.Clear(bytes); }
        }
        catch (FormatException)
        {
            return IsRawImportPayload(encoded) ? encoded : null;
        }
        catch (DecoderFallbackException)
        {
            // Android's String(Charsets.UTF_8) replaces malformed sequences rather than
            // throwing. For a failed UTF-8 decode, keep only recognized raw profile/JSON URLs.
            return IsRawImportPayload(encoded) ? encoded : null;
        }
    }

    private static bool IsShareScheme(string value) =>
        new[] { "vless://", "vmess://", "trojan://", "ss://", "socks://", "socks5://", "hy2://", "hysteria2://", "tuic://", "anytls://" }
            .Any(prefix => value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

    private static bool IsRawImportPayload(string value)
    {
        var trimmed = value.TrimStart();
        return IsShareScheme(value) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("{", StringComparison.Ordinal) || trimmed.StartsWith("[", StringComparison.Ordinal);
    }


    // Android reads the complete encodedPath, not just one Uri path segment. A standard
    // Base64 payload may contain '/' and therefore span multiple URI segments.
    private static string? EncodedPathRemainder(Uri uri)
    {
        var path = uri.GetComponents(UriComponents.Path, UriFormat.UriEscaped);
        if (string.IsNullOrWhiteSpace(path)) return null;
        return Uri.UnescapeDataString(path.TrimStart('/'));
    }

    private static string? EncodedPathAfterFirstSegment(Uri uri)
    {
        var path = uri.GetComponents(UriComponents.Path, UriFormat.UriEscaped).TrimStart('/');
        var separator = path.IndexOf('/');
        if (separator < 0 || separator == path.Length - 1) return null;
        return Uri.UnescapeDataString(path[(separator + 1)..]);
    }

    private static string? Query(Uri uri, string name)
    {
        foreach (var item in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = item.Split('=', 2);
            var key = Uri.UnescapeDataString(parts[0].Replace('+', ' '));
            if (!key.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            return Uri.UnescapeDataString((parts.Length > 1 ? parts[1] : string.Empty).Replace('+', ' '));
        }
        return null;
    }
}
