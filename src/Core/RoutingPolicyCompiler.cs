using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Core;

/// <summary>Validates and compiles user-defined domain/IP/port routing rules for sing-box.</summary>
public static class RoutingPolicyCompiler
{
    public static IReadOnlyList<JsonObject> Compile(IEnumerable<TrafficRouteRule>? source, string finalOutbound)
    {
        var rules = (source ?? []).ToList();
        if (rules.Count > 128) throw new FormatException("Можно создать не более 128 пользовательских правил маршрутизации.");
        var result = new List<JsonObject>(rules.Count);
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            if (rule is null) throw new FormatException("Список правил содержит пустую запись.");
            if (string.IsNullOrWhiteSpace(rule.Id)) rule.Id = Guid.NewGuid().ToString("N");
            if (!ids.Add(rule.Id)) throw new FormatException("Идентификаторы пользовательских правил должны быть уникальными.");
            result.Add(CompileOne(rule, finalOutbound));
        }
        return result;
    }

    public static JsonObject CompileOne(TrafficRouteRule rule, string finalOutbound)
    {
        var name = (rule.Name ?? string.Empty).Trim();
        if (name.Length is < 1 or > 80 || name.Any(char.IsControl))
            throw new FormatException("Название правила должно содержать от 1 до 80 символов.");

        var matcher = new JsonObject();
        var exact = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var suffix = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var keyword = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var regex = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var rawValue in rule.Domains ?? [])
        {
            var value = (rawValue ?? string.Empty).Trim();
            if (value.Length == 0) continue;
            if (value.StartsWith("full:", StringComparison.OrdinalIgnoreCase)) exact.Add(NormalizeDomain(value[5..]));
            else if (value.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) suffix.Add(NormalizeDomain(value[7..]));
            else if (value.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase))
            {
                var token = value[8..].Trim().ToLowerInvariant();
                if (token.Length is < 1 or > 64 || token.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '.')))
                    throw new FormatException($"Некорректное ключевое слово домена: {value}");
                keyword.Add(token);
            }
            else if (value.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase))
            {
                var pattern = value[7..];
                if (pattern.Length is < 1 or > 128) throw new FormatException("Длина регулярного выражения домена должна быть от 1 до 128 символов.");
                try { _ = new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)); }
                catch (ArgumentException ex) { throw new FormatException($"Некорректное регулярное выражение домена: {ex.Message}"); }
                regex.Add(pattern);
            }
            else suffix.Add(NormalizeDomain(value));
        }
        if (exact.Count > 0) matcher["domain"] = ToArray(exact);
        if (suffix.Count > 0) matcher["domain_suffix"] = ToArray(suffix);
        if (keyword.Count > 0) matcher["domain_keyword"] = ToArray(keyword);
        if (regex.Count > 0) matcher["domain_regex"] = ToArray(regex);

        var cidrs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var privateOnly = false;
        foreach (var raw in rule.IpCidrs ?? [])
        {
            var value = (raw ?? string.Empty).Trim();
            if (value.Length == 0) continue;
            if (value.Equals("geoip:private", StringComparison.OrdinalIgnoreCase)) { privateOnly = true; continue; }
            if (value.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) || value.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
                throw new FormatException("Пользовательские правила поддерживают CIDR и geoip:private. Для geoip/geo-site наборов нужен отдельный rule-set.");
            cidrs.Add(NormalizeCidr(value));
        }
        if (cidrs.Count > 128) throw new FormatException("В одном правиле допускается не более 128 IP/CIDR.");
        if (cidrs.Count > 0) matcher["ip_cidr"] = ToArray(cidrs);
        if (privateOnly) matcher["ip_is_private"] = true;

        var processPaths = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawPath in rule.ProcessPaths ?? [])
        {
            var value = (rawPath ?? string.Empty).Trim();
            if (value.Length == 0) continue;
            if (!Path.IsPathFullyQualified(value) || !value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                value.Contains('*') || value.Contains('?'))
                throw new FormatException($"Некорректный путь приложения «{value}». Выберите полный путь к .exe файлу Windows.");
            string fullPath;
            try { fullPath = Path.GetFullPath(value); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            { throw new FormatException($"Некорректный путь приложения «{value}»: {ex.Message}"); }
            processPaths.Add(fullPath);
        }
        if (processPaths.Count > 32) throw new FormatException("В одном правиле допускается не более 32 приложений.");
        if (processPaths.Count > 0) matcher["process_path"] = ToArray(processPaths);

        var network = (rule.Network ?? "all").Trim().ToLowerInvariant();
        if (network is not ("all" or "tcp" or "udp")) throw new FormatException("Тип сети должен быть all, tcp или udp.");
        if (network != "all") matcher["network"] = ToArray([network]);

        var (ports, ranges) = ParsePorts(rule.Ports ?? string.Empty);
        if (ports.Count > 0) matcher["port"] = new JsonArray(ports.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
        if (ranges.Count > 0) matcher["port_range"] = ToArray(ranges);

        if (matcher.Count == 0)
            throw new FormatException($"Правило «{name}» не содержит условий. Добавьте приложение, домен, IP/CIDR, порт или ограничение по TCP/UDP.");

        var outbound = (rule.Outbound ?? "proxy").Trim().ToLowerInvariant();
        switch (outbound)
        {
            case "direct": matcher["action"] = "route"; matcher["outbound"] = "direct"; break;
            case "proxy": matcher["action"] = "route"; matcher["outbound"] = finalOutbound; break;
            case "block": matcher["action"] = "reject"; break;
            default: throw new FormatException("Действие правила должно быть direct, proxy или block.");
        }
        return matcher;
    }

    public static IReadOnlyList<string> ParseDomainLines(string? text)
    {
        var lines = (text ?? string.Empty).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length > 200) throw new FormatException("Можно добавить не более 200 доменов в один список.");
        return lines.Select(NormalizeDomain).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(value => value, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public static string NormalizeDomain(string value)
    {
        var source = (value ?? string.Empty).Trim().ToLowerInvariant();
        if (source.StartsWith("*.", StringComparison.Ordinal)) source = source[2..];
        source = source.TrimStart('.').TrimEnd('.');
        if (source.Length is < 1 or > 253 || source.Contains('/') || source.Contains(':') || source.Contains('@') || source.Any(char.IsWhiteSpace))
            throw new FormatException($"Некорректный домен «{value}». Укажите имя без протокола, пути или порта.");
        string ascii;
        try { ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(source).ToLowerInvariant(); }
        catch (ArgumentException) { throw new FormatException($"Некорректное доменное имя: {value}"); }
        var labels = ascii.Split('.');
        if (labels.Any(label => label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-')))
            throw new FormatException($"Некорректное доменное имя: {value}");
        return ascii;
    }

    public static string NormalizeCidr(string value)
    {
        var source = (value ?? string.Empty).Trim();
        var parts = source.Split('/', 2);
        if (!IPAddress.TryParse(parts[0], out var address)) throw new FormatException($"Некорректный IP-адрес в CIDR: {value}");
        var maxPrefix = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        var prefix = parts.Length == 1 ? maxPrefix : int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) ? parsed : -1;
        if (prefix < 0 || prefix > maxPrefix) throw new FormatException($"Некорректная маска CIDR: {value}");
        return $"{address}/{prefix}";
    }

    private static (IReadOnlyList<int> Ports, IReadOnlyList<string> Ranges) ParsePorts(string value)
    {
        var ports = new SortedSet<int>();
        var ranges = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var item in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var bounds = item.Split('-', 2);
            if (bounds.Length == 1)
            {
                if (!int.TryParse(bounds[0], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
                    throw new FormatException($"Некорректный порт: {item}");
                ports.Add(port);
            }
            else
            {
                if (!int.TryParse(bounds[0], NumberStyles.None, CultureInfo.InvariantCulture, out var start) ||
                    !int.TryParse(bounds[1], NumberStyles.None, CultureInfo.InvariantCulture, out var end) || start is < 1 or > 65535 || end < start || end > 65535)
                    throw new FormatException($"Некорректный диапазон портов: {item}");
                ranges.Add($"{start}:{end}");
            }
        }
        if (ports.Count + ranges.Count > 32) throw new FormatException("В одном правиле допускается не более 32 портов и диапазонов.");
        return (ports.ToArray(), ranges.ToArray());
    }

    private static JsonArray ToArray(IEnumerable<string> values) =>
        new(values.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());
}
