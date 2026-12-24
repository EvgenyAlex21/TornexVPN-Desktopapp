using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>
/// Перенос Android RoutingPolicyCompiler. На Windows «приложения» — это имена процессов (chrome.exe):
/// вместо package_name/include_package используется правило process_name.
/// </summary>
public static class RoutingPolicyCompiler
{
    public const string ModeAll = "all";
    public const string ModeInclude = "include";
    public const string ModeExclude = "exclude";

    public static JsonObject BuildRoute(AppSettings settings, string finalOutbound, string? ruleSetDownloadDetour = null)
    {
        ruleSetDownloadDetour ??= finalOutbound;
        J.Require(!string.IsNullOrWhiteSpace(finalOutbound), "Не задан конечный маршрут");
        var processes = NormalizeProcessNames(settings.WindowsSelectedProcessNames);
        var directDomains = NormalizeDomains(settings.DirectDomains);
        var proxyDomains = NormalizeDomains(settings.ProxyDomains);
        var blockedDomains = NormalizeDomains(settings.BlockedDomains);
        var directIpCidrs = NormalizeCidrs(settings.DirectIpCidrs);
        var blockedIpCidrs = NormalizeCidrs(settings.BlockedIpCidrs);
        var directProcesses = NormalizeProcessNames(settings.DirectProcessNames);
        var proxyProcesses = NormalizeProcessNames(settings.ProxyProcessNames);
        var blockedProcesses = NormalizeProcessNames(settings.BlockedProcessNames);

        var mode = NormalizeMode(settings.RoutingMode);
        if (mode == ModeInclude)
            J.Require(processes.Count > 0, "Режим «Только выбранные» требует хотя бы одного выбранного приложения");

        var enabledSets = settings.RemoteRuleSets.Where(x => x.Enabled).ToList();
        J.Require(enabledSets.Select(x => x.Tag).Distinct().Count() == enabledSets.Count, "Tag удалённого rule-set должен быть уникальным");
        J.Require(enabledSets.Count <= 20, "Можно включить не более 20 удалённых rule-set");

        var effective = EffectiveRouteRules(settings);
        var rules = new JsonArray();

        rules.Add(new JsonObject().Put("port", new JsonArray(53)).Put("action", "hijack-dns"));
        if (settings.BlockUdpTraffic)
            rules.Add(new JsonObject().Put("network", J.ArrOf("udp")).Put("action", "reject"));

        if (blockedProcesses.Count > 0)
            rules.Add(new JsonObject().Put("process_name", J.ArrOf(blockedProcesses)).Put("action", "reject"));
        if (blockedIpCidrs.Count > 0)
            rules.Add(new JsonObject().Put("ip_cidr", J.ArrOf(blockedIpCidrs)).Put("action", "reject"));
        if (directProcesses.Count > 0)
            rules.Add(new JsonObject().Put("process_name", J.ArrOf(directProcesses)).Put("action", "route").Put("outbound", "direct"));
        if (directIpCidrs.Count > 0)
            rules.Add(new JsonObject().Put("ip_cidr", J.ArrOf(directIpCidrs)).Put("action", "route").Put("outbound", "direct"));
        if (proxyProcesses.Count > 0)
            rules.Add(new JsonObject().Put("process_name", J.ArrOf(proxyProcesses)).Put("action", "route").Put("outbound", finalOutbound));

        var hasDomainMatchers = directDomains.Count > 0 || proxyDomains.Count > 0 || blockedDomains.Count > 0 || effective.Any(r => r.Domains.Count > 0);
        if (settings.SniffingEnabled && (hasDomainMatchers || settings.QuicMode != "proxy"))
            rules.Add(new JsonObject().Put("action", "sniff"));

        var ipRulesExist = effective.Any(r => r.IpCidrs.Count > 0);
        if (ipRulesExist && settings.DomainStrategy == "ip_on_demand")
            rules.Add(new JsonObject().Put("action", "resolve").Put("strategy", settings.DnsStrategy));

        if (settings.BypassLan)
            rules.Add(new JsonObject().Put("ip_is_private", true).Put("action", "route").Put("outbound", "direct"));
        if (blockedDomains.Count > 0)
            rules.Add(new JsonObject().Put("domain_suffix", J.ArrOf(blockedDomains)).Put("action", "reject"));
        if (directDomains.Count > 0)
            rules.Add(new JsonObject().Put("domain_suffix", J.ArrOf(directDomains)).Put("action", "route").Put("outbound", "direct"));
        if (proxyDomains.Count > 0)
            rules.Add(new JsonObject().Put("domain_suffix", J.ArrOf(proxyDomains)).Put("action", "route").Put("outbound", finalOutbound));

        if (settings.QuicMode != "proxy")
        {
            var quic = new JsonObject().Put("protocol", J.ArrOf("quic"));
            if (settings.QuicMode == "direct") quic.Put("action", "route").Put("outbound", "direct");
            else if (settings.QuicMode == "reject") quic.Put("action", "reject");
            rules.Add(quic);
        }
        if (ipRulesExist && settings.DomainStrategy == "ip_if_non_match")
            rules.Add(new JsonObject().Put("action", "resolve").Put("strategy", settings.DnsStrategy));

        foreach (var rule in effective) rules.Add(CompileCustomRule(rule, finalOutbound));

        foreach (var set in enabledSets)
        {
            var matcher = new JsonObject().Put("rule_set", J.ArrOf(set.Tag));
            switch (set.Outbound)
            {
                case "block": matcher.Put("action", "reject"); break;
                case "direct": matcher.Put("action", "route").Put("outbound", "direct"); break;
                default: matcher.Put("action", "route").Put("outbound", finalOutbound); break;
            }
            rules.Add(matcher);
        }

        var effectiveFinal = finalOutbound;
        if (processes.Count > 0 && mode != ModeAll)
        {
            rules.Add(new JsonObject().Put("process_name", J.ArrOf(processes)).Put("action", "route")
                .Put("outbound", mode == ModeInclude ? finalOutbound : "direct"));
            if (mode == ModeInclude) effectiveFinal = "direct";
        }

        var result = new JsonObject().Put("rules", rules).Put("final", effectiveFinal);
        var ruleSets = new JsonArray();
        foreach (var item in enabledSets)
            ruleSets.Add(new JsonObject()
                .Put("type", "remote").Put("tag", item.Tag).Put("format", item.Format).Put("url", item.Url)
                .Put("update_interval", "1d")
                .Put("http_client", new JsonObject().Put("detour", ruleSetDownloadDetour)));
        if (ruleSets.Count > 0) result.Put("rule_set", ruleSets);
        return result;
    }

    private static List<TrafficRouteRule> EffectiveRouteRules(AppSettings settings)
    {
        if (!settings.UseTrafficPreset) return settings.RouteRules;
        List<TrafficRouteRule> preset = settings.TrafficPresetId switch
        {
            "ru_direct" => [new() { Id = "preset-ru-direct", Name = "Домены RU/SU напрямую", Domains = [@"regexp:\.(ru|su|xn--p1ai)$"], Outbound = "direct" }],
            "tracker_block" => [new() { Id = "preset-tracker-block", Name = "Блокировка рекламных трекеров",
                Domains = ["doubleclick.net", "googletagmanager.com", "google-analytics.com", "app-measurement.com"], Outbound = "block" }],
            "social_proxy" => [new() { Id = "preset-social-proxy", Name = "Социальные сети через прокси",
                Domains = ["instagram.com", "facebook.com", "tiktok.com", "x.com", "twitter.com", "reddit.com"], Outbound = "proxy" }],
            _ => []
        };
        return [.. preset, .. settings.RouteRules];
    }

    private static JsonObject CompileCustomRule(TrafficRouteRule rule, string finalOutbound)
    {
        J.Require(rule.Domains.Count > 0 || rule.IpCidrs.Count > 0 || !string.IsNullOrWhiteSpace(rule.Ports) || rule.Network != "all",
            $"Правило «{rule.Name}» не содержит условий");
        var result = new JsonObject();
        if (rule.Domains.Count > 0)
        {
            var normalized = rule.Domains.Select(value =>
            {
                var source = value.Trim();
                if (source.StartsWith("full:")) return "full:" + NormalizeDomain(source["full:".Length..]);
                if (source.StartsWith("domain:")) return NormalizeDomain(source["domain:".Length..]);
                if (source.StartsWith("keyword:"))
                {
                    var keyword = source["keyword:".Length..].Trim().ToLowerInvariant();
                    J.Require(keyword.Length is >= 1 and <= 64 && keyword.All(c => char.IsLetterOrDigit(c) || c is '-' or '.'), $"Некорректное ключевое слово домена: {source}");
                    return "keyword:" + keyword;
                }
                if (source.StartsWith("regexp:"))
                {
                    var regex = source["regexp:".Length..];
                    var valid = regex.Length <= 128;
                    if (valid) { try { _ = new Regex(regex); } catch (ArgumentException) { valid = false; } }
                    J.Require(valid, "Некорректное регулярное выражение домена");
                    return "regexp:" + regex;
                }
                return NormalizeDomain(source);
            }).ToList();
            var full = normalized.Where(x => x.StartsWith("full:")).Select(x => x[5..]).ToList();
            var suffix = normalized.Where(x => !x.StartsWith("full:") && !x.StartsWith("keyword:") && !x.StartsWith("regexp:")).ToList();
            var keyword2 = normalized.Where(x => x.StartsWith("keyword:")).Select(x => x[8..]).ToList();
            var regex2 = normalized.Where(x => x.StartsWith("regexp:")).Select(x => x[7..]).ToList();
            if (full.Count > 0) result.Put("domain", J.ArrOf(full));
            if (suffix.Count > 0) result.Put("domain_suffix", J.ArrOf(suffix));
            if (keyword2.Count > 0) result.Put("domain_keyword", J.ArrOf(keyword2));
            if (regex2.Count > 0) result.Put("domain_regex", J.ArrOf(regex2));
        }
        if (rule.IpCidrs.Count > 0)
        {
            foreach (var cidr in rule.IpCidrs) ValidateCidr(cidr);
            result.Put("ip_cidr", J.ArrOf(rule.IpCidrs.Select(x => x.Trim()).Distinct()));
        }
        if (rule.Network != "all") result.Put("network", J.ArrOf(rule.Network));
        if (!string.IsNullOrWhiteSpace(rule.Ports))
        {
            var (ports, ranges) = ParsePorts(rule.Ports);
            if (ports.Count > 0) result.Put("port", J.ArrOf(ports));
            if (ranges.Count > 0) result.Put("port_range", J.ArrOf(ranges));
        }
        switch (rule.Outbound)
        {
            case "block": result.Put("action", "reject"); break;
            case "direct": result.Put("action", "route").Put("outbound", "direct"); break;
            default: result.Put("action", "route").Put("outbound", finalOutbound); break;
        }
        return result;
    }

    private static (List<int>, List<string>) ParsePorts(string value)
    {
        var ports = new List<int>();
        var ranges = new List<string>();
        foreach (var token in value.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0))
        {
            if (token.Contains('-'))
            {
                var parts = token.Split('-', 2);
                J.Require(int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var start)
                    && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var end)
                    && start is >= 1 and <= 65535 && end >= start && end <= 65535, $"Некорректный диапазон портов: {token}");
                var range = $"{parts[0]}:{parts[1]}";
                if (!ranges.Contains(range)) ranges.Add(range);
            }
            else
            {
                J.Require(int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535, $"Некорректный порт: {token}");
                if (!ports.Contains(port)) ports.Add(port);
            }
        }
        J.Require(ports.Count + ranges.Count <= 32, "В одном правиле допускается не более 32 портов и диапазонов");
        return (ports, ranges);
    }

    private static List<string> NormalizeCidrs(IEnumerable<string> values)
    {
        var rawValues = values.ToList();
        J.Require(rawValues.Count <= 200, "Можно добавить не более 200 IP-адресов или CIDR в один список");
        return rawValues.Select(value =>
        {
            var raw = value.Trim();
            if (!raw.Contains('/'))
            {
                var ip = IpLiteral.Parse(raw);
                return $"{ip}/{(IpLiteral.ByteLength(ip) == 4 ? 32 : 128)}";
            }

            ValidateCidr(raw);
            var parts = raw.Split('/', 2);
            var address = IpLiteral.Parse(parts[0]);
            var prefix = int.Parse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture);
            return $"{address}/{prefix}";
        }).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(value => value, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ValidateCidr(string value)
    {
        var parts = value.Trim().Split('/', 2);
        J.Require(parts.Length == 2, $"IP-условие должно быть адресом или CIDR: {value}");
        var ip = IpLiteral.Parse(parts[0]);
        J.Require(int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix), $"Некорректная маска CIDR: {value}");
        J.Require(prefix >= 0 && prefix <= (IpLiteral.ByteLength(ip) == 4 ? 32 : 128), $"Некорректная маска CIDR: {value}");
    }

    public static List<string> ParseDomainLines(string text)
    {
        var raw = text.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        J.Require(raw.Count <= 200, "Можно добавить не более 200 доменов в один список");
        return raw.Select(NormalizeDomain).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    public static string NormalizeMode(string value) => value.Trim().ToLowerInvariant() switch
    {
        ModeInclude or "only_selected" or "только выбранные" => ModeInclude,
        ModeExclude or "исключить выбранные" => ModeExclude,
        _ => ModeAll
    };

    /// <summary>Имена процессов Windows: chrome.exe, «My App.exe» и т.п.</summary>
    public static List<string> NormalizeProcessNames(IEnumerable<string> values)
    {
        var list = values.ToList();
        J.Require(list.Count <= 500, "Слишком много приложений в правиле маршрутизации");
        var normalized = list.Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        J.Require(normalized.All(IsValidProcessName), "Имя процесса не должно содержать путь, двоеточие или недопустимые символы. Укажите только имя EXE, например chrome.exe.");
        return normalized.Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<string> NormalizeIpCidrs(IEnumerable<string> values) => NormalizeCidrs(values);

    public static bool IsValidProcessName(string value) =>
        value.Length is >= 1 and <= 255 && value.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) < 0 && !value.StartsWith('.');

    private static List<string> NormalizeDomains(IEnumerable<string> values)
    {
        var list = values.ToList();
        J.Require(list.Count <= 200, "Можно добавить не более 200 доменов в один список");
        return list.Select(NormalizeDomain).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    public static string NormalizeDomain(string value)
    {
        var source = value.Trim().ToLowerInvariant();
        if (source.StartsWith("*.")) source = source[2..];
        source = source.TrimStart('.').TrimEnd('.');
        J.Require(source.Length is > 0 and <= 253, "Пустой или слишком длинный домен");
        J.Require(!source.Contains('/') && !source.Contains(':') && !source.Contains('@') && !source.Contains(' '),
            $"Укажите домен без протокола, пути или порта: {value}");
        string ascii;
        try { ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(source).ToLowerInvariant(); }
        catch (ArgumentException) { throw new FormatException($"Некорректное доменное имя: {value}"); }
        J.Require(ascii.Split('.').All(l => l.Length is >= 1 and <= 63 && !l.StartsWith('-') && !l.EndsWith('-')), $"Некорректное доменное имя: {value}");
        return ascii;
    }
}
