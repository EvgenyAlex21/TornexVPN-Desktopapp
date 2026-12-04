using System.Text.Json;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Converts the Android-origin sing-box profile into a Windows TUN configuration.
/// Android package filters and Android platform settings are intentionally not copied.
/// </summary>
public static class SingBoxConfigFactory
{
    public static string Build(NodeProfile profile, AppSettings settings)
    {
        var root = JsonNode.Parse(profile.RawConfig) as JsonObject
            ?? throw new FormatException("Профиль не содержит JSON-конфигурацию sing-box.");
        var outbounds = root["outbounds"] as JsonArray;
        if (outbounds is null || outbounds.Count == 0)
            throw new FormatException("В профиле отсутствует массив outbounds.");

        EnsureOutbounds(outbounds);
        var proxyTag = ChooseProxyTag(root, outbounds);
        var inbounds = root["inbounds"] as JsonArray ?? new JsonArray();
        root["inbounds"] = inbounds;
        var tun = inbounds.OfType<JsonObject>().FirstOrDefault(x => string.Equals((string?)x["type"], "tun", StringComparison.OrdinalIgnoreCase));
        if (tun is null)
        {
            tun = new JsonObject { ["type"] = "tun", ["tag"] = "tun-in" };
            inbounds.Insert(0, tun);
        }
        // Android-only filters cannot be interpreted as Windows process filters.
        foreach (var key in new[] { "include_package", "exclude_package", "include_android_user", "platform" }) tun.Remove(key);
        tun["tag"] ??= "tun-in";
        tun["interface_name"] = "TornexVPN";
        tun["address"] = new JsonArray(settings.TunIpv4Cidr, settings.TunIpv6Cidr);
        tun["mtu"] = Math.Clamp(settings.Mtu, 1280, 9000);
        tun["auto_route"] = true;
        tun["strict_route"] = true;
        tun["dns_mode"] = "hijack";
        tun.Remove("stack"); // deprecated in recent sing-box releases; Windows selects the native stack.

        var route = root["route"] as JsonObject ?? new JsonObject();
        root["route"] = route;
        route["auto_detect_interface"] = true;
        var requestedFinal = (string?)route["final"];
        var requestedOutbound = outbounds.OfType<JsonObject>().FirstOrDefault(x => (string?)x["tag"] == requestedFinal);
        var endpointExists = root["endpoints"] is JsonArray endpoints && endpoints.OfType<JsonObject>().Any(x => (string?)x["tag"] == requestedFinal);
        if ((requestedOutbound is null && !endpointExists) || (requestedOutbound is not null && IsDirect(requestedOutbound)))
            route["final"] = proxyTag;

        var routeRules = route["rules"] as JsonArray ?? new JsonArray();
        route["rules"] = routeRules;
        SanitizeAndroidRouteRules(routeRules);
        var customRules = BuildCustomRouteRules(settings, proxyTag);
        for (var index = customRules.Count - 1; index >= 0; index--)
            routeRules.Insert(0, customRules[index]);
        if (settings.BypassLan)
            routeRules.Insert(0, new JsonObject { ["ip_is_private"] = true, ["action"] = "route", ["outbound"] = "direct" });
        if (settings.SniffingEnabled && !routeRules.OfType<JsonObject>().Any(x => (string?)x["action"] == "sniff"))
            routeRules.Insert(0, new JsonObject { ["action"] = "sniff" });

        var log = root["log"] as JsonObject ?? new JsonObject();
        root["log"] = log;
        log["level"] = settings.LogLevel;
        log["timestamp"] = true;

        EnsureDns(root, settings, proxyTag);
        root.Remove("experimental"); // platform-specific control API is not enabled by this Windows port yet

        var json = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        if (json.Length > 2_500_000) throw new FormatException("Итоговая конфигурация превышает безопасный размер 2,5 МБ.");
        return json;
    }

    private static void EnsureOutbounds(JsonArray outbounds)
    {
        if (!outbounds.OfType<JsonObject>().Any(x => (string?)x["tag"] == "direct"))
            outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
        if (!outbounds.OfType<JsonObject>().Any(x => (string?)x["tag"] == "block"))
            outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });
    }

    private static string ChooseProxyTag(JsonObject root, JsonArray outbounds)
    {
        var endpoints = root["endpoints"] as JsonArray;
        var routeFinal = (string?)root["route"]?["final"];
        if (!string.IsNullOrWhiteSpace(routeFinal) && TagExists(outbounds, routeFinal))
        {
            var found = outbounds.OfType<JsonObject>().FirstOrDefault(x => (string?)x["tag"] == routeFinal);
            if (found is not null && !IsDirect(found)) return routeFinal;
        }
        var outboundTag = outbounds.OfType<JsonObject>().FirstOrDefault(x => !IsDirect(x))?["tag"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(outboundTag)) return outboundTag;
        var endpointTag = endpoints?.OfType<JsonObject>().FirstOrDefault()?["tag"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(endpointTag)) return endpointTag;
        throw new FormatException("В профиле не найден VPN-outbound или endpoint.");
    }

    private static bool IsDirect(JsonObject item) => new[] { "direct", "block", "dns" }.Contains((string?)item["type"] ?? "", StringComparer.OrdinalIgnoreCase);

    private static bool TagExists(JsonArray outbounds, string? tag) => !string.IsNullOrWhiteSpace(tag) && outbounds.OfType<JsonObject>().Any(x => (string?)x["tag"] == tag);

    private static List<JsonObject> BuildCustomRouteRules(AppSettings settings, string proxyTag)
    {
        var rules = new List<JsonObject>();
        AddStringRules(rules, settings.BlockedDomains, "domain_suffix", "block");
        AddStringRules(rules, settings.DirectDomains, "domain_suffix", "direct");
        AddStringRules(rules, settings.ProxyDomains, "domain_suffix", proxyTag);
        AddStringRules(rules, settings.BlockedIpCidrs, "ip_cidr", "block");
        AddStringRules(rules, settings.DirectIpCidrs, "ip_cidr", "direct");
        AddStringRules(rules, settings.BlockedProcessNames, "process_name", "block");
        AddStringRules(rules, settings.DirectProcessNames, "process_name", "direct");
        AddStringRules(rules, settings.ProxyProcessNames, "process_name", proxyTag);
        return rules;
    }

    private static void AddStringRules(List<JsonObject> rules, IEnumerable<string> values, string matchKey, string outbound)
    {
        var list = values.Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(256).ToArray();
        if (list.Length == 0) return;
        var rule = new JsonObject { [matchKey] = new JsonArray(list.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()) };
        if (outbound == "block") rule["action"] = "reject";
        else { rule["action"] = "route"; rule["outbound"] = outbound; }
        rules.Add(rule);
    }

    private static void SanitizeAndroidRouteRules(JsonArray rules)
    {
        // Package-based rules are Android-only and must not reach the Windows core.
        var androidOnly = new[] { "package_name", "package_name_regex", "android_user", "user_id", "include_package", "exclude_package" };
        foreach (var rule in rules.OfType<JsonObject>())
            foreach (var key in androidOnly) rule.Remove(key);
        for (var i = rules.Count - 1; i >= 0; i--)
        {
            if (rules[i] is not JsonObject item) { rules.RemoveAt(i); continue; }
            var hasCondition = item.Any(pair => pair.Key is not "action" and not "outbound" and not "server" and not "method" and not "strategy");
            if (!hasCondition && (string?)item["action"] != "sniff" && (string?)item["action"] != "resolve") rules.RemoveAt(i);
        }
    }

    private static void EnsureDns(JsonObject root, AppSettings settings, string proxyTag)
    {
        var dns = root["dns"] as JsonObject ?? new JsonObject();
        root["dns"] = dns;
        if (dns["servers"] is not JsonArray servers || servers.Count == 0)
        {
            dns["servers"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "https",
                    ["tag"] = "tornex-remote-dns",
                    ["server"] = settings.DnsMode.Equals("google", StringComparison.OrdinalIgnoreCase) ? "8.8.8.8" : "1.1.1.1",
                    ["path"] = "/dns-query",
                    ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = settings.DnsMode.Equals("google", StringComparison.OrdinalIgnoreCase) ? "dns.google" : "cloudflare-dns.com" },
                    ["detour"] = proxyTag
                },
                new JsonObject { ["type"] = "local", ["tag"] = "tornex-local-dns" }
            };
            dns["final"] = "tornex-remote-dns";
        }
        dns["strategy"] = settings.DnsStrategy;
    }
}
