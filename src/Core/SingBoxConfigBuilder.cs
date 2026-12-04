using System.Text;
using System.Globalization;
using System.Text.Json.Nodes;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Core;

public static class SingBoxConfigBuilder
{
    public static string Build(NodeProfile profile, AppSettings settings, int? controllerPort = null, string? controllerSecret = null)
    {
        string baseJson;
        if (profile.Protocol.Equals("JSON", StringComparison.OrdinalIgnoreCase)) baseJson = BuildCustom(profile, settings);
        else if (profile.Protocol.Equals("WireGuard", StringComparison.OrdinalIgnoreCase)) baseJson = BuildWireGuard(profile, settings);
        else baseJson = BuildStandard(profile, settings);

        var root = JsonNode.Parse(baseJson)?.AsObject() ?? throw new FormatException("Не удалось сформировать sing-box JSON.");
        var finalOutbound = root["route"]?["final"]?.ToString() ?? "proxy";
        AttachRemoteRuleSets(root, settings.RemoteRuleSets ?? [], finalOutbound);
        if (controllerPort is >= 1 and <= 65535 && !string.IsNullOrWhiteSpace(controllerSecret))
            AttachClashApi(root, controllerPort.Value, controllerSecret);
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private static string BuildStandard(NodeProfile profile, AppSettings settings)
    {
        var outbound = BuildOutbound(profile);
        var dnsAddress = settings.DnsProvider switch
        {
            "Google" => (Address: "8.8.8.8", Name: "dns.google"),
            "Quad9" => (Address: "9.9.9.9", Name: "dns.quad9.net"),
            _ => (Address: "1.1.1.1", Name: "cloudflare-dns.com")
        };
        var tun = BuildTun(settings);
        var mixed = new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = settings.MixedProxyPort
        };
        var remoteDns = new JsonObject
        {
            ["type"] = "https", ["tag"] = "remote-dns", ["server"] = dnsAddress.Address,
            ["server_port"] = 443, ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = dnsAddress.Name }, ["detour"] = "proxy"
        };
        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = settings.LogLevel, ["timestamp"] = true },
            ["dns"] = new JsonObject { ["servers"] = new JsonArray(remoteDns), ["final"] = "remote-dns", ["strategy"] = settings.DnsStrategy },
            ["inbounds"] = new JsonArray(tun, mixed),
            ["outbounds"] = new JsonArray(outbound, new JsonObject { ["type"] = "direct", ["tag"] = "direct" }, new JsonObject { ["type"] = "block", ["tag"] = "block" }),
            ["route"] = new JsonObject { ["auto_detect_interface"] = true, ["rules"] = BuildRoutingRules(settings, "proxy"), ["final"] = "proxy" }
        };
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private static void AttachClashApi(JsonObject root, int port, string secret)
    {
        var experimental = root["experimental"] as JsonObject ?? new JsonObject();
        var clash = experimental["clash_api"] as JsonObject ?? new JsonObject();
        clash["external_controller"] = $"127.0.0.1:{port}";
        clash["secret"] = secret;
        clash["default_mode"] = "rule";
        experimental["clash_api"] = clash;
        var cache = experimental["cache_file"] as JsonObject ?? new JsonObject();
        cache["enabled"] = true;
        cache["path"] = AppPaths.CacheFile;
        experimental["cache_file"] = cache;
        root["experimental"] = experimental;
    }

    private static void AttachRemoteRuleSets(JsonObject root, IReadOnlyList<RemoteRuleSetProfile> profiles, string finalOutbound)
    {
        var enabled = profiles.Where(x => x is not null && x.Enabled).ToList();
        if (enabled.Count == 0) return;

        var missing = enabled.FirstOrDefault(x => !File.Exists(x.FilePath));
        if (missing is not null)
            throw new FileNotFoundException($"Удалённый rule-set «{missing.Name}» включён, но ещё не загружен. Откройте «Удалённые Rule Sets» и обновите его.", missing.FilePath);

        var tags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in enabled)
        {
            if (string.IsNullOrWhiteSpace(item.Tag) || item.Tag.Length > 64 || item.Tag.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')))
                throw new FormatException($"Некорректный tag rule-set: {item.Tag}");
            if (!tags.Add(item.Tag)) throw new FormatException($"Tag rule-set «{item.Tag}» должен быть уникальным.");
            if (item.Outbound is not ("proxy" or "direct" or "block"))
                throw new FormatException($"Неизвестное действие rule-set «{item.Outbound}».");
            if (item.Format is not ("binary" or "source"))
                throw new FormatException($"Неизвестный формат rule-set «{item.Format}».");
        }

        var route = root["route"] as JsonObject ?? new JsonObject();
        var ruleSets = route["rule_set"] as JsonArray ?? new JsonArray();
        foreach (var item in enabled)
        {
            ruleSets.Add(new JsonObject
            {
                ["type"] = "local",
                ["tag"] = item.Tag,
                ["format"] = item.Format,
                ["path"] = item.FilePath
            });
        }
        route["rule_set"] = ruleSets;

        var rules = route["rules"] as JsonArray ?? new JsonArray();
        var insertAt = rules.Count > 0 && rules[0] is JsonObject first && first["action"]?.ToString() == "sniff" ? 1 : 0;
        foreach (var item in enabled)
        {
            var rule = new JsonObject
            {
                ["rule_set"] = new JsonArray(item.Tag)
            };
            if (item.Outbound == "block") rule["action"] = "reject";
            else { rule["action"] = "route"; rule["outbound"] = item.Outbound == "proxy" ? finalOutbound : item.Outbound; }
            rules.Insert(insertAt++, rule);
        }
        route["rules"] = rules;
        root["route"] = route;
    }

    public static IReadOnlyList<string> NormalizeDomainList(IEnumerable<string>? values)
    {
        var source = (values ?? []).Select(x => (x ?? string.Empty).Trim()).Where(x => x.Length > 0).ToList();
        if (source.Count > 200) throw new FormatException("В каждом списке маршрутизации допускается не более 200 доменов.");
        var idn = new IdnMapping { UseStd3AsciiRules = true };
        var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in source)
        {
            var domain = raw.Trim().ToLowerInvariant();
            if (domain.StartsWith("*.", StringComparison.Ordinal)) domain = domain[2..];
            domain = domain.TrimStart('.').TrimEnd('.');
            if (domain.Length == 0 || domain.Length > 253 || domain.Contains('/') || domain.Contains(':') || domain.Contains('@') || domain.Any(char.IsWhiteSpace))
                throw new FormatException($"Некорректный домен «{raw}». Укажите имя без протокола, пути или порта.");
            string ascii;
            try { ascii = idn.GetAscii(domain).ToLowerInvariant(); }
            catch (ArgumentException) { throw new FormatException($"Некорректное доменное имя: {raw}"); }
            var labels = ascii.Split('.');
            if (labels.Any(label => label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-')))
                throw new FormatException($"Некорректное доменное имя: {raw}");
            result.Add(ascii);
        }
        return result.ToArray();
    }

    private static JsonArray BuildRoutingRules(AppSettings settings, string finalOutbound)
    {
        if (settings.QuicMode is not ("proxy" or "direct" or "reject"))
            throw new FormatException("Неизвестная политика QUIC. Допустимые значения: proxy, direct, reject.");
        var directDomains = NormalizeDomainList(settings.DirectDomains);
        var proxyDomains = NormalizeDomainList(settings.ProxyDomains);
        var blockedDomains = NormalizeDomainList(settings.BlockedDomains);
        var rules = new JsonArray();
        var hasCustomDomainRules = settings.RouteRules?.Any(rule => rule is not null && rule.Domains is { Count: > 0 }) == true;
        if (directDomains.Count + proxyDomains.Count + blockedDomains.Count > 0 || hasCustomDomainRules || settings.QuicMode != "proxy")
            rules.Add(new JsonObject { ["action"] = "sniff" });
        if (blockedDomains.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = ToJsonArray(blockedDomains), ["action"] = "reject" });
        if (directDomains.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = ToJsonArray(directDomains), ["action"] = "route", ["outbound"] = "direct" });
        if (proxyDomains.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = ToJsonArray(proxyDomains), ["action"] = "route", ["outbound"] = finalOutbound });
        if (settings.BypassLan)
            rules.Add(new JsonObject { ["ip_is_private"] = true, ["action"] = "route", ["outbound"] = "direct" });
        foreach (var customRule in RoutingPolicyCompiler.Compile(settings.RouteRules, finalOutbound))
            rules.Add(customRule);
        if (settings.QuicMode != "proxy")
        {
            var quic = new JsonObject { ["protocol"] = new JsonArray("quic") };
            if (settings.QuicMode == "direct") { quic["action"] = "route"; quic["outbound"] = "direct"; }
            else quic["action"] = "reject";
            rules.Add(quic);
        }
        return rules;
    }

    private static JsonArray ToJsonArray(IEnumerable<string> values) =>
        new(values.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());

    private static JsonObject BuildTun(AppSettings settings) => new()
    {
        ["type"] = "tun", ["tag"] = "tun-in", ["interface_name"] = "Tornex",
        ["address"] = new JsonArray(settings.TunIPv4, settings.TunIPv6), ["mtu"] = settings.Mtu,
        ["auto_route"] = true, ["strict_route"] = true, ["dns_mode"] = "hijack"
    };

    private static string BuildWireGuard(NodeProfile profile, AppSettings settings)
    {
        var config = WireGuardConfigParser.Parse(profile.RawConfig);
        var peers = new JsonArray();
        foreach (var peer in config.Peers)
        {
            var item = new JsonObject
            {
                ["address"] = peer.EndpointHost, ["port"] = peer.EndpointPort, ["public_key"] = peer.PublicKey,
                ["allowed_ips"] = new JsonArray(peer.AllowedIps.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray())
            };
            if (peer.PreSharedKey is not null) item["pre_shared_key"] = peer.PreSharedKey;
            if (peer.KeepaliveSeconds.HasValue) item["persistent_keepalive_interval"] = peer.KeepaliveSeconds.Value;
            if (peer.Reserved.Count > 0) item["reserved"] = new JsonArray(peer.Reserved.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
            peers.Add(item);
        }
        var endpoint = new JsonObject
        {
            ["type"] = "wireguard", ["tag"] = "wireguard-ep", ["system"] = false, ["mtu"] = config.Mtu,
            ["address"] = new JsonArray(config.Addresses.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()), ["private_key"] = config.PrivateKey, ["peers"] = peers
        };
        var inbounds = new JsonArray(BuildTun(settings), new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = settings.MixedProxyPort
        });
        var dnsAddress = settings.DnsProvider == "Google" ? ("8.8.8.8", "dns.google") : settings.DnsProvider == "Quad9" ? ("9.9.9.9", "dns.quad9.net") : ("1.1.1.1", "cloudflare-dns.com");
        var dns = new JsonObject
        {
            ["servers"] = new JsonArray(new JsonObject
            {
                ["type"] = "https", ["tag"] = "remote-dns", ["server"] = dnsAddress.Item1,
                ["server_port"] = 443, ["path"] = "/dns-query", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = dnsAddress.Item2 }, ["detour"] = "wireguard-ep"
            }),
            ["final"] = "remote-dns", ["strategy"] = settings.DnsStrategy
        };
        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = settings.LogLevel, ["timestamp"] = true },
            ["dns"] = dns, ["inbounds"] = inbounds, ["endpoints"] = new JsonArray(endpoint),
            ["outbounds"] = new JsonArray(new JsonObject { ["type"] = "direct", ["tag"] = "direct" }, new JsonObject { ["type"] = "block", ["tag"] = "block" }),
            ["route"] = new JsonObject { ["auto_detect_interface"] = true, ["rules"] = BuildRoutingRules(settings, "wireguard-ep"), ["final"] = "wireguard-ep" }
        };
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private static string BuildCustom(NodeProfile profile, AppSettings settings)
    {
        var root = JsonNode.Parse(profile.RawConfig)?.AsObject() ?? throw new FormatException("Пустой JSON");
        if (root.ContainsKey("protocol")) throw new FormatException("Xray JSON не может быть передан sing-box напрямую. Нужна отдельная конвертация Xray → sing-box.");
        if (root["type"] is JsonValue typeValue && root["server"] is not null)
        {
            var single = (JsonObject)root.DeepClone();
            if (string.IsNullOrWhiteSpace(single["tag"]?.ToString())) single["tag"] = "proxy";
            root = new JsonObject
            {
                ["outbounds"] = new JsonArray(single, new JsonObject { ["type"] = "direct", ["tag"] = "direct" }, new JsonObject { ["type"] = "block", ["tag"] = "block" }),
                ["route"] = new JsonObject { ["final"] = single["tag"]?.ToString() ?? "proxy" }
            };
        }
        if (root["outbounds"] is not JsonArray outbounds || outbounds.Count == 0 || !outbounds.OfType<JsonObject>().Any(o => !string.IsNullOrWhiteSpace(o["type"]?.ToString())))
            throw new FormatException("В sing-box JSON не найден массив outbounds");
        var firstProxy = outbounds.OfType<JsonObject>().FirstOrDefault(o => !new[] { "direct", "block", "dns", "selector", "urltest" }.Contains(o["type"]?.ToString() ?? ""));
        var routeBeforeMerge = root["route"] as JsonObject;
        var configuredFinal = routeBeforeMerge?["final"]?.ToString();
        var finalOutboundObject = !string.IsNullOrWhiteSpace(configuredFinal)
            ? outbounds.OfType<JsonObject>().FirstOrDefault(o => string.Equals(o["tag"]?.ToString(), configuredFinal, StringComparison.Ordinal))
            : null;
        firstProxy ??= finalOutboundObject ?? outbounds.OfType<JsonObject>().FirstOrDefault(o => o["type"]?.ToString() is "selector" or "urltest");
        if (firstProxy is null) throw new FormatException("В sing-box JSON нет подходящего proxy, selector или urltest outbound");
        if (string.IsNullOrWhiteSpace(firstProxy["tag"]?.ToString()))
        {
            if (firstProxy["type"]?.ToString() is "selector" or "urltest")
                throw new FormatException("У selector/urltest outbound должен быть задан tag.");
            firstProxy["tag"] = "proxy";
        }
        if (root["inbounds"] is not JsonArray inbounds) { inbounds = new JsonArray(); root["inbounds"] = inbounds; }
        var tun = inbounds.OfType<JsonObject>().FirstOrDefault(i => i["type"]?.ToString() == "tun");
        if (tun is null) { tun = BuildTun(settings); inbounds.Insert(0, tun); }
        else
        {
            tun["tag"] ??= "tun-in"; tun["interface_name"] ??= "Tornex";
            tun["address"] = new JsonArray(settings.TunIPv4, settings.TunIPv6); tun["mtu"] = settings.Mtu;
            tun["auto_route"] = true; tun["strict_route"] = true; tun["dns_mode"] = "hijack";
        }
        if (!inbounds.OfType<JsonObject>().Any(i => i["type"]?.ToString() == "mixed"))
            inbounds.Add(new JsonObject { ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = settings.MixedProxyPort });
        if (root["route"] is not JsonObject route) { route = new JsonObject(); root["route"] = route; }
        route["auto_detect_interface"] = true;
        if (string.IsNullOrWhiteSpace(route["final"]?.ToString())) route["final"] = firstProxy["tag"]?.ToString() ?? "proxy";
        var finalOutbound = route["final"]?.ToString() ?? firstProxy["tag"]?.ToString() ?? "proxy";
        var finalObject = outbounds.OfType<JsonObject>().FirstOrDefault(o => string.Equals(o["tag"]?.ToString(), finalOutbound, StringComparison.Ordinal));
        var dnsDetour = finalObject?["type"]?.ToString() is "selector" or "urltest"
            ? finalOutbound
            : firstProxy["tag"]?.ToString() ?? "proxy";
        var userRules = BuildRoutingRules(settings, finalOutbound);
        if (route["rules"] is JsonArray existingRules)
        {
            var combinedRules = new JsonArray();
            foreach (var rule in userRules) combinedRules.Add(rule?.DeepClone());
            foreach (var rule in existingRules) combinedRules.Add(rule?.DeepClone());
            route["rules"] = combinedRules;
        }
        else if (userRules.Count > 0) route["rules"] = userRules;
        if (root["dns"] is not JsonObject dns)
        {
            var dnsAddress = settings.DnsProvider switch
            {
                "Google" => (Address: "8.8.8.8", Name: "dns.google"),
                "Quad9" => (Address: "9.9.9.9", Name: "dns.quad9.net"),
                _ => (Address: "1.1.1.1", Name: "cloudflare-dns.com")
            };
            dns = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["type"] = "https", ["tag"] = "tornex-dns", ["server"] = dnsAddress.Address,
                    ["server_port"] = 443, ["path"] = "/dns-query",
                    ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = dnsAddress.Name },
                    ["detour"] = dnsDetour
                }),
                ["final"] = "tornex-dns", ["strategy"] = settings.DnsStrategy
            };
            root["dns"] = dns;
        }
        if (root["log"] is not JsonObject log) { log = new JsonObject(); root["log"] = log; }
        log["timestamp"] = true;
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private static JsonObject BuildOutbound(NodeProfile profile)
    {
        var scheme = profile.RawConfig.Split("://", 2, StringSplitOptions.None)[0].ToLowerInvariant();
        if (scheme == "vmess") return BuildVmess(profile.RawConfig);
        var normalized = scheme == "ss" ? NormalizeShadowsocks(profile.RawConfig) : profile.RawConfig;
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri)) throw new FormatException("Не удалось разобрать URI-ссылку");
        var q = ProfileParser.Query(uri);
        var server = uri.Host;
        var port = uri.Port;
        if (server.Length == 0 || port is < 1 or > 65535) throw new FormatException("Нет адреса сервера или порта");
        JsonObject Base(string type) => new() { ["type"] = type, ["tag"] = "proxy", ["server"] = server, ["server_port"] = port };
        switch (scheme)
        {
            case "vless":
            {
                var uuid = Decode(uri.UserInfo);
                if (uuid.Length == 0) throw new FormatException("В VLESS отсутствует UUID");
                var result = Base("vless"); result["uuid"] = uuid;
                if (q.GetValueOrDefault("flow") is { Length: > 0 } flow) result["flow"] = flow;
                AddTls(result, server, q, q.GetValueOrDefault("security")?.Equals("tls", StringComparison.OrdinalIgnoreCase) == true || q.GetValueOrDefault("security")?.Equals("reality", StringComparison.OrdinalIgnoreCase) == true);
                AddTransport(result, q.GetValueOrDefault("type") ?? q.GetValueOrDefault("network"), q.GetValueOrDefault("path"), q.GetValueOrDefault("host"), q.GetValueOrDefault("serviceName") ?? q.GetValueOrDefault("service_name"));
                return result;
            }
            case "trojan":
            {
                var password = Decode(uri.UserInfo);
                if (password.Length == 0) throw new FormatException("В Trojan отсутствует пароль");
                var result = Base("trojan"); result["password"] = password;
                AddTls(result, server, q, true);
                AddTransport(result, q.GetValueOrDefault("type") ?? q.GetValueOrDefault("network"), q.GetValueOrDefault("path"), q.GetValueOrDefault("host"), q.GetValueOrDefault("serviceName") ?? q.GetValueOrDefault("service_name"));
                return result;
            }
            case "ss":
            {
                var credentials = Decode(uri.UserInfo);
                if (!credentials.Contains(':')) credentials = Encoding.UTF8.GetString(ProfileParser.TryBase64(credentials) ?? throw new FormatException("Некорректная Shadowsocks авторизация"));
                var method = credentials.Split(':', 2)[0]; var password = credentials.Contains(':') ? credentials[(credentials.IndexOf(':') + 1)..] : "";
                if (method.Length == 0 || password.Length == 0) throw new FormatException("В Shadowsocks отсутствуют method/password");
                var result = Base("shadowsocks"); result["method"] = method; result["password"] = password; return result;
            }
            case "socks": case "socks5":
            {
                var result = Base("socks"); var user = Decode(uri.UserInfo);
                if (user.Length > 0) { result["username"] = user.Split(':', 2)[0]; if (user.Contains(':')) result["password"] = user[(user.IndexOf(':') + 1)..]; }
                return result;
            }
            case "hy2": case "hysteria2":
            {
                var password = Decode(uri.UserInfo); if (password.Length == 0) throw new FormatException("В Hysteria2 отсутствует пароль");
                var result = Base("hysteria2"); result["password"] = password;
                var obfs = q.GetValueOrDefault("obfs") ?? ""; var obfsPassword = q.GetValueOrDefault("obfs-password") ?? "";
                if (obfs.Length > 0) { if (obfsPassword.Length == 0) throw new FormatException("Для obfs требуется obfs-password"); result["obfs"] = new JsonObject { ["type"] = obfs, ["password"] = obfsPassword }; }
                AddTls(result, server, q, true); return result;
            }
            case "tuic":
            {
                var credentials = Decode(uri.UserInfo); var parts = credentials.Split(':', 2);
                if (parts.Length != 2 || parts[0].Length == 0 || parts[1].Length == 0) throw new FormatException("TUIC ожидает UUID:password");
                var congestion = q.GetValueOrDefault("congestion_control") ?? "cubic";
                var relay = q.GetValueOrDefault("udp_relay_mode") ?? "native";
                if (!new[] { "cubic", "new_reno", "bbr" }.Contains(congestion) || !new[] { "native", "quic" }.Contains(relay)) throw new FormatException("Некорректные параметры TUIC");
                var result = Base("tuic"); result["uuid"] = parts[0]; result["password"] = parts[1]; result["congestion_control"] = congestion; result["udp_relay_mode"] = relay;
                result["zero_rtt_handshake"] = IsTrue(q.GetValueOrDefault("zero_rtt_handshake")) || IsTrue(q.GetValueOrDefault("zero_rtt"));
                if (q.TryGetValue("heartbeat", out var heartbeat) && heartbeat.Length > 0) result["heartbeat"] = heartbeat;
                AddTls(result, server, q, true); return result;
            }
            case "anytls":
            {
                var password = Decode(uri.UserInfo); if (password.Length == 0) throw new FormatException("В AnyTLS отсутствует пароль");
                var result = Base("anytls"); result["password"] = password;
                foreach (var key in new[] { "idle_session_check_interval", "idle_session_timeout" }) if (q.TryGetValue(key, out var duration) && duration.Length > 0) result[key] = duration;
                if (q.TryGetValue("min_idle_session", out var min) && int.TryParse(min, out var minCount)) result["min_idle_session"] = minCount;
                AddTls(result, server, q, true); return result;
            }
            default: throw new FormatException($"Протокол {scheme} не поддержан");
        }
    }

    private static JsonObject BuildVmess(string raw)
    {
        var encoded = raw["vmess://".Length..].Split('#', '?')[0];
        var data = JsonNode.Parse(ProfileParser.TryBase64(encoded) ?? throw new FormatException("Некорректная VMess Base64"))?.AsObject() ?? throw new FormatException("Некорректный VMess JSON");
        string S(string key) => data[key]?.ToString() ?? "";
        if (!int.TryParse(S("port"), out var port) || port is < 1 or > 65535 || S("add").Length == 0 || S("id").Length == 0) throw new FormatException("VMess: отсутствуют обязательные поля");
        var result = new JsonObject
        {
            ["type"] = "vmess", ["tag"] = "proxy", ["server"] = S("add"), ["server_port"] = port,
            ["uuid"] = S("id"), ["security"] = S("scy").Length == 0 ? "auto" : S("scy"),
            ["alter_id"] = int.TryParse(S("aid"), out var aid) ? aid : 0
        };
        if (S("tls").Equals("tls", StringComparison.OrdinalIgnoreCase))
        {
            var q = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            { ["sni"] = S("sni").Length > 0 ? S("sni") : S("host"), ["fp"] = S("fp"), ["alpn"] = S("alpn") };
            AddTls(result, S("add"), q, true);
        }
        AddTransport(result, S("net").Length == 0 ? "tcp" : S("net"), S("path"), S("host"), S("path"));
        return result;
    }

    private static void AddTls(JsonObject target, string host, IReadOnlyDictionary<string, string> q, bool enabled)
    {
        if (!enabled) return;
        if (IsTrue(Get(q, "allowInsecure")) || IsTrue(Get(q, "allow_insecure")) || IsTrue(Get(q, "insecure")))
            throw new FormatException("Tornex отклоняет отключение проверки TLS-сертификатов");
        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = First(Get(q, "sni"), Get(q, "serverName"), host),
            ["insecure"] = false
        };
        var alpn = Get(q, "alpn");
        if (!string.IsNullOrWhiteSpace(alpn)) tls["alpn"] = new JsonArray(alpn.Split(',').Select(x => JsonValue.Create(x.Trim())).ToArray());
        var fingerprint = First(Get(q, "fp"), Get(q, "fingerprint"));
        if (fingerprint.Length > 0) tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fingerprint };
        if (string.Equals(Get(q, "security"), "reality", StringComparison.OrdinalIgnoreCase))
        {
            var key = First(Get(q, "pbk"), Get(q, "publicKey")); var shortId = First(Get(q, "sid"), Get(q, "shortId")).ToLowerInvariant();
            var decoded = ProfileParser.TryBase64(key);
            if (decoded?.Length != 32 || shortId.Length > 16 || shortId.Length % 2 != 0 || shortId.Any(c => !Uri.IsHexDigit(c)))
                throw new FormatException("Reality требует корректные pbk (32 байта Base64URL) и sid");
            tls["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = key, ["short_id"] = shortId };
        }
        target["tls"] = tls;
    }

    private static void AddTransport(JsonObject target, string? rawType, string? path, string? host, string? serviceName)
    {
        var type = (rawType ?? "").ToLowerInvariant();
        if (type.Length == 0 || type is "tcp" or "raw") return;
        var transport = new JsonObject { ["type"] = type switch { "h2" => "http", "splithttp" or "xhttp" => throw new FormatException("XHTTP / splithttp не поддерживается sing-box. Для этого узла требуется совместимое ядро Xray."), _ => type } };
        if (!new[] { "ws", "grpc", "http", "httpupgrade", "quic" }.Contains(transport["type"]!.ToString())) throw new FormatException($"Транспорт {type} не поддерживается");
        if (!string.IsNullOrWhiteSpace(path)) transport["path"] = path;
        switch (type)
        {
            case "grpc": if (!string.IsNullOrWhiteSpace(serviceName)) transport["service_name"] = serviceName; break;
            case "http": case "h2": if (!string.IsNullOrWhiteSpace(host)) transport["host"] = new JsonArray(host.Split(',').Select(x => JsonValue.Create(x.Trim())).ToArray()); break;
            case "httpupgrade": if (!string.IsNullOrWhiteSpace(host)) transport["host"] = host; break;
            case "ws": if (!string.IsNullOrWhiteSpace(host)) transport["headers"] = new JsonObject { ["Host"] = host }; break;
        }
        target["transport"] = transport;
    }

    private static string NormalizeShadowsocks(string raw)
    {
        var body = raw["ss://".Length..]; var fragmentIndex = body.IndexOf('#'); var fragment = fragmentIndex >= 0 ? body[fragmentIndex..] : "";
        var noFragment = fragmentIndex >= 0 ? body[..fragmentIndex] : body; var queryIndex = noFragment.IndexOf('?');
        var query = queryIndex >= 0 ? noFragment[queryIndex..] : ""; var authority = queryIndex >= 0 ? noFragment[..queryIndex] : noFragment;
        if (!authority.Contains('@')) return "ss://" + Encoding.UTF8.GetString(ProfileParser.TryBase64(authority) ?? throw new FormatException("Некорректная Shadowsocks Base64")) + query + fragment;
        var user = authority[..authority.IndexOf('@')];
        if (!ProfileParser.Decode(user).Contains(':')) return "ss://" + Encoding.UTF8.GetString(ProfileParser.TryBase64(user) ?? throw new FormatException("Некорректная Shadowsocks авторизация")) + "@" + authority[(authority.IndexOf('@') + 1)..] + query + fragment;
        return raw;
    }

    private static string Decode(string text) => Uri.UnescapeDataString(text);
    private static bool IsTrue(string? value) => value is not null && (value.Equals("1") || value.Equals("true", StringComparison.OrdinalIgnoreCase));
    private static string Get(IReadOnlyDictionary<string, string> q, string key) => q.TryGetValue(key, out var value) ? value : "";
    private static string First(params string[] values) => values.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? "";
}
