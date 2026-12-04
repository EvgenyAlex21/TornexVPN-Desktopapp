using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Reads and writes the JSON snapshot format used by Android EncryptedProfileStore.
/// Keeping this wire format makes password-protected .nxb backups portable between
/// the Android and Windows clients, even though their at-rest key protection differs.
/// </summary>
public static class AndroidSnapshotCodec
{
    public static byte[] Serialize(AppSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var root = new JsonObject
        {
            ["schemaVersion"] = 11,
            ["nodes"] = new JsonArray(snapshot.Nodes.Select(node => (JsonNode?)new JsonObject
            {
                ["id"] = node.Id,
                ["name"] = node.Name,
                ["protocol"] = node.Protocol,
                ["host"] = node.Host,
                ["port"] = node.Port,
                ["rawConfig"] = node.RawConfig,
                ["favorite"] = node.Favorite,
                ["subscriptionId"] = node.SubscriptionId,
                ["addedAt"] = node.AddedAt.ToUnixTimeMilliseconds()
            }).ToArray()),
            ["subscriptions"] = new JsonArray(snapshot.Subscriptions.Select(subscription =>
            {
                var item = subscription.AdditionalAndroidFields?.DeepClone() as JsonObject ?? new JsonObject();
                item["id"] = subscription.Id;
                item["name"] = subscription.Name;
                item["url"] = subscription.Url;
                item["updatedAt"] = subscription.UpdatedAt.ToUnixTimeMilliseconds();
                item["nodeIds"] = new JsonArray(subscription.NodeIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
                item["pinned"] = subscription.Pinned;
                item["hideServers"] = subscription.HideServers;
                item["showOnHome"] = subscription.ShowOnHome;
                item["enabled"] = subscription.Enabled;
                item["description"] = subscription.Description;
                if (!string.IsNullOrWhiteSpace(subscription.WebPageUrl)) item["webPageUrl"] = subscription.WebPageUrl;
                else item.Remove("webPageUrl");
                if (!string.IsNullOrWhiteSpace(subscription.SupportUrl)) item["supportUrl"] = subscription.SupportUrl;
                else item.Remove("supportUrl");
                if (subscription.Usage is { } usage)
                {
                    var usageJson = item["usage"] as JsonObject ?? new JsonObject();
                    usageJson["fetchedAtMillis"] = usage.FetchedAt.ToUnixTimeMilliseconds();
                    if (usage.UploadBytes.HasValue) usageJson["uploadBytes"] = usage.UploadBytes.Value;
                    if (usage.DownloadBytes.HasValue) usageJson["downloadBytes"] = usage.DownloadBytes.Value;
                    if (usage.TotalBytes.HasValue) usageJson["totalBytes"] = usage.TotalBytes.Value;
                    if (usage.ExpiresAtEpochSeconds.HasValue) usageJson["expiresAtEpochSeconds"] = usage.ExpiresAtEpochSeconds.Value;
                    item["usage"] = usageJson;
                }
                else item.Remove("usage");
                return (JsonNode?)item;
            }).ToArray()),
            ["settings"] = SerializeSettings(snapshot.Settings),
            ["selectedNodeId"] = snapshot.SelectedNodeId
        };
        return System.Text.Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    public static AppSnapshot Deserialize(ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length is < 1 or > 4 * 1024 * 1024)
            throw new InvalidDataException("Размер данных резервной копии недопустим (максимум 4 МиБ).");
        var root = JsonNode.Parse(plaintext) as JsonObject
            ?? throw new InvalidDataException("Резервная копия не содержит объект Android-снимка.");
        var schemaVersion = (int?)root["schemaVersion"] ?? -1;
        if (schemaVersion is < 1 or > 11)
            throw new InvalidDataException($"Версия схемы Android-снимка {schemaVersion} не поддерживается.");

        var nodes = new List<NodeProfile>();
        if (root["nodes"] is JsonArray nodeArray)
        {
            if (nodeArray.Count > 2000) throw new InvalidDataException("В резервной копии больше 2000 серверов.");
            foreach (var value in nodeArray)
            {
                var item = value as JsonObject ?? throw new InvalidDataException("Некорректная запись сервера в резервной копии.");
                nodes.Add(new NodeProfile
                {
                    Id = ReadString(item, "id", Guid.NewGuid().ToString("N")),
                    Name = ReadString(item, "name", "Новый сервер"),
                    Protocol = ReadString(item, "protocol", "JSON"),
                    Host = ReadString(item, "host", ""),
                    Port = ReadInt(item, "port", 0),
                    RawConfig = ReadString(item, "rawConfig", ""),
                    Favorite = ReadBool(item, "favorite", false),
                    SubscriptionId = ReadNullableString(item, "subscriptionId"),
                    AddedAt = FromUnixMilliseconds(ReadLong(item, "addedAt", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))
                });
            }
        }

        var subscriptions = new List<SubscriptionProfile>();
        if (root["subscriptions"] is JsonArray subscriptionArray)
        {
            if (subscriptionArray.Count > 200) throw new InvalidDataException("В резервной копии больше 200 подписок.");
            foreach (var value in subscriptionArray)
            {
                var item = value as JsonObject ?? throw new InvalidDataException("Некорректная запись подписки в резервной копии.");
                var nodeIds = item["nodeIds"] is JsonArray ids
                    ? ids.Select(id => id?.GetValue<string>()).Where(id => !string.IsNullOrWhiteSpace(id)).Cast<string>().ToList()
                    : [];
                SubscriptionUsage? usage = null;
                if (item["usage"] is JsonObject usageJson)
                {
                    usage = new SubscriptionUsage
                    {
                        UploadBytes = ReadNullableLong(usageJson, "uploadBytes"),
                        DownloadBytes = ReadNullableLong(usageJson, "downloadBytes"),
                        TotalBytes = ReadNullableLong(usageJson, "totalBytes"),
                        ExpiresAtEpochSeconds = ReadNullableLong(usageJson, "expiresAtEpochSeconds"),
                        FetchedAt = FromUnixMilliseconds(ReadLong(usageJson, "fetchedAtMillis", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))
                    };
                }
                subscriptions.Add(new SubscriptionProfile
                {
                    Id = ReadString(item, "id", Guid.NewGuid().ToString("N")),
                    Name = ReadString(item, "name", "Подписка"),
                    Url = ReadString(item, "url", ""),
                    UpdatedAt = FromUnixMilliseconds(ReadLong(item, "updatedAt", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())),
                    NodeIds = nodeIds,
                    Usage = usage,
                    Pinned = ReadBool(item, "pinned", false),
                    HideServers = ReadBool(item, "hideServers", false),
                    ShowOnHome = ReadBool(item, "showOnHome", true),
                    Enabled = ReadBool(item, "enabled", true),
                    Description = ReadString(item, "description", ""),
                    WebPageUrl = ReadNullableString(item, "webPageUrl"),
                    SupportUrl = ReadNullableString(item, "supportUrl"),
                    AdditionalAndroidFields = (JsonObject)item.DeepClone()
                });
            }
        }

        var settings = DeserializeSettings(root["settings"] as JsonObject ?? new JsonObject());
        var selectedId = ReadNullableString(root, "selectedNodeId");
        if (selectedId is not null && nodes.All(node => node.Id != selectedId)) selectedId = null;
        return new AppSnapshot { Nodes = nodes, Subscriptions = subscriptions, Settings = settings, SelectedNodeId = selectedId };
    }

    private static JsonObject SerializeSettings(AppSettings settings)
    {
        var json = settings.AdditionalAndroidSettings?.DeepClone() as JsonObject ?? new JsonObject();
        json["dnsMode"] = settings.DnsMode;
        json["routingMode"] = settings.RoutingMode;
        json["directDomains"] = ToJsonArray(settings.DirectDomains);
        json["proxyDomains"] = ToJsonArray(settings.ProxyDomains);
        json["blockedDomains"] = ToJsonArray(settings.BlockedDomains);
        json["autoReconnect"] = settings.AutoReconnect;
        json["bypassLan"] = settings.BypassLan;
        json["autoRefreshSubscriptions"] = settings.AutoRefreshSubscriptions;
        json["autoPingServers"] = settings.AutoPingServers;
        json["latencyTestUrl"] = settings.LatencyTestUrl;
        json["autoRefreshOnLaunch"] = settings.AutoRefreshOnLaunch;
        json["subscriptionRefreshIntervalMinutes"] = settings.SubscriptionRefreshIntervalMinutes;
        json["subscriptionRequestTimeoutSeconds"] = settings.SubscriptionTimeoutSeconds;
        json["sniffingEnabled"] = settings.SniffingEnabled;
        json["mtu"] = settings.Mtu;
        json["tunIpv4Cidr"] = settings.TunIpv4Cidr;
        json["tunIpv6Cidr"] = settings.TunIpv6Cidr;
        json["dnsStrategy"] = settings.DnsStrategy;
        json["logLevel"] = settings.LogLevel;
        json["confirmDelete"] = settings.ConfirmDelete;
        json["themeMode"] = settings.ThemeMode;
        return json;
    }

    private static AppSettings DeserializeSettings(JsonObject json) => new()
    {
        ThemeMode = ReadString(json, "themeMode", "dark"),
        RoutingMode = ReadString(json, "routingMode", "all"),
        DnsMode = ReadString(json, "dnsMode", "cloudflare"),
        DnsStrategy = ReadString(json, "dnsStrategy", "prefer_ipv4"),
        AutoReconnect = ReadBool(json, "autoReconnect", true),
        BypassLan = ReadBool(json, "bypassLan", true),
        AutoRefreshSubscriptions = ReadBool(json, "autoRefreshSubscriptions", false),
        AutoPingServers = ReadBool(json, "autoPingServers", false),
        AutoRefreshOnLaunch = ReadBool(json, "autoRefreshOnLaunch", false),
        SniffingEnabled = ReadBool(json, "sniffingEnabled", true),
        Mtu = Math.Clamp(ReadInt(json, "mtu", 1400), 1280, 9000),
        TunIpv4Cidr = ReadString(json, "tunIpv4Cidr", "172.19.0.1/30"),
        TunIpv6Cidr = ReadString(json, "tunIpv6Cidr", "fdfe:dcba:9876::1/126"),
        LogLevel = ReadString(json, "logLevel", "warn"),
        LatencyTestUrl = ReadString(json, "latencyTestUrl", "https://www.gstatic.com/generate_204"),
        SubscriptionTimeoutSeconds = Math.Clamp(ReadInt(json, "subscriptionRequestTimeoutSeconds", 15), 5, 60),
        SubscriptionRefreshIntervalMinutes = Math.Clamp(ReadInt(json, "subscriptionRefreshIntervalMinutes", 1440), 30, 43800),
        ConfirmDelete = ReadBool(json, "confirmDelete", true),
        DirectDomains = ReadStringList(json, "directDomains", 200),
        ProxyDomains = ReadStringList(json, "proxyDomains", 200),
        BlockedDomains = ReadStringList(json, "blockedDomains", 200),
        AdditionalAndroidSettings = (JsonObject)json.DeepClone()
    };

    private static JsonArray ToJsonArray(IEnumerable<string> values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    private static List<string> ReadStringList(JsonObject obj, string key, int limit) => obj[key] is JsonArray array
        ? array.Take(limit).Select(x => x?.GetValue<string>()?.Trim()).Where(x => !string.IsNullOrWhiteSpace(x)).Cast<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList()
        : [];
    private static string ReadString(JsonObject obj, string key, string fallback) => (string?)obj[key] ?? fallback;
    private static string? ReadNullableString(JsonObject obj, string key) => (string?)obj[key] is { Length: > 0 } value && !value.Equals("null", StringComparison.OrdinalIgnoreCase) ? value : null;
    private static bool ReadBool(JsonObject obj, string key, bool fallback) => (bool?)obj[key] ?? fallback;
    private static int ReadInt(JsonObject obj, string key, int fallback) => (int?)obj[key] ?? fallback;
    private static long ReadLong(JsonObject obj, string key, long fallback) => (long?)obj[key] ?? fallback;
    private static long? ReadNullableLong(JsonObject obj, string key) => (long?)obj[key];
    private static DateTimeOffset FromUnixMilliseconds(long milliseconds)
    {
        try { return DateTimeOffset.FromUnixTimeMilliseconds(milliseconds); }
        catch (ArgumentOutOfRangeException) { return DateTimeOffset.UtcNow; }
    }
}
