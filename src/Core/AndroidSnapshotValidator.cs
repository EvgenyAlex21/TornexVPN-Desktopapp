using System.Text;
using System.Text.RegularExpressions;
using TornexVPN.Desktop.Core.Engine;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Mirrors Android EncryptedProfileStore.validateSnapshot so the Windows vault and
/// Android-compatible backup/import path enforce the same data invariants.
/// Windows-only fields are deliberately left to their owning services.
/// </summary>
internal static class AndroidSnapshotValidator
{
    private const int MaxNodes = 2_000;
    private const int MaxSubscriptions = 200;
    private const int MaxNodeConfigBytes = 1024 * 1024;
    private const int MaxVaultPlaintextBytes = 16 * 1024 * 1024;

    private static readonly Regex DnsServerNamePattern = new("^[A-Za-z0-9.-]{1,253}$", RegexOptions.CultureInvariant);
    private static readonly Regex AndroidDomainPattern = new("^([a-z0-9-]+\\.)*[a-z0-9-]+$", RegexOptions.CultureInvariant);
    private static readonly Regex RuleSetTagPattern = new("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", RegexOptions.CultureInvariant);

    public static void Validate(AppSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        snapshot.Nodes ??= [];
        snapshot.Subscriptions ??= [];
        snapshot.Settings ??= new AppSettings();

        Require(snapshot.Nodes.Count <= MaxNodes, "В хранилище не может быть больше 2000 серверов");
        Require(snapshot.Subscriptions.Count <= MaxSubscriptions, "В хранилище не может быть больше 200 подписок");
        Require(snapshot.Nodes.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() == snapshot.Nodes.Count,
            "В хранилище обнаружены повторяющиеся ID серверов");
        Require(snapshot.Subscriptions.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() == snapshot.Subscriptions.Count,
            "В хранилище обнаружены повторяющиеся ID подписок");

        var nodeIds = snapshot.Nodes.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var subscriptionIds = snapshot.Subscriptions.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);

        foreach (var node in snapshot.Nodes)
        {
            Require(!string.IsNullOrWhiteSpace(node.Id) && node.Id.Length <= 128, "Некорректный ID сервера");
            Require(!string.IsNullOrWhiteSpace(node.Name) && node.Name.Length <= 256, "Название сервера должно содержать от 1 до 256 символов");
            Require(!string.IsNullOrWhiteSpace(node.Protocol) && node.Protocol.Length <= 32, "Некорректный тип протокола");
            Require(node.Host.Length <= 253, "Адрес сервера слишком длинный");
            Require(node.Port is >= 0 and <= 65535, "Некорректный порт сервера");
            Require(!string.IsNullOrWhiteSpace(node.RawConfig) &&
                    Encoding.UTF8.GetByteCount(node.RawConfig) <= MaxNodeConfigBytes,
                "Конфигурация сервера пуста или превышает 1 МиБ");
            if (!node.Protocol.Equals("JSON", StringComparison.OrdinalIgnoreCase))
                Require(!string.IsNullOrWhiteSpace(node.Host) && node.Port is >= 1 and <= 65535,
                    "У сервера отсутствует корректный адрес или порт");
            Require(node.SubscriptionId is null || subscriptionIds.Contains(node.SubscriptionId),
                "Сервер ссылается на отсутствующую подписку");
        }

        foreach (var subscription in snapshot.Subscriptions)
        {
            Require(!string.IsNullOrWhiteSpace(subscription.Id) && subscription.Id.Length <= 128, "Некорректный ID подписки");
            Require(!string.IsNullOrWhiteSpace(subscription.Name) && subscription.Name.Length <= 256, "Название подписки должно содержать от 1 до 256 символов");
            Require(subscription.Url.Length <= 2048, "URL подписки слишком длинный");
            Require(subscription.Description.Length <= 1000, "Описание подписки слишком длинное");
            Require(IsHttpsUrl(subscription.Url, requireNoUserInfo: false),
                "Подписки в хранилище должны использовать корректный HTTPS URL");
            Require(subscription.NodeIds.Count <= MaxNodes &&
                    subscription.NodeIds.Distinct(StringComparer.Ordinal).Count() == subscription.NodeIds.Count,
                "Подписка содержит слишком много серверов или повторяющиеся ID");
            Require(subscription.NodeIds.All(nodeIds.Contains), "Подписка ссылается на отсутствующий сервер");

            if (subscription.Usage is { } usage)
            {
                var values = new[] { usage.UploadBytes, usage.DownloadBytes, usage.TotalBytes, usage.ExpiresAtEpochSeconds };
                Require(values.Where(x => x.HasValue).All(x => x!.Value >= 0), "Метаданные лимита подписки содержат отрицательное значение");
                Require(usage.FetchedAt.ToUnixTimeMilliseconds() >= 0, "Некорректная дата получения лимита подписки");
            }

            if (subscription.WebPageUrl is { } pageUrl)
                Require(pageUrl.Length <= 2048 && IsHttpsUrl(pageUrl, requireNoUserInfo: true),
                    "Ссылка на страницу подписки должна использовать HTTPS");
            if (subscription.SupportUrl is { } supportUrl)
                Require(supportUrl.Length <= 2048 && IsHttpsUrl(supportUrl, requireNoUserInfo: true),
                    "Ссылка поддержки должна использовать HTTPS");
            Require(subscription.CustomRefreshIntervalMinutes is null ||
                    subscription.CustomRefreshIntervalMinutes is >= 30 and <= 43_800,
                "Индивидуальный интервал подписки должен быть от 30 минут до 730 часов");
        }

        Require(snapshot.SelectedNodeId is null || nodeIds.Contains(snapshot.SelectedNodeId),
            "Выбранный сервер отсутствует в хранилище");

        ValidateSettings(snapshot.Settings);

        var estimatedBytes = snapshot.Nodes.Sum(node =>
            (long)Encoding.UTF8.GetByteCount(node.RawConfig) +
            node.Name.Length + node.Protocol.Length + node.Host.Length + node.Id.Length + 128L)
            + snapshot.Subscriptions.Sum(subscription =>
                (long)subscription.Url.Length + subscription.Name.Length + subscription.Id.Length +
                subscription.NodeIds.Sum(id => (long)id.Length) + 128L);
        Require(estimatedBytes <= MaxVaultPlaintextBytes,
            "Суммарный размер данных хранилища превышает 16 МиБ");

        var androidEncoded = AndroidSnapshotCodec.Serialize(snapshot);
        Require(androidEncoded.Length <= MaxVaultPlaintextBytes,
            "Android-совместимый снимок превышает допустимый размер 16 МиБ");
        var encoded = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(snapshot,
            new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        Require(encoded.Length <= MaxVaultPlaintextBytes, "Хранилище превышает допустимый размер 16 МиБ");
    }

    private static void ValidateSettings(AppSettings settings)
    {
        Require(settings.SelectedPackages.Count <= 500 &&
                settings.SelectedPackages.All(x => x.Length is >= 3 and <= 255 &&
                    System.Text.RegularExpressions.Regex.IsMatch(
                        x, "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
            "В настройках маршрутизации найдено некорректное Android package ID");
        Require(settings.WindowsSelectedProcessNames.Count <= 500 &&
                settings.WindowsSelectedProcessNames.All(RoutingPolicyCompiler.IsValidProcessName),
            "В Windows-списке выбранных процессов найдено некорректное имя EXE");
        Require(settings.DirectDomains.Count <= 200 && settings.ProxyDomains.Count <= 200 && settings.BlockedDomains.Count <= 200,
            "Слишком много доменных правил маршрутизации");
        Require((settings.DirectDomains.Concat(settings.ProxyDomains).Concat(settings.BlockedDomains))
                .All(x => x.Length is >= 1 and <= 253 && AndroidDomainPattern.IsMatch(x)),
            "В настройках маршрутизации найден некорректный домен (допускаются обычные домены и поддомены без схемы и wildcard)");

        Require(settings.LatencyTestUrl.Length <= 2048 && IsHttpsUrl(settings.LatencyTestUrl, requireNoUserInfo: true),
            "URL проверки задержки должен быть HTTPS без логина и пароля");
        Require(settings.SubscriptionRefreshIntervalMinutes is >= 30 and <= 43_800,
            "Интервал автообновления должен быть от 30 минут до 730 часов");
        Require(settings.Mtu is >= 1280 and <= 9000, "MTU должен находиться в диапазоне 1280–9000");
        ValidateCidr(settings.TunIpv4Cidr, AddressFamilyBytes.IPv4);
        ValidateCidr(settings.TunIpv6Cidr, AddressFamilyBytes.IPv6);

        Require(settings.DnsStrategy is "prefer_ipv4" or "prefer_ipv6" or "ipv4_only" or "ipv6_only",
            "Некорректная DNS-стратегия");
        Require(settings.MultiplexProtocol is "h2mux" or "smux" or "yamux",
            "Некорректный протокол мультиплексирования");
        Require(settings.MultiplexMaxConnections is >= 1 and <= 32,
            "Число соединений мультиплексирования должно быть от 1 до 32");
        Require(settings.TlsFragmentFallbackDelayMillis is >= 100 and <= 5000,
            "Задержка фрагментации TLS должна быть от 100 до 5000 мс");
        Require(settings.DomainStrategy is "as_is" or "ip_if_non_match" or "ip_on_demand",
            "Некорректная стратегия доменов");
        Require(settings.LogLevel is "trace" or "debug" or "info" or "warn" or "error" or "fatal" or "panic",
            "Некорректный уровень журнала");

        Require(settings.RouteRules.Count <= 100, "Можно сохранить не более 100 пользовательских правил");
        Require(settings.RemoteRuleSets.Count <= 20, "Можно сохранить не более 20 удалённых rule-set");
        Require(settings.RemoteDnsProtocol is "https" or "tls" or "quic" or "h3" or "udp",
            "Некорректный транспорт DNS");
        Require(settings.RemoteDnsAddress.Length is >= 1 and <= 253 &&
                !settings.RemoteDnsAddress.Any(char.IsWhiteSpace) &&
                IpLiteral.TryParse(settings.RemoteDnsAddress) is not null,
            "Некорректный адрес удалённого DNS");
        Require(DnsServerNamePattern.IsMatch(settings.RemoteDnsServerName), "Некорректное TLS-имя удалённого DNS");
        Require(settings.BootstrapDnsAddress.Length is >= 1 and <= 64 &&
                !settings.BootstrapDnsAddress.Any(char.IsWhiteSpace) &&
                IpLiteral.TryParse(settings.BootstrapDnsAddress) is not null,
            "Некорректный адрес bootstrap DNS");
        Require(DnsServerNamePattern.IsMatch(settings.BootstrapDnsServerName), "Некорректное TLS-имя bootstrap DNS");

        Require(settings.LocalSocksPort is >= 1024 and <= 65535 &&
                settings.LocalHttpPort is >= 1024 and <= 65535 &&
                settings.LocalSocksPort != settings.LocalHttpPort,
            "Порты локального SOCKS/HTTP должны быть разными и находиться в диапазоне 1024–65535");
        Require(settings.LocalProxyUsername.Length is >= 1 and <= 64 &&
                !settings.LocalProxyUsername.Any(char.IsWhiteSpace),
            "Некорректный логин локального прокси");
        Require(settings.LocalProxyPassword.Length is >= 16 and <= 128,
            "Пароль локального прокси должен содержать 16–128 символов");
        Require(!settings.LocalProxyAllowLan || (settings.LocalProxyAuthEnabled && settings.LocalProxyEnabled),
            "Доступ к локальному прокси из LAN требует включённой авторизации и самого прокси");

        Require(settings.QuicMode is "proxy" or "direct" or "reject", "Некорректная политика QUIC");
        Require(settings.TlsFragmentMode is "record" or "hello", "Некорректный режим TLS-фрагментации");
        Require(settings.VlessPacketEncoding is "xudp" or "packetaddr" or "disabled",
            "Некорректное кодирование UDP-пакетов VLESS");
        Require(settings.ThemeMode is "system" or "dark" or "light" or "green" or "dendi" or "amoled",
            "Некорректная тема приложения");
        Require(settings.ConnectionStyle is "classic" or "compact", "Некорректный стиль подключения");
        Require(settings.LogRetentionHours is 0 or 1 or 6 or 24 or 168, "Некорректный срок хранения журнала");

        Require(settings.ExcludedRouteCidrs.Count <= 64 &&
                settings.ExcludedRouteCidrs.Distinct(StringComparer.Ordinal).Count() == settings.ExcludedRouteCidrs.Count,
            "Некорректный список исключённых маршрутов");
        foreach (var cidr in settings.ExcludedRouteCidrs)
            ValidateCidr(cidr, null);

        Require(settings.PingMethod is "tcp" or "icmp" or "proxy_get" or "proxy_head", "Некорректный способ проверки задержки");
        Require(settings.PingMode is "default" or "double" or "keepalive", "Некорректный режим проверки задержки");
        Require(settings.PingTimeoutSeconds is >= 3 and <= 30, "Тайм-аут ping должен быть от 3 до 30 секунд");
        Require(settings.PingDisplayMode is "numeric" or "scale" or "both" or "dots", "Некорректный режим отображения ping");
        Require(settings.SubscriptionTimeoutSeconds is >= 5 and <= 60, "Тайм-аут подписки должен быть от 5 до 60 секунд");
        Require(settings.SubscriptionUserAgent.Length is >= 1 and <= 256 &&
                !settings.SubscriptionUserAgent.Contains('\r') && !settings.SubscriptionUserAgent.Contains('\n'),
            "Некорректный User-Agent подписки");
        Require(settings.UiFontScale is >= 0.85 and <= 1.3, "Масштаб шрифта должен быть от 85% до 130%");
        Require(settings.PingTestUrl.Length <= 2048 && IsHttpsUrl(settings.PingTestUrl, requireNoUserInfo: true),
            "URL проверки ping должен быть корректным HTTPS-адресом");

        Require(settings.RouteRules.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() == settings.RouteRules.Count,
            "Повторяющиеся ID правил маршрутизации");
        foreach (var rule in settings.RouteRules)
        {
            Require(!string.IsNullOrWhiteSpace(rule.Id) && rule.Id.Length <= 128, "Некорректный ID правила маршрутизации");
            Require(!string.IsNullOrWhiteSpace(rule.Name) && rule.Name.Length <= 128,
                "Название правила должно содержать от 1 до 128 символов");
            Require(rule.Domains.Count <= 50 && rule.IpCidrs.Count <= 50,
                "В одном правиле допускается не более 50 доменов и IP-сетей");
            Require(rule.Domains.Concat(rule.IpCidrs).All(x => !string.IsNullOrWhiteSpace(x) && x.Length <= 253),
                "Некорректное условие правила маршрутизации");
            Require(rule.Network is "all" or "tcp" or "udp" or "icmp", "Некорректный сетевой протокол правила");
            Require(rule.Outbound is "proxy" or "direct" or "block", "Некорректное действие правила");
            Require(rule.Ports.Length <= 128, "Список портов слишком длинный");
        }

        Require(settings.RemoteRuleSets.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() == settings.RemoteRuleSets.Count,
            "Повторяющиеся ID rule-set");
        foreach (var ruleSet in settings.RemoteRuleSets)
        {
            Require(!string.IsNullOrWhiteSpace(ruleSet.Id) && ruleSet.Id.Length <= 128, "Некорректный ID rule-set");
            Require(RuleSetTagPattern.IsMatch(ruleSet.Tag), "Некорректный tag rule-set");
            Require(ruleSet.Url.Length <= 2048 && IsHttpsUrl(ruleSet.Url, requireNoUserInfo: true),
                "Удалённый rule-set должен иметь корректный HTTPS URL без учётных данных");
            Require(ruleSet.Format is "binary" or "source", "Поддерживаются только binary и source rule-set");
            Require(ruleSet.Outbound is "proxy" or "direct" or "block", "Некорректный маршрут rule-set");
        }

        Require(settings.DirectIpCidrs.Count <= 200 && settings.BlockedIpCidrs.Count <= 200,
            "Слишком много IP/CIDR правил маршрутизации Windows");
        foreach (var cidr in settings.DirectIpCidrs.Concat(settings.BlockedIpCidrs))
            ValidateIpOrCidr(cidr);
        Require(settings.DirectProcessNames.Count <= 200 && settings.ProxyProcessNames.Count <= 200 &&
                settings.BlockedProcessNames.Count <= 200,
            "Слишком много правил маршрутизации по процессам Windows");
        Require(settings.DirectProcessNames.Concat(settings.ProxyProcessNames).Concat(settings.BlockedProcessNames)
                .All(RoutingPolicyCompiler.IsValidProcessName),
            "Некорректное имя процесса Windows: укажите имя EXE без пути и недопустимых символов");
    }

    private static bool IsHttpsUrl(string value, bool requireNoUserInfo)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        return Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
               uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               !string.IsNullOrWhiteSpace(uri.Host) &&
               (!requireNoUserInfo || string.IsNullOrEmpty(uri.UserInfo));
    }

    private enum AddressFamilyBytes { IPv4 = 4, IPv6 = 16 }

    private static void ValidateIpOrCidr(string value)
    {
        if (!value.Contains('/'))
        {
            Require(IpLiteral.TryParse(value) is not null, "Некорректный IP-адрес в правилах маршрутизации Windows");
            return;
        }
        ValidateCidr(value, null);
    }

    private static void ValidateCidr(string value, AddressFamilyBytes? expectedFamily)
    {
        if (!IpLiteral.IsValidCidr(value))
            throw new InvalidDataException("Некорректный CIDR/IP-адрес.");
        var host = value[..value.IndexOf('/')];
        var address = IpLiteral.TryParse(host);
        var expectedLength = expectedFamily switch
        {
            AddressFamilyBytes.IPv4 => 4,
            AddressFamilyBytes.IPv6 => 16,
            _ => address?.GetAddressBytes().Length
        };
        Require(address is not null && address.GetAddressBytes().Length == expectedLength,
            expectedFamily == AddressFamilyBytes.IPv4
                ? "IPv4 TUN должен содержать IPv4-адрес"
                : expectedFamily == AddressFamilyBytes.IPv6
                    ? "IPv6 TUN должен содержать IPv6-адрес"
                    : "Неподдерживаемый тип IP в CIDR");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }
}
