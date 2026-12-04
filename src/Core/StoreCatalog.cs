namespace TornexVPN.Desktop.Core;

public sealed record StoreFeed(
    string Title,
    string Url,
    string Note = "",
    string? UnavailableReason = null);

public sealed record StoreProfileSource(
    string Owner,
    string Repository,
    string Description,
    IReadOnlyList<StoreFeed> Feeds,
    string? RelatedProjectUrl = null)
{
    public string ProfileUrl => $"https://github.com/{Owner}";
    public string RepositoryUrl => $"https://github.com/{Repository}";
}

public sealed record StorePaidOffer(string Title, string Url, string Note);

/// <summary>Windows-каталог источников синхронизирован с SubscriptionStoreCatalog.kt Android-клиента.</summary>
public static class StoreCatalog
{
    public static IReadOnlyList<StoreProfileSource> FreeProfiles { get; } = CreateFreeProfiles();

    public static IReadOnlyList<StorePaidOffer> PaidOffers { get; } =
    [
        new("Dendi VPN", "https://t.me/VPNDendibot?start=partner_p1_WEnx_OQDYDzWP82WRAA", "Открыть Telegram-бота для оформления подписки"),
        new("QuattroVPN", "https://telegram.me/QuattroVPN_BOT?start=r_ITb-zx41zpbS7kqm", "Открыть Telegram-бота для оформления подписки"),
        new("Dure VPN", "https://telegram.me/DureVpnBot?start=j6DE5d2BD", "Открыть Telegram-бота для оформления подписки"),
        new("Telegram · приглашение", "https://t.me/+I50SbCORLKU1YmEy", "Открыть приглашение в Telegram")
    ];

    private static IReadOnlyList<StoreProfileSource> CreateFreeProfiles()
    {
        var whoahaow = new List<StoreFeed>
        {
            new("Default · список 1", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/1.txt"),
            new("Default · список 6", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/6.txt"),
            new("Default · список 22", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/22.txt"),
            new("Default · список 23", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/23.txt"),
            new("Default · список 24", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/24.txt"),
            new("Default · список 25", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/25.txt"),
            new("All Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/all-secure.txt", "Объединённый защищённый список"),
            new("Bypass · полный список", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt", "476 конфигураций · последний заголовок Raw от 27.11.2026; мобильная версия README рекомендует отдельные части и проверку при добавлении"),
            new("VLESS · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/vless-secure.txt"),
            new("VMess · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/vmess-secure.txt"),
            new("Trojan · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/trojan-secure.txt"),
            new("Shadowsocks · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/ss-secure.txt"),
            new("ShadowsocksR · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/ssr-secure.txt"),
            new("TUIC · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/tuic-secure.txt"),
            new("Hysteria · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/hysteria-secure.txt"),
            new("Hysteria2 · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/hysteria2-secure.txt"),
            new("HY2 · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/hy2-secure.txt")
        };
        for (var index = 1; index <= 15; index++)
        {
            var unavailable = index == 6
                ? "Публичный сборщик пометил файл как устаревший. Ссылка оставлена для просмотра Raw."
                : null;
            var note = index == 6
                ? "Публичный сборщик ранее исключил файл как устаревший; повторно проверьте Raw перед добавлением"
                : "Отдельный файл: до 300 конфигураций";
            whoahaow.Add(new StoreFeed(
                $"Bypass · часть {index}",
                $"https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-{index}.txt",
                note,
                unavailable));
        }

        var igareck = new List<StoreFeed>
        {
            new("BLACK · VLESS", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
                "Опубликовано более 2 000 строк",
                "В текущей версии лимит одного импорта Tornex — 2 000 конфигураций; используйте мобильную подборку ниже."),
            new("BLACK · VLESS Mobile", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt"),
            new("BLACK · Shadowsocks + All", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt", "Список может содержать устаревшие/небезопасные параметры отдельных узлов"),
            new("BLACK · SS Weak DPI", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS_WEAK_DPI_RUS.txt"),
            new("VLESS Reality · White Lists", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"),
            new("WHITE · CIDR (all)", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt"),
            new("WHITE · CIDR (checked)", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
                "В опубликованной версии от 26.11.2026 список пустой", "На момент проверки файл содержал 0 конфигураций."),
            new("WHITE · SNI (all)", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt")
        };

        var flat447 = new List<StoreFeed>
        {
            new("BLACK LTE", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/BLACK_LTE.txt"),
            new("BLACK FULL", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/BLACK_FULL.txt"),
            new("WHITE FULL", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/WHITE_FULL.txt"),
            new("WHITE LITE", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/WHITE_LITE.txt")
        };

        var histeenn = Enumerable.Range(1, 25).Select(index => new StoreFeed(
            $"Список №{index}",
            $"https://raw.githubusercontent.com/hiztin/VLESS-PO-GRIBI/main/deploy/subscriptions/{index}.txt",
            index == 4 ? "Публичный сборщик исключил файл как устаревший; статус проверен 01.12.2026" : "",
            index == 4 ? "Публичный сборщик пометил этот Raw-файл как устаревший (21 день без обновления на 01.12.2026). Ссылка оставлена для просмотра." : null)).ToList();

        var indelingDanil = new List<StoreFeed>
        {
            new("VLESS · основной список", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/vless.txt"),
            new("REALITY", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/reality.txt"),
            new("Mobile", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt")
        };
        string[] countries = [
            "AE", "AM", "AT", "AU", "BE", "BG", "BR", "BY", "CA", "CH", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GE", "HK", "HU", "ID", "IE", "IL", "IN", "IR", "IT", "JP", "KR", "KZ", "LT", "LV", "MD", "MK", "MX", "NL", "NZ", "PL", "RO", "RS", "RU", "SC", "SE", "SG", "TH", "TR", "TW", "US", "VN"
        ];
        foreach (var country in countries.Distinct(StringComparer.Ordinal))
            indelingDanil.Add(new StoreFeed(
                $"Страна · {country}",
                $"https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/by-country/{country}.txt",
                "Файл страны, опубликованный в meta.json на 01.12.2026; по README — до 500 серверов"));
        indelingDanil.Add(new StoreFeed(
            "All alive servers",
            "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/all.txt",
            "Большой архивный список",
            "Автор предупреждает, что all.txt может занимать несколько мегабайт и не рассчитан на это приложение. Используйте отдельные списки VLESS, REALITY или Mobile."));

        return
        [
            new("whoahaow", "whoahaow/rjsxrd",
                "Подтверждённые VPN-фиды проекта rjsxrd. README также описывает дополнительные bypass-unsecure и Telegram-proxy наборы: первые помечены проектом как небезопасные/экспериментальные, вторые не являются обычными VPN-подписками; часть их Raw-ссылок сейчас возвращает 404 или не содержит конфигураций, поэтому они не показываются как доступные VPN-фиды.",
                whoahaow),
            new("igareck", "igareck/vpn-configs-for-russia", "Подборки конфигураций для разных сценариев сети и DPI.", igareck),
            new("FLAT447", "FLAT447/v2ray-lists", "Списки конфигураций, сгруппированные по типам и сценариям использования.", flat447),
            new("histeenn", "histeenn/VLESS-PO-GRIBI", "Большая коллекция раздельных подписок. Выберите конкретный список; все 25 файлов доступны отдельно.", histeenn),
            new("indelingDanil", "indelingDanil/MyAppVPN-subs",
                "Подписки публикуются в отдельной ветке output репозитория MyAppVPN-subs. Основной проект MyAppVPN указан отдельной ссылкой.",
                indelingDanil, "https://github.com/indelingDanil/MyAppVPN"),
            new("luxxuria", "luxxuria/harvester", "Подписки агрегатора с разными критериями отбора конфигураций.",
            [
                new("Ping tested", "https://raw.githubusercontent.com/luxxuria/harvester/main/ping_tested.txt", "Узлы прошли проверку TCP-доступности"),
                new("Speed tested", "https://raw.githubusercontent.com/luxxuria/harvester/main/speed_tested.txt", "Отобраны по результатам проверки скорости"),
                new("Non-RU", "https://raw.githubusercontent.com/luxxuria/harvester/main/non_ru.txt", "Список без российских узлов")
            ]),
            new("VAL41K", "VAL41K/bypass-rkn-blocks",
                "GitHub-репозиторий перенаправляет к актуальному зеркалу Codeberg. Ссылки ниже ведут прямо на Raw-файлы зеркала.",
            [
                new("Обход · White List", "https://codeberg.org/VALCHIK/bypass-rkn-blocks/raw/branch/main/configs/obhod_WL"),
                new("Обход · Black List", "https://codeberg.org/VALCHIK/bypass-rkn-blocks/raw/branch/main/configs/obhod_BL")
            ]),
            new("Subzio", "Subzio/subzio",
                "Коллекция публичных VLESS, XHTTP, Hysteria2 и Trojan-конфигураций без российских серверов.",
            [
                new("Raw collection · bypass-all", "https://raw.githubusercontent.com/Subzio/subzio/main/WHITE_LIST_PROXY_COLLECTION.txt",
                    "В заголовке Raw: 1 588 конфигураций · последнее обновление 01.12.2026 07:32; профиль внутри файла указывает на rjsxrd")
            ])
        ];
    }
}
