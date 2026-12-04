namespace TornexVPN.Desktop.Core;

public sealed record StoreFeed(string Title, string Url, string Note = "");
public sealed record StoreProfileSource(string Owner, string Repository, string Description, IReadOnlyList<StoreFeed> Feeds);
public sealed record StorePaidOffer(string Title, string Url, string Note);

/// <summary>Windows presentation copy of the subscription directory shipped by the Android client.</summary>
public static class StoreCatalog
{
    public static IReadOnlyList<StoreProfileSource> FreeProfiles { get; } =
    [
        new("whoahaow", "whoahaow/rjsxrd", "Подтверждённые VPN-фиды проекта rjsxrd.",
        [
            new("Default · список 1", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/1.txt"),
            new("Default · список 6", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/6.txt"),
            new("Default · список 22", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/22.txt"),
            new("Default · список 23", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/23.txt"),
            new("Default · список 24", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/24.txt"),
            new("Default · список 25", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/25.txt"),
            new("All Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/default/all-secure.txt", "Объединённый защищённый список"),
            new("VLESS · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/vless-secure.txt"),
            new("VMess · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/vmess-secure.txt"),
            new("Trojan · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/trojan-secure.txt"),
            new("Shadowsocks · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/ss-secure.txt"),
            new("TUIC · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/tuic-secure.txt"),
            new("Hysteria2 · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/hysteria2-secure.txt"),
            new("HY2 · Secure", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/split-by-protocols/hy2-secure.txt")
        ]),
        new("igareck", "igareck/vpn-configs-for-russia", "Подборки конфигураций для разных сценариев сети и DPI.",
        [
            new("BLACK · VLESS Mobile", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt"),
            new("BLACK · SS Weak DPI", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS_WEAK_DPI_RUS.txt"),
            new("VLESS Reality · White Lists", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"),
            new("WHITE · CIDR (all)", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt"),
            new("WHITE · SNI (all)", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt")
        ]),
        new("FLAT447", "FLAT447/v2ray-lists", "Списки конфигураций, сгруппированные по типам и сценариям использования.",
        [
            new("BLACK LTE", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/BLACK_LTE.txt"),
            new("BLACK FULL", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/BLACK_FULL.txt"),
            new("WHITE FULL", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/WHITE_FULL.txt"),
            new("WHITE LITE", "https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/WHITE_LITE.txt")
        ]),
        new("histeenn", "histeenn/VLESS-PO-GRIBI", "Большая коллекция раздельных подписок. Доступны 25 списков.",
        Enumerable.Range(1, 25).Select(n => new StoreFeed($"Список №{n}", $"https://raw.githubusercontent.com/hiztin/VLESS-PO-GRIBI/main/deploy/subscriptions/{n}.txt", n == 4 ? "Публичный сборщик пометил файл как устаревший." : "")).ToArray()),
        new("indelingDanil", "indelingDanil/MyAppVPN-subs", "Подписки публикуются в ветке output репозитория MyAppVPN-subs.",
        [
            new("VLESS · основной список", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/vless.txt"),
            new("REALITY", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/reality.txt"),
            new("Mobile", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt"),
            new("All alive servers", "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/all.txt", "Большой архивный список; автор рекомендует использовать отдельные подборки.")
        ]),
        new("luxxuria", "luxxuria/harvester", "Подписки агрегатора с разными критериями отбора конфигураций.",
        [
            new("Ping tested", "https://raw.githubusercontent.com/luxxuria/harvester/main/ping_tested.txt", "Узлы прошли проверку TCP-доступности"),
            new("Speed tested", "https://raw.githubusercontent.com/luxxuria/harvester/main/speed_tested.txt", "Отобраны по результатам проверки скорости"),
            new("Non-RU", "https://raw.githubusercontent.com/luxxuria/harvester/main/non_ru.txt", "Список без российских узлов")
        ]),
        new("VAL41K", "VAL41K/bypass-rkn-blocks", "GitHub-репозиторий перенаправляет к актуальному зеркалу Codeberg.",
        [
            new("Обход · White List", "https://codeberg.org/VALCHIK/bypass-rkn-blocks/raw/branch/main/configs/obhod_WL"),
            new("Обход · Black List", "https://codeberg.org/VALCHIK/bypass-rkn-blocks/raw/branch/main/configs/obhod_BL")
        ]),
        new("Subzio", "Subzio/subzio", "Коллекция публичных VLESS, XHTTP, Hysteria2 и Trojan-конфигураций.",
        [new("Raw collection · bypass-all", "https://raw.githubusercontent.com/Subzio/subzio/main/WHITE_LIST_PROXY_COLLECTION.txt", "Большой агрегированный список")])
    ];

    public static IReadOnlyList<StorePaidOffer> PaidOffers { get; } =
    [
        new("Dendi VPN", "https://t.me/VPNDendibot?start=partner_p1_WEnx_OQDYDzWP82WRAA", "Открыть Telegram-бота для оформления подписки"),
        new("QuattroVPN", "https://telegram.me/QuattroVPN_BOT?start=r_ITb-zx41zpbS7kqm", "Открыть Telegram-бота для оформления подписки"),
        new("Dure VPN", "https://telegram.me/DureVpnBot?start=j6DE5d2BD", "Открыть Telegram-бота для оформления подписки"),
        new("Telegram · приглашение", "https://t.me/+I50SbCORLKU1YmEy", "Открыть приглашение в Telegram")
    ];
}
