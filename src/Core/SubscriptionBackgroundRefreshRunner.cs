using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Cryptography;

namespace TornexVPN.Desktop.Core;

/// <summary>Headless subscription updater invoked by Windows Task Scheduler.</summary>
public static class SubscriptionBackgroundRefreshRunner
{
    private const string MutexName = "Local\\TornexVPN.SubscriptionBackgroundRefresh";

    public static async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return;

        using var mutex = new Mutex(initiallyOwned: false, MutexName);
        var ownsMutex = false;
        try
        {
            try { ownsMutex = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { ownsMutex = true; }
            if (!ownsMutex)
            {
                StartupLog.Write("Фоновое обновление пропущено: другой экземпляр фонового обновления уже работает.");
                return;
            }

            if (IsGuiClientRunning())
            {
                StartupLog.Write("Фоновое обновление пропущено: Tornex открыт пользователем; обновление выполняет основной процесс.");
                return;
            }
            var store = new SecureProfileStore();
            var snapshot = await store.LoadAsync(cancellationToken);
            var networkAvailable = NetworkInterface.GetIsNetworkAvailable();
            if (!snapshot.Settings.AutoRefreshSubscriptions || !networkAvailable)
            {
                if (!networkAvailable)
                    StartupLog.Write("Фоновая загрузка подписок пропущена: Windows не сообщает о доступном сетевом подключении.");
                WindowsSubscriptionExpiryNotificationService.CheckAndNotify(
                    snapshot.Subscriptions, store.DataDirectory);
                return;
            }

            var client = new SubscriptionClient();
            var now = DateTimeOffset.UtcNow;
            foreach (var subscription in snapshot.Subscriptions.Where(x => x.Enabled).ToList())
            {
                cancellationToken.ThrowIfCancellationRequested();
                var interval = Math.Clamp(subscription.CustomRefreshIntervalMinutes ?? snapshot.Settings.SubscriptionRefreshIntervalMinutes, 30, 43800);
                if (now - subscription.UpdatedAt < TimeSpan.FromMinutes(interval)) continue;

                try
                {
                    var cookie = GetHwidCookieIfEnabled(store.DataDirectory, snapshot.Settings, subscription);
                    var fetched = await client.FetchAsync(
                        subscription.Url,
                        timeoutSeconds: snapshot.Settings.SubscriptionTimeoutSeconds,
                        cancellationToken: cancellationToken,
                        userAgent: snapshot.Settings.SubscriptionUserAgent,
                        cookie: cookie,
                        allowInsecureTls: snapshot.Settings.AllowInsecureSubscriptionCertificates || subscription.AllowInsecureTls);
                    if (fetched.Profiles.Count == 0)
                        throw new InvalidOperationException("Подписка вернула пустой список профилей; старые серверы сохранены.");

                    if (IsGuiClientRunning())
                    {
                        StartupLog.Write("Фоновое обновление остановлено: Tornex был открыт во время загрузки подписки.");
                        return;
                    }
                    var latest = await store.LoadAsync(cancellationToken);
                    if (!latest.Settings.AutoRefreshSubscriptions) return;
                    var latestSubscription = latest.Subscriptions.FirstOrDefault(x => x.Id == subscription.Id);
                    if (latestSubscription is null || !latestSubscription.Enabled || latestSubscription.Url != subscription.Url)
                        continue;

                    var count = ApplyRefresh(latest, latestSubscription, fetched);
                    await store.SaveAsync(latest, cancellationToken);
                    snapshot = latest;
                    StartupLog.Write($"Фоново обновлена подписка '{latestSubscription.Name}': серверов {count}.");
                    if (latest.Settings.NotifyOnSubscriptionUpdate)
                        await WindowsSubscriptionExpiryNotificationService.NotifySubscriptionUpdatedAsync(
                            latestSubscription.Name, count, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    StartupLog.Write($"Не удалось фоново обновить подписку '{subscription.Name}'. Следующая проверка будет выполнена по расписанию.", ex);
                }
            }

            var afterRefresh = await store.LoadAsync(cancellationToken);
            WindowsSubscriptionExpiryNotificationService.CheckAndNotify(
                afterRefresh.Subscriptions, store.DataDirectory);
        }
        finally
        {
            if (ownsMutex)
            {
                try { mutex.ReleaseMutex(); } catch { }
            }
        }
    }

    private static bool IsGuiClientRunning()
    {
        try
        {
            var currentName = Path.GetFileNameWithoutExtension(Environment.ProcessPath ?? "TornexVPN");
            return Process.GetProcessesByName(currentName).Any(process =>
            {
                try { return process.Id != Environment.ProcessId; }
                finally { process.Dispose(); }
            });
        }
        catch { return false; }
    }

    private static string? GetHwidCookieIfEnabled(string dataDirectory, AppSettings settings, SubscriptionProfile subscription)
    {
        if (!settings.SendHwidInCookie && !subscription.SendHwidCookie) return null;
        var path = Path.Combine(dataDirectory, "subscription-hwid.txt");
        try
        {
            var token = File.Exists(path) ? File.ReadAllText(path).Trim() : Guid.NewGuid().ToString("N");
            if (token.Length < 16) token = Guid.NewGuid().ToString("N");
            if (!File.Exists(path)) File.WriteAllText(path, token);
            return "HWID=" + token;
        }
        catch (Exception ex)
        {
            StartupLog.Write("Не удалось прочитать/создать HWID для подписки; запрос отправляется без Cookie.", ex);
            return null;
        }
    }

    private static int ApplyRefresh(AppSnapshot snapshot, SubscriptionProfile subscription, SubscriptionFetchResult fetched)
    {

        var distinctProfiles = fetched.Profiles
            .Where(x => !string.IsNullOrWhiteSpace(x.RawConfig))
            .DistinctBy(x => x.RawConfig, StringComparer.Ordinal)
            .ToList();
        if (distinctProfiles.Count == 0)
            throw new InvalidOperationException("В ответе нет распознаваемых VPN-конфигураций.");

        var oldNodes = snapshot.Nodes
            .Where(node => node.SubscriptionId == subscription.Id)
            .ToList();
        var oldByConfig = oldNodes
            .GroupBy(node => node.RawConfig, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => new Queue<NodeProfile>(group), StringComparer.Ordinal);
        var capacity = Math.Max(0, 2000 - (snapshot.Nodes.Count - oldNodes.Count));
        if (capacity == 0)
            throw new InvalidOperationException("Достигнут общий лимит в 2000 серверов. Старые серверы подписки сохранены.");

        var selectedBefore = snapshot.SelectedNodeId;
        string? selectedReplacement = null;
        var replacements = distinctProfiles.Take(capacity).ToList();
        foreach (var node in replacements)
        {
            node.SubscriptionId = subscription.Id;
            if (oldByConfig.TryGetValue(node.RawConfig, out var queue) && queue.Count > 0)
            {
                var previous = queue.Dequeue();
                node.Id = previous.Id;
                node.Name = previous.Name;
                node.Favorite = previous.Favorite;
                node.AddedAt = previous.AddedAt;
                node.LastLatencyMs = previous.LastLatencyMs;
                node.LastProbeStatus = previous.LastProbeStatus;
                node.LastProbeAt = previous.LastProbeAt;
                node.LastTunnelLatencyMs = previous.LastTunnelLatencyMs;
            }
            if (oldNodes.Any(old => old.Id == selectedBefore && old.RawConfig == node.RawConfig))
                selectedReplacement = node.Id;
        }

        foreach (var old in oldNodes) snapshot.Nodes.Remove(old);
        snapshot.Nodes.AddRange(replacements);
        subscription.NodeIds = replacements.Select(x => x.Id).ToList();
        subscription.UpdatedAt = fetched.DownloadedAt;
        subscription.Usage = ParseUsage(fetched.UserInfo) ?? subscription.Usage;
        subscription.WebPageUrl = ParseHttpsUrl(fetched.WebPageUrl) ?? subscription.WebPageUrl;
        if (oldNodes.Any(x => x.Id == selectedBefore))
            snapshot.SelectedNodeId = selectedReplacement ?? replacements.FirstOrDefault()?.Id ?? snapshot.Nodes.FirstOrDefault()?.Id;
        return replacements.Count;
    }

    private static SubscriptionUsage? ParseUsage(string? header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        var values = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var token in header.Split([';', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = token.IndexOf('=');
            if (separator <= 0) continue;
            if (long.TryParse(token[(separator + 1)..].Trim(), out var number) && number >= 0)
                values[token[..separator].Trim()] = number;
        }
        var upload = values.GetValueOrDefault("upload");
        var download = values.GetValueOrDefault("download");
        var total = values.GetValueOrDefault("total");
        var expire = values.GetValueOrDefault("expire");
        if (!values.ContainsKey("upload") && !values.ContainsKey("download") && !values.ContainsKey("total") && expire <= 0)
            return null;
        return new SubscriptionUsage
        {
            UploadBytes = values.ContainsKey("upload") ? upload : null,
            DownloadBytes = values.ContainsKey("download") ? download : null,
            TotalBytes = values.ContainsKey("total") ? total : null,
            ExpiresAtEpochSeconds = expire > 0 ? expire : null,
            FetchedAt = DateTimeOffset.UtcNow
        };
    }

    private static string? ParseHttpsUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 2048) return null;
        return Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) &&
               uri.Scheme == Uri.UriSchemeHttps && !string.IsNullOrWhiteSpace(uri.Host) &&
               string.IsNullOrEmpty(uri.UserInfo) ? uri.ToString() : null;
    }
}
