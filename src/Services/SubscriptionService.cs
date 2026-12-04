using System.Net.Http;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

public sealed record SubscriptionFetchResult(IReadOnlyList<NodeProfile> Nodes, long? UploadBytes, long? DownloadBytes, long? TotalBytes, DateTimeOffset? ExpiresAt);

public sealed class SubscriptionService
{
    private const int MaxResponseBytes = 4_000_000;
    private const int MaxRedirects = 3;
    private static readonly HttpClient Client = CreateClient();

    public async Task<SubscriptionFetchResult> FetchAsync(string address, CancellationToken token = default)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var current) || current.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(current.UserInfo))
            throw new FormatException("Подписки загружаются только по HTTPS; логин и пароль в URL не допускаются.");

        for (var redirect = 0; ; redirect++)
        {
            token.ThrowIfCancellationRequested();
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.UserAgent.ParseAdd("TornexVPN-Windows/2.1.0");
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if (IsRedirect(response.StatusCode))
            {
                if (redirect >= MaxRedirects) throw new InvalidOperationException("Превышено допустимое число перенаправлений подписки.");
                var location = response.Headers.Location ?? throw new InvalidDataException("Сервер вернул перенаправление без Location.");
                var next = location.IsAbsoluteUri ? location : new Uri(current, location.OriginalString);
                if (next.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(next.UserInfo))
                    throw new InvalidOperationException("Перенаправление подписки на HTTP или URL с учётными данными заблокировано.");
                current = next;
                continue;
            }

            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                throw new InvalidDataException("Ответ подписки превышает 4 МБ");
            await using var stream = await response.Content.ReadAsStreamAsync(token);
            using var memory = new MemoryStream();
            var buffer = new byte[32 * 1024];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, token);
                if (read == 0) break;
                if (memory.Length + read > MaxResponseBytes) throw new InvalidDataException("Ответ подписки превышает 4 МБ");
                memory.Write(buffer, 0, read);
            }
            var body = Encoding.UTF8.GetString(memory.ToArray()).TrimStart('\uFEFF');
            var nodes = ProfileParser.ParseText(body);
            if (nodes.Count == 0) throw new InvalidDataException("Подписка не содержит поддерживаемых профилей");
            var usage = response.Headers.TryGetValues("subscription-userinfo", out var values)
                ? ParseUsage(string.Join(";", values))
                : (null, null, null, (DateTimeOffset?)null);
            return new SubscriptionFetchResult(nodes, usage.Item1, usage.Item2, usage.Item3, usage.Item4);
        }
    }

    private static bool IsRedirect(HttpStatusCode code) => code is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect or HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private static (long?, long?, long?, DateTimeOffset?) ParseUsage(string raw)
    {
        var values = raw.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
            .ToDictionary(p => p[0].Trim(), p => p[1].Trim(), StringComparer.OrdinalIgnoreCase);
        static long? Number(Dictionary<string, string> d, string key) => d.TryGetValue(key, out var v) && long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n >= 0 ? n : null;
        var expiry = Number(values, "expire");
        DateTimeOffset? expires = expiry is > 0 ? DateTimeOffset.FromUnixTimeSeconds(expiry.Value) : null;
        return (Number(values, "upload"), Number(values, "download"), Number(values, "total"), expires);
    }

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    }
}
