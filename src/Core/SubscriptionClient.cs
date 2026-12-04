using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Text;

namespace TornexVPN.Desktop.Core;

public sealed record SubscriptionFetchResult(
    List<NodeProfile> Profiles,
    string FinalUrl,
    DateTimeOffset DownloadedAt,
    string? UserInfo,
    string? WebPageUrl);

/// <summary>HTTPS subscription downloader with redirect, size and metadata validation.</summary>
public sealed class SubscriptionClient
{
    // Match the Android client's 1.5 MiB subscription response limit.
    private const int MaxResponseBytes = 1_500_000;
    private const int MaxRedirects = 3;
    public async Task<SubscriptionFetchResult> FetchAsync(
        string sourceUrl,
        int timeoutSeconds = 15,
        CancellationToken cancellationToken = default,
        string? userAgent = null,
        string? cookie = null,
        bool allowInsecureTls = false)
    {
        if (!Uri.TryCreate(sourceUrl.Trim(), UriKind.Absolute, out var current) ||
            current.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(current.Host) ||
            !string.IsNullOrEmpty(current.UserInfo))
            throw new FormatException("Подписка должна использовать HTTPS и не содержать логин или пароль в URL.");

        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            // Insecure TLS is an explicit per-subscription opt-in and remains off by default.
            ServerCertificateCustomValidationCallback = (_, _, _, errors) =>
                allowInsecureTls || errors == SslPolicyErrors.None
        };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        var originalCookieOrigin = current.GetLeftPart(UriPartial.Authority);
        var safeUserAgent = string.IsNullOrWhiteSpace(userAgent)
            ? "TornexVPN/1.1.1 Windows"
            : userAgent.Replace("\r", " ").Replace("\n", " ").Trim();

        for (var redirect = 0; redirect <= MaxRedirects; redirect++)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 5, 60)));
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.TryAddWithoutValidation("User-Agent", safeUserAgent);
            request.Headers.Accept.ParseAdd("text/plain, application/json, */*");
            // Never forward HWID cookies to a different origin after a redirect.
            if (!string.IsNullOrWhiteSpace(cookie) &&
                string.Equals(current.GetLeftPart(UriPartial.Authority), originalCookieOrigin, StringComparison.OrdinalIgnoreCase))
                request.Headers.TryAddWithoutValidation("Cookie", cookie.Replace("\r", "").Replace("\n", ""));
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                if (redirect == MaxRedirects || response.Headers.Location is null)
                    throw new HttpRequestException("Подписка перенаправляет слишком много раз или не указывает адрес перенаправления.");
                current = response.Headers.Location.IsAbsoluteUri ? response.Headers.Location : new Uri(current, response.Headers.Location);
                if (current.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(current.Host) || !string.IsNullOrEmpty(current.UserInfo))
                    throw new HttpRequestException("Перенаправление подписки должно вести на HTTPS-адрес без учётных данных.");
                continue;
            }

            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                throw new HttpRequestException("Ответ подписки превышает 1,5 МБ.");

            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var ms = new MemoryStream();
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = await stream.ReadAsync(buffer, timeout.Token)) > 0)
            {
                if (ms.Length + read > MaxResponseBytes)
                    throw new HttpRequestException("Ответ подписки превышает 1,5 МБ.");
                ms.Write(buffer, 0, read);
            }

            var body = Encoding.UTF8.GetString(ms.ToArray()).TrimStart('\uFEFF');
            var profiles = ProfileImporter.ParseText(body);
            var userInfo = ReadHeader(response, "subscription-userinfo");
            var webPageUrl = ReadHeader(response, "profile-web-page-url");
            return new SubscriptionFetchResult(profiles, current.ToString(), DateTimeOffset.UtcNow, userInfo, webPageUrl);
        }

        throw new HttpRequestException("Не удалось загрузить подписку.");
    }

    private static string? ReadHeader(HttpResponseMessage response, string name)
    {
        if (response.Headers.TryGetValues(name, out var values)) return string.Join(";", values);
        if (response.Content.Headers.TryGetValues(name, out values)) return string.Join(";", values);
        return null;
    }
}
