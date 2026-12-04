using System.Security.Cryptography;
using System.Text.Json;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Downloads remote sing-box rule sets through HTTPS into an atomic local cache.</summary>
public sealed class RemoteRuleSetService
{
    private const long MaxDownloadBytes = 32L * 1024 * 1024;
    private static readonly HttpClient Http = PublicHttpsClient.Client;

    public async Task UpdateAsync(RemoteRuleSetProfile profile, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        AppPaths.EnsureDirectories();
        var uri = await PublicHttpsClient.ValidateAndPinAsync(profile.Url, cancellationToken);
        var temporary = profile.FilePath + ".download";
        try
        {
            progress?.Report($"Загрузка rule-set «{profile.Name}»…");
            using var response = await SendWithSafeRedirectsAsync(uri, cancellationToken);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is > MaxDownloadBytes)
                throw new InvalidDataException("Rule-set превышает допустимый размер 32 МБ.");

            await using (var input = await response.Content.ReadAsStreamAsync(cancellationToken))
            await using (var output = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                var buffer = new byte[64 * 1024];
                long total = 0;
                var expected = response.Content.Headers.ContentLength;
                var lastPercent = -5;
                while (true)
                {
                    var read = await input.ReadAsync(buffer, cancellationToken);
                    if (read == 0) break;
                    total += read;
                    if (total > MaxDownloadBytes) throw new InvalidDataException("Rule-set превышает допустимый размер 32 МБ.");
                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    if (expected is > 0)
                    {
                        var percent = (int)Math.Clamp(total * 100L / expected.Value, 0, 100);
                        if (percent >= lastPercent + 5) { lastPercent = percent; progress?.Report($"Загрузка rule-set «{profile.Name}»: {percent}%"); }
                    }
                }
                await output.FlushAsync(cancellationToken);
            }

            if (profile.Format == "source") ValidateSourceRuleSet(temporary);
            else if (profile.Format != "binary") throw new InvalidDataException("Неподдерживаемый формат rule-set.");

            var digest = await ComputeSha256Async(temporary, cancellationToken);
            File.Move(temporary, profile.FilePath, overwrite: true);
            profile.LastUpdatedAt = DateTimeOffset.UtcNow;
            profile.LastSha256 = digest;
            progress?.Report($"Rule-set «{profile.Name}» обновлён. SHA-256: {digest[..12]}…");
        }
        finally
        {
            try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
        }
    }

    public async Task<int> UpdateDueAsync(IReadOnlyCollection<RemoteRuleSetProfile> profiles, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        var updated = 0;
        foreach (var profile in profiles.Where(p => p.Enabled))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var interval = profile.UpdateIntervalHours is 6 or 12 or 24 or 48 ? profile.UpdateIntervalHours : 24;
            if (profile.LastUpdatedAt.HasValue && DateTimeOffset.UtcNow - profile.LastUpdatedAt.Value < TimeSpan.FromHours(interval) && File.Exists(profile.FilePath)) continue;
            await UpdateAsync(profile, progress, cancellationToken);
            updated++;
        }
        return updated;
    }

        private static async Task<HttpResponseMessage> SendWithSafeRedirectsAsync(Uri start, CancellationToken token)
    {
        var current = start;
        for (var hop = 0; hop <= 4; hop++)
        {
            current = await PublicHttpsClient.ValidateAndPinAsync(current.AbsoluteUri, token);
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.UserAgent.ParseAdd("TornexVPN/2.0");
            request.Headers.Accept.ParseAdd("application/octet-stream, application/json;q=0.9, */*;q=0.5");
            var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null || hop == 4) throw new HttpRequestException("Слишком много перенаправлений rule-set.");
                current = await PublicHttpsClient.ValidateAndPinAsync((location.IsAbsoluteUri ? location : new Uri(current, location)).AbsoluteUri, token);
                continue;
            }
            if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
            {
                response.Dispose();
                throw new InvalidDataException("Rule-set перенаправлен на незащищённое HTTP-соединение.");
            }
            return response;
        }
        throw new HttpRequestException("Не удалось загрузить rule-set после перенаправлений.");
    }

    private static void ValidateSourceRuleSet(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(path), new JsonDocumentOptions { MaxDepth = 64 });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("version", out var version) || version.GetInt32() != 1 ||
            !root.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Исходный rule-set должен быть sing-box JSON с version=1 и массивом rules.");
        if (rules.GetArrayLength() is < 1 or > 100_000) throw new InvalidDataException("Количество правил source rule-set вне допустимого диапазона.");
    }

    private static async Task<string> ComputeSha256Async(string path, CancellationToken token)
    {
        await using var stream = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(stream, token);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
