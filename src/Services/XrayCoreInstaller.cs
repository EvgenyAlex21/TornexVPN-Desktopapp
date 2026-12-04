using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Installs the pinned official Xray-core Windows x64 release for transports not implemented by sing-box.</summary>
public sealed class XrayCoreInstaller
{
    public const string PinnedVersion = "26.11.9";
    private const long MaxArchiveBytes = 120L * 1024 * 1024;
    private static readonly HttpClient Http = PublicHttpsClient.Client;

    private static bool IsTrustedGithubHost(string host)
    {
        host = host.TrimEnd('.');
        return host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase) ||
               host.Equals("githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<HttpResponseMessage> SendWithSafeGithubRedirectsAsync(Uri start, string accept, CancellationToken token)
    {
        var current = start;
        for (var hop = 0; hop <= 5; hop++)
        {
            current = await PublicHttpsClient.ValidateAndPinAsync(current.AbsoluteUri, token);
            if (!IsTrustedGithubHost(current.IdnHost))
                throw new InvalidDataException("Xray-core можно загружать только с официальных доменов GitHub.");

            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.UserAgent.ParseAdd("TornexVPN/2.0 (+https://github.com/EvgenyAlex21/TornexVPN-Mobileapp)");
            request.Headers.Accept.ParseAdd(accept);
            var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null || hop == 5)
                    throw new HttpRequestException("Слишком много перенаправлений официального GitHub Releases.");
                current = location.IsAbsoluteUri ? location : new Uri(current, location);
                if (current.Scheme != Uri.UriSchemeHttps || !IsTrustedGithubHost(current.IdnHost))
                    throw new InvalidDataException("GitHub перенаправил загрузку Xray-core за пределы доверенных HTTPS-доменов.");
                continue;
            }
            if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps ||
                response.RequestMessage.RequestUri.Host.Length == 0 || !IsTrustedGithubHost(response.RequestMessage.RequestUri.IdnHost))
            {
                response.Dispose();
                throw new InvalidDataException("Финальный URL загрузки Xray-core не относится к доверенным HTTPS-доменам GitHub.");
            }
            return response;
        }
        throw new HttpRequestException("Не удалось загрузить Xray-core после перенаправлений.");
    }

    public bool IsInstalled => File.Exists(AppPaths.XrayExecutable);

    public string? GetInstalledVersion()
    {
        if (!IsInstalled) return null;
        try
        {
            var info = new ProcessStartInfo(AppPaths.XrayExecutable)
            {
                WorkingDirectory = AppPaths.XrayDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding = System.Text.Encoding.UTF8
            };
            info.ArgumentList.Add("version");
            using var process = Process.Start(info);
            if (process is null || !process.WaitForExit(7000)) { try { process?.Kill(true); } catch { } return null; }
            var text = process.StandardOutput.ReadToEnd() + Environment.NewLine + process.StandardError.ReadToEnd();
            var match = Regex.Match(text, @"(?i)Xray\s+(\d+\.\d+\.\d+)");
            return process.ExitCode == 0 ? (match.Success ? match.Groups[1].Value : text.Trim().Split('\n').FirstOrDefault()) : null;
        }
        catch { return null; }
    }

    public async Task InstallAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        AppPaths.EnsureDirectories();
        progress?.Report($"Проверка официального Xray-core v{PinnedVersion}…");
        var releaseUri = new Uri($"https://api.github.com/repos/XTLS/Xray-core/releases/tags/v{PinnedVersion}");
        using var releaseResponse = await SendWithSafeGithubRedirectsAsync(releaseUri, "application/vnd.github+json", cancellationToken);
        releaseResponse.EnsureSuccessStatusCode();
        using var release = JsonDocument.Parse(await releaseResponse.Content.ReadAsStreamAsync(cancellationToken));
        var returnedTag = release.RootElement.TryGetProperty("tag_name", out var tagElement) ? tagElement.GetString() : null;
        if (!string.Equals(returnedTag, "v" + PinnedVersion, StringComparison.Ordinal))
            throw new InvalidDataException($"GitHub вернул не тот релиз Xray-core: {returnedTag ?? "без tag_name"}.");
        var assets = release.RootElement.GetProperty("assets").EnumerateArray().ToList();
        var archiveName = "Xray-windows-64.zip";
        var asset = assets.FirstOrDefault(x => string.Equals(x.GetProperty("name").GetString(), archiveName, StringComparison.OrdinalIgnoreCase));
        if (asset.ValueKind == JsonValueKind.Undefined) throw new InvalidOperationException("В официальном релизе Xray-core не найден архив Xray-windows-64.zip.");
        var url = asset.GetProperty("browser_download_url").GetString() ?? throw new InvalidDataException("Пустой URL официального Xray asset.");
        if (!Uri.TryCreate(url, UriKind.Absolute, out var assetUri) || assetUri.Scheme != Uri.UriSchemeHttps || !IsTrustedGithubHost(assetUri.IdnHost))
            throw new InvalidDataException("GitHub Releases вернул недопустимый URL Xray-core.");
        var digest = asset.TryGetProperty("digest", out var digestValue) ? digestValue.GetString() : null;
        if (string.IsNullOrWhiteSpace(digest) || !digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) || digest.Length != 71)
            throw new InvalidDataException("GitHub Releases не предоставил SHA-256 digest архива Xray-core; установка отменена.");

        progress?.Report("Загрузка официального Xray-core…");
        using var archiveResponse = await SendWithSafeGithubRedirectsAsync(assetUri, "application/octet-stream", cancellationToken);
        archiveResponse.EnsureSuccessStatusCode();
        if (archiveResponse.Content.Headers.ContentLength is > MaxArchiveBytes) throw new InvalidDataException("Архив Xray-core превышает лимит 120 МБ.");
        await using var network = await archiveResponse.Content.ReadAsStreamAsync(cancellationToken);
        using var memory = new MemoryStream();
        var buffer = new byte[64 * 1024];
        while (true)
        {
            var read = await network.ReadAsync(buffer, cancellationToken);
            if (read == 0) break;
            if (memory.Length + read > MaxArchiveBytes) throw new InvalidDataException("Архив Xray-core превышает лимит 120 МБ.");
            memory.Write(buffer, 0, read);
            var length = archiveResponse.Content.Headers.ContentLength;
            if (length is > 0)
            {
                var percent = (int)Math.Clamp(memory.Length * 100L / length.Value, 0, 100);
                if (percent % 10 == 0) progress?.Report($"Загрузка Xray-core… {percent}%");
            }
        }
        var archiveBytes = memory.ToArray();
        var actualDigest = Convert.ToHexString(SHA256.HashData(archiveBytes)).ToLowerInvariant();
        var expectedDigest = digest[7..].ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actualDigest), Convert.FromHexString(expectedDigest)))
            throw new CryptographicException("SHA-256 архива Xray-core не совпадает с digest, опубликованным GitHub Releases.");

        var staging = Path.Combine(AppPaths.XrayDirectory, "staging-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            progress?.Report("Проверка содержимого архива Xray-core…");
            using var archiveStream = new MemoryStream(archiveBytes, writable: false);
            using var zip = new ZipArchive(archiveStream, ZipArchiveMode.Read);
            var required = new[] { "xray.exe", "geoip.dat", "geosite.dat" };
            foreach (var requiredName in required)
            {
                var entry = zip.Entries.FirstOrDefault(x => Path.GetFileName(x.FullName).Equals(requiredName, StringComparison.OrdinalIgnoreCase));
                if (entry is null) throw new InvalidDataException($"Официальный архив Xray-core не содержит {requiredName}.");
                if (entry.Length <= 0 || entry.Length > 90L * 1024 * 1024)
                    throw new InvalidDataException($"Файл {requiredName} в архиве Xray-core имеет недопустимый размер.");
                var destination = Path.Combine(staging, requiredName);
                await using var source = entry.Open();
                await using var target = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous);
                await source.CopyToAsync(target, cancellationToken);
            }
            foreach (var requiredName in required)
                File.Move(Path.Combine(staging, requiredName), Path.Combine(AppPaths.XrayDirectory, requiredName), overwrite: true);
        }
        finally { try { Directory.Delete(staging, true); } catch { } }

        var installed = GetInstalledVersion();
        if (installed is null || !installed.Contains(PinnedVersion, StringComparison.Ordinal))
            throw new InvalidOperationException("Xray-core был извлечён, но команда version не подтвердила ожидаемую версию. Проверьте журнал и файл xray.exe.");
        progress?.Report($"Xray-core {installed} установлен. SHA-256 архива проверен.");
    }
}
