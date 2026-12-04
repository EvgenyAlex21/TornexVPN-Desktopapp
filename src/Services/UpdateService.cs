using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

public sealed record UpdateManifest(string Version, string SetupUrl, string Sha256, string? ReleaseNotes);
public sealed record DownloadedUpdate(UpdateManifest Manifest, string InstallerPath);

/// <summary>HTTPS update manifest + SHA-256 + pinned Authenticode publisher verification.</summary>
public sealed class UpdateService
{
    private const long MaxInstallerBytes = 500L * 1024 * 1024;
    private static readonly HttpClient Http = PublicHttpsClient.Client;

    public async Task<UpdateManifest> GetManifestAsync(string manifestUrl, CancellationToken token = default)
    {
        var uri = await PublicHttpsClient.ValidateAndPinAsync(manifestUrl, token);
        using var response = await SendWithHttpsRedirectsAsync(uri, token);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > 256 * 1024) throw new InvalidDataException("Update manifest превышает лимит 256 КБ.");
        var jsonBytes = await response.Content.ReadAsByteArrayAsync(token);
        if (jsonBytes.Length > 256 * 1024) throw new InvalidDataException("Update manifest превышает лимит 256 КБ.");
        var json = System.Text.Encoding.UTF8.GetString(jsonBytes);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var version = Required(root, "version");
        if (!Version.TryParse(version, out _)) throw new InvalidDataException("В update manifest поле version должно быть версией вида 2.1.0.");
        var setup = Required(root, "setupUrl");
        _ = await PublicHttpsClient.ValidateAndPinAsync(setup, token);
        var sha = Required(root, "sha256").Trim();
        if (!Regex.IsMatch(sha, "^[A-Fa-f0-9]{64}$")) throw new InvalidDataException("В update manifest SHA-256 должен содержать 64 шестнадцатеричных символа.");
        var notes = root.TryGetProperty("releaseNotes", out var note) ? note.GetString() : null;
        return new UpdateManifest(version, setup, sha.ToLowerInvariant(), notes);
    }

    public async Task<DownloadedUpdate> DownloadAndVerifyAsync(UpdateManifest manifest, string publisherThumbprint, IProgress<string>? progress = null, CancellationToken token = default)
    {
        var expectedThumbprint = NormalizeThumbprint(publisherThumbprint);
        if (expectedThumbprint.Length < 40) throw new InvalidOperationException("Укажите закреплённый thumbprint сертификата издателя в настройках обновлений.");
        var uri = await PublicHttpsClient.ValidateAndPinAsync(manifest.SetupUrl, token);
        var updates = Path.Combine(AppPaths.Root, "updates");
        Directory.CreateDirectory(updates);
        var target = Path.Combine(updates, $"TornexVPN-Setup-{manifest.Version}.exe");
        var temp = target + ".download";
        try
        {
            using var response = await SendWithHttpsRedirectsAsync(uri, token, progress);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is > MaxInstallerBytes) throw new InvalidDataException("Установщик превышает лимит 500 МБ.");
            var expectedLength = response.Content.Headers.ContentLength;
            await using (var input = await response.Content.ReadAsStreamAsync(token))
            await using (var output = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 128 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                var buffer = new byte[128 * 1024];
                long written = 0;
                while (true)
                {
                    var count = await input.ReadAsync(buffer, token);
                    if (count == 0) break;
                    written += count;
                    if (written > MaxInstallerBytes) throw new InvalidDataException("Установщик превысил лимит 500 МБ.");
                    await output.WriteAsync(buffer.AsMemory(0, count), token);
                    if (expectedLength is > 0) progress?.Report($"Загрузка установщика: {Math.Clamp(written * 100L / expectedLength.Value, 0, 100)}%");
                }
                await output.FlushAsync(token);
            }
            progress?.Report("Проверка SHA-256 установщика…");
            await using var hashStream = File.OpenRead(temp);
            var actual = Convert.ToHexString(await SHA256.HashDataAsync(hashStream, token)).ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actual), Convert.FromHexString(manifest.Sha256)))
                throw new CryptographicException("SHA-256 установщика не совпадает с HTTPS-манифестом.");
            progress?.Report("Проверка Authenticode и сертификата издателя…");
            await VerifyAuthenticodeAsync(temp, expectedThumbprint, token);
            File.Move(temp, target, true);
            progress?.Report("Установщик проверен: SHA-256 и Authenticode соответствуют закреплённому издателю.");
            return new DownloadedUpdate(manifest, target);
        }
        finally { try { if (File.Exists(temp)) File.Delete(temp); } catch { } }
    }

    public static void LaunchInstallerAndExit(DownloadedUpdate update)
    {
        var info = new ProcessStartInfo
        {
            FileName = update.InstallerPath,
            Arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /CLOSEAPPLICATIONS",
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = Path.GetDirectoryName(update.InstallerPath) ?? AppPaths.Root
        };
        Process.Start(info);
    }

    private static async Task<HttpResponseMessage> SendWithHttpsRedirectsAsync(Uri start, CancellationToken token, IProgress<string>? progress = null)
    {
        var current = start;
        for (var hop = 0; hop <= 3; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.UserAgent.ParseAdd("TornexVPN-Updater/2.0");
            var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            progress?.Report("Получение HTTPS-обновления…");
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null) throw new InvalidDataException("Update server returned redirect without Location.");
                current = await PublicHttpsClient.ValidateAndPinAsync((location.IsAbsoluteUri ? location : new Uri(current, location)).AbsoluteUri, token);
                continue;
            }
            if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
            {
                response.Dispose();
                throw new InvalidDataException("Обновление перенаправлено с HTTPS.");
            }
            return response;
        }
        throw new InvalidDataException("Слишком много перенаправлений update server.");
    }

    private static async Task VerifyAuthenticodeAsync(string file, string expectedThumbprint, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Authenticode проверяется на Windows.");
        var escapedPath = file.Replace("'", "''", StringComparison.Ordinal);
        var script = "$s=Get-AuthenticodeSignature -LiteralPath '" + escapedPath + "'; if ($s.Status -ne 'Valid') { Write-Error ('Signature status: ' + $s.Status + ' ' + $s.StatusMessage); exit 11 }; $t=($s.SignerCertificate.Thumbprint -replace '\\s','').ToUpperInvariant(); if ($t -ne '" + expectedThumbprint + "') { Write-Error ('Publisher thumbprint mismatch: ' + $t); exit 12 }; exit 0";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var info = new ProcessStartInfo("powershell.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        info.ArgumentList.Add("-NoProfile");
        info.ArgumentList.Add("-NonInteractive");
        info.ArgumentList.Add("-ExecutionPolicy");
        info.ArgumentList.Add("Bypass");
        info.ArgumentList.Add("-EncodedCommand");
        info.ArgumentList.Add(encoded);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить PowerShell для проверки Authenticode.");
        var stdout = process.StandardOutput.ReadToEndAsync(token);
        var stderr = process.StandardError.ReadToEndAsync(token);
        await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token);
        if (process.ExitCode != 0) throw new CryptographicException("Authenticode-подпись установщика не прошла проверку: " + await stderr + await stdout);
    }
    private static string Required(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var property) || property.ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"В update manifest отсутствует строковое поле '{propertyName}'.");
        var value = property.GetString()?.Trim();
        if (string.IsNullOrWhiteSpace(value))
            throw new InvalidDataException($"Поле '{propertyName}' в update manifest не может быть пустым.");
        return value;
    }

    private static string NormalizeThumbprint(string? thumbprint)
    {
        var value = (thumbprint ?? string.Empty).Replace(" ", string.Empty, StringComparison.Ordinal)
            .Replace("\t", string.Empty, StringComparison.Ordinal)
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal)
            .Replace(":", string.Empty, StringComparison.Ordinal);
        if (!Regex.IsMatch(value, "^[A-Fa-f0-9]{40}$"))
            throw new InvalidOperationException("Thumbprint издателя должен быть SHA-1 отпечатком сертификата из 40 шестнадцатеричных символов.");
        return value.ToUpperInvariant();
    }

}
