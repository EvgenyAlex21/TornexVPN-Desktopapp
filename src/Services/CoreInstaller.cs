using System.Net.Http;
using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

public sealed class CoreInstaller
{
    public const string PinnedVersion = "1.14.6";
    // SHA-256 for sing-box-1.14.6-windows-amd64.zip from the upstream package manifest.
    private const string PinnedWindowsAmd64Sha256 = "c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b";
    private const int MaxCoreArchiveBytes = 100_000_000;
    private static readonly HttpClient Http = CreateClient();
    public bool IsInstalled => File.Exists(AppPaths.CoreExecutable);


    public string? GetInstalledVersion()
    {
        if (!IsInstalled) return null;
        try
        {
            var info = new ProcessStartInfo
            {
                FileName = AppPaths.CoreExecutable,
                WorkingDirectory = AppPaths.CoreDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding = System.Text.Encoding.UTF8
            };
            info.ArgumentList.Add("version");
            using var process = Process.Start(info);
            if (process is null) return null;
            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderrTask = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(5000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            var output = (stdoutTask.GetAwaiter().GetResult() + Environment.NewLine + stderrTask.GetAwaiter().GetResult()).Trim();
            if (process.ExitCode != 0 || output.Length == 0) return null;
            var firstLine = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            return firstLine is { Length: > 0 } ? firstLine : null;
        }
        catch { return null; }
    }

    public async Task InstallAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        AppPaths.EnsureDirectories();
        progress?.Report($"Проверка релиза sing-box {PinnedVersion}…");
        using var releaseResponse = await Http.GetAsync($"https://api.github.com/repos/SagerNet/sing-box/releases/tags/v{PinnedVersion}", cancellationToken);
        releaseResponse.EnsureSuccessStatusCode();
        using var releaseDoc = JsonDocument.Parse(await releaseResponse.Content.ReadAsStreamAsync(cancellationToken));
        var assets = releaseDoc.RootElement.GetProperty("assets").EnumerateArray().ToList();
        var expectedAssetName = $"sing-box-{PinnedVersion}-windows-amd64.zip";
        var archive = assets.FirstOrDefault(x => string.Equals(x.GetProperty("name").GetString(), expectedAssetName, StringComparison.OrdinalIgnoreCase));
        if (archive.ValueKind == JsonValueKind.Undefined) throw new InvalidOperationException("В официальном релизе не найден архив sing-box для Windows x64.");
        var assetName = archive.GetProperty("name").GetString()!;
        var downloadUrl = archive.GetProperty("browser_download_url").GetString()!;
        var publishedDigest = archive.TryGetProperty("digest", out var digestNode) ? digestNode.GetString() : null;
        if (!Uri.TryCreate(downloadUrl, UriKind.Absolute, out var assetUri) || assetUri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidDataException("GitHub Releases вернул некорректную ссылку на архив sing-box.");
        progress?.Report("Загрузка официального архива sing-box…");
        using var assetResponse = await Http.GetAsync(assetUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        assetResponse.EnsureSuccessStatusCode();
        if (assetResponse.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
            throw new InvalidDataException("Загрузка архива sing-box перенаправлена на незащищённое соединение.");
        if (assetResponse.Content.Headers.ContentLength is > MaxCoreArchiveBytes)
            throw new InvalidDataException("Архив sing-box превышает допустимый размер 100 МБ.");
        await using var assetStream = await assetResponse.Content.ReadAsStreamAsync(cancellationToken);
        using var archiveBuffer = new MemoryStream();
        var downloadBuffer = new byte[64 * 1024];
        var expectedLength = assetResponse.Content.Headers.ContentLength;
        var lastReportedPercent = -1;
        while (true)
        {
            var read = await assetStream.ReadAsync(downloadBuffer, cancellationToken);
            if (read == 0) break;
            if (archiveBuffer.Length + read > MaxCoreArchiveBytes)
                throw new InvalidDataException("Архив sing-box превышает допустимый размер 100 МБ.");
            archiveBuffer.Write(downloadBuffer, 0, read);
            if (expectedLength is > 0)
            {
                var percent = (int)Math.Clamp(archiveBuffer.Length * 100L / expectedLength.Value, 0, 100);
                if (percent >= lastReportedPercent + 5)
                {
                    lastReportedPercent = percent;
                    progress?.Report($"Загрузка sing-box… {percent}% ({archiveBuffer.Length / 1024 / 1024} МБ)");
                }
            }
            else if (archiveBuffer.Length / (8 * 1024 * 1024) != (archiveBuffer.Length - read) / (8 * 1024 * 1024))
                progress?.Report($"Загрузка sing-box… {archiveBuffer.Length / 1024 / 1024} МБ");
        }
        var bytes = archiveBuffer.ToArray();
        var actualDigest = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actualDigest), Convert.FromHexString(PinnedWindowsAmd64Sha256)))
            throw new CryptographicException("SHA-256 архива sing-box не совпадает с закреплённой upstream-суммой для этой версии.");
        if (publishedDigest?.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) == true &&
            !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actualDigest), Convert.FromHexString(publishedDigest[7..])))
            throw new CryptographicException("SHA-256 архива sing-box не совпадает с digest, опубликованным GitHub Releases.");

        var staging = Path.Combine(AppPaths.CoreDirectory, "staging");
        if (Directory.Exists(staging)) Directory.Delete(staging, true);
        Directory.CreateDirectory(staging);
        try
        {
            progress?.Report("Распаковка sing-box…");
            using var memory = new MemoryStream(bytes, writable: false);
            using var zip = new ZipArchive(memory, ZipArchiveMode.Read);
            var exe = zip.Entries.FirstOrDefault(e => Path.GetFileName(e.FullName).Equals("sing-box.exe", StringComparison.OrdinalIgnoreCase))
                      ?? throw new InvalidDataException("В релизном архиве не найден sing-box.exe");
            await ExtractEntry(exe, Path.Combine(staging, "sing-box.exe"), cancellationToken);
            foreach (var entry in zip.Entries.Where(e => new[] { "wintun.dll", "LICENSE", "LICENSE.txt", "README.md" }.Contains(Path.GetFileName(e.FullName), StringComparer.OrdinalIgnoreCase)))
                await ExtractEntry(entry, Path.Combine(staging, Path.GetFileName(entry.FullName)), cancellationToken);
            if (!File.Exists(Path.Combine(staging, "sing-box.exe")) || new FileInfo(Path.Combine(staging, "sing-box.exe")).Length < 1_000_000)
                throw new InvalidDataException("Загруженный sing-box.exe выглядит неполным.");
            var destination = AppPaths.CoreExecutable;
            // Install supporting runtime files first and replace the executable last.
            foreach (var file in Directory.GetFiles(staging).Where(f => !Path.GetFileName(f).Equals("sing-box.exe", StringComparison.OrdinalIgnoreCase)))
            {
                var target = Path.Combine(AppPaths.CoreDirectory, Path.GetFileName(file));
                File.Move(file, target, overwrite: true);
            }
            File.Move(Path.Combine(staging, "sing-box.exe"), destination, overwrite: true);
            var detectedVersion = GetInstalledVersion();
            if (detectedVersion is null || !detectedVersion.Contains(PinnedVersion, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(destination); } catch { }
                throw new InvalidDataException("Файл ядра загружен, но проверка команды `sing-box version` не подтвердила ожидаемую версию " + PinnedVersion + ".");
            }
            progress?.Report($"sing-box {PinnedVersion} установлен и проверен ({assetName}).");
        }
        finally
        {
            if (Directory.Exists(staging)) Directory.Delete(staging, true);
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static async Task ExtractEntry(ZipArchiveEntry entry, string destination, CancellationToken token)
    {
        await using var source = entry.Open();
        await using var target = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        await source.CopyToAsync(target, token);
    }

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("TornexVPN", "1.0"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }
}
