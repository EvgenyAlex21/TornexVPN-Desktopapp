using System.Net;
using System.Net.Http;
using System.Text;

namespace TornexVPN.Desktop.Services;

public sealed record TunnelDiagnosticResult(string PublicIp, string? CountryCode, DateTimeOffset CheckedAt, long ElapsedMilliseconds);

/// <summary>
/// Makes a fresh HTTPS request through the Windows network stack without the system proxy.
/// A new handler is used for every sample so a pooled TCP/TLS connection from the previous
/// VPN profile cannot contaminate the next measurement. This is an HTTP round-trip, not ICMP.
/// </summary>
public sealed class TunnelDiagnosticsService
{
    private const string TraceUrl = "https://www.cloudflare.com/cdn-cgi/trace";
    private const int MaxResponseBytes = 32_768;

    public async Task<TunnelDiagnosticResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        using var handler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        using var request = new HttpRequestMessage(HttpMethod.Get, TraceUrl);
        request.Headers.UserAgent.ParseAdd("TornexVPN-Windows/2.0");
        request.Headers.ConnectionClose = true;
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if ((int)response.StatusCode is >= 300 and < 400)
            throw new HttpRequestException("Диагностический сервер вернул перенаправление; запрос отменён.");
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > MaxResponseBytes)
            throw new InvalidDataException("Слишком большой ответ диагностического сервера.");

        await using var input = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var output = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await input.ReadAsync(buffer, cancellationToken);
            if (read == 0) break;
            if (output.Length + read > MaxResponseBytes)
                throw new InvalidDataException("Слишком большой ответ диагностического сервера.");
            await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }

        var body = Encoding.UTF8.GetString(output.ToArray());
        var values = body.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => line.Split('=', 2))
            .Where(parts => parts.Length == 2)
            .ToDictionary(parts => parts[0], parts => parts[1].Trim(), StringComparer.OrdinalIgnoreCase);
        if (!values.TryGetValue("ip", out var ipText) || !IPAddress.TryParse(ipText, out var address))
            throw new InvalidDataException("Ответ диагностического сервера не содержит корректный внешний IP.");
        var country = values.TryGetValue("loc", out var loc) ? loc : null;
        stopwatch.Stop();
        return new TunnelDiagnosticResult(address.ToString(), country, DateTimeOffset.Now, stopwatch.ElapsedMilliseconds);
    }
}
