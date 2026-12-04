using System.Net;
using System.Net.Http;
using System.Text;

namespace TornexVPN.Desktop.Services;

public sealed record TunnelDiagnosticResult(string PublicIp, string? CountryCode, DateTimeOffset CheckedAt, long ElapsedMilliseconds);

/// <summary>
/// Makes a direct HTTPS request through the Windows network stack (without system proxy).
/// When TUN is active, the request should be routed by the TUN routes.
/// This is a connectivity check, not a comprehensive IP/DNS leak test.
/// </summary>
public sealed class TunnelDiagnosticsService
{
    private const string TraceUrl = "https://www.cloudflare.com/cdn-cgi/trace";
    private static readonly HttpClient Client = new(new HttpClientHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
    })
    {
        Timeout = TimeSpan.FromSeconds(12)
    };

    public async Task<TunnelDiagnosticResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        using var request = new HttpRequestMessage(HttpMethod.Get, TraceUrl);
        request.Headers.UserAgent.ParseAdd("TornexVPN-Windows/1.4");
        using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if ((int)response.StatusCode is >= 300 and < 400)
            throw new HttpRequestException("Диагностический сервер вернул перенаправление; запрос отменён.");
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > 32_768)
            throw new InvalidDataException("Слишком большой ответ диагностического сервера.");

        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (Encoding.UTF8.GetByteCount(body) > 32_768)
            throw new InvalidDataException("Слишком большой ответ диагностического сервера.");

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
