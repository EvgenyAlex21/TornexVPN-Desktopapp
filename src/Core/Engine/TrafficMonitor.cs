using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core.Engine;

public sealed record TrafficSample(long ReceivedBytes, long SentBytes, long ReceiveBytesPerSecond, long SendBytesPerSecond);

/// <summary>Опрашивает Clash API sing-box (/connections) и считает скорость — источник данных для плиток «Загрузка/Отдача».</summary>
public sealed class TrafficMonitor : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(2) };
    private readonly string _baseUrl;
    private long _lastDown, _lastUp;
    private long _lastTimestamp;

    public TrafficMonitor(int port, string secret)
    {
        _baseUrl = $"http://127.0.0.1:{port}";
        if (!string.IsNullOrEmpty(secret)) _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
    }

    public async Task<TrafficSample?> SampleAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var text = await _http.GetStringAsync(_baseUrl + "/connections", cancellationToken);
            if (JsonNode.Parse(text) is not JsonObject root) return null;
            var down = root.Int64("downloadTotal");
            var up = root.Int64("uploadTotal");
            var now = Stopwatch.GetTimestamp();
            long rxRate = 0, txRate = 0;
            if (_lastTimestamp != 0)
            {
                var seconds = Math.Max(0.2, Stopwatch.GetElapsedTime(_lastTimestamp, now).TotalSeconds);
                rxRate = (long)Math.Max(0, (down - _lastDown) / seconds);
                txRate = (long)Math.Max(0, (up - _lastUp) / seconds);
            }
            _lastDown = down; _lastUp = up; _lastTimestamp = now;
            return new TrafficSample(down, up, rxRate, txRate);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException) { return null; }
    }

    public void Dispose() => _http.Dispose();
}

internal static class JsonLongExtensions
{
    public static long Int64(this JsonObject o, string key) =>
        o[key] is JsonValue v && v.TryGetValue<long>(out var l) ? l : o[key] is JsonValue d && d.TryGetValue<double>(out var x) ? (long)x : 0;
}
