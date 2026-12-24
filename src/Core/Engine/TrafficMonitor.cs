using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core.Engine;

public sealed record TrafficSample(
    long ReceivedBytes,
    long SentBytes,
    long ReceiveBytesPerSecond,
    long SendBytesPerSecond,
    bool BreakdownAvailable = false,
    long ProxyReceivedBytes = 0,
    long ProxySentBytes = 0,
    long DirectReceivedBytes = 0,
    long DirectSentBytes = 0);

/// <summary>Опрашивает Clash API sing-box (/connections) и считает скорость — источник данных для плиток «Загрузка/Отдача».</summary>
public sealed class TrafficMonitor : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(2) };
    private readonly string _baseUrl;
    private long _lastDown, _lastUp;
    private long _lastTimestamp;
    private readonly Dictionary<string, ConnectionTrafficSnapshot> _connectionTraffic = new(StringComparer.Ordinal);
    private long _proxyReceivedBytes, _proxySentBytes, _directReceivedBytes, _directSentBytes;

    private sealed record ConnectionTrafficSnapshot(string Route, long Uploaded, long Downloaded);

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
            var breakdownAvailable = UpdateConnectionBreakdown(root);
            return new TrafficSample(
                down, up, rxRate, txRate,
                breakdownAvailable,
                _proxyReceivedBytes, _proxySentBytes,
                _directReceivedBytes, _directSentBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException) { return null; }
    }


    /// <summary>
    /// Builds cumulative Proxy/Direct counters from the active-connection snapshots
    /// exposed by sing-box Clash API. Android receives native close events from libbox;
    /// the desktop binary exposes snapshots instead, so a very short connection that
    /// opens and closes between polls can miss its final few bytes.
    /// </summary>
    private bool UpdateConnectionBreakdown(JsonObject root)
    {
        if (root["connections"] is not JsonArray connections) return false;

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var allRoutesKnown = true;
        foreach (var entry in connections.OfType<JsonObject>())
        {
            var id = entry.String("id");
            if (string.IsNullOrWhiteSpace(id))
            {
                allRoutesKnown = false;
                continue;
            }

            var uploaded = Math.Max(0, entry.Int64("upload"));
            var downloaded = Math.Max(0, entry.Int64("download"));
            var route = ResolveConnectionRoute(entry);
            _connectionTraffic.TryGetValue(id, out var previous);

            if (route == "unknown" && previous is not null) route = previous.Route;
            if (route == "unknown")
            {
                allRoutesKnown = false;
                continue;
            }

            var uploadDelta = previous is null
                ? uploaded
                : uploaded >= previous.Uploaded ? uploaded - previous.Uploaded : uploaded;
            var downloadDelta = previous is null
                ? downloaded
                : downloaded >= previous.Downloaded ? downloaded - previous.Downloaded : downloaded;

            var accountingRoute = previous?.Route ?? route;
            switch (accountingRoute)
            {
                case "proxy":
                    _proxySentBytes = SaturatingAdd(_proxySentBytes, uploadDelta);
                    _proxyReceivedBytes = SaturatingAdd(_proxyReceivedBytes, downloadDelta);
                    break;
                case "direct":
                    _directSentBytes = SaturatingAdd(_directSentBytes, uploadDelta);
                    _directReceivedBytes = SaturatingAdd(_directReceivedBytes, downloadDelta);
                    break;
            }

            _connectionTraffic[id] = new ConnectionTrafficSnapshot(route, uploaded, downloaded);
            seen.Add(id);
        }

        foreach (var staleId in _connectionTraffic.Keys.Where(id => !seen.Contains(id)).ToArray())
            _connectionTraffic.Remove(staleId);

        return allRoutesKnown;
    }

    private static string ResolveConnectionRoute(JsonObject connection)
    {
        if (connection["chains"] is not JsonArray chains) return "unknown";
        var tags = chains
            .Select(node => node is JsonValue value && value.TryGetValue<string>(out var tag) ? tag : null)
            .Where(tag => !string.IsNullOrWhiteSpace(tag))
            .Select(tag => tag!.Trim())
            .ToArray();
        if (tags.Length == 0) return "unknown";
        if (tags.Any(tag => tag.Equals("block", StringComparison.OrdinalIgnoreCase) || tag.Equals("reject", StringComparison.OrdinalIgnoreCase))) return "block";
        if (tags.Any(tag => tag.Equals("direct", StringComparison.OrdinalIgnoreCase))) return "direct";
        return "proxy";
    }

    private static long SaturatingAdd(long left, long right) =>
        right > 0 && left > long.MaxValue - right ? long.MaxValue : left + right;

    /// <summary>Returns the latest sing-box URLTest RTT for the active proxy group, when available.</summary>
    public async Task<long?> SampleLatencyAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var group = Uri.EscapeDataString(VpnLatencyConfig.GroupTag);
            var text = await _http.GetStringAsync(_baseUrl + "/proxies/" + group, cancellationToken);
            if (JsonNode.Parse(text) is not JsonObject root || root["history"] is not JsonArray history)
                return null;

            var delay = history.OfType<JsonObject>()
                .Select(item => item.Int64("delay"))
                .FirstOrDefault(value => value > 0);
            return delay > 0 ? delay : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException or ObjectDisposedException)
        {
            return null;
        }
    }

    public void Dispose() => _http.Dispose();
}

internal static class JsonLongExtensions
{
    public static long Int64(this JsonObject o, string key) =>
        o[key] is JsonValue v && v.TryGetValue<long>(out var l) ? l : o[key] is JsonValue d && d.TryGetValue<double>(out var x) ? (long)x : 0;

    public static string String(this JsonObject o, string key) =>
        o[key] is JsonValue value && value.TryGetValue<string>(out var text) ? text : string.Empty;
}
