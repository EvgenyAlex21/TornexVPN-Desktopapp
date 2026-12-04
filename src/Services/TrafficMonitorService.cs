using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Reads sing-box Clash API traffic events from loopback only.</summary>
public sealed class TrafficMonitorService : IAsyncDisposable
{
    private CancellationTokenSource? _cts;
    private Task? _worker;
    private long _totalUp;
    private long _totalDown;
    private DateTimeOffset _lastSample;
    private long _generation;

    public event Action<TrafficStats>? StatsChanged;
    public event Action<string>? LogReceived;
    public bool IsRunning => _worker is { IsCompleted: false };

    public void Start(int port, string secret)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (string.IsNullOrWhiteSpace(secret)) throw new ArgumentException("Clash API secret is empty.", nameof(secret));
        Stop();
        var generation = Interlocked.Increment(ref _generation);
        _totalUp = 0;
        _totalDown = 0;
        _lastSample = DateTimeOffset.UtcNow;
        _cts = new CancellationTokenSource();
        _worker = RunAsync(port, secret, _cts.Token, generation);
    }

    public void Stop()
    {
        Interlocked.Increment(ref _generation);
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        _worker = null;
        StatsChanged?.Invoke(TrafficStats.Empty);
    }

    private async Task RunAsync(int port, string secret, CancellationToken token, long generation)
    {
        var endpoint = new Uri($"ws://127.0.0.1:{port}/traffic");
        while (!token.IsCancellationRequested)
        {
            using var socket = new ClientWebSocket();
            socket.Options.SetRequestHeader("Authorization", "Bearer " + secret);
            socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            try
            {
                await socket.ConnectAsync(endpoint, token);
                if (generation == Interlocked.Read(ref _generation)) LogReceived?.Invoke("Подключён локальный монитор трафика sing-box.");
                var buffer = new byte[16 * 1024];
                using var message = new MemoryStream();
                while (socket.State == WebSocketState.Open && !token.IsCancellationRequested)
                {
                    message.SetLength(0);
                    WebSocketReceiveResult result;
                    do
                    {
                        result = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), token);
                        if (result.MessageType == WebSocketMessageType.Close) break;
                        if (message.Length + result.Count > 64 * 1024) throw new InvalidDataException("Clash API traffic message exceeded 64 KB.");
                        message.Write(buffer, 0, result.Count);
                    } while (!result.EndOfMessage);
                    if (result.MessageType == WebSocketMessageType.Close) break;
                    if (result.MessageType != WebSocketMessageType.Text) continue;
                    if (generation == Interlocked.Read(ref _generation)) ProcessSample(message.ToArray(), generation);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (generation == Interlocked.Read(ref _generation)) LogReceived?.Invoke("Монитор трафика: " + ex.Message);
            }
            if (!token.IsCancellationRequested)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(2), token); }
                catch (OperationCanceledException) { break; }
            }
        }
        if (generation == Interlocked.Read(ref _generation)) StatsChanged?.Invoke(TrafficStats.Empty);
    }

    private void ProcessSample(byte[] payload, long generation)
    {
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (!root.TryGetProperty("up", out var upElement) || !root.TryGetProperty("down", out var downElement)) return;
        var up = Math.Max(0, upElement.GetInt64());
        var down = Math.Max(0, downElement.GetInt64());
        var now = DateTimeOffset.UtcNow;
        var elapsed = Math.Clamp((now - _lastSample).TotalSeconds, 0.05, 5.0);
        _lastSample = now;
        _totalUp = SaturatingAdd(_totalUp, (long)(up * elapsed));
        _totalDown = SaturatingAdd(_totalDown, (long)(down * elapsed));
        if (generation == Interlocked.Read(ref _generation)) StatsChanged?.Invoke(new TrafficStats(up, down, _totalUp, _totalDown));
    }

    private static long SaturatingAdd(long left, long right) => left > long.MaxValue - right ? long.MaxValue : left + right;

    public async ValueTask DisposeAsync()
    {
        var worker = _worker;
        Stop();
        if (worker is not null)
        {
            try { await worker.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }
}
