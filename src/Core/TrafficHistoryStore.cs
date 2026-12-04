using System.Text.Json;

namespace TornexVPN.Desktop.Core;

public sealed class TrafficHistorySample
{
    public DateTimeOffset At { get; set; }
    public long ReceivedBytes { get; set; }
    public long SentBytes { get; set; }
    public long ReceiveBytesPerSecond { get; set; }
    public long SendBytesPerSecond { get; set; }
}

public sealed class ConnectionSessionRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string ServerName { get; set; } = "Сервер";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? EndedAt { get; set; }
    public long ReceivedBytes { get; set; }
    public long SentBytes { get; set; }
    public string EndReason { get; set; } = "";
    public TimeSpan Duration => (EndedAt ?? DateTimeOffset.Now) - StartedAt;
}

public sealed class TrafficHistorySnapshot
{
    public List<TrafficHistorySample> Samples { get; set; } = [];
    public List<ConnectionSessionRecord> Sessions { get; set; } = [];
}

/// <summary>Local history for Windows: one traffic sample every five minutes and completed VPN sessions.</summary>
public sealed class TrafficHistoryStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private TrafficHistorySnapshot? _cache;

    public TrafficHistoryStore(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        _path = Path.Combine(dataDirectory, "traffic-history.json");
    }

    public async Task<TrafficHistorySnapshot> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try { return Clone(await LoadUnsafeAsync(cancellationToken)); }
        finally { _gate.Release(); }
    }

    public async Task AppendSampleAsync(TrafficHistorySample sample, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var history = await LoadUnsafeAsync(cancellationToken);
            history.Samples.Add(sample);
            Prune(history);
            await SaveUnsafeAsync(history, cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async Task StartSessionAsync(string serverName, DateTimeOffset startedAt, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var history = await LoadUnsafeAsync(cancellationToken);
            if (history.Sessions.Any(s => s.EndedAt is null)) return;
            history.Sessions.Add(new ConnectionSessionRecord { ServerName = serverName, StartedAt = startedAt });
            Prune(history);
            await SaveUnsafeAsync(history, cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async Task EndSessionAsync(DateTimeOffset endedAt, long receivedBytes, long sentBytes, string reason, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var history = await LoadUnsafeAsync(cancellationToken);
            var open = history.Sessions.LastOrDefault(s => s.EndedAt is null);
            if (open is null) return;
            open.EndedAt = endedAt < open.StartedAt ? open.StartedAt : endedAt;
            open.ReceivedBytes = Math.Max(0, receivedBytes);
            open.SentBytes = Math.Max(0, sentBytes);
            open.EndReason = reason;
            Prune(history);
            await SaveUnsafeAsync(history, cancellationToken);
        }
        finally { _gate.Release(); }
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            _cache = new TrafficHistorySnapshot();
            if (File.Exists(_path)) File.Delete(_path);
        }
        finally { _gate.Release(); }
    }

    private async Task<TrafficHistorySnapshot> LoadUnsafeAsync(CancellationToken cancellationToken)
    {
        if (_cache is not null) return _cache;
        if (!File.Exists(_path)) _cache = new TrafficHistorySnapshot();
        else
        {
            try
            {
                var json = await File.ReadAllTextAsync(_path, cancellationToken);
                _cache = JsonSerializer.Deserialize<TrafficHistorySnapshot>(json, JsonOptions) ?? new TrafficHistorySnapshot();
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                var backup = _path + ".corrupt-" + DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
                try { File.Move(_path, backup, true); } catch { }
                _cache = new TrafficHistorySnapshot();
            }
        }
        Normalize(_cache);
        // Recover records left open by a previous process once, on first disk load.
        // Subsequent calls reuse the cache and therefore do not close the live session.
        var interruptedAt = _cache.Samples.LastOrDefault()?.At ?? DateTimeOffset.UtcNow;
        var recovered = false;
        foreach (var open in _cache.Sessions.Where(x => x.EndedAt is null))
        {
            open.EndedAt = interruptedAt < open.StartedAt ? open.StartedAt : interruptedAt;
            open.EndReason = "Приложение было закрыто или завершилось неожиданно";
            recovered = true;
        }
        if (recovered)
        {
            Prune(_cache);
            await SaveUnsafeAsync(_cache, cancellationToken);
        }
        return _cache;
    }

    private async Task SaveUnsafeAsync(TrafficHistorySnapshot history, CancellationToken cancellationToken)
    {
        var temp = _path + ".tmp";
        var json = JsonSerializer.Serialize(history, JsonOptions);
        await File.WriteAllTextAsync(temp, json, cancellationToken);
        File.Move(temp, _path, true);
        _cache = history;
    }

    private static void Normalize(TrafficHistorySnapshot history)
    {
        history.Samples ??= [];
        history.Sessions ??= [];
        Prune(history);
    }

    private static void Prune(TrafficHistorySnapshot history)
    {
        var cutoff = DateTimeOffset.UtcNow.AddDays(-90);
        history.Samples.RemoveAll(x => x.At < cutoff);
        if (history.Samples.Count > 26_000) history.Samples.RemoveRange(0, history.Samples.Count - 26_000);
        history.Sessions.RemoveAll(x => x.StartedAt < cutoff && x.EndedAt is not null);
        if (history.Sessions.Count > 2_000) history.Sessions.RemoveRange(0, history.Sessions.Count - 2_000);
    }

    private static TrafficHistorySnapshot Clone(TrafficHistorySnapshot value) => new()
    {
        Samples = value.Samples.Select(x => new TrafficHistorySample
        {
            At = x.At, ReceivedBytes = x.ReceivedBytes, SentBytes = x.SentBytes,
            ReceiveBytesPerSecond = x.ReceiveBytesPerSecond, SendBytesPerSecond = x.SendBytesPerSecond
        }).ToList(),
        Sessions = value.Sessions.Select(x => new ConnectionSessionRecord
        {
            Id = x.Id, ServerName = x.ServerName, StartedAt = x.StartedAt, EndedAt = x.EndedAt,
            ReceivedBytes = x.ReceivedBytes, SentBytes = x.SentBytes, EndReason = x.EndReason
        }).ToList()
    };
}
