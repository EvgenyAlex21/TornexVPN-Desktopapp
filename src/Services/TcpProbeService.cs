using System.Diagnostics;
using System.Net.Sockets;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Measures TCP connect time to a node endpoint. It is not a VPN handshake or HTTP latency test.</summary>
public sealed class TcpProbeService
{
    public async Task<long> ProbeAsync(NodeProfile node, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(node.Host) || node.Port is < 1 or > 65535)
            throw new InvalidOperationException("У этого профиля нет отдельного TCP endpoint для проверки.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var client = new TcpClient();
        var stopwatch = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(node.Host, node.Port, timeout.Token);
            stopwatch.Stop();
            return stopwatch.ElapsedMilliseconds;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("TCP-соединение не установлено за 5 секунд.");
        }
    }
}
