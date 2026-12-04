using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

public enum EndpointProbeKind
{
    TcpReachable,
    DnsResolvedOnly
}

public sealed record EndpointProbeResult(
    EndpointProbeKind Kind,
    string ResolvedAddress,
    long DnsMilliseconds,
    long? TcpConnectMilliseconds,
    string Note);

/// <summary>
/// Checks server endpoint reachability. TCP connect time is not VPN handshake/RTT.
/// UDP-only protocols are DNS-checked only; a TCP connection to their port would be misleading.
/// </summary>
public sealed class EndpointProbeService
{
    private static readonly HashSet<string> UdpProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "HYSTERIA2", "HYSTERIA", "TUIC", "WIREGUARD"
    };

    public async Task<EndpointProbeResult> ProbeAsync(
        NodeProfile node,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(node.Host))
            throw new InvalidOperationException("У профиля нет адреса сервера.");
        if (node.Port is < 1 or > 65535)
            throw new InvalidOperationException("У профиля некорректный порт сервера.");

        var limit = timeout ?? TimeSpan.FromSeconds(3.5);
        if (limit < TimeSpan.FromMilliseconds(250) || limit > TimeSpan.FromSeconds(15))
            throw new ArgumentOutOfRangeException(nameof(timeout), "Тайм-аут должен быть от 250 мс до 15 секунд.");

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(limit);

        var dnsWatch = Stopwatch.StartNew();
        IPAddress[] addresses;
        try
        {
            if (IPAddress.TryParse(node.Host, out var literal))
                addresses = [literal];
            else
                addresses = await Dns.GetHostAddressesAsync(node.Host, linked.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"DNS-разрешение {node.Host} превысило {limit.TotalSeconds:0.#} с.");
        }
        catch (SocketException ex)
        {
            throw new InvalidOperationException($"Не удалось разрешить DNS-имя {node.Host}: {ex.Message}", ex);
        }
        dnsWatch.Stop();

        var address = addresses
            .OrderByDescending(a => a.AddressFamily == AddressFamily.InterNetwork)
            .FirstOrDefault();
        if (address is null)
            throw new InvalidOperationException("DNS не вернул IP-адрес сервера.");

        var dnsMs = Math.Max(0, dnsWatch.ElapsedMilliseconds);
        if (UdpProtocols.Contains(node.Protocol.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant()))
        {
            return new EndpointProbeResult(
                EndpointProbeKind.DnsResolvedOnly,
                address.ToString(),
                dnsMs,
                null,
                "UDP-профиль: TCP-тест неприменим; проверено только DNS-разрешение.");
        }

        using var tcpTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        tcpTimeout.CancelAfter(limit);
        using var client = new TcpClient(address.AddressFamily);
        var tcpWatch = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(address, node.Port, tcpTimeout.Token);
            tcpWatch.Stop();
            return new EndpointProbeResult(
                EndpointProbeKind.TcpReachable,
                address.ToString(),
                dnsMs,
                Math.Max(0, tcpWatch.ElapsedMilliseconds),
                "TCP endpoint принял соединение. Аутентификация и VPN RTT не проверялись.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"TCP-подключение к {address}:{node.Port} не установлено за {limit.TotalSeconds:0.#} с.");
        }
        catch (SocketException ex)
        {
            throw new InvalidOperationException($"TCP endpoint {address}:{node.Port} недоступен: {ex.Message}", ex);
        }
    }
}
