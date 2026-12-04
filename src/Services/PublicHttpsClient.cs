using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace TornexVPN.Desktop.Services;

/// <summary>
/// HTTPS client for externally supplied URLs. DNS answers are validated and pinned to the
/// socket connection to prevent DNS-rebinding from turning a public URL into an SSRF request.
/// Redirects must be revalidated with ValidateAndPinAsync before they are followed.
/// </summary>
internal static class PublicHttpsClient
{
    private static readonly ConcurrentDictionary<string, IPAddress[]> PinnedAddresses = new(StringComparer.OrdinalIgnoreCase);

    public static HttpClient Client { get; } = CreateClient();

    public static async Task<Uri> ValidateAndPinAsync(string value, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo))
            throw new InvalidDataException("URL должен использовать HTTPS и не содержать встроенные учётные данные.");

        IPAddress[] addresses;
        if (IPAddress.TryParse(uri.DnsSafeHost, out var literal))
            addresses = [NormalizeAddress(literal)];
        else
        {
            try
            {
                addresses = (await Dns.GetHostAddressesAsync(uri.DnsSafeHost, cancellationToken))
                    .Select(NormalizeAddress).Distinct().ToArray();
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                throw new InvalidDataException("Не удалось разрешить хост HTTPS-ресурса.", ex);
            }
        }

        if (addresses.Length == 0 || addresses.Any(x => !IsPublicAddress(x)))
            throw new InvalidDataException("Хост HTTPS-ресурса разрешается в локальную, частную или зарезервированную сеть. Запрос заблокирован.");

        PinnedAddresses[NormalizeHost(uri.IdnHost)] = addresses;
        return uri;
    }

    private static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = ConnectPinnedAsync
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(5) };
    }

    private static async ValueTask<Stream> ConnectPinnedAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var host = NormalizeHost(context.DnsEndPoint.Host.Trim('[', ']'));
        if (!PinnedAddresses.TryGetValue(host, out var addresses) || addresses.Length == 0)
            throw new HttpRequestException("HTTPS hostname has no previously validated public DNS pin.");

        Exception? lastError = null;
        foreach (var address in addresses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                socket.Dispose();
                lastError = ex;
                if (ex is OperationCanceledException) throw;
            }
        }
        throw new HttpRequestException("Не удалось подключиться ни к одному проверенному публичному IP HTTPS-хоста.", lastError);
    }

    private static string NormalizeHost(string host) => host.Trim().TrimEnd('.');

    private static IPAddress NormalizeAddress(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool IsPublicAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal ||
            address.IsIPv6Multicast || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6None)) return false;

        var b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 ||
                     (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                     (b[0] == 169 && b[1] == 254) ||
                     (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                     (b[0] == 192 && b[1] == 0) ||
                     (b[0] == 192 && b[1] == 168) ||
                     (b[0] == 192 && b[1] == 2) ||
                     (b[0] == 198 && b[1] is 18 or 19) ||
                     (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                     (b[0] == 203 && b[1] == 0 && b[2] == 113));
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // Accept only global-unicast 2000::/3, excluding documentation space.
            var globalUnicast = (b[0] & 0xE0) == 0x20;
            var documentation = b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8;
            return globalUnicast && !documentation;
        }
        return false;
    }
}
