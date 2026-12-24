using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>
/// Resolves endpoint names through DNS servers configured on an active physical adapter.
/// Windows has no public equivalent of Android Network.getAllByName(), so this helper
/// sends scoped A/AAAA queries through a socket bound to that adapter and interface.
/// </summary>
internal static class PhysicalNetworkDnsResolver
{
    internal sealed record Result(
        IPAddress[] Addresses,
        string InterfaceName,
        long ElapsedMilliseconds,
        bool UsedSystemFallback,
        IPAddress? LocalAddress,
        int InterfaceIndex,
        string? InterfaceId);

    private sealed record Binding(IPAddress LocalAddress, IPAddress DnsAddress, string InterfaceName, string InterfaceId, int InterfaceIndex);

    public static async Task<Result> ResolveAsync(
        string host,
        CancellationToken cancellationToken,
        bool allowSystemFallback = true)
    {
        if (IPAddress.TryParse(host.Trim().Trim('[', ']'), out var literal))
            return new Result([literal], "IP literal", 1, false, null, 0, null);

        var started = Stopwatch.GetTimestamp();
        var bindings = FindBindings();
        if (bindings.Count == 0)
        {
            if (!allowSystemFallback)
                throw new InvalidOperationException("Не найден физический DNS-интерфейс. При активном VPN системный DNS-fallback отключён, чтобы запрос не ушёл через туннель.");
            var fallback = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            return new Result(fallback, "системный DNS Windows (нет физического DNS-интерфейса)", Elapsed(started), true, null, 0, null);
        }

        string asciiHost;
        try
        {
            asciiHost = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host.Trim().TrimEnd('.'));
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException("Некорректное DNS-имя endpoint.", ex);
        }

        Exception? lastError = null;
        foreach (var binding in bindings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var addresses = new List<IPAddress>();

                foreach (var type in new ushort[] { 1, 28 })
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    var answer = await QueryAsync(binding, asciiHost, type, cancellationToken).ConfigureAwait(false);
                    addresses.AddRange(answer);
                }

                if (addresses.Count > 0)
                {
                    var unique = addresses.Distinct().OrderByDescending(x => x.AddressFamily == AddressFamily.InterNetwork).ToArray();
                    return new Result(unique, binding.InterfaceName, Elapsed(started), false, binding.LocalAddress, binding.InterfaceIndex, binding.InterfaceId);
                }
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
            {
                lastError = ex;
                if (ex is OperationCanceledException) throw;
            }
        }

        if (!allowSystemFallback)
        {
            if (lastError is not null)
                throw new InvalidOperationException($"Не удалось разрешить endpoint через физический DNS выбранной сети: {lastError.Message}", lastError);
            throw new SocketException((int)SocketError.HostNotFound);
        }

        try
        {
            var fallback = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            if (fallback.Length > 0)
                return new Result(
                    fallback
                        .Where(address => address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                        .Distinct()
                        .OrderByDescending(address => address.AddressFamily == AddressFamily.InterNetwork)
                        .ToArray(),
                    "системный DNS Windows (резерв после scoped DNS)",
                    Elapsed(started),
                    true,
                    null,
                    0,
                    null);
        }
        catch (OperationCanceledException) { throw; }
        catch (SocketException ex) { lastError ??= ex; }

        if (lastError is not null)
            throw new InvalidOperationException($"Не удалось разрешить endpoint через физический или системный DNS Windows: {lastError.Message}", lastError);
        throw new SocketException((int)SocketError.HostNotFound);
    }

    private static IReadOnlyList<Binding> FindBindings()
    {
        if (!OperatingSystem.IsWindows()) return [];
        try
        {
            var result = new List<(Binding Binding, int RoutePriority, int TypePriority)>();
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                    adapter.Name.Equals(SingBoxConfigBuilder.TunInterfaceName, StringComparison.OrdinalIgnoreCase))
                    continue;

                IPInterfaceProperties properties;
                try { properties = adapter.GetIPProperties(); }
                catch (NetworkInformationException) { continue; }

                var type = adapter.NetworkInterfaceType.ToString();
                var typePriority = adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? 0
                    : adapter.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? 1
                    : type.StartsWith("Wwan", StringComparison.OrdinalIgnoreCase) ? 2 : 3;

                foreach (var dns in properties.DnsAddresses)
                {
                    if (dns.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) ||
                        IPAddress.IsLoopback(dns) || dns.Equals(IPAddress.Any) || dns.Equals(IPAddress.IPv6Any))
                        continue;

                    var family = dns.AddressFamily;
                    var hasGateway = properties.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == family &&
                        !g.Address.Equals(IPAddress.Any) &&
                        !g.Address.Equals(IPAddress.IPv6Any));
                    if (!hasGateway) continue;

                    var local = properties.UnicastAddresses
                        .Select(x => x.Address)
                        .FirstOrDefault(address => address.AddressFamily == family &&
                            !IPAddress.IsLoopback(address) &&
                            (family != AddressFamily.InterNetworkV6 || !address.IsIPv6LinkLocal));
                    if (local is null) continue;

                    var index = (family == AddressFamily.InterNetwork
                        ? properties.GetIPv4Properties()?.Index
                        : properties.GetIPv6Properties()?.Index) ?? 0;
                    if (index <= 0) continue;

                    var routePriority = TryGetBestInterfaceIndex(dns, out var bestIndex)
                        ? (bestIndex == (uint)index ? 0 : 1)
                        : 2;
                    result.Add((new Binding(local, dns, adapter.Name, adapter.Id, index), routePriority, typePriority));
                }
            }

            return result.OrderBy(x => x.RoutePriority)
                .ThenBy(x => x.TypePriority)
                .Select(x => x.Binding)
                .DistinctBy(x => $"{x.InterfaceIndex}|{x.DnsAddress}")
                .ToArray();
        }
        catch (NetworkInformationException) { return []; }
        catch (PlatformNotSupportedException) { return []; }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetBestInterfaceEx(IntPtr destinationAddress, out uint bestInterfaceIndex);

    internal static bool TryGetBestInterfaceIndex(IPAddress destination, out uint interfaceIndex)
    {
        interfaceIndex = 0;
        if (!OperatingSystem.IsWindows()) return false;

        var bytes = new byte[destination.AddressFamily == AddressFamily.InterNetwork ? 16 : 28];
        BitConverter.GetBytes((short)destination.AddressFamily).CopyTo(bytes, 0);
        destination.GetAddressBytes().CopyTo(bytes, destination.AddressFamily == AddressFamily.InterNetwork ? 4 : 8);
        if (destination.AddressFamily == AddressFamily.InterNetworkV6)
            BitConverter.GetBytes((uint)Math.Max(0, destination.ScopeId)).CopyTo(bytes, 24);

        var pointer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, pointer, bytes.Length);
            if (GetBestInterfaceEx(pointer, out interfaceIndex) == 0 && interfaceIndex > 0)
                return true;
            interfaceIndex = 0;
            return false;
        }
        catch (DllNotFoundException)
        {
            interfaceIndex = 0;
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            interfaceIndex = 0;
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
        }
    }

    private static async Task<IReadOnlyList<IPAddress>> QueryAsync(
        Binding binding,
        string host,
        ushort queryType,
        CancellationToken cancellationToken)
    {
        var request = BuildQuery(host, queryType, out var queryId);
        using var socket = new Socket(binding.DnsAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(binding.LocalAddress, 0));
        var interfaceOption = BitConverter.GetBytes(binding.DnsAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.HostToNetworkOrder(binding.InterfaceIndex)
            : binding.InterfaceIndex);
        socket.SetRawSocketOption(
            binding.DnsAddress.AddressFamily == AddressFamily.InterNetwork ? 0 : 41,
            31,
            interfaceOption);

        var server = new IPEndPoint(binding.DnsAddress, 53);
        await socket.SendToAsync(request.AsMemory(), SocketFlags.None, server, cancellationToken).ConfigureAwait(false);

        var responseBuffer = new byte[4096];
        EndPoint remote = binding.DnsAddress.AddressFamily == AddressFamily.InterNetwork
            ? new IPEndPoint(IPAddress.Any, 0)
            : new IPEndPoint(IPAddress.IPv6Any, 0);
        var received = await socket.ReceiveFromAsync(
            responseBuffer.AsMemory(), SocketFlags.None, remote, cancellationToken).ConfigureAwait(false);
        if (received.RemoteEndPoint is not IPEndPoint responseFrom ||
            !responseFrom.Address.Equals(binding.DnsAddress) || responseFrom.Port != 53)
            throw new SocketException((int)SocketError.ConnectionRefused);

        return ParseResponse(responseBuffer.AsSpan(0, received.ReceivedBytes), queryId);
    }

    private static byte[] BuildQuery(string host, ushort queryType, out ushort queryId)
    {
        var idBytes = RandomNumberGenerator.GetBytes(2);
        queryId = (ushort)((idBytes[0] << 8) | idBytes[1]);
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.ASCII, leaveOpen: true);
        writer.Write(idBytes);
        writer.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (var label in host.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is < 1 or > 63) throw new FormatException("Некорректная DNS-метка endpoint.");
            writer.Write((byte)bytes.Length);
            writer.Write(bytes);
        }
        writer.Write((byte)0);
        writer.Write((byte)(queryType >> 8));
        writer.Write((byte)(queryType & 0xFF));
        writer.Write((byte)0);
        writer.Write((byte)1);
        writer.Flush();
        return stream.ToArray();
    }

    private static IReadOnlyList<IPAddress> ParseResponse(ReadOnlySpan<byte> response, ushort expectedId)
    {
        if (response.Length < 12) throw new SocketException((int)SocketError.MessageSize);
        var id = (ushort)((response[0] << 8) | response[1]);
        if (id != expectedId || (response[2] & 0x80) == 0 || (response[2] & 0x02) != 0)
            throw new SocketException((int)SocketError.InvalidArgument);
        if ((response[3] & 0x0F) != 0)
            throw new SocketException((int)SocketError.HostNotFound);

        var questionCount = (response[4] << 8) | response[5];
        var answerCount = (response[6] << 8) | response[7];
        var offset = 12;
        for (var i = 0; i < questionCount; i++)
        {
            SkipName(response, ref offset);
            Ensure(response, offset, 4);
            offset += 4;
        }

        var addresses = new List<IPAddress>();
        for (var i = 0; i < answerCount; i++)
        {
            SkipName(response, ref offset);
            Ensure(response, offset, 10);
            var type = (ushort)((response[offset] << 8) | response[offset + 1]);
            var recordClass = (ushort)((response[offset + 2] << 8) | response[offset + 3]);
            var dataLength = (response[offset + 8] << 8) | response[offset + 9];
            offset += 10;
            Ensure(response, offset, dataLength);
            if (recordClass == 1 && type == 1 && dataLength == 4)
                addresses.Add(new IPAddress(response.Slice(offset, 4)));
            else if (recordClass == 1 && type == 28 && dataLength == 16)
                addresses.Add(new IPAddress(response.Slice(offset, 16)));
            offset += dataLength;
        }
        return addresses;
    }

    private static void SkipName(ReadOnlySpan<byte> data, ref int offset)
    {
        var cursor = offset;
        var jumped = false;
        var steps = 0;
        while (true)
        {
            Ensure(data, cursor, 1);
            var length = data[cursor++];
            if (length == 0)
            {
                if (!jumped) offset = cursor;
                return;
            }
            if ((length & 0xC0) == 0xC0)
            {
                Ensure(data, cursor, 1);
                var pointer = ((length & 0x3F) << 8) | data[cursor++];
                if (!jumped) offset = cursor;
                cursor = pointer;
                jumped = true;
                if (++steps > 32) throw new SocketException((int)SocketError.InvalidArgument);
                continue;
            }
            if ((length & 0xC0) != 0 || length > 63)
                throw new SocketException((int)SocketError.InvalidArgument);
            Ensure(data, cursor, length);
            cursor += length;
            if (++steps > 128) throw new SocketException((int)SocketError.InvalidArgument);
        }
    }

    private static void Ensure(ReadOnlySpan<byte> buffer, int offset, int length)
    {
        if (offset < 0 || length < 0 || offset > buffer.Length - length)
            throw new SocketException((int)SocketError.MessageSize);
    }

    private static long Elapsed(long started) =>
        Math.Max(1L, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
}
