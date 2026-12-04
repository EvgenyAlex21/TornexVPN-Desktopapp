using System.Net;

namespace TornexVPN.Desktop.Core;

public sealed record WireGuardPeer(string EndpointHost, int EndpointPort, string PublicKey, string? PreSharedKey,
    IReadOnlyList<string> AllowedIps, int? KeepaliveSeconds, IReadOnlyList<int> Reserved);
public sealed record WireGuardConfig(IReadOnlyList<string> Addresses, string PrivateKey, IReadOnlyList<string> DnsServers,
    int Mtu, IReadOnlyList<WireGuardPeer> Peers);

public static class WireGuardConfigParser
{
    public static WireGuardConfig Parse(string source)
    {
        var sections = new List<Dictionary<string, string>>();
        Dictionary<string, string>? current = null;
        var lineNumber = 0;
        foreach (var raw in source.TrimStart('\uFEFF').Split('\n'))
        {
            lineNumber++;
            var line = raw.Split('#', ';')[0].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var sectionName = line[1..^1].Trim();
                if (!sectionName.Equals("Interface", StringComparison.OrdinalIgnoreCase) && !sectionName.Equals("Peer", StringComparison.OrdinalIgnoreCase))
                    throw new FormatException($"Строка {lineNumber}: неизвестная секция [{sectionName}]");
                if (sectionName.Equals("Interface", StringComparison.OrdinalIgnoreCase) && sections.Any(s => s.ContainsKey("__interface")))
                    throw new FormatException("Поддерживается только одна секция [Interface]");
                current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (sectionName.Equals("Interface", StringComparison.OrdinalIgnoreCase)) current["__interface"] = "1";
                sections.Add(current);
                continue;
            }
            if (current is null) throw new FormatException($"Строка {lineNumber}: параметр указан до секции");
            var equals = line.IndexOf('=');
            if (equals < 1) throw new FormatException($"Строка {lineNumber}: ожидался параметр Key = Value");
            var key = line[..equals].Trim();
            var value = line[(equals + 1)..].Trim();
            if (key.Length == 0 || value.Length == 0 || !current.TryAdd(key, value))
                throw new FormatException($"Строка {lineNumber}: пустой или повторный параметр {key}");
        }
        var iface = sections.FirstOrDefault(s => s.ContainsKey("__interface")) ?? throw new FormatException("В файле отсутствует [Interface]");
        var addresses = Split(iface.GetValueOrDefault("Address"));
        if (addresses.Count == 0 || addresses.Any(a => !IsCidr(a))) throw new FormatException("В [Interface] требуется корректный Address (CIDR)");
        var privateKey = iface.GetValueOrDefault("PrivateKey") ?? "";
        if (!IsKey(privateKey)) throw new FormatException("В [Interface] отсутствует корректный PrivateKey");
        var mtu = int.TryParse(iface.GetValueOrDefault("MTU"), out var parsedMtu) ? parsedMtu : 1408;
        if (mtu is < 576 or > 9000) throw new FormatException("MTU должен быть в диапазоне 576–9000");
        var dns = Split(iface.GetValueOrDefault("DNS"));
        foreach (var server in dns)
            if (!IPAddress.TryParse(server, out _) && !Uri.CheckHostName(server).Equals(UriHostNameType.Dns))
                throw new FormatException($"Некорректный DNS-сервер: {server}");
        var peerSections = sections.Where(s => !s.ContainsKey("__interface")).ToList();
        if (peerSections.Count == 0) throw new FormatException("В файле отсутствует [Peer]");
        var peers = new List<WireGuardPeer>();
        foreach (var (section, index) in peerSections.Select((x, i) => (x, i + 1)))
        {
            var endpoint = ParseEndpoint(section.GetValueOrDefault("Endpoint") ?? "", index);
            var publicKey = section.GetValueOrDefault("PublicKey") ?? "";
            if (!IsKey(publicKey)) throw new FormatException($"В [Peer {index}] отсутствует корректный PublicKey");
            var psk = section.GetValueOrDefault("PresharedKey");
            if (psk is not null && !IsKey(psk)) throw new FormatException($"В [Peer {index}] некорректный PresharedKey");
            var allowed = Split(section.GetValueOrDefault("AllowedIPs"));
            if (allowed.Count == 0 || allowed.Any(a => !IsCidr(a))) throw new FormatException($"В [Peer {index}] требуется корректный AllowedIPs");
            int? keepalive = null;
            if (section.TryGetValue("PersistentKeepalive", out var keepaliveRaw))
            {
                if (!int.TryParse(keepaliveRaw, out var value) || value is < 0 or > 65535) throw new FormatException($"Некорректный PersistentKeepalive в Peer {index}");
                keepalive = value;
            }
            var reserved = Split(section.GetValueOrDefault("Reserved")).Select(x => int.TryParse(x, out var n) && n is >= 0 and <= 255 ? n : -1).ToList();
            if (reserved.Count != 0 && (reserved.Count != 3 || reserved.Any(x => x < 0))) throw new FormatException("Reserved должен содержать три числа от 0 до 255");
            peers.Add(new WireGuardPeer(endpoint.Host, endpoint.Port, publicKey, psk, allowed, keepalive, reserved));
        }
        return new WireGuardConfig(addresses, privateKey, dns, mtu, peers);
    }

    private static (string Host, int Port) ParseEndpoint(string value, int peer)
    {
        if (value.Length == 0) throw new FormatException($"В [Peer {peer}] отсутствует Endpoint");
        string host, portText;
        if (value.StartsWith('['))
        {
            var end = value.IndexOf(']');
            if (end < 2 || end + 1 >= value.Length || value[end + 1] != ':') throw new FormatException($"Некорректный Endpoint: {value}");
            host = value[1..end]; portText = value[(end + 2)..];
        }
        else
        {
            var colon = value.LastIndexOf(':');
            if (colon < 1) throw new FormatException($"Некорректный Endpoint: {value}");
            host = value[..colon]; portText = value[(colon + 1)..];
        }
        if (!int.TryParse(portText, out var port) || port is < 1 or > 65535 ||
            (!IPAddress.TryParse(host, out _) && Uri.CheckHostName(host) != UriHostNameType.Dns))
            throw new FormatException($"Некорректный Endpoint: {value}");
        return (host, port);
    }

    private static List<string> Split(string? raw) => (raw ?? "").Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
    private static bool IsKey(string value) { try { return Convert.FromBase64String(value).Length == 32; } catch { return false; } }
    private static bool IsCidr(string value)
    {
        var parts = value.Split('/');
        return parts.Length == 2 && IPAddress.TryParse(parts[0], out var ip) && int.TryParse(parts[1], out var prefix) && prefix >= 0 && prefix <= (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);
    }
}
