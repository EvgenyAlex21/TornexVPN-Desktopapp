using System.Globalization;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>Перенос Android WireGuardConfigParser (те же проверки и сообщения).</summary>
internal sealed class WireGuardConfig
{
    public sealed record Peer(string EndpointHost, int EndpointPort, string PublicKey, string? PreSharedKey,
        List<string> AllowedIps, int? KeepaliveSeconds, List<int> Reserved);

    public List<string> Addresses { get; init; } = [];
    public string PrivateKey { get; init; } = "";
    public List<string> DnsServers { get; init; } = [];
    public int Mtu { get; init; } = 1408;
    public List<Peer> Peers { get; init; } = [];

    public static bool LooksLikeWireGuard(string text) => text.Contains("[Interface]", StringComparison.OrdinalIgnoreCase);

    public static WireGuardConfig Parse(string source)
    {
        var sections = new List<Dictionary<string, string>>();
        Dictionary<string, string>? current = null;
        var lines = source.TrimStart('\uFEFF').Split('\n');
        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index].TrimEnd('\r');
            var cut = line.IndexOfAny(['#', ';']);
            if (cut >= 0) line = line[..cut];
            line = line.Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var name = line[1..^1].Trim().ToLowerInvariant();
                J.Require(name is "interface" or "peer", $"Строка {index + 1}: неизвестная секция [{name}]");
                var section = new Dictionary<string, string>();
                sections.Add(section);
                if (name == "interface")
                {
                    J.Require(!sections.Take(sections.Count - 1).Any(s => s.ContainsKey("__interface_marker")), "Поддерживается только одна секция [Interface]");
                    section["__interface_marker"] = "1";
                }
                current = section;
                continue;
            }
            if (current == null) throw new FormatException($"Строка {index + 1}: параметр указан до секции");
            var sep = line.IndexOf('=');
            J.Require(sep > 0, $"Строка {index + 1}: ожидался параметр Key = Value");
            var key = line[..sep].Trim().ToLowerInvariant();
            var value = line[(sep + 1)..].Trim();
            J.Require(key.Length > 0 && value.Length > 0, $"Строка {index + 1}: пустое имя или значение параметра");
            J.Require(!current.ContainsKey(key), $"Строка {index + 1}: параметр {key} указан повторно");
            current[key] = value;
        }

        var iface = sections.FirstOrDefault(s => s.ContainsKey("__interface_marker"))
            ?? throw new FormatException("В файле отсутствует секция [Interface]");
        var peerSections = sections.Where(s => !s.ContainsKey("__interface_marker")).ToList();
        J.Require(peerSections.Count > 0, "В файле отсутствует секция [Peer]");

        var addresses = SplitList(iface.GetValueOrDefault("address"));
        J.Require(addresses.Count > 0, "В [Interface] отсутствует Address");
        foreach (var a in addresses) J.Require(IpLiteral.IsValidCidr(a), $"Некорректный адрес интерфейса: {a}");

        var privateKey = iface.GetValueOrDefault("privatekey") ?? "";
        J.Require(IsKey(privateKey), "В [Interface] отсутствует корректный PrivateKey");
        var mtu = iface.TryGetValue("mtu", out var mtuText) && int.TryParse(mtuText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var m) ? m : 1408;
        J.Require(mtu is >= 576 and <= 9000, "MTU должен быть в диапазоне 576–9000");
        var dns = SplitList(iface.GetValueOrDefault("dns"));
        foreach (var d in dns) J.Require(IsValidEndpointHost(d), $"Некорректный DNS-сервер WireGuard: {d}");

        var peers = new List<Peer>();
        for (var i = 0; i < peerSections.Count; i++)
        {
            var s = peerSections[i];
            var (host, port) = ParseEndpoint(s.GetValueOrDefault("endpoint") ?? "", i + 1);
            var publicKey = s.GetValueOrDefault("publickey") ?? "";
            J.Require(IsKey(publicKey), $"В [Peer {i + 1}] отсутствует корректный PublicKey");
            var psk = s.GetValueOrDefault("presharedkey");
            if (psk != null) J.Require(IsKey(psk), $"В [Peer {i + 1}] некорректный PresharedKey");
            var allowed = SplitList(s.GetValueOrDefault("allowedips"));
            J.Require(allowed.Count > 0, $"В [Peer {i + 1}] отсутствует AllowedIPs");
            foreach (var a in allowed) J.Require(IpLiteral.IsValidCidr(a), $"Некорректный AllowedIPs: {a}");
            int? keepalive = null;
            if (s.TryGetValue("persistentkeepalive", out var ka))
            {
                J.Require(int.TryParse(ka, NumberStyles.Integer, CultureInfo.InvariantCulture, out var k) && k is >= 0 and <= 65535, "Некорректный PersistentKeepalive");
                keepalive = int.Parse(ka, CultureInfo.InvariantCulture);
            }
            var reserved = s.TryGetValue("reserved", out var r) ? ParseReserved(r) : [];
            peers.Add(new Peer(host, port, publicKey, psk, allowed, keepalive, reserved));
        }
        return new WireGuardConfig { Addresses = addresses, PrivateKey = privateKey, DnsServers = dns, Mtu = mtu, Peers = peers };
    }

    private static (string, int) ParseEndpoint(string value, int peerNumber)
    {
        J.Require(value.Length > 0, $"В [Peer {peerNumber}] отсутствует Endpoint");
        string host, portText;
        if (value.StartsWith('['))
        {
            var closing = value.IndexOf(']');
            J.Require(closing > 1 && closing + 1 < value.Length && value[closing + 1] == ':', $"Некорректный Endpoint: {value}");
            host = value[1..closing];
            portText = value[(closing + 2)..];
        }
        else
        {
            var colon = value.LastIndexOf(':');
            J.Require(colon > 0, $"Некорректный Endpoint: {value}");
            host = value[..colon];
            portText = value[(colon + 1)..];
        }
        J.Require(IsValidEndpointHost(host) && int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535, $"Некорректный Endpoint: {value}");
        return (host, int.Parse(portText, CultureInfo.InvariantCulture));
    }

    private static List<int> ParseReserved(string value)
    {
        var items = SplitList(value);
        J.Require(items.Count == 3, "Reserved должен содержать три числа от 0 до 255");
        return items.Select(x =>
        {
            J.Require(int.TryParse(x, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n is >= 0 and <= 255, "Reserved должен содержать три числа от 0 до 255");
            return int.Parse(x, CultureInfo.InvariantCulture);
        }).ToList();
    }

    private static bool IsKey(string value)
    {
        try { return Convert.FromBase64String(value).Length == 32; } catch (FormatException) { return false; }
    }

    private static List<string> SplitList(string? value) =>
        (value ?? "").Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();

    private static bool IsValidEndpointHost(string host)
    {
        if (host.Length is 0 or > 253 || host.Contains('%')) return false;
        if (host.Contains(':')) return IpLiteral.TryParse(host) is { } v6 && IpLiteral.ByteLength(v6) == 16;
        if (host.All(c => char.IsDigit(c) || c == '.')) return IpLiteral.TryParse(host) is { } v4 && IpLiteral.ByteLength(v4) == 4;
        try
        {
            var ascii = new System.Globalization.IdnMapping { UseStd3AsciiRules = true }.GetAscii(host.TrimEnd('.'));
            return ascii.Length is > 0 and <= 253 && ascii.Split('.').All(l => l.Length is >= 1 and <= 63
                && char.IsLetterOrDigit(l[0]) && char.IsLetterOrDigit(l[^1]) && l.All(c => char.IsLetterOrDigit(c) || c == '-'));
        }
        catch (ArgumentException) { return false; }
    }
}
