using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Detects active Windows RAS VPN connections and known third-party VPN network adapters.
/// RAS connections can be disconnected safely through RasHangUp; adapters owned by other
/// VPN vendors are reported but are never disabled behind the user's back.
/// </summary>
public static class WindowsVpnConnectionManager
{
    private const uint ErrorSuccess = 0;
    private const uint ErrorBufferTooSmall = 603;
    private const uint ErrorInvalidHandle = 6;

    public sealed record RasVpnConnection(string Name, string DeviceName, IntPtr Handle);

    public static IReadOnlyList<RasVpnConnection> GetActiveRasVpnConnections()
    {
        if (!OperatingSystem.IsWindows()) return [];

        uint requiredBytes = 0;
        uint connectionCount = 0;
        var result = RasEnumConnectionsW(IntPtr.Zero, ref requiredBytes, ref connectionCount);
        if (result == ErrorSuccess && connectionCount == 0) return [];
        if (result != ErrorBufferTooSmall && result != ErrorSuccess)
            throw new Win32Exception((int)result, "Не удалось получить список активных Windows VPN-подключений.");
        // The first sizing call may not populate connectionCount; rely on requiredBytes.
        if (requiredBytes == 0) return [];

        var structureSize = Marshal.SizeOf<RasConnection>();
        var buffer = Marshal.AllocHGlobal(checked((int)requiredBytes));
        try
        {
            // RAS requires dwSize to be initialized in every element of the output array,
            // not only in the first structure. Pre-initialize the whole allocated buffer.
            var emptyEntry = new RasConnection
            {
                Size = checked((uint)structureSize),
                EntryName = string.Empty,
                DeviceType = string.Empty,
                DeviceName = string.Empty,
                Phonebook = string.Empty
            };
            for (var index = 0; index < requiredBytes / structureSize; index++)
                Marshal.StructureToPtr(emptyEntry, IntPtr.Add(buffer, checked(index * structureSize)), false);

            result = RasEnumConnectionsW(buffer, ref requiredBytes, ref connectionCount);
            if (result != ErrorSuccess)
                throw new Win32Exception((int)result, "Не удалось прочитать список активных Windows VPN-подключений.");
            if (connectionCount == 0) return [];

            var connections = new List<RasVpnConnection>();
            for (var index = 0; index < connectionCount; index++)
            {
                var item = Marshal.PtrToStructure<RasConnection>(IntPtr.Add(buffer, checked(index * structureSize)));
                // RAS exposes regular dial-up connections too. Only entries whose device
                // type is explicitly "vpn" are candidates for automatic VPN disconnect.
                if (!string.Equals(item.DeviceType, "vpn", StringComparison.OrdinalIgnoreCase)) continue;
                if (item.Handle == IntPtr.Zero) continue;
                connections.Add(new RasVpnConnection(
                    string.IsNullOrWhiteSpace(item.EntryName) ? "Windows VPN" : item.EntryName,
                    item.DeviceName ?? string.Empty,
                    item.Handle));
            }
            return connections;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>Finds known VPN/TUN adapters from other clients which cannot be disconnected generically.</summary>
    public static IReadOnlyList<string> GetActiveThirdPartyVpnAdapters()
    {
        if (!OperatingSystem.IsWindows()) return [];

        string[] markers =
        [
            "wireguard", "wintun", "openvpn", "tap-windows", "tap0901", "nordlynx", "nordvpn",
            "protonvpn", "mullvad", "surfshark", "expressvpn", "tailscale", "zerotier", "anyconnect",
            "globalprotect", "forticlient", "fortinet", "pulse secure", "softether", "hiddify",
            "tun2socks", "nekoray", "v2ray", "amnezia", "outline vpn", "clash tun"
        ];

        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
            .Where(adapter => !adapter.Name.Contains("Tornex", StringComparison.OrdinalIgnoreCase) &&
                              !adapter.Description.Contains("Tornex", StringComparison.OrdinalIgnoreCase))
            .Where(adapter =>
            {
                var descriptor = adapter.Name + " " + adapter.Description;
                if (descriptor.Contains("Teredo", StringComparison.OrdinalIgnoreCase) ||
                    descriptor.Contains("ISATAP", StringComparison.OrdinalIgnoreCase) ||
                    descriptor.Contains("6to4", StringComparison.OrdinalIgnoreCase) ||
                    descriptor.Contains("WAN Miniport", StringComparison.OrdinalIgnoreCase))
                    return false;

                if (markers.Any(marker => descriptor.Contains(marker, StringComparison.OrdinalIgnoreCase)))
                    return true;

                return adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel &&
                       !descriptor.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
            })
            .Select(adapter => $"{adapter.Name} — {adapter.Description}")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Disconnects only confirmed Windows RAS VPN entries, then waits for RasEnumConnections
    /// to report them gone. Microsoft recommends allowing the RAS state machine time to settle.
    /// </summary>
    public static async Task DisconnectRasVpnConnectionsAsync(
        IReadOnlyList<RasVpnConnection> connections,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Управление Windows VPN доступно только в Windows.");
        if (connections.Count == 0) return;

        foreach (var connection in connections)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = RasHangUpW(connection.Handle);
            if (result != ErrorSuccess && result != ErrorInvalidHandle)
                throw new Win32Exception((int)result, $"Не удалось отключить Windows VPN «{connection.Name}».");
        }

        var targetHandles = connections.Select(item => item.Handle).ToHashSet();
        var deadline = DateTimeOffset.UtcNow.AddSeconds(15);
        // RasHangUp is asynchronous. Give RAS at least the documented settle interval,
        // then poll exact handles so another session with the same profile name is not mistaken for this connection.
        await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var active = GetActiveRasVpnConnections();
            var remaining = active.Where(item => targetHandles.Contains(item.Handle)).ToList();
            if (remaining.Count == 0) return;
            await Task.Delay(350, cancellationToken);
        }

        var stillActive = GetActiveRasVpnConnections()
            .Where(item => targetHandles.Contains(item.Handle))
            .Select(item => item.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase);
        throw new TimeoutException("Windows не завершила VPN-подключения: " + string.Join(", ", stillActive));
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RasConnection
    {
        public uint Size;
        public IntPtr Handle;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string? EntryName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string? DeviceType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)] public string? DeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string? Phonebook;
        public uint SubEntry;
        public Guid EntryGuid;
        public uint Flags;
        public long Luid;
        public Guid CorrelationGuid;
    }

    [DllImport("rasapi32.dll", EntryPoint = "RasEnumConnectionsW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RasEnumConnectionsW(IntPtr connections, ref uint bufferBytes, ref uint connectionCount);

    [DllImport("rasapi32.dll", EntryPoint = "RasHangUpW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RasHangUpW(IntPtr connectionHandle);
}
