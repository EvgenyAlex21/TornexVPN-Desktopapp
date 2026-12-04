using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security;

using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>
/// Persistent fail-closed Windows Filtering Platform lock. During tunnel setup only Tornex,
/// sing-box, Xray and loopback are permitted. Once the TUN interface exists, traffic whose
/// next-hop is that interface is also permitted. VPN engine processes are explicit exceptions
/// so they can establish/control the tunnel; configured sing-box direct rules are intentional
/// bypasses and must be treated as such when this lock is enabled.
/// </summary>
public static class WfpKillSwitchService
{
    private const uint RpcAuthnWinnt = 10;
    private const uint FilterPersistent = 0x00000001;
    private const uint FilterClearActionRight = 0x00000008;
    private const uint FwpUint32 = 3;
    private const uint FwpUint64 = 4;
    private const uint FwpTypeByteBlob = 12;
    private const uint MatchEqual = 0;
    private const uint MatchFlagsAnySet = 7;
    private const uint ActionBlock = 0x00000001;
    private const uint ActionPermit = 0x00000002;
    private const uint LoopbackFlag = 0x00000001;
    private const uint AlreadyExists = 0x80320009;
    private const uint FilterNotFound = 0x80320003;
    private const uint SublayerNotFound = 0x8032000C;

    private static readonly Guid LayerAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid ConditionAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid ConditionNextHopInterface = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private static readonly Guid SublayerKey = new("D82C7E9B-9B22-4B5B-92E8-1EA5ACDDA61D");

    private static readonly Guid BlockV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A01");
    private static readonly Guid BlockV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A02");
    private static readonly Guid LoopbackV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A03");
    private static readonly Guid LoopbackV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A04");
    private static readonly Guid AppTornexV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A05");
    private static readonly Guid AppTornexV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A06");
    private static readonly Guid AppSingBoxV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A07");
    private static readonly Guid AppSingBoxV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A08");
    private static readonly Guid AppXrayV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A09");
    private static readonly Guid AppXrayV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A0A");
    private static readonly Guid TunV4 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A0B");
    private static readonly Guid TunV6 = new("0A45D248-CC11-4DA8-AB19-17480F9D0A0C");

    private static readonly Guid[] AllFilterKeys =
    [
        BlockV4, BlockV6, LoopbackV4, LoopbackV6,
        AppTornexV4, AppTornexV6, AppSingBoxV4, AppSingBoxV6, AppXrayV4, AppXrayV6,
        TunV4, TunV6
    ];

    public static bool IsEnabled()
    {
        IntPtr engine = IntPtr.Zero;
        IntPtr filterV4 = IntPtr.Zero;
        IntPtr filterV6 = IntPtr.Zero;
        try
        {
            Check(FwpmEngineOpen0(null, RpcAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
            var keyV4 = BlockV4;
            var keyV6 = BlockV6;
            var resultV4 = FwpmFilterGetByKey0(engine, ref keyV4, out filterV4);
            var resultV6 = FwpmFilterGetByKey0(engine, ref keyV6, out filterV6);
            // Treat either surviving family filter as enabled so the recovery UI remains visible
            // if a third-party component or partial OS failure removes only one filter.
            return resultV4 == 0 || resultV6 == 0;
        }
        catch { return false; }
        finally
        {
            if (filterV4 != IntPtr.Zero) FwpmFreeMemory0(ref filterV4);
            if (filterV6 != IntPtr.Zero) FwpmFreeMemory0(ref filterV6);
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Installs the pre-tunnel lockdown when tunnelIpv4Address is null, or adds the TUN
    /// next-hop permits when the configured IPv4 address has appeared on a Windows adapter.
    /// </summary>
    public static void Enable(string? tunnelIpv4Address = null)
    {
        EnsureWindowsAdmin();
        var appPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(appPath) || !File.Exists(appPath))
            throw new FileNotFoundException("Не удалось определить исполняемый файл TornexVPN.");
        if (!File.Exists(AppPaths.CoreExecutable))
            throw new FileNotFoundException("Перед включением Kill Switch установите sing-box.", AppPaths.CoreExecutable);

        ulong? tunnelLuid = null;
        if (!string.IsNullOrWhiteSpace(tunnelIpv4Address)) tunnelLuid = FindTunnelLuid(tunnelIpv4Address);

        IntPtr engine = IntPtr.Zero;
        var transactionStarted = false;
        try
        {
            Check(FwpmEngineOpen0(null, RpcAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
            Check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            transactionStarted = true;
            EnsureSublayer(engine);
            foreach (var key in AllFilterKeys) DeleteFilterIfPresent(engine, key);

            AddFilter(engine, LayerAuthConnectV4, BlockV4, "Tornex Kill Switch — IPv4 default block", ActionBlock, 100, null);
            AddFilter(engine, LayerAuthConnectV6, BlockV6, "Tornex Kill Switch — IPv6 default block", ActionBlock, 100, null);
            AddLoopbackPermit(engine, LayerAuthConnectV4, LoopbackV4, "Tornex Kill Switch — IPv4 loopback");
            AddLoopbackPermit(engine, LayerAuthConnectV6, LoopbackV6, "Tornex Kill Switch — IPv6 loopback");
            AddApplicationPermit(engine, LayerAuthConnectV4, AppTornexV4, appPath, "Tornex control plane — IPv4");
            AddApplicationPermit(engine, LayerAuthConnectV6, AppTornexV6, appPath, "Tornex control plane — IPv6");
            AddApplicationPermit(engine, LayerAuthConnectV4, AppSingBoxV4, AppPaths.CoreExecutable, "sing-box — IPv4");
            AddApplicationPermit(engine, LayerAuthConnectV6, AppSingBoxV6, AppPaths.CoreExecutable, "sing-box — IPv6");
            if (File.Exists(AppPaths.XrayExecutable))
            {
                AddApplicationPermit(engine, LayerAuthConnectV4, AppXrayV4, AppPaths.XrayExecutable, "Xray — IPv4");
                AddApplicationPermit(engine, LayerAuthConnectV6, AppXrayV6, AppPaths.XrayExecutable, "Xray — IPv6");
            }
            if (tunnelLuid.HasValue)
            {
                AddTunnelPermit(engine, LayerAuthConnectV4, TunV4, tunnelLuid.Value, "TUN next-hop — IPv4");
                AddTunnelPermit(engine, LayerAuthConnectV6, TunV6, tunnelLuid.Value, "TUN next-hop — IPv6");
            }
            Check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            transactionStarted = false;
            Debug.WriteLine(tunnelLuid.HasValue
                ? $"Tornex WFP Kill Switch active; TUN interface LUID={tunnelLuid.Value}."
                : "Tornex WFP Kill Switch pre-tunnel lock active.");
        }
        catch
        {
            if (transactionStarted && engine != IntPtr.Zero) FwpmTransactionAbort0(engine);
            throw;
        }
        finally { if (engine != IntPtr.Zero) FwpmEngineClose0(engine); }
    }

    /// <summary>Refreshes Xray application-id permits after the sidecar has been installed.</summary>
    public static void RefreshXrayApplicationPermit()
    {
        EnsureWindowsAdmin();
        if (!IsEnabled()) return;
        if (!File.Exists(AppPaths.XrayExecutable)) throw new FileNotFoundException("Xray-core не найден.", AppPaths.XrayExecutable);
        IntPtr engine = IntPtr.Zero;
        var transactionStarted = false;
        try
        {
            Check(FwpmEngineOpen0(null, RpcAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
            Check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            transactionStarted = true;
            var keyV4 = AppXrayV4;
            var keyV6 = AppXrayV6;
            DeleteFilterIfPresent(engine, keyV4);
            DeleteFilterIfPresent(engine, keyV6);
            AddApplicationPermit(engine, LayerAuthConnectV4, AppXrayV4, AppPaths.XrayExecutable, "Xray — IPv4");
            AddApplicationPermit(engine, LayerAuthConnectV6, AppXrayV6, AppPaths.XrayExecutable, "Xray — IPv6");
            Check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            transactionStarted = false;
        }
        catch
        {
            if (transactionStarted && engine != IntPtr.Zero) FwpmTransactionAbort0(engine);
            throw;
        }
        finally { if (engine != IntPtr.Zero) FwpmEngineClose0(engine); }
    }

    public static void Disable()
    {
        EnsureWindowsAdmin();
        IntPtr engine = IntPtr.Zero;
        var transactionStarted = false;
        try
        {
            Check(FwpmEngineOpen0(null, RpcAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
            Check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            transactionStarted = true;
            foreach (var key in AllFilterKeys) DeleteFilterIfPresent(engine, key);
            var sublayerKey = SublayerKey;
            var result = FwpmSubLayerDeleteByKey0(engine, ref sublayerKey);
            if (result != 0 && result != SublayerNotFound) Check(result, "FwpmSubLayerDeleteByKey0");
            Check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            transactionStarted = false;
        }
        catch
        {
            if (transactionStarted && engine != IntPtr.Zero) FwpmTransactionAbort0(engine);
            throw;
        }
        finally { if (engine != IntPtr.Zero) FwpmEngineClose0(engine); }
    }

    private static ulong FindTunnelLuid(string tunnelAddress)
    {
        var addressText = tunnelAddress.Split('/')[0].Trim();
        if (!IPAddress.TryParse(addressText, out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidDataException("Для WFP Kill Switch требуется корректный IPv4-адрес TUN из настроек Tornex.");

        for (var attempt = 0; attempt < 30; attempt++)
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                try
                {
                    var properties = adapter.GetIPProperties();
                    if (!properties.UnicastAddresses.Any(item => item.Address.Equals(address))) continue;
                    var index = properties.GetIPv4Properties()?.Index ?? 0;
                    if (index <= 0) continue;
                    var result = ConvertInterfaceIndexToLuid((uint)index, out var luid);
                    if (result != 0) throw new InvalidOperationException($"ConvertInterfaceIndexToLuid завершился с кодом {result} для интерфейса {adapter.Name}.");
                    return luid;
                }
                catch (NetworkInformationException) { }
            }
            Thread.Sleep(150); // The TUN adapter can appear a short time after sing-box starts.
        }
        throw new InvalidOperationException($"Не найден активный Windows TUN-интерфейс с адресом {address}. Убедитесь, что sing-box создал виртуальный адаптер и присвоил ему адрес из настроек Tornex.");
    }

    private static void EnsureSublayer(IntPtr engine)
    {
        var name = Marshal.StringToHGlobalUni("Tornex VPN Kill Switch");
        var description = Marshal.StringToHGlobalUni("Persistent fail-closed outbound filters managed by Tornex VPN.");
        try
        {
            var layer = new FwpmSublayer0
            {
                SublayerKey = SublayerKey,
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = 0x00000001,
                Weight = 0x7FFF
            };
            var result = FwpmSubLayerAdd0(engine, ref layer, IntPtr.Zero);
            if (result != 0 && result != AlreadyExists) Check(result, "FwpmSubLayerAdd0");
        }
        finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(description); }
    }

    private static void AddLoopbackPermit(IntPtr engine, Guid layerKey, Guid filterKey, string name)
    {
        var condition = new FwpmFilterCondition0
        {
            FieldKey = ConditionFlags,
            MatchType = MatchFlagsAnySet,
            ConditionValue = new FwpConditionValue0 { Type = FwpUint32, UInt32 = LoopbackFlag }
        };
        AddFilter(engine, layerKey, filterKey, name, ActionPermit, 300, [condition]);
    }

    private static void AddApplicationPermit(IntPtr engine, Guid layerKey, Guid filterKey, string executable, string name)
    {
        IntPtr blob = IntPtr.Zero;
        try
        {
            Check(FwpmGetAppIdFromFileName0(executable, out blob), "FwpmGetAppIdFromFileName0");
            var condition = new FwpmFilterCondition0
            {
                FieldKey = ConditionAppId,
                MatchType = MatchEqual,
                ConditionValue = new FwpConditionValue0 { Type = FwpTypeByteBlob, Pointer = blob }
            };
            AddFilter(engine, layerKey, filterKey, name, ActionPermit, 200, [condition]);
        }
        finally { if (blob != IntPtr.Zero) FwpmFreeMemory0(ref blob); }
    }

    private static void AddTunnelPermit(IntPtr engine, Guid layerKey, Guid filterKey, ulong luid, string name)
    {
        var condition = new FwpmFilterCondition0
        {
            FieldKey = ConditionNextHopInterface,
            MatchType = MatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpUint64, UInt64 = luid }
        };
        AddFilter(engine, layerKey, filterKey, name, ActionPermit, 400, [condition]);
    }

    private static void AddFilter(IntPtr engine, Guid layerKey, Guid filterKey, string name, uint actionType, ulong weight, FwpmFilterCondition0[]? conditions)
    {
        IntPtr namePtr = IntPtr.Zero;
        IntPtr descriptionPtr = IntPtr.Zero;
        IntPtr weightPtr = IntPtr.Zero;
        IntPtr conditionsPtr = IntPtr.Zero;
        try
        {
            namePtr = Marshal.StringToHGlobalUni(name);
            descriptionPtr = Marshal.StringToHGlobalUni("Managed by Tornex VPN. Disable from Tornex or run --disable-killswitch to restore network access.");
            weightPtr = Marshal.AllocHGlobal(sizeof(ulong));
            Marshal.WriteInt64(weightPtr, unchecked((long)weight));
            var conditionCount = conditions?.Length ?? 0;
            if (conditionCount > 0)
            {
                var size = Marshal.SizeOf<FwpmFilterCondition0>();
                conditionsPtr = Marshal.AllocHGlobal(checked(size * conditionCount));
                for (var index = 0; index < conditionCount; index++)
                    Marshal.StructureToPtr(conditions![index], IntPtr.Add(conditionsPtr, size * index), false);
            }
            var filter = new FwpmFilter0
            {
                FilterKey = filterKey,
                DisplayData = new FwpmDisplayData0 { Name = namePtr, Description = descriptionPtr },
                // Permit filters clear the action right so they can override this sublayer's
                // catch-all block. They are restricted to loopback, the app binaries, and TUN LUID.
                Flags = FilterPersistent | (actionType == ActionPermit ? FilterClearActionRight : 0),
                LayerKey = layerKey,
                SublayerKey = SublayerKey,
                Weight = new FwpValue0 { Type = FwpUint64, Pointer = weightPtr },
                NumFilterConditions = (uint)conditionCount,
                FilterCondition = conditionsPtr,
                Action = new FwpmFilterAction0 { Type = actionType }
            };
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _), "FwpmFilterAdd0");
        }
        finally
        {
            if (conditionsPtr != IntPtr.Zero) Marshal.FreeHGlobal(conditionsPtr);
            if (weightPtr != IntPtr.Zero) Marshal.FreeHGlobal(weightPtr);
            if (namePtr != IntPtr.Zero) Marshal.FreeHGlobal(namePtr);
            if (descriptionPtr != IntPtr.Zero) Marshal.FreeHGlobal(descriptionPtr);
        }
    }

    private static void DeleteFilterIfPresent(IntPtr engine, Guid key)
    {
        var localKey = key;
        var result = FwpmFilterDeleteByKey0(engine, ref localKey);
        if (result != 0 && result != FilterNotFound) Check(result, "FwpmFilterDeleteByKey0");
    }

    private static void EnsureWindowsAdmin()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows Filtering Platform доступна только в Windows.");
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            if (!principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
                throw new SecurityException("Для изменения WFP Kill Switch нужны права администратора.");
        }
        catch (SecurityException) { throw; }
        catch (Exception ex) { throw new SecurityException("Не удалось проверить права администратора.", ex); }
    }

    private static void Check(uint result, string api)
    {
        if (result != 0) throw new InvalidOperationException($"Windows Filtering Platform: {api} вернула 0x{result:X8}. Запустите Tornex от имени администратора и проверьте службу Base Filtering Engine (BFE).");
    }

    [StructLayout(LayoutKind.Sequential)] private struct FwpmDisplayData0 { public IntPtr Name; public IntPtr Description; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpByteBlob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Explicit, Size = 16)] private struct FwpValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(8)] public ulong UInt64;
        [FieldOffset(8)] public uint UInt32;
    }
    [StructLayout(LayoutKind.Explicit, Size = 16)] private struct FwpConditionValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(8)] public ulong UInt64;
        [FieldOffset(8)] public uint UInt32;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmFilterCondition0 { public Guid FieldKey; public uint MatchType; public FwpConditionValue0 ConditionValue; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmFilterAction0 { public uint Type; public Guid CalloutKey; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmSublayer0
    {
        public Guid SublayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SublayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FwpmFilterAction0 Action;
        public ulong RawContext;
        public Guid Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSublayer0 subLayer, IntPtr securityDescriptor);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr securityDescriptor, out ulong id);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern void FwpmFreeMemory0(ref IntPtr pointer);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);
}
