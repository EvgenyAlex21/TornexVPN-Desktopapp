using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace TornexVPN.Desktop.Core.Engine;

/// <summary>
/// Per-process Windows Filtering Platform kill switch. Filters live in a dynamic WFP
/// session: Windows removes them automatically if Tornex exits or crashes.
/// IP-packet and transport filters cover IPv4 and IPv6. Only loopback, configured VPN
/// endpoints, configured DNS bootstrap endpoint, optional LAN ranges, and the TornexVPN TUN
/// interface are permitted; system DNS is allowed only briefly while resolving a VPN host.
/// All other outbound IP packets are blocked.
/// </summary>
public sealed class WfpKillSwitchService : IDisposable
{
    private const uint DynamicSession = 0x00000001;
    private const uint RpcAuthnWinnt = 10;
    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint32 = 3;
    private const uint FwpUint64 = 4;
    private const uint FwpV4AddrMask = 0x100;
    private const uint FwpV6AddrMask = 0x101;
    private const uint MatchEqual = 0;
    private const uint MatchFlagsAllSet = 7;
    private const uint ActionBlock = 0x1001;
    private const uint ActionPermit = 0x1002;
    private const uint LoopbackFlag = 0x00000001;
    private const ushort SublayerWeight = 0xFFFF;
    private const ulong PermitWeight = 0x000000000000FFFF;
    private const ulong BlockWeight = 1;

    private static readonly Guid LayerOutboundTransportV4 = new("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
    private static readonly Guid LayerOutboundTransportV6 = new("e1735bde-013f-4655-b351-a49e15762df0");
    private static readonly Guid LayerOutboundIpPacketV4 = new("1e5c9fae-8a84-4135-a331-950b54229ecd");
    private static readonly Guid LayerOutboundIpPacketV6 = new("a3b3ab6b-3564-488c-9117-f34e82142763");
    private static readonly Guid ConditionRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid ConditionRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid ConditionLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    private readonly SemaphoreSlim _sync = new(1, 1);
    private readonly SemaphoreSlim _dnsResolutionSync = new(1, 1);
    private IntPtr _engine;
    private Guid _subLayerKey;
    private readonly Dictionary<string, List<ulong>> _endpointFilterIds = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TemporaryEndpoint> _temporaryEndpointIds = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, List<string>> _temporaryLeases = [];
    private readonly List<ulong> _lanFilterIds = [];
    private readonly List<ulong> _tunInterfaceFilterIds = [];
    private ulong? _allowedTunInterfaceLuid;
    private bool? _lanTrafficAllowed;
    private bool _disposed;

    public bool IsActive => _engine != IntPtr.Zero;

    public async Task EnableOrUpdateAsync(NodeProfile? profile, AppSettings settings, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("WFP Kill Switch доступен только в Windows 10/11.");
        if (!IsAdministrator()) throw new InvalidOperationException("Для установки фильтров WFP требуются права администратора.");
        if (profile is null) throw new InvalidOperationException("Сначала выберите сервер TornexVPN. Kill Switch не будет включён без известного VPN endpoint, чтобы не заблокировать доступ к сети полностью.");

        var endpoints = await ResolveAllowedEndpointsWithScopedDnsAsync(profile, settings, cancellationToken).ConfigureAwait(false);
        await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
        var openedNow = false;
        try
        {
            ThrowIfDisposed();
            if (_engine == IntPtr.Zero)
            {
                OpenSessionAndInstallBaseFilters(settings);
                openedNow = true;
            }
            else UpdateLanPolicy(ShouldPermitLanTraffic(settings));
            ReplaceEndpointFilters(endpoints);
        }
        catch
        {
            if (openedNow) CloseSession();
            throw;
        }
        finally { _sync.Release(); }
    }

    /// <summary>
    /// Waits until Windows registers the named TUN interface. This is deliberately
    /// separate from the WFP permit operation so the engine can report Running only
    /// after TUN exists even when Kill Switch is disabled.
    /// </summary>
    public async Task WaitForTunInterfaceAvailableAsync(string interfaceName = "TornexVPN", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromSeconds(15));
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsTunInterfaceOperational(interfaceName)) return;
            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException($"Адаптер TUN '{interfaceName}' не появился в Windows.");
    }

    /// <summary>Waits until Windows removes the named TUN interface after sing-box stops.</summary>
    public async Task WaitForTunInterfaceGoneAsync(string interfaceName = "TornexVPN", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromSeconds(6));
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsTunInterfacePresent(interfaceName)) return;
            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException($"Адаптер TUN '{interfaceName}' не исчез после остановки VPN-ядра.");
    }

    private static bool IsTunInterfacePresent(string interfaceName)
    {
        try { return ConvertInterfaceNameToLuid(interfaceName, out var luid) == 0 && luid != 0; }
        catch (DllNotFoundException) { return false; }
        catch (EntryPointNotFoundException) { return false; }
    }

    private static bool IsTunInterfaceOperational(string interfaceName)
    {
        if (!IsTunInterfacePresent(interfaceName)) return false;
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
                adapter.Name.Equals(interfaceName, StringComparison.OrdinalIgnoreCase) &&
                adapter.OperationalStatus == OperationalStatus.Up);
        }
        catch (NetworkInformationException) { return false; }
        catch (PlatformNotSupportedException) { return false; }
    }

    /// <summary>Wait until sing-box creates its named TUN adapter and allow only that interface.</summary>
    public async Task WaitForTunInterfaceAsync(string interfaceName = "TornexVPN", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromSeconds(15));
        Exception? lastError = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (ConvertInterfaceNameToLuid(interfaceName, out var luid) == 0 && luid != 0)
                {
                    await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        ThrowIfDisposed();
                        if (_engine == IntPtr.Zero) throw new InvalidOperationException("WFP Kill Switch не активирован.");
                        if (_allowedTunInterfaceLuid != luid)
                        {
                            var replacementFilterIds = new List<ulong>(4);
                            InTransaction(() =>
                            {
                                foreach (var oldFilterId in _tunInterfaceFilterIds)
                                    Check(FwpmFilterDeleteById0(_engine, oldFilterId), "FwpmFilterDeleteById0 (stale TUN interface)");
                                replacementFilterIds.Add(AddInterfacePermit(LayerOutboundTransportV4, luid));
                                replacementFilterIds.Add(AddInterfacePermit(LayerOutboundTransportV6, luid));
                                replacementFilterIds.Add(AddInterfacePermit(LayerOutboundIpPacketV4, luid));
                                replacementFilterIds.Add(AddInterfacePermit(LayerOutboundIpPacketV6, luid));
                            });
                            _tunInterfaceFilterIds.Clear();
                            _tunInterfaceFilterIds.AddRange(replacementFilterIds);
                            _allowedTunInterfaceLuid = luid;
                        }
                    }
                    finally { _sync.Release(); }
                    return;
                }
            }
            catch (Exception ex) { lastError = ex; }
            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException($"Адаптер TUN '{interfaceName}' не появился. WFP Kill Switch продолжает блокировать прямой трафик.", lastError);
    }

    public async Task<IAsyncDisposable> AllowTemporaryProfileEndpointsAsync(NodeProfile profile, AppSettings settings, CancellationToken cancellationToken = default)
    {
        if (profile is null) throw new ArgumentNullException(nameof(profile));
        var endpoints = await ResolveAllowedEndpointsWithScopedDnsAsync(profile, settings, cancellationToken).ConfigureAwait(false);

        var temporaryDnsEndpoints = GetSystemDnsResolvers()
            .SelectMany(resolver => new[]
            {
                new Endpoint(resolver, 53, 17),
                new Endpoint(resolver, 53, 6)
            });
        var dnsKeys = temporaryDnsEndpoints.Select(endpoint => endpoint.Key).ToHashSet(StringComparer.Ordinal);
        endpoints = endpoints
            .Concat(temporaryDnsEndpoints)
            .GroupBy(endpoint => endpoint.Key, StringComparer.Ordinal)
            .Select(group => group.First())
            .ToList();

        await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (_engine == IntPtr.Zero) throw new InvalidOperationException("Нельзя добавить временное исключение: WFP Kill Switch не активен.");
            var leaseId = Guid.NewGuid();
            var keys = new List<string>();
            var additions = new List<Endpoint>();
            foreach (var endpoint in endpoints)
            {
                if (_endpointFilterIds.ContainsKey(endpoint.Key)) continue;
                if (_temporaryEndpointIds.ContainsKey(endpoint.Key)) { keys.Add(endpoint.Key); continue; }
                additions.Add(endpoint);
                keys.Add(endpoint.Key);
            }
            if (additions.Count > 0)
            {
                var created = new List<(string Key, List<ulong> FilterIds)>();
                InTransaction(() =>
                {
                    foreach (var endpoint in additions)
                    {
                        var filterIds = dnsKeys.Contains(endpoint.Key)
                            ? AddDnsResolverPermits(endpoint.Address, endpoint.Protocol)
                            : AddEndpointPermits(endpoint);
                        created.Add((endpoint.Key, filterIds));
                    }
                });
                foreach (var item in created)
                    _temporaryEndpointIds[item.Key] = new TemporaryEndpoint(item.FilterIds, 0);
            }
            foreach (var key in keys)
                if (_temporaryEndpointIds.TryGetValue(key, out var item)) item.References++;
            _temporaryLeases[leaseId] = keys;
            return new EndpointLease(this, leaseId);
        }
        finally { _sync.Release(); }
    }

    private async ValueTask ReleaseTemporaryLeaseAsync(Guid leaseId)
    {
        await _sync.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!_temporaryLeases.TryGetValue(leaseId, out var keys)) return;
            if (_engine == IntPtr.Zero) { _temporaryLeases.Remove(leaseId); return; }
            var remove = new List<string>();
            foreach (var key in keys)
                if (_temporaryEndpointIds.TryGetValue(key, out var item) && item.References <= 1)
                    remove.Add(key);
            if (remove.Count > 0)
            {
                InTransaction(() =>
                {
                    foreach (var key in remove)
                        if (_temporaryEndpointIds.TryGetValue(key, out var item))
                            foreach (var filterId in item.FilterIds)
                                Check(FwpmFilterDeleteById0(_engine, filterId), "FwpmFilterDeleteById0 (temporary probe endpoint)");
                });
            }
            foreach (var key in keys)
            {
                if (!_temporaryEndpointIds.TryGetValue(key, out var item)) continue;
                if (remove.Contains(key)) _temporaryEndpointIds.Remove(key);
                else item.References = Math.Max(0, item.References - 1);
            }
            _temporaryLeases.Remove(leaseId);
        }
        finally { _sync.Release(); }
    }

    public async Task ClearProfileEndpointPermitsAsync(CancellationToken cancellationToken = default)
    {
        await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_engine == IntPtr.Zero) return;
            var ids = _endpointFilterIds.Values.SelectMany(x => x)
                .Concat(_temporaryEndpointIds.Values.SelectMany(x => x.FilterIds)).Distinct().ToArray();
            if (ids.Length > 0)
            {
                InTransaction(() =>
                {
                    foreach (var filterId in ids)
                        Check(FwpmFilterDeleteById0(_engine, filterId), "FwpmFilterDeleteById0 (VPN endpoint)");
                });
            }
            _endpointFilterIds.Clear();
            _temporaryEndpointIds.Clear();
            _temporaryLeases.Clear();
        }
        finally { _sync.Release(); }
    }

    public async Task RemoveTunInterfacePermitAsync(CancellationToken cancellationToken = default)
    {
        await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_engine == IntPtr.Zero || _tunInterfaceFilterIds.Count == 0) return;
            InTransaction(() =>
            {
                foreach (var filterId in _tunInterfaceFilterIds)
                    Check(FwpmFilterDeleteById0(_engine, filterId), "FwpmFilterDeleteById0 (TUN interface)");
            });
            _tunInterfaceFilterIds.Clear();
            _allowedTunInterfaceLuid = null;
        }
        finally { _sync.Release(); }
    }

    public async Task DisableAsync(CancellationToken cancellationToken = default)
    {
        await _sync.WaitAsync(cancellationToken).ConfigureAwait(false);
        try { CloseSession(); }
        finally { _sync.Release(); }
    }

    private async Task<List<Endpoint>> ResolveAllowedEndpointsWithScopedDnsAsync(NodeProfile profile, AppSettings settings, CancellationToken ct)
    {
        await _dnsResolutionSync.WaitAsync(ct).ConfigureAwait(false);
        var temporaryDnsFilterIds = new List<ulong>();
        try
        {
            await _sync.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ThrowIfDisposed();
                if (_engine != IntPtr.Zero)
                {
                    var resolvers = GetSystemDnsResolvers();
                    if (resolvers.Count == 0)
                        throw new InvalidOperationException("WFP Kill Switch активен, но Windows не сообщает DNS-серверы для временного разрешения адреса VPN-узла.");
                    InTransaction(() =>
                    {
                        foreach (var resolver in resolvers)
                        {
                            temporaryDnsFilterIds.AddRange(AddDnsResolverPermits(resolver, 17));
                            temporaryDnsFilterIds.AddRange(AddDnsResolverPermits(resolver, 6));
                        }
                    });
                }
            }
            finally { _sync.Release(); }

            return await ResolveAllowedEndpointsAsync(profile, settings, ct).ConfigureAwait(false);
        }
        finally
        {
            if (temporaryDnsFilterIds.Count > 0)
            {
                await _sync.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    if (_engine != IntPtr.Zero)
                        InTransaction(() =>
                        {
                            foreach (var filterId in temporaryDnsFilterIds)
                                Check(FwpmFilterDeleteById0(_engine, filterId), "FwpmFilterDeleteById0 (temporary DNS resolver permit)");
                        });
                }
                finally { _sync.Release(); }
            }
            _dnsResolutionSync.Release();
        }
    }

    private static HashSet<IPAddress> GetSystemDnsResolvers()
    {
        var resolvers = new HashSet<IPAddress>();
        foreach (var networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (networkInterface.OperationalStatus != OperationalStatus.Up) continue;
            try
            {
                foreach (var dns in networkInterface.GetIPProperties().DnsAddresses)
                    if (dns.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 && !IPAddress.IsLoopback(dns))
                        resolvers.Add(dns);
            }
            catch (NetworkInformationException) { }
            catch (InvalidOperationException) { }
        }
        return resolvers;
    }

    private async Task<List<Endpoint>> ResolveAllowedEndpointsAsync(NodeProfile profile, AppSettings settings, CancellationToken ct)
    {
        var candidates = new HashSet<(string Host, ushort Port)>();
        if (!string.IsNullOrWhiteSpace(profile.Host) && profile.Port is >= 1 and <= 65535)
            candidates.Add((profile.Host.Trim().Trim('[', ']'), (ushort)profile.Port));

        var raw = profile.RawConfig?.Trim() ?? "";
        if (raw.StartsWith('{'))
        {
            var configText = SingBoxConfigFactory.Build(profile, settings);
            var root = JsonNode.Parse(configText) as JsonObject
                ?? throw new FormatException("Не удалось построить конфигурацию для WFP Kill Switch.");
            CollectEndpoints(root["outbounds"], candidates);
            CollectEndpoints(root["endpoints"], candidates);
        }
        else if (profile.Protocol.Equals("WireGuard", StringComparison.OrdinalIgnoreCase))
        {
            var configText = SingBoxConfigFactory.Build(profile, settings);
            if (JsonNode.Parse(configText) is JsonObject root)
            {
                CollectEndpoints(root["outbounds"], candidates);
                CollectEndpoints(root["endpoints"], candidates);
            }
        }

        var result = new HashSet<Endpoint>();
        var resolvedVpnEndpoints = 0;
        foreach (var (host, port) in candidates)
        {
            ct.ThrowIfCancellationRequested();
            IPAddress[] addresses;
            if (IPAddress.TryParse(host, out var literal)) addresses = [literal];
            else
            {
                try { addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false); }
                catch (Exception ex) { throw new InvalidOperationException($"Не удалось разрешить адрес VPN-сервера '{host}' для безопасного WFP Kill Switch: {ex.Message}", ex); }
            }
            foreach (var address in addresses.Where(x => x.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            {
                result.Add(new Endpoint(address, port, 6));
                result.Add(new Endpoint(address, port, 17));
                resolvedVpnEndpoints++;
            }
        }

        if (IPAddress.TryParse(settings.BootstrapDnsAddress, out var bootstrap))
            result.Add(new Endpoint(bootstrap, 853, 6));

        if (resolvedVpnEndpoints == 0)
            throw new InvalidOperationException("Не удалось определить IP/порт VPN-сервера. WFP Kill Switch не включён, чтобы не оставить клиент без разрешённого VPN-маршрута.");
        return result.ToList();
    }

    private static void CollectEndpoints(JsonNode? node, HashSet<(string Host, ushort Port)> result)
    {
        if (node is null) return;
        if (node is JsonObject obj)
        {
            var type = (string?)obj["type"] ?? "";
            if (obj["server"] is JsonValue serverValue && serverValue.TryGetValue<string>(out var server) &&
                obj["server_port"] is JsonValue portValue && portValue.TryGetValue<int>(out var port) &&
                port is >= 1 and <= 65535 && !string.IsNullOrWhiteSpace(server) &&
                type is not "direct" and not "block" and not "dns" and not "urltest" and not "selector")
                result.Add((server.Trim().Trim('[', ']'), (ushort)port));

            if (type == "wireguard" && obj["peers"] is JsonArray peers)
            {
                foreach (var peer in peers.OfType<JsonObject>())
                {
                    var address = (string?)peer["address"];
                    var peerPort = peer["port"] is JsonValue pv && pv.TryGetValue<int>(out var pp) ? pp : 0;
                    if (!string.IsNullOrWhiteSpace(address) && peerPort is >= 1 and <= 65535)
                        result.Add((address.Trim().Trim('[', ']'), (ushort)peerPort));
                }
            }
            foreach (var child in obj.Select(x => x.Value).Where(x => x is not null)) CollectEndpoints(child!, result);
        }
        else if (node is JsonArray array)
        {
            foreach (var child in array.Where(x => x is not null)) CollectEndpoints(child!, result);
        }
    }

    private void OpenSessionAndInstallBaseFilters(AppSettings settings)
    {
        var session = new FwpmSession0
        {
            SessionKey = Guid.NewGuid(),
            DisplayData = new FwpmDisplayData { Name = "TornexVPN Kill Switch", Description = "Dynamic outbound traffic protection" },
            Flags = DynamicSession,
            TxnWaitTimeout = 5000
        };
        Check(FwpmEngineOpen0(null, RpcAuthnWinnt, IntPtr.Zero, ref session, out _engine), "FwpmEngineOpen0");
        _subLayerKey = Guid.NewGuid();
        try
        {
            InTransaction(() =>
            {
                var subLayer = new FwpmSubLayer0
                {
                    Key = _subLayerKey,
                    DisplayData = new FwpmDisplayData { Name = "TornexVPN Kill Switch", Description = "TornexVPN dynamic outbound policy" },
                    Weight = SublayerWeight
                };
                Check(FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero), "FwpmSubLayerAdd0");
                AddLoopbackPermit(LayerOutboundTransportV4);
                AddLoopbackPermit(LayerOutboundTransportV6);
                AddLoopbackPermit(LayerOutboundIpPacketV4);
                AddLoopbackPermit(LayerOutboundIpPacketV6);
                AddFilter(LayerOutboundTransportV6, "Permit DHCPv6 UDP control traffic", ActionPermit, PermitWeight,
                    [V6Condition(ConditionRemoteAddress, IPAddress.Parse("ff02::"), 16), UInt16Condition(ConditionRemotePort, 547), UInt8Condition(ConditionIpProtocol, 17)]);
                AddFilter(LayerOutboundIpPacketV6, "Permit IPv6 link-local multicast control traffic", ActionPermit, PermitWeight,
                    [V6Condition(ConditionRemoteAddress, IPAddress.Parse("ff02::"), 16)]);
                AddDhcpV4Permits();
                var permitLanTraffic = ShouldPermitLanTraffic(settings);
                _lanTrafficAllowed = permitLanTraffic;
                if (permitLanTraffic) _lanFilterIds.AddRange(CreateLanPermits());
                AddBlockAll(LayerOutboundTransportV4);
                AddBlockAll(LayerOutboundTransportV6);
                AddBlockAll(LayerOutboundIpPacketV4);
                AddBlockAll(LayerOutboundIpPacketV6);
            });
        }
        catch
        {
            CloseSession();
            throw;
        }
    }

    private void ReplaceEndpointFilters(IEnumerable<Endpoint> endpoints)
    {
        var desired = endpoints.GroupBy(x => x.Key, StringComparer.Ordinal).Select(x => x.First()).ToArray();
        var newFilterIds = new Dictionary<string, List<ulong>>(StringComparer.Ordinal);
        InTransaction(() =>
        {
            foreach (var filterId in _endpointFilterIds.Values.SelectMany(x => x))
                Check(FwpmFilterDeleteById0(_engine, filterId), "FwpmFilterDeleteById0");
            foreach (var endpoint in desired)
                newFilterIds[endpoint.Key] = AddEndpointPermits(endpoint);
        });
        _endpointFilterIds.Clear();
        foreach (var pair in newFilterIds) _endpointFilterIds[pair.Key] = pair.Value;
    }

    private static bool ShouldPermitLanTraffic(AppSettings settings) =>
        settings.BypassLan || (settings.LocalProxyEnabled && settings.LocalProxyAllowLan);

    private void UpdateLanPolicy(bool permitLanTraffic)
    {
        if (_lanTrafficAllowed == permitLanTraffic) return;
        var newFilterIds = new List<ulong>();
        InTransaction(() =>
        {
            foreach (var id in _lanFilterIds)
                Check(FwpmFilterDeleteById0(_engine, id), "FwpmFilterDeleteById0 (LAN policy)");
            if (permitLanTraffic) newFilterIds.AddRange(CreateLanPermits());
        });
        _lanFilterIds.Clear();
        _lanFilterIds.AddRange(newFilterIds);
        _lanTrafficAllowed = permitLanTraffic;
    }

    private void AddDhcpV4Permits()
    {
        if (!OperatingSystem.IsWindows()) return;
        var dhcpServers = new HashSet<IPAddress> { IPAddress.Broadcast };
        foreach (var networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (networkInterface.OperationalStatus != OperationalStatus.Up) continue;
            try
            {
                foreach (var server in networkInterface.GetIPProperties().DhcpServerAddresses)
                    if (server.AddressFamily == AddressFamily.InterNetwork) dhcpServers.Add(server);
            }
            catch (NetworkInformationException) { }
            catch (InvalidOperationException) { }
        }

        foreach (var server in dhcpServers)
        {
            AddFilter(LayerOutboundTransportV4, "Permit DHCPv4 UDP lease traffic", ActionPermit, PermitWeight,
                [V4Condition(ConditionRemoteAddress, server), UInt16Condition(ConditionRemotePort, 67), UInt8Condition(ConditionIpProtocol, 17)]);
            AddFilter(LayerOutboundIpPacketV4, "Permit DHCPv4 UDP lease packet", ActionPermit, PermitWeight,
                [V4Condition(ConditionRemoteAddress, server)]);
        }
    }

    private void AddLoopbackPermit(Guid layer) => AddFilter(layer, "Permit loopback", ActionPermit, PermitWeight,
        [UInt32Condition(ConditionFlags, LoopbackFlag, MatchFlagsAllSet)]);

    private ulong AddInterfacePermit(Guid layer, ulong luid) => AddFilter(layer, "Permit TornexVPN TUN interface", ActionPermit, PermitWeight,
        [UInt64Condition(ConditionLocalInterface, luid)]);

    /// <summary>
    /// A temporary system-DNS exception must not open every protocol to the resolver IP.
    /// The transport-layer filter is limited to destination port 53 and UDP/TCP; the
    /// packet-layer companion is limited to the same IP protocol. Other destinations,
    /// ports and protocols remain covered by the block filters.
    /// </summary>
    private List<ulong> AddDnsResolverPermits(IPAddress address, byte protocol)
    {
        var ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
        var transportLayer = ipv4 ? LayerOutboundTransportV4 : LayerOutboundTransportV6;
        var packetLayer = ipv4 ? LayerOutboundIpPacketV4 : LayerOutboundIpPacketV6;
        var addressCondition = ipv4
            ? V4Condition(ConditionRemoteAddress, address)
            : V6Condition(ConditionRemoteAddress, address);
        return
        [
            AddFilter(transportLayer, $"Permit temporary DNS {address}:53/{(protocol == 17 ? "UDP" : "TCP")}", ActionPermit, PermitWeight,
                [addressCondition, UInt16Condition(ConditionRemotePort, 53), UInt8Condition(ConditionIpProtocol, protocol)]),
            AddFilter(packetLayer, $"Permit temporary DNS packet {address}/{(protocol == 17 ? "UDP" : "TCP")}", ActionPermit, PermitWeight,
                [ipv4 ? V4Condition(ConditionRemoteAddress, address) : V6Condition(ConditionRemoteAddress, address), UInt8Condition(ConditionIpProtocol, protocol)])
        ];
    }

    private List<ulong> AddEndpointPermits(Endpoint endpoint)
    {
        var ipv4 = endpoint.Address.AddressFamily == AddressFamily.InterNetwork;
        var transportLayer = ipv4 ? LayerOutboundTransportV4 : LayerOutboundTransportV6;
        var packetLayer = ipv4 ? LayerOutboundIpPacketV4 : LayerOutboundIpPacketV6;
        var addressCondition = ipv4
            ? V4Condition(ConditionRemoteAddress, endpoint.Address)
            : V6Condition(ConditionRemoteAddress, endpoint.Address);
        var ids = new List<ulong>(2)
        {
            AddFilter(transportLayer, $"Permit VPN endpoint {endpoint.Address}:{endpoint.Port}/{endpoint.Protocol}", ActionPermit, PermitWeight,
            [addressCondition, UInt16Condition(ConditionRemotePort, endpoint.Port), UInt8Condition(ConditionIpProtocol, endpoint.Protocol)])
        };
        ids.Add(AddFilter(packetLayer, $"Permit VPN packet endpoint {endpoint.Address}", ActionPermit, PermitWeight,
            [ipv4 ? V4Condition(ConditionRemoteAddress, endpoint.Address) : V6Condition(ConditionRemoteAddress, endpoint.Address)]));
        return ids;
    }

    private List<ulong> CreateLanPermits()
    {
        var filterIds = new List<ulong>();
        var v4 = new[] { ("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("169.254.0.0", 16) };
        foreach (var (cidr, prefix) in v4)
        {
            filterIds.Add(AddFilter(LayerOutboundTransportV4, "Permit local LAN range", ActionPermit, PermitWeight,
                [V4Condition(ConditionRemoteAddress, IPAddress.Parse(cidr), prefix)]));
            filterIds.Add(AddFilter(LayerOutboundIpPacketV4, "Permit local LAN packet range", ActionPermit, PermitWeight,
                [V4Condition(ConditionRemoteAddress, IPAddress.Parse(cidr), prefix)]));
        }
        var v6 = new[] { ("fc00::", 7), ("fe80::", 10) };
        foreach (var (cidr, prefix) in v6)
        {
            filterIds.Add(AddFilter(LayerOutboundTransportV6, "Permit local IPv6 LAN range", ActionPermit, PermitWeight,
                [V6Condition(ConditionRemoteAddress, IPAddress.Parse(cidr), prefix)]));
            filterIds.Add(AddFilter(LayerOutboundIpPacketV6, "Permit local IPv6 LAN packet range", ActionPermit, PermitWeight,
                [V6Condition(ConditionRemoteAddress, IPAddress.Parse(cidr), prefix)]));
        }
        return filterIds;
    }

    private void AddBlockAll(Guid layer) => _ = AddFilter(layer, "Block all other outbound traffic", ActionBlock, BlockWeight, []);

    private ulong AddFilter(Guid layer, string name, uint action, ulong weight, IReadOnlyList<FwpmFilterCondition0> conditions)
    {
        using var arena = new NativeArena();
        var conditionArray = IntPtr.Zero;
        if (conditions.Count > 0)
        {
            conditionArray = Marshal.AllocHGlobal(Marshal.SizeOf<FwpmFilterCondition0>() * conditions.Count);
            for (var i = 0; i < conditions.Count; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(conditionArray, i * Marshal.SizeOf<FwpmFilterCondition0>()), false);
        }
        try
        {
            var weightPtr = arena.Alloc(sizeof(ulong));
            Marshal.WriteInt64(weightPtr, unchecked((long)weight));
            var filter = new FwpmFilter0
            {
                FilterKey = Guid.NewGuid(),
                DisplayData = new FwpmDisplayData { Name = name, Description = "Installed by TornexVPN dynamic WFP session" },
                LayerKey = layer,
                SubLayerKey = _subLayerKey,
                Weight = new FwpValue { Type = FwpUint64, Value = new FwpValueUnion { Pointer = weightPtr } },
                NumFilterConditions = (uint)conditions.Count,
                FilterCondition = conditionArray,
                Action = new FwpmAction0 { Type = action }
            };
            Check(FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out var filterId), "FwpmFilterAdd0");
            return filterId;
        }
        finally
        {
            foreach (var condition in conditions)
            {
                if ((condition.ConditionValue.Type == FwpUint64 || condition.ConditionValue.Type == FwpV4AddrMask || condition.ConditionValue.Type == FwpV6AddrMask) &&
                    condition.ConditionValue.Value.Pointer != IntPtr.Zero)
                    Marshal.FreeHGlobal(condition.ConditionValue.Value.Pointer);
            }
            if (conditionArray != IntPtr.Zero) Marshal.FreeHGlobal(conditionArray);
        }
    }

    private static FwpmFilterCondition0 UInt8Condition(Guid field, byte value) => new()
    {
        FieldKey = field, MatchType = MatchEqual,
        ConditionValue = new FwpValue { Type = FwpUint8, Value = new FwpValueUnion { UInt8 = value } }
    };
    private static FwpmFilterCondition0 UInt16Condition(Guid field, ushort value) => new()
    {
        FieldKey = field, MatchType = MatchEqual,
        ConditionValue = new FwpValue { Type = FwpUint16, Value = new FwpValueUnion { UInt16 = value } }
    };
    private static FwpmFilterCondition0 UInt32Condition(Guid field, uint value, uint match = MatchEqual) => new()
    {
        FieldKey = field, MatchType = match,
        ConditionValue = new FwpValue { Type = FwpUint32, Value = new FwpValueUnion { UInt32 = value } }
    };
    private static FwpmFilterCondition0 UInt64Condition(Guid field, ulong value)
    {
        var ptr = Marshal.AllocHGlobal(sizeof(ulong));
        Marshal.WriteInt64(ptr, unchecked((long)value));
        return new FwpmFilterCondition0
        {
            FieldKey = field, MatchType = MatchEqual,
            ConditionValue = new FwpValue { Type = FwpUint64, Value = new FwpValueUnion { Pointer = ptr } }
        };
    }
    private static FwpmFilterCondition0 V4Condition(Guid field, IPAddress address, int prefix = 32)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length != 4) throw new ArgumentException("IPv4 address required.", nameof(address));
        var maskBytes = new byte[4];
        for (var bit = 0; bit < prefix; bit++) maskBytes[bit / 8] |= (byte)(0x80 >> (bit % 8));
        var mask = BitConverter.ToUInt32(maskBytes, 0);
        var data = new FwpV4AddrAndMask { Address = BitConverter.ToUInt32(bytes, 0), Mask = mask };
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV4AddrAndMask>());
        Marshal.StructureToPtr(data, ptr, false);
        return new FwpmFilterCondition0 { FieldKey = field, MatchType = MatchEqual, ConditionValue = new FwpValue { Type = FwpV4AddrMask, Value = new FwpValueUnion { Pointer = ptr } } };
    }
    private static FwpmFilterCondition0 V6Condition(Guid field, IPAddress address, int prefix = 128)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length != 16) throw new ArgumentException("IPv6 address required.", nameof(address));
        var data = new FwpV6AddrAndMask { Address = bytes, PrefixLength = checked((byte)prefix) };
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV6AddrAndMask>());
        Marshal.StructureToPtr(data, ptr, false);
        return new FwpmFilterCondition0 { FieldKey = field, MatchType = MatchEqual, ConditionValue = new FwpValue { Type = FwpV6AddrMask, Value = new FwpValueUnion { Pointer = ptr } } };
    }

    private void InTransaction(Action action)
    {
        Check(FwpmTransactionBegin0(_engine, 0), "FwpmTransactionBegin0");
        try { action(); Check(FwpmTransactionCommit0(_engine), "FwpmTransactionCommit0"); }
        catch { _ = FwpmTransactionAbort0(_engine); throw; }
    }

    private void CloseSession()
    {
        var handle = _engine;
        _engine = IntPtr.Zero;
        _endpointFilterIds.Clear();
        _temporaryEndpointIds.Clear();
        _temporaryLeases.Clear();
        _lanFilterIds.Clear();
        _tunInterfaceFilterIds.Clear();
        _allowedTunInterfaceLuid = null;
        _lanTrafficAllowed = null;
        if (handle != IntPtr.Zero) _ = FwpmEngineClose0(handle);
    }

    private static uint ConvertInterfaceNameToLuid(string interfaceName, out ulong luid) => ConvertInterfaceNameToLuidNative(interfaceName, out luid);

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static void Check(uint code, string operation)
    {
        if (code != 0) throw new InvalidOperationException($"{operation} завершился ошибкой Windows 0x{code:X8}: {new System.ComponentModel.Win32Exception((int)code).Message}");
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(WfpKillSwitchService));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _sync.Wait(); CloseSession(); }
        finally { _sync.Release(); }
    }

    private sealed class TemporaryEndpoint(List<ulong> filterIds, int references)
    {
        public List<ulong> FilterIds { get; } = filterIds;
        public int References { get; set; } = references;
    }

    private sealed class EndpointLease(WfpKillSwitchService owner, Guid leaseId) : IAsyncDisposable
    {
        private WfpKillSwitchService? _owner = owner;
        public async ValueTask DisposeAsync()
        {
            var current = Interlocked.Exchange(ref _owner, null);
            if (current is not null) await current.ReleaseTemporaryLeaseAsync(leaseId).ConfigureAwait(false);
        }
    }

    private sealed record Endpoint(IPAddress Address, ushort Port, byte Protocol)
    {
        public string Key => $"{Address}/{Port}/{Protocol}";
    }

    private sealed class NativeArena : IDisposable
    {
        private readonly List<IntPtr> _items = [];
        public IntPtr Alloc(int bytes)
        {
            var ptr = Marshal.AllocHGlobal(bytes);
            _items.Add(ptr);
            return ptr;
        }
        public void Dispose() { foreach (var ptr in _items) Marshal.FreeHGlobal(ptr); _items.Clear(); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct FwpmDisplayData
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? Description;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmSession0
    {
        public Guid SessionKey; public FwpmDisplayData DisplayData; public uint Flags; public uint TxnWaitTimeout;
        public uint ProcessId; public IntPtr Sid; public IntPtr Username; public int KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpByteBlob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmSubLayer0
    {
        public Guid Key; public FwpmDisplayData DisplayData; public uint Flags; public IntPtr ProviderKey; public FwpByteBlob ProviderData; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpValue { public uint Type; public FwpValueUnion Value; }
    [StructLayout(LayoutKind.Explicit, Size = 8)] private struct FwpValueUnion
    {
        [FieldOffset(0)] public byte UInt8; [FieldOffset(0)] public ushort UInt16; [FieldOffset(0)] public uint UInt32;
        [FieldOffset(0)] public IntPtr Pointer; [FieldOffset(0)] public ulong UInt64;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmFilterCondition0 { public Guid FieldKey; public uint MatchType; public FwpValue ConditionValue; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmAction0 { public uint Type; public Guid CalloutKey; }
    [StructLayout(LayoutKind.Explicit, Size = 16)] private struct FwpmFilterContext
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpmFilter0
    {
        public Guid FilterKey; public FwpmDisplayData DisplayData; public uint Flags; public IntPtr ProviderKey; public FwpByteBlob ProviderData;
        public Guid LayerKey; public Guid SubLayerKey; public FwpValue Weight; public uint NumFilterConditions; public IntPtr FilterCondition;
        public FwpmAction0 Action; public FwpmFilterContext Context; public IntPtr Reserved; public ulong FilterId; public FwpValue EffectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)] private struct FwpV4AddrAndMask { public uint Address; public uint Mask; }
    [StructLayout(LayoutKind.Sequential)] private struct FwpV6AddrAndMask { [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] Address; public byte PrefixLength; }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, ref FwpmSession0 session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 subLayer, IntPtr securityDescriptor);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr securityDescriptor, out ulong id);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
    [DllImport("iphlpapi.dll", EntryPoint = "ConvertInterfaceNameToLuidW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ConvertInterfaceNameToLuidNative(string interfaceName, out ulong interfaceLuid);
}
