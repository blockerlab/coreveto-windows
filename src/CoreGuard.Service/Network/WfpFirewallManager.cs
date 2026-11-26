using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace CoreGuard.Service.Network;

/// <summary>
/// Clean-room Apache 2.0 user-mode Windows Filtering Platform (WFP) firewall engine using CsWin32.
/// Registers a dedicated CoreGuard Provider + max-weight Sublayer (0xFFFF) and reconciles
/// IPv4 + IPv6 PERSISTENT and BOOTTIME filters atomically inside a single WFP transaction.
/// </summary>
public sealed class WfpFirewallManager(ILogger<WfpFirewallManager> logger) : IWfpFirewallManager
{
    private static readonly Guid CoreGuardProviderKey = new("A7B4F8D2-3E91-4C65-9B22-1F4E8C0A7D11");
    private static readonly Guid CoreGuardSubLayerKey = new("B8C5E9F3-4F02-5D76-AC33-2A5F9D1B8E22");

    private const uint ErrorSuccess = 0;
    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint RpcCAuthnWinnt = 10;
    private const uint FwpmProviderFlagPersistent = 0x00000001;
    private const uint FwpmSubLayerFlagPersistent = 0x00000001;
    private const uint FwpFilterEnumFlagIncludeBoottime = 0x00000001;
    private const byte IpProtoTcp = 6;
    private const byte IpProtoUdp = 17;

    // Weight tiers inside our 0xFFFF sublayer (higher wins):
    // 15 = Loopback & DHCP permits (always pass)
    // 14 = CoreGuard.Service.exe ALE_APP_ID outbound permit (for upstream DoH)
    // 12 = Specific blocks (port 53/853, UDP 443 QUIC, HaGeZi DoH IPs)
    // 10 = Internet Blackout catch-all outbound HTTP/HTTPS block
    private const byte WeightLoopbackAndDhcp = 15;
    private const byte WeightSelfAppPermit = 14;
    private const byte WeightSpecificBlock = 12;
    private const byte WeightCatchAllBlock = 10;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _lastPlanFingerprint;

    public bool IsActive { get; private set; }

    public void InvalidateCache() => _lastPlanFingerprint = null;

    public async Task ReconcileAsync(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> dohBypassIps,
        bool captivePortalGraceActive,
        bool scheduleBlackoutActive,
        CancellationToken cancellationToken)
    {
        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            dohBypassIps,
            captivePortalGraceActive,
            scheduleBlackoutActive);

        var fingerprint = BuildFingerprint(plan);
        if (string.Equals(fingerprint, _lastPlanFingerprint, StringComparison.Ordinal))
        {
            return;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (string.Equals(fingerprint, _lastPlanFingerprint, StringComparison.Ordinal))
            {
                return;
            }

            if (!plan.EnforcementActive)
            {
                ApplyClearInternal();
                IsActive = false;
                _lastPlanFingerprint = fingerprint;
                return;
            }

            ApplyPlanInternal(plan);
            IsActive = true;
            _lastPlanFingerprint = fingerprint;
            logger.LogInformation(
                "Reconciled WFP filters (DNSLock={Dns}, QUIC={Quic}, DoH_V4={V4}, DoH_V6={V6}, Blackout={Blackout}).",
                plan.BlockExternalDnsPorts, plan.BlockQuicUdp443,
                plan.BlockedDohIpv4.Count, plan.BlockedDohIpv6.Count, plan.BlockAllOutboundWeb);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "WFP API unavailable on non-Windows host.");
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to reconcile Windows Filtering Platform rules.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ClearAllFiltersAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            ApplyClearInternal();
            IsActive = false;
            _lastPlanFingerprint = null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "WFP API unavailable on non-Windows host.");
        }
        finally
        {
            _gate.Release();
        }
    }

    private unsafe void ApplyClearInternal()
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openStatus = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openStatus != ErrorSuccess)
        {
            logger.LogWarning("FwpmEngineOpen0 failed during clear with 0x{Code:X8}.", openStatus);
            return;
        }

        try
        {
            if (PInvoke.FwpmTransactionBegin0(engine, 0) != ErrorSuccess)
            {
                return;
            }

            try
            {
                DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                PInvoke.FwpmTransactionCommit0(engine);
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private unsafe void ApplyPlanInternal(WfpFilterPlan plan)
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openStatus = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openStatus != ErrorSuccess)
        {
            throw new InvalidOperationException($"FwpmEngineOpen0 failed with 0x{openStatus:X8}.");
        }

        FWP_BYTE_BLOB* selfAppIdBlob = null;
        try
        {
            var selfExe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(selfExe) && File.Exists(selfExe))
            {
                var appIdRes = PInvoke.FwpmGetAppIdFromFileName0(selfExe, out selfAppIdBlob);
                if (appIdRes != ErrorSuccess)
                {
                    logger.LogWarning("FwpmGetAppIdFromFileName0 returned 0x{Code:X8} for {Path}.", appIdRes, selfExe);
                    selfAppIdBlob = null;
                }
            }

            var txStatus = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txStatus != ErrorSuccess)
            {
                throw new InvalidOperationException($"FwpmTransactionBegin0 failed with 0x{txStatus:X8}.");
            }

            try
            {
                EnsureProviderAndSubLayer(engine);

                // Cleanly wipe previous CoreGuard filters inside the same atomic transaction before rebuilding.
                DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6);

                // 1. Always permit loopback (127.0.0.1 / ::1) and DHCP (UDP 67/68, 547) at max priority.
                AddLoopbackPermitV4(engine);
                AddLoopbackPermitV6(engine);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Permit DHCPv4 67",
                    IpProtoUdp, 67, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Permit DHCPv4 68",
                    IpProtoUdp, 68, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Permit DHCPv6 547",
                    IpProtoUdp, 547, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);

                // 2. Permit CoreGuard.Service.exe itself (ALE_APP_ID) to reach upstream DoH/DNS & blocklists.
                if (selfAppIdBlob is not null)
                {
                    AddAppIdPermit(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Service Permit V4", selfAppIdBlob);
                    AddAppIdPermit(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Service Permit V6", selfAppIdBlob);
                }

                // 3. Block external DNS (UDP/TCP 53, TCP/UDP 853) on IPv4 + IPv6 (paired PERSISTENT + BOOTTIME).
                if (plan.BlockExternalDnsPorts)
                {
                    foreach (var bootTime in new[] { false, true })
                    {
                        var tag = bootTime ? "Boot" : "Runtime";
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DNS UDP 53 V4 ({tag})", IpProtoUdp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DNS TCP 53 V4 ({tag})", IpProtoTcp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoT TCP 853 V4 ({tag})", IpProtoTcp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoQ UDP 853 V4 ({tag})", IpProtoUdp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);

                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DNS UDP 53 V6 ({tag})", IpProtoUdp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DNS TCP 53 V6 ({tag})", IpProtoTcp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoT TCP 853 V6 ({tag})", IpProtoTcp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoQ UDP 853 V6 ({tag})", IpProtoUdp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                    }
                }

                // 4. Block QUIC (UDP 443) and unfiltered DoH bypass IPs in StrictAntiBypass mode.
                if (plan.BlockQuicUdp443)
                {
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Block QUIC UDP 443 V4", IpProtoUdp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime: false);
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Block QUIC UDP 443 V6", IpProtoUdp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime: false);

                    foreach (var ip4 in plan.BlockedDohIpv4)
                    {
                        AddRemoteIpv4Block(engine, ip4, 443);
                    }

                    foreach (var ip6 in plan.BlockedDohIpv6)
                    {
                        AddRemoteIpv6Block(engine, ip6, 443);
                    }
                }

                // 5. Internet Blackout: block all outbound TCP 80 & 443 (except CoreGuard.Service.exe).
                if (plan.BlockAllOutboundWeb)
                {
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Blackout HTTP V4", IpProtoTcp, 80, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Blackout HTTPS V4", IpProtoTcp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Blackout HTTP V6", IpProtoTcp, 80, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
                    AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Blackout HTTPS V6", IpProtoTcp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
                }

                var commitStatus = PInvoke.FwpmTransactionCommit0(engine);
                if (commitStatus != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0 failed with 0x{commitStatus:X8}.");
                }
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            if (selfAppIdBlob is not null)
            {
                var ptr = (void*)selfAppIdBlob;
                PInvoke.FwpmFreeMemory0(&ptr);
            }

            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private static unsafe void EnsureProviderAndSubLayer(FWPM_ENGINE_HANDLE engine)
    {
        fixed (char* pProvName = "CoreGuard Protection Provider")
        fixed (char* pProvDesc = "CoreGuard for Windows WFP enforcement provider")
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = CoreGuardProviderKey,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(pProvName),
                    description = new PWSTR(pProvDesc)
                },
                flags = FwpmProviderFlagPersistent
            };

            var res = PInvoke.FwpmProviderAdd0(engine, &provider, default);
            if (res != ErrorSuccess && res != FwpEAlreadyExists)
            {
                throw new InvalidOperationException($"FwpmProviderAdd0 failed with 0x{res:X8}.");
            }
        }

        fixed (char* pSubName = "CoreGuard High-Priority Sublayer")
        fixed (char* pSubDesc = "Maximum-weight WFP sublayer for DNS and anti-bypass locks")
        {
            var provKey = CoreGuardProviderKey;
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = CoreGuardSubLayerKey,
                providerKey = &provKey,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(pSubName),
                    description = new PWSTR(pSubDesc)
                },
                flags = FwpmSubLayerFlagPersistent,
                weight = 0xFFFF
            };

            var res = PInvoke.FwpmSubLayerAdd0(engine, &subLayer, default);
            if (res != ErrorSuccess && res != FwpEAlreadyExists)
            {
                throw new InvalidOperationException($"FwpmSubLayerAdd0 failed with 0x{res:X8}.");
            }
        }
    }

    private static unsafe void DeleteCoreGuardFiltersInLayer(FWPM_ENGINE_HANDLE engine, Guid layerKey)
    {
        var provKey = CoreGuardProviderKey;
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provKey,
            layerKey = layerKey,
            enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING,
            flags = FwpFilterEnumFlagIncludeBoottime,
            numFilterConditions = 0,
            actionMask = 0xFFFFFFFF
        };

        FWPM_FILTER_ENUM_HANDLE enumHandle = default;
        if (PInvoke.FwpmFilterCreateEnumHandle0(engine, &template, &enumHandle) != ErrorSuccess)
        {
            return;
        }

        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint returned = 0;
                if (PInvoke.FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned) != ErrorSuccess || returned == 0)
                {
                    break;
                }

                try
                {
                    for (uint i = 0; i < returned; i++)
                    {
                        var f = entries[i];
                        if (f->providerKey is not null && *f->providerKey == CoreGuardProviderKey)
                        {
                            PInvoke.FwpmFilterDeleteById0(engine, f->filterId);
                        }
                    }
                }
                finally
                {
                    var raw = (void*)entries;
                    PInvoke.FwpmFreeMemory0(&raw);
                }
            }
        }
        finally
        {
            PInvoke.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }
    }

    private static unsafe void AddLoopbackPermitV4(FWPM_ENGINE_HANDLE engine)
    {
        var addrAndMask = new FWP_V4_ADDR_AND_MASK
        {
            addr = 0x7F000000, // 127.0.0.0/8 host byte order
            mask = 0xFF000000
        };

        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V4_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v4AddrMask = &addrAndMask }
            }
        };

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "CoreGuard Permit Loopback V4", &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
    }

    private static unsafe void AddLoopbackPermitV6(FWPM_ENGINE_HANDLE engine)
    {
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = 128 };
        addrAndMask.addr[15] = 1; // ::1/128

        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v6AddrMask = &addrAndMask }
            }
        };

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "CoreGuard Permit Loopback V6", &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
    }

    private static unsafe void AddAppIdPermit(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name, FWP_BYTE_BLOB* appIdBlob)
    {
        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { byteBlob = appIdBlob }
            }
        };

        AddFilterWithConditions(engine, layerKey, name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightSelfAppPermit, bootTime: false);
    }

    private static unsafe void AddPortFilter(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        string name,
        byte ipProtocol,
        ushort remotePort,
        FWP_ACTION_TYPE action,
        byte weight,
        bool bootTime)
    {
        var conds = stackalloc FWPM_FILTER_CONDITION0[2];
        conds[0] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT8,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint8 = ipProtocol }
            }
        };
        conds[1] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT16,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint16 = remotePort }
            }
        };

        AddFilterWithConditions(engine, layerKey, name, conds, 2, action, weight, bootTime);
    }

    private static unsafe void AddRemoteIpv4Block(FWPM_ENGINE_HANDLE engine, IPAddress ip, ushort remotePort)
    {
        var bytes = ip.GetAddressBytes();
        var hostOrderAddr = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        var addrAndMask = new FWP_V4_ADDR_AND_MASK { addr = hostOrderAddr, mask = 0xFFFFFFFF };

        var conds = stackalloc FWPM_FILTER_CONDITION0[2];
        conds[0] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V4_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v4AddrMask = &addrAndMask }
            }
        };
        conds[1] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT16,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint16 = remotePort }
            }
        };

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            $"CoreGuard Block DoH V4 {ip}", conds, 2, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime: false);
    }

    private static unsafe void AddRemoteIpv6Block(FWPM_ENGINE_HANDLE engine, IPAddress ip, ushort remotePort)
    {
        var bytes = ip.GetAddressBytes();
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = 128 };
        for (var i = 0; i < 16; i++)
        {
            addrAndMask.addr[i] = bytes[i];
        }

        var conds = stackalloc FWPM_FILTER_CONDITION0[2];
        conds[0] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v6AddrMask = &addrAndMask }
            }
        };
        conds[1] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT16,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint16 = remotePort }
            }
        };

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            $"CoreGuard Block DoH V6 {ip}", conds, 2, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime: false);
    }

    private static unsafe void AddFilterWithConditions(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        string name,
        FWPM_FILTER_CONDITION0* conditions,
        uint conditionCount,
        FWP_ACTION_TYPE actionType,
        byte weight,
        bool bootTime)
    {
        var provKey = CoreGuardProviderKey;
        fixed (char* pName = name)
        {
            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0 { name = new PWSTR(pName) },
                // BOOTTIME and PERSISTENT are mutually exclusive on a single filter per WFP specification.
                flags = bootTime
                    ? FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_BOOTTIME
                    : FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
                providerKey = &provKey,
                layerKey = layerKey,
                subLayerKey = CoreGuardSubLayerKey,
                weight = new FWP_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT8,
                    Anonymous = new FWP_VALUE0._Anonymous_e__Union { uint8 = weight }
                },
                numFilterConditions = conditionCount,
                filterCondition = conditions,
                action = new FWPM_ACTION0 { type = actionType }
            };

            ulong filterId = 0;
            var res = PInvoke.FwpmFilterAdd0(engine, &filter, default, &filterId);
            if (res != ErrorSuccess)
            {
                throw new InvalidOperationException($"FwpmFilterAdd0('{name}') failed with 0x{res:X8}.");
            }
        }
    }

    private static string BuildFingerprint(WfpFilterPlan plan) =>
        $"{plan.EnforcementActive}|{plan.BlockExternalDnsPorts}|{plan.BlockQuicUdp443}|" +
        $"{plan.BlockAllOutboundWeb}|{plan.AllowlistOnlyWeb}|" +
        $"{plan.BlockedDohIpv4.Count}|{plan.BlockedDohIpv6.Count}|" +
        $"{string.Join(',', plan.PermittedUpstreamDnsIps.Select(i => i.ToString()))}";
}
