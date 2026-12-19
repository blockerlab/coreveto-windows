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
    // Per Windows SDK fwpmtypes.h:
    // 0x01 = BEST_TERMINATING_MATCH, 0x02 = SORTED, 0x04 = BOOTTIME_ONLY, 0x08 = INCLUDE_BOOTTIME, 0x10 = INCLUDE_DISABLED
    private const uint FwpFilterEnumFlagBoottimeOnly = 0x00000004;
    private const uint FwpFilterEnumFlagIncludeBoottime = 0x00000008;
    private const uint FwpFilterEnumFlagIncludeDisabled = 0x00000010;
    private const byte IpProtoTcp = 6;
    private const byte IpProtoUdp = 17;

    // Weight tiers inside our 0xFFFF sublayer (WFP FWP_UINT8 range 0..15, higher wins):
    // 15 = Loopback (127.0.0.0/8, ::1) & DHCP (67/68/547) permits
    // 14 = Explicit per-app outbound/inbound blocks (beats LAN & self-app permits; loopback 15 still preserved)
    // 13 = CoreGuard.Service.exe ALE_APP_ID & active upstream DoH TCP 443 permits
    // 12 = External DNS / DoT / DoQ port blocks (53/853/784/8853) — beats LAN permit so router/LAN DNS cannot bypass!
    // 11 = Specific bypass blocks (UDP 443 QUIC, mDNS 5353, LLMNR 5355, VPN ports, HaGeZi DoH bypass IPs/CIDRs)
    // 10 = Private RFC1918 & IPv6 link-local/ULA LAN permits (preserves SSH/local LAN without permitting LAN DNS)
    //  9 = Internet Blackout / Allowlist-Only catch-all outbound non-LAN block (all IP protocols)
    private const byte WeightLoopbackAndDhcp = 15;
    private const byte WeightPerAppBlock = 14;
    private const byte WeightSelfAppPermit = 13;
    private const byte WeightDnsPortBlock = 12;
    private const byte WeightSpecificBlock = 11;
    private const byte WeightLanPermit = 10;
    private const byte WeightCatchAllBlock = 9;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _lastPlanFingerprint;

    public bool IsActive { get; private set; }

    public void InvalidateCache() => _lastPlanFingerprint = null;

    public async Task ReconcileAsync(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> dohBypassIps,
        bool captivePortalGraceActive,
        bool scheduleBlackoutActive,
        CancellationToken cancellationToken,
        IReadOnlyCollection<IPAddress>? allowlistResolvedIps = null,
        bool youTubeUnrestrictedSplitDns = false)
    {
        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            dohBypassIps,
            captivePortalGraceActive,
            scheduleBlackoutActive,
            allowlistResolvedIps,
            youTubeUnrestrictedSplitDns);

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
            ApplyClearInternal(removeSubLayerAndProvider: true);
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

    private unsafe void ApplyClearInternal(bool removeSubLayerAndProvider = false)
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openStatus = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openStatus != ErrorSuccess)
        {
            throw new InvalidOperationException($"FwpmEngineOpen0 failed during clear with 0x{openStatus:X8}.");
        }

        try
        {
            var txBegin = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txBegin != ErrorSuccess)
            {
                throw new InvalidOperationException($"FwpmTransactionBegin0 failed during clear with 0x{txBegin:X8}.");
            }

            try
            {
                DeleteCoreGuardFiltersAllLayers(engine);

                if (removeSubLayerAndProvider)
                {
                    var subKey = CoreGuardSubLayerKey;
                    var provKey = CoreGuardProviderKey;
                    PInvoke.FwpmSubLayerDeleteByKey0(engine, &subKey);
                    PInvoke.FwpmProviderDeleteByKey0(engine, &provKey);
                }

                var commitRes = PInvoke.FwpmTransactionCommit0(engine);
                if (commitRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0 failed during clear with 0x{commitRes:X8}.");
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
        var blockedAppBlobs = new List<nint>();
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
                DeleteCoreGuardFiltersAllLayers(engine);

                // 1. Always permit loopback (127.0.0.1 / ::1) & DHCP at weight 15, and RFC1918/link-local/ULA LAN at weight 10
                // (below WeightDnsPortBlock 12 so router DNS on port 53/853 cannot bypass CoreGuard DNS).
                AddLoopbackPermitV4(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Permit Loopback V4");
                AddLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Permit Loopback V6");
                AddSubnetPermitV4(engine, "CoreGuard Permit LAN 10/8", 0x0A000000, 0xFF000000, WeightLanPermit);
                AddSubnetPermitV4(engine, "CoreGuard Permit LAN 172.16/12", 0xAC100000, 0xFFF00000, WeightLanPermit);
                AddSubnetPermitV4(engine, "CoreGuard Permit LAN 192.168/16", 0xC0A80000, 0xFFFF0000, WeightLanPermit);
                AddSubnetPermitV4(engine, "CoreGuard Permit LinkLocal 169.254/16", 0xA9FE0000, 0xFFFF0000, WeightLanPermit);
                AddLinkLocalPermitV6(engine, WeightLanPermit);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Permit DHCPv4 67",
                    IpProtoUdp, 67, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Permit DHCPv4 68",
                    IpProtoUdp, 68, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
                AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Permit DHCPv6 547",
                    IpProtoUdp, 547, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);

                // 2. Permit CoreGuard.Service.exe itself (ALE_APP_ID) AND explicit active upstream DoH IPs (TCP 443,
                // strictly scoped to CoreGuard.Service.exe — never install a wildcard global permit if selfAppIdBlob is null).
                if (selfAppIdBlob is not null)
                {
                    AddAppIdPermit(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Service Permit V4", selfAppIdBlob);
                    AddAppIdPermit(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Service Permit V6", selfAppIdBlob);

                    foreach (var upIp in plan.PermittedUpstreamDnsIps)
                    {
                        if (upIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            AddRemoteIpv4PortRule(engine, upIp, 443, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightSelfAppPermit, $"CoreGuard Permit Upstream DoH V4 {upIp}", IpProtoTcp, selfAppIdBlob);
                        }
                        else if (upIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                        {
                            AddRemoteIpv6PortRule(engine, upIp, 443, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightSelfAppPermit, $"CoreGuard Permit Upstream DoH V6 {upIp}", IpProtoTcp, selfAppIdBlob);
                        }
                    }

                    // Prevent shared-host DoH path bypasses: only CoreGuard.Service.exe (Weight 14 ALE_APP_ID)
                    // may reach the active upstream DoH IP on TCP/UDP 443; every other process hits Weight 12 BLOCK.
                    if (plan.ScopeUpstreamDohToServiceOnly)
                    {
                        foreach (var upIp in plan.PermittedUpstreamDnsIps)
                        {
                            if (upIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            {
                                AddRemoteIpv4Block(engine, upIp, 443);
                            }
                            else if (upIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                            {
                                AddRemoteIpv6Block(engine, upIp, 443);
                            }
                        }
                    }
                }
                else
                {
                    logger.LogError("Cannot resolve ALE_APP_ID for CoreGuard.Service.exe; failing closed without wildcard upstream DoH permit.");
                }

                // 3. Block external & router DNS (UDP/TCP 53, TCP/UDP 853, UDP 784 DoQ) + mDNS/LLMNR bypasses (5353/5355)
                // on IPv4 + IPv6 (paired PERSISTENT + BOOTTIME).
                if (plan.BlockExternalDnsPorts)
                {
                    foreach (var bootTime in new[] { false, true })
                    {
                        var tag = bootTime ? "Boot" : "Runtime";
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DNS UDP 53 V4 ({tag})", IpProtoUdp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DNS TCP 53 V4 ({tag})", IpProtoTcp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoT TCP 853 V4 ({tag})", IpProtoTcp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoQ UDP 853 V4 ({tag})", IpProtoUdp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoQ UDP 784 V4 ({tag})", IpProtoUdp, 784, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block DoQ UDP 8853 V4 ({tag})", IpProtoUdp, 8853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block mDNS UDP 5353 V4 ({tag})", IpProtoUdp, 5353, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block LLMNR UDP 5355 V4 ({tag})", IpProtoUdp, 5355, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);

                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DNS UDP 53 V6 ({tag})", IpProtoUdp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DNS TCP 53 V6 ({tag})", IpProtoTcp, 53, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoT TCP 853 V6 ({tag})", IpProtoTcp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoQ UDP 853 V6 ({tag})", IpProtoUdp, 853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoQ UDP 784 V6 ({tag})", IpProtoUdp, 784, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block DoQ UDP 8853 V6 ({tag})", IpProtoUdp, 8853, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightDnsPortBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block mDNS UDP 5353 V6 ({tag})", IpProtoUdp, 5353, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block LLMNR UDP 5355 V6 ({tag})", IpProtoUdp, 5355, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                    }
                }

                // 4. Block QUIC (UDP 443, Runtime + Boot) and unfiltered DoH bypass IPs/CIDRs in StrictAntiBypass mode.
                if (plan.BlockQuicUdp443)
                {
                    foreach (var bootTime in new[] { false, true })
                    {
                        var tag = bootTime ? "Boot" : "Runtime";
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block QUIC UDP 443 V4 ({tag})", IpProtoUdp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block QUIC UDP 443 V6 ({tag})", IpProtoUdp, 443, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                    }

                    foreach (var ip4 in plan.BlockedDohIpv4)
                    {
                        AddRemoteIpv4Block(engine, ip4, 443);
                    }

                    foreach (var cidr4 in plan.BlockedDohCidrsV4 ?? [])
                    {
                        if (WfpFilterPlanBuilder.TryParseIpOrCidr(cidr4, out var net4, out var prefix4, out _))
                        {
                            AddRemoteIpv4Block(engine, net4, 443, prefix4, cidr4);
                        }
                    }

                    foreach (var ip6 in plan.BlockedDohIpv6)
                    {
                        AddRemoteIpv6Block(engine, ip6, 443);
                    }

                    foreach (var cidr6 in plan.BlockedDohCidrsV6 ?? [])
                    {
                        if (WfpFilterPlanBuilder.TryParseIpOrCidr(cidr6, out var net6, out var prefix6, out _))
                        {
                            AddRemoteIpv6Block(engine, net6, 443, prefix6, cidr6);
                        }
                    }
                }

                // 4b. Optional VPN tunnel port & protocol blocks (OpenVPN UDP/TCP 1194, WireGuard 51820, IKEv2/IPSec 500/4500, L2TP 1701, PPTP 1723, GRE/ESP/AH 47/50/51).
                if (plan.BlockVpnTunnelPorts)
                {
                    foreach (var bootTime in new[] { false, true })
                    {
                        var tag = bootTime ? "Boot" : "Runtime";
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block OpenVPN UDP 1194 V4 ({tag})", IpProtoUdp, 1194, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block OpenVPN TCP 1194 V4 ({tag})", IpProtoTcp, 1194, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block WireGuard UDP 51820 V4 ({tag})", IpProtoUdp, 51820, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block IKEv2 UDP 500 V4 ({tag})", IpProtoUdp, 500, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block NAT-T UDP 4500 V4 ({tag})", IpProtoUdp, 4500, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block L2TP UDP 1701 V4 ({tag})", IpProtoUdp, 1701, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block PPTP TCP 1723 V4 ({tag})", IpProtoTcp, 1723, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block GRE Proto 47 V4 ({tag})", 47, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block ESP Proto 50 V4 ({tag})", 50, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block AH Proto 51 V4 ({tag})", 51, WeightSpecificBlock, bootTime);

                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block OpenVPN UDP 1194 V6 ({tag})", IpProtoUdp, 1194, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block OpenVPN TCP 1194 V6 ({tag})", IpProtoTcp, 1194, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block WireGuard UDP 51820 V6 ({tag})", IpProtoUdp, 51820, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block IKEv2 UDP 500 V6 ({tag})", IpProtoUdp, 500, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block NAT-T UDP 4500 V6 ({tag})", IpProtoUdp, 4500, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block L2TP UDP 1701 V6 ({tag})", IpProtoUdp, 1701, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddPortFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block PPTP TCP 1723 V6 ({tag})", IpProtoTcp, 1723, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block GRE Proto 47 V6 ({tag})", 47, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block ESP Proto 50 V6 ({tag})", 50, WeightSpecificBlock, bootTime);
                        AddProtocolBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block AH Proto 51 V6 ({tag})", 51, WeightSpecificBlock, bootTime);
                    }
                }

                // 5. Per-app WFP outbound & inbound blocks at WeightPerAppBlock (14, below Loopback 15 so local IPC works, above LAN/SelfApp).
                if (plan.BlockedAppExecutablePaths is { Count: > 0 })
                {
                    AddLoopbackPermitV4(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "CoreGuard Permit Loopback Inbound V4");
                    AddLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "CoreGuard Permit Loopback Inbound V6");

                    foreach (var blockedExe in plan.BlockedAppExecutablePaths)
                    {
                        if (!File.Exists(blockedExe))
                        {
                            continue;
                        }

                        try
                        {
                            FWP_BYTE_BLOB* appBlob = null;
                            if (PInvoke.FwpmGetAppIdFromFileName0(blockedExe, out appBlob) == ErrorSuccess && appBlob is not null)
                            {
                                blockedAppBlobs.Add((nint)appBlob);
                                var shortName = Path.GetFileName(blockedExe);
                                AddAppIdBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Block App V4 {shortName}", appBlob);
                                AddAppIdBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Block App V6 {shortName}", appBlob);
                                AddAppIdBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, $"CoreGuard Block App Inbound V4 {shortName}", appBlob);
                                AddAppIdBlock(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, $"CoreGuard Block App Inbound V6 {shortName}", appBlob);
                            }
                        }
                        catch (Exception appEx)
                        {
                            logger.LogWarning(appEx, "Skipping invalid per-app WFP block entry '{Path}' without aborting transaction.", blockedExe);
                        }
                    }
                }

                // 6. Allowlist-Only Mode permits dynamically resolved Allowlist IPs at WeightLanPermit (11)
                // (below SpecificBlock DoH/QUIC blocks at 12, above CatchAllBlock at 10).
                if (plan.AllowlistOnlyWeb)
                {
                    if (plan.AllowlistPermittedIpv4 is { Count: > 0 })
                    {
                        foreach (var allowV4 in plan.AllowlistPermittedIpv4)
                        {
                            AddRemoteIpv4AnyPortPermit(engine, allowV4, WeightLanPermit, $"CoreGuard Permit Allowlist V4 {allowV4}");
                        }
                    }

                    if (plan.AllowlistPermittedIpv6 is { Count: > 0 })
                    {
                        foreach (var allowV6 in plan.AllowlistPermittedIpv6)
                        {
                            AddRemoteIpv6AnyPortPermit(engine, allowV6, WeightLanPermit, $"CoreGuard Permit Allowlist V6 {allowV6}");
                        }
                    }
                }

                // 7. Internet Blackout or Allowlist-Only catch-all: block all remaining outbound traffic (all IP protocols) at weight 10.
                if (plan.BlockAllOutboundWeb || plan.AllowlistOnlyWeb)
                {
                    AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard CatchAll Block V4", null, 0, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
                    AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard CatchAll Block V6", null, 0, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightCatchAllBlock, bootTime: false);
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
            foreach (var rawBlob in blockedAppBlobs)
            {
                var ptr = (void*)rawBlob;
                PInvoke.FwpmFreeMemory0(&ptr);
            }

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

    private unsafe void DeleteCoreGuardFiltersAllLayers(FWPM_ENGINE_HANDLE engine)
    {
        DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        DeleteCoreGuardFiltersInLayer(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
    }

    private unsafe void DeleteCoreGuardFiltersInLayer(FWPM_ENGINE_HANDLE engine, Guid layerKey)
    {
        // First pass: enumerate both PERSISTENT/dynamic and BOOTTIME filters in this layer.
        var deleted = TryDeleteCoreGuardFiltersWithFlags(
            engine,
            layerKey,
            FwpFilterEnumFlagIncludeBoottime | FwpFilterEnumFlagIncludeDisabled);

        if (deleted < 0)
        {
            // Fallback: enumerate runtime/persistent and boot-time filters separately.
            var d1 = TryDeleteCoreGuardFiltersWithFlags(engine, layerKey, 0);
            var d2 = TryDeleteCoreGuardFiltersWithFlags(engine, layerKey, FwpFilterEnumFlagBoottimeOnly);
            if (d1 < 0 || d2 < 0)
            {
                throw new InvalidOperationException($"Failed to enumerate CoreGuard WFP filters on layer {layerKey}.");
            }

            deleted = d1 + d2;
        }

        if (deleted > 0)
        {
            logger.LogDebug("Removed {Count} prior CoreGuard WFP filters in layer {Layer}.", deleted, layerKey);
        }
    }

    private unsafe int TryDeleteCoreGuardFiltersWithFlags(FWPM_ENGINE_HANDLE engine, Guid layerKey, uint enumFlags)
    {
        var provKey = CoreGuardProviderKey;
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provKey,
            layerKey = layerKey,
            enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING,
            flags = enumFlags,
            numFilterConditions = 0,
            actionMask = 0xFFFFFFFF
        };

        FWPM_FILTER_ENUM_HANDLE enumHandle = default;
        var createRes = PInvoke.FwpmFilterCreateEnumHandle0(engine, &template, &enumHandle);
        if (createRes != ErrorSuccess)
        {
            logger.LogWarning(
                "FwpmFilterCreateEnumHandle0(flags=0x{Flags:X}) failed with 0x{Code:X8} on layer {Layer}.",
                enumFlags, createRes, layerKey);
            return -1;
        }

        var deleted = 0;
        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint returned = 0;
                var enumRes = PInvoke.FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned);
                if (enumRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmFilterEnum0 failed with 0x{enumRes:X8} on layer {layerKey}.");
                }

                if (returned == 0 || entries is null)
                {
                    break;
                }

                try
                {
                    for (uint i = 0; i < returned; i++)
                    {
                        var f = entries[i];
                        if (f->providerKey is not null &&
                            *f->providerKey == CoreGuardProviderKey &&
                            f->subLayerKey == CoreGuardSubLayerKey)
                        {
                            var delRes = PInvoke.FwpmFilterDeleteById0(engine, f->filterId);
                            if (delRes == ErrorSuccess)
                            {
                                deleted++;
                            }
                            else
                            {
                                throw new InvalidOperationException($"FwpmFilterDeleteById0({f->filterId}) failed with 0x{delRes:X8}.");
                            }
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

        return deleted;
    }

    private static unsafe void AddLoopbackPermitV4(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name)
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

        AddFilterWithConditions(engine, layerKey, name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
    }

    private static unsafe void AddLoopbackPermitV6(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name)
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

        AddFilterWithConditions(engine, layerKey, name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackAndDhcp, bootTime: false);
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

    private static unsafe void AddAppIdBlock(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name, FWP_BYTE_BLOB* appIdBlob)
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

        AddFilterWithConditions(engine, layerKey, name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightPerAppBlock, bootTime: false);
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

    private static unsafe void AddSubnetPermitV4(FWPM_ENGINE_HANDLE engine, string name, uint hostAddr, uint mask, byte weight)
    {
        var addrAndMask = new FWP_V4_ADDR_AND_MASK { addr = hostAddr, mask = mask };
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

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, name, &cond, 1,
            FWP_ACTION_TYPE.FWP_ACTION_PERMIT, weight, bootTime: false);
    }

    private static void AddLinkLocalPermitV6(FWPM_ENGINE_HANDLE engine, byte weight)
    {
        // Permit fe80::/10 (link-local), fc00::/7 (IPv6 ULA), and ff02::/16 (NDP link-local multicast; mDNS UDP 5353 still blocked at Weight 11)
        AddIpv6PrefixPermit(engine, "CoreGuard Permit LinkLocal fe80::/10", 0xFE, 0x80, 10, weight);
        AddIpv6PrefixPermit(engine, "CoreGuard Permit ULA fc00::/7", 0xFC, 0x00, 7, weight);
        AddIpv6PrefixPermit(engine, "CoreGuard Permit NDP Multicast ff02::/16", 0xFF, 0x02, 16, weight);
    }

    private static unsafe void AddIpv6PrefixPermit(FWPM_ENGINE_HANDLE engine, string name, byte b0, byte b1, byte prefixLength, byte weight)
    {
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = prefixLength };
        addrAndMask.addr[0] = b0;
        addrAndMask.addr[1] = b1;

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

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, name, &cond, 1,
            FWP_ACTION_TYPE.FWP_ACTION_PERMIT, weight, bootTime: false);
    }

    private static unsafe void AddProtocolBlock(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name, byte ipProtocol, byte weight, bool bootTime = false)
    {
        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT8,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint8 = ipProtocol }
            }
        };

        AddFilterWithConditions(engine, layerKey, name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, weight, bootTime);
    }

    private static unsafe void AddRemoteIpv4Block(FWPM_ENGINE_HANDLE engine, IPAddress ip, ushort remotePort, byte prefixLength = 32, string? label = null) =>
        AddRemoteIpv4PortRule(engine, ip, remotePort, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, $"CoreGuard Block DoH V4 {label ?? ip.ToString()}", prefixLength: prefixLength);

    private static unsafe void AddRemoteIpv4PortRule(
        FWPM_ENGINE_HANDLE engine,
        IPAddress ip,
        ushort remotePort,
        FWP_ACTION_TYPE action,
        byte weight,
        string name,
        byte? ipProtocol = null,
        FWP_BYTE_BLOB* appIdBlob = null,
        byte prefixLength = 32)
    {
        var bytes = ip.GetAddressBytes();
        var hostOrderAddr = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        var hostOrderMask = prefixLength switch
        {
            0 => 0u,
            >= 32 => 0xFFFFFFFFu,
            _ => unchecked(0xFFFFFFFFu << (32 - prefixLength))
        };
        var addrAndMask = new FWP_V4_ADDR_AND_MASK { addr = hostOrderAddr, mask = hostOrderMask };

        var conds = stackalloc FWPM_FILTER_CONDITION0[4];
        uint count = 2;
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
        if (ipProtocol is { } proto)
        {
            conds[count++] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT8,
                    Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint8 = proto }
                }
            };
        }
        if (appIdBlob is not null)
        {
            conds[count++] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
                    Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { byteBlob = appIdBlob }
                }
            };
        }

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            name, conds, count, action, weight, bootTime: false);
    }

    private static unsafe void AddRemoteIpv6Block(FWPM_ENGINE_HANDLE engine, IPAddress ip, ushort remotePort, byte prefixLength = 128, string? label = null) =>
        AddRemoteIpv6PortRule(engine, ip, remotePort, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightSpecificBlock, $"CoreGuard Block DoH V6 {label ?? ip.ToString()}", prefixLength: prefixLength);

    private static unsafe void AddRemoteIpv6PortRule(
        FWPM_ENGINE_HANDLE engine,
        IPAddress ip,
        ushort remotePort,
        FWP_ACTION_TYPE action,
        byte weight,
        string name,
        byte? ipProtocol = null,
        FWP_BYTE_BLOB* appIdBlob = null,
        byte prefixLength = 128)
    {
        var bytes = ip.GetAddressBytes();
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = prefixLength };
        for (var i = 0; i < 16; i++)
        {
            addrAndMask.addr[i] = bytes[i];
        }

        var conds = stackalloc FWPM_FILTER_CONDITION0[4];
        uint count = 2;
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
        if (ipProtocol is { } proto)
        {
            conds[count++] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT8,
                    Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { uint8 = proto }
                }
            };
        }
        if (appIdBlob is not null)
        {
            conds[count++] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
                    Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { byteBlob = appIdBlob }
                }
            };
        }

        AddFilterWithConditions(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            name, conds, count, action, weight, bootTime: false);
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

    private static unsafe void AddRemoteIpv4AnyPortPermit(
        FWPM_ENGINE_HANDLE engine,
        IPAddress ip,
        byte weight,
        string name)
    {
        var bytes = ip.GetAddressBytes();
        var hostOrderAddr = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        var addrAndMask = new FWP_V4_ADDR_AND_MASK { addr = hostOrderAddr, mask = 0xFFFFFFFF };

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
            name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, weight, bootTime: false);
    }

    private static unsafe void AddRemoteIpv6AnyPortPermit(
        FWPM_ENGINE_HANDLE engine,
        IPAddress ip,
        byte weight,
        string name)
    {
        var bytes = ip.GetAddressBytes();
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = 128 };
        for (var i = 0; i < 16; i++)
        {
            addrAndMask.addr[i] = bytes[i];
        }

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
            name, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, weight, bootTime: false);
    }

    private static string BuildFingerprint(WfpFilterPlan plan) =>
        $"{plan.EnforcementActive}|{plan.BlockExternalDnsPorts}|{plan.BlockQuicUdp443}|{plan.BlockVpnTunnelPorts}|" +
        $"{plan.BlockAllOutboundWeb}|{plan.AllowlistOnlyWeb}|{plan.ScopeUpstreamDohToServiceOnly}|" +
        $"{string.Join(',', plan.BlockedDohIpv4.Select(i => i.ToString()).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', (plan.BlockedDohCidrsV4 ?? []).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', plan.BlockedDohIpv6.Select(i => i.ToString()).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', (plan.BlockedDohCidrsV6 ?? []).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', plan.PermittedUpstreamDnsIps.Select(i => i.ToString()).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', (plan.AllowlistPermittedIpv4 ?? []).Select(i => i.ToString()).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', (plan.AllowlistPermittedIpv6 ?? []).Select(i => i.ToString()).OrderBy(s => s, StringComparer.Ordinal))}|" +
        $"{string.Join(',', (plan.BlockedAppExecutablePaths ?? []).OrderBy(s => s, StringComparer.OrdinalIgnoreCase))}";
}
