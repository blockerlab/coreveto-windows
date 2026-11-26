using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class AuditFixRegressionTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 26, 20, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task IpcFraming_BufferedReader_PreservesBackToBackFramesOnSeekableStream()
    {
        using var ms = new MemoryStream();
        var req1 = new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus);
        var req2 = new IpcRequest(Guid.NewGuid(), IpcCommandType.SetDnsEnabled, "true");

        await IpcFraming.WriteFrameAsync(ms, req1, CancellationToken.None);
        await IpcFraming.WriteFrameAsync(ms, req2, CancellationToken.None);

        ms.Position = 0;
        var decoded1 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var decoded2 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var decoded3 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);

        Assert.NotNull(decoded1);
        Assert.NotNull(decoded2);
        Assert.Null(decoded3);
        Assert.Equal(req1.RequestId, decoded1.RequestId);
        Assert.Equal(IpcCommandType.GetStatus, decoded1.Command);
        Assert.Equal(req2.RequestId, decoded2.RequestId);
        Assert.Equal(IpcCommandType.SetDnsEnabled, decoded2.Command);
        Assert.Equal("true", decoded2.PayloadJson);
    }

    [Fact]
    public void PolicyEngine_SetBrowserHardening_TightensImmediatelyAndQueuesLoosening()
    {
        var engine = new PolicyEngine();
        var tighten = engine.SetBrowserHardening(new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = true,
            YouTubeMode = YouTubeRestrictionMode.Strict
        }, T0);

        Assert.True(tighten.AppliedImmediately);
        Assert.True(engine.Configuration.BrowserHardening.ManagedBrowsersEnabled);
        Assert.True(engine.Configuration.BrowserHardening.DisableIncognito);
        Assert.Equal(YouTubeRestrictionMode.Strict, engine.Configuration.BrowserHardening.YouTubeMode);

        var loosen = engine.SetBrowserHardening(new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = false,
            YouTubeMode = YouTubeRestrictionMode.Unrestricted
        }, T0.AddMinutes(1));

        Assert.False(loosen.AppliedImmediately);
        var pending = Assert.Single(engine.PendingChanges);
        Assert.True(engine.Configuration.BrowserHardening.DisableIncognito);

        var confirm = engine.ConfirmPendingChange(pending.Id, pending.ReadyAt.AddSeconds(1));
        Assert.True(confirm.Succeeded);
        Assert.False(engine.Configuration.BrowserHardening.DisableIncognito);
    }

    [Fact]
    public void PolicyEngine_SetWebFilter_And_SetAppBlocker_And_SetShieldsCore_RoundTrip()
    {
        var engine = new PolicyEngine();

        var wfRes = engine.SetWebFilter(new WebFilterPolicy
        {
            SafeSearchEnforced = true,
            HostsProtectionEnabled = true,
            BlockedDomains = new HashSet<string>(["example.com"], StringComparer.OrdinalIgnoreCase),
            BlockedKeywords = new HashSet<string>(["spoiler"], StringComparer.OrdinalIgnoreCase)
        }, T0);
        Assert.True(wfRes.AppliedImmediately);
        Assert.Contains("example.com", engine.Configuration.WebFilter.BlockedDomains);

        var appRes = engine.SetAppBlocker(new AppBlockerUpdateDto(
            NewAppGuard: NewAppGuardMode.LockCompletely,
            AlwaysBlockedAppIdentifiers: ["discord"],
            BlockedAppIdentifiers: ["steam"],
            ApprovedAppIdentifiers: ["code"],
            FocusModeEnabled: true), T0);
        Assert.True(appRes.AppliedImmediately);
        Assert.Equal(NewAppGuardMode.LockCompletely, engine.Configuration.AppBlocker.NewAppGuard);
        Assert.Contains("discord", engine.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);

        var shieldRes = engine.SetShieldsCore(new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: true,
            SafeModeRegistrationEnabled: true,
            SystemTimeAndAuthProtectionEnabled: true,
            BlockShellsAndAdminToolsWhenLocked: true,
            LockEnforcementFilesImmutable: true,
            BlockVpnAndProxyAppsWhenLocked: true,
            ProtectSensitiveSettingsPanesWhenLocked: true,
            BlockedSettingsItems: ["date & time", "proxy"]), T0);
        Assert.True(shieldRes.AppliedImmediately);
        Assert.True(engine.Configuration.Shields.ServiceDaclHardeningEnabled);
        Assert.True(engine.Configuration.Shields.ProtectSensitiveSettingsPanesWhenLocked);
    }

    [Fact]
    public void PolicyEngine_SetDnsOptions_And_ProviderBeforeEnable_AppliesImmediately()
    {
        var engine = new PolicyEngine();

        var provRes = engine.SetDnsProvider(DnsProvider.CloudflareFamily, T0);
        Assert.True(provRes.AppliedImmediately);

        var optRes = engine.SetDnsOptions(
            disableSmhnr: true,
            captivePortalBypassAllowed: false,
            autoBindInterfaceDns: true,
            enforceSafeSearchAtDns: true,
            remoteListsEnabled: true,
            now: T0);
        Assert.True(optRes.AppliedImmediately);
        Assert.True(engine.Configuration.RemoteLists.Enabled);

        var enRes = engine.SetDnsEnabled(true, T0);
        Assert.True(enRes.AppliedImmediately);
        Assert.Equal(DnsProviderKind.CloudflareFamily, engine.Configuration.Dns.Provider.Kind);
    }

    [Fact]
    public void AppLockerPolicyBuilder_HonorsBlockShellsDirectlyWithoutHiddenShieldFlag()
    {
        var config = new PolicyConfiguration
        {
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = false,
                AppLocker = new AppLockerOptions
                {
                    Mode = AppLockerEnforcementMode.Enforce,
                    BlockShellsAndAdminTools = true
                }
            }
        };

        var xml = AppLockerPolicyBuilder.BuildXml(config);
        Assert.Contains("powershell.exe", xml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("cmd.exe", xml, StringComparison.OrdinalIgnoreCase);
    }
}
