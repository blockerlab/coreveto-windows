using System.Text.Json;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V141TelegramAndUpdaterTests
{
    [Fact]
    public void SelectViewportRangeIndices_EdgeCases_AndSmallCountsReturnReverseOrder()
    {
        Assert.Empty(BrowserWebContentSampler.SelectViewportRangeIndices(0));
        Assert.Empty(BrowserWebContentSampler.SelectViewportRangeIndices(-5));
        Assert.Empty(BrowserWebContentSampler.SelectViewportRangeIndices(10, 0));
        Assert.Equal([0], BrowserWebContentSampler.SelectViewportRangeIndices(1, 512));
        Assert.Equal([9], BrowserWebContentSampler.SelectViewportRangeIndices(10, 1));

        var small = BrowserWebContentSampler.SelectViewportRangeIndices(5, 512);
        Assert.Equal([4, 3, 2, 1, 0], small);
    }

    [Fact]
    public void SelectViewportRangeIndices_LargeSpa_SamplesTailMiddleAndHeadWithoutDuplicates()
    {
        var indices = BrowserWebContentSampler.SelectViewportRangeIndices(totalRanges: 1000, maxRanges: 512);

        Assert.Equal(512, indices.Count);
        Assert.Equal(512, indices.Distinct().Count());
        Assert.All(indices, i => Assert.InRange(i, 0, 999));

        // Tail (active chat pane / newest messages) appears first in reverse order.
        Assert.Equal(999, indices[0]);
        Assert.Contains(950, indices);

        // Middle (middle-DOM chat pane when drawers/portals sit at end of body) is covered.
        Assert.Contains(indices, i => i >= 200 && i <= 650);

        // Head (sidebar/headers) is also covered.
        Assert.Contains(0, indices);
        Assert.Contains(indices, i => i < 77);
    }

    [Fact]
    public void UpdateDtos_RoundTripProgressFields_AndDecodeLegacyJsonCleanly()
    {
        var now = new DateTimeOffset(2026, 12, 19, 21, 0, 0, TimeSpan.Zero);

        var updateDto = new UpdateStatusDto(
            CurrentVersion: "1.4.0",
            RuntimeIdentifier: "win-x64",
            UpdateAvailable: true,
            LatestVersion: "1.4.1",
            LatestBuildNumber: 52,
            IsBusy: true,
            State: "Downloading",
            StatusMessage: "Downloading 42%...",
            ProgressPercent: 42,
            DownloadedBytes: 21_000_000,
            TotalBytes: 50_000_000);

        var json = JsonSerializer.Serialize(updateDto, PolicyEngineJson.Options);
        var decoded = JsonSerializer.Deserialize<UpdateStatusDto>(json, PolicyEngineJson.Options);
        Assert.NotNull(decoded);
        Assert.True(decoded!.IsBusy);
        Assert.Equal(42, decoded.ProgressPercent);
        Assert.Equal(21_000_000, decoded.DownloadedBytes);
        Assert.Equal(50_000_000, decoded.TotalBytes);

        // Legacy payload without the new optional progress fields decodes cleanly.
        const string legacyUpdateJson = "{\"currentVersion\":\"1.3.1\",\"runtimeIdentifier\":\"win-x64\",\"updateAvailable\":false,\"state\":\"UpToDate\"}";
        var legacyUpdate = JsonSerializer.Deserialize<UpdateStatusDto>(legacyUpdateJson, PolicyEngineJson.Options);
        Assert.NotNull(legacyUpdate);
        Assert.False(legacyUpdate!.IsBusy);
        Assert.Null(legacyUpdate.ProgressPercent);
        Assert.Null(legacyUpdate.DownloadedBytes);
        Assert.Null(legacyUpdate.TotalBytes);

        var snapshot = new ServiceStatusSnapshot(
            Version: "1.4.1",
            ServiceHealthy: true,
            WfpActive: true,
            LocalDnsActive: true,
            AgentConnected: true,
            PendingChangeCount: 0,
            LockedUntil: null,
            TimestampUtc: now,
            UpdateAvailable: true,
            AvailableUpdateVersion: "1.4.2",
            UpdateState: "Downloading",
            UpdateIsBusy: true,
            UpdateProgressPercent: 67,
            UpdateDownloadedBytes: 33_500_000,
            UpdateTotalBytes: 50_000_000);

        var snapJson = JsonSerializer.Serialize(snapshot, PolicyEngineJson.Options);
        var snapDecoded = JsonSerializer.Deserialize<ServiceStatusSnapshot>(snapJson, PolicyEngineJson.Options);
        Assert.NotNull(snapDecoded);
        Assert.True(snapDecoded!.UpdateIsBusy);
        Assert.Equal(67, snapDecoded.UpdateProgressPercent);
        Assert.Equal(33_500_000, snapDecoded.UpdateDownloadedBytes);
        Assert.Equal(50_000_000, snapDecoded.UpdateTotalBytes);

        const string legacySnapJson = "{\"version\":\"1.4.0\",\"serviceHealthy\":true,\"wfpActive\":true,\"localDnsActive\":true,\"agentConnected\":true,\"pendingChangeCount\":0,\"timestampUtc\":\"2026-12-19T21:00:00Z\"}";
        var legacySnap = JsonSerializer.Deserialize<ServiceStatusSnapshot>(legacySnapJson, PolicyEngineJson.Options);
        Assert.NotNull(legacySnap);
        Assert.False(legacySnap!.UpdateIsBusy);
        Assert.Null(legacySnap.UpdateProgressPercent);
    }
}
