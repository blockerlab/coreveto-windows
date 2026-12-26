using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using CoreGuard.Core;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using CoreGuard.Service.Network;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Security;

/// <summary>
/// Performs periodic read-only update checks against GitLab Releases and executes
/// user-approved, Ed25519-verified, SYSTEM-staged upgrades without disabling anti-tamper protections.
/// </summary>
public sealed class VerifiedUpdateManager : IDisposable
{
    private static readonly TimeSpan PeriodicCheckInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan StartupCheckGrace = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MinimumRetryCooldown = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan VerifiedEnvelopeCacheWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan HeaderResponseTimeout = TimeSpan.FromSeconds(45);
    private static readonly TimeSpan ReadInactivityTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxDownloadDuration = TimeSpan.FromMinutes(20);

    private sealed class UpdateRateLimitedException(string message) : Exception(message);

    private readonly ILogger<VerifiedUpdateManager> _logger;
    private readonly HttpClient _httpClient;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly string _currentVersion;
    private readonly string _runtimeId;
    private readonly DateTimeOffset _startedAtUtc = DateTimeOffset.UtcNow;
    private readonly object _cacheLock = new();
    private readonly string _cacheFilePath;

    private ReleaseCheckCacheState _cacheState;
    private DateTimeOffset _lastPeriodicAttemptUtc = DateTimeOffset.MinValue;
    private volatile UpdateStatusDto _currentStatus;

    public VerifiedUpdateManager(
        DohBootstrapResolver dohBootstrapResolver,
        ILogger<VerifiedUpdateManager> logger)
    {
        _logger = logger;
        _currentVersion = typeof(VerifiedUpdateManager).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        _runtimeId = UpdatePackageValidator.GetRuntimeIdentifier(RuntimeInformation.ProcessArchitecture);

        var handler = dohBootstrapResolver.CreateSocketsHttpHandler();
        handler.AllowAutoRedirect = false;
        handler.ConnectTimeout = TimeSpan.FromSeconds(20);
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(2);
        handler.PooledConnectionIdleTimeout = TimeSpan.FromSeconds(45);
        handler.KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always;
        handler.KeepAlivePingDelay = TimeSpan.FromSeconds(15);
        handler.KeepAlivePingTimeout = TimeSpan.FromSeconds(10);
        _httpClient = new HttpClient(handler)
        {
            // Applies through response headers; body streaming uses per-read inactivity timeouts.
            Timeout = HeaderResponseTimeout
        };
        _httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("CoreVeto-Windows", _currentVersion));

        _cacheFilePath = Path.Combine(StagedUpdateApplier.GetUpdatesRootPath(), "update-check-cache.json");
        _cacheState = HttpRateLimitBackoff.TryLoadJson<ReleaseCheckCacheState>(_cacheFilePath) ?? new ReleaseCheckCacheState();

        _currentStatus = new UpdateStatusDto(
            CurrentVersion: _currentVersion,
            RuntimeIdentifier: _runtimeId,
            UpdateAvailable: false,
            State: "Idle",
            StatusMessage: $"Up to date check pending (installed v{_currentVersion}, {_runtimeId}).");
    }

    private ReleaseCheckCacheState SnapshotCacheState()
    {
        lock (_cacheLock)
        {
            return _cacheState;
        }
    }

    private void UpdateAndPersistCacheState(Func<ReleaseCheckCacheState, ReleaseCheckCacheState> updater)
    {
        ReleaseCheckCacheState updated;
        lock (_cacheLock)
        {
            _cacheState = updater(_cacheState);
            updated = _cacheState;
        }

        HttpRateLimitBackoff.TrySaveJsonAtomic(_cacheFilePath, updated);
    }

    private UpdateRateLimitedException RecordRateLimitAndBuildException(HttpResponseMessage resp, string resourceName)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        var hint = HttpRateLimitBackoff.ParseRetryAfter(
            resp.Headers.RetryAfter?.Delta,
            resp.Headers.RetryAfter?.Date,
            nowUtc);

        int nextCount;
        TimeSpan appliedDelay;
        DateTimeOffset untilUtc;
        ReleaseCheckCacheState updated;
        lock (_cacheLock)
        {
            (untilUtc, nextCount, appliedDelay) = HttpRateLimitBackoff.ComputeNextRateLimit(
                _cacheState.ConsecutiveRateLimits,
                hint,
                nowUtc);
            _cacheState = _cacheState with
            {
                RateLimitedUntilUtc = untilUtc,
                ConsecutiveRateLimits = nextCount
            };
            updated = _cacheState;
        }

        HttpRateLimitBackoff.TrySaveJsonAtomic(_cacheFilePath, updated);
        var mins = Math.Max(1, (int)Math.Ceiling(appliedDelay.TotalMinutes));
        _logger.LogWarning(
            "GitLab rate-limited update check for {Resource} (HTTP 429 #{Count}); backing off for ~{Mins} min (until {Until:O}).",
            resourceName,
            nextCount,
            mins,
            untilUtc);
        return new UpdateRateLimitedException(
            $"GitLab temporarily rate-limited update requests from this IP (HTTP 429). Next retry allowed in ~{mins} min.");
    }

    public UpdateStatusDto CurrentStatus => _currentStatus;

    public void CleanupStaleStaging()
    {
        try
        {
            var updatesRoot = StagedUpdateApplier.GetUpdatesRootPath();
            if (!Directory.Exists(updatesRoot))
            {
                return;
            }

            StagedUpdateApplier.EnsureNoReparsePoint(updatesRoot);
            foreach (var dir in Directory.GetDirectories(updatesRoot))
            {
                var name = Path.GetFileName(dir);
                if (name.Equals("stage", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("backup-", StringComparison.OrdinalIgnoreCase))
                {
                    try { Directory.Delete(dir, recursive: true); } catch { }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Skipped stale update staging cleanup.");
        }
    }

    public async Task CheckIfDueAsync(PolicyConfiguration config, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _startedAtUtc < StartupCheckGrace)
        {
            return;
        }

        if (config.Dns.FirewallMode == FirewallMode.InternetBlackout)
        {
            return;
        }

        var cacheSnapshot = SnapshotCacheState();
        if (HttpRateLimitBackoff.IsRateLimited(cacheSnapshot.RateLimitedUntilUtc, now, out _))
        {
            return;
        }

        var current = _currentStatus;
        var interval = current.State == "Error" ? MinimumRetryCooldown : PeriodicCheckInterval;
        if (now - _lastPeriodicAttemptUtc < interval)
        {
            return;
        }

        await CheckForUpdatesAsync(config, cancellationToken);
    }

    public async Task<UpdateStatusDto> CheckForUpdatesAsync(
        PolicyConfiguration config,
        CancellationToken cancellationToken,
        bool bypassCache = false)
    {
        if (config.Dns.FirewallMode == FirewallMode.InternetBlackout)
        {
            return _currentStatus with
            {
                State = "BlockedByPolicy",
                StatusMessage = "Update check paused while Internet Blackout firewall mode is active."
            };
        }

        var nowBeforeWait = DateTimeOffset.UtcNow;
        var preCheckCache = SnapshotCacheState();
        if (HttpRateLimitBackoff.IsRateLimited(preCheckCache.RateLimitedUntilUtc, nowBeforeWait, out var rateRemaining))
        {
            var mins = Math.Max(1, (int)Math.Ceiling(rateRemaining.TotalMinutes));
            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                LastCheckedUtc = nowBeforeWait,
                State = "RateLimited",
                StatusMessage = $"GitLab temporarily rate-limited update checks from this IP (HTTP 429). Next retry allowed in ~{mins} min."
            };
            return _currentStatus;
        }

        if (!await _gate.WaitAsync(0, cancellationToken))
        {
            return _currentStatus;
        }

        _lastPeriodicAttemptUtc = DateTimeOffset.UtcNow;
        try
        {
            _currentStatus = _currentStatus with
            {
                IsBusy = true,
                State = "Checking",
                StatusMessage = "Checking GitLab Releases...",
                ProgressPercent = null,
                DownloadedBytes = null,
                TotalBytes = null
            };
            var (status, _) = await ProbeLatestSignedReleaseAsync(cancellationToken, bypassCache);
            _currentStatus = status;
            return status;
        }
        catch (UpdateRateLimitedException rateEx)
        {
            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                LastCheckedUtc = DateTimeOffset.UtcNow,
                State = "RateLimited",
                StatusMessage = rateEx.Message,
                ProgressPercent = null,
                DownloadedBytes = null,
                TotalBytes = null
            };
            return _currentStatus;
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            _logger.LogDebug(ex, "Update check failed.");
            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                LastCheckedUtc = DateTimeOffset.UtcNow,
                State = "Error",
                StatusMessage = $"Update check failed: {ex.Message}",
                ProgressPercent = null,
                DownloadedBytes = null,
                TotalBytes = null
            };
            return _currentStatus;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<(bool Ok, string Message)> InstallOnlineUpdateAsync(
        PolicyConfiguration config,
        CancellationToken cancellationToken)
    {
        if (config.Dns.FirewallMode == FirewallMode.InternetBlackout)
        {
            return (false, "Cannot download updates while Internet Blackout mode is active.");
        }

        if (_currentStatus.IsBusy)
        {
            return (false, "An update download or installation is already in progress.");
        }

        if (!await _gate.WaitAsync(TimeSpan.FromSeconds(2), cancellationToken))
        {
            return (false, $"Another update operation is already in progress ({_currentStatus.StatusMessage}).");
        }

        _currentStatus = _currentStatus with
        {
            IsBusy = true,
            State = "Downloading",
            StatusMessage = "Starting verified update download...",
            ProgressPercent = 0,
            DownloadedBytes = 0,
            TotalBytes = null
        };

        var launched = false;
        try
        {
            _ = Task.Run(() => RunOnlineUpdateJobAsync(cancellationToken));
            launched = true;
            return (true, "Verified update download started in background. Progress will update automatically.");
        }
        finally
        {
            if (!launched)
            {
                try { _gate.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    private async Task RunOnlineUpdateJobAsync(CancellationToken serviceStoppingToken)
    {
        using var jobCts = CancellationTokenSource.CreateLinkedTokenSource(serviceStoppingToken, _disposeCts.Token);
        var jobCt = jobCts.Token;
        string? jobStageDir = null;
        try
        {
            _currentStatus = _currentStatus with
            {
                IsBusy = true,
                State = "Downloading",
                StatusMessage = "Verifying latest signed release manifest...",
                ProgressPercent = 0,
                DownloadedBytes = 0,
                TotalBytes = null
            };

            var (status, resolved) = await ProbeLatestSignedReleaseAsync(jobCt, bypassCache: true);
            if (resolved is null)
            {
                _currentStatus = status;
                return;
            }

            var (selection, manifest, sigBytes) = resolved.Value;
            jobStageDir = CreateHardenedStageDirectory();
            var sigPath = Path.Combine(jobStageDir, "ReleaseSignature.json");
            var zipPath = Path.Combine(jobStageDir, $"CoreGuard-Windows-{_runtimeId}-{manifest.Version}.zip");
            var payloadDir = Path.Combine(jobStageDir, "payload");

            await File.WriteAllBytesAsync(sigPath, sigBytes, jobCt);

            _currentStatus = status with
            {
                IsBusy = true,
                State = "Downloading",
                StatusMessage = $"Downloading verified CoreVeto v{manifest.Version} ({_runtimeId})...",
                ProgressPercent = 0,
                DownloadedBytes = 0,
                TotalBytes = null
            };

            await DownloadFileWithRetryAsync(
                selection.PackageZipUrl,
                zipPath,
                UpdatePackageValidator.MaxPackageZipBytes,
                manifest.Version,
                jobCt);

            _currentStatus = _currentStatus with
            {
                IsBusy = true,
                State = "Verifying",
                StatusMessage = $"Verifying Ed25519 + SHA-256 checksums for v{manifest.Version}...",
                ProgressPercent = null,
                DownloadedBytes = null,
                TotalBytes = null
            };

            // Re-verify sealed signature bytes inside SYSTEM-only staging directory and unpack safely.
            var sealedSigBytes = await File.ReadAllBytesAsync(sigPath, jobCt);
            var verifiedManifest = ReleaseSignatureVerifier.VerifyUpgradeEnvelopeBytes(sealedSigBytes, _currentVersion);
            UpdatePackageValidator.ExtractVerifiedZipSafely(zipPath, payloadDir, verifiedManifest, _runtimeId);

            var (ok, msg) = LaunchStagedApplier(payloadDir, verifiedManifest.Version);
            if (!ok)
            {
                _currentStatus = _currentStatus with
                {
                    IsBusy = false,
                    State = "Error",
                    StatusMessage = msg
                };
            }
        }
        catch (OperationCanceledException) when (jobCt.IsCancellationRequested)
        {
            _logger.LogInformation("Background update cancelled due to service shutdown.");
            if (jobStageDir is not null)
            {
                try { Directory.Delete(jobStageDir, recursive: true); } catch { }
            }

            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                State = "Idle",
                StatusMessage = "Update cancelled during service shutdown."
            };
        }
        catch (UpdateRateLimitedException rateEx)
        {
            if (jobStageDir is not null)
            {
                try { Directory.Delete(jobStageDir, recursive: true); } catch { }
            }

            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                State = "RateLimited",
                StatusMessage = rateEx.Message
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Verified online update failed.");
            if (jobStageDir is not null)
            {
                try { Directory.Delete(jobStageDir, recursive: true); } catch { }
            }

            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                State = "Error",
                StatusMessage = $"Verified update failed: {ex.Message}"
            };
        }
        finally
        {
            try { _gate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    public async Task<(bool Ok, string Message)> InstallOfflineUpdateAsync(
        string envelopePath,
        string zipPath,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(envelopePath) || string.IsNullOrWhiteSpace(zipPath))
        {
            return (false, "Select both ReleaseSignature.json and a CoreVeto ZIP package first.");
        }

        if (!File.Exists(envelopePath) || !File.Exists(zipPath))
        {
            return (false, "Selected ReleaseSignature.json or ZIP package file does not exist.");
        }

        if (!await _gate.WaitAsync(TimeSpan.FromSeconds(2), cancellationToken))
        {
            return (false, "Another update operation is already in progress.");
        }

        string? jobStageDir = null;
        try
        {
            StagedUpdateApplier.EnsureNoReparsePoint(envelopePath);
            StagedUpdateApplier.EnsureNoReparsePoint(zipPath);

            var envelopeInfo = new FileInfo(envelopePath);
            var zipInfo = new FileInfo(zipPath);
            if (envelopeInfo.Length <= 0 || envelopeInfo.Length > UpdatePackageValidator.MaxSignatureBytes)
            {
                return (false, "ReleaseSignature.json file size is invalid.");
            }

            if (zipInfo.Length <= 0 || zipInfo.Length > UpdatePackageValidator.MaxPackageZipBytes)
            {
                return (false, "Update ZIP archive exceeds maximum allowed package size.");
            }

            _currentStatus = _currentStatus with
            {
                IsBusy = true,
                State = "Verifying",
                StatusMessage = "Copying & verifying signed offline update package..."
            };

            // Seal copies inside SYSTEM-only staging BEFORE verifying Ed25519 + SHA-256 to eliminate TOCTOU swaps.
            jobStageDir = CreateHardenedStageDirectory();
            var stagedSig = Path.Combine(jobStageDir, "ReleaseSignature.json");
            var stagedZip = Path.Combine(jobStageDir, "package.zip");
            var payloadDir = Path.Combine(jobStageDir, "payload");

            File.Copy(envelopePath, stagedSig, overwrite: true);
            File.Copy(zipPath, stagedZip, overwrite: true);

            var sealedSigBytes = await File.ReadAllBytesAsync(stagedSig, cancellationToken);
            var manifest = ReleaseSignatureVerifier.VerifyUpgradeEnvelopeBytes(sealedSigBytes, _currentVersion);
            UpdatePackageValidator.ExtractVerifiedZipSafely(stagedZip, payloadDir, manifest, _runtimeId);

            return LaunchStagedApplier(payloadDir, manifest.Version);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            _logger.LogWarning(ex, "Verified offline update failed.");
            if (jobStageDir is not null)
            {
                try { Directory.Delete(jobStageDir, recursive: true); } catch { }
            }

            _currentStatus = _currentStatus with
            {
                IsBusy = false,
                State = "Error",
                StatusMessage = $"Offline update rejected: {ex.Message}"
            };
            return (false, $"Offline update rejected: {ex.Message}");
        }
        finally
        {
            _gate.Release();
        }
    }

    private (bool Ok, string Message) LaunchStagedApplier(string payloadDir, string newVersion)
    {
        var installRoot = ResolveInstallRoot();
        var stageParent = Path.GetDirectoryName(payloadDir)
            ?? throw new InvalidOperationException("Invalid payload staging directory.");
        var applierDir = Path.Combine(stageParent, "applier");
        CopyDirectoryWithoutPdbs(AppContext.BaseDirectory, applierDir);
        var helperServiceExe = Path.Combine(applierDir, "CoreGuard.Service.exe");

        _currentStatus = _currentStatus with
        {
            IsBusy = true,
            State = "Installing",
            StatusMessage = $"Applying verified update v{newVersion} as SYSTEM (service will restart briefly)...",
            ProgressPercent = null,
            DownloadedBytes = null,
            TotalBytes = null
        };

        var psi = new ProcessStartInfo
        {
            FileName = helperServiceExe,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = applierDir
        };
        psi.ArgumentList.Add("--apply-staged-update");
        psi.ArgumentList.Add("--source");
        psi.ArgumentList.Add(payloadDir);
        psi.ArgumentList.Add("--target");
        psi.ArgumentList.Add(installRoot);
        psi.ArgumentList.Add("--version");
        psi.ArgumentList.Add(newVersion);

        var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to launch staged updater process.");
        proc.Dispose();

        _logger.LogInformation("Launched SYSTEM staged updater for CoreVeto v{Version} -> {Target}.", newVersion, installRoot);
        return (true, $"Verified update v{newVersion} staged & started. CoreGuardService will restart automatically within a few seconds.");
    }

    private static void CopyDirectoryWithoutPdbs(string sourceDir, string destDir)
    {
        StagedUpdateApplier.EnsureNoReparsePoint(sourceDir);
        Directory.CreateDirectory(destDir);

        foreach (var file in Directory.GetFiles(sourceDir))
        {
            if (file.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            StagedUpdateApplier.EnsureNoReparsePoint(file);
            File.Copy(file, Path.Combine(destDir, Path.GetFileName(file)), overwrite: true);
        }

        foreach (var subDir in Directory.GetDirectories(sourceDir))
        {
            StagedUpdateApplier.EnsureNoReparsePoint(subDir);
            CopyDirectoryWithoutPdbs(subDir, Path.Combine(destDir, Path.GetFileName(subDir)));
        }
    }

    private async Task<(UpdateStatusDto Status, (GitLabReleaseAssetSelection Selection, ReleaseManifest Manifest, byte[] SigBytes)? Resolved)>
        ProbeLatestSignedReleaseAsync(CancellationToken cancellationToken, bool bypassCache = false)
    {
        var checkedAt = DateTimeOffset.UtcNow;
        var cache = SnapshotCacheState();
        if (HttpRateLimitBackoff.IsRateLimited(cache.RateLimitedUntilUtc, checkedAt, out var remainingRate))
        {
            var mins = Math.Max(1, (int)Math.Ceiling(remainingRate.TotalMinutes));
            throw new UpdateRateLimitedException(
                $"GitLab temporarily rate-limited update requests from this IP (HTTP 429). Next retry allowed in ~{mins} min.");
        }

        var canUseReleaseCache = !bypassCache &&
                                 !string.IsNullOrWhiteSpace(cache.CachedReleaseJson) &&
                                 cache.LastCheckedUtc is { } lastOk &&
                                 checkedAt - lastOk < VerifiedEnvelopeCacheWindow &&
                                 !string.IsNullOrWhiteSpace(cache.CachedSignatureBase64);

        string releaseJson;
        string? newReleaseETag = cache.ReleaseApiETag;
        DateTimeOffset? newReleaseLastMod = cache.ReleaseApiLastModified;
        var usedGitHubMirror = false;
        GitLabReleaseAssetSelection? selection = null;
        string? parseErr = null;

        if (canUseReleaseCache)
        {
            releaseJson = cache.CachedReleaseJson!;
            if (!UpdatePackageValidator.TryParseGitLabLatestReleaseAssets(releaseJson, _runtimeId, out selection, out parseErr))
            {
                _ = UpdatePackageValidator.TryParseGitHubLatestReleaseAssets(releaseJson, _runtimeId, out selection, out parseErr);
            }
        }
        else
        {
            var cachedBytes = !string.IsNullOrWhiteSpace(cache.CachedReleaseJson)
                ? System.Text.Encoding.UTF8.GetBytes(cache.CachedReleaseJson)
                : null;
            Exception? primaryError = null;
            try
            {
                var releaseFetch = await DownloadBoundedBytesConditionalAsync(
                    UpdatePackageValidator.GitLabLatestReleaseApiUrl,
                    UpdatePackageValidator.MaxReleaseJsonBytes,
                    cachedBytes is not null ? cache.ReleaseApiETag : null,
                    cachedBytes is not null ? cache.ReleaseApiLastModified : null,
                    cachedBytes,
                    "GitLab Releases API",
                    cancellationToken);
                releaseJson = System.Text.Encoding.UTF8.GetString(releaseFetch.Bytes);
                newReleaseETag = releaseFetch.ETag ?? cache.ReleaseApiETag;
                newReleaseLastMod = releaseFetch.LastModified ?? cache.ReleaseApiLastModified;
                if (!UpdatePackageValidator.TryParseGitLabLatestReleaseAssets(releaseJson, _runtimeId, out selection, out parseErr))
                {
                    primaryError = new InvalidOperationException(parseErr ?? "Unable to parse GitLab Releases metadata.");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                primaryError = ex;
                releaseJson = string.Empty;
            }

            if (selection is null)
            {
                _logger.LogWarning(primaryError, "Primary GitLab Releases API failed; trying GitHub release mirror.");
                try
                {
                    var ghFetch = await DownloadBoundedBytesConditionalAsync(
                        UpdatePackageValidator.GitHubLatestReleaseApiUrl,
                        UpdatePackageValidator.MaxReleaseJsonBytes,
                        null,
                        null,
                        null,
                        "GitHub Releases API (mirror)",
                        cancellationToken);
                    var ghJson = System.Text.Encoding.UTF8.GetString(ghFetch.Bytes);
                    if (UpdatePackageValidator.TryParseGitHubLatestReleaseAssets(ghJson, _runtimeId, out selection, out parseErr) &&
                        selection is not null)
                    {
                        releaseJson = ghJson;
                        newReleaseETag = null;
                        newReleaseLastMod = null;
                        usedGitHubMirror = true;
                    }
                }
                catch (UpdateRateLimitedException) when (primaryError is UpdateRateLimitedException)
                {
                    throw;
                }
                catch (Exception ghEx) when (ghEx is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    _logger.LogWarning(ghEx, "GitHub release mirror fallback also failed.");
                    if (primaryError is not null)
                    {
                        throw primaryError;
                    }
                }
            }
        }

        if (selection is null)
        {
            return (new UpdateStatusDto(
                CurrentVersion: _currentVersion,
                RuntimeIdentifier: _runtimeId,
                UpdateAvailable: false,
                LastCheckedUtc: checkedAt,
                State: "Error",
                StatusMessage: parseErr ?? "Unable to parse release metadata from GitLab or GitHub mirror."), null);
        }

        byte[] sigBytes;
        string? newSigETag = usedGitHubMirror ? null : cache.SignatureETag;
        DateTimeOffset? newSigLastMod = usedGitHubMirror ? null : cache.SignatureLastModified;
        if (canUseReleaseCache && TryDecodeBase64(cache.CachedSignatureBase64, out var freshSigBytes))
        {
            sigBytes = freshSigBytes!;
        }
        else
        {
            _ = TryDecodeBase64(cache.CachedSignatureBase64, out var cachedSigBytes);
            var sigFetch = await DownloadBoundedBytesConditionalAsync(
                selection.SignatureUrl,
                UpdatePackageValidator.MaxSignatureBytes,
                (!usedGitHubMirror && cachedSigBytes is not null) ? cache.SignatureETag : null,
                (!usedGitHubMirror && cachedSigBytes is not null) ? cache.SignatureLastModified : null,
                usedGitHubMirror ? null : cachedSigBytes,
                "ReleaseSignature.json",
                cancellationToken);
            sigBytes = sigFetch.Bytes;
            newSigETag = usedGitHubMirror ? null : (sigFetch.ETag ?? cache.SignatureETag);
            newSigLastMod = usedGitHubMirror ? null : (sigFetch.LastModified ?? cache.SignatureLastModified);
        }

        // Always verify against the hardcoded pinned Ed25519 public key before trusting anything.
        var manifest = ReleaseSignatureVerifier.VerifyEnvelopeBytes(
            sigBytes,
            CoreGuardConstants.ReleaseSigningPublicKeyBase64,
            _currentVersion);

        // Never refresh LastCheckedUtc on cache hits — that caused a sliding-window bug where
        // repeated clicks within 5 minutes stayed stuck on an older release.
        if (!canUseReleaseCache)
        {
            var encodedSigBase64 = Convert.ToBase64String(sigBytes);
            UpdateAndPersistCacheState(prev => prev with
            {
                ReleaseApiETag = newReleaseETag,
                ReleaseApiLastModified = newReleaseLastMod,
                CachedReleaseJson = releaseJson,
                SignatureETag = newSigETag,
                SignatureLastModified = newSigLastMod,
                CachedSignatureBase64 = encodedSigBase64,
                LastCheckedUtc = checkedAt,
                RateLimitedUntilUtc = null,
                ConsecutiveRateLimits = 0
            });
        }

        if (!SemanticVersion.TryParse(_currentVersion, out var installedVer) ||
            !SemanticVersion.TryParse(manifest.Version, out var latestVer))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Release manifest semantic version could not be compared.");
        }

        if (latestVer <= installedVer)
        {
            return (new UpdateStatusDto(
                CurrentVersion: _currentVersion,
                RuntimeIdentifier: _runtimeId,
                UpdateAvailable: false,
                LatestVersion: manifest.Version,
                LatestBuildNumber: manifest.BuildNumber,
                ReleaseUrl: selection.ReleaseWebUrl,
                LastCheckedUtc: checkedAt,
                PublishedAtUtc: selection.PublishedAtUtc,
                State: "UpToDate",
                StatusMessage: $"Up to date: CoreVeto v{_currentVersion} is the latest verified release (Ed25519 OK)."), null);
        }

        if (manifest.ZipSha256ByRuntime is null ||
            !manifest.ZipSha256ByRuntime.ContainsKey(_runtimeId))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                $"Signed release v{manifest.Version} does not list a package hash for {_runtimeId}.");
        }

        var status = new UpdateStatusDto(
            CurrentVersion: _currentVersion,
            RuntimeIdentifier: _runtimeId,
            UpdateAvailable: true,
            LatestVersion: manifest.Version,
            LatestBuildNumber: manifest.BuildNumber,
            ReleaseUrl: selection.ReleaseWebUrl,
            LastCheckedUtc: checkedAt,
            PublishedAtUtc: selection.PublishedAtUtc,
            State: "UpdateAvailable",
            StatusMessage: $"Update available: CoreVeto v{manifest.Version} (build #{manifest.BuildNumber}, Ed25519 verified). Click Install Verified Update when ready.");

        return (status, (selection, manifest, sigBytes));
    }

    private static string CreateHardenedStageDirectory()
    {
        var dataRoot = StagedUpdateApplier.GetCoreGuardDataRootPath();
        var updatesRoot = StagedUpdateApplier.GetUpdatesRootPath();
        var stageRoot = Path.Combine(updatesRoot, "stage");

        Directory.CreateDirectory(dataRoot);
        StagedUpdateApplier.EnsureNoReparsePoint(dataRoot);

        Directory.CreateDirectory(updatesRoot);
        StagedUpdateApplier.EnsureNoReparsePoint(updatesRoot);
        StagedUpdateApplier.ApplySystemOnlyDirectoryAcl(updatesRoot);

        Directory.CreateDirectory(stageRoot);
        StagedUpdateApplier.EnsureNoReparsePoint(stageRoot);
        StagedUpdateApplier.ApplySystemOnlyDirectoryAcl(stageRoot);

        var jobDir = Path.Combine(stageRoot, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(jobDir);
        StagedUpdateApplier.ApplySystemOnlyDirectoryAcl(jobDir);
        return jobDir;
    }

    private static string ResolveInstallRoot()
    {
        var baseDir = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var installRoot = Directory.GetParent(baseDir)?.FullName;
        if (string.IsNullOrWhiteSpace(installRoot) || !Directory.Exists(installRoot))
        {
            throw new InvalidOperationException("Cannot resolve CoreVeto installation root directory.");
        }

        StagedUpdateApplier.EnsureNoReparsePoint(installRoot);
        return installRoot;
    }

    private static bool TryDecodeBase64(string? value, out byte[]? bytes)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            bytes = null;
            return false;
        }

        try
        {
            bytes = Convert.FromBase64String(value);
            return bytes.Length > 0;
        }
        catch
        {
            bytes = null;
            return false;
        }
    }

    private sealed record ConditionalBytesResult(byte[] Bytes, string? ETag, DateTimeOffset? LastModified);

    private async Task<ConditionalBytesResult> DownloadBoundedBytesConditionalAsync(
        string url,
        int maxBytes,
        string? ifNoneMatch,
        DateTimeOffset? ifModifiedSince,
        byte[]? cachedFallbackBytes,
        string resourceName,
        CancellationToken ct)
    {
        using var resp = await SendGitLabGetWithValidatedRedirectsAsync(url, ct, ifNoneMatch, ifModifiedSince);
        if (resp.StatusCode == HttpStatusCode.NotModified && cachedFallbackBytes is { Length: > 0 })
        {
            return new ConditionalBytesResult(
                cachedFallbackBytes,
                resp.Headers.ETag?.ToString() ?? ifNoneMatch,
                resp.Content.Headers.LastModified ?? ifModifiedSince);
        }

        if (resp.StatusCode == HttpStatusCode.TooManyRequests)
        {
            throw RecordRateLimitAndBuildException(resp, resourceName);
        }

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"HTTP {(int)resp.StatusCode} from {resp.RequestMessage?.RequestUri?.Host ?? "gitlab.com"}.");
        }

        if (resp.Content.Headers.ContentLength is > 0 and var cl && cl > maxBytes)
        {
            throw new InvalidOperationException($"Response size ({cl} bytes) exceeds safety limit ({maxBytes} bytes).");
        }

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (ms.Length + read > maxBytes)
            {
                throw new InvalidOperationException($"Response exceeded safety limit ({maxBytes} bytes).");
            }

            ms.Write(buffer, 0, read);
        }

        return new ConditionalBytesResult(
            ms.ToArray(),
            resp.Headers.ETag?.ToString(),
            resp.Content.Headers.LastModified);
    }

    private async Task DownloadFileWithRetryAsync(
        string url,
        string destinationPath,
        long maxBytes,
        string version,
        CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await DownloadFileAsync(url, destinationPath, maxBytes, version, ct);
                return;
            }
            catch (UpdateRateLimitedException)
            {
                throw;
            }
            catch (Exception ex) when (attempt < 2 &&
                                         !ct.IsCancellationRequested &&
                                         ex is TimeoutException or IOException or HttpRequestException or OperationCanceledException)
            {
                _logger.LogWarning(ex, "Update download attempt {Attempt}/2 failed or stalled; retrying.", attempt);
                try
                {
                    if (File.Exists(destinationPath))
                    {
                        File.Delete(destinationPath);
                    }
                }
                catch
                {
                }

                _currentStatus = _currentStatus with
                {
                    IsBusy = true,
                    State = "Downloading",
                    StatusMessage = $"Download stalled; retrying CoreVeto v{version} (attempt 2/2)..."
                };

                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
    }

    private async Task DownloadFileAsync(
        string url,
        string destinationPath,
        long maxBytes,
        string version,
        CancellationToken ct)
    {
        using var resp = await SendGitLabGetWithValidatedRedirectsAsync(url, ct);
        if (resp.StatusCode == HttpStatusCode.TooManyRequests)
        {
            throw RecordRateLimitAndBuildException(resp, "release package archive");
        }

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"HTTP {(int)resp.StatusCode} downloading release package.");
        }

        var totalBytes = resp.Content.Headers.ContentLength;
        if (totalBytes is > 0 && totalBytes > maxBytes)
        {
            throw new InvalidOperationException($"Package size ({totalBytes} bytes) exceeds safety limit ({maxBytes} bytes).");
        }

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        await using var fs = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true);

        long lastReportBytes = 0;
        var lastReportTick = Environment.TickCount64;
        await UpdatePackageValidator.CopyStreamWithInactivityTimeoutAsync(
            stream,
            fs,
            maxBytes,
            ReadInactivityTimeout,
            MaxDownloadDuration,
            downloadedBytes =>
            {
                var nowTick = Environment.TickCount64;
                var byteDelta = downloadedBytes - lastReportBytes;
                if (byteDelta < 256 * 1024 && nowTick - lastReportTick < 400)
                {
                    return;
                }

                lastReportBytes = downloadedBytes;
                lastReportTick = nowTick;

                var downloadedMb = downloadedBytes / (1024.0 * 1024.0);
                int? progressPct = totalBytes is > 0 and var expTotal
                    ? Math.Clamp((int)(downloadedBytes * 100L / expTotal), 0, 100)
                    : null;
                var message = totalBytes is > 0 and var expectedTotal
                    ? $"Downloading verified CoreVeto v{version} ({downloadedMb:F1} / {expectedTotal / (1024.0 * 1024.0):F1} MB · {progressPct}%)..."
                    : $"Downloading verified CoreVeto v{version} ({downloadedMb:F1} MB)...";

                _currentStatus = _currentStatus with
                {
                    IsBusy = true,
                    State = "Downloading",
                    StatusMessage = message,
                    ProgressPercent = progressPct,
                    DownloadedBytes = downloadedBytes,
                    TotalBytes = totalBytes
                };
            },
            ct);
    }

    private async Task<HttpResponseMessage> SendGitLabGetWithValidatedRedirectsAsync(
        string url,
        CancellationToken ct,
        string? ifNoneMatch = null,
        DateTimeOffset? ifModifiedSince = null)
    {
        if (!UpdatePackageValidator.TryValidateOfficialAssetUrl(url, out var currentUri) || currentUri is null)
        {
            throw new InvalidOperationException($"Refused untrusted update URL: {url}");
        }

        var initialHost = currentUri.Host;
        for (var hop = 0; hop < 5; hop++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
            if (string.Equals(currentUri.Host, "api.github.com", StringComparison.OrdinalIgnoreCase))
            {
                req.Headers.Accept.TryParseAdd("application/vnd.github+json");
                req.Headers.UserAgent.TryParseAdd("CoreVeto-Windows-Updater/1.0");
            }

            if (string.Equals(currentUri.Host, initialHost, StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(ifNoneMatch) &&
                    EntityTagHeaderValue.TryParse(ifNoneMatch, out var etagVal))
                {
                    req.Headers.IfNoneMatch.Add(etagVal);
                }
                else if (ifModifiedSince is { } modSince)
                {
                    req.Headers.IfModifiedSince = modSince;
                }
            }

            var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (code is >= 300 and < 400 && resp.Headers.Location is { } loc)
            {
                var nextUri = loc.IsAbsoluteUri ? loc : new Uri(currentUri, loc);
                resp.Dispose();
                if (!UpdatePackageValidator.TryValidateOfficialAssetUrl(nextUri.AbsoluteUri, out var validatedNext) || validatedNext is null)
                {
                    throw new InvalidOperationException($"Refused unsafe redirect to '{nextUri.Host}'.");
                }

                currentUri = validatedNext;
                continue;
            }

            return resp;
        }

        throw new InvalidOperationException("Too many HTTP redirects while contacting release server.");
    }

    public void Dispose()
    {
        try { _disposeCts.Cancel(); } catch { }
        _disposeCts.Dispose();
        _httpClient.Dispose();
        _gate.Dispose();
    }
}
