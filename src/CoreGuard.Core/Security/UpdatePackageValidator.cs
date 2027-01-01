using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace CoreGuard.Core.Security;

public sealed record GitLabReleaseAssetSelection(
    string TagName,
    string Version,
    DateTimeOffset? PublishedAtUtc,
    string SignatureUrl,
    string PackageZipUrl,
    string? ReleaseWebUrl);

/// <summary>
/// Pure validation and safe archive extraction helpers for Ed25519-verified CoreGuard updates.
/// </summary>
public static class UpdatePackageValidator
{
    public const string GitLabLatestReleaseApiUrl =
        "https://gitlab.com/api/v4/projects/blockerlab%2Fcoreguard-windows/releases/permalink/latest";

    public const string GitLabReleasesWebUrl =
        "https://gitlab.com/blockerlab/coreguard-windows/-/releases";

    public const string GitHubLatestReleaseApiUrl =
        "https://api.github.com/repos/blockerlab/coreveto-windows/releases/latest";

    public const string GitHubReleasesWebUrl =
        "https://github.com/blockerlab/coreveto-windows/releases";

    public const int MaxReleaseJsonBytes = 512 * 1024;
    public const int MaxSignatureBytes = 128 * 1024;
    public const long MaxPackageZipBytes = 350L * 1024 * 1024;
    public const long MaxExtractedBytes = 600L * 1024 * 1024;
    public const int MaxExtractedEntries = 3000;

    private static readonly string[] AllowedRoots = ["Service/", "Agent/", "App/", "dotnet-runtime/"];

    private static readonly HashSet<string> SkippedPortableHelperFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Install-CoreGuard.cmd",
        "Install-CoreVeto.cmd",
        "install-local-vm.ps1",
        "verify-vm.ps1",
        "audit-live-vm.ps1"
    };

    public static string GetRuntimeIdentifier(Architecture arch) => arch switch
    {
        Architecture.X64 => "win-x64",
        Architecture.Arm64 => "win-arm64",
        Architecture.X86 => "win-x86",
        _ => throw new PlatformNotSupportedException($"Unsupported CPU architecture for CoreVeto updates: {arch}.")
    };

    public static bool TryValidateGitLabAssetUrl(string? rawUrl, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(rawUrl) ||
            !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var parsed))
        {
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(parsed.Host, "gitlab.com", StringComparison.OrdinalIgnoreCase) ||
            !parsed.IsDefaultPort)
        {
            return false;
        }

        var path = parsed.AbsolutePath;
        if (!path.StartsWith("/blockerlab/coreguard-windows/", StringComparison.OrdinalIgnoreCase) &&
            !path.StartsWith("/blockerlab/coreveto-windows/", StringComparison.OrdinalIgnoreCase) &&
            !path.StartsWith("/api/v4/projects/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

    public static bool TryValidateGitHubAssetUrl(string? rawUrl, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(rawUrl) ||
            !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var parsed))
        {
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !parsed.IsDefaultPort)
        {
            return false;
        }

        var host = parsed.Host;
        var path = parsed.AbsolutePath;
        if (string.Equals(host, "api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            if (!path.StartsWith("/repos/blockerlab/coreveto-windows/", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        else if (string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            if (!path.StartsWith("/blockerlab/coreveto-windows/", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        else if (!string.Equals(host, "objects.githubusercontent.com", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(host, "release-assets.githubusercontent.com", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(host, "github-releases.githubusercontent.com", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

    public static bool TryValidateOfficialAssetUrl(string? rawUrl, out Uri? uri) =>
        TryValidateGitLabAssetUrl(rawUrl, out uri) || TryValidateGitHubAssetUrl(rawUrl, out uri);

    public static bool TryParseGitHubLatestReleaseAssets(
        string releaseJson,
        string runtimeId,
        out GitLabReleaseAssetSelection? selection,
        out string? error)
    {
        selection = null;
        error = null;

        if (string.IsNullOrWhiteSpace(releaseJson))
        {
            error = "GitHub Releases response was empty.";
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(releaseJson);
            var root = doc.RootElement;
            if (!root.TryGetProperty("tag_name", out var tagEl) ||
                tagEl.ValueKind != JsonValueKind.String)
            {
                error = "GitHub Releases response is missing tag_name.";
                return false;
            }

            var tagName = tagEl.GetString()?.Trim() ?? string.Empty;
            if (!SemanticVersion.TryParse(tagName, out var semver))
            {
                error = $"Latest GitHub release tag '{tagName}' is not a valid semantic version.";
                return false;
            }

            var version = semver.ToString();
            DateTimeOffset? publishedAt = null;
            if (root.TryGetProperty("published_at", out var pubEl) &&
                pubEl.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(pubEl.GetString(), out var parsedPub))
            {
                publishedAt = parsedPub.ToUniversalTime();
            }

            string? releaseWebUrl = null;
            if (root.TryGetProperty("html_url", out var htmlEl) &&
                htmlEl.ValueKind == JsonValueKind.String &&
                TryValidateGitHubAssetUrl(htmlEl.GetString(), out var validWeb))
            {
                releaseWebUrl = validWeb!.AbsoluteUri;
            }

            if (!root.TryGetProperty("assets", out var assetsEl) ||
                assetsEl.ValueKind != JsonValueKind.Array)
            {
                error = "GitHub Releases response is missing assets array.";
                return false;
            }

            var expectedZipName = $"CoreGuard-Windows-{runtimeId}-{version}.zip";
            var renamedZipName = $"CoreVeto-Windows-{runtimeId}-{version}.zip";
            string? sigUrl = null;
            string? zipUrl = null;

            foreach (var asset in assetsEl.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                    ? nEl.GetString()?.Trim()
                    : null;
                var dlUrl = asset.TryGetProperty("browser_download_url", out var uEl) && uEl.ValueKind == JsonValueKind.String
                    ? uEl.GetString()?.Trim()
                    : null;
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(dlUrl))
                {
                    continue;
                }

                if (string.Equals(name, "ReleaseSignature.json", StringComparison.OrdinalIgnoreCase) &&
                    TryValidateGitHubAssetUrl(dlUrl, out var validSig))
                {
                    sigUrl = validSig!.AbsoluteUri;
                }
                else if ((string.Equals(name, expectedZipName, StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(name, renamedZipName, StringComparison.OrdinalIgnoreCase)) &&
                         TryValidateGitHubAssetUrl(dlUrl, out var validZip))
                {
                    zipUrl = validZip!.AbsoluteUri;
                }
            }

            if (sigUrl is null)
            {
                error = $"GitHub release {tagName} is missing signed asset ReleaseSignature.json.";
                return false;
            }

            if (zipUrl is null)
            {
                error = $"GitHub release {tagName} does not contain package {expectedZipName}.";
                return false;
            }

            selection = new GitLabReleaseAssetSelection(
                TagName: tagName,
                Version: version,
                PublishedAtUtc: publishedAt,
                SignatureUrl: sigUrl,
                PackageZipUrl: zipUrl,
                ReleaseWebUrl: releaseWebUrl ?? GitHubReleasesWebUrl);
            return true;
        }
        catch (JsonException ex)
        {
            error = $"Failed to parse GitHub Releases metadata: {ex.Message}";
            return false;
        }
    }

    public static bool TryParseGitLabLatestReleaseAssets(
        string releaseJson,
        string runtimeId,
        out GitLabReleaseAssetSelection? selection,
        out string? error)
    {
        selection = null;
        error = null;

        if (string.IsNullOrWhiteSpace(releaseJson))
        {
            error = "GitLab Releases response was empty.";
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(releaseJson);
            var root = doc.RootElement;
            if (!root.TryGetProperty("tag_name", out var tagEl) ||
                tagEl.ValueKind != JsonValueKind.String)
            {
                error = "GitLab Releases response is missing tag_name.";
                return false;
            }

            var tagName = tagEl.GetString()?.Trim() ?? string.Empty;
            if (!SemanticVersion.TryParse(tagName, out var semver))
            {
                error = $"Latest GitLab release tag '{tagName}' is not a valid semantic version.";
                return false;
            }

            var version = semver.ToString();
            DateTimeOffset? publishedAt = null;
            if (root.TryGetProperty("released_at", out var relEl) &&
                relEl.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(relEl.GetString(), out var parsedRel))
            {
                publishedAt = parsedRel.ToUniversalTime();
            }

            string? releaseWebUrl = null;
            if (root.TryGetProperty("_links", out var linksObj) &&
                linksObj.ValueKind == JsonValueKind.Object &&
                linksObj.TryGetProperty("self", out var selfEl) &&
                selfEl.ValueKind == JsonValueKind.String &&
                TryValidateGitLabAssetUrl(selfEl.GetString(), out var validSelf))
            {
                releaseWebUrl = validSelf!.AbsoluteUri;
            }

            if (!root.TryGetProperty("assets", out var assetsEl) ||
                assetsEl.ValueKind != JsonValueKind.Object ||
                !assetsEl.TryGetProperty("links", out var linksArr) ||
                linksArr.ValueKind != JsonValueKind.Array)
            {
                error = $"Release {tagName} has no downloadable package links.";
                return false;
            }

            var expectedZipName = $"CoreGuard-Windows-{runtimeId}-{version}.zip";
            var expectedVetoZipName = $"CoreVeto-Windows-{runtimeId}-{version}.zip";
            string? sigUrl = null;
            string? zipUrl = null;

            foreach (var link in linksArr.EnumerateArray())
            {
                if (link.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var name = link.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String
                    ? nameEl.GetString()?.Trim()
                    : null;
                if (string.IsNullOrWhiteSpace(name))
                {
                    continue;
                }

                var candidateUrl =
                    (link.TryGetProperty("direct_asset_url", out var directEl) && directEl.ValueKind == JsonValueKind.String
                        ? directEl.GetString()
                        : null) ??
                    (link.TryGetProperty("url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String
                        ? urlEl.GetString()
                        : null);

                if (string.Equals(name, "ReleaseSignature.json", StringComparison.OrdinalIgnoreCase) &&
                    TryValidateGitLabAssetUrl(candidateUrl, out var validSig))
                {
                    sigUrl = validSig!.AbsoluteUri;
                }
                else if ((string.Equals(name, expectedZipName, StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(name, expectedVetoZipName, StringComparison.OrdinalIgnoreCase)) &&
                         TryValidateGitLabAssetUrl(candidateUrl, out var validZip))
                {
                    zipUrl = validZip!.AbsoluteUri;
                }
            }

            if (sigUrl is null)
            {
                error = $"Release {tagName} is missing signed asset ReleaseSignature.json.";
                return false;
            }

            if (zipUrl is null)
            {
                error = $"Release {tagName} does not contain package {expectedZipName}.";
                return false;
            }

            selection = new GitLabReleaseAssetSelection(
                TagName: tagName,
                Version: version,
                PublishedAtUtc: publishedAt,
                SignatureUrl: sigUrl,
                PackageZipUrl: zipUrl,
                ReleaseWebUrl: releaseWebUrl ?? GitLabReleasesWebUrl);
            return true;
        }
        catch (JsonException ex)
        {
            error = $"Failed to parse GitLab Releases metadata: {ex.Message}";
            return false;
        }
    }

    public static void ExtractVerifiedZipSafely(
        string zipPath,
        string destinationDir,
        ReleaseManifest manifest,
        string runtimeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(zipPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDir);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentException.ThrowIfNullOrWhiteSpace(runtimeId);

        if (manifest.ZipSha256ByRuntime is null ||
            !manifest.ZipSha256ByRuntime.TryGetValue(runtimeId, out var expectedZipSha) ||
            string.IsNullOrWhiteSpace(expectedZipSha))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                $"Signed release manifest does not contain a SHA-256 digest for runtime '{runtimeId}'.");
        }

        // Verify full-archive SHA-256 against the Ed25519-signed manifest before opening ZIP contents.
        ReleaseSignatureVerifier.VerifyFileSha256(zipPath, expectedZipSha);

        var destRootFull = Path.GetFullPath(destinationDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var destRootPrefix = destRootFull + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(destRootFull);

        using var archive = ZipFile.OpenRead(zipPath);
        var entryCount = 0;
        long totalExtractedBytes = 0;

        foreach (var entry in archive.Entries)
        {
            entryCount++;
            if (entryCount > MaxExtractedEntries)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive exceeds maximum entry limit ({MaxExtractedEntries}).");
            }

            // Reject Unix symlinks (S_IFLNK = 0xA000).
            var unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
            if (unixMode == 0xA000)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive contains disallowed symlink entry '{entry.FullName}'.");
            }

            var normalized = (entry.FullName ?? string.Empty).Replace('\\', '/');
            var isDir = normalized.EndsWith('/');
            var trimmed = normalized.TrimEnd('/');
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith('/') || trimmed.Contains(':'))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive contains unsafe rooted path '{entry.FullName}'.");
            }

            var segments = trimmed.Split('/');
            if (segments.Any(s => string.IsNullOrEmpty(s) || s is "." or ".."))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive contains unsafe path traversal segment in '{entry.FullName}'.");
            }

            if (isDir)
            {
                continue;
            }

            if (SkippedPortableHelperFiles.Contains(trimmed))
            {
                continue;
            }

            var isAllowed = string.Equals(trimmed, "LICENSE", StringComparison.OrdinalIgnoreCase) ||
                            AllowedRoots.Any(prefix => trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
            if (!isAllowed)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive contains unexpected non-CoreVeto entry '{entry.FullName}'.");
            }

            var relativeNative = Path.Combine(segments);
            var targetPath = Path.GetFullPath(Path.Combine(destRootFull, relativeNative));
            if (!targetPath.StartsWith(destRootPrefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive entry '{entry.FullName}' escapes staging directory.");
            }

            var targetParent = Path.GetDirectoryName(targetPath)!;
            Directory.CreateDirectory(targetParent);

            totalExtractedBytes += entry.Length;
            if (totalExtractedBytes > MaxExtractedBytes)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    $"Update archive exceeds maximum uncompressed size ({MaxExtractedBytes / (1024 * 1024)} MB).");
            }

            using var inStream = entry.Open();
            using var outStream = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            var buffer = new byte[65536];
            long entryActualBytes = 0;
            int read;
            while ((read = inStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                entryActualBytes += read;
                if (entryActualBytes > entry.Length + 64 || totalExtractedBytes - entry.Length + entryActualBytes > MaxExtractedBytes)
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationErrorKind.MalformedEnvelope,
                        $"Update archive entry '{entry.FullName}' exceeded declared uncompressed size.");
                }

                outStream.Write(buffer, 0, read);
            }
        }

        var appExe = Path.Combine(destRootFull, "App", "CoreGuard.App.exe");
        var serviceExe = Path.Combine(destRootFull, "Service", "CoreGuard.Service.exe");
        var agentExe = Path.Combine(destRootFull, "Agent", "CoreGuard.Agent.exe");
        if (!File.Exists(appExe) || !File.Exists(serviceExe) || !File.Exists(agentExe))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Extracted update archive is missing one or more required CoreVeto executables.");
        }

        if (manifest.BinariesByRuntime is not null &&
            manifest.BinariesByRuntime.TryGetValue(runtimeId, out var runtimeDigests) &&
            runtimeDigests is not null)
        {
            ReleaseSignatureVerifier.VerifyFileSha256(appExe, runtimeDigests.AppBinarySha256);
            ReleaseSignatureVerifier.VerifyFileSha256(serviceExe, runtimeDigests.ServiceBinarySha256);
            ReleaseSignatureVerifier.VerifyFileSha256(agentExe, runtimeDigests.AgentBinarySha256);
        }
        else if (string.Equals(runtimeId, "win-x64", StringComparison.OrdinalIgnoreCase))
        {
            ReleaseSignatureVerifier.VerifyFileSha256(appExe, manifest.AppBinarySha256);
            ReleaseSignatureVerifier.VerifyFileSha256(serviceExe, manifest.ServiceBinarySha256);
            ReleaseSignatureVerifier.VerifyFileSha256(agentExe, manifest.AgentBinarySha256);
        }
    }

    public static async Task<long> CopyStreamWithInactivityTimeoutAsync(
        Stream source,
        Stream destination,
        long maxBytes,
        TimeSpan readInactivityTimeout,
        TimeSpan totalTimeout,
        Action<long>? onProgressBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        if (maxBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes));
        }

        if (readInactivityTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(readInactivityTimeout));
        }

        if (totalTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(totalTimeout));
        }

        using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        totalCts.CancelAfter(totalTimeout);

        var buffer = new byte[65536];
        long total = 0;

        while (true)
        {
            int read;
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
            readCts.CancelAfter(readInactivityTimeout);
            try
            {
                read = await source.ReadAsync(buffer.AsMemory(), readCts.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                if (totalCts.IsCancellationRequested)
                {
                    throw new TimeoutException(
                        $"Update download exceeded the maximum allowed duration ({Math.Max(1, (int)Math.Ceiling(totalTimeout.TotalMinutes))}m).");
                }

                throw new TimeoutException(
                    $"Update download stalled (no data received for {Math.Max(1, (int)Math.Ceiling(readInactivityTimeout.TotalSeconds))}s).");
            }

            if (read <= 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidOperationException($"Downloaded package exceeded safety limit ({maxBytes} bytes).");
            }

            await destination.WriteAsync(buffer.AsMemory(0, read), totalCts.Token);
            onProgressBytes?.Invoke(total);
        }

        return total;
    }
}
