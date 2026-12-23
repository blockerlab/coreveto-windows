using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace CoreGuard.Core.Security;

public readonly record struct SemanticVersion(int Major, int Minor, int Patch, string? PreRelease = null) : IComparable<SemanticVersion>
{
    public static bool TryParse(string? raw, out SemanticVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var s = raw.Trim();
        if (s.StartsWith('v') || s.StartsWith('V'))
        {
            s = s[1..];
        }

        var metaIdx = s.IndexOf('+');
        if (metaIdx >= 0)
        {
            s = s[..metaIdx];
        }

        string? preRelease = null;
        var dashIdx = s.IndexOf('-');
        if (dashIdx >= 0)
        {
            preRelease = s[(dashIdx + 1)..];
            if (string.IsNullOrWhiteSpace(preRelease))
            {
                return false;
            }

            s = s[..dashIdx];
        }

        var parts = s.Split('.');
        if (parts.Length is < 2 or > 3)
        {
            return false;
        }

        if (!int.TryParse(parts[0], out var major) || major < 0 ||
            !int.TryParse(parts[1], out var minor) || minor < 0)
        {
            return false;
        }

        var patch = 0;
        if (parts.Length == 3 && (!int.TryParse(parts[2], out patch) || patch < 0))
        {
            return false;
        }

        version = new SemanticVersion(major, minor, patch, preRelease);
        return true;
    }

    public int CompareTo(SemanticVersion other)
    {
        var c = Major.CompareTo(other.Major);
        if (c != 0)
        {
            return c;
        }

        c = Minor.CompareTo(other.Minor);
        if (c != 0)
        {
            return c;
        }

        c = Patch.CompareTo(other.Patch);
        if (c != 0)
        {
            return c;
        }

        if (string.IsNullOrEmpty(PreRelease) && string.IsNullOrEmpty(other.PreRelease))
        {
            return 0;
        }

        // Stable release > any pre-release of same Major.Minor.Patch.
        if (string.IsNullOrEmpty(PreRelease))
        {
            return 1;
        }

        if (string.IsNullOrEmpty(other.PreRelease))
        {
            return -1;
        }

        var aParts = PreRelease.Split('.');
        var bParts = other.PreRelease.Split('.');
        var len = Math.Min(aParts.Length, bParts.Length);
        for (var i = 0; i < len; i++)
        {
            var aIsNum = int.TryParse(aParts[i], out var aNum);
            var bIsNum = int.TryParse(bParts[i], out var bNum);
            if (aIsNum && bIsNum)
            {
                var numCmp = aNum.CompareTo(bNum);
                if (numCmp != 0)
                {
                    return numCmp;
                }
            }
            else if (aIsNum != bIsNum)
            {
                return aIsNum ? -1 : 1;
            }
            else
            {
                var strCmp = string.CompareOrdinal(aParts[i], bParts[i]);
                if (strCmp != 0)
                {
                    return strCmp;
                }
            }
        }

        return aParts.Length.CompareTo(bParts.Length);
    }

    public static bool operator <(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) < 0;
    public static bool operator >(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) > 0;
    public static bool operator <=(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) <= 0;
    public static bool operator >=(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) >= 0;

    public override string ToString() => string.IsNullOrEmpty(PreRelease)
        ? $"{Major}.{Minor}.{Patch}"
        : $"{Major}.{Minor}.{Patch}-{PreRelease}";
}

public sealed record RuntimeBinaryDigests(
    string AppBinarySha256,
    string ServiceBinarySha256,
    string AgentBinarySha256);

public sealed record ReleaseManifest(
    string Version,
    int BuildNumber,
    string AppBinarySha256,
    string ServiceBinarySha256,
    string AgentBinarySha256,
    string PublishedAtIso8601,
    string GitlabProject,
    string? InstallerSha256 = null,
    IReadOnlyDictionary<string, string>? ZipSha256ByRuntime = null,
    string? KeyId = null,
    IReadOnlyDictionary<string, string>? InstallerSha256ByRuntime = null,
    IReadOnlyDictionary<string, RuntimeBinaryDigests>? BinariesByRuntime = null);

public sealed record SignedReleaseEnvelope(
    string KeyId,
    string ManifestJsonBase64,
    string SignatureBase64);

public enum ReleaseVerificationErrorKind
{
    InvalidPublicKey,
    MalformedEnvelope,
    InvalidSignature,
    DowngradeRejected,
    BinaryHashMismatch
}

public sealed class ReleaseVerificationException(ReleaseVerificationErrorKind kind, string message)
    : Exception(message)
{
    public ReleaseVerificationErrorKind Kind { get; } = kind;
}

/// <summary>
/// Verifies Ed25519 signed ReleaseSignature.json envelopes, monotonic semver anti-downgrade,
/// and streaming SHA-256 binary digests matching CoreGuard for macOS (ReleaseSignature.swift).
/// </summary>
public static class ReleaseSignatureVerifier
{
    public const string OfficialGitlabProject = "blockerlab/coreguard-windows";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static ReleaseManifest VerifyEnvelopeBytes(
        ReadOnlySpan<byte> envelopeUtf8Json,
        string publicKeyBase64 = CoreGuardConstants.ReleaseSigningPublicKeyBase64,
        string? currentInstalledVersion = null)
    {
        byte[] publicKeyBytes;
        try
        {
            publicKeyBytes = Convert.FromBase64String(publicKeyBase64);
        }
        catch (FormatException)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.InvalidPublicKey,
                "Release public key is not valid Base64.");
        }

        if (publicKeyBytes.Length != 32)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.InvalidPublicKey,
                "Ed25519 public key must be exactly 32 bytes.");
        }

        SignedReleaseEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SignedReleaseEnvelope>(envelopeUtf8Json, JsonOptions);
        }
        catch (JsonException)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Malformed ReleaseSignature.json envelope.");
        }

        if (envelope is null || string.IsNullOrWhiteSpace(envelope.KeyId))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Release envelope is missing keyId.");
        }

        if (string.Equals(publicKeyBase64, CoreGuardConstants.ReleaseSigningPublicKeyBase64, StringComparison.Ordinal) &&
            !string.Equals(envelope.KeyId.Trim(), CoreGuardConstants.ReleaseSigningKeyId, StringComparison.Ordinal))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                $"Unexpected release signing keyId: {envelope.KeyId}.");
        }

        byte[] manifestData;
        byte[] signatureBytes;
        try
        {
            manifestData = Convert.FromBase64String(envelope.ManifestJsonBase64);
            signatureBytes = Convert.FromBase64String(envelope.SignatureBase64);
        }
        catch (FormatException)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Manifest or signature field is not valid Base64.");
        }

        if (signatureBytes.Length != 64)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.InvalidSignature,
                "Ed25519 signature must be 64 bytes.");
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(publicKeyBytes, 0));
        verifier.BlockUpdate(manifestData, 0, manifestData.Length);
        if (!verifier.VerifySignature(signatureBytes))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.InvalidSignature,
                "Ed25519 release signature verification failed.");
        }

        ReleaseManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<ReleaseManifest>(manifestData, JsonOptions);
        }
        catch (JsonException)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Signed manifest JSON could not be parsed.");
        }

        if (manifest is null || !SemanticVersion.TryParse(manifest.Version, out var incomingVersion))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Signed manifest contains an invalid semantic version.");
        }

        if (!string.IsNullOrWhiteSpace(manifest.KeyId) &&
            !string.Equals(manifest.KeyId.Trim(), envelope.KeyId.Trim(), StringComparison.Ordinal))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                $"Manifest keyId '{manifest.KeyId}' does not match envelope keyId '{envelope.KeyId}'.");
        }

        if (!string.Equals(manifest.GitlabProject?.Trim(), OfficialGitlabProject, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(manifest.GitlabProject?.Trim(), "blockerlab/coreveto-windows", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(manifest.GitlabProject?.Trim(), "blockerguy/coreguard-windows", StringComparison.OrdinalIgnoreCase))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                $"Signed manifest belongs to unexpected project '{manifest.GitlabProject}'.");
        }

        if (!string.IsNullOrWhiteSpace(currentInstalledVersion))
        {
            if (!SemanticVersion.TryParse(currentInstalledVersion, out var currentVersion))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.MalformedEnvelope,
                    "Current installed version string is invalid.");
            }

            if (incomingVersion < currentVersion)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationErrorKind.DowngradeRejected,
                    $"Refused downgrade from {currentVersion} to {incomingVersion}.");
            }
        }

        return manifest;
    }

    /// <summary>
    /// Verifies a signed release envelope and enforces a strictly newer version than
    /// <paramref name="currentInstalledVersion"/> so in-app upgrades can never reinstall or downgrade.
    /// </summary>
    public static ReleaseManifest VerifyUpgradeEnvelopeBytes(
        ReadOnlySpan<byte> envelopeUtf8Json,
        string currentInstalledVersion,
        string publicKeyBase64 = CoreGuardConstants.ReleaseSigningPublicKeyBase64)
    {
        if (string.IsNullOrWhiteSpace(currentInstalledVersion) ||
            !SemanticVersion.TryParse(currentInstalledVersion, out var currentVersion))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.MalformedEnvelope,
                "Current installed version string is invalid.");
        }

        var manifest = VerifyEnvelopeBytes(envelopeUtf8Json, publicKeyBase64, currentInstalledVersion);
        if (!SemanticVersion.TryParse(manifest.Version, out var incomingVersion) ||
            incomingVersion <= currentVersion)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.DowngradeRejected,
                $"Release v{manifest.Version} is not newer than installed v{currentVersion}.");
        }

        return manifest;
    }

    public static SignedReleaseEnvelope SignManifestForTesting(
        ReleaseManifest manifest,
        byte[] privateKey32Bytes,
        string keyId = CoreGuardConstants.ReleaseSigningKeyId)
    {
        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        return SignManifestBytes(manifestBytes, privateKey32Bytes, keyId);
    }

    public static SignedReleaseEnvelope SignManifestBytes(
        ReadOnlySpan<byte> manifestUtf8Bytes,
        byte[] privateKey32Bytes,
        string keyId = CoreGuardConstants.ReleaseSigningKeyId)
    {
        var raw = manifestUtf8Bytes.ToArray();
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey32Bytes, 0));
        signer.BlockUpdate(raw, 0, raw.Length);
        var sig = signer.GenerateSignature();

        return new SignedReleaseEnvelope(
            KeyId: keyId,
            ManifestJsonBase64: Convert.ToBase64String(raw),
            SignatureBase64: Convert.ToBase64String(sig));
    }

    public static string ComputeFileSha256Hex(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexStringLower(hash);
    }

    public static void VerifyFileSha256(string filePath, string expectedHex)
    {
        var actual = ComputeFileSha256Hex(filePath);
        if (!string.Equals(actual, expectedHex.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationErrorKind.BinaryHashMismatch,
                $"SHA-256 mismatch for {Path.GetFileName(filePath)}: expected {expectedHex}, got {actual}.");
        }
    }
}
