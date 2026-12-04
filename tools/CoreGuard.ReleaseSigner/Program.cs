using System.Security.Cryptography;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Security;
using Org.BouncyCastle.Crypto.Parameters;

namespace CoreGuard.ReleaseSigner;

/// <summary>
/// Cross-platform Ed25519 release signing CLI wire-compatible with coreguard-mac/scripts/sign-release.swift
/// (uses the same Base64-encoded 32-byte raw Ed25519 private key in COREGUARD_RELEASE_ED25519_KEY).
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                PrintUsage();
                return 2;
            }

            if (TryGetArg(args, "--generate-key", out var genKeyPath))
            {
                return HandleGenerateKey(genKeyPath);
            }

            if (TryGetArg(args, "--sign-manifest", out var manifestPath))
            {
                if (!TryGetArg(args, "--key-file", out var keyFile) ||
                    !TryGetArg(args, "--out", out var outPath))
                {
                    PrintUsage();
                    return 2;
                }

                var keyId = TryGetArg(args, "--key-id", out var customKeyId)
                    ? customKeyId
                    : CoreGuardConstants.ReleaseSigningKeyId;
                var allowUnpinnedKey = args.Any(a => string.Equals(a, "--allow-unpinned-key", StringComparison.Ordinal));

                return HandleSignManifest(manifestPath, keyFile, outPath, keyId, allowUnpinnedKey);
            }

            if (TryGetArg(args, "--verify", out var sigPath))
            {
                var pubKey = TryGetArg(args, "--public-key", out var customPub)
                    ? customPub
                    : CoreGuardConstants.ReleaseSigningPublicKeyBase64;
                TryGetArg(args, "--current-version", out var currentVer);
                return HandleVerify(sigPath, pubKey, currentVer);
            }

            PrintUsage();
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"ERROR: {ex.Message}");
            return 1;
        }
    }

    private static int HandleGenerateKey(string keyPath)
    {
        var full = Path.GetFullPath(keyPath);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);

        byte[] privBytes;
        if (File.Exists(full))
        {
            privBytes = Convert.FromBase64String(File.ReadAllText(full).Trim());
        }
        else
        {
            privBytes = RandomNumberGenerator.GetBytes(32);
            var encoded = Convert.ToBase64String(privBytes) + "\n";
            if (!OperatingSystem.IsWindows())
            {
                using var fs = new FileStream(full, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
                });
                fs.Write(System.Text.Encoding.UTF8.GetBytes(encoded));
            }
            else
            {
                File.WriteAllText(full, encoded);
                var fi = new FileInfo(full);
                var acl = new System.Security.AccessControl.FileSecurity();
                acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                var user = System.Security.Principal.WindowsIdentity.GetCurrent().User;
                if (user is not null)
                {
                    acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        user,
                        System.Security.AccessControl.FileSystemRights.FullControl,
                        System.Security.AccessControl.AccessControlType.Allow));
                }

                fi.SetAccessControl(acl);
            }
        }

        var pubBytes = new Ed25519PrivateKeyParameters(privBytes, 0).GeneratePublicKey().GetEncoded();
        Console.WriteLine($"KEY_FILE={full}");
        Console.WriteLine($"PUBLIC_KEY_BASE64={Convert.ToBase64String(pubBytes)}");
        return 0;
    }

    private static int HandleSignManifest(string manifestPath, string keyFilePath, string outPath, string keyId, bool allowUnpinnedKey)
    {
        var privBytes = Convert.FromBase64String(File.ReadAllText(keyFilePath).Trim());
        if (privBytes.Length != 32)
        {
            throw new InvalidOperationException("Ed25519 private key file must decode to exactly 32 raw bytes.");
        }

        var manifestBytes = File.ReadAllBytes(manifestPath);
        _ = JsonSerializer.Deserialize<ReleaseManifest>(manifestBytes, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        }) ?? throw new InvalidOperationException("Failed to deserialize ReleaseManifest.json.");

        var envelope = ReleaseSignatureVerifier.SignManifestBytes(manifestBytes, privBytes, keyId);
        var envelopeJson = JsonSerializer.Serialize(envelope, JsonOptions);
        File.WriteAllText(outPath, envelopeJson + "\n");

        // Self-verify against the pinned official release key by default so mismatched keys fail CI immediately.
        var derivedPub = Convert.ToBase64String(new Ed25519PrivateKeyParameters(privBytes, 0).GeneratePublicKey().GetEncoded());
        var verifyKey = allowUnpinnedKey ? derivedPub : CoreGuardConstants.ReleaseSigningPublicKeyBase64;
        var verified = ReleaseSignatureVerifier.VerifyEnvelopeBytes(
            System.Text.Encoding.UTF8.GetBytes(envelopeJson),
            verifyKey);

        Console.WriteLine($"Signed ReleaseSignature.json for v{verified.Version} (build {verified.BuildNumber}) -> {outPath}");
        return 0;
    }

    private static int HandleVerify(string sigPath, string publicKeyBase64, string? currentVersion)
    {
        var bytes = File.ReadAllBytes(sigPath);
        var manifest = ReleaseSignatureVerifier.VerifyEnvelopeBytes(bytes, publicKeyBase64, currentVersion);
        Console.WriteLine($"VERIFIED: {manifest.GitlabProject} v{manifest.Version} (build {manifest.BuildNumber})");
        return 0;
    }

    private static bool TryGetArg(string[] args, string flag, out string value)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.Ordinal))
            {
                value = args[i + 1];
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine("""
            CoreGuard.ReleaseSigner (Ed25519)
              --generate-key <path>
              --sign-manifest <ReleaseManifest.json> --key-file <base64-32b-key> --out <ReleaseSignature.json> [--key-id <id>]
              --verify <ReleaseSignature.json> [--public-key <base64-32b-pub>] [--current-version <semver>]
            """);
    }
}
