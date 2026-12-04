using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;

namespace CoreGuard.App.Services;

public sealed record CloudDriveLocation(
    string ProviderName,
    string RootPath,
    string BackupFilePath)
{
    public override string ToString() => $"{ProviderName} ({RootPath})";
}

public sealed record EncryptedCloudBackupEnvelope(
    int Version,
    string Algorithm,
    string Kdf,
    int Iterations,
    DateTimeOffset CreatedAt,
    string MachineName,
    string SaltBase64,
    string NonceBase64,
    string TagBase64,
    string CiphertextBase64);

/// <summary>
/// Auto-detects Windows synced cloud folders (OneDrive, Google Drive, Dropbox, iCloud Drive)
/// and reads/writes passphrase-encrypted AES-256-GCM policy backups.
/// </summary>
public static class CloudBackupHelper
{
    public const int CurrentVersion = 2;
    public const int KdfIterations = 210_000;
    public const int SaltSize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int KeySize = 32;

    private static byte[] BuildAad(int version) =>
        Encoding.UTF8.GetBytes($"CoreGuardCloudBackup|v{version}");

    public static IReadOnlyList<CloudDriveLocation> DetectCloudDrives()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new List<(string Provider, string? CandidatePath)>
        {
            ("OneDrive", Environment.GetEnvironmentVariable("OneDrive")),
            ("OneDrive Personal", Environment.GetEnvironmentVariable("OneDriveConsumer")),
            ("OneDrive Work", Environment.GetEnvironmentVariable("OneDriveCommercial")),
            ("OneDrive", string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "OneDrive")),
            ("Google Drive", string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "Google Drive")),
            ("Google Drive", string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "My Drive")),
            ("Google Drive", @"G:\My Drive"),
            ("Dropbox", string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "Dropbox")),
            ("iCloud Drive", string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "iCloudDrive"))
        };

        var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var found = new List<CloudDriveLocation>();

        foreach (var (provider, rawPath) in candidates)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            try
            {
                var fullRoot = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (!Directory.Exists(fullRoot) || !seenRoots.Add(fullRoot))
                {
                    continue;
                }

                var backupFile = Path.Combine(fullRoot, "CoreGuard", "coreguard-policy-backup.cgenc.json");
                found.Add(new CloudDriveLocation(provider, fullRoot, backupFile));
            }
            catch
            {
                // Ignore inaccessible drive roots.
            }
        }

        return found;
    }

    public static void SaveEncryptedBackup(string filePath, CoreGuardBackupPayload backup, string passphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(backup);

        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 6)
        {
            throw new InvalidOperationException("Enter a cloud backup passphrase of at least 6 characters.");
        }

        var json = PolicyEngineJson.SerializeBackup(backup);
        var plaintext = Encoding.UTF8.GetBytes(json);

        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var tag = new byte[TagSize];
        var ciphertext = new byte[plaintext.Length];
        var key = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase),
            salt,
            KdfIterations,
            HashAlgorithmName.SHA256,
            KeySize);

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, BuildAad(CurrentVersion));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }

        var envelope = new EncryptedCloudBackupEnvelope(
            Version: CurrentVersion,
            Algorithm: "AES-256-GCM",
            Kdf: "PBKDF2-HMAC-SHA256",
            Iterations: KdfIterations,
            CreatedAt: DateTimeOffset.UtcNow,
            MachineName: Environment.MachineName,
            SaltBase64: Convert.ToBase64String(salt),
            NonceBase64: Convert.ToBase64String(nonce),
            TagBase64: Convert.ToBase64String(tag),
            CiphertextBase64: Convert.ToBase64String(ciphertext));

        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var envelopeJson = JsonSerializer.Serialize(envelope, PolicyEngineJson.Options);
        var tempPath = filePath + ".tmp";
        File.WriteAllText(tempPath, envelopeJson, Encoding.UTF8);
        File.Move(tempPath, filePath, overwrite: true);
    }

    public static CoreGuardBackupPayload LoadEncryptedBackup(string filePath, string passphrase, bool allowPlaintextFallback = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("No CoreGuard backup file was found in the selected cloud folder.", filePath);
        }

        var rawJson = File.ReadAllText(filePath, Encoding.UTF8);
        EncryptedCloudBackupEnvelope? envelope = null;
        try
        {
            envelope = JsonSerializer.Deserialize<EncryptedCloudBackupEnvelope>(rawJson, PolicyEngineJson.Options);
        }
        catch
        {
            // Fall through to plaintext check below.
        }

        if (envelope is not null &&
            (!string.IsNullOrWhiteSpace(envelope.CiphertextBase64) ||
             !string.IsNullOrWhiteSpace(envelope.SaltBase64) ||
             !string.IsNullOrWhiteSpace(envelope.NonceBase64) ||
             !string.IsNullOrWhiteSpace(envelope.TagBase64)))
        {
            if (string.IsNullOrWhiteSpace(envelope.CiphertextBase64) ||
                string.IsNullOrWhiteSpace(envelope.SaltBase64) ||
                string.IsNullOrWhiteSpace(envelope.NonceBase64) ||
                string.IsNullOrWhiteSpace(envelope.TagBase64))
            {
                throw new InvalidDataException("Cloud backup envelope is missing required cryptographic fields.");
            }

            if (string.IsNullOrWhiteSpace(passphrase))
            {
                throw new InvalidOperationException("Enter the passphrase used to encrypt this cloud backup.");
            }

            if (envelope.Iterations is < 10_000 or > 2_000_000)
            {
                throw new InvalidDataException("Cloud backup header has an out-of-range key derivation iteration count.");
            }

            var salt = Convert.FromBase64String(envelope.SaltBase64);
            var nonce = Convert.FromBase64String(envelope.NonceBase64);
            var tag = Convert.FromBase64String(envelope.TagBase64);
            var ciphertext = Convert.FromBase64String(envelope.CiphertextBase64);
            if (salt.Length < 16 || nonce.Length != NonceSize || tag.Length != TagSize)
            {
                throw new InvalidDataException("Cloud backup envelope contains invalid cryptographic metadata lengths.");
            }

            var plaintext = new byte[ciphertext.Length];
            var key = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(passphrase),
                salt,
                envelope.Iterations,
                HashAlgorithmName.SHA256,
                KeySize);

            try
            {
                using var aes = new AesGcm(key, TagSize);
                if (envelope.Version >= 2)
                {
                    aes.Decrypt(nonce, ciphertext, tag, plaintext, BuildAad(envelope.Version));
                }
                else
                {
                    aes.Decrypt(nonce, ciphertext, tag, plaintext);
                }

                var decodedJson = Encoding.UTF8.GetString(plaintext);
                return PolicyEngineJson.DeserializeBackup(decodedJson);
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException("Wrong passphrase or corrupted cloud backup file.", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        if (!allowPlaintextFallback)
        {
            throw new InvalidDataException("Selected file is not an encrypted CoreGuard cloud backup.");
        }

        return PolicyEngineJson.DeserializeBackup(rawJson);
    }
}
