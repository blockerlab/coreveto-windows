using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CoreGuard.Core.Security;

public enum ProfileRecoveryCardErrorKind
{
    EmptyPassphrase,
    InvalidFormat,
    DecryptionFailed
}

public sealed class ProfileRecoveryCardException(ProfileRecoveryCardErrorKind kind, string message)
    : Exception(message)
{
    public ProfileRecoveryCardErrorKind Kind { get; } = kind;
}

public sealed record ProfileRecoveryCardPayload(
    DateTimeOffset CreatedAt,
    string? DnsRemovalPasscode,
    string? BrowserRemovalPasscode,
    string? EmergencyAdminRecoveryCode = null);

public sealed record EncryptedProfileRecoveryCard(
    int SchemaVersion,
    DateTimeOffset CreatedAt,
    string SaltBase64,
    int Iterations,
    string CiphertextBase64);

/// <summary>
/// Offline AES-256-GCM encrypted Recovery Card crypto compatible with CoreGuard for macOS (ProfileRecoveryCard.swift).
/// Uses a 16-byte random salt, 100,000-iteration salted SHA-256 KDF, and combined (nonce12 || ciphertext || tag16) envelope.
/// </summary>
public static class ProfileRecoveryCardCrypto
{
    public const int LegacySchemaVersion = 1;
    public const int CurrentSchemaVersion = 2;
    public const int DefaultIterations = 100_000;
    public const int MinIterations = 10_000;
    public const int MaxIterations = 2_000_000;
    private const int SaltLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static EncryptedProfileRecoveryCard Encrypt(
        ProfileRecoveryCardPayload payload,
        string passphrase,
        int iterations = DefaultIterations)
    {
        var trimmed = passphrase.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.EmptyPassphrase,
                "Recovery passphrase cannot be empty.");
        }

        if (iterations is < MinIterations or > MaxIterations)
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.InvalidFormat,
                $"Iterations must be between {MinIterations} and {MaxIterations}.");
        }

        var salt = RandomNumberGenerator.GetBytes(SaltLength);
        var key = DerivePbkdf2Key(salt, trimmed, iterations);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];
        var saltB64 = Convert.ToBase64String(salt);
        var aad = BuildAad(CurrentSchemaVersion, payload.CreatedAt, saltB64, iterations);

        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }

        var combined = new byte[NonceLength + ciphertext.Length + TagLength];
        Buffer.BlockCopy(nonce, 0, combined, 0, NonceLength);
        Buffer.BlockCopy(ciphertext, 0, combined, NonceLength, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, NonceLength + ciphertext.Length, TagLength);

        return new EncryptedProfileRecoveryCard(
            SchemaVersion: CurrentSchemaVersion,
            CreatedAt: payload.CreatedAt,
            SaltBase64: saltB64,
            Iterations: iterations,
            CiphertextBase64: Convert.ToBase64String(combined));
    }

    public static ProfileRecoveryCardPayload Decrypt(
        EncryptedProfileRecoveryCard card,
        string passphrase)
    {
        var trimmed = passphrase.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.EmptyPassphrase,
                "Recovery passphrase cannot be empty.");
        }

        if ((card.SchemaVersion != CurrentSchemaVersion && card.SchemaVersion != LegacySchemaVersion) ||
            card.Iterations is < MinIterations or > MaxIterations)
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.InvalidFormat,
                "Unsupported recovery card schema version or iteration count.");
        }

        byte[] salt;
        byte[] combined;
        try
        {
            salt = Convert.FromBase64String(card.SaltBase64);
            combined = Convert.FromBase64String(card.CiphertextBase64);
        }
        catch (FormatException)
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.InvalidFormat,
                "Recovery card contains invalid Base64 fields.");
        }

        if (salt.Length < 8 || combined.Length < NonceLength + TagLength)
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.InvalidFormat,
                "Recovery card salt or ciphertext envelope is truncated.");
        }

        var key = card.SchemaVersion >= CurrentSchemaVersion
            ? DerivePbkdf2Key(salt, trimmed, card.Iterations)
            : DeriveLegacyKey(salt, trimmed, card.Iterations);
        var nonce = combined.AsSpan(0, NonceLength);
        var ciphertextLen = combined.Length - NonceLength - TagLength;
        var ciphertext = combined.AsSpan(NonceLength, ciphertextLen);
        var tag = combined.AsSpan(NonceLength + ciphertextLen, TagLength);
        var plaintext = new byte[ciphertextLen];
        var aad = card.SchemaVersion >= CurrentSchemaVersion
            ? BuildAad(card.SchemaVersion, card.CreatedAt, card.SaltBase64, card.Iterations)
            : [];

        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            var payload = JsonSerializer.Deserialize<ProfileRecoveryCardPayload>(plaintext, JsonOptions);
            if (payload is null)
            {
                throw new ProfileRecoveryCardException(
                    ProfileRecoveryCardErrorKind.InvalidFormat,
                    "Decrypted recovery card JSON payload was null.");
            }

            return payload;
        }
        catch (CryptographicException)
        {
            throw new ProfileRecoveryCardException(
                ProfileRecoveryCardErrorKind.DecryptionFailed,
                "Invalid recovery passphrase or corrupted recovery card.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] BuildAad(int schemaVersion, DateTimeOffset createdAt, string saltBase64, int iterations) =>
        Encoding.UTF8.GetBytes($"v{schemaVersion}|{createdAt.UtcTicks}|{saltBase64}|{iterations}");

    private static byte[] DerivePbkdf2Key(byte[] salt, string trimmedPassphrase, int iterations)
    {
        var passBytes = Encoding.UTF8.GetBytes(trimmedPassphrase);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, iterations, HashAlgorithmName.SHA256, 32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passBytes);
        }
    }

    private static byte[] DeriveLegacyKey(byte[] salt, string trimmedPassphrase, int iterations)
    {
        var passBytes = Encoding.UTF8.GetBytes(trimmedPassphrase);
        var initial = new byte[salt.Length + passBytes.Length];
        Buffer.BlockCopy(salt, 0, initial, 0, salt.Length);
        Buffer.BlockCopy(passBytes, 0, initial, salt.Length, passBytes.Length);

        var digest = SHA256.HashData(initial);
        var buffer = new byte[digest.Length + salt.Length];
        Buffer.BlockCopy(salt, 0, buffer, digest.Length, salt.Length);

        for (var i = 1; i < iterations; i++)
        {
            Buffer.BlockCopy(digest, 0, buffer, 0, digest.Length);
            digest = SHA256.HashData(buffer);
        }

        CryptographicOperations.ZeroMemory(passBytes);
        CryptographicOperations.ZeroMemory(initial);
        CryptographicOperations.ZeroMemory(buffer);
        return digest;
    }
}
