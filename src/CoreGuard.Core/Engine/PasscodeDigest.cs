using System.Security.Cryptography;
using System.Text;

namespace CoreGuard.Core.Engine;

/// <summary>
/// Salted SHA-256 emergency override passcode digest with constant-time comparison,
/// matching CoreGuard for macOS (PasscodeDigest.swift).
/// </summary>
public sealed record PasscodeDigest(string SaltBase64, string HashBase64)
{
    public const int SaltByteLength = 32;

    public static PasscodeDigest Create(string passcode)
    {
        if (string.IsNullOrWhiteSpace(passcode))
        {
            throw new ArgumentException("Passcode cannot be empty.", nameof(passcode));
        }

        var salt = RandomNumberGenerator.GetBytes(SaltByteLength);
        var hash = ComputeHash(salt, passcode);
        return new PasscodeDigest(Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }

    public bool Verify(string candidate)
    {
        if (string.IsNullOrEmpty(candidate))
        {
            return false;
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(SaltBase64);
            expectedHash = Convert.FromBase64String(HashBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        var candidateHash = ComputeHash(salt, candidate);
        return CryptographicOperations.FixedTimeEquals(candidateHash, expectedHash);
    }

    private static byte[] ComputeHash(byte[] salt, string passcode)
    {
        var passcodeBytes = Encoding.UTF8.GetBytes(passcode);
        var combined = new byte[salt.Length + passcodeBytes.Length];
        Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
        Buffer.BlockCopy(passcodeBytes, 0, combined, salt.Length, passcodeBytes.Length);
        return SHA256.HashData(combined);
    }
}
