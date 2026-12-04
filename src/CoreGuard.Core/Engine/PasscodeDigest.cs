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
    public const int CurrentVersion = 2;
    public const int CurrentIterations = 210_000;
    public const int MinPasswordLength = 6;
    public const int MinAllowedIterations = 100_000;
    public const int MaxAllowedIterations = 2_000_000;

    public int Version { get; init; } = 1;
    public int Iterations { get; init; }

    public static PasscodeDigest Create(string passcode)
    {
        if (string.IsNullOrWhiteSpace(passcode))
        {
            throw new ArgumentException("Passcode cannot be empty.", nameof(passcode));
        }

        if (passcode.Length < MinPasswordLength)
        {
            throw new ArgumentException($"Passcode must be at least {MinPasswordLength} characters long.", nameof(passcode));
        }

        var salt = RandomNumberGenerator.GetBytes(SaltByteLength);
        var hash = ComputePbkdf2Hash(salt, passcode, CurrentIterations);
        return new PasscodeDigest(Convert.ToBase64String(salt), Convert.ToBase64String(hash))
        {
            Version = CurrentVersion,
            Iterations = CurrentIterations
        };
    }

    public bool Verify(string candidate)
    {
        if (string.IsNullOrEmpty(candidate) ||
            string.IsNullOrEmpty(SaltBase64) ||
            string.IsNullOrEmpty(HashBase64))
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

        byte[] candidateHash;
        if (Version >= 2)
        {
            var iterations = Iterations == 0 ? CurrentIterations : Iterations;
            if (iterations is < MinAllowedIterations or > MaxAllowedIterations)
            {
                return false;
            }

            candidateHash = ComputePbkdf2Hash(salt, candidate, iterations);
        }
        else
        {
            candidateHash = ComputeLegacySha256Hash(salt, candidate);
        }

        return CryptographicOperations.FixedTimeEquals(candidateHash, expectedHash);
    }

    private static byte[] ComputePbkdf2Hash(byte[] salt, string passcode, int iterations)
    {
        var passcodeBytes = Encoding.UTF8.GetBytes(passcode);
        return Rfc2898DeriveBytes.Pbkdf2(passcodeBytes, salt, iterations, HashAlgorithmName.SHA256, 32);
    }

    private static byte[] ComputeLegacySha256Hash(byte[] salt, string passcode)
    {
        var passcodeBytes = Encoding.UTF8.GetBytes(passcode);
        var combined = new byte[salt.Length + passcodeBytes.Length];
        Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
        Buffer.BlockCopy(passcodeBytes, 0, combined, salt.Length, passcodeBytes.Length);
        return SHA256.HashData(combined);
    }
}
