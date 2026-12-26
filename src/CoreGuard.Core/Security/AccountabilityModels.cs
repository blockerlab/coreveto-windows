using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

/// <summary>
/// Zero-server accountability, offline P-256 Custodian challenge-response, Witness webhook,
/// and configurable unlock-pause settings (wire-compatible with CoreVeto macOS v1.9.0+).
/// </summary>
public sealed record AccountabilitySettings
{
    public const int MaxPublicKeyLength = 256;
    public const int MaxLabelLength = 40;
    public const int MaxWebhookUrlLength = 512;
    public const int MaxCommitmentNoteLength = 280;

    public string? CustodianPublicKeyBase64 { get; init; }
    public string? CustodianLabel { get; init; }
    public string? WitnessWebhookUrl { get; init; }
    public bool WitnessNotifyOnTamper { get; init; } = true;
    public bool WitnessNotifyOnCooldown { get; init; } = true;
    public bool WitnessNotifyOnOverride { get; init; } = true;
    public bool WitnessNotifyOnUninstall { get; init; } = true;
    public string CommitmentNote { get; init; } = string.Empty;
    public int CooldownReflectionSeconds { get; init; }
    public bool CooldownReflectionCriticalOnly { get; init; } = true;

    public static int NormalizeReflectionSeconds(int raw) =>
        ((Math.Clamp(raw, 0, 60) + 2) / 5) * 5;

    public bool ShouldRequireUnlockPause(PolicyChangeSeverity severity) =>
        NormalizeReflectionSeconds(CooldownReflectionSeconds) > 0 &&
        (!CooldownReflectionCriticalOnly || severity == PolicyChangeSeverity.Critical);

    [JsonIgnore]
    public bool HasCustodian => !string.IsNullOrWhiteSpace(CustodianPublicKeyBase64);

    [JsonIgnore]
    public bool HasWitnessWebhook => !string.IsNullOrWhiteSpace(WitnessWebhookUrl);

    [JsonIgnore]
    public string? CustodianFingerprintHex
    {
        get
        {
            if (string.IsNullOrWhiteSpace(CustodianPublicKeyBase64))
            {
                return null;
            }

            return CustodianCrypto.TryComputeFingerprintHex(CustodianPublicKeyBase64, out var fp) ? fp : null;
        }
    }

    public AccountabilitySettings Normalized()
    {
        var pub = TrimOrNull(CustodianPublicKeyBase64, MaxPublicKeyLength);
        var label = TrimOrNull(CustodianLabel, MaxLabelLength);
        var webhook = TrimOrNull(WitnessWebhookUrl, MaxWebhookUrlLength);
        var note = (CommitmentNote ?? string.Empty).Trim();
        if (note.Length > MaxCommitmentNoteLength)
        {
            note = note[..MaxCommitmentNoteLength];
        }

        var reflection = NormalizeReflectionSeconds(CooldownReflectionSeconds);

        return this with
        {
            CustodianPublicKeyBase64 = pub,
            CustodianLabel = label,
            WitnessWebhookUrl = webhook,
            CommitmentNote = note,
            CooldownReflectionSeconds = reflection,
            CooldownReflectionCriticalOnly = CooldownReflectionCriticalOnly
        };
    }

    private static string? TrimOrNull(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        return trimmed.Length > maxLen ? trimmed[..maxLen] : trimmed;
    }
}

public static class WitnessWebhookValidator
{
    public static bool ValidateHttpsUrl(string? raw, out string normalizedUrl, out string error)
    {
        normalizedUrl = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = "Webhook URL cannot be empty.";
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > AccountabilitySettings.MaxWebhookUrlLength)
        {
            error = $"Webhook URL exceeds {AccountabilitySettings.MaxWebhookUrlLength} characters.";
            return false;
        }

        if (trimmed.Any(char.IsControl))
        {
            error = "Webhook URL cannot contain control characters.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "Webhook URL must be a valid https:// URL with a host.";
            return false;
        }

        normalizedUrl = trimmed;
        return true;
    }

    public static string GeneratePrivateNtfyUrl()
    {
        var bytes = RandomNumberGenerator.GetBytes(6);
        return $"https://ntfy.sh/coreveto-{Convert.ToHexString(bytes).ToLowerInvariant()}";
    }

    public static string? ExtractNtfyTopic(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        var trimmed = rawUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !uri.Host.Contains("ntfy", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var topic = uri.AbsolutePath.Trim('/');
        if (string.IsNullOrEmpty(topic) || topic.Contains('/') || topic.Any(char.IsWhiteSpace))
        {
            return null;
        }

        return topic;
    }

    public static string BuildJsonWebhookPayload(string eventKind, string summary, DateTimeOffset timestampUtc)
    {
        var formatted = $"[CoreVeto Windows] {eventKind}: {summary}";
        return JsonSerializer.Serialize(new
        {
            @event = eventKind,
            device = "CoreVeto-Windows",
            summary,
            content = formatted,
            text = formatted,
            timestampUtc = timestampUtc.ToString("O")
        });
    }
}

/// <summary>
/// Offline ECDSA P-256 Custodian challenge-response crypto (100% wire-compatible with
/// CoreVeto macOS v1.9.0 AccountabilityModels.swift and CoreVeto-Custodian.html).
/// Public key: Base64 of 65-byte ANSI X9.63 uncompressed point (0x04 || X(32) || Y(32)).
/// Challenge:  "CV1:{fp8}:{CHANGE-UUID-UPPER}:{expiryMinute}"
/// Signature:  64-byte IEEE P1363 raw r||s (SHA-256)
/// Token:      "CVTOK1.{expiryMinute}.{base64url(sig64)}"
/// </summary>
public static class CustodianCrypto
{
    public const string ChallengePrefix = "CV1";
    public const string TokenPrefix = "CVTOK1";
    private const int X963PointLength = 65;
    private const int RawP256SignatureLength = 64;
    private const int CoordinateLength = 32;

    public static (string PublicKeyBase64, string JwkJson, string FingerprintHex) GenerateKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ecdsa.ExportParameters(includePrivateParameters: true);
        var x = PadLeftTo32(p.Q.X!);
        var y = PadLeftTo32(p.Q.Y!);
        var d = PadLeftTo32(p.D!);

        var x963 = BuildX963Uncompressed(x, y);
        var pubB64 = Convert.ToBase64String(x963);
        var fp = ComputeFingerprintHex(x963);

        var jwkDict = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["crv"] = "P-256",
            ["d"] = Base64UrlEncode(d),
            ["kty"] = "EC",
            ["x"] = Base64UrlEncode(x),
            ["y"] = Base64UrlEncode(y)
        };
        var jwkJson = JsonSerializer.Serialize(jwkDict);
        return (pubB64, jwkJson, fp);
    }

    public static bool ValidatePublicKeyBase64(string? base64, out byte[] x963Bytes)
    {
        x963Bytes = [];
        if (string.IsNullOrWhiteSpace(base64))
        {
            return false;
        }

        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (raw.Length != X963PointLength || raw[0] != 0x04)
        {
            return false;
        }

        try
        {
            using var _ = ImportPublicKey(raw);
            x963Bytes = raw;
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static string ComputeFingerprintHex(byte[] x963Bytes)
    {
        var digest = SHA256.HashData(x963Bytes);
        return Convert.ToHexString(digest.AsSpan(0, 4));
    }

    public static bool TryComputeFingerprintHex(string? publicKeyBase64, out string fingerprintHex)
    {
        fingerprintHex = string.Empty;
        if (!ValidatePublicKeyBase64(publicKeyBase64, out var x963))
        {
            return false;
        }

        fingerprintHex = ComputeFingerprintHex(x963);
        return true;
    }

    public static string BuildChallenge(
        Guid changeId,
        string publicKeyBase64,
        DateTimeOffset now,
        int validForMinutes = 60)
    {
        if (!ValidatePublicKeyBase64(publicKeyBase64, out var x963))
        {
            throw new ArgumentException("Invalid P-256 X9.63 public key.", nameof(publicKeyBase64));
        }

        var clampedMinutes = Math.Clamp(validForMinutes, 5, 1440);
        var expiryMinute = (long)Math.Ceiling((now.ToUnixTimeSeconds() + clampedMinutes * 60.0) / 60.0);
        var fp = ComputeFingerprintHex(x963);
        return $"{ChallengePrefix}:{fp}:{changeId.ToString("D").ToUpperInvariant()}:{expiryMinute}";
    }

    public static string SignChallenge(string challenge, string jwkJson)
    {
        if (string.IsNullOrWhiteSpace(challenge))
        {
            throw new ArgumentException("Challenge cannot be empty.", nameof(challenge));
        }

        var trimmed = challenge.Trim();
        var parts = trimmed.Split(':');
        if (parts.Length != 4 || parts[0] != ChallengePrefix || !long.TryParse(parts[3], out var expiryMinute))
        {
            throw new ArgumentException("Malformed CV1 challenge string.", nameof(challenge));
        }

        using var doc = JsonDocument.Parse(jwkJson);
        var root = doc.RootElement;
        var ecParams = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = PadLeftTo32(Base64UrlDecode(root.GetProperty("d").GetString()!)),
            Q = new ECPoint
            {
                X = PadLeftTo32(Base64UrlDecode(root.GetProperty("x").GetString()!)),
                Y = PadLeftTo32(Base64UrlDecode(root.GetProperty("y").GetString()!))
            }
        };

        using var ecdsa = ECDsa.Create(ecParams);
        var sig = ecdsa.SignData(
            Encoding.UTF8.GetBytes(trimmed),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        if (sig.Length != RawP256SignatureLength)
        {
            throw new CryptographicException($"Unexpected P-256 IEEE P1363 signature length: {sig.Length}");
        }

        return $"{TokenPrefix}.{expiryMinute}.{Base64UrlEncode(sig)}";
    }

    public static bool VerifyUnlockToken(
        string? token,
        Guid changeId,
        string? publicKeyBase64,
        DateTimeOffset now,
        out string error)
    {
        error = string.Empty;
        if (!ValidatePublicKeyBase64(publicKeyBase64, out var x963))
        {
            error = "No valid P-256 Custodian key is enrolled.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            error = "Custodian unlock token is empty.";
            return false;
        }

        var parts = token.Trim().Split('.');
        if (parts.Length != 3 || parts[0] != TokenPrefix || !long.TryParse(parts[1], out var expiryMinute))
        {
            error = "Invalid Custodian unlock token format (expected CVTOK1.<expiry>.<sig>).";
            return false;
        }

        byte[] sig;
        try
        {
            sig = Base64UrlDecode(parts[2]);
        }
        catch (FormatException)
        {
            error = "Custodian unlock token signature is not valid base64url.";
            return false;
        }

        if (sig.Length != RawP256SignatureLength)
        {
            error = "Custodian unlock token signature has invalid length.";
            return false;
        }

        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(checked(expiryMinute * 60));
        if (expiresAt < now)
        {
            error = "Custodian unlock token has expired.";
            return false;
        }

        if (expiresAt > now + TimeSpan.FromHours(24) + TimeSpan.FromSeconds(120))
        {
            error = "Custodian unlock token expiration exceeds the 24-hour safety limit.";
            return false;
        }

        var fp = ComputeFingerprintHex(x963);
        var canonical = $"{ChallengePrefix}:{fp}:{changeId.ToString("D").ToUpperInvariant()}:{expiryMinute}";
        using var ecdsa = ImportPublicKey(x963);
        if (!ecdsa.VerifyData(
                Encoding.UTF8.GetBytes(canonical),
                sig,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            error = "Custodian unlock token signature verification failed.";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Generates a zero-server, zero-external-URL offline HTML signer using browser WebCrypto.
    /// Compatible with CoreVeto macOS and CoreVeto Windows CV1 challenges.
    /// </summary>
    public static string GenerateOfflineCustodianHtml(string jwkJson, string? label, string fingerprintHex)
    {
        var safeLabel = HtmlEncode(string.IsNullOrWhiteSpace(label) ? "Trusted Custodian" : label.Trim());
        var safeFp = HtmlEncode(fingerprintHex);
        // Escape </ to prevent premature script tag closure if JSON ever contained it.
        var safeJwk = jwkJson.Replace("</", "<\\/");

        return $$"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CoreVeto Offline Custodian Signer ({{safeFp}})</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#111827; color:#f3f4f6; max-width:680px; margin:40px auto; padding:0 20px; }
  .card { background:#1f2937; border:1px solid #374151; border-radius:12px; padding:24px; }
  h1 { margin:0 0 6px; font-size:20px; }
  .meta { color:#9ca3af; font-size:13px; margin-bottom:18px; }
  label { display:block; font-size:13px; font-weight:600; margin:14px 0 6px; }
  textarea { width:100%; box-sizing:border-box; border-radius:8px; border:1px solid #4b5563; background:#0f172a; color:#f9fafb; padding:10px; font-family:ui-monospace,Consolas,monospace; font-size:13px; }
  button { margin-top:14px; background:#2563eb; color:#fff; border:0; border-radius:8px; padding:10px 16px; font-weight:600; cursor:pointer; }
  button:hover { background:#1d4ed8; }
  .err { color:#fca5a5; margin-top:10px; font-size:13px; }
  .ok { color:#86efac; margin-top:10px; font-size:13px; }
</style>
</head>
<body>
<div class="card">
  <h1>CoreVeto Offline Custodian Signer</h1>
  <div class="meta">Custodian: <strong>{{safeLabel}}</strong> &middot; Key Fingerprint: <code>{{safeFp}}</code> &middot; Works 100% offline (zero network calls)</div>
  <label for="challenge">Paste CV1 Challenge Code</label>
  <textarea id="challenge" rows="3" placeholder="CV1:{{safeFp}}:XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX:00000000"></textarea>
  <button id="signBtn" type="button">Sign Unlock Token</button>
  <button id="copyBtn" type="button" style="background:#374151;margin-left:8px;">Copy Token</button>
  <div id="status" class="meta" style="margin-top:10px;"></div>
  <label for="token">Unlock Token (send back to requester)</label>
  <textarea id="token" rows="4" readonly></textarea>
</div>
<script>
const JWK = {{safeJwk}};
const EXPECTED_FP = "{{safeFp}}";
function b64url(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
document.getElementById("signBtn").addEventListener("click", async () => {
  const status = document.getElementById("status");
  const out = document.getElementById("token");
  out.value = "";
  status.className = "err";
  const challenge = document.getElementById("challenge").value.trim();
  const parts = challenge.split(":");
  if (parts.length !== 4 || parts[0] !== "CV1") {
    status.textContent = "Invalid CV1 challenge format.";
    return;
  }
  if (parts[1].toUpperCase() !== EXPECTED_FP.toUpperCase()) {
    status.textContent = "Key fingerprint mismatch (" + parts[1] + " != " + EXPECTED_FP + ").";
    return;
  }
  const expiryMinute = parts[3];
  if (!/^\d+$/.test(expiryMinute)) {
    status.textContent = "Invalid expiry timestamp in challenge.";
    return;
  }
  try {
    const key = await crypto.subtle.importKey("jwk", JWK, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(challenge));
    out.value = "CVTOK1." + expiryMinute + "." + b64url(sig);
    status.className = "ok";
    status.textContent = "Token signed locally.";
  } catch (e) {
    status.textContent = "Signing failed: " + (e && e.message ? e.message : e);
  }
});
document.getElementById("copyBtn").addEventListener("click", async () => {
  const val = document.getElementById("token").value;
  if (!val) return;
  try { await navigator.clipboard.writeText(val); document.getElementById("status").textContent = "Copied token to clipboard."; }
  catch { document.getElementById("token").select(); document.execCommand("copy"); }
});
</script>
</body>
</html>
""";
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

    public static byte[] Base64UrlDecode(string input)
    {
        var s = input.Trim().Replace('-', '+').Replace('_', '/');
        var mod = s.Length % 4;
        if (mod == 2) s += "==";
        else if (mod == 3) s += "=";
        else if (mod == 1) throw new FormatException("Invalid base64url length.");
        return Convert.FromBase64String(s);
    }

    private static ECDsa ImportPublicKey(byte[] x963)
    {
        var x = new byte[CoordinateLength];
        var y = new byte[CoordinateLength];
        Buffer.BlockCopy(x963, 1, x, 0, CoordinateLength);
        Buffer.BlockCopy(x963, 1 + CoordinateLength, y, 0, CoordinateLength);
        return ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = x, Y = y }
        });
    }

    private static byte[] BuildX963Uncompressed(byte[] x32, byte[] y32)
    {
        var outBytes = new byte[X963PointLength];
        outBytes[0] = 0x04;
        Buffer.BlockCopy(x32, 0, outBytes, 1, CoordinateLength);
        Buffer.BlockCopy(y32, 0, outBytes, 1 + CoordinateLength, CoordinateLength);
        return outBytes;
    }

    private static byte[] PadLeftTo32(byte[] raw)
    {
        if (raw.Length == CoordinateLength) return raw;
        if (raw.Length > CoordinateLength)
        {
            // Trim leading zero byte(s) if present.
            var trimmed = raw.SkipWhile(b => b == 0).ToArray();
            if (trimmed.Length > CoordinateLength)
            {
                throw new CryptographicException($"EC coordinate exceeds {CoordinateLength} bytes.");
            }
            var dst = new byte[CoordinateLength];
            Buffer.BlockCopy(trimmed, 0, dst, CoordinateLength - trimmed.Length, trimmed.Length);
            return dst;
        }
        var padded = new byte[CoordinateLength];
        Buffer.BlockCopy(raw, 0, padded, CoordinateLength - raw.Length, raw.Length);
        return padded;
    }

    private static string HtmlEncode(string raw) =>
        raw.Replace("&", "&amp;")
           .Replace("<", "&lt;")
           .Replace(">", "&gt;")
           .Replace("\"", "&quot;")
           .Replace("'", "&#39;");
}
