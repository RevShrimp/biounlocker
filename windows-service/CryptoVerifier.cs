using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace BioUnlock.Service;

public sealed record PendingChallenge(string ChallengeId, string NonceBase64, DateTimeOffset ExpiresAtUtc);

public sealed class CryptoVerifier
{
    private static readonly TimeSpan ChallengeTtl = TimeSpan.FromSeconds(30);
    private readonly ConcurrentDictionary<string, PendingChallenge> _challenges = new();

    public PendingChallenge CreateChallenge()
    {
        CleanupExpired();
        var id = Guid.NewGuid().ToString("N");
        var nonce = RandomNumberGenerator.GetBytes(32);
        var challenge = new PendingChallenge(id, Convert.ToBase64String(nonce), DateTimeOffset.UtcNow.Add(ChallengeTtl));
        _challenges[id] = challenge;
        return challenge;
    }

    /// <summary>
    /// Verifies a one-time ECDSA P-256 SHA-256 signature (ASN.1 DER format from Android Keystore).
    /// Consumes the challenge immediately to prevent replay attacks.
    /// </summary>
    public bool VerifyAndConsume(
        string challengeId,
        string deviceId,
        string signatureBase64,
        string publicKeySpkiBase64,
        out string reason)
    {
        CleanupExpired();

        if (!_challenges.TryRemove(challengeId, out var challenge))
        {
            reason = "Challenge not found or already used.";
            return false;
        }

        if (DateTimeOffset.UtcNow > challenge.ExpiresAtUtc)
        {
            reason = "Challenge expired.";
            return false;
        }

        try
        {
            var payload = Encoding.UTF8.GetBytes($"{challenge.ChallengeId}:{challenge.NonceBase64}:{deviceId}");
            var signature = Convert.FromBase64String(signatureBase64);
            var spki = Convert.FromBase64String(publicKeySpkiBase64);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);

            var valid = ecdsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            reason = valid ? "OK" : "Invalid cryptographic signature.";
            return valid;
        }
        catch (Exception ex)
        {
            reason = $"Signature verification error: {ex.Message}";
            return false;
        }
    }

    public static bool ValidatePublicKey(string publicKeySpkiBase64)
    {
        try
        {
            var spki = Convert.FromBase64String(publicKeySpkiBase64);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            return ecdsa.KeySize >= 256;
        }
        catch
        {
            return false;
        }
    }

    private void CleanupExpired()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _challenges)
        {
            if (kv.Value.ExpiresAtUtc < now)
                _challenges.TryRemove(kv.Key, out _);
        }
    }
}
