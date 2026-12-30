using System.Security.Cryptography;
using System.Text;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Microsoft.AspNetCore.DataProtection;
using OtpNet;

namespace Crestacle.Bedrock.AspNetCore.Services;

public sealed class TotpService : IMfaService
{
    private const string ProtectorPurpose = "Bedrock.Totp.Secret";
    private const string TotpUsedKeyPrefix = "Bedrock:totp-used:";
    private static readonly TimeSpan ReplayWindow = TimeSpan.FromSeconds(90);

    private readonly IDataProtector _protector;
    private readonly IBedrockCache _cache;

    public TotpService(IDataProtectionProvider dataProtectionProvider, IBedrockCache cache)
    {
        _protector = dataProtectionProvider.CreateProtector(ProtectorPurpose);
        _cache = cache;
    }

    public (string secret, string qrUri) GenerateTotpSetup(string email, string issuer)
    {
        var secretBytes = new byte[20];
        RandomNumberGenerator.Fill(secretBytes);
        var base32Secret = Base32Encoding.ToString(secretBytes);

        var qrUri = $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(email)}" +
                    $"?secret={base32Secret}&issuer={Uri.EscapeDataString(issuer)}&digits=6&period=30";

        return (base32Secret, qrUri);
    }

    public string EncryptSecret(string plainSecret)
        => _protector.Protect(plainSecret);

    public string DecryptSecret(string encryptedSecret)
        => _protector.Unprotect(encryptedSecret);

    public async Task<bool> VerifyTotp(
        string encryptedSecret,
        string code,
        Guid? userId = null,
        CancellationToken ct = default)
    {
        // Without userId there's no anti-replay cache key to guard at all -- just verify.
        if (!userId.HasValue)
            return VerifyTotpCode(encryptedSecret, code);

        var cacheKey = TotpUsedKeyPrefix + userId.Value + ":" + code;

        // The check-then-set below (ExistsAsync then SetAsync, no atomicity between them) is not
        // atomic on its own: N concurrent VerifyTotp calls for the SAME userId+code (an attacker
        // who intercepted one valid code replaying it concurrently -- exactly the scenario this
        // cache exists to stop) can all read "not used yet" before any of them writes the used
        // marker, letting every one of them succeed. Confirmed live: 20 of 20 concurrent calls
        // with the same valid code succeeded. TryAcquireLockAsync/ReleaseLockAsync (the same
        // primitive OtpSendLimiter/StepUpAttemptLimiter already use) makes the whole
        // check-verify-set sequence atomic across concurrent callers instead.
        var lockKey = $"Bedrock:totp-verify-lock:{userId.Value}:{code}";
        var lockAcquired = false;
        for (var attempt = 0; attempt < 20 && !lockAcquired; attempt++)
        {
            lockAcquired = await _cache.TryAcquireLockAsync(lockKey, TimeSpan.FromSeconds(5), ct);
            if (!lockAcquired)
                await Task.Delay(25, ct);
        }

        // Fail closed, not open: a replayed code is exactly what this guard exists to catch, so
        // an unobtainable lock must be treated as "invalid", not as "let it through unchecked".
        if (!lockAcquired)
            return false;

        try
        {
            if (await _cache.ExistsAsync(cacheKey, ct))
                return false;

            var valid = VerifyTotpCode(encryptedSecret, code);

            if (valid)
                await _cache.SetAsync(cacheKey, "1", ReplayWindow, ct);

            return valid;
        }
        finally
        {
            await _cache.ReleaseLockAsync(lockKey, ct);
        }
    }

    private bool VerifyTotpCode(string encryptedSecret, string code)
    {
        try
        {
            var plain = _protector.Unprotect(encryptedSecret);
            var secretBytes = Base32Encoding.ToBytes(plain);
            var totp = new Totp(secretBytes);
            return totp.VerifyTotp(code, out _, new VerificationWindow(1, 1));
        }
        catch
        {
            return false;
        }
    }

    public IReadOnlyList<string> GenerateRecoveryCodes(int count = 10)
    {
        var codes = new List<string>(count);
        for (var i = 0; i < count; i++)
        {
            var bytes = RandomNumberGenerator.GetBytes(20);
            codes.Add(Convert.ToHexString(bytes).ToLowerInvariant());
        }
        return codes.AsReadOnly();
    }

    public bool VerifyRecoveryCode(string code, string hash)
    {
        var inputHash = SHA256.HashData(Encoding.UTF8.GetBytes(code));
        var storedHash = Convert.FromHexString(hash);
        return CryptographicOperations.FixedTimeEquals(inputHash, storedHash);
    }
}
