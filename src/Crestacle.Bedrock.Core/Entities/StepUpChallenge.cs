using Crestacle.Bedrock.Core.Enumerations;

namespace Crestacle.Bedrock.Core.Entities;

/// <summary>
/// Short-lived record for step-up re-authentication. Single-use enforced at the challenge level;
/// the step-up JWT embeds the <see cref="Id"/> as the <c>challenge_id</c> claim.
/// </summary>
public sealed class StepUpChallenge
{
    private StepUpChallenge() { }

    /// <summary>Primary key; embedded as <c>challenge_id</c> claim in the step-up JWT.</summary>
    public Guid Id { get; private set; }

    public Guid UserId { get; private set; }

    /// <summary>Verification method used for this step-up.</summary>
    public MfaMethod Method { get; private set; }

    /// <summary>SHA256 of the OTP code; null for TOTP (code verified on the fly).</summary>
    public string? CodeHash { get; private set; }

    public DateTime ExpiresAt { get; private set; }

    /// <summary>
    /// UTC timestamp when the minted step-up JWT was CONSUMED at a protected endpoint (set by
    /// <c>StepUpVerification</c>'s <c>[RequiresStepUp]</c> filter); null means not yet redeemed.
    /// Deliberately NOT set when the JWT is issued -- <see cref="VerifiedAt"/> covers that --
    /// otherwise a freshly-minted token could never pass the filter's own "not yet used" check.
    /// </summary>
    public DateTime? UsedAt { get; private set; }

    /// <summary>
    /// UTC timestamp when this challenge was successfully verified and its JWT minted; null
    /// means not yet verified. Distinct from <see cref="UsedAt"/> (JWT redemption): this is the
    /// actual "single-use enforced at the challenge level" gate this class's own doc comment
    /// describes -- once set, no further verification attempt against this challenge may mint
    /// another JWT, regardless of method or whether a fresh, independently-valid code is
    /// presented (e.g. the next TOTP time-step, or a newly-issued OTP code for the same purpose).
    /// </summary>
    public DateTime? VerifiedAt { get; private set; }

    /// <summary>IP address that initiated the step-up; max 45 chars.</summary>
    public string IpAddress { get; private set; } = string.Empty;

    public string? TenantId { get; private set; }
    public DateTime CreatedAt { get; private set; }

    /// <summary>Optimistic concurrency token.</summary>
    public byte[]? RowVersion { get; private set; }

    // -------------------------------------------------------------------------
    // Factory
    // -------------------------------------------------------------------------

    public static StepUpChallenge Create(
        Guid userId,
        MfaMethod method,
        string? codeHash,
        string ipAddress,
        DateTime expiresAt,
        string? tenantId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ipAddress);

        return new StepUpChallenge
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Method = method,
            CodeHash = codeHash,
            IpAddress = ipAddress,
            ExpiresAt = expiresAt,
            TenantId = tenantId,
            CreatedAt = DateTime.UtcNow
        };
    }

    // -------------------------------------------------------------------------
    // State methods
    // -------------------------------------------------------------------------

    /// <summary>Marks the challenge's JWT as consumed; called when it is redeemed at a protected endpoint.</summary>
    public void MarkUsed() => UsedAt = DateTime.UtcNow;

    /// <summary>Marks the challenge as successfully verified; called once, when its JWT is minted.</summary>
    public void MarkVerified() => VerifiedAt = DateTime.UtcNow;

    // -------------------------------------------------------------------------
    // Computed properties
    // -------------------------------------------------------------------------

    /// <summary>
    /// Returns true when the challenge has not yet been verified (no JWT minted for it yet),
    /// its JWT (if any) has not been redeemed, and it has not expired.
    /// </summary>
    public bool IsValid => VerifiedAt is null && UsedAt is null && DateTime.UtcNow < ExpiresAt;
}
