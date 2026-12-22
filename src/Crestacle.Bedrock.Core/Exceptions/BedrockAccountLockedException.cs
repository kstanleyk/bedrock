using Crestacle.Bedrock.Core;

namespace Crestacle.Bedrock.Core.Exceptions;

/// <summary>
/// Thrown when authentication is attempted against a locked account.
/// Maps to HTTP 423 Locked. The <see cref="LockoutEnd"/> value is used to
/// populate the <c>Retry-After</c> response header.
/// </summary>
public sealed class BedrockAccountLockedException : BedrockException
{
    /// <summary>UTC timestamp when the lockout expires.</summary>
    public DateTime LockoutEnd { get; }

    /// <summary>
    /// True when the lockout was set by an administrator (<see cref="Entities.UserCredential.AdminLock"/>)
    /// rather than the automatic timed lockout. Exposed for callers that need to distinguish the
    /// two server-side (e.g. logging/metrics) — <c>Message</c> is deliberately identical either
    /// way (see the constructor's remarks) and must never be used to make that distinction
    /// visible to the caller.
    /// </summary>
    public bool IsAdminLocked { get; }

    /// <remarks>
    /// The message is the same generic text regardless of <see cref="IsAdminLocked"/>, and never
    /// interpolates <see cref="LockoutEnd"/> -- originally it did for a timed lockout (while still
    /// hiding admin locks' 100-year-out sentinel), but that let a caller trivially distinguish an
    /// admin lock from a timed one by the response body alone, with no timing analysis needed,
    /// directly undermining the <c>Retry-After</c> header's own cap on the same distinction (see
    /// <c>BedrockExceptionMiddleware.MaxRetryAfterSeconds</c>). A caller that wants an approximate
    /// wait time for a genuine timed lockout should use the (also capped) <c>Retry-After</c> header.
    /// </remarks>
    public BedrockAccountLockedException(DateTime lockoutEnd, bool isAdminLocked = false)
        : base("Account is locked.", BedrockErrorCodes.AccountLocked)
    {
        LockoutEnd = lockoutEnd;
        IsAdminLocked = isAdminLocked;
    }

    /// <summary>
    /// Constructs the exception for a suspended/anonymized account (<see cref="Entities.UserCredential.IsSuspended"/>)
    /// rather than a timed/admin lockout -- same generic message and <see cref="IsAdminLocked"/>
    /// treatment (so a caller can't distinguish "locked" from "suspended" either, for the same
    /// reason it can't distinguish admin-locked from timed-locked), using the same 100-year-out
    /// sentinel convention as <see cref="Entities.UserCredential.AdminLock"/> so every caller that
    /// already knows how to handle an admin lock (cap <c>Retry-After</c>, never surface the raw
    /// date) handles this identically with no separate branch.
    /// </summary>
    public static BedrockAccountLockedException ForSuspendedAccount()
        => new(DateTime.UtcNow.AddYears(100), isAdminLocked: true);
}
