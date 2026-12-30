namespace Crestacle.Bedrock.Core.Enumerations;

/// <summary>Strategy used to compute how long an account stays locked after repeated failed logins.</summary>
public enum LockoutMode
{
    /// <summary>Every lockout lasts exactly <see cref="Options.LockoutOptions.Duration"/>, regardless of repeat offenses.</summary>
    Fixed,

    /// <summary>
    /// Each repeat lockout cycle (without an intervening successful login) doubles the previous
    /// duration, starting from <see cref="Options.LockoutOptions.ProgressiveBaseDuration"/> and
    /// capped at <see cref="Options.LockoutOptions.ProgressiveMaxDuration"/>. Closes the mass
    /// account-lockout attack a short, known-email-driven <see cref="LockoutMode.Fixed"/> window
    /// enables — the first lockout a known-email attacker can force is brief, not a flat 15 minutes
    /// against every targeted account; only a sustained, repeated attack against the same account
    /// escalates toward the longer durations.
    /// </summary>
    Progressive
}
