using Crestacle.Bedrock.Core.Enumerations;

namespace Crestacle.Bedrock.Core.Options;

/// <summary>Account lockout policy settings.</summary>
public sealed class LockoutOptions
{
    /// <summary>
    /// Number of consecutive failed login attempts that triggers a lockout. Default: 5.
    /// </summary>
    public int MaxFailedAttempts { get; set; } = 5;

    /// <summary>
    /// Duration of the lockout window when <see cref="Mode"/> is <see cref="LockoutMode.Fixed"/>
    /// (the default). Default: 15 minutes.
    /// </summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Maximum wrong-code attempts allowed against a single step-up challenge before it is
    /// invalidated outright (see <c>StepUpAttemptLimiter</c>/<c>StepUpService.VerifyAsync</c>).
    /// Default: 5.
    /// </summary>
    public int MaxStepUpVerifyAttempts { get; set; } = 5;

    /// <summary>
    /// Lockout duration strategy. Default: <see cref="LockoutMode.Fixed"/>, preserving existing
    /// behavior for every current consumer — set to <see cref="LockoutMode.Progressive"/> to opt
    /// in to escalating lockout durations instead of a flat <see cref="Duration"/> every time.
    /// </summary>
    public LockoutMode Mode { get; set; } = LockoutMode.Fixed;

    /// <summary>
    /// Duration of the first lockout cycle when <see cref="Mode"/> is
    /// <see cref="LockoutMode.Progressive"/>. Each subsequent cycle (without an intervening
    /// successful login) doubles the previous one, up to <see cref="ProgressiveMaxDuration"/>.
    /// Default: 1 minute.
    /// </summary>
    public TimeSpan ProgressiveBaseDuration { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Upper bound on the escalating duration in <see cref="LockoutMode.Progressive"/> mode, no
    /// matter how many repeat lockout cycles occur. Default: 24 hours.
    /// </summary>
    public TimeSpan ProgressiveMaxDuration { get; set; } = TimeSpan.FromHours(24);
}
