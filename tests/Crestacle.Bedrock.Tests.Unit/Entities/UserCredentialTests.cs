using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Options;
using FluentAssertions;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Entities;

public sealed class UserCredentialTests
{
    private static UserCredential CreateCredential()
        => UserCredential.Create(Guid.NewGuid(), "user@example.com", "hash");

    [Fact]
    public void AdminLock_SetsIsAdminLockedFlag_AlongsideTheLockoutEndSentinel()
    {
        var credential = CreateCredential();

        credential.AdminLock();

        credential.IsAdminLocked.Should().BeTrue();
        credential.IsLockedOut().Should().BeTrue();
        credential.LockoutEnd.Should().NotBeNull();
        credential.LockoutEnd!.Value.Should().BeAfter(DateTime.UtcNow.AddYears(50));
    }

    [Fact]
    public void AdminUnlock_ClearsIsAdminLockedFlag_AlongsideTheLockoutEnd()
    {
        var credential = CreateCredential();
        credential.AdminLock();

        credential.AdminUnlock();

        credential.IsAdminLocked.Should().BeFalse();
        credential.IsLockedOut().Should().BeFalse();
        credential.LockoutEnd.Should().BeNull();
    }

    [Fact]
    public void SetPassword_AfterExpirePassword_ClearsPasswordExpiresAt()
    {
        // Regression: ExpirePassword sets PasswordExpiresAt, and nothing else ever cleared it
        // back to null -- once login enforcement started checking IsPasswordExpired(), setting
        // a brand-new password (self-service reset, forgot-password, or a second admin reset)
        // could never actually un-expire the account, permanently locking it out of every
        // password-based login with no recovery path.
        var credential = CreateCredential();
        credential.ExpirePassword();
        credential.IsPasswordExpired().Should().BeTrue();

        credential.SetPassword("new-hash");

        credential.IsPasswordExpired().Should().BeFalse();
        credential.PasswordExpiresAt.Should().BeNull();
    }

    private static readonly LockoutOptions FixedOptions = new()
    {
        MaxFailedAttempts = 5,
        Duration = TimeSpan.FromMinutes(15),
        Mode = LockoutMode.Fixed
    };

    [Fact]
    public void RecordFailedLogin_TimedLockout_DoesNotSetIsAdminLocked()
    {
        var credential = CreateCredential();

        for (var i = 0; i < 5; i++)
            credential.RecordFailedLogin(FixedOptions);

        credential.IsLockedOut().Should().BeTrue();
        credential.IsAdminLocked.Should().BeFalse();
    }

    [Fact]
    public void RecordFailedLogin_ResetsFailedAttemptCounterTheMomentItLocks()
    {
        var credential = CreateCredential();

        for (var i = 0; i < 5; i++)
            credential.RecordFailedLogin(FixedOptions);

        credential.FailedLoginAttempts.Should().Be(0,
            because: "the next lockout cycle should require a fresh MaxFailedAttempts failures, " +
                     "not immediately re-lock on the very next attempt once the current window expires");
    }

    [Fact]
    public void RecordFailedLogin_FixedMode_SameDurationAcrossRepeatLockoutCycles()
    {
        var credential = CreateCredential();

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(FixedOptions);
        var first = credential.LockoutEnd!.Value;

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(FixedOptions);
        var second = credential.LockoutEnd!.Value;

        (first - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(15), TimeSpan.FromSeconds(2));
        (second - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(15), TimeSpan.FromSeconds(2),
            because: "Fixed mode must not escalate across repeat cycles — only Progressive mode does");
    }

    [Fact]
    public void RecordFailedLogin_ProgressiveMode_DoublesDurationEachRepeatLockoutCycle()
    {
        var credential = CreateCredential();
        var options = new LockoutOptions
        {
            MaxFailedAttempts = 5,
            Mode = LockoutMode.Progressive,
            ProgressiveBaseDuration = TimeSpan.FromMinutes(1),
            ProgressiveMaxDuration = TimeSpan.FromHours(24)
        };

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(options);
        (credential.LockoutEnd!.Value - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(2),
            because: "the first lockout cycle must use the short base duration, not a flat long window");

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(options);
        (credential.LockoutEnd!.Value - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(2), TimeSpan.FromSeconds(2));

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(options);
        (credential.LockoutEnd!.Value - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(4), TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void RecordFailedLogin_ProgressiveMode_CapsAtConfiguredMaxDuration()
    {
        var credential = CreateCredential();
        var options = new LockoutOptions
        {
            MaxFailedAttempts = 5,
            Mode = LockoutMode.Progressive,
            ProgressiveBaseDuration = TimeSpan.FromMinutes(1),
            ProgressiveMaxDuration = TimeSpan.FromMinutes(5)
        };

        // 6 repeat cycles would double past the cap (1, 2, 4, 8, 16, 32 minutes) if uncapped.
        for (var cycle = 0; cycle < 6; cycle++)
            for (var i = 0; i < 5; i++)
                credential.RecordFailedLogin(options);

        (credential.LockoutEnd!.Value - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void RecordSuccessfulLogin_ClearsIsAdminLocked_AsDefenseInDepth()
    {
        var credential = CreateCredential();
        credential.AdminLock();

        credential.RecordSuccessfulLogin();

        credential.IsAdminLocked.Should().BeFalse();
        credential.LockoutEnd.Should().BeNull();
    }

    [Fact]
    public void RecordSuccessfulLogin_ResetsLockoutCycles()
    {
        var credential = CreateCredential();
        var options = new LockoutOptions
        {
            MaxFailedAttempts = 5,
            Mode = LockoutMode.Progressive,
            ProgressiveBaseDuration = TimeSpan.FromMinutes(1)
        };
        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(options);
        credential.LockoutCycles.Should().Be(1);

        credential.RecordSuccessfulLogin();
        credential.LockoutCycles.Should().Be(0,
            because: "a successful login should reset the escalation, not just the raw failed-attempt counter");

        for (var i = 0; i < 5; i++) credential.RecordFailedLogin(options);
        (credential.LockoutEnd!.Value - DateTime.UtcNow).Should().BeCloseTo(TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(2),
            because: "after a successful login reset the cycle count, the next lockout should start back at the base duration");
    }
}
