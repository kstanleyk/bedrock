using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Options;
using Crestacle.Bedrock.Tests.Integration.Infrastructure.Postgres;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers.Postgres;

/// <summary>
/// Regression coverage for docs/quality-roadmap.md D5: UserCredentialConfiguration /
/// SessionConfiguration / RefreshTokenConfiguration hardcode IsRowVersion(), which is a
/// genuine, DB-enforced optimistic-concurrency token only on SQL Server. On PostgreSQL, a
/// plain byte[] column has no database-level auto-update mechanism, so the "concurrency check"
/// was previously a silent no-op there -- two concurrent updates to the same row would both
/// succeed, the second silently overwriting the first, with no DbUpdateConcurrencyException
/// ever thrown. BedrockContext.OnModelCreating now auto-detects the Npgsql provider and maps
/// the real Postgres `xmin` system column as the concurrency token instead.
/// </summary>
[Collection("Postgres")]
[Trait("Provider", "Postgres")]
public sealed class PostgresConcurrencyTests
{
    [PostgresFact]
    public async Task UserCredential_ConcurrentUpdates_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var credential = UserCredential.Create(Guid.NewGuid(), "pg-concurrency@example.com", new string('x', 60));
        db1.UserCredentials.Add(credential);
        await db1.SaveChangesAsync();

        // Two independent DbContexts loading the SAME row, simulating two concurrent requests.
        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.UserCredentials.FirstAsync(c => c.Id == credential.Id);
        var copyInCtx2 = await db2.UserCredentials.FirstAsync(c => c.Id == credential.Id);

        var neverLocks = new LockoutOptions { MaxFailedAttempts = 99, Duration = TimeSpan.FromMinutes(1) };
        copyInCtx1.RecordFailedLogin(neverLocks);
        copyInCtx2.RecordFailedLogin(neverLocks);

        // First writer wins.
        await db1.SaveChangesAsync();

        // Second writer must be told its view of the row is stale -- the real, DB-enforced
        // concurrency check this fix exists to restore on PostgreSQL.
        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent updates to the same row must not both silently succeed on PostgreSQL");
    }

    [PostgresFact]
    public async Task Session_ConcurrentUpdates_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var session = Session.Create(
            Guid.NewGuid(), "hash", "fp", "1.2.3.4", "Agent/1.0",
            DateTime.UtcNow.AddDays(1));
        db1.Sessions.Add(session);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.Sessions.FirstAsync(s => s.Id == session.Id);
        var copyInCtx2 = await db2.Sessions.FirstAsync(s => s.Id == session.Id);

        copyInCtx1.Revoke("1.2.3.4");
        copyInCtx2.Revoke("5.6.7.8");

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>();
    }

    /// <summary>
    /// Regression coverage for docs/quality-roadmap.md D3: RefreshTokenService.RefreshAsync had
    /// no concurrency guard on the token it rotates. Two concurrent requests presenting the SAME
    /// valid refresh token could both pass the IsActive check (loaded in separate DbContexts,
    /// mirroring two concurrent HTTP requests) and both rotate before either write landed --
    /// double-issuing new tokens and defeating single-use rotation semantics. This test exercises
    /// the same underlying DB mechanism RefreshAsync now relies on (RefreshToken.RowVersion ->
    /// Postgres xmin): BedrockUnitOfWork.SaveChangesAsync already translates the resulting
    /// DbUpdateConcurrencyException into BedrockConcurrencyException (409), so the losing
    /// request fails cleanly instead of silently succeeding.
    /// </summary>
    [PostgresFact]
    public async Task RefreshToken_ConcurrentRotations_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var token = RefreshToken.Create(Guid.NewGuid(), "pg-refresh-race-hash", DateTime.UtcNow.AddDays(7), "1.2.3.4");
        db1.RefreshTokens.Add(token);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.RefreshTokens.FirstAsync(t => t.Id == token.Id);
        var copyInCtx2 = await db2.RefreshTokens.FirstAsync(t => t.Id == token.Id);

        // Simulates the two racing RefreshAsync calls each rotating the same token to a
        // different successor.
        copyInCtx1.Revoke("1.2.3.4", "successor-hash-a");
        copyInCtx2.Revoke("1.2.3.4", "successor-hash-b");

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent rotations of the same refresh token must not both silently succeed");
    }

    /// <summary>
    /// Regression coverage for docs/quality-roadmap.md D4: RequiresStepUpAttribute.OnAuthorizationAsync
    /// read the StepUpChallenge, checked UsedAt is not null, called MarkUsed(), then saved -- with
    /// no transaction or concurrency token. Two parallel requests with the same step-up JWT
    /// (loaded in separate per-request DbContexts) could both pass the used-check before either
    /// save committed, both marking the challenge used -- defeating single-use enforcement.
    /// StepUpChallenge.RowVersion -> Postgres xmin now makes the loser's save throw instead.
    /// </summary>
    [PostgresFact]
    public async Task StepUpChallenge_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var challenge = StepUpChallenge.Create(
            Guid.NewGuid(), MfaMethod.Totp, codeHash: null, "1.2.3.4", DateTime.UtcNow.AddMinutes(5));
        db1.StepUpChallenges.Add(challenge);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.StepUpChallenges.FirstAsync(c => c.Id == challenge.Id);
        var copyInCtx2 = await db2.StepUpChallenges.FirstAsync(c => c.Id == challenge.Id);

        // Simulates the two racing requests each marking the same challenge used.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same step-up challenge must not both silently succeed");
    }

    /// <summary>
    /// Regression coverage for the same D4-shaped TOCTOU, now closed on the sibling entities
    /// identified by the follow-up security audit: MfaChallenge, MagicLinkToken, OtpCode,
    /// RecoveryCode, EmailVerificationToken, EmailChangeToken, PasswordResetToken and
    /// Invitation had no optimistic-concurrency token, so two concurrent requests presenting
    /// the same code/token could both load the record, both pass its IsValid-style check, both
    /// call its MarkUsed()/Accept() method, and both save successfully -- e.g. minting two
    /// sessions from one MFA code, or two password resets from one reset token. Each entity now
    /// has a RowVersion mapped to the real Postgres xmin system column, exactly like
    /// StepUpChallenge above.
    /// </summary>
    [PostgresFact]
    public async Task MfaChallenge_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var challenge = MfaChallenge.Create(
            Guid.NewGuid(), MfaMethod.Totp, codeHash: null, "1.2.3.4", "Agent/1.0", DateTime.UtcNow.AddMinutes(5));
        db1.MfaChallenges.Add(challenge);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.MfaChallenges.FirstAsync(c => c.Id == challenge.Id);
        var copyInCtx2 = await db2.MfaChallenges.FirstAsync(c => c.Id == challenge.Id);

        // Simulates two racing VerifyMfaAsync calls presenting the same challenge token.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same MFA challenge must not both silently succeed");
    }

    [PostgresFact]
    public async Task MagicLinkToken_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var token = MagicLinkToken.Create(Guid.NewGuid(), "pg-magic-link-hash", DateTime.UtcNow.AddMinutes(15));
        db1.MagicLinkTokens.Add(token);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.MagicLinkTokens.FirstAsync(t => t.Id == token.Id);
        var copyInCtx2 = await db2.MagicLinkTokens.FirstAsync(t => t.Id == token.Id);

        // Simulates two racing VerifyMagicLinkAsync calls presenting the same link.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same magic-link token must not both silently succeed");
    }

    [PostgresFact]
    public async Task OtpCode_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var code = OtpCode.Create(Guid.NewGuid(), OtpPurpose.StepUp, "pg-otp-hash", DateTime.UtcNow.AddMinutes(5));
        db1.OtpCodes.Add(code);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.OtpCodes.FirstAsync(c => c.Id == code.Id);
        var copyInCtx2 = await db2.OtpCodes.FirstAsync(c => c.Id == code.Id);

        // Simulates two racing StepUpService.VerifyAsync calls presenting the same OTP code.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same OTP code must not both silently succeed");
    }

    [PostgresFact]
    public async Task RecoveryCode_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var code = RecoveryCode.Create(Guid.NewGuid(), "pg-recovery-hash");
        db1.RecoveryCodes.Add(code);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.RecoveryCodes.FirstAsync(c => c.Id == code.Id);
        var copyInCtx2 = await db2.RecoveryCodes.FirstAsync(c => c.Id == code.Id);

        // Simulates two racing VerifyMfaAsync calls presenting the same backup code.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same recovery code must not both silently succeed");
    }

    [PostgresFact]
    public async Task EmailVerificationToken_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var token = EmailVerificationToken.Create(Guid.NewGuid(), "pg-email-verify-hash", DateTime.UtcNow.AddHours(24));
        db1.EmailVerificationTokens.Add(token);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.EmailVerificationTokens.FirstAsync(t => t.Id == token.Id);
        var copyInCtx2 = await db2.EmailVerificationTokens.FirstAsync(t => t.Id == token.Id);

        // Simulates two racing ConfirmEmailAsync calls presenting the same verification link.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same email-verification token must not both silently succeed");
    }

    [PostgresFact]
    public async Task EmailChangeToken_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var token = EmailChangeToken.Create(
            Guid.NewGuid(), "pg-email-change-hash", "new@example.com", DateTime.UtcNow.AddHours(1));
        db1.EmailChangeTokens.Add(token);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.EmailChangeTokens.FirstAsync(t => t.Id == token.Id);
        var copyInCtx2 = await db2.EmailChangeTokens.FirstAsync(t => t.Id == token.Id);

        // Simulates two racing ConfirmEmailChangeAsync calls presenting the same link.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same email-change token must not both silently succeed");
    }

    [PostgresFact]
    public async Task PasswordResetToken_ConcurrentMarkUsed_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var token = PasswordResetToken.Create(Guid.NewGuid(), "pg-reset-hash", DateTime.UtcNow.AddHours(1));
        db1.PasswordResetTokens.Add(token);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.PasswordResetTokens.FirstAsync(t => t.Id == token.Id);
        var copyInCtx2 = await db2.PasswordResetTokens.FirstAsync(t => t.Id == token.Id);

        // Simulates two racing ResetPasswordAsync calls presenting the same reset link.
        copyInCtx1.MarkUsed();
        copyInCtx2.MarkUsed();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent uses of the same password-reset token must not both silently succeed");
    }

    [PostgresFact]
    public async Task Invitation_ConcurrentAccept_SecondSaveThrowsConcurrencyException()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var invitation = Invitation.Create(
            "pg-invitation-hash", "invitee@example.com", invitedByUserId: null, roleHint: null,
            DateTime.UtcNow.AddDays(7));
        db1.Invitations.Add(invitation);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var copyInCtx1 = await db1.Invitations.FirstAsync(i => i.Id == invitation.Id);
        var copyInCtx2 = await db2.Invitations.FirstAsync(i => i.Id == invitation.Id);

        // Simulates two racing AcceptInvitationAsync calls presenting the same invitation link.
        copyInCtx1.Accept();
        copyInCtx2.Accept();

        await db1.SaveChangesAsync();

        var act = async () => await db2.SaveChangesAsync();
        await act.Should().ThrowAsync<DbUpdateConcurrencyException>(
            "two concurrent accepts of the same invitation must not both silently succeed");
    }
}
