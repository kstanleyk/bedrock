using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure.Postgres;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers.Postgres;

/// <summary>
/// Regression coverage discovered during the pentest-hardening-plan.md completion smoke pass:
/// <see cref="PostgresConcurrencyTests"/> proves the underlying Postgres `xmin` concurrency
/// mechanism works, but loads entities via a tracked DbContext query directly
/// (<c>db.RefreshTokens.FirstAsync(...)</c>), never going through the actual production code
/// path -- <c>RefreshTokenRepository.GetByHashAsync</c>/<c>StepUpChallengeRepository.GetByIdAsync</c>
/// (both <c>AsNoTracking</c>) followed by the repository's own <c>UpdateAsync</c>. That path had a
/// real, deterministic bug: re-attaching a never-tracked entity via a blanket
/// <c>_context.RefreshTokens.Update(token)</c> compares the shadow <c>xmin</c> concurrency token
/// against its CLR default rather than the row's real value, so EVERY first, uncontended update
/// failed with <see cref="Crestacle.Bedrock.Core.Exceptions.BedrockConcurrencyException"/> --
/// confirmed live against a real Postgres instance (not SQLite), where
/// <c>POST auth/refresh</c> 409'd on literally every call. Fixed by applying the same
/// tracked-stub-via-FindAsync pattern <c>SessionRepository</c>/<c>CredentialRepository</c>
/// already used. These tests exercise the real repository methods directly (not raw DbContext
/// queries) so this specific regression can't silently return.
/// </summary>
[Collection("Postgres")]
[Trait("Provider", "Postgres")]
public sealed class PostgresRepositoryUpdateTests
{
    [PostgresFact]
    public async Task RefreshTokenRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IRefreshTokenRepository>();

        var token = RefreshToken.Create(Guid.NewGuid(), "pg-repo-update-hash", DateTime.UtcNow.AddDays(7), "1.2.3.4");
        await repo.AddAsync(token);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        // The real production path: a fresh, AsNoTracking fetch (as RefreshTokenService.RefreshAsync
        // does via GetByHashAsync), mutate, then UpdateAsync -- no contention, no second writer.
        var fetched = await repo.GetByHashAsync("pg-repo-update-hash");
        fetched!.Revoke("1.2.3.4", "successor-hash");

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync " +
            "path must succeed -- it must not compare the shadow concurrency token against a stale " +
            "default value just because the entity was fetched AsNoTracking");
    }

    [PostgresFact]
    public async Task StepUpChallengeRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IStepUpChallengeRepository>();

        var challenge = StepUpChallenge.Create(
            Guid.NewGuid(), MfaMethod.Totp, codeHash: null, "1.2.3.4", DateTime.UtcNow.AddMinutes(5));
        await repo.AddAsync(challenge);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        // The real production path: a fresh, AsNoTracking fetch (as RequiresStepUpAttribute does
        // via GetByIdAsync), mutate, then UpdateAsync -- no contention, no second writer.
        var fetched = await repo.GetByIdAsync(challenge.Id);
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByIdAsync+UpdateAsync " +
            "path must succeed -- without this fix, a first-time, never-contended step-up " +
            "consumption would be wrongly reported as \"already used\"");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Round-16 regressions: the identical bug, confirmed to also affect 8 more
    // repositories that all shared the exact same buggy UpdateAsync shape --
    // EmailChangeTokenRepository, EmailVerificationTokenRepository,
    // PasswordResetTokenRepository, OtpCodeRepository, MfaChallengeRepository,
    // MagicLinkTokenRepository, RecoveryCodeRepository, InvitationRepository --
    // plus PasskeyCredentialRepository, which had NO concurrency token at all
    // (a distinct, lower-severity gap: see the PasskeyCredential tests below).
    // ──────────────────────────────────────────────────────────────────────────

    [PostgresFact]
    public async Task EmailChangeTokenRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IEmailChangeTokenRepository>();

        var token = EmailChangeToken.Create(Guid.NewGuid(), "pg-ect-hash", "new@example.com", DateTime.UtcNow.AddHours(1));
        await repo.AddAsync(token);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync("pg-ect-hash");
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task EmailVerificationTokenRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IEmailVerificationTokenRepository>();

        var token = EmailVerificationToken.Create(Guid.NewGuid(), "pg-evt-hash", DateTime.UtcNow.AddHours(1));
        await repo.AddAsync(token);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync("pg-evt-hash");
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task PasswordResetTokenRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IPasswordResetTokenRepository>();

        var token = PasswordResetToken.Create(Guid.NewGuid(), "pg-prt-hash", DateTime.UtcNow.AddHours(1));
        await repo.AddAsync(token);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync("pg-prt-hash");
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task OtpCodeRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IOtpCodeRepository>();

        var userId = Guid.NewGuid();
        var code = OtpCode.Create(userId, OtpPurpose.Login, "pg-otp-hash", DateTime.UtcNow.AddMinutes(10));
        await repo.AddAsync(code);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetActiveByUserAndPurposeAsync(userId, OtpPurpose.Login);
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetActiveByUserAndPurposeAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task MfaChallengeRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IMfaChallengeRepository>();

        var challenge = MfaChallenge.Create(
            Guid.NewGuid(), MfaMethod.Totp, codeHash: null, "1.2.3.4", "ua", DateTime.UtcNow.AddMinutes(5));
        await repo.AddAsync(challenge);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByIdAsync(challenge.Id);
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByIdAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task MagicLinkTokenRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IMagicLinkTokenRepository>();

        var token = MagicLinkToken.Create(Guid.NewGuid(), "pg-mlt-hash", DateTime.UtcNow.AddMinutes(15));
        await repo.AddAsync(token);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync("pg-mlt-hash");
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task RecoveryCodeRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IRecoveryCodeRepository>();

        var userId = Guid.NewGuid();
        var code = RecoveryCode.Create(userId, "pg-rc-hash");
        await repo.AddRangeAsync([code]);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync(userId, "pg-rc-hash");
        fetched!.MarkUsed();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task InvitationRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IInvitationRepository>();

        var invitation = Invitation.Create("pg-inv-hash", "invitee@example.com", null, null, DateTime.UtcNow.AddDays(7));
        await repo.AddAsync(invitation);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByHashAsync("pg-inv-hash");
        fetched!.Accept();

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended update through the repository's real GetByHashAsync+UpdateAsync path must succeed");
    }

    [PostgresFact]
    public async Task PasskeyCredentialRepository_UpdateAfterAsNoTrackingFetch_SingleUncontendedUpdateSucceeds()
    {
        // Distinct root cause from the 9 entities above: PasskeyCredential previously had NO
        // concurrency token at all, which meant CompleteAuthenticationAsync's cloned-authenticator
        // detection (reject if newSignCount <= storedSignCount) could be silently defeated by two
        // concurrent authentications both loading the same stale SignCount. Adding the token (to
        // close that gap) would by itself have reintroduced the SAME always-fails bug this whole
        // test class covers, since PasskeyCredentialRepository's UpdateAsync had the identical
        // naive-attach shape -- this test proves both the new token and its paired UpdateAsync
        // fix land together correctly.
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IPasskeyCredentialRepository>();

        var credential = PasskeyCredential.Create(Guid.NewGuid(), "pg-passkey-cred-id"u8.ToArray(), [1, 2, 3], signCount: 1);
        await repo.AddAsync(credential);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByCredentialIdAsync("pg-passkey-cred-id"u8.ToArray());
        fetched!.UpdateUsage(2);

        var act = async () =>
        {
            await repo.UpdateAsync(fetched);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended authentication must succeed -- adding the anti-clone " +
            "concurrency token must not break every ordinary, uncontested passkey login");
    }

    [PostgresFact]
    public async Task PasskeyCredentialRepository_DeleteAfterAsNoTrackingFetch_SingleUncontendedDeleteSucceeds()
    {
        using var server = new PostgresBedrockTestServer();
        var repo = server.Host.Services.GetRequiredService<IPasskeyCredentialRepository>();

        var credential = PasskeyCredential.Create(Guid.NewGuid(), "pg-passkey-del-id"u8.ToArray(), [1, 2, 3], signCount: 1);
        await repo.AddAsync(credential);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        var fetched = await repo.GetByIdAsync(credential.Id);

        var act = async () =>
        {
            await repo.DeleteAsync(fetched!);
            await server.DbContext.SaveChangesAsync();
        };

        await act.Should().NotThrowAsync(
            "a single, uncontended delete through the repository's real GetByIdAsync+DeleteAsync " +
            "path must succeed -- the new concurrency token must not break ordinary passkey removal");
    }

    [PostgresFact]
    public async Task PasskeyCredentialRepository_ConcurrentAuthenticationAgainstSameCredential_SecondUpdateThrowsConcurrencyException()
    {
        // Proves the anti-clone protection Finding 2 flagged as entirely missing now actually
        // works: two "authentications" against the same stored credential both load the same
        // SignCount, both pass the clone check, but only the first UPDATE may win. Needs TWO
        // genuinely independent DbContexts (not one context cleared in between) -- the repository's
        // UpdateAsync fetches the row's CURRENT state via FindAsync right before writing, so a
        // single shared context that re-fetches after the first commit would just see the
        // already-updated row and never reproduce the race at all.
        using var server = new PostgresBedrockTestServer();
        var repo1 = server.Host.Services.GetRequiredService<IPasskeyCredentialRepository>();

        var credential = PasskeyCredential.Create(Guid.NewGuid(), "pg-passkey-clone-id"u8.ToArray(), [1, 2, 3], signCount: 5);
        await repo1.AddAsync(credential);
        await server.DbContext.SaveChangesAsync();
        server.DbContext.ChangeTracker.Clear();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var provider2 = new ServiceCollection()
            .AddSingleton<BedrockContext>(db2)
            .AddBedrockEntityFramework<BedrockContext>()
            .BuildServiceProvider();
        var repo2 = provider2.GetRequiredService<IPasskeyCredentialRepository>();

        var first  = await repo1.GetByCredentialIdAsync("pg-passkey-clone-id"u8.ToArray());
        var second = await repo2.GetByCredentialIdAsync("pg-passkey-clone-id"u8.ToArray());

        first!.UpdateUsage(6);
        second!.UpdateUsage(7);

        // Both UpdateAsync calls (each internally re-fetches a tracked stub via FindAsync) must
        // happen BEFORE either SaveChangesAsync commits -- that's what makes this a genuine
        // concurrent conflict rather than a sequential stale-then-fresh read: both stubs capture
        // the SAME original xmin, since neither writer has persisted yet at the point the other
        // reads.
        await repo1.UpdateAsync(first);
        await repo2.UpdateAsync(second);

        await server.DbContext.SaveChangesAsync();
        var act = async () => await db2.SaveChangesAsync();

        await act.Should().ThrowAsync<Microsoft.EntityFrameworkCore.DbUpdateConcurrencyException>(
            "two concurrent authentications racing on the same credential must not both silently " +
            "succeed -- without a concurrency token, the loser's write would overwrite the winner's " +
            "with no detection at all");
    }
}
