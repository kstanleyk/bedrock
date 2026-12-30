using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Caching;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>
/// Regression coverage for round-12's finding: SessionService.RevokeAllSessionsAsync wrote a
/// tenant-less SessionRevoked AuditEntry even though RevokeSessionAsync (its single-session
/// sibling) already correctly stamps from the session's own tenant -- the same cross-tenant
/// audit-log leak as RefreshTokenServiceTenantTests, via a different call path.
/// </summary>
public sealed class SessionServiceTenantTests : IDisposable
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly ICredentialService _credentials;
    private readonly ISessionService _sessionService;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly CapturingEmailSender _emailSender = new();

    private const string ValidPassword = "ValidP@ssword1!";

    public SessionServiceTenantTests()
    {
        var tenantContext = new FixedTenantContext("tenant-a");
        (_context, _connection) = DbContextFactory.Create(tenantContext);

        var services = new ServiceCollection()
            .AddLogging()
            .AddMemoryCache()
            .AddSingleton<IBedrockCache, MemoryBedrockCache>()
            .AddSingleton<ITenantContext>(tenantContext)
            .AddSingleton<BedrockContext>(_context)
            .AddSingleton<IEmailSender>(_emailSender)
            .AddBedrockEntityFramework<BedrockContext>()
            .AddBedrockAspNetCore(opts =>
            {
                opts.Jwt.SigningKey = "Bedrock-Integration-Test-Signing-Key-32B!";
                opts.Jwt.Issuer = "test";
                opts.Jwt.Audience = "test";
                opts.Password.MinLength = 12;
            })
            .BuildServiceProvider();

        _credentials = services.GetRequiredService<ICredentialService>();
        _sessionService = services.GetRequiredService<ISessionService>();
        _refreshTokenService = services.GetRequiredService<IRefreshTokenService>();
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task RevokeAllSessionsAsync_UserWithAnActiveSessionUnderAmbientTenant_AuditEntryStampedWithThatTenant()
    {
        const string email = "revoke-all-sessions-tenant@example.com";
        var userId = Guid.NewGuid();
        await _credentials.RegisterAsync(userId, email, ValidPassword, sendVerificationEmail: false);
        var credential = _context.UserCredentials.Single(c => c.UserId == userId);
        credential.ConfirmEmail();
        await _context.SaveChangesAsync();

        await _credentials.LoginFirstFactorAsync(email, ValidPassword, "127.0.0.1", "Agent/1.0", "fp1");
        // LoginFirstFactorAsync only verifies the password and returns a result -- it never
        // creates a Session/issues tokens itself (that's IssueAsync, called separately by the
        // controller after a Success result), so a real session must be created the same way.
        await _refreshTokenService.IssueAsync(userId, email, [], "127.0.0.1", "Agent/1.0", "fp1");

        await _sessionService.RevokeAllSessionsAsync(userId, "127.0.0.1");

        var entry = _context.AuditEntries.Single(a => a.UserId == userId && a.EventType == AuditEventType.SessionRevoked);
        entry.TenantId.Should().Be("tenant-a",
            "the active session's own tenant must be stamped, not left null");
    }

    [Fact]
    public async Task RevokeAllSessionsAsync_UserWithNoActiveSessions_AuditEntryStillStampedFromTheUsersOwnCredential()
    {
        // Regression (round 13): the round-12 fix only sourced the tenant from
        // activeSessions.FirstOrDefault()?.TenantId -- when the user has zero active sessions
        // (the last one already expired naturally, or "log out everywhere" is clicked again as
        // a precaution, both reachable via DELETE /sessions), that still evaluated to null,
        // leaking the event cross-tenant exactly as before. Must fall back to the user's own
        // credential, same as RefreshTokenService.RevokeAllAsync already does.
        const string email = "revoke-all-no-sessions-tenant@example.com";
        var userId = Guid.NewGuid();
        await _credentials.RegisterAsync(userId, email, ValidPassword, sendVerificationEmail: false);
        var credential = _context.UserCredentials.Single(c => c.UserId == userId);
        credential.ConfirmEmail();
        await _context.SaveChangesAsync();

        // Deliberately no login/IssueAsync call -- zero active sessions exist for this user.
        await _sessionService.RevokeAllSessionsAsync(userId, "127.0.0.1");

        var entry = _context.AuditEntries.Single(a => a.UserId == userId && a.EventType == AuditEventType.SessionRevoked);
        entry.TenantId.Should().Be("tenant-a",
            "with no active session to read a tenant from, the user's own credential must be the fallback");
    }
}
