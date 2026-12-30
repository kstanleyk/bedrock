using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>
/// Regression coverage for round-12's finding: RefreshTokenService.RevokeAllAsync wrote a
/// tenant-less SessionRevoked AuditEntry despite the user's own tenant being fetchable --
/// BedrockContext's query filter treats a null-tenant row as visible to EVERY tenant, so every
/// "all sessions revoked" event (password change, admin lock, account deletion, etc.) leaked
/// into every other tenant's own audit log view.
/// </summary>
public sealed class RefreshTokenServiceTenantTests : IDisposable
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly IRefreshTokenService _service;
    private readonly ICredentialService _credentials;

    private const string ValidPassword = "ValidP@ssword1!";

    public RefreshTokenServiceTenantTests()
    {
        var tenantContext = new FixedTenantContext("tenant-a");
        (_context, _connection) = DbContextFactory.Create(tenantContext);

        var services = new ServiceCollection()
            .AddLogging()
            .AddSingleton<ITenantContext>(tenantContext)
            .AddSingleton<BedrockContext>(_context)
            .AddBedrockEntityFramework<BedrockContext>()
            .AddBedrockAspNetCore(opts =>
            {
                opts.Jwt.SigningKey = "Bedrock-Integration-Test-Signing-Key-32B!";
                opts.Jwt.Issuer = "test";
                opts.Jwt.Audience = "test";
                opts.Password.MinLength = 12;
            })
            .BuildServiceProvider();

        _service = services.GetRequiredService<IRefreshTokenService>();
        _credentials = services.GetRequiredService<ICredentialService>();
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task RevokeAllAsync_UserUnderAmbientTenant_AuditEntryStampedWithThatTenant()
    {
        var userId = Guid.NewGuid();
        await _credentials.RegisterAsync(userId, "revoke-all-tenant@example.com", ValidPassword, sendVerificationEmail: false);

        await _service.RevokeAllAsync(userId, "127.0.0.1");

        var entry = _context.AuditEntries.Single(a => a.UserId == userId && a.EventType == AuditEventType.SessionRevoked);
        entry.TenantId.Should().Be("tenant-a",
            "the user's own tenant must be stamped, not left null, or this event leaks into every other tenant's audit view");
    }

    [Fact]
    public async Task IssueAsync_NoExplicitTenantId_StampsTheSessionAndRefreshTokenFromTheUsersOwnCredential()
    {
        // None of this library's own call sites (BedrockAuthController's three login paths,
        // InvitationService, PasskeyService, ExternalLoginService) ever pass tenantId
        // explicitly to IssueAsync -- without defaulting it here, EVERY session/refresh token
        // ever issued at login was permanently tenant-less regardless of the deployment being
        // genuinely multi-tenant, the single most common authentication path of all.
        var userId = Guid.NewGuid();
        await _credentials.RegisterAsync(userId, "issue-tenant@example.com", ValidPassword, sendVerificationEmail: false);

        await _service.IssueAsync(userId, "issue-tenant@example.com", [], "127.0.0.1", "Agent/1.0", "fp1");

        var session = _context.Sessions.Single(s => s.UserId == userId);
        session.TenantId.Should().Be("tenant-a");

        var refreshToken = _context.RefreshTokens.Single(t => t.UserId == userId);
        refreshToken.TenantId.Should().Be("tenant-a");
    }
}
