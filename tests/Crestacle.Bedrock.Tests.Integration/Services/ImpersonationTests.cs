using System.IdentityModel.Tokens.Jwt;
using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>Read-only, audited impersonation (<see cref="ICredentialService.ImpersonateAsync"/>)
/// — mints a token for the TARGET's own identity, never the admin's, with an
/// <c>is_impersonation</c> marker the consuming application's own authorization layer enforces
/// read-only against; Bedrock itself has no read-only concept to enforce.</summary>
public sealed class ImpersonationTests : IDisposable
{
    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly ICredentialService _service;

    private const string ValidPassword = "ValidP@ssword1!";

    public ImpersonationTests()
    {
        (_context, _connection) = DbContextFactory.Create();

        var services = new ServiceCollection()
            .AddLogging()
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

        _service = services.GetRequiredService<ICredentialService>();
    }

    [Fact]
    public async Task ImpersonateAsync_IssuesATokenForTheTargetsOwnIdentity_NeverTheAdmins()
    {
        var adminId = Guid.NewGuid();
        await _service.RegisterAsync(adminId, "admin@example.com", ValidPassword, tenantId: "admin-tenant");
        var targetId = Guid.NewGuid();
        await _service.RegisterAsync(targetId, "target@example.com", ValidPassword, tenantId: "target-tenant");

        var descriptor = await _service.ImpersonateAsync(adminId, targetId, "203.0.113.5", "TestAgent/1.0");

        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(descriptor.AccessToken);
        jwt.Subject.Should().Be(targetId.ToString(), "the token's own subject must be the TARGET, never the admin");
        jwt.Claims.Single(c => c.Type == "tenant_id").Value.Should().Be("target-tenant");
        jwt.Claims.Single(c => c.Type == "impersonated_by").Value.Should().Be(adminId.ToString());
        jwt.Claims.Single(c => c.Type == "is_impersonation").Value.Should().Be("true");
    }

    [Fact]
    public async Task ImpersonateAsync_WritesAnAuditEntry_AgainstTheTargetWithTheAdminAsMetadata()
    {
        var adminId = Guid.NewGuid();
        await _service.RegisterAsync(adminId, "admin2@example.com", ValidPassword, tenantId: "t1");
        var targetId = Guid.NewGuid();
        await _service.RegisterAsync(targetId, "target2@example.com", ValidPassword, tenantId: "t1");

        await _service.ImpersonateAsync(adminId, targetId, "203.0.113.5", "TestAgent/1.0");

        var entry = _context.AuditEntries.Single(e => e.EventType == AuditEventType.ImpersonationStarted);
        entry.UserId.Should().Be(targetId);
        entry.Metadata.Should().Be(adminId.ToString());
    }

    [Fact]
    public async Task ImpersonateAsync_UnknownTarget_Throws()
    {
        var adminId = Guid.NewGuid();
        await _service.RegisterAsync(adminId, "admin3@example.com", ValidPassword);

        var act = () => _service.ImpersonateAsync(adminId, Guid.NewGuid(), "203.0.113.5", "TestAgent/1.0");

        await act.Should().ThrowAsync<BedrockValidationException>();
    }

    public void Dispose()
    {
        _connection.Dispose();
    }
}
