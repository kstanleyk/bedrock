using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Extensions;
using Crestacle.Bedrock.Tests.Integration.Infrastructure;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Services;

/// <summary>
/// Regression coverage for round-10's finding: BedrockAuthController.Register never threaded a
/// tenant through, so every self-registered user ended up TenantId == null regardless of the
/// deployment being genuinely multi-tenant -- invisible to tenant-scoped admin isolation
/// (BedrockAdminService.EnsureSameTenant) and defeating docs/multi-tenancy.md's "automatic"
/// isolation promise for this entire account-creation path. RegisterAsync now defaults its
/// tenantId parameter to the ambient ITenantContext when the caller doesn't explicitly supply one.
/// </summary>
public sealed class CredentialServiceTenantTests : IDisposable
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly ICredentialService _service;

    private const string ValidPassword = "ValidP@ssword1!";

    public CredentialServiceTenantTests()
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

        _service = services.GetRequiredService<ICredentialService>();
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task RegisterAsync_NoExplicitTenantId_DefaultsToAmbientTenantContext()
    {
        var userId = Guid.NewGuid();

        await _service.RegisterAsync(userId, "selfreg@example.com", ValidPassword);

        var credential = _context.UserCredentials.IgnoreQueryFilters()
            .FirstOrDefault(c => c.UserId == userId);

        credential.Should().NotBeNull();
        credential!.TenantId.Should().Be("tenant-a",
            "self-registration must stamp the ambient tenant automatically, matching the " +
            "'you do not need to pass a tenant ID into every call' promise docs/multi-tenancy.md makes");
    }

    [Fact]
    public async Task RegisterAsync_ExplicitTenantId_OverridesTheAmbientContext()
    {
        var userId = Guid.NewGuid();

        await _service.RegisterAsync(userId, "explicit@example.com", ValidPassword, tenantId: "tenant-b");

        var credential = _context.UserCredentials.IgnoreQueryFilters()
            .FirstOrDefault(c => c.UserId == userId);

        credential.Should().NotBeNull();
        credential!.TenantId.Should().Be("tenant-b",
            "an explicitly-passed tenantId (e.g. an invitation's own stamped tenant) must win " +
            "over whatever the ambient context resolves to");
    }
}
