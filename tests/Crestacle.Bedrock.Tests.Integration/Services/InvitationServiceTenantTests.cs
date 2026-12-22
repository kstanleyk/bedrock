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
/// Regression coverage for round-10's finding: InvitationService.CreateInvitationAsync never
/// stamped a tenant onto the Invitation it created, so AcceptInvitationAsync's downstream
/// RegisterAsync call always produced a TenantId == null UserCredential regardless of which
/// tenant the inviting admin was acting under. CreateInvitationAsync now stamps the ambient
/// ITenantContext onto the Invitation, and AcceptInvitationAsync propagates that invitation's
/// own tenant into RegisterAsync explicitly (not whatever the unauthenticated acceptor's own
/// ambient context might resolve to, since they have no session/claims yet).
/// </summary>
public sealed class InvitationServiceTenantTests : IDisposable
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private readonly TestBedrockContext _context;
    private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
    private readonly IInvitationService _service;
    private readonly CapturingEmailSender _emailSender = new();

    private const string ValidPassword = "ValidP@ssword1!";
    private const string IpAddress = "127.0.0.1";
    private const string UserAgent = "test";

    public InvitationServiceTenantTests()
    {
        var tenantContext = new FixedTenantContext("tenant-a");
        (_context, _connection) = DbContextFactory.Create(tenantContext);

        var services = new ServiceCollection()
            .AddLogging()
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

        _service = services.GetRequiredService<IInvitationService>();
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task AcceptInvitationAsync_CreatedUnderATenant_NewUserStampedWithThatSameTenant()
    {
        const string inviteeEmail = "invitee@example.com";

        await _service.CreateInvitationAsync(Guid.NewGuid(), inviteeEmail, roleHint: null, IpAddress);

        var invitation = _context.Invitations.IgnoreQueryFilters()
            .Single(i => i.TargetEmail == inviteeEmail);
        invitation.TenantId.Should().Be("tenant-a",
            "the invitation itself must be stamped from the inviting admin's own ambient tenant");

        var rawToken = CapturingEmailSender.ExtractToken(_emailSender.LastBodyFor(inviteeEmail)!);
        await _service.AcceptInvitationAsync(rawToken, ValidPassword, IpAddress, UserAgent);

        var credential = _context.UserCredentials.IgnoreQueryFilters()
            .Single(c => c.Email == inviteeEmail);
        credential.TenantId.Should().Be("tenant-a",
            "the accepted invitation's own stamped tenant must carry through to the new user, " +
            "not whatever ambient tenant the (unauthenticated) acceptor's own request resolves to");
    }
}
