using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Services;

/// <summary>
/// Regression coverage for round-11's finding: ApiKeyService.CreateAsync had no ITenantContext
/// dependency at all, so every API key's TenantId was always null -- ApiKeyAuthenticationMiddleware
/// only adds a tenant_id claim when the key actually has one, so BedrockContext's EF global query
/// filter became a complete no-op for every request authenticated via that key, collapsing
/// tenant isolation across every tenant-filtered entity for the whole duration of that request.
/// </summary>
public sealed class ApiKeyServiceTenantTests
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private static ApiKeyService BuildService(string? tenantId, out IApiKeyRepository apiKeyRepo, out IAuditRepository auditRepo)
    {
        apiKeyRepo = Substitute.For<IApiKeyRepository>();
        auditRepo = Substitute.For<IAuditRepository>();
        var unitOfWork = Substitute.For<IBedrockUnitOfWork>();
        var credentialRepo = Substitute.For<ICredentialRepository>();
        credentialRepo.GetByUserIdAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>())
            .Returns(ci => UserCredential.Create(ci.Arg<Guid>(), "apikey-owner@example.com", "hash"));

        return new ApiKeyService(
            apiKeyRepo,
            credentialRepo,
            auditRepo,
            unitOfWork,
            NullLogger<ApiKeyService>.Instance,
            new FixedTenantContext(tenantId));
    }

    [Fact]
    public async Task CreateAsync_WithAmbientTenant_StampsTheNewKeyWithThatTenant()
    {
        var service = BuildService("tenant-a", out var apiKeyRepo, out _);
        ApiKey? captured = null;
        await apiKeyRepo.AddAsync(Arg.Do<ApiKey>(k => captured = k), Arg.Any<CancellationToken>());

        await service.CreateAsync(Guid.NewGuid(), "my key", "127.0.0.1");

        captured.Should().NotBeNull();
        captured!.TenantId.Should().Be("tenant-a",
            "without this, every API key is tenant-less regardless of the ambient deployment's tenant");
    }

    [Fact]
    public async Task CreateAsync_WithAmbientTenant_AuditEntryStampedWithThatTenant()
    {
        var service = BuildService("tenant-a", out _, out var auditRepo);
        AuditEntry? captured = null;
        await auditRepo.AddAsync(Arg.Do<AuditEntry>(e => captured = e), Arg.Any<CancellationToken>());

        await service.CreateAsync(Guid.NewGuid(), "my key", "127.0.0.1");

        captured.Should().NotBeNull();
        captured!.TenantId.Should().Be("tenant-a");
    }

    [Fact]
    public async Task CreateAsync_SuspendedAccount_ThrowsAccountLockedAndDoesNotCreateAKey()
    {
        // Regression (round-17): ApiKeyService had no ICredentialRepository dependency at all
        // and so couldn't check lockout/suspension, unlike every other credential-issuing path --
        // a suspended account could still mint a brand-new, durable API key.
        var apiKeyRepo = Substitute.For<IApiKeyRepository>();
        var auditRepo = Substitute.For<IAuditRepository>();
        var unitOfWork = Substitute.For<IBedrockUnitOfWork>();
        var credentialRepo = Substitute.For<ICredentialRepository>();
        var userId = Guid.NewGuid();
        var suspended = UserCredential.Create(userId, "apikey-suspended@example.com", "hash");
        suspended.Suspend();
        credentialRepo.GetByUserIdAsync(userId, Arg.Any<CancellationToken>()).Returns(suspended);

        var service = new ApiKeyService(
            apiKeyRepo, credentialRepo, auditRepo, unitOfWork,
            NullLogger<ApiKeyService>.Instance, new FixedTenantContext(null));

        var act = async () => await service.CreateAsync(userId, "my key", "127.0.0.1");

        await act.Should().ThrowAsync<Crestacle.Bedrock.Core.Exceptions.BedrockAccountLockedException>();
        await apiKeyRepo.DidNotReceive().AddAsync(Arg.Any<ApiKey>(), Arg.Any<CancellationToken>());
    }
}
