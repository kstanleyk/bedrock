using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Services;

/// <summary>
/// Regression coverage for round-9's finding that the admin API has no multi-tenant isolation
/// of its own: BedrockAdminService now carries a defense-in-depth tenant-ownership check,
/// independent of BedrockContext's EF global query filter, on every admin mutation. This isn't
/// a fix for the filter itself (a direct repository-level test confirmed it already correctly
/// scopes queries whenever a real ITenantContext is registered) -- it's a second, redundant
/// enforcement point so a future repository change can't silently reopen cross-tenant admin
/// access with nothing else to catch it.
/// </summary>
public sealed class BedrockAdminServiceTenantTests
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    private static BedrockAdminService BuildService(UserCredential credential, string? actorTenantId)
    {
        var credentialRepo = Substitute.For<ICredentialRepository>();
        credentialRepo.GetByUserIdAsync(credential.UserId, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<UserCredential?>(credential));

        return new BedrockAdminService(
            credentialRepo,
            Substitute.For<IRecoveryCodeRepository>(),
            Substitute.For<IPasswordHistoryRepository>(),
            Substitute.For<IRefreshTokenService>(),
            Substitute.For<IAuditRepository>(),
            Substitute.For<IBedrockUnitOfWork>(),
            Substitute.For<IPasswordHasher>(),
            Substitute.For<IPasswordValidator>(),
            Options.Create(new BedrockOptions()),
            NullLogger<BedrockAdminService>.Instance,
            new FixedTenantContext(actorTenantId));
    }

    [Fact]
    public async Task LockUserAsync_ActorFromADifferentTenant_ThrowsNotFound()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "user@tenant-b.test", "hash", tenantId: "tenant-b");
        var service = BuildService(credential, actorTenantId: "tenant-a");

        var act = async () => await service.LockUserAsync(Guid.NewGuid(), credential.UserId);

        await act.Should().ThrowAsync<BedrockNotFoundException>(
            "a tenant-a admin must not be able to lock a tenant-b user, even though the row exists");
    }

    [Fact]
    public async Task GetUserAsync_ActorFromADifferentTenant_ThrowsNotFound()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "user2@tenant-b.test", "hash", tenantId: "tenant-b");
        var service = BuildService(credential, actorTenantId: "tenant-a");

        var act = async () => await service.GetUserAsync(credential.UserId);

        await act.Should().ThrowAsync<BedrockNotFoundException>();
    }

    [Fact]
    public async Task LockUserAsync_GlobalActor_CanLockAnyTenantsUser()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "user3@tenant-b.test", "hash", tenantId: "tenant-b");
        var service = BuildService(credential, actorTenantId: null); // global/super-admin

        var act = async () => await service.LockUserAsync(Guid.NewGuid(), credential.UserId);

        await act.Should().NotThrowAsync(
            "a global actor (no tenant context registered, or a true super-admin) must retain cross-tenant access");
    }

    [Fact]
    public async Task LockUserAsync_SameTenant_Succeeds()
    {
        var credential = UserCredential.Create(Guid.NewGuid(), "user4@tenant-a.test", "hash", tenantId: "tenant-a");
        var service = BuildService(credential, actorTenantId: "tenant-a");

        var act = async () => await service.LockUserAsync(Guid.NewGuid(), credential.UserId);

        await act.Should().NotThrowAsync();
    }
}
