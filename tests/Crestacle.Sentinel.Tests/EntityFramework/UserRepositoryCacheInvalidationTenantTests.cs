using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for round-9's finding: UserRepository.AddRoleAsync/RemoveRoleAsync
/// invalidated the permission cache under the ACTING ACTOR's ambient tenant, not the tenant the
/// mutated grant actually belongs to. RoleRepository.AddPermissionAsync already had to fix this
/// exact bug class via AffectedIdentityIdsAsync (see RoleRepositoryTenantOwnershipTests'
/// "...InvalidatesCacheUnderThatUsersOwnTenant" test); these two methods never received the
/// equivalent fix. Concretely: a global actor (TenantId == null) revoking a tenant-A-scoped role
/// invalidated the (identity, null) cache key while the revoked user's own requests cache
/// permissions under (identity, "tenant-a") -- leaving the just-revoked permission active from
/// cache for up to PermissionCacheTtl. The mirror-image gap on the grant side under-invalidates
/// (not a security hole, but a real functional bug) rather than over-invalidates.
/// </summary>
public sealed class UserRepositoryCacheInvalidationTenantTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static UserRepository BuildRepo(TestAuthDbContext ctx, string? actorTenantId, IPermissionCache cache)
    {
        var actor = Substitute.For<ICurrentActor>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(actorTenantId);
        var eventPublisher = Substitute.For<ISentinelEventPublisher>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<UserRepository>();

        return new UserRepository(ctx, actor, cache, tenantContext, eventPublisher, logger);
    }

    [Fact]
    public async Task AddRoleAsync_GlobalActorGrantingATenantOwnedRole_InvalidatesCacheUnderTheRolesTenant()
    {
        await using var ctx = BuildContext();

        var user = User.Create("identity-grant-cache", "user@tenant-a.test", tenantId: "tenant-a");
        var tenantARole = Role.Create("TenantARole", "Tenant A Role", RoleType.Default, tenantId: "tenant-a");
        ctx.Users.Add(user);
        ctx.Roles.Add(tenantARole);
        await ctx.SaveChangesAsync();

        var cache = Substitute.For<IPermissionCache>();
        var repo = BuildRepo(ctx, actorTenantId: null, cache); // global actor

        await repo.AddRoleAsync(user.Id, tenantARole.Id);

        await cache.Received(1).InvalidateUserAsync(user.IdentityId, "tenant-a", Arg.Any<CancellationToken>());
        await cache.DidNotReceive().InvalidateUserAsync(user.IdentityId, null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RemoveRoleAsync_GlobalActorRevokingATenantScopedRow_InvalidatesCacheUnderTheRowsTenant()
    {
        await using var ctx = BuildContext();

        var user = User.Create("identity-revoke-cache", "user@tenant-a.test", tenantId: "tenant-a");
        var tenantARole = Role.Create("TenantARole2", "Tenant A Role 2", RoleType.Default, tenantId: "tenant-a");
        ctx.Users.Add(user);
        ctx.Roles.Add(tenantARole);
        ctx.UserRoles.Add(new UserRole
        {
            Id        = Guid.NewGuid(),
            UserId    = user.Id,
            RoleId    = tenantARole.Id,
            CreatedOn = DateTime.UtcNow,
            TenantId  = "tenant-a",
        });
        await ctx.SaveChangesAsync();

        var cache = Substitute.For<IPermissionCache>();
        var repo = BuildRepo(ctx, actorTenantId: null, cache); // global actor revoking

        await repo.RemoveRoleAsync(user.Id, tenantARole.Id);

        await cache.Received(1).InvalidateUserAsync(user.IdentityId, "tenant-a", Arg.Any<CancellationToken>());
        await cache.DidNotReceive().InvalidateUserAsync(user.IdentityId, null, Arg.Any<CancellationToken>());
    }
}
