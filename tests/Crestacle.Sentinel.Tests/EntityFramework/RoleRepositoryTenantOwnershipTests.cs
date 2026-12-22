using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Exceptions;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for the tenant-ownership check propagated to RoleRepository's
/// permission-mutation and role-metadata methods. UserRepository.AddRoleAsync already enforced
/// this (see UserRepositoryAddRoleAsyncTests), but GetRoleTypeAsync, RequiresDualApprovalAsync,
/// AddPermissionAsync, and RemovePermissionAsync did not -- a tenant-A actor holding only
/// Role.Update could mutate an arbitrary tenant-B-only role's permissions by guessing/enumerating
/// its GUID, and RequiresDualApprovalAsync's unfiltered answer let a foreign-tenant role with
/// RequiresDualApproval=true bypass AddRoleAsync's ownership check entirely via the pending-
/// approval flow (see PendingAssignmentRepositoryTenantOwnershipTests).
/// </summary>
public sealed class RoleRepositoryTenantOwnershipTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static RoleRepository BuildRepo(TestAuthDbContext ctx, string? tenantId)
        => BuildRepo(ctx, tenantId, out _);

    private static RoleRepository BuildRepo(TestAuthDbContext ctx, string? tenantId, out IPermissionCache cache)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("test-actor");
        cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(tenantId);
        var conflictRepo = Substitute.For<IPermissionConflictRepository>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<RoleRepository>();

        return new RoleRepository(ctx, actor, cache, tenantContext, conflictRepo, logger);
    }

    [Fact]
    public async Task AddPermissionAsync_RoleBelongsToADifferentTenant_ThrowsNotFound()
    {
        await using var ctx = BuildContext();
        var foreignRole = Role.Create("TenantBOnly", "Tenant B Only", RoleType.Default, tenantId: "tenant-b");
        ctx.Roles.Add(foreignRole);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        var act = async () => await repo.AddPermissionAsync(foreignRole.Id, "Permission.Invoice.Read");

        await act.Should().ThrowAsync<SentinelNotFoundException>(
            "a tenant-a actor must not be able to mutate a tenant-b-only role's permissions");
        (await ctx.RolePermissions.AnyAsync(rp => rp.RoleId == foreignRole.Id)).Should().BeFalse();
    }

    [Fact]
    public async Task AddPermissionAsync_RoleBelongsToTheSameTenant_Succeeds()
    {
        await using var ctx = BuildContext();
        var ownRole = Role.Create("TenantAOwn", "Tenant A Own", RoleType.Default, tenantId: "tenant-a");
        ctx.Roles.Add(ownRole);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        await repo.AddPermissionAsync(ownRole.Id, "Permission.Invoice.Read");

        (await ctx.RolePermissions.AnyAsync(rp => rp.RoleId == ownRole.Id && rp.RemovedOn == null))
            .Should().BeTrue();
    }

    [Fact]
    public async Task RemovePermissionAsync_RoleBelongsToADifferentTenant_DoesNotRemoveAnything()
    {
        await using var ctx = BuildContext();
        var foreignRole = Role.Create("TenantBOnly", "Tenant B Only", RoleType.Default, tenantId: "tenant-b");
        var permission = Permission.Create(new("Invoice", "Read", "Finance", ""));
        ctx.Roles.Add(foreignRole);
        ctx.Permissions.Add(permission);
        ctx.RolePermissions.Add(new RolePermission
        {
            RoleId = foreignRole.Id, PermissionId = permission.Id, CreatedOn = DateTime.UtcNow, TenantId = "tenant-b",
        });
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        await repo.RemovePermissionAsync(foreignRole.Id, permission.Id);

        (await ctx.RolePermissions.AnyAsync(rp => rp.RoleId == foreignRole.Id && rp.RemovedOn == null))
            .Should().BeTrue("a tenant-a actor must not be able to remove a tenant-b-only role's permission");
    }

    [Fact]
    public async Task GetRoleTypeAsync_RoleBelongsToADifferentTenant_ReturnsNull()
    {
        await using var ctx = BuildContext();
        var foreignRole = Role.Create("TenantBInternal", "Tenant B Internal", RoleType.Internal, tenantId: "tenant-b");
        ctx.Roles.Add(foreignRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        var result = await repo.GetRoleTypeAsync(foreignRole.Id);

        result.Should().BeNull(
            "a foreign-tenant role must be invisible here too, not leak its Type to a caller with no business knowing it exists");
    }

    [Fact]
    public async Task RequiresDualApprovalAsync_RoleBelongsToADifferentTenant_ReturnsFalse()
    {
        await using var ctx = BuildContext();
        var foreignRole = Role.Create("TenantBDualApproval", "Tenant B Dual Approval", RoleType.Default, tenantId: "tenant-b", requiresDualApproval: true);
        ctx.Roles.Add(foreignRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        var result = await repo.RequiresDualApprovalAsync(foreignRole.Id);

        result.Should().BeFalse(
            "a foreign-tenant role's RequiresDualApproval flag must not route it to the less-guarded " +
            "pending-approval flow -- returning false here sends it to AddRoleAsync's ownership check instead");
    }

    [Fact]
    public async Task RequiresDualApprovalAsync_GlobalRole_ReturnsTrueForAnyTenant()
    {
        await using var ctx = BuildContext();
        var globalRole = Role.Create("GlobalDualApproval", "Global Dual Approval", RoleType.Default, tenantId: null, requiresDualApproval: true);
        ctx.Roles.Add(globalRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        var result = await repo.RequiresDualApprovalAsync(globalRole.Id);

        result.Should().BeTrue("a global/shared role's flag must still be honored for any tenant");
    }

    [Fact]
    public async Task AddPermissionAsync_GlobalRoleHeldByATenantScopedUser_InvalidatesCacheUnderThatUsersOwnTenant()
    {
        // Regression: when a global (null-tenant) actor mutates a GLOBAL role's permissions, the
        // affected identities can span multiple different tenants. Invalidating under the
        // ACTOR's own tenant key (null) instead of each affected identity's OWN tenant left every
        // tenant-scoped holder's real cache entry -- keyed by ITS OWN tenant, per
        // UserPermissionRepository.GetPermissionsForUserAsync -- stale. On a permission grant from
        // a global role, that's merely a UX lag; on a REVOCATION it's a stale-PERMISSIVE
        // authorization hole.
        await using var ctx = BuildContext();
        var tenantAUser = User.Create("tenant-a-holder", "holder@tenant-a.test", tenantId: "tenant-a");
        var globalRole = Role.Create("GlobalRoleForCacheTest", "Global Role", RoleType.Default, tenantId: null);
        ctx.Users.Add(tenantAUser);
        ctx.Roles.Add(globalRole);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
        ctx.UserRoles.Add(new UserRole
        {
            Id = Guid.NewGuid(), UserId = tenantAUser.Id, RoleId = globalRole.Id,
            CreatedOn = DateTime.UtcNow, TenantId = "tenant-a",
        });
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, tenantId: null, out var cache);

        await repo.AddPermissionAsync(globalRole.Id, "Permission.Invoice.Read");

        await cache.Received(1).InvalidateUserAsync("tenant-a-holder", "tenant-a", Arg.Any<CancellationToken>());
        await cache.DidNotReceive().InvalidateUserAsync("tenant-a-holder", null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AddPermissionAsync_GlobalActorOnGlobalRole_NotBlockedByAnUnrelatedTenantsOwnConflictRule()
    {
        // Regression (round-18): HasConflictAsync filtered conflict RULES by the ACTING ACTOR's
        // ambient tenant (tenantId == null || pc.TenantId == tenantId || pc.TenantId == null) --
        // for a genuinely global actor (tenantId == null), that's trivially true for every row,
        // so a global actor adding a permission to a GLOBAL role picked up every OTHER tenant's
        // own private SoD rules too. Confirmed live: tenant-A's own (ordinarily-privileged,
        // Role.Update-gated) conflict rule between two permissions incorrectly blocked an
        // entirely unrelated global-admin action on a global role. Uses the REAL
        // PermissionConflictRepository (not the mock BuildRepo normally wires in), since the bug
        // is in that repository's own query, not in RoleRepository's ownership-check logic.
        await using var ctx = BuildContext();
        var readId    = "Permission.Invoice.Read";
        var approveId = "Permission.Invoice.Approve";
        var globalRole = Role.Create("Invoicer", "Invoicer", RoleType.Default, tenantId: null);
        ctx.Roles.Add(globalRole);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Approve", "Finance", "")));
        ctx.RolePermissions.Add(new RolePermission
        {
            RoleId = globalRole.Id, PermissionId = readId, CreatedOn = DateTime.UtcNow,
        });
        // Tenant "tenant-x" has its OWN private conflict rule -- nothing to do with this global role.
        ctx.PermissionConflicts.Add(PermissionConflict.Create(readId, approveId, "tenant-x-admin", tenantId: "tenant-x"));
        await ctx.SaveChangesAsync();

        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("global-admin");
        var cache = Substitute.For<IPermissionCache>();
        var globalTenantContext = Substitute.For<ITenantContext>();
        globalTenantContext.TenantId.Returns((string?)null);
        var realConflictRepo = new PermissionConflictRepository(ctx, actor, globalTenantContext);
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<RoleRepository>();
        var repo = new RoleRepository(ctx, actor, cache, globalTenantContext, realConflictRepo, logger);

        var act = async () => await repo.AddPermissionAsync(globalRole.Id, approveId);

        await act.Should().NotThrowAsync(
            "an unrelated tenant's own private SoD rule must never block a global-admin action on a global role");
    }
}
