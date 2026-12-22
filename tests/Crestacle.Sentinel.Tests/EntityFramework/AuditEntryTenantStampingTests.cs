using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for round-10's finding: AddRoleAsync/RemoveRoleAsync (UserRepository) and
/// AddPermissionAsync/RemovePermissionAsync (RoleRepository) stamped their AuditEntry with the
/// ACTING ACTOR's own ambient tenant instead of the affected GRANT's own tenant -- even though
/// the same methods correctly re-derive and use the grant's own tenant for the UserRole/
/// RolePermission stamp and for cache invalidation. Since AuditRepository.GetAsync's own
/// documented convention treats a null-tenant row as visible to EVERY tenant (not just "no
/// tenant"), a global actor granting/revoking a tenant-A-owned role or permission produced a
/// null-tenant audit row that leaked into every OTHER tenant's audit view.
/// </summary>
public sealed class AuditEntryTenantStampingTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static ICurrentActor ActorWith(string identityId)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns(identityId);
        actor.IpAddress.Returns("127.0.0.1");
        actor.UserAgent.Returns("test");
        return actor;
    }

    private static UserRepository BuildUserRepo(TestAuthDbContext ctx, string? actorTenantId)
    {
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(actorTenantId);
        var eventPublisher = Substitute.For<ISentinelEventPublisher>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<UserRepository>();

        return new UserRepository(ctx, ActorWith("global-admin"), cache, tenantContext, eventPublisher, logger);
    }

    private static RoleRepository BuildRoleRepo(TestAuthDbContext ctx, string? actorTenantId)
    {
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(actorTenantId);
        var conflictRepo = Substitute.For<IPermissionConflictRepository>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<RoleRepository>();

        return new RoleRepository(ctx, ActorWith("global-admin"), cache, tenantContext, conflictRepo, logger);
    }

    [Fact]
    public async Task AddRoleAsync_GlobalActorGrantingATenantOwnedRole_AuditEntryStampedWithTheRolesTenant()
    {
        await using var ctx = BuildContext();
        var user = User.Create("identity-audit-grant", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("TenantARole", "Tenant A Role", RoleType.Default, tenantId: "tenant-a");
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var repo = BuildUserRepo(ctx, actorTenantId: null); // global actor
        await repo.AddRoleAsync(user.Id, role.Id);

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.RoleAssigned);
        entry.TenantId.Should().Be("tenant-a",
            "the audit entry must be scoped to the grant's own tenant, not the global actor's null tenant");
    }

    [Fact]
    public async Task RemoveRoleAsync_GlobalActorRevokingATenantScopedRow_AuditEntryStampedWithTheRowsTenant()
    {
        await using var ctx = BuildContext();
        var user = User.Create("identity-audit-revoke", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("TenantARole2", "Tenant A Role 2", RoleType.Default, tenantId: "tenant-a");
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        ctx.UserRoles.Add(new UserRole
        {
            Id = Guid.NewGuid(), UserId = user.Id, RoleId = role.Id,
            CreatedOn = DateTime.UtcNow, TenantId = "tenant-a",
        });
        await ctx.SaveChangesAsync();

        var repo = BuildUserRepo(ctx, actorTenantId: null);
        await repo.RemoveRoleAsync(user.Id, role.Id);

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.RoleRemoved);
        entry.TenantId.Should().Be("tenant-a");
    }

    [Fact]
    public async Task AddPermissionAsync_GlobalActorGrantingOnATenantOwnedRole_AuditEntryStampedWithTheRolesTenant()
    {
        await using var ctx = BuildContext();
        var role = Role.Create("TenantARole3", "Tenant A Role 3", RoleType.Default, tenantId: "tenant-a");
        ctx.Roles.Add(role);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
        await ctx.SaveChangesAsync();

        var repo = BuildRoleRepo(ctx, actorTenantId: null);
        await repo.AddPermissionAsync(role.Id, "Permission.Invoice.Read");

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.PermissionAssigned);
        entry.TenantId.Should().Be("tenant-a");
    }

    [Fact]
    public async Task RemovePermissionAsync_GlobalActorRevokingOnATenantOwnedRole_AuditEntryStampedWithTheRolesTenant()
    {
        await using var ctx = BuildContext();
        var role = Role.Create("TenantARole4", "Tenant A Role 4", RoleType.Default, tenantId: "tenant-a");
        ctx.Roles.Add(role);
        ctx.Permissions.Add(Permission.Create(new("Invoice", "Approve", "Finance", "")));
        ctx.RolePermissions.Add(new RolePermission
        {
            RoleId = role.Id, PermissionId = "Permission.Invoice.Approve",
            CreatedOn = DateTime.UtcNow, TenantId = "tenant-a",
        });
        await ctx.SaveChangesAsync();

        var repo = BuildRoleRepo(ctx, actorTenantId: null);
        await repo.RemovePermissionAsync(role.Id, "Permission.Invoice.Approve");

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.PermissionRemoved);
        entry.TenantId.Should().Be("tenant-a");
    }
}
