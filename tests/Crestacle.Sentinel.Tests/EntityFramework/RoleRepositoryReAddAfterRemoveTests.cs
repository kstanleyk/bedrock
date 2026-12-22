using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for re-adding a permission to a role after it was previously removed.
/// RolePermission's primary key is (RoleId, PermissionId) with no RemovedOn/tenant dimension, so
/// a soft-deleted row still occupies that key -- AddPermissionAsync used to probe only for an
/// ACTIVE row (AnyAsync ... RemovedOn == null) and, finding none, call context.RolePermissions.
/// Add(new RolePermission {...}), inserting a brand-new entity with a colliding PK. That compiled
/// and passed against the InMemory provider (which doesn't enforce the constraint the same way)
/// but threw a unique-constraint violation against any real relational database -- confirmed here
/// against SQLite, a genuinely relational provider, not just an InMemory-provider artifact.
/// </summary>
public sealed class RoleRepositoryReAddAfterRemoveTests
{
    private static RoleRepository BuildRepo(TestSqliteAuthDbContext ctx)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("test-actor");
        var cache = Substitute.For<IPermissionCache>();
        var tenant = Substitute.For<ITenantContext>();
        tenant.TenantId.Returns((string?)null);
        var conflictRepo = new PermissionConflictRepository(ctx, actor, tenant);
        return new RoleRepository(ctx, actor, cache, tenant, conflictRepo, NullLogger<RoleRepository>.Instance);
    }

    [Fact]
    public async Task AddPermissionAsync_AfterRemovePermissionAsync_OnRealRelationalDb_Succeeds()
    {
        const string connectionString = "DataSource=file:sentinel_readd_regression?mode=memory&cache=shared";
        await using var keepAlive = new SqliteConnection(connectionString);
        await keepAlive.OpenAsync();

        TestSqliteAuthDbContext NewContext()
        {
            var options = new DbContextOptionsBuilder<TestSqliteAuthDbContext>().UseSqlite(connectionString).Options;
            return new TestSqliteAuthDbContext(options);
        }

        await using (var seed = NewContext())
            await seed.Database.EnsureCreatedAsync();

        Guid roleId;
        await using (var seed = NewContext())
        {
            var role = Role.Create("ReAddRole", "Re-Add Role", RoleType.Default);
            roleId = role.Id;
            seed.Roles.Add(role);
            seed.Permissions.Add(Permission.Create(new("Invoice", "Read", "Finance", "")));
            await seed.SaveChangesAsync();
        }

        await using (var ctx1 = NewContext())
            await BuildRepo(ctx1).AddPermissionAsync(roleId, "Permission.Invoice.Read");

        await using (var ctx2 = NewContext())
            await BuildRepo(ctx2).RemovePermissionAsync(roleId, "Permission.Invoice.Read");

        await using var ctx3 = NewContext();
        var act = async () => await BuildRepo(ctx3).AddPermissionAsync(roleId, "Permission.Invoice.Read");

        await act.Should().NotThrowAsync(
            "re-granting a previously-revoked permission must work against a real relational database too");

        await using var verify = NewContext();
        var active = await verify.RolePermissions
            .Where(rp => rp.RoleId == roleId && rp.PermissionId == "Permission.Invoice.Read" && rp.RemovedOn == null)
            .ToListAsync();
        active.Should().ContainSingle("there must be exactly one active row, not a duplicate-PK insert attempt");
    }
}
