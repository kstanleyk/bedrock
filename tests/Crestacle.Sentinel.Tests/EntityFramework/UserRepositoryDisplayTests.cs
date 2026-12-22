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
/// Regression coverage for the missing `|| ur.TenantId == null` fallback on
/// GetAllWithRolesAsync/GetByIdAsync/GetByIdentityIdAsync's UserRole filters. A role assignment
/// made by a global actor (UserRepository.AddRoleAsync stamps UserRole.TenantId from the
/// ACTOR's context, not the target user's) is live and grants permissions
/// (UserPermissionRepository.GetPermissionsForUserAsync already has this fallback), but without
/// it here, that same assignment is invisible in the admin UI's own listing of what roles a user
/// holds, and absent from GetByIdentityIdAsync-sourced JWT role claims / profile responses.
/// </summary>
public sealed class UserRepositoryDisplayTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static UserRepository BuildRepo(TestAuthDbContext ctx, string? tenantId)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("test-actor");
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(tenantId);
        var eventPublisher = Substitute.For<ISentinelEventPublisher>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<UserRepository>();

        return new UserRepository(ctx, actor, cache, tenantContext, eventPublisher, logger);
    }

    private static async Task<(User user, Role role)> SeedGlobalAssignmentAsync(TestAuthDbContext ctx)
    {
        var user = User.Create("identity-global-assignment", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("TenantOwnedRole", "Tenant Owned Role", RoleType.Default, tenantId: "tenant-a");
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        ctx.UserRoles.Add(new UserRole
        {
            // Assigned by a global actor -- TenantId left null, unlike a tenant-scoped assignment.
            Id = Guid.NewGuid(), UserId = user.Id, RoleId = role.Id,
            TenantId = null, CreatedOn = DateTime.UtcNow,
        });
        await ctx.SaveChangesAsync();
        return (user, role);
    }

    [Fact]
    public async Task GetByIdAsync_GlobalRoleAssignment_IncludesItInRoleSummaries()
    {
        await using var ctx = BuildContext();
        var (user, role) = await SeedGlobalAssignmentAsync(ctx);

        var repo = BuildRepo(ctx, "tenant-a");
        var dto = await repo.GetByIdAsync(user.Id);

        dto.Should().NotBeNull();
        dto!.Roles.Should().Contain(r => r.Id == role.Id,
            "a role assignment made by a global actor must still be visible to the user's own tenant");
    }

    [Fact]
    public async Task GetByIdentityIdAsync_GlobalRoleAssignment_IncludesItInRoleSummaries()
    {
        await using var ctx = BuildContext();
        var (user, role) = await SeedGlobalAssignmentAsync(ctx);

        var repo = BuildRepo(ctx, "tenant-a");
        var dto = await repo.GetByIdentityIdAsync(user.IdentityId);

        dto.Should().NotBeNull();
        dto!.Roles.Should().Contain(r => r.Id == role.Id,
            "GetByIdentityIdAsync feeds JWT role claims and the profile endpoint -- a global " +
            "assignment must not silently disappear from either");
    }

    [Fact]
    public async Task GetAllWithRolesAsync_GlobalRoleAssignment_IncludesItInRoleSummaries()
    {
        await using var ctx = BuildContext();
        var (user, role) = await SeedGlobalAssignmentAsync(ctx);

        var repo = BuildRepo(ctx, "tenant-a");
        var page = await repo.GetAllWithRolesAsync();

        var dto = page.Items.Should().ContainSingle(u => u.Id == user.Id).Subject;
        dto.Roles.Should().Contain(r => r.Id == role.Id);
    }
}
