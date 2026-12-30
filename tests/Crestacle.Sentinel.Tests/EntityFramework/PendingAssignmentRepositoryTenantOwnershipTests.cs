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
/// Regression coverage for the tenant-ownership check added to PendingAssignmentRepository's
/// CreateAsync/ApproveAsync. Before this, a foreign-tenant role with RequiresDualApproval=true
/// could be requested here with no ownership check at all -- none of AddRoleAsync's protections
/// applied -- and once a same-tenant admin approved the (unrelated) request, the foreign role's
/// display name would leak into the target user's role list and JWT claims via
/// SentinelClaimsEnricher.GetRolesAsync, even though its actual permissions correctly resolved
/// to nothing (UserRepository.GetByIdentityIdAsync's role projection filters on UserRole.TenantId,
/// not Role.TenantId).
/// </summary>
public sealed class PendingAssignmentRepositoryTenantOwnershipTests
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

    private sealed class NullPublisher : ISentinelEventPublisher
    {
        public Task PublishAsync<TEvent>(TEvent evt, CancellationToken ct = default)
            where TEvent : class => Task.CompletedTask;
    }

    private static PendingAssignmentRepository BuildRepo(TestAuthDbContext ctx, string actorId, string? tenantId)
    {
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(tenantId);
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<PendingAssignmentRepository>();

        return new(ctx, ActorWith(actorId), cache, tenantContext, new NullPublisher(), logger);
    }

    [Fact]
    public async Task CreateAsync_RoleBelongsToADifferentTenant_ThrowsNotFound()
    {
        await using var ctx = BuildContext();
        var foreignRole = Role.Create(
            "TenantBDualApproval", "Tenant B Dual Approval", RoleType.Default,
            tenantId: "tenant-b", requiresDualApproval: true);
        ctx.Roles.Add(foreignRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "requestor-1", "tenant-a");

        var act = async () => await repo.CreateAsync(Guid.NewGuid(), foreignRole.Id);

        await act.Should().ThrowAsync<SentinelNotFoundException>(
            "a tenant-a actor must not be able to request a tenant-b-only role via the pending-approval flow");
        (await ctx.PendingAssignments.AnyAsync(pa => pa.RoleId == foreignRole.Id)).Should().BeFalse();
    }

    [Fact]
    public async Task CreateAsync_GlobalRole_Succeeds()
    {
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-global-role-request", "user@tenant-a.test", tenantId: "tenant-a");
        var globalRole = Role.Create(
            "GlobalDualApproval", "Global Dual Approval", RoleType.Default,
            tenantId: null, requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(globalRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "requestor-1", "tenant-a");

        var pending = await repo.CreateAsync(user.Id, globalRole.Id);

        pending.RoleId.Should().Be(globalRole.Id);
    }

    [Fact]
    public async Task CreateAsync_TargetUserBelongsToADifferentTenant_ThrowsNotFound()
    {
        // Regression: CreateAsync only validated the ROLE's tenant ownership, never the TARGET
        // USER's -- mirroring the gap UserRepository.AddRoleAsync had on its direct-assignment
        // path. Without this, two colluding same-tenant admins could attach a role grant to an
        // arbitrary foreign-tenant user via the dual-approval flow (request + approve, both
        // from tenant-a), even though the identical direct-assignment path is correctly blocked.
        await using var ctx = BuildContext();
        var foreignUser = User.Create("user-identity-tenant-b-for-pending", "user@tenant-b.test", tenantId: "tenant-b");
        var globalRole = Role.Create(
            "GlobalDualApproval2", "Global Dual Approval 2", RoleType.Default,
            tenantId: null, requiresDualApproval: true);
        ctx.Users.Add(foreignUser);
        ctx.Roles.Add(globalRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "requestor-1", "tenant-a");

        var act = async () => await repo.CreateAsync(foreignUser.Id, globalRole.Id);

        await act.Should().ThrowAsync<SentinelNotFoundException>(
            "a tenant-a actor must not be able to request a role grant for a tenant-b user via the pending-approval flow");
        (await ctx.PendingAssignments.AnyAsync(pa => pa.UserId == foreignUser.Id)).Should().BeFalse();
    }

    [Fact]
    public async Task CreateAsync_GlobalActorTargetingAnyTenantsUser_Succeeds()
    {
        await using var ctx = BuildContext();
        var tenantBUser = User.Create("user-identity-tenant-b-for-pending-2", "user2@tenant-b.test", tenantId: "tenant-b");
        var globalRole = Role.Create(
            "GlobalDualApproval3", "Global Dual Approval 3", RoleType.Default,
            tenantId: null, requiresDualApproval: true);
        ctx.Users.Add(tenantBUser);
        ctx.Roles.Add(globalRole);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "global-requestor", tenantId: null);

        var pending = await repo.CreateAsync(tenantBUser.Id, globalRole.Id);

        pending.UserId.Should().Be(tenantBUser.Id);
    }

    [Fact]
    public async Task ApproveAsync_RoleNoLongerOwnedByTenant_ReturnsFalseAndCreatesNoUserRole()
    {
        await using var ctx = BuildContext();
        var user = User.Create("user-identity", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "WasTenantAOwned", "Was Tenant A Owned", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await requestorRepo.CreateAsync(user.Id, role.Id);

        // The role's tenant ownership changes after the request was created but before it's
        // approved -- e.g. the role was reassigned or the data was migrated. ApproveAsync must
        // re-verify ownership rather than trusting the role was still valid at creation time.
        role.GetType().GetProperty(nameof(Role.TenantId))!.SetValue(role, "tenant-c");
        await ctx.SaveChangesAsync();

        var approverRepo = BuildRepo(ctx, "approver-1", "tenant-a");
        var approved = await approverRepo.ApproveAsync(pending.Id);

        approved.Should().BeFalse(
            "a role no longer visible to the pending assignment's own tenant must not be approved");
        (await ctx.UserRoles.AnyAsync(ur => ur.UserId == user.Id)).Should().BeFalse(
            "no UserRole row must be created when the role's ownership check fails at approval time");
    }

    [Fact]
    public async Task ApproveAsync_RoleStillOwnedByTenant_Succeeds()
    {
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-2", "user2@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "StillTenantAOwned", "Still Tenant A Owned", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await requestorRepo.CreateAsync(user.Id, role.Id);

        var approverRepo = BuildRepo(ctx, "approver-1", "tenant-a");
        var approved = await approverRepo.ApproveAsync(pending.Id);

        approved.Should().BeTrue();
        (await ctx.UserRoles.AnyAsync(ur => ur.UserId == user.Id && ur.RoleId == role.Id)).Should().BeTrue();
    }

    [Fact]
    public async Task ApproveAsync_ActorFromADifferentTenant_ReturnsFalseAndCreatesNoUserRole()
    {
        // Regression: a complete cross-tenant bypass of the 4-Eyes dual-approval control --
        // previously, ANY tenant's admin could approve ANY other tenant's pending role request
        // just by knowing/enumerating its Guid (itself returned in AssignRole's 202 Accepted
        // body), since ApproveAsync never compared the pending assignment's own tenant against
        // the approving actor's tenant -- only the role's ownership was (newly) re-checked.
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-3", "user3@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "TenantAOwnedDualApproval", "Tenant A Owned Dual Approval", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await requestorRepo.CreateAsync(user.Id, role.Id);

        // A foreign-tenant (tenant-z) actor -- zero relation to tenant-a -- attempts to approve.
        var foreignApproverRepo = BuildRepo(ctx, "foreign-approver", "tenant-z");
        var approved = await foreignApproverRepo.ApproveAsync(pending.Id);

        approved.Should().BeFalse(
            "an actor from a different tenant must not be able to approve another tenant's pending role request");
        (await ctx.UserRoles.AnyAsync(ur => ur.UserId == user.Id)).Should().BeFalse(
            "no UserRole row must be created when the cross-tenant check fails");
    }

    [Fact]
    public async Task RejectAsync_ActorFromADifferentTenant_ReturnsFalseAndDoesNotRejectIt()
    {
        // Same cross-tenant bypass as the Approve case, but for Reject -- a foreign-tenant actor
        // must not be able to permanently kill another tenant's pending role request either.
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-4", "user4@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "TenantAOwnedDualApproval2", "Tenant A Owned Dual Approval 2", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await requestorRepo.CreateAsync(user.Id, role.Id);

        var foreignRejecterRepo = BuildRepo(ctx, "foreign-rejecter", "tenant-z");
        var rejected = await foreignRejecterRepo.RejectAsync(pending.Id, "no reason");

        rejected.Should().BeFalse(
            "an actor from a different tenant must not be able to reject another tenant's pending role request");

        var reloaded = await ctx.PendingAssignments.FindAsync(pending.Id);
        reloaded!.Status.Should().Be(AssignmentStatus.Pending,
            "the pending assignment must remain untouched after a rejected cross-tenant attempt");
    }

    [Fact]
    public async Task ApproveAsync_GlobalActorApprovingTenantScopedRequest_Succeeds()
    {
        // A global (null-tenant) actor is a super-admin that can act across any tenant.
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-5", "user5@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "TenantAOwnedDualApproval3", "Tenant A Owned Dual Approval 3", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await requestorRepo.CreateAsync(user.Id, role.Id);

        var globalApproverRepo = BuildRepo(ctx, "global-approver", tenantId: null);
        var approved = await globalApproverRepo.ApproveAsync(pending.Id);

        approved.Should().BeTrue("a global/super-admin actor must be able to approve any tenant's request");
    }

    [Fact]
    public async Task CreateAsync_GlobalActorRequestingATenantOwnedRole_StampsPendingAssignmentFromTheRolesTenant()
    {
        // Regression: CreateAsync used to stamp PendingAssignment.TenantId from the ACTING
        // actor's ambient tenant, not the ROLE's own tenant -- the same root-cause bug already
        // fixed on RoleRepository.AddPermissionAsync's RolePermission stamp. A global actor
        // requesting a TENANT-A-OWNED role stamped the request TenantId as null (their own,
        // global, tenant). ApproveAsync's cross-tenant check (actorTenantId != pending.TenantId)
        // never fires for a null pending.TenantId, so ANY unrelated tenant's actor could approve
        // a request that should only ever be approvable by tenant-a (or another global actor).
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-6", "user6@tenant-a.test", tenantId: "tenant-a");
        var tenantAOwnedRole = Role.Create(
            "TenantAOwnedDualApproval4", "Tenant A Owned Dual Approval 4", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(tenantAOwnedRole);
        await ctx.SaveChangesAsync();

        var globalRequestorRepo = BuildRepo(ctx, "global-requestor", tenantId: null);
        var pending = await globalRequestorRepo.CreateAsync(user.Id, tenantAOwnedRole.Id);

        pending.TenantId.Should().Be("tenant-a",
            "the stamp must come from the role's own tenant, not the global requesting actor's");

        // An unrelated tenant's actor must now be correctly rejected, because the stamp is
        // "tenant-a", not null.
        var foreignApproverRepo = BuildRepo(ctx, "foreign-approver", tenantId: "tenant-z");
        var approvedByForeignTenant = await foreignApproverRepo.ApproveAsync(pending.Id);

        approvedByForeignTenant.Should().BeFalse(
            "an unrelated tenant must not be able to approve a request for a tenant-a-owned role " +
            "just because a global actor happened to submit it");

        var tenantAApproverRepo = BuildRepo(ctx, "tenant-a-approver", tenantId: "tenant-a");
        var approvedByTenantA = await tenantAApproverRepo.ApproveAsync(pending.Id);

        approvedByTenantA.Should().BeTrue("tenant-a's own actor must still be able to approve its own role's request");
    }

    [Fact]
    public async Task ApproveAsync_TwoSeparatePendingRequestsForTheSamePair_OnlyCreatesOneActiveUserRole()
    {
        // Regression: ApproveAsync created a new UserRole row unconditionally, with no check for
        // an already-active one on the same (UserId, RoleId) pair -- unlike UserRepository.
        // AddRoleAsync's direct-assignment path, which has this exact activeExists guard, and
        // unlike UserRoleConfiguration's own documented "one active assignment per (user, role,
        // tenant)" invariant. Two SEPARATE pending requests for the identical pair -- nothing in
        // CreateAsync dedupes them -- could each be approved independently, creating two active
        // UserRole rows for the same grant. A later single RemoveRoleAsync call then soft-deletes
        // only one of them, silently leaving the "revoked" role still active via its undetected
        // twin -- the same bug shape as the already-fixed PermissionConflict duplicate-row issue,
        // reachable over the real HTTP API with two ordinary requests, no race condition needed.
        await using var ctx = BuildContext();
        var user = User.Create("user-identity-7", "user7@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create(
            "TenantAOwnedDualApproval5", "Tenant A Owned Dual Approval 5", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var requestorRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending1 = await requestorRepo.CreateAsync(user.Id, role.Id);
        var pending2 = await requestorRepo.CreateAsync(user.Id, role.Id);

        var approverRepo = BuildRepo(ctx, "approver-1", "tenant-a");
        var approved1 = await approverRepo.ApproveAsync(pending1.Id);
        var approved2 = await approverRepo.ApproveAsync(pending2.Id);

        approved1.Should().BeTrue();
        approved2.Should().BeTrue("the second approval must still report success, even though no duplicate row is created");

        var activeCount = await ctx.UserRoles.CountAsync(
            ur => ur.UserId == user.Id && ur.RoleId == role.Id && ur.RemovedOn == null);
        activeCount.Should().Be(1,
            "approving two separate pending requests for the same (user, role) pair must not create two active grants");
    }
}
