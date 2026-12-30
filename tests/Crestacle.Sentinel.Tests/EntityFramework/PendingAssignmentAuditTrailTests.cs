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
/// Regression coverage for round-10's finding: PendingAssignmentRepository.CreateAsync and
/// RejectAsync never wrote to the audit log -- only ApproveAsync did. A compliance reviewer
/// using GET /api/auth/audit had no way to see who requested a privileged role grant, or who
/// rejected one and why; that information only existed on the PendingAssignment row itself,
/// visible only via a DIFFERENT permission (User.Read/User.Update), not Audit.Read.
/// </summary>
public sealed class PendingAssignmentAuditTrailTests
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
    public async Task CreateAsync_WritesAnAuditEntryForTheRequest()
    {
        await using var ctx = BuildContext();
        var user = User.Create("identity-request-audit", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("DualApprovalRole", "Dual Approval Role", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "requestor-1", "tenant-a");
        await repo.CreateAsync(user.Id, role.Id);

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.RoleAssignmentRequested);
        entry.ActorIdentityId.Should().Be("requestor-1");
        entry.TenantId.Should().Be("tenant-a");
        entry.EntityId.Should().Be($"{user.Id}/{role.Id}");
    }

    [Fact]
    public async Task RejectAsync_WritesAnAuditEntryForTheRejection()
    {
        await using var ctx = BuildContext();
        var user = User.Create("identity-reject-audit", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("DualApprovalRole2", "Dual Approval Role 2", RoleType.Default,
            tenantId: "tenant-a", requiresDualApproval: true);
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        await ctx.SaveChangesAsync();

        var createRepo = BuildRepo(ctx, "requestor-1", "tenant-a");
        var pending = await createRepo.CreateAsync(user.Id, role.Id);

        var rejectRepo = BuildRepo(ctx, "reviewer-1", "tenant-a");
        var result = await rejectRepo.RejectAsync(pending.Id, "not needed");

        result.Should().BeTrue();
        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.RoleAssignmentRejected);
        entry.ActorIdentityId.Should().Be("reviewer-1");
        entry.TenantId.Should().Be("tenant-a");
        entry.EntityId.Should().Be($"{user.Id}/{role.Id}");
    }
}
