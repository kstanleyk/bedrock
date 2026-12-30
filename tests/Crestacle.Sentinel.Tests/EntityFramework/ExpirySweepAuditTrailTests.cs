using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for round-11's finding: the two hourly background expiry sweeps
/// (PendingAssignmentRepository.MarkExpiredBatchAsync, UserRepository.MarkExpiredRolesBatchAsync)
/// silently mutated privilege state via ExecuteUpdateAsync with zero audit trail -- every OTHER
/// state transition on these two aggregates (CreateAsync/ApproveAsync/RejectAsync, AddRoleAsync/
/// RemoveRoleAsync) already writes an AuditEntry. ExecuteUpdateAsync requires a real relational
/// provider (not InMemory), so this uses a SQLite-backed shared-cache context like the other
/// ExecuteUpdateAsync-adjacent tests in this project.
/// </summary>
public sealed class ExpirySweepAuditTrailTests : IAsyncLifetime
{
    private const string ConnectionString = "DataSource=file:sentinel_expiry_sweep_audit?mode=memory&cache=shared";

    private SqliteConnection _keepAlive = null!;

    public async Task InitializeAsync()
    {
        _keepAlive = new SqliteConnection(ConnectionString);
        await _keepAlive.OpenAsync();

        using var context = NewContext();
        await context.Database.EnsureCreatedAsync();
    }

    public async Task DisposeAsync() => await _keepAlive.DisposeAsync();

    private static TestSqliteAuthDbContext NewContext()
    {
        var options = new DbContextOptionsBuilder<TestSqliteAuthDbContext>()
            .UseSqlite(ConnectionString)
            .Options;
        return new TestSqliteAuthDbContext(options);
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

    [Fact]
    public async Task MarkExpiredBatchAsync_LapsedRequest_WritesAnAuditEntry()
    {
        using var ctx = NewContext();
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns((string?)null);
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<PendingAssignmentRepository>();
        var repo = new PendingAssignmentRepository(ctx, ActorWith("system"), cache, tenantContext, new NullPublisher(), logger);

        var pending = PendingAssignment.Create(Guid.NewGuid(), Guid.NewGuid(), "requestor-1", expiryHours: -1);
        ctx.PendingAssignments.Add(pending);
        await ctx.SaveChangesAsync();

        await repo.MarkExpiredBatchAsync();

        var entry = await ctx.AuditLog.SingleOrDefaultAsync(a => a.Action == AuditAction.RoleAssignmentExpired);
        entry.Should().NotBeNull("the sweep must leave a trace of the expired request, same as every other state transition");
        entry!.EntityId.Should().Be($"{pending.UserId}/{pending.RoleId}");
    }

    [Fact]
    public async Task MarkExpiredRolesBatchAsync_LapsedRole_WritesAnAuditEntry()
    {
        using var ctx = NewContext();
        var user = User.Create("identity-expiry-sweep", "user@tenant-a.test", tenantId: "tenant-a");
        var role = Role.Create("ExpirySweepRole", "Expiry Sweep Role", RoleType.Default, tenantId: "tenant-a");
        var userId = user.Id;
        var roleId = role.Id;
        ctx.Users.Add(user);
        ctx.Roles.Add(role);
        ctx.UserRoles.Add(new UserRole
        {
            Id = Guid.NewGuid(), UserId = userId, RoleId = roleId,
            CreatedOn = DateTime.UtcNow.AddDays(-2), ExpiresOn = DateTime.UtcNow.AddMinutes(-1),
            TenantId = "tenant-a",
        });
        await ctx.SaveChangesAsync();

        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns((string?)null);
        var eventPublisher = Substitute.For<ISentinelEventPublisher>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<UserRepository>();
        var repo = new UserRepository(ctx, ActorWith("system"), cache, tenantContext, eventPublisher, logger);

        await repo.MarkExpiredRolesBatchAsync();

        var entry = await ctx.AuditLog.SingleOrDefaultAsync(a => a.Action == AuditAction.RoleExpired);
        entry.Should().NotBeNull();
        entry!.EntityId.Should().Be($"{userId}/{roleId}");
        entry.TenantId.Should().Be("tenant-a");

        // Regression (round 13): this sweep was the only permission-revoking mutation in the
        // whole repository layer that never called cache.InvalidateUserAsync, leaving a
        // naturally-expired role's stale permission set cached until PermissionCacheTtl elapses.
        await cache.Received(1).InvalidateUserAsync("identity-expiry-sweep", "tenant-a", Arg.Any<CancellationToken>());
    }
}
