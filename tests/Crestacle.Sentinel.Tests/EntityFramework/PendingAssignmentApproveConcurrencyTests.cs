using System.Data.Common;
using System.Threading;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Extensions;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for the TOCTOU race in PendingAssignmentRepository.ApproveAsync found by
/// round-8 re-audit: the round-7 "activeExists" guard is a read-then-write check and cannot stop
/// two genuinely concurrent approvals of two separate PendingAssignment requests for the same
/// (UserId, RoleId) pair from each reading "no active row" before either commits, producing two
/// active UserRole rows for the same grant. The fix is the ix_user_roles_active_* partial unique
/// indexes in UserRoleConfiguration plus a DbUpdateException retry in ApproveAsync.
///
/// Plain Task.WhenAll over two SQLite connections is not sufficient to reproduce this
/// deterministically — SQLite's single-writer lock means the two calls tend to fully serialize
/// (one finishes its read-then-write entirely before the other's read even runs), which hides
/// the race regardless of whether the fix is present. BarrierCommandInterceptor forces the two
/// connections' "is there already an active UserRole" SELECTs to both complete before either is
/// allowed to proceed to its INSERT, reproducing the exact interleaving round-8 observed against
/// real Postgres.
/// </summary>
public sealed class PendingAssignmentApproveConcurrencyTests : IAsyncLifetime
{
    private const string ConnectionString = "DataSource=file:sentinel_pa_approve_concurrency?mode=memory&cache=shared";

    private SqliteConnection _keepAlive = null!;

    public async Task InitializeAsync()
    {
        _keepAlive = new SqliteConnection(ConnectionString);
        await _keepAlive.OpenAsync();

        using var context = NewContext();
        await context.Database.EnsureCreatedAsync();
    }

    public async Task DisposeAsync() => await _keepAlive.DisposeAsync();

    private static TestSqliteAuthDbContext NewContext(params IInterceptor[] interceptors)
    {
        var builder = new DbContextOptionsBuilder<TestSqliteAuthDbContext>().UseSqlite(ConnectionString);
        if (interceptors.Length > 0)
            builder.AddInterceptors(interceptors);
        return new TestSqliteAuthDbContext(builder.Options);
    }

    private static PendingAssignmentRepository BuildRepository(TestSqliteAuthDbContext context, string actorId)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns(actorId);
        actor.IpAddress.Returns("127.0.0.1");
        actor.UserAgent.Returns("test");

        var cache = Substitute.For<IPermissionCache>();

        var tenant = Substitute.For<ITenantContext>();
        tenant.TenantId.Returns((string?)null);

        var publisher = Substitute.For<ISentinelEventPublisher>();

        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<PendingAssignmentRepository>();

        return new PendingAssignmentRepository(context, actor, cache, tenant, publisher, logger);
    }

    /// <summary>
    /// Blocks the first SELECT against "user_roles" issued on each of two connections until both
    /// have arrived, then releases both — forcing the TOCTOU window the fix must close.
    /// </summary>
    private sealed class BarrierCommandInterceptor : DbCommandInterceptor
    {
        private readonly Barrier _barrier = new(2);
        private int _matchCount;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command, CommandExecutedEventData eventData, DbDataReader result,
            CancellationToken ct = default)
        {
            // Only the first matching call from EACH of the two connections should rendezvous —
            // any later matching call (e.g. a post-race retry, or the test's own verify query)
            // must pass straight through rather than wait on a barrier that already fired.
            if (command.CommandText.Contains("user_roles", StringComparison.OrdinalIgnoreCase)
                && Interlocked.Increment(ref _matchCount) <= 2)
            {
                await Task.Run(() => _barrier.SignalAndWait(TimeSpan.FromSeconds(10)), ct);
            }

            return await base.ReaderExecutedAsync(command, eventData, result, ct);
        }
    }

    [Fact]
    public async Task ApproveAsync_TwoConcurrentRequestsForSamePair_OnlyOneActiveUserRoleSurvives()
    {
        Guid userId, roleId, pendingId1, pendingId2;

        using (var seed = NewContext())
        {
            var role = Role.Create("temp-admin", "Temp Admin", RoleType.Default, requiresDualApproval: true);
            var user = User.Create("ext-user-1", "user1@example.com");
            roleId = role.Id;
            userId = user.Id;

            seed.Roles.Add(role);
            seed.Users.Add(user);

            var pending1 = PendingAssignment.Create(userId, roleId, "requestor-1");
            var pending2 = PendingAssignment.Create(userId, roleId, "requestor-2");
            pendingId1 = pending1.Id;
            pendingId2 = pending2.Id;
            seed.PendingAssignments.Add(pending1);
            seed.PendingAssignments.Add(pending2);

            await seed.SaveChangesAsync();
        }

        // Shared across both connections' interceptor instances so the two SELECTs rendezvous.
        var sharedBarrier = new BarrierCommandInterceptor();

        using var ctx1 = NewContext(sharedBarrier);
        using var ctx2 = NewContext(sharedBarrier);
        var repo1 = BuildRepository(ctx1, "approver");
        var repo2 = BuildRepository(ctx2, "approver");

        var results = await Task.WhenAll(
            repo1.ApproveAsync(pendingId1),
            repo2.ApproveAsync(pendingId2));

        results.Should().AllBeEquivalentTo(true,
            "both approvals are individually legitimate (different requestor, different reviewer) " +
            "and neither should surface the concurrent-insert race as a failure");

        using var verify = NewContext();
        var activeUserRoles = await verify.UserRoles
            .Where(ur => ur.UserId == userId && ur.RoleId == roleId && ur.RemovedOn == null)
            .ToListAsync();

        activeUserRoles.Should().HaveCount(1,
            "the ix_user_roles_active_* partial unique index must prevent two active grants for " +
            "the same (user, role) pair even when two approvals' activeExists checks are forced " +
            "to interleave before either commits");
    }
}
