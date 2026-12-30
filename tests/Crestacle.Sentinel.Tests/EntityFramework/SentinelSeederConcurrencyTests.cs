using System.Data.Common;
using Crestacle.Sentinel.Core.Authorization;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.EntityFramework;
using Crestacle.Sentinel.EntityFramework.Seeding;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for round-15's finding: SeedRolesAsync's permission-reconciliation
/// SaveChangesAsync (added round-14 to make re-seeding revoke/add permissions on an already-
/// existing role) had no DbUpdateException handling, unlike the role-creation path right above
/// it. Two instances of the same app seeding concurrently on startup (an ordinary Kubernetes
/// rolling deploy, both pods calling SeedAsync()) racing to wire the SAME newly-added permission
/// onto an EXISTING role both read "not yet linked" before either commits -- the loser's
/// SaveChangesAsync threw an unhandled DbUpdateException straight out of SeedAsync(), failing
/// that pod's startup over an ordinary, otherwise-harmless race.
///
/// Uses TestSqliteAuthDbContext (defined in RolePermissionConflictConcurrencyTests.cs) against a
/// real relational provider: SQLite enforces the (RoleId, PermissionId) primary key the InMemory
/// provider used elsewhere in this project does not reliably enforce the same way. A
/// BarrierCommandInterceptor forces both contexts' "existing role_permissions links" SELECT to
/// complete before either proceeds to its INSERT -- plain Task.WhenAll over two SQLite
/// connections tends to fully serialize instead (SQLite's single-writer lock), hiding the race.
/// </summary>
public sealed class SentinelSeederConcurrencyTests : IAsyncLifetime
{
    private const string ConnectionString = "DataSource=file:sentinel_seeder_concurrency?mode=memory&cache=shared";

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

    private sealed class TestSeeder(IAuthDbContext ctx, RoleDefinition[] roles) : SentinelSeeder(ctx)
    {
        protected override IEnumerable<AppPermission>  GetPermissions() => [];
        protected override IEnumerable<RoleDefinition> GetRoles()       => roles;
    }

    /// <summary>
    /// Blocks the first "role_permissions" SELECT issued on each of two connections (the
    /// existingLinks fetch) until both have arrived, then releases both -- forcing both
    /// instances to decide "this permission isn't linked yet" before either commits.
    /// </summary>
    private sealed class BarrierCommandInterceptor : DbCommandInterceptor
    {
        private readonly Barrier _barrier = new(2);
        private int _matchCount;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command, CommandExecutedEventData eventData, DbDataReader result,
            CancellationToken ct = default)
        {
            if (command.CommandText.Contains("role_permissions", StringComparison.OrdinalIgnoreCase)
                && Interlocked.Increment(ref _matchCount) <= 2)
            {
                await Task.Run(() => _barrier.SignalAndWait(TimeSpan.FromSeconds(10)), ct);
            }

            return await base.ReaderExecutedAsync(command, eventData, result, ct);
        }
    }

    [Fact]
    public async Task SeedAsync_TwoConcurrentInstancesReconcilingTheSameNewPermission_DoesNotCrashAndLeavesExactlyOneActiveLink()
    {
        var readId   = AppPermission.NameFor("Invoice", "Read");
        var createId = AppPermission.NameFor("Invoice", "Create");
        Guid roleId;

        using (var seed = NewContext())
        {
            var role = Role.Create("Admin", "Administrator", RoleType.Default);
            roleId = role.Id;

            seed.Roles.Add(role);
            seed.Permissions.Add(Permission.Create(new AppPermission("Invoice", "Read", "Finance", "Read invoices")));
            seed.Permissions.Add(Permission.Create(new AppPermission("Invoice", "Create", "Finance", "Create invoices")));
            seed.RolePermissions.Add(new RolePermission
            {
                RoleId       = roleId,
                PermissionId = readId,
                CreatedOn    = DateTime.UtcNow,
            });

            await seed.SaveChangesAsync();
        }

        var sharedBarrier = new BarrierCommandInterceptor();
        using var ctx1 = NewContext(sharedBarrier);
        using var ctx2 = NewContext(sharedBarrier);

        var roleDef  = new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId, createId]);
        var seeder1  = new TestSeeder(ctx1, [roleDef]);
        var seeder2  = new TestSeeder(ctx2, [roleDef]);

        var act = async () => await Task.WhenAll(seeder1.SeedAsync(), seeder2.SeedAsync());
        await act.Should().NotThrowAsync(
            "a concurrent reconciliation race over a brand-new permission link is an ordinary " +
            "rolling-deploy race, not something that should crash a pod's startup");

        using var verify = NewContext();
        var activeLinks = await verify.RolePermissions
            .Where(rp => rp.RoleId == roleId && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();

        activeLinks.Should().BeEquivalentTo([readId, createId],
            "both pods must agree on the same end state regardless of which one actually won the race");
    }
}
