using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for the tenant-ownership check added to
/// PermissionConflictRepository.RemoveConflictAsync -- the same "bare Guid, no tenant-ownership
/// check" pattern already fixed on RoleRepository.RemovePermissionAsync, recurring here untouched.
/// Without this, a tenant-A actor holding only Role.Update could silently delete tenant-B's own
/// Separation-of-Duties rule by guessing/enumerating its Guid, after which tenant-B's own
/// (correctly tenant-scoped) RoleRepository.AddPermissionAsync SoD check would find no conflict
/// and allow a toxic permission combination onto a tenant-B role.
/// </summary>
public sealed class PermissionConflictRepositoryTenantOwnershipTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static PermissionConflictRepository BuildRepo(TestAuthDbContext ctx, string? tenantId)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("test-actor");
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(tenantId);

        return new(ctx, actor, tenantContext);
    }

    [Fact]
    public async Task RemoveConflictAsync_ConflictBelongsToADifferentTenant_DoesNotRemoveIt()
    {
        await using var ctx = BuildContext();
        var foreignConflict = PermissionConflict.Create(
            "Permission.Invoice.Create", "Permission.Invoice.Approve", "tenant-b-admin", tenantId: "tenant-b");
        ctx.PermissionConflicts.Add(foreignConflict);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        await repo.RemoveConflictAsync(foreignConflict.Id);

        (await ctx.PermissionConflicts.AnyAsync(pc => pc.Id == foreignConflict.Id)).Should().BeTrue(
            "a tenant-a actor must not be able to delete a tenant-b-only Separation-of-Duties rule");
    }

    [Fact]
    public async Task RemoveConflictAsync_ConflictBelongsToTheSameTenant_RemovesIt()
    {
        await using var ctx = BuildContext();
        var ownConflict = PermissionConflict.Create(
            "Permission.Invoice.Create", "Permission.Invoice.Approve", "tenant-a-admin", tenantId: "tenant-a");
        ctx.PermissionConflicts.Add(ownConflict);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        await repo.RemoveConflictAsync(ownConflict.Id);

        (await ctx.PermissionConflicts.AnyAsync(pc => pc.Id == ownConflict.Id)).Should().BeFalse();
    }

    [Fact]
    public async Task RemoveConflictAsync_GlobalConflict_RemovableByAnyTenant()
    {
        await using var ctx = BuildContext();
        var globalConflict = PermissionConflict.Create(
            "Permission.Invoice.Create", "Permission.Invoice.Approve", "global-admin", tenantId: null);
        ctx.PermissionConflicts.Add(globalConflict);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, "tenant-a");

        await repo.RemoveConflictAsync(globalConflict.Id);

        (await ctx.PermissionConflicts.AnyAsync(pc => pc.Id == globalConflict.Id)).Should().BeFalse(
            "a global/shared Separation-of-Duties rule must remain removable by any tenant");
    }

    [Fact]
    public async Task AddConflictAsync_SamePairTwice_NullTenant_DoesNotCreateADuplicateRow()
    {
        // Regression: PermissionConflictConfiguration's unique index on
        // (PermissionIdA, PermissionIdB, TenantId) never protects the TenantId == null case --
        // SQL's standard "NULL != NULL" semantics mean the index does nothing for it, which is
        // also the most common (single-tenant/global) deployment shape. A second call with the
        // same pair used to silently create a genuine duplicate row, and removing one left the
        // SoD rule still in force via the other, with no indication why.
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, tenantId: null);

        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");
        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");

        var matching = await ctx.PermissionConflicts
            .Where(pc => (pc.PermissionIdA == "Permission.Invoice.Create" && pc.PermissionIdB == "Permission.Invoice.Approve")
                       || (pc.PermissionIdA == "Permission.Invoice.Approve" && pc.PermissionIdB == "Permission.Invoice.Create"))
            .ToListAsync();
        matching.Should().ContainSingle("adding the same conflict pair twice must be idempotent, not create a duplicate row");
    }

    [Fact]
    public async Task AddConflictAsync_SamePairTwice_SameTenant_DoesNotCreateADuplicateRow()
    {
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, tenantId: "tenant-a");

        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");
        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");

        var matching = await ctx.PermissionConflicts
            .Where(pc => (pc.PermissionIdA == "Permission.Invoice.Create" && pc.PermissionIdB == "Permission.Invoice.Approve")
                       || (pc.PermissionIdA == "Permission.Invoice.Approve" && pc.PermissionIdB == "Permission.Invoice.Create"))
            .ToListAsync();
        matching.Should().ContainSingle();
    }

    [Fact]
    public async Task AddConflictAsync_ReversedPairOrder_IsTreatedAsTheSameConflict()
    {
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, tenantId: "tenant-a");

        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");
        await repo.AddConflictAsync("Permission.Invoice.Approve", "Permission.Invoice.Create");

        var all = await ctx.PermissionConflicts.ToListAsync();
        all.Should().ContainSingle(
            "A/B order must be normalized consistently, so the reversed pair is recognized as the same conflict");
    }

    [Fact]
    public async Task AddConflictAsync_WritesAnAuditEntry()
    {
        // Regression (round 12): AddConflictAsync/RemoveConflictAsync were the one remaining
        // mutation path with zero audit trail -- an admin could silently delete the SoD rule
        // blocking a toxic permission pair, then grant the now-unblocked permission (which IS
        // audited on the role side) with no record anywhere of who removed the guardrail.
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, tenantId: "tenant-a");

        await repo.AddConflictAsync("Permission.Invoice.Create", "Permission.Invoice.Approve");

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.PermissionConflictAdded);
        entry.TenantId.Should().Be("tenant-a");
        entry.ActorIdentityId.Should().Be("test-actor");
    }

    [Fact]
    public async Task RemoveConflictAsync_WritesAnAuditEntry()
    {
        await using var ctx = BuildContext();
        var conflict = PermissionConflict.Create(
            "Permission.Invoice.Create", "Permission.Invoice.Approve", "original-admin", tenantId: "tenant-a");
        ctx.PermissionConflicts.Add(conflict);
        await ctx.SaveChangesAsync();

        var repo = BuildRepo(ctx, tenantId: "tenant-a");
        await repo.RemoveConflictAsync(conflict.Id);

        var entry = await ctx.AuditLog.SingleAsync(a => a.Action == AuditAction.PermissionConflictRemoved);
        entry.TenantId.Should().Be("tenant-a");
        entry.EntityId.Should().Be($"{conflict.PermissionIdA}/{conflict.PermissionIdB}");
    }
}
