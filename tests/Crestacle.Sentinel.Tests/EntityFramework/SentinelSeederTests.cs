using Crestacle.Sentinel.Core.Authorization;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework;
using Crestacle.Sentinel.EntityFramework.Repositories;
using Crestacle.Sentinel.EntityFramework.Seeding;
using Microsoft.EntityFrameworkCore;
using NSubstitute;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Tests for SentinelSeeder covering built-in permission seeding,
/// app-specific seeding, idempotency, and graceful handling of unknown permission IDs.
/// </summary>
public sealed class SentinelSeederTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    // Minimal concrete seeder for tests — callers provide their app-specific data.
    private sealed class TestSeeder(
        IAuthDbContext                 ctx,
        AppPermission[]                perms,
        RoleDefinition[]               roles,
        IPermissionCache?              cache              = null,
        IPermissionConflictRepository? conflictRepository = null) : SentinelSeeder(ctx, cache, conflictRepository)
    {
        protected override IEnumerable<AppPermission>  GetPermissions() => perms;
        protected override IEnumerable<RoleDefinition> GetRoles()       => roles;
    }

    private static PermissionConflictRepository BuildConflictRepository(TestAuthDbContext ctx)
    {
        var actor = Substitute.For<ICurrentActor>();
        actor.IdentityId.Returns("system:seed");
        var tenant = Substitute.For<ITenantContext>();
        tenant.TenantId.Returns((string?)null);
        return new PermissionConflictRepository(ctx, actor, tenant);
    }

    // Records every InvalidateUserAsync call so tests can assert on which identities a
    // seed-driven permission change actually invalidated.
    private sealed class RecordingPermissionCache : IPermissionCache
    {
        public List<(string IdentityId, string? TenantId)> Invalidated { get; } = [];

        public Task<HashSet<string>?> GetAsync(string identityId, string? tenantId, CancellationToken ct = default)
            => Task.FromResult<HashSet<string>?>(null);

        public Task SetAsync(string identityId, string? tenantId, HashSet<string> permissions, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task InvalidateUserAsync(string identityId, string? tenantId, CancellationToken ct = default)
        {
            Invalidated.Add((identityId, tenantId));
            return Task.CompletedTask;
        }
    }

    private static readonly AppPermission InvoiceRead =
        new(AppFeature.Invoice, AppAction.Read, "Finance", "Read invoices", isBasic: true);

    private static readonly AppPermission InvoiceCreate =
        new(AppFeature.Invoice, AppAction.Create, "Finance", "Create invoices");

    private static class AppFeature
    {
        public const string Invoice = nameof(Invoice);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Built-in permissions
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SeedAsync_AlwaysSeedsBuiltInSentinelPermissions()
    {
        await using var ctx = BuildContext();
        var seeder = new TestSeeder(ctx, [], []);

        await seeder.SeedAsync();

        var permIds = await ctx.Permissions.Select(p => p.Id).ToListAsync();
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.User,  AppAction.Read));
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.User,  AppAction.Update));
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.Role,  AppAction.Read));
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.Role,  AppAction.Update));
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.Audit, AppAction.Read));
    }

    [Fact]
    public async Task SeedAsync_SeedsAppPermissionsAlongsideBuiltIns()
    {
        await using var ctx = BuildContext();
        var seeder = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate], []);

        await seeder.SeedAsync();

        var permIds = await ctx.Permissions.Select(p => p.Id).ToListAsync();
        permIds.Should().Contain(AppPermission.NameFor(AppFeature.Invoice, AppAction.Read));
        permIds.Should().Contain(AppPermission.NameFor(AppFeature.Invoice, AppAction.Create));
        // Built-ins still present.
        permIds.Should().Contain(AppPermission.NameFor(SentinelFeature.User, AppAction.Read));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Idempotency
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SeedAsync_CalledTwice_DoesNotDuplicatePermissions()
    {
        await using var ctx = BuildContext();
        var seeder = new TestSeeder(ctx, [InvoiceRead], []);

        await seeder.SeedAsync();
        await seeder.SeedAsync(); // second call must be a no-op

        var count = await ctx.Permissions.CountAsync();
        // 5 built-ins + 1 app permission = 6 total, never 12.
        count.Should().Be(6, "seeding twice must not create duplicate rows");
    }

    [Fact]
    public async Task SeedAsync_CalledTwice_DoesNotDuplicateRoles()
    {
        await using var ctx = BuildContext();
        var adminPermId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var roles       = new[] { new RoleDefinition("Admin", "Administrator", RoleType.Default, [adminPermId]) };
        var seeder      = new TestSeeder(ctx, [InvoiceRead], roles);

        await seeder.SeedAsync();
        await seeder.SeedAsync();

        var roleCount = await ctx.Roles.CountAsync();
        roleCount.Should().Be(1, "seeding twice must not create duplicate role rows");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Role → Permission wiring
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SeedAsync_CreatesRoleWithCorrectPermissionAssignments()
    {
        await using var ctx = BuildContext();
        var adminPermId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var roles       = new[] { new RoleDefinition("Admin", "Administrator", RoleType.Default, [adminPermId]) };
        var seeder      = new TestSeeder(ctx, [InvoiceRead], roles);

        await seeder.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Admin");
        var links = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id)
            .Select(rp => rp.PermissionId)
            .ToListAsync();

        links.Should().ContainSingle().Which.Should().Be(adminPermId);
    }

    [Fact]
    public async Task SeedAsync_SkipsUnknownPermissionId_WhenWiringRole()
    {
        await using var ctx = BuildContext();
        // Role definition references a permission that is NOT in GetPermissions() or built-ins.
        var roles  = new[] { new RoleDefinition("Orphan", "Orphan Role", RoleType.Default,
                                ["Permission.DoesNotExist.Read"]) };
        var seeder = new TestSeeder(ctx, [], roles);

        // Must not throw — the unknown permission ID is silently skipped.
        await seeder.SeedAsync();

        var role  = await ctx.Roles.FirstAsync(r => r.Name == "Orphan");
        var links = await ctx.RolePermissions.Where(rp => rp.RoleId == role.Id).CountAsync();
        links.Should().Be(0, "a permission that does not exist in the DB should be skipped");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Reconciliation on re-seed (regression)
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SeedAsync_RoleAlreadyExists_AddsANewlyAddedPermissionFromTheDefinition()
    {
        // Regression: SeedRolesAsync previously only wired permissions once, at a role's first
        // creation -- an app editing an existing role's permission list in its own seeder
        // subclass and redeploying never saw that change take effect.
        await using var ctx = BuildContext();
        var readId   = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var createId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Create);

        var seeder1 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId])]);
        await seeder1.SeedAsync();

        var seeder2 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId, createId])]);
        await seeder2.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Admin");
        var links = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();
        links.Should().BeEquivalentTo([readId, createId]);
    }

    [Fact]
    public async Task SeedAsync_RoleAlreadyExists_RemovesAPermissionDroppedFromTheDefinition()
    {
        await using var ctx = BuildContext();
        var readId   = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var createId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Create);

        var seeder1 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId, createId])]);
        await seeder1.SeedAsync();

        var seeder2 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId])]);
        await seeder2.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Admin");
        var activeLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();
        activeLinks.Should().ContainSingle().Which.Should().Be(readId,
            "a permission removed from the role definition must be revoked on re-seed, not left active forever");
    }

    [Fact]
    public async Task SeedAsync_RoleAlreadyExists_ReAddingAPreviouslyRemovedPermission_UpdatesTheExistingRowInPlace()
    {
        // Mirrors RoleRepository.AddPermissionAsync's re-add-after-remove fix: RolePermission's
        // PK is (RoleId, PermissionId) with no soft-delete dimension, so a naive Add() after a
        // prior removal would throw a PK collision on any real relational database (masked by
        // the InMemory provider this test itself uses, so this only proves the logic path runs,
        // not that it avoids the PK issue on SQLite/Postgres -- the UPDATE-in-place code is the
        // same either way).
        await using var ctx = BuildContext();
        var readId   = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var createId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Create);
        var defs = new Func<string[], RoleDefinition[]> (ids =>
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, ids)]);

        await new TestSeeder(ctx, [InvoiceRead, InvoiceCreate], defs([readId, createId])).SeedAsync();
        await new TestSeeder(ctx, [InvoiceRead, InvoiceCreate], defs([readId])).SeedAsync();          // removes createId
        await new TestSeeder(ctx, [InvoiceRead, InvoiceCreate], defs([readId, createId])).SeedAsync(); // re-adds it

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Admin");
        var activeLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();
        activeLinks.Should().BeEquivalentTo([readId, createId]);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Round-15 regressions
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SeedAsync_TenantOwnedRoleSharesASeededRolesName_IsNotHijackedOrStrippedOfItsOwnPermissions()
    {
        // Regression: the role lookup in SeedRolesAsync matched by bare Name only, with no
        // "r.TenantId == null" filter. SentinelSeeder always creates GLOBAL roles, but role
        // Names are explicitly NOT globally unique (Role.TenantId's own doc comment: "Admin" in
        // two different tenants is the expected, supported case). A host app's own tenant-owned
        // role sharing a seeded role's Name got matched here instead of the correct global row,
        // and reconciliation then soft-removed every permission that tenant had added to ITS OWN
        // role that wasn't in this (unrelated) global RoleDefinition.
        await using var ctx = BuildContext();
        const string tenantOnlyPermId = "Permission.TenantOnly.Read";
        const string globalPermId     = "Permission.Zz.Read";

        ctx.Permissions.Add(Permission.Create(new AppPermission("TenantOnly", "Read", "Misc", "")));
        ctx.Permissions.Add(Permission.Create(new AppPermission("Zz", "Read", "Misc", "")));

        var tenantRole = Role.Create("Admin", "Tenant Admin", RoleType.Default, tenantId: "tenant-x");
        ctx.Roles.Add(tenantRole);
        ctx.RolePermissions.Add(new RolePermission
        {
            RoleId       = tenantRole.Id,
            PermissionId = tenantOnlyPermId,
            TenantId     = "tenant-x",
            CreatedOn    = DateTime.UtcNow,
        });
        await ctx.SaveChangesAsync();

        // Global RoleDefinition named "Admin" too -- must create its OWN row, not reuse tenant-x's.
        var roles  = new[] { new RoleDefinition("Admin", "Administrator", RoleType.Default, [globalPermId]) };
        var seeder = new TestSeeder(ctx, [], roles);

        await seeder.SeedAsync();

        var globalRole = await ctx.Roles.SingleAsync(r => r.Name == "Admin" && r.TenantId == null);
        globalRole.Id.Should().NotBe(tenantRole.Id, "the seeder must create a distinct global role, not reuse the tenant's row");

        var tenantRoleLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == tenantRole.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();
        tenantRoleLinks.Should().ContainSingle().Which.Should().Be(tenantOnlyPermId,
            "the tenant's own permission must survive untouched -- it must never be stripped by an unrelated global seed definition");

        var globalRoleLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == globalRole.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();
        globalRoleLinks.Should().ContainSingle().Which.Should().Be(globalPermId);
    }

    [Fact]
    public async Task SeedAsync_ReconciliationChangesARolesPermissions_InvalidatesTheCacheForEveryUserHoldingThatRole()
    {
        // Regression: SentinelSeeder had no IPermissionCache dependency at all, so the
        // reconciliation introduced round-14 (which mutates RolePermission rows exactly like
        // RoleRepository.AddPermissionAsync/RemovePermissionAsync, both of which always
        // invalidate affected identities' cache entries) could not invalidate anything even in
        // principle -- a stale-PERMISSIVE authorization hole in any multi-instance deployment.
        await using var ctx = BuildContext();
        var readId   = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var createId = AppPermission.NameFor(AppFeature.Invoice, AppAction.Create);
        var cache    = new RecordingPermissionCache();

        var seeder1 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId])], cache);
        await seeder1.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Admin");
        var user = User.Create("ext-user-1", "user1@example.com");
        ctx.Users.Add(user);
        ctx.UserRoles.Add(new UserRole { Id = Guid.NewGuid(), UserId = user.Id, RoleId = role.Id, CreatedOn = DateTime.UtcNow });
        await ctx.SaveChangesAsync();

        cache.Invalidated.Clear(); // only interested in invalidations from the SECOND seed below

        var seeder2 = new TestSeeder(ctx, [InvoiceRead, InvoiceCreate],
            [new RoleDefinition("Admin", "Administrator", RoleType.Default, [readId, createId])], cache);
        await seeder2.SeedAsync();

        cache.Invalidated.Should().Contain((user.IdentityId, (string?)null),
            "the user holding this role must have their cached permission set invalidated when the role's permissions change via reseed");
    }

    [Fact]
    public async Task SeedAsync_CalledTwiceWithChangedPermissionMetadata_UpdatesTheExistingPermissionRow()
    {
        // Regression: SeedPermissionsAsync only ever checked existence ("AnyAsync(p => p.Id ==
        // id)") and skipped entirely if the row already existed -- an app editing an existing
        // permission's Description/Group/IsBasic in its own AppPermission definition and
        // redeploying never saw that change applied, the same "only applied once, never
        // reconciled" gap round-14 fixed for role->permission wiring, left unaddressed here.
        await using var ctx = BuildContext();
        var oldDef = new AppPermission(AppFeature.Invoice, AppAction.Read, "Finance", "Read invoices", isBasic: true);
        var newDef = new AppPermission(AppFeature.Invoice, AppAction.Read, "Accounting", "View invoices", isBasic: false);

        await new TestSeeder(ctx, [oldDef], []).SeedAsync();
        await new TestSeeder(ctx, [newDef], []).SeedAsync();

        var id         = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var permission = await ctx.Permissions.SingleAsync(p => p.Id == id);

        permission.Group.Should().Be("Accounting");
        permission.Description.Should().Be("View invoices");
        permission.IsBasic.Should().BeFalse();
    }

    [Fact]
    public async Task SeedAsync_RoleDefinitionRequestsTwoNewlyConflictingPermissions_OnlyOneIsWired()
    {
        // Regression (round-16): the Separation-of-Duties check queried the DATABASE
        // (IPermissionConflictRepository.HasConflictAsync), not the DbContext's own pending
        // change-tracker entries. Since the whole role's permission wiring is only flushed to
        // the database ONCE, after this foreach loop finishes, two permissions that conflict
        // with EACH OTHER, both newly requested by the SAME RoleDefinition in the SAME pass,
        // each saw "0 conflicting permissions active yet" when checked (neither sibling addition
        // was saved yet) and BOTH got wired -- no concurrency needed to trigger this, no error,
        // no log. Confirmed live before the fix: both landed active.
        await using var ctx = BuildContext();
        var createId  = AppPermission.NameFor(AppFeature.Invoice, AppAction.Create);
        var approveId = AppPermission.NameFor("Invoice", "Approve");
        var approvePerm = new AppPermission("Invoice", "Approve", "Finance", "Approve invoices");

        ctx.PermissionConflicts.Add(PermissionConflict.Create(createId, approveId, "system"));
        await ctx.SaveChangesAsync();

        var conflictRepo = BuildConflictRepository(ctx);
        var roles = new[] { new RoleDefinition("Invoicer", "Invoicer", RoleType.Default, [createId, approveId]) };
        var seeder = new TestSeeder(ctx, [InvoiceCreate, approvePerm], roles, conflictRepository: conflictRepo);

        await seeder.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Invoicer");
        var activeLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();

        activeLinks.Should().ContainSingle(
            "exactly one of two mutually-conflicting permissions requested in the same batch must be wired, never both");
    }

    [Fact]
    public async Task SeedAsync_RoleAlreadyExists_ReconcilesDisplayNameAndType()
    {
        // Regression (round-16): only the role's PERMISSION wiring was reconciled on redeploy --
        // its own DisplayName/Type were set once at creation and never touched again. Type
        // staleness is the more serious half: RolesController/UsersController both gate
        // API-immutability on RoleType.Internal, so "hardening" an already-existing role by
        // changing its RoleDefinition.Type to Internal and redeploying silently never engaged
        // that protection.
        await using var ctx = BuildContext();
        var roles1 = new[] { new RoleDefinition("Billing", "Old Display Name", RoleType.Default, []) };
        await new TestSeeder(ctx, [], roles1).SeedAsync();

        var roles2 = new[] { new RoleDefinition("Billing", "New Display Name", RoleType.Internal, []) };
        await new TestSeeder(ctx, [], roles2).SeedAsync();

        var role = await ctx.Roles.SingleAsync(r => r.Name == "Billing");
        role.DisplayName.Should().Be("New Display Name");
        role.Type.Should().Be(RoleType.Internal);
    }

    [Fact]
    public async Task SeedAsync_SwappingAPermissionForAConflictingOne_CompletesTheSwapInOnePass()
    {
        // Regression (round-17): activePermissionIds was seeded from the role's FULL existing
        // permission set, not intersected with what's still desired -- a permission that THIS
        // SAME reconciliation is about to revoke (because it's active but no longer in
        // roleDef.PermissionIds) still counted as "active" when the addition loop's SoD check
        // ran, since the removal loop hadn't executed yet. Swapping permission X for a
        // conflicting permission Y (drop X, add Y in the same RoleDefinition update) saw X as
        // still active, flagged Y as conflicting, and skipped it -- while the removal loop still
        // dropped X, silently leaving the role with NEITHER permission for one full redeploy
        // cycle. Confirmed live: the swap must complete in the SAME pass, not require a second,
        // unchanged reseed to self-heal.
        await using var ctx = BuildContext();
        var readId    = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var approveId = AppPermission.NameFor("Invoice", "Approve");
        var approvePerm = new AppPermission("Invoice", "Approve", "Finance", "Approve invoices");

        ctx.PermissionConflicts.Add(PermissionConflict.Create(readId, approveId, "system"));
        await ctx.SaveChangesAsync();

        var conflictRepo = BuildConflictRepository(ctx);

        // First pass: role holds only readId.
        var roleDef1 = new RoleDefinition("Invoicer", "Invoicer", RoleType.Default, [readId]);
        await new TestSeeder(ctx, [InvoiceRead, approvePerm], [roleDef1], conflictRepository: conflictRepo).SeedAsync();

        // Second pass (the "redeploy"): swap readId for the conflicting approveId.
        var roleDef2 = new RoleDefinition("Invoicer", "Invoicer", RoleType.Default, [approveId]);
        await new TestSeeder(ctx, [InvoiceRead, approvePerm], [roleDef2], conflictRepository: conflictRepo).SeedAsync();

        var role = await ctx.Roles.SingleAsync(r => r.Name == "Invoicer");
        var activeLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();

        activeLinks.Should().ContainSingle().Which.Should().Be(approveId,
            "the swap must complete in one pass -- the role must end up with the NEW permission, " +
            "not with neither permission");
    }

    [Fact]
    public async Task SeedAsync_TenantOwnedConflictRuleExists_DoesNotBlockAnUnrelatedGlobalRoleFromHoldingBothPermissions()
    {
        // Regression (round-18): GetAllAsync() is a VISIBILITY filter for the calling actor --
        // this seeder always calls it as a global actor, and a global actor correctly sees every
        // tenant's conflict rules for LISTING purposes. But the seeder was treating that result
        // as an APPLICABILITY filter for the global roles it wires, so a completely unrelated
        // tenant's own private SoD rule (added via an ordinary, non-privileged action) silently
        // blocked wiring one of two permissions onto an unrelated global role -- with only a
        // LogWarning as any trace. A global role must only ever be constrained by GLOBAL
        // (TenantId == null) conflict rules.
        await using var ctx = BuildContext();
        var readId    = AppPermission.NameFor(AppFeature.Invoice, AppAction.Read);
        var approveId = AppPermission.NameFor("Invoice", "Approve");
        var approvePerm = new AppPermission("Invoice", "Approve", "Finance", "Approve invoices");

        // Tenant "tenant-x" has its OWN private conflict rule between these two permissions --
        // nothing to do with the global role this test seeds.
        ctx.PermissionConflicts.Add(PermissionConflict.Create(readId, approveId, "tenant-x-admin", tenantId: "tenant-x"));
        await ctx.SaveChangesAsync();

        var conflictRepo = BuildConflictRepository(ctx);
        var roles = new[] { new RoleDefinition("Invoicer", "Invoicer", RoleType.Default, [readId, approveId]) };
        var seeder = new TestSeeder(ctx, [InvoiceRead, approvePerm], roles, conflictRepository: conflictRepo);

        await seeder.SeedAsync();

        var role = await ctx.Roles.FirstAsync(r => r.Name == "Invoicer");
        var activeLinks = await ctx.RolePermissions
            .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
            .Select(rp => rp.PermissionId)
            .ToListAsync();

        activeLinks.Should().BeEquivalentTo([readId, approveId],
            "a tenant's own private SoD rule must never constrain an unrelated GLOBAL role's permission wiring");
    }
}
