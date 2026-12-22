using Crestacle.Sentinel.Core.Authorization;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Caching;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Crestacle.Sentinel.EntityFramework.Seeding;

/// <summary>
/// Base seeder that populates the Sentinel auth tables.
/// Subclass this in each app and implement GetPermissions() and GetRoles().
/// </summary>
public abstract class SentinelSeeder(
    IAuthDbContext                 context,
    IPermissionCache?              permissionCache     = null,
    IPermissionConflictRepository? conflictRepository  = null,
    ILogger<SentinelSeeder>?       logger               = null)
{
    private readonly IPermissionCache        _cache  = permissionCache ?? new NullPermissionCache();
    private readonly ILogger<SentinelSeeder>  _logger = logger ?? NullLogger<SentinelSeeder>.Instance;

    /// <summary>Returns all permission definitions for this application.</summary>
    protected abstract IEnumerable<AppPermission> GetPermissions();

    /// <summary>Returns all role definitions with their assigned permission IDs.</summary>
    protected abstract IEnumerable<RoleDefinition> GetRoles();

    /// <summary>
    /// Returns the permissions required by Sentinel's own management endpoints.
    /// These are seeded automatically so callers never get a silent 403.
    /// Override to suppress or extend; call <c>base.GetBuiltInPermissions()</c> to keep the defaults.
    /// </summary>
    protected virtual IEnumerable<AppPermission> GetBuiltInPermissions() =>
    [
        new AppPermission(SentinelFeature.User,  AppAction.Read,   "Sentinel", "View users and their role assignments",  isBasic: true),
        new AppPermission(SentinelFeature.User,  AppAction.Update, "Sentinel", "Assign and remove roles from users"),
        new AppPermission(SentinelFeature.Role,  AppAction.Read,   "Sentinel", "View roles and their permission sets",   isBasic: true),
        new AppPermission(SentinelFeature.Role,  AppAction.Update, "Sentinel", "Add and remove permissions from roles"),
        new AppPermission(SentinelFeature.Audit, AppAction.Read,   "Sentinel", "Read the immutable audit log"),
    ];

    public async Task SeedAsync(CancellationToken ct = default)
    {
        await SeedPermissionsAsync(ct);
        await SeedRolesAsync(ct);
    }

    private async Task SeedPermissionsAsync(CancellationToken ct)
    {
        // Seed built-in Sentinel management permissions first, then app-specific ones.
        var all = GetBuiltInPermissions().Concat(GetPermissions());

        foreach (var appPerm in all)
        {
            var id = AppPermission.NameFor(appPerm.Feature, appPerm.Action);
            var existing = await context.Permissions.FirstOrDefaultAsync(p => p.Id == id, ct);

            if (existing is null)
                context.Permissions.Add(Permission.Create(appPerm));
            else
                // Reconcile metadata too, not just existence -- without this, an app editing an
                // existing permission's Description/Group/IsBasic in its own AppPermission
                // definition and redeploying never sees that change applied (same "only applied
                // once, never reconciled" gap SeedRolesAsync's role->permission wiring had).
                existing.UpdateMetadata(appPerm);
        }

        await context.SaveChangesAsync(ct);
    }

    private async Task SeedRolesAsync(CancellationToken ct)
    {
        // Fetched once for the whole seeding pass, not per permission: conflicts don't change
        // mid-run, and checking in-memory (below) rather than re-querying HasConflictAsync per
        // permission is what fixes the batch-SoD-bypass this replaced -- see the comment at the
        // conflict check below for why a per-permission DB query was wrong in the first place.
        // Filtered to TenantId == null (global rules only): GetAllAsync is a VISIBILITY filter
        // for the calling actor (a global caller, which this seeder always is, sees every
        // tenant's rules -- correct for an admin listing them), not an APPLICABILITY filter for
        // a specific role. This seeder only ever creates/reconciles GLOBAL roles (Role.Create
        // below never passes a tenantId), so only GLOBAL conflict rules may ever legitimately
        // constrain them -- without this filter, any tenant's own private SoD rule (added via an
        // ordinary, Role.Update-gated action) silently skipped wiring a permission onto an
        // entirely unrelated global role, with only a LogWarning as any trace. Confirmed live.
        var conflictPairs = conflictRepository is not null
            ? (await conflictRepository.GetAllAsync(ct))
                .Where(c => c.TenantId is null)
                .Select(c => (c.PermissionIdA, c.PermissionIdB))
                .ToList()
            : [];

        bool ConflictsWithAnyOf(string candidateId, IReadOnlyCollection<string> activeIds)
            => conflictPairs.Any(pair =>
                (pair.PermissionIdA == candidateId && activeIds.Contains(pair.PermissionIdB)) ||
                (pair.PermissionIdB == candidateId && activeIds.Contains(pair.PermissionIdA)));

        foreach (var roleDef in GetRoles())
        {
            // Tenant-scoped, unlike a bare Name match: SentinelSeeder always creates GLOBAL roles
            // (Role.Create below never passes a tenantId), but role Names are explicitly NOT
            // globally unique -- Role.TenantId's own doc comment calls out "Admin" colliding
            // across tenants as the expected, supported case, and RoleConfiguration's partial
            // unique indexes enforce uniqueness only WITHIN a tenant scope (or within the global
            // scope), never across them. Without this filter, a host app's own tenant-owned role
            // sharing a seeded role's Name gets matched here instead of the correct global row --
            // and the reconciliation below then soft-removes every permission that tenant added
            // to ITS OWN role but that isn't in this (unrelated) global RoleDefinition, silently
            // corrupting a different tenant's data on every redeploy. Confirmed live.
            var role = await context.Roles.FirstOrDefaultAsync(
                r => r.Name == roleDef.Name && r.TenantId == null, ct);

            if (role is null)
            {
                role = Role.Create(roleDef.Name, roleDef.DisplayName, roleDef.Type);
                context.Roles.Add(role);

                try
                {
                    await context.SaveChangesAsync(ct);
                }
                catch (DbUpdateException)
                {
                    // The lookup above is read-then-write and cannot, on its own, stop two
                    // instances of the same app seeding concurrently on startup (an ordinary
                    // Kubernetes rolling deploy, both pods calling SeedAsync()) from each reading
                    // "role doesn't exist yet" before either commits -- RoleConfiguration's partial
                    // unique indexes on Name are the real, database-enforced backstop. Whichever
                    // instance loses the race already has nothing further to do: the other instance
                    // just created the identical role, with the same name, under the same tenant
                    // scope this seeder always uses (null -- SentinelSeeder has no tenant concept),
                    // so skip straight to the next role definition rather than crashing startup.
                    // role is still in the Added state (never actually persisted -- the insert
                    // failed) so Remove() detaches it rather than queuing a delete.
                    context.Roles.Remove(role);
                    continue;
                }
            }

            var changed = false;

            // Reconcile the role's own metadata too, not just its permission wiring -- without
            // this, an app editing an existing role's DisplayName/Type in its own RoleDefinition
            // and redeploying never saw that change applied. Type staleness is the more serious
            // half: RolesController/UsersController both gate API-immutability on
            // RoleType.Internal, so "hardening" an already-existing role by changing its
            // RoleDefinition.Type to Internal and redeploying silently never engaged that
            // protection for it. No-op for a just-created role (Role.Create below already used
            // these same values).
            if (role.DisplayName != roleDef.DisplayName)
            {
                role.SetDisplayName(roleDef.DisplayName);
                changed = true;
            }
            if (role.Type != roleDef.Type)
            {
                role.SetType(roleDef.Type);
                changed = true;
            }

            // Reconcile the role's CURRENT permission set with roleDef.PermissionIds, not just
            // wire permissions once at first creation. Without this, an app that edits an
            // existing role's permission list in its own SentinelSeeder subclass and redeploys
            // never sees that change applied: added permissions silently never get wired, and --
            // more seriously -- removed permissions are never revoked, since the role already
            // existed and the whole loop body below was skipped entirely for it.
            var existingLinks = await context.RolePermissions
                .Where(rp => rp.RoleId == role.Id && rp.RemovedOn == null)
                .ToListAsync(ct);
            var existingPermissionIds = existingLinks.Select(rp => rp.PermissionId).ToHashSet();
            var desiredPermissionIds = roleDef.PermissionIds.ToHashSet();

            // Seeded from existingPermissionIds INTERSECTED with desiredPermissionIds, not
            // existingPermissionIds alone -- round-17 regression: a currently-active permission
            // that this SAME reconciliation is about to revoke (removed in the loop below,
            // because it's active but no longer desired) must not count as "still active" for
            // the SoD check just below. Without the intersection, swapping permission X for a
            // conflicting permission Y in one RoleDefinition update (drop X, add Y) saw X as
            // still active (the removal loop hadn't run yet), flagged Y as conflicting, and
            // skipped it -- while the removal loop still dropped X, silently leaving the role
            // with NEITHER permission for one full redeploy cycle (self-healing only on a
            // second, unchanged reseed). Confirmed live. Grows as the loop below accepts each
            // addition, so the SoD check also sees permissions already decided-but-not-yet-saved
            // within this same batch.
            var activePermissionIds = new HashSet<string>(existingPermissionIds.Intersect(desiredPermissionIds));

            foreach (var permId in desiredPermissionIds.Except(existingPermissionIds))
            {
                if (!await context.Permissions.AnyAsync(p => p.Id == permId, ct))
                    continue;

                // Separation-of-Duties gate, mirroring RoleRepository.AddPermissionAsync: a
                // declaratively-seeded role must not be able to silently end up holding a
                // mutually-conflicting permission pair just because no admin ever clicked
                // "add permission" for it. Checked against activePermissionIds (in-memory, grown
                // as this loop accepts each addition) rather than re-querying the database per
                // permission -- RolePermission rows added earlier in THIS SAME foreach are only
                // flushed to the database once, after the whole loop, in the single
                // SaveChangesAsync below, so a per-permission DB query (the original approach)
                // never sees a sibling addition from the same batch: two permissions that conflict
                // with EACH OTHER, both newly added by the same RoleDefinition, each saw "0
                // conflicting permissions active yet" and both were wired, silently bypassing the
                // SoD rule entirely with no error or log. Confirmed live. Skip (don't throw) --
                // failing app startup over a role-definition authoring mistake is worse than
                // leaving the conflicting permission unwired and logging it.
                if (ConflictsWithAnyOf(permId, activePermissionIds))
                {
                    _logger.LogWarning(
                        "Skipped seeding permission {PermissionId} onto role {RoleName}: conflicts with an existing or newly-added permission on the role (Separation of Duties).",
                        permId, roleDef.Name);
                    continue;
                }

                // Mirrors RoleRepository.AddPermissionAsync: RolePermission's primary key is
                // (RoleId, PermissionId) with no soft-delete dimension, so a previously-removed
                // row for this exact pair still occupies that key -- fetch it (active or not)
                // rather than probing with AnyAsync, and UPDATE in place rather than Add()-ing a
                // brand-new entity with a colliding PK.
                var removedLink = await context.RolePermissions
                    .FirstOrDefaultAsync(rp => rp.RoleId == role.Id && rp.PermissionId == permId, ct);
                if (removedLink is not null)
                {
                    removedLink.RemovedOn = null;
                    removedLink.RemovedBy = null;
                    removedLink.CreatedOn = DateTime.UtcNow;
                }
                else
                {
                    context.RolePermissions.Add(new RolePermission
                    {
                        RoleId       = role.Id,
                        PermissionId = permId,
                        CreatedOn    = DateTime.UtcNow
                    });
                }

                context.AuditLog.Add(AuditEntry.Create(
                    AuditAction.PermissionAssigned, $"{role.Id}/{permId}", "system:seed", null, null, role.TenantId));
                changed = true;
                activePermissionIds.Add(permId);
            }

            foreach (var link in existingLinks.Where(rp => !desiredPermissionIds.Contains(rp.PermissionId)))
            {
                link.RemovedOn = DateTime.UtcNow;
                link.RemovedBy = "system:seed";

                context.AuditLog.Add(AuditEntry.Create(
                    AuditAction.PermissionRemoved, $"{role.Id}/{link.PermissionId}", "system:seed", null, null, link.TenantId));
                changed = true;
            }

            if (!changed)
                continue;

            try
            {
                await context.SaveChangesAsync(ct);
            }
            catch (DbUpdateException)
            {
                // Same ordinary rolling-deploy race as the role-creation catch above, but for the
                // permission-wiring insert: two pods reconciling the same role concurrently can
                // both decide to add the same not-yet-linked permission and race to insert the
                // identical (RoleId, PermissionId) row. Whichever pod loses has nothing further
                // to do -- the winner already produced the same end state -- so clear this
                // context's change tracker (the failed SaveChangesAsync left these entries
                // tracked, which would otherwise make every subsequent role in this loop's save
                // fail with the same exception) and move on to the next role definition.
                _logger.LogWarning(
                    "Concurrent seed conflict reconciling permissions for role {RoleName}; assuming another instance completed it.",
                    roleDef.Name);
                (context as DbContext)?.ChangeTracker.Clear();
                continue;
            }

            // Invalidate every identity currently holding this role -- a permission REVOCATION
            // via reseed that isn't followed by a cache invalidation is a stale-PERMISSIVE
            // authorization hole, not just a UX lag (same reasoning as
            // RoleRepository.AddPermissionAsync/RemovePermissionAsync's own invalidation calls).
            var affectedIdentityIds = await context.UserRoles
                .Where(ur => ur.RoleId == role.Id && ur.RemovedOn == null)
                .Join(context.Users, ur => ur.UserId, u => u.Id, (ur, u) => new { u.IdentityId, ur.TenantId })
                .Select(x => new ValueTuple<string, string?>(x.IdentityId, x.TenantId))
                .ToListAsync(ct);

            foreach (var (identityId, tenantId) in affectedIdentityIds)
                await _cache.InvalidateUserAsync(identityId, tenantId, ct);
        }
    }
}
