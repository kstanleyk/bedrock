using System.Data;
using Crestacle.Sentinel.Core.DTOs;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Exceptions;
using Crestacle.Sentinel.Core.Interfaces;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Crestacle.Sentinel.EntityFramework.Repositories;

internal sealed class RoleRepository(
    IAuthDbContext                context,
    ICurrentActor                 actor,
    IPermissionCache              cache,
    ITenantContext                tenantContext,
    IPermissionConflictRepository conflictRepository,
    ILogger<RoleRepository>       logger)
    : IRoleRepository
{
    public async Task<PagedResult<RoleDto>> GetAllWithPermissionsAsync(
        int page = 1, int pageSize = 50, string? search = null, CancellationToken ct = default)
    {
        var tenantId    = tenantContext.TenantId;
        var searchLower = search?.ToLowerInvariant();

        // Global/shared roles (TenantId == null, see Role.TenantId's own doc comment) must be
        // visible to a tenant-scoped caller too, not just when the caller itself has no tenant.
        var query = context.Roles
            .AsNoTracking()
            .Where(r => tenantId == null || r.TenantId == tenantId || r.TenantId == null)
            .Where(r => searchLower == null
                     || r.Name.ToLower().Contains(searchLower)
                     || (r.DisplayName != null && r.DisplayName.ToLower().Contains(searchLower)))
            .OrderBy(r => r.Type)
            .ThenBy(r => r.Name);

        var total = await query.CountAsync(ct);

        var items = await query
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(r => new RoleDto(
                r.Id,
                r.Name,
                r.DisplayName,
                r.Type.ToString(),
                r.RequiresDualApproval,
                r.RolePermissions
                    .Where(rp => rp.RemovedOn == null
                              && (tenantId == null || rp.TenantId == tenantId || rp.TenantId == null))
                    .Select(rp => new PermissionDto(
                        rp.Permission.Id,
                        rp.Permission.Feature,
                        rp.Permission.Action,
                        rp.Permission.Group,
                        rp.Permission.Description))))
            .ToListAsync(ct);

        return new PagedResult<RoleDto>(items, page, pageSize, total);
    }

    public async Task<RoleDto?> GetByIdAsync(Guid roleId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        return await context.Roles
            .AsNoTracking()
            .Where(r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null))
            .Select(r => new RoleDto(
                r.Id,
                r.Name,
                r.DisplayName,
                r.Type.ToString(),
                r.RequiresDualApproval,
                r.RolePermissions
                    .Where(rp => rp.RemovedOn == null
                              && (tenantId == null || rp.TenantId == tenantId || rp.TenantId == null))
                    .Select(rp => new PermissionDto(
                        rp.Permission.Id,
                        rp.Permission.Feature,
                        rp.Permission.Action,
                        rp.Permission.Group,
                        rp.Permission.Description))))
            .FirstOrDefaultAsync(ct);
    }

    public async Task<RoleType?> GetRoleTypeAsync(Guid roleId, CancellationToken ct = default)
    {
        // Tenant-filtered like GetByIdAsync/GetAllWithPermissionsAsync above -- a foreign-tenant
        // role must be invisible here too (returns null, same as "doesn't exist"), otherwise a
        // caller using this to decide whether a role is the API-immutable Internal type (see
        // RolesController.IsProtectedRoleAsync) would leak that fact about a role it has no
        // business even knowing exists.
        var tenantId = tenantContext.TenantId;
        return await context.Roles
            .Where(r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null))
            .Select(r => (RoleType?)r.Type)
            .FirstOrDefaultAsync(ct);
    }

    public async Task<bool> RequiresDualApprovalAsync(Guid roleId, CancellationToken ct = default)
    {
        // Tenant-filtered for the same reason as GetRoleTypeAsync above. This also closes a real
        // privilege-escalation path: UsersController.AssignRole calls this to decide whether to
        // route through the (less-guarded) pending-approval flow instead of AddRoleAsync's own
        // ownership check. An unfiltered true/false here let a foreign-tenant role with
        // RequiresDualApproval=true bypass AddRoleAsync's ownership check entirely. Returning
        // false for an invisible role routes it to AddRoleAsync instead, where the ownership
        // check correctly rejects it with 404.
        var tenantId = tenantContext.TenantId;
        return await context.Roles
            .Where(r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null))
            .Select(r => r.RequiresDualApproval)
            .FirstOrDefaultAsync(ct);
    }

    public async Task AddPermissionAsync(Guid roleId, string permissionId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Ownership check: roleId must actually belong to the acting tenant (or be global),
        // mirroring UserRepository.AddRoleAsync's own check -- without this, a tenant-A actor
        // holding only Role.Update could mutate the permission set of an arbitrary tenant-B-only
        // role by guessing/enumerating its GUID. We need the role's own TenantId below (not just
        // a boolean), so fetch the role itself rather than a separate AnyAsync probe.
        var role = await context.Roles.FirstOrDefaultAsync(
            r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null), ct);
        if (role is null)
            throw new SentinelNotFoundException($"Role {roleId} not found.");

        // Fail fast with a meaningful error rather than letting the DB throw a FK violation.
        if (!await context.Permissions.AnyAsync(p => p.Id == permissionId, ct))
            throw new SentinelNotFoundException($"Permission '{permissionId}' does not exist.");

        // The Separation-of-Duties check (below) and the insert must be atomic: without a
        // serializable transaction, two concurrent AddPermissionAsync calls granting two
        // mutually-conflicting permissions to the same role can each see "no conflict yet" and
        // both succeed, silently violating SoD. Relational providers support Serializable;
        // the in-memory provider (unit tests) does not support transactions at all, so it keeps
        // the prior check-then-insert behaviour -- correctness there is covered by the dedicated
        // SQLite-backed concurrency test instead.
        var useTransaction = context.Database.IsRelational();
        var transaction = useTransaction
            ? await context.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct)
            : null;

        try
        {
            // RolePermission's primary key is (RoleId, PermissionId) with no tenant/RemovedOn
            // dimension -- a previously-removed (soft-deleted) row for this exact pair still
            // occupies that key. Fetch it (active or not) rather than probing with AnyAsync:
            // re-adding after a remove must UPDATE that existing row, not Add() a brand-new
            // entity with a colliding PK -- the latter compiles and passes against the InMemory
            // provider (which doesn't enforce the constraint the same way) but throws a unique-
            // constraint violation against any real relational database.
            var existing = await context.RolePermissions
                .FirstOrDefaultAsync(rp => rp.RoleId == roleId && rp.PermissionId == permissionId, ct);

            if (existing is { RemovedOn: null })
                return;

            if (await conflictRepository.HasConflictAsync(roleId, permissionId, ct))
                throw new SentinelPermissionConflictException(
                    "This permission conflicts with an existing permission on the role (Separation of Duties).");

            var affectedIdentityIds = await AffectedIdentityIdsAsync(roleId, tenantId, ct);

            // Stamp from the ROLE's own tenant, not the acting actor's -- for a global role
            // (role.TenantId == null) this is always null regardless of which tenant's actor
            // added it (equal to the actor's tenant for a tenant-owned role, since the ownership
            // check above already requires that match). Stamping from the actor instead would
            // make a global role's permission set only visible to whichever tenant happened to
            // add each permission (the read-side filter in UserPermissionRepository/RoleRepository
            // requires rp.TenantId == callingTenant || null -- a non-null, foreign-tenant stamp
            // matches neither), silently breaking "global role" for every OTHER tenant the moment
            // a tenant-scoped (rather than true global/super-admin) actor touches it.
            if (existing is not null)
            {
                existing.RemovedOn = null;
                existing.RemovedBy = null;
                existing.CreatedOn = DateTime.UtcNow;
                existing.TenantId  = role.TenantId;
            }
            else
            {
                context.RolePermissions.Add(new RolePermission
                {
                    RoleId       = roleId,
                    PermissionId = permissionId,
                    CreatedOn    = DateTime.UtcNow,
                    TenantId     = role.TenantId,
                });
            }

            // Stamped from role.TenantId (the GRANT's own tenant), not the acting actor's
            // ambient tenant -- same root-cause fix as the RolePermission stamp just above.
            // Without this, a global actor granting a tenant-A-owned role's permission produces
            // a null-tenant AuditEntry, visible to EVERY tenant via AuditRepository.GetAsync's
            // own null-tenant fallback, leaking this grant's actor/IP/user-agent cross-tenant.
            context.AuditLog.Add(AuditEntry.Create(
                AuditAction.PermissionAssigned,
                $"{roleId}/{permissionId}",
                actor.IdentityId,
                actor.IpAddress,
                actor.UserAgent,
                role.TenantId));

            try
            {
                await context.SaveChangesAsync(ct);

                if (transaction is not null)
                    await transaction.CommitAsync(ct);
            }
            catch (DbUpdateConcurrencyException ex)
            {
                logger.LogWarning("Concurrency conflict adding permission {PermissionId} to role {RoleId}.", permissionId, roleId);
                throw new SentinelConcurrencyException(
                    $"Concurrent write conflict on role {roleId}.", ex);
            }
            // PostgreSQL's native serializable-transaction conflict (SQLSTATE 40001) can surface
            // from either SaveChangesAsync or CommitAsync -- confirmed live, it reaches here as
            // either a raw DbUpdateException or an InvalidOperationException wrapping it,
            // neither of which this project catches anywhere else, since it deliberately has no
            // package reference to any specific EF Core provider (so the exact provider
            // exception type can't be caught directly). Translate both to the same
            // SentinelConcurrencyException the DbUpdateConcurrencyException branch above already
            // throws -- callers (RolesController) already handle that one; without this, an
            // ordinary pair of concurrent AddPermissionAsync calls (even granting the SAME,
            // non-conflicting permission -- confirmed live, no SoD conflict needed to trigger
            // this) surfaces as an unhandled 500 instead of a 409 the caller can retry.
            catch (DbUpdateException ex) when (useTransaction)
            {
                logger.LogWarning("Serialization conflict adding permission {PermissionId} to role {RoleId}.", permissionId, roleId);
                throw new SentinelConcurrencyException(
                    $"Concurrent write conflict on role {roleId}.", ex);
            }
            catch (InvalidOperationException ex) when (useTransaction)
            {
                logger.LogWarning("Serialization conflict adding permission {PermissionId} to role {RoleId}.", permissionId, roleId);
                throw new SentinelConcurrencyException(
                    $"Concurrent write conflict on role {roleId}.", ex);
            }

            logger.LogInformation("Permission {PermissionId} added to role {RoleId}.", permissionId, roleId);

            foreach (var (id, affectedTenantId) in affectedIdentityIds)
                await cache.InvalidateUserAsync(id, affectedTenantId, ct);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
        }
    }

    public async Task RemovePermissionAsync(Guid roleId, string permissionId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Same ownership check as AddPermissionAsync -- a tenant-A actor must not be able to
        // mutate a tenant-B-only role's permissions just because it can guess/enumerate its GUID.
        if (!await context.Roles.AnyAsync(
                r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null), ct))
            return;

        // No separate tenant filter needed here: RolePermission's primary key is (RoleId,
        // PermissionId) with no tenant dimension -- there is only ever ONE active row per pair,
        // system-wide. AddPermissionAsync now stamps that row's TenantId from the ROLE's own
        // tenant (not the acting actor's), so for a global role it's always null regardless of
        // which tenant added it; the role-ownership check above is what actually gates who may
        // act on this (roleId, permissionId) pair at all.
        var entry = await context.RolePermissions
            .FirstOrDefaultAsync(rp => rp.RoleId       == roleId
                                    && rp.PermissionId == permissionId
                                    && rp.RemovedOn    == null, ct);

        if (entry is null)
            return;

        var affectedIdentityIds = await AffectedIdentityIdsAsync(roleId, tenantId, ct);

        // Soft delete — preserve the row for audit continuity.
        entry.RemovedOn = DateTime.UtcNow;
        entry.RemovedBy = actor.IdentityId ?? "system";

        // Stamped from entry.TenantId (the REMOVED ROW's own tenant, originally stamped from
        // role.TenantId by AddPermissionAsync), not the acting actor's ambient tenant.
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.PermissionRemoved,
            $"{roleId}/{permissionId}",
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            entry.TenantId));

        try
        {
            await context.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException ex)
        {
            logger.LogWarning("Concurrency conflict removing permission {PermissionId} from role {RoleId}.", permissionId, roleId);
            throw new SentinelConcurrencyException(
                $"Concurrent write conflict on role {roleId}.", ex);
        }

        logger.LogInformation("Permission {PermissionId} removed from role {RoleId}.", permissionId, roleId);

        foreach (var (id, affectedTenantId) in affectedIdentityIds)
            await cache.InvalidateUserAsync(id, affectedTenantId, ct);
    }

    /// <summary>
    /// Returns each affected identity paired with ITS OWN <see cref="UserRole.TenantId"/> --
    /// not the acting actor's tenant. When the actor is global (<paramref name="tenantId"/> is
    /// null) mutating a global role, the affected identities can span multiple different
    /// tenants; invalidating the permission cache under a single shared tenant key (the actor's)
    /// instead of each identity's own would leave every tenant-scoped holder's real cache entry
    /// (keyed by ITS OWN tenant, per <see cref="UserPermissionRepository.GetPermissionsForUserAsync"/>)
    /// stale -- on a permission REVOCATION from a global role, that's a stale-PERMISSIVE
    /// authorization hole, not just a UX lag.
    /// </summary>
    private async Task<List<(string IdentityId, string? TenantId)>> AffectedIdentityIdsAsync(
        Guid      roleId,
        string?   tenantId,
        CancellationToken ct)
        => await context.UserRoles
            .Where(ur => ur.RoleId    == roleId
                      && ur.RemovedOn == null
                      // A global UserRole assignment (TenantId == null -- assigned by a global
                      // actor) of THIS role must be included even when the mutating actor is
                      // tenant-scoped, mirroring the same global-row fallback applied to
                      // RolePermission/UserPermissionRepository filters elsewhere -- otherwise
                      // that identity's cache entry is never even considered for invalidation.
                      && (tenantId   == null || ur.TenantId == tenantId || ur.TenantId == null))
            .Join(context.Users, ur => ur.UserId, u => u.Id, (ur, u) => new { u.IdentityId, ur.TenantId })
            .Select(x => new ValueTuple<string, string?>(x.IdentityId, x.TenantId))
            .ToListAsync(ct);
}
