using System.Data;
using Crestacle.Sentinel.Core.DTOs;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Exceptions;
using Crestacle.Sentinel.Core.Interfaces;
using Microsoft.EntityFrameworkCore;

namespace Crestacle.Sentinel.EntityFramework.Repositories;

internal sealed class PermissionConflictRepository(
    IAuthDbContext context,
    ICurrentActor  actor,
    ITenantContext tenantContext)
    : IPermissionConflictRepository
{
    public async Task<IReadOnlyList<PermissionConflictDto>> GetAllAsync(CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // This is a VISIBILITY filter (what can the caller see?), deliberately permissive for a
        // global caller -- a super-admin listing conflict rules is meant to see every tenant's,
        // same as every other global-actor read elsewhere in this codebase. Callers that use the
        // result to decide which rules APPLY to a specific role (not just to display them) must
        // filter the returned TenantId themselves against that role's own tenant -- using this
        // caller-visibility filter for that purpose is the exact bug fixed in HasConflictAsync
        // below and in SentinelSeeder.SeedRolesAsync, which now filters this list to TenantId
        // == null (it only ever wires GLOBAL roles, so only GLOBAL rules may ever apply).
        return await context.PermissionConflicts
            .AsNoTracking()
            .Where(pc => tenantId == null || pc.TenantId == tenantId || pc.TenantId == null)
            .OrderBy(pc => pc.PermissionIdA)
            .Select(pc => new PermissionConflictDto(pc.Id, pc.PermissionIdA, pc.PermissionIdB, pc.CreatedBy, pc.CreatedOn, pc.TenantId))
            .ToListAsync(ct);
    }

    public async Task<bool> HasConflictAsync(Guid roleId, string newPermissionId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Get all permission IDs currently active on this role. Must also see a global role's
        // global RolePermission rows from a tenant-scoped caller (same fix as
        // UserPermissionRepository/RoleRepository) -- otherwise SoD conflict detection silently
        // sees an empty permission set for any global role and never flags a real conflict.
        var existing = await context.RolePermissions
            .Where(rp => rp.RoleId    == roleId
                      && rp.RemovedOn == null
                      && (tenantId == null || rp.TenantId == tenantId || rp.TenantId == null))
            .Select(rp => rp.PermissionId)
            .ToListAsync(ct);

        if (existing.Count == 0)
            return false;

        // Which SoD RULES apply is determined by the ROLE's own tenant, not the acting actor's.
        // The previous version filtered by the ACTOR's ambient tenant (tenantId == null ||
        // pc.TenantId == tenantId || pc.TenantId == null) -- for a genuinely global actor
        // (tenantId == null), that is trivially true for every row, so a global actor adding a
        // permission to a GLOBAL role picked up every OTHER tenant's own private SoD rules too.
        // Confirmed live: tenant-A's own (ordinarily-privileged, Role.Update-gated) conflict rule
        // between two permissions silently blocked an entirely unrelated global-admin action on
        // a global role. A global role must only ever be constrained by GLOBAL rules; a
        // tenant-owned role by its own tenant's rules plus global ones -- never a third tenant's.
        var roleTenantId = await context.Roles
            .Where(r => r.Id == roleId)
            .Select(r => r.TenantId)
            .FirstOrDefaultAsync(ct);

        return await context.PermissionConflicts
            .Where(pc => pc.TenantId == roleTenantId || pc.TenantId == null)
            .AnyAsync(pc =>
                (pc.PermissionIdA == newPermissionId && existing.Contains(pc.PermissionIdB)) ||
                (pc.PermissionIdB == newPermissionId && existing.Contains(pc.PermissionIdA)), ct);
    }

    public async Task AddConflictAsync(string permissionIdA, string permissionIdB, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // PermissionConflict.Create normalizes the pair (lexicographically smaller first), so
        // build the entity first to get that normalized order before checking for an existing
        // duplicate under it.
        var conflict = PermissionConflict.Create(
            permissionIdA,
            permissionIdB,
            actor.IdentityId ?? "system",
            tenantId);

        // Idempotency check: the check alone is a TOCTOU race -- two concurrent calls for the
        // identical pair can each see "no row yet" before either commits -- so wrap it in a
        // Serializable transaction the same way RoleRepository.AddPermissionAsync's own
        // check-then-insert race is closed; the in-memory provider (unit tests) doesn't support
        // transactions at all, so it keeps the prior check-then-insert behaviour there.
        // PermissionConflictConfiguration's partial unique indexes are the real backstop for
        // BOTH the tenant-scoped and null-tenant/global case (previously only the tenant-scoped
        // case had a real constraint, since a plain (PermissionIdA, PermissionIdB, TenantId)
        // index never catches a duplicate when TenantId is null -- confirmed live that without
        // a real constraint there, the null-tenant race was only ever caught by PostgreSQL's
        // serializable-transaction read-write anti-dependency check at COMMIT time, which raises
        // a raw, unwrapped exception neither catch clause below could ever see).
        var useTransaction = context.Database.IsRelational();
        var transaction = useTransaction
            ? await context.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct)
            : null;

        try
        {
            var alreadyExists = await context.PermissionConflicts.AnyAsync(
                pc => pc.PermissionIdA == conflict.PermissionIdA
                   && pc.PermissionIdB == conflict.PermissionIdB
                   && pc.TenantId      == tenantId, ct);
            if (alreadyExists)
                return;

            context.PermissionConflicts.Add(conflict);

            // Without this, AddConflictAsync/RemoveConflictAsync were the one remaining
            // mutation path with zero audit trail -- an admin could silently delete the SoD
            // rule blocking a toxic permission pair from coexisting on a role, then grant the
            // now-unblocked permission (which IS audited on the role side) with no record
            // anywhere of who removed the guardrail or when.
            context.AuditLog.Add(AuditEntry.Create(
                AuditAction.PermissionConflictAdded,
                $"{conflict.PermissionIdA}/{conflict.PermissionIdB}",
                actor.IdentityId,
                actor.IpAddress,
                actor.UserAgent,
                tenantId));

            await context.SaveChangesAsync(ct);

            if (transaction is not null)
                await transaction.CommitAsync(ct);
        }
        // PostgreSQL's native serializable-transaction conflict (SQLSTATE 40001) can surface
        // from either SaveChangesAsync or CommitAsync -- confirmed live (4 concurrent calls for
        // the identical null-tenant pair, 3 of 4 threw a raw, uncaught Npgsql.PostgresException)
        // -- this project deliberately has no package reference to any specific EF Core
        // provider, so the exact provider exception type can't be caught directly. Translate to
        // SentinelConcurrencyException (same as RoleRepository.AddPermissionAsync's identical
        // fix) rather than letting an unhandled 500 reach the caller for what is, to the loser
        // of the race, an entirely ordinary concurrent admin request.
        catch (DbUpdateException ex) when (useTransaction)
        {
            if (transaction is not null)
                await transaction.RollbackAsync(ct);
            throw new SentinelConcurrencyException(
                $"Concurrent write conflict adding permission conflict {conflict.PermissionIdA}/{conflict.PermissionIdB}.", ex);
        }
        catch (InvalidOperationException ex) when (useTransaction)
        {
            if (transaction is not null)
                await transaction.RollbackAsync(ct);
            throw new SentinelConcurrencyException(
                $"Concurrent write conflict adding permission conflict {conflict.PermissionIdA}/{conflict.PermissionIdB}.", ex);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
        }
    }

    public async Task RemoveConflictAsync(Guid conflictId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Tenant-ownership check, same pattern as GetAllAsync/HasConflictAsync above -- without
        // this, a tenant-A actor holding only Role.Update could silently delete tenant-B's own
        // Separation-of-Duties rule by guessing/enumerating its GUID, after which tenant-B's own
        // (correctly tenant-scoped) RoleRepository.AddPermissionAsync SoD check would find no
        // conflict and allow a toxic permission combination onto a tenant-B role.
        var entry = await context.PermissionConflicts
            .FirstOrDefaultAsync(pc => pc.Id == conflictId
                                     && (tenantId == null || pc.TenantId == tenantId || pc.TenantId == null), ct);
        if (entry is null)
            return;

        context.PermissionConflicts.Remove(entry);
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.PermissionConflictRemoved,
            $"{entry.PermissionIdA}/{entry.PermissionIdB}",
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            entry.TenantId));

        await context.SaveChangesAsync(ct);
    }
}
