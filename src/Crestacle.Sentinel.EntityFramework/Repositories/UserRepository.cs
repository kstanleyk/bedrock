using Crestacle.Sentinel.Core.DTOs;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Events;
using Crestacle.Sentinel.Core.Exceptions;
using Crestacle.Sentinel.Core.Interfaces;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Crestacle.Sentinel.EntityFramework.Repositories;

internal sealed class UserRepository(
    IAuthDbContext              context,
    ICurrentActor               actor,
    IPermissionCache            cache,
    ITenantContext              tenantContext,
    ISentinelEventPublisher     eventPublisher,
    ILogger<UserRepository>     logger)
    : IUserRepository
{
    public async Task<PagedResult<UserDto>> GetAllWithRolesAsync(
        int page = 1, int pageSize = 50, string? search = null, CancellationToken ct = default)
    {
        var tenantId    = tenantContext.TenantId;
        var searchLower = search?.ToLowerInvariant();

        var query = context.Users
            .AsNoTracking()
            .Where(u => tenantId == null || u.TenantId == tenantId)
            .Where(u => searchLower == null
                     || u.Email.ToLower().Contains(searchLower)
                     || (u.FullName != null && u.FullName.ToLower().Contains(searchLower)))
            .OrderBy(u => u.FullName);

        var total = await query.CountAsync(ct);

        var items = await query
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(u => new UserDto(
                u.Id,
                u.IdentityId,
                u.Email,
                u.FullName,
                u.Phone,
                // A UserRole row can itself be global (TenantId == null) when a global/super-
                // admin actor assigned it (AddRoleAsync stamps TenantId from the ACTOR's
                // context, not the target user's) -- the trailing `|| ur.TenantId == null`
                // mirrors the same fallback UserPermissionRepository.GetPermissionsForUserAsync
                // needed for the identical reason, so an actually-active, permission-granting
                // global assignment isn't invisible here (and in the two sibling methods below).
                u.UserRoles
                    .Where(ur => ur.RemovedOn == null
                              && (ur.ExpiresOn == null || ur.ExpiresOn > DateTime.UtcNow)
                              && (tenantId    == null  || ur.TenantId  == tenantId || ur.TenantId == null))
                    .Select(ur => new RoleSummaryDto(
                        ur.Role.Id, ur.Role.Name, ur.Role.DisplayName, ur.Role.Type.ToString(), ur.ExpiresOn))))
            .ToListAsync(ct);

        return new PagedResult<UserDto>(items, page, pageSize, total);
    }

    public async Task<UserDto?> GetByIdAsync(Guid userId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        return await context.Users
            .AsNoTracking()
            .Where(u => u.Id == userId && (tenantId == null || u.TenantId == tenantId))
            .Select(u => new UserDto(
                u.Id,
                u.IdentityId,
                u.Email,
                u.FullName,
                u.Phone,
                u.UserRoles
                    .Where(ur => ur.RemovedOn == null
                              && (ur.ExpiresOn == null || ur.ExpiresOn > DateTime.UtcNow)
                              && (tenantId    == null  || ur.TenantId  == tenantId || ur.TenantId == null))
                    .Select(ur => new RoleSummaryDto(
                        ur.Role.Id, ur.Role.Name, ur.Role.DisplayName, ur.Role.Type.ToString(), ur.ExpiresOn))))
            .FirstOrDefaultAsync(ct);
    }

    public async Task<UserDto?> GetByIdentityIdAsync(string identityId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        return await context.Users
            .AsNoTracking()
            .Where(u => u.IdentityId == identityId && (tenantId == null || u.TenantId == tenantId))
            .Select(u => new UserDto(
                u.Id,
                u.IdentityId,
                u.Email,
                u.FullName,
                u.Phone,
                u.UserRoles
                    .Where(ur => ur.RemovedOn == null
                              && (ur.ExpiresOn == null || ur.ExpiresOn > DateTime.UtcNow)
                              && (tenantId    == null  || ur.TenantId  == tenantId || ur.TenantId == null))
                    .Select(ur => new RoleSummaryDto(
                        ur.Role.Id, ur.Role.Name, ur.Role.DisplayName, ur.Role.Type.ToString(), ur.ExpiresOn))))
            .FirstOrDefaultAsync(ct);
    }

    public async Task<string?> GetIdentityIdAsync(Guid userId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Tenant-scoped like every other read in this class -- its two internal call sites
        // (AddRoleAsync/RemoveRoleAsync) already verify ownership of userId first, so this is a
        // no-op there, but UsersController.IsSelfAsync calls it directly on the raw route
        // parameter before any tenant check of its own.
        return await context.Users
            .Where(u => u.Id == userId && (tenantId == null || u.TenantId == tenantId))
            .Select(u => u.IdentityId)
            .FirstOrDefaultAsync(ct);
    }

    public async Task<Guid> CreateAsync(
        string identityId, string email, string? fullName = null, string? phone = null, string? tenantId = null,
        CancellationToken ct = default)
    {
        // IdentityId is globally unique by design (User's own doc comment) -- not tenant-scoped
        // like most other lookups in this class, since the row being checked for is the one
        // this very call would otherwise duplicate.
        var existingId = await context.Users
            .Where(u => u.IdentityId == identityId)
            .Select(u => (Guid?)u.Id)
            .FirstOrDefaultAsync(ct);
        if (existingId is { } existing)
        {
            logger.LogDebug("User already provisioned for identity {IdentityId} — skipping creation.", identityId);
            return existing;
        }

        var user = User.Create(identityId, email, fullName, phone, tenantId);
        context.Users.Add(user);

        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.UserCreated,
            user.Id.ToString(),
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            tenantId));

        try
        {
            await context.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            // The unique indexes on IdentityId/Email are the only constraints this insert can
            // violate -- a concurrent CreateAsync call for the identical identity committed
            // first. Same idempotent-collapse shape AddRoleAsync's own DbUpdateException catch
            // already uses: that row is exactly what this call wanted to produce, so return its
            // id rather than surfacing a 500 for what is, from the caller's perspective, success.
            logger.LogDebug(ex, "User for identity {IdentityId} was concurrently created by another request.", identityId);
            var racedId = await context.Users
                .Where(u => u.IdentityId == identityId)
                .Select(u => u.Id)
                .FirstAsync(ct);
            return racedId;
        }

        logger.LogInformation("User {UserId} provisioned for identity {IdentityId}.", user.Id, identityId);

        await eventPublisher.PublishAsync(new UserCreatedEvent(user.Id, identityId, tenantId, user.CreatedOn), ct);

        return user.Id;
    }

    public async Task AddRoleAsync(
        Guid      userId,
        Guid      roleId,
        DateTime? expiresOn = null,
        CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Ownership check: roleId must actually belong to the acting tenant (or be a global/
        // shared role, TenantId == null) before it can be attached to any user. Without this,
        // a tenant-A actor holding only User.Update could attach an arbitrary tenant-B-only
        // role (by guessing/enumerating its GUID) to a tenant-A user -- previously harmless
        // only by accident, because the global-role permission-resolution bug meant a
        // misassigned cross-tenant role resolved to no permissions either way; now that that
        // bug is fixed (global roles correctly grant permissions), an unchecked cross-tenant
        // assignment would be a real privilege-escalation path.
        // Fetched (not AnyAsync) because the new UserRole row below must be stamped with the
        // ROLE's own tenant, not the acting actor's -- same root-cause fix as
        // RoleRepository.AddPermissionAsync's RolePermission stamp and
        // PendingAssignmentRepository.CreateAsync's PendingAssignment stamp. Without this, a
        // GLOBAL actor (tenantId == null) assigning a TENANT-A-OWNED role stamps
        // UserRole.TenantId as null (the actor's own tenant) instead of "tenant-a", and the
        // cache invalidation below -- which must target whatever tenant key the granted user's
        // own subsequent requests resolve to -- invalidates the wrong (null) key, leaving the
        // newly granted permission invisible to that user until the cache naturally expires.
        var role = await context.Roles
            .FirstOrDefaultAsync(r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null), ct);
        if (role is null)
            throw new SentinelNotFoundException($"Role {roleId} not found.");

        // Ownership check on the TARGET USER too, not just the role: without this, a tenant-A
        // actor holding only User.Update could attach a GLOBAL role (which legitimately passes
        // the role check above -- global roles are usable by any tenant) to an arbitrary
        // tenant-B user by guessing/enumerating their userId, since nothing here ever confirmed
        // the user itself belongs to the acting tenant. GetByIdAsync/GetAllWithRolesAsync already
        // scope user visibility this way; this mutation path must match.
        var userExists = await context.Users
            .AnyAsync(u => u.Id == userId && (tenantId == null || u.TenantId == tenantId), ct);
        if (!userExists)
            throw new SentinelNotFoundException($"User {userId} not found.");

        // Not-removed rows for this (user, role) pair. Fetched (not AnyAsync) rather than a
        // single boolean check because an expired-but-never-removed row (ExpiresOn in the past,
        // RemovedOn still null -- nothing sweeps UserRole the way MarkExpiredBatchAsync sweeps
        // PendingAssignment) must be soft-deleted here before the fresh row below can be
        // inserted, or it collides with the ix_user_roles_active_* unique indexes even though
        // application logic has always treated it as inactive.
        var now = DateTime.UtcNow;
        var existingRows = await context.UserRoles
            .Where(ur => ur.UserId == userId && ur.RoleId == roleId && ur.RemovedOn == null)
            .ToListAsync(ct);
        var activeRow = existingRows.FirstOrDefault(ur => ur.ExpiresOn == null || ur.ExpiresOn > now);

        if (activeRow is not null)
        {
            logger.LogDebug("Role {RoleId} already active for user {UserId} — skipping assignment.", roleId, userId);
            return;
        }

        foreach (var stale in existingRows)
        {
            stale.RemovedOn = now;
            stale.RemovedBy = "system:expiry";
        }

        var identityId = await GetIdentityIdAsync(userId, ct);

        context.UserRoles.Add(new UserRole
        {
            Id        = Guid.NewGuid(),
            UserId    = userId,
            RoleId    = roleId,
            CreatedOn = now,
            ExpiresOn = expiresOn,
            TenantId  = role.TenantId,
        });

        // Stamped from role.TenantId (the GRANT's own tenant), not the acting actor's ambient
        // tenant -- same root-cause fix as the UserRole stamp two lines above. Without this, a
        // global actor (tenantId == null) granting a tenant-A-owned role produces a null-tenant
        // AuditEntry, which AuditRepository.GetAsync's own `a.TenantId == tenantId || a.TenantId
        // == null` fallback then shows to EVERY tenant's audit view, not just tenant-A's --
        // leaking this grant's actor/IP/user-agent across tenant boundaries.
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.RoleAssigned,
            $"{userId}/{roleId}",
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            role.TenantId));

        try
        {
            await context.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            // The ix_user_roles_active_* partial unique indexes are the only uniqueness
            // constraint this insert can violate -- a concurrent AddRoleAsync/ApproveAsync call
            // for the identical (user, role[, tenant]) pair committed first. That grant is
            // exactly what this call wanted to produce, so treat it as the same idempotent
            // "already active" outcome AddRoleAsync already returns for the non-concurrent case,
            // rather than surfacing a 500 for what is, from the caller's perspective, a success.
            logger.LogDebug(ex,
                "Role {RoleId} for user {UserId} was concurrently assigned by another request — skipping.",
                roleId, userId);
            return;
        }

        logger.LogInformation("Role {RoleId} assigned to user {UserId} (expiresOn={ExpiresOn}).", roleId, userId, expiresOn);

        // Invalidate under the GRANT's own tenant (role.TenantId, matching the UserRole stamp
        // above), not the acting actor's ambient tenant -- the target user's own subsequent
        // requests resolve their permission cache key under their own tenant context, which this
        // must match or the newly granted permission stays invisible to them until the cache
        // naturally expires.
        if (identityId is not null)
            await cache.InvalidateUserAsync(identityId, role.TenantId, ct);

        await eventPublisher.PublishAsync(
            new RoleAssignedEvent(userId, identityId, roleId, role.TenantId, expiresOn, DateTime.UtcNow), ct);
    }

    public async Task RemoveRoleAsync(Guid userId, Guid roleId, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Same `|| ur.TenantId == null` fallback as GetAllWithRolesAsync/GetByIdAsync/
        // GetByIdentityIdAsync -- without it, a tenant admin could SEE a globally-granted role
        // (via those now-fixed display methods) but never actually remove it: this lookup would
        // find nothing, silently return, and the controller would still report 200 OK, falsely
        // implying the revocation succeeded.
        var entry = await context.UserRoles
            .FirstOrDefaultAsync(ur => ur.UserId    == userId
                                    && ur.RoleId    == roleId
                                    && ur.RemovedOn == null
                                    && (tenantId    == null || ur.TenantId == tenantId || ur.TenantId == null), ct);

        if (entry is null)
        {
            logger.LogDebug("Active role {RoleId} not found for user {UserId} — nothing to remove.", roleId, userId);
            return;
        }

        var identityId = await GetIdentityIdAsync(userId, ct);

        // Soft delete — preserve the row for audit continuity.
        entry.RemovedOn = DateTime.UtcNow;
        entry.RemovedBy = actor.IdentityId ?? "system";

        // Stamped from entry.TenantId (the REMOVED ROW's own tenant), not the acting actor's
        // ambient tenant -- same reasoning as the cache invalidation just below.
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.RoleRemoved,
            $"{userId}/{roleId}",
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            entry.TenantId));

        await context.SaveChangesAsync(ct);

        logger.LogInformation("Role {RoleId} removed from user {UserId}.", roleId, userId);

        // Invalidate under the REMOVED ROW's own tenant (entry.TenantId), not the acting actor's
        // ambient tenant -- without this, a global actor (tenantId == null) revoking a
        // tenant-A-scoped role invalidates the (identity, null) cache key while the revoked
        // user's own requests resolve and cache permissions under (identity, "tenant-a"),
        // leaving the just-revoked permission active from cache for up to PermissionCacheTtl.
        if (identityId is not null)
            await cache.InvalidateUserAsync(identityId, entry.TenantId, ct);

        await eventPublisher.PublishAsync(
            new RoleRemovedEvent(userId, identityId, roleId, entry.TenantId, DateTime.UtcNow), ct);
    }

    public async Task MarkExpiredRolesBatchAsync(CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;

        // Fetched before the bulk update (ExecuteUpdateAsync doesn't materialize rows) so each
        // can get its own audit entry -- this is the identical end-state RemoveRoleAsync
        // produces (a time-bound grant losing effect), which already audits it; a grant lapsing
        // via this sweep is just as real a privilege change and must not be the one path that
        // leaves no trace in GET /api/auth/audit.
        // IdentityId joined in here too -- without it, this sweep was the only permission-
        // revoking mutation in the whole repository layer that never called
        // cache.InvalidateUserAsync (every sibling does: AddRoleAsync/RemoveRoleAsync just
        // above, RoleRepository.AddPermissionAsync/RemovePermissionAsync,
        // PendingAssignmentRepository.ApproveAsync), leaving a naturally-expired role's stale
        // permission set cached until PermissionCacheTtl elapses -- or, for a distributed cache
        // that relies on active invalidation rather than a TTL, until some unrelated mutation
        // happens to touch the same (identity, tenant) key.
        var toExpire = await context.UserRoles
            .Where(ur => ur.RemovedOn == null && ur.ExpiresOn != null && ur.ExpiresOn <= now)
            .Join(context.Users, ur => ur.UserId, u => u.Id,
                (ur, u) => new { ur.UserId, ur.RoleId, ur.TenantId, u.IdentityId })
            .ToListAsync(ct);

        if (toExpire.Count == 0)
        {
            logger.LogDebug("Role expiry sweep: no user roles to expire.");
            return;
        }

        var count = await context.UserRoles
            .Where(ur => ur.RemovedOn == null && ur.ExpiresOn != null && ur.ExpiresOn <= now)
            .ExecuteUpdateAsync(
                s => s.SetProperty(ur => ur.RemovedOn, now)
                      .SetProperty(ur => ur.RemovedBy, "system:expiry"), ct);

        foreach (var ur in toExpire)
        {
            context.AuditLog.Add(AuditEntry.Create(
                AuditAction.RoleExpired,
                $"{ur.UserId}/{ur.RoleId}",
                "system",
                null,
                null,
                ur.TenantId));
        }

        await context.SaveChangesAsync(ct);

        foreach (var (identityId, tenantId) in toExpire
            .Select(ur => (ur.IdentityId, ur.TenantId))
            .Distinct())
        {
            await cache.InvalidateUserAsync(identityId, tenantId, ct);
        }

        logger.LogInformation("Role expiry sweep: marked {Count} user role(s) as expired.", count);
    }
}
