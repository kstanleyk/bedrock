using Crestacle.Sentinel.Core.DTOs;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Enums;
using Crestacle.Sentinel.Core.Events;
using Crestacle.Sentinel.Core.Exceptions;
using Crestacle.Sentinel.Core.Interfaces;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Crestacle.Sentinel.EntityFramework.Repositories;

internal sealed class PendingAssignmentRepository(
    IAuthDbContext                          context,
    ICurrentActor                           actor,
    IPermissionCache                        cache,
    ITenantContext                          tenantContext,
    ISentinelEventPublisher                 eventPublisher,
    ILogger<PendingAssignmentRepository>    logger)
    : IPendingAssignmentRepository
{
    public async Task<PagedResult<PendingAssignmentDto>> GetPendingAsync(
        int page = 1, int pageSize = 50, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;
        var now      = DateTime.UtcNow;

        var query = context.PendingAssignments
            .AsNoTracking()
            .Where(pa => pa.Status    == AssignmentStatus.Pending
                      && pa.ExpiresOn > now
                      && (tenantId == null || pa.TenantId == tenantId || pa.TenantId == null))
            .OrderBy(pa => pa.RequestedOn);

        var total = await query.CountAsync(ct);

        var items = await query
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(pa => new PendingAssignmentDto(
                pa.Id, pa.UserId, pa.RoleId,
                pa.RequestedBy, pa.RequestedOn, pa.ExpiresOn,
                pa.Status.ToString(), pa.ReviewedBy, pa.ReviewedOn, pa.RejectionReason,
                pa.RoleExpiresOn))
            .ToListAsync(ct);

        return new PagedResult<PendingAssignmentDto>(items, page, pageSize, total);
    }

    public async Task<PendingAssignment?> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;
        return await context.PendingAssignments
            .FirstOrDefaultAsync(pa => pa.Id == id
                                     && (tenantId == null || pa.TenantId == tenantId || pa.TenantId == null), ct);
    }

    public async Task<PendingAssignment> CreateAsync(Guid userId, Guid roleId, DateTime? roleExpiresOn = null, CancellationToken ct = default)
    {
        var tenantId = tenantContext.TenantId;

        // Ownership check, mirroring UserRepository.AddRoleAsync's direct-assignment path. Without
        // this, a foreign-tenant role with RequiresDualApproval=true could be requested here with
        // no ownership check at all, and its display name would later leak into the target user's
        // role list/JWT claims once approved -- the exact gap AddRoleAsync's own check closes for
        // the non-dual-approval path. We need the role's own TenantId below too (not just a
        // boolean), so fetch the role itself rather than a separate AnyAsync probe.
        var role = await context.Roles.FirstOrDefaultAsync(
            r => r.Id == roleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null), ct);
        if (role is null)
            throw new SentinelNotFoundException($"Role {roleId} not found.");

        // Ownership check on the TARGET USER too, mirroring UserRepository.AddRoleAsync's own
        // (newly added) check on its direct-assignment path. Without this, two colluding
        // same-tenant admins could attach a role grant to an arbitrary foreign-tenant user via
        // THIS (dual-approval) path -- the role check above only validated the role, never the
        // user -- even though the identical direct-assignment path is correctly blocked from
        // doing the same thing. The resulting PendingAssignment/UserRole would be stamped with
        // the creating tenant's own TenantId against a user who doesn't actually belong to it,
        // invisible to the user's real tenant and only removable by the conspiring tenant.
        if (!await context.Users.AnyAsync(u => u.Id == userId && (tenantId == null || u.TenantId == tenantId), ct))
            throw new SentinelNotFoundException($"User {userId} not found.");

        // Stamp from the ROLE's own tenant, not the acting actor's -- same root-cause fix as
        // RoleRepository.AddPermissionAsync. Without this, a GLOBAL actor (super-admin) creating
        // a request for a TENANT-A-OWNED role stamps PendingAssignment.TenantId as null (their
        // own, global, tenant) instead of "tenant-a" -- and ApproveAsync's tenant check
        // (actorTenantId != pending.TenantId) never fires for a null pending.TenantId, letting
        // ANY unrelated tenant's actor approve a request that should only ever be approvable by
        // tenant-a (or another global actor), attaching a tenant-a-owned role to a tenant-a user
        // on a totally unrelated tenant's say-so.
        var pending = PendingAssignment.Create(
            userId,
            roleId,
            actor.IdentityId ?? "system",
            role.TenantId,
            roleExpiresOn);

        context.PendingAssignments.Add(pending);

        // Without this, a compliance reviewer using GET /api/auth/audit (gated on Audit.Read)
        // has no way to see who requested a privileged role grant -- only ApproveAsync wrote to
        // the audit log, so a request that's later approved shows only the approval, never who
        // asked for it in the first place, even though that's exactly the kind of accountability
        // a 4-Eyes control exists to provide.
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.RoleAssignmentRequested,
            $"{userId}/{roleId}",
            actor.IdentityId,
            actor.IpAddress,
            actor.UserAgent,
            role.TenantId));

        await context.SaveChangesAsync(ct);
        return pending;
    }

    public async Task<bool> ApproveAsync(Guid id, CancellationToken ct = default)
    {
        var pending = await context.PendingAssignments.FindAsync([id], ct);
        if (pending is null)
            return false;

        var tenantId = pending.TenantId;
        var actorTenantId = tenantContext.TenantId;

        // Tenant-ownership check: the approving actor must belong to the pending request's own
        // tenant (or either side be global/null) -- without this, any tenant's admin could
        // approve (or, in RejectAsync below, permanently kill) another tenant's dual-approval
        // role request just by knowing/enumerating its GUID, which is itself returned in the
        // 202 Accepted body of AssignRole. This is the exact control the whole PendingAssignment
        // subsystem exists to protect (4-Eyes on highest-privilege role grants), and GetPendingAsync
        // being correctly tenant-scoped gave a false sense that these IDs were already tenant-private.
        if (actorTenantId is not null && tenantId is not null && actorTenantId != tenantId)
        {
            logger.LogWarning(
                "Rejecting approval of pending assignment {Id}: actor tenant {ActorTenantId} does not own tenant {OwnerTenantId}.",
                id, actorTenantId, tenantId);
            return false;
        }

        var reviewer = actor.IdentityId ?? "system";

        // Enforce 4-Eyes: the approver must be different from the requestor.
        if (pending.RequestedBy == reviewer)
            return false;

        // Re-verify the role is still owned by (or global relative to) the pending request's own
        // tenant at approval time -- CreateAsync already checked this at request time, but the
        // role's own tenant assignment could change in between, and the dual-approval flow can
        // span an arbitrary amount of time (until ExpiresOn). Reject rather than mutate the
        // pending assignment toward a role that's no longer actually visible to this tenant.
        var roleStillOwned = await context.Roles.AnyAsync(
            r => r.Id == pending.RoleId && (tenantId == null || r.TenantId == tenantId || r.TenantId == null), ct);
        if (!roleStillOwned)
        {
            logger.LogWarning(
                "Rejecting approval of pending assignment {Id}: role {RoleId} is no longer visible to tenant {TenantId}.",
                id, pending.RoleId, tenantId);
            return false;
        }

        if (!pending.Approve(reviewer))
            return false;

        var identityId = await context.Users
            .Where(u => u.Id == pending.UserId)
            .Select(u => u.IdentityId)
            .FirstOrDefaultAsync(ct);

        // Same "one active assignment per (User, Role)" invariant UserRoleConfiguration documents
        // and UserRepository.AddRoleAsync's own activeExists guard already enforces on the direct-
        // assignment path. Without this, two separate PendingAssignment requests for the identical
        // (userId, roleId) pair -- nothing in CreateAsync dedupes them -- could each be approved
        // independently, creating two active UserRole rows for the same grant; a later single
        // RemoveRoleAsync call would then soft-delete only one of them, silently leaving the
        // "revoked" role still active via its undetected twin.
        //
        // This in-memory check alone is a TOCTOU race: two near-simultaneous ApproveAsync calls
        // for the same pair (two genuinely concurrent HTTP approvals) can each read "no active
        // row" before either commits, both insert, and both succeed. The ix_user_roles_active_*
        // partial unique indexes (UserRoleConfiguration) are the real backstop that closes that
        // window at the database level; the DbUpdateException catch below handles the case where
        // this request loses that race. Non-removed-but-expired sibling rows are stamped here too
        // (mirroring AddRoleAsync) since nothing sweeps UserRole.ExpiresOn into RemovedOn, and an
        // un-swept expired row would otherwise collide with those same indexes.
        var now = DateTime.UtcNow;
        var existingUserRoles = await context.UserRoles
            .Where(ur => ur.UserId == pending.UserId && ur.RoleId == pending.RoleId && ur.RemovedOn == null)
            .ToListAsync(ct);
        var activeUserRole = existingUserRoles.FirstOrDefault(ur => ur.ExpiresOn == null || ur.ExpiresOn > now);

        // Create the actual role assignment atomically with the approval.
        // RoleExpiresOn carries the time-bound constraint submitted by the original requestor.
        UserRole? insertedUserRole = null;
        if (activeUserRole is null)
        {
            foreach (var stale in existingUserRoles)
            {
                stale.RemovedOn = now;
                stale.RemovedBy = "system:expiry";
            }

            insertedUserRole = new UserRole
            {
                Id        = Guid.NewGuid(),
                UserId    = pending.UserId,
                RoleId    = pending.RoleId,
                CreatedOn = now,
                ExpiresOn = pending.RoleExpiresOn,
                TenantId  = tenantId,
            };
            context.UserRoles.Add(insertedUserRole);
        }

        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.RoleAssigned,
            $"{pending.UserId}/{pending.RoleId}",
            reviewer,
            actor.IpAddress,
            actor.UserAgent,
            tenantId));

        // Explicit transaction boundary: the PendingAssignment status change and the
        // new UserRole are two separate aggregates and must commit or roll back together.
        // The in-memory provider (used in unit tests) doesn't support real transactions,
        // so skip wrapping there — a single SaveChangesAsync is already atomic on it.
        var useTransaction = context.Database.IsRelational();
        var transaction = useTransaction ? await context.Database.BeginTransactionAsync(ct) : null;
        try
        {
            await context.SaveChangesAsync(ct);
            if (transaction is not null)
                await transaction.CommitAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // Another approver saved first — our RowVersion is stale.
            if (transaction is not null)
                await transaction.RollbackAsync(ct);
            logger.LogWarning("Concurrency conflict approving pending assignment {Id} — another approver saved first.", id);
            return false;
        }
        catch (DbUpdateException) when (insertedUserRole is not null)
        {
            // A concurrent approval (of this same request, or a sibling PendingAssignment for the
            // identical pair) won the race against ix_user_roles_active_* and committed the
            // UserRole insert first. This approval is still legitimate — every tenant/4-Eyes/role
            // check above passed — it's just redundant with the grant the winner already created.
            // Roll back, drop the now-duplicate insert, and retry so this request's own
            // PendingAssignment status change still commits.
            if (transaction is not null)
                await transaction.RollbackAsync(ct);
            // insertedUserRole is still in the Added state (never actually persisted — the
            // transaction rolled back) so Remove() detaches it rather than queuing a delete.
            context.UserRoles.Remove(insertedUserRole);
            insertedUserRole = null;

            var retryTransaction = useTransaction ? await context.Database.BeginTransactionAsync(ct) : null;
            try
            {
                await context.SaveChangesAsync(ct);
                if (retryTransaction is not null)
                    await retryTransaction.CommitAsync(ct);
            }
            catch (DbUpdateConcurrencyException)
            {
                if (retryTransaction is not null)
                    await retryTransaction.RollbackAsync(ct);
                logger.LogWarning(
                    "Concurrency conflict approving pending assignment {Id} on retry after active-role race.", id);
                return false;
            }
            finally
            {
                if (retryTransaction is not null)
                    await retryTransaction.DisposeAsync();
            }

            logger.LogInformation(
                "Pending assignment {Id} approved by {Reviewer}; role grant already existed via a concurrent approval.",
                id, reviewer);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
        }

        logger.LogInformation("Pending assignment {Id} approved by {Reviewer}.", id, reviewer);

        if (identityId is not null)
            await cache.InvalidateUserAsync(identityId, tenantId, ct);

        await eventPublisher.PublishAsync(
            new AssignmentApprovedEvent(id, pending.UserId, identityId, pending.RoleId, pending.TenantId, reviewer, DateTime.UtcNow, pending.RoleExpiresOn), ct);

        return true;
    }

    public async Task<bool> RejectAsync(Guid id, string? reason, CancellationToken ct = default)
    {
        var pending = await context.PendingAssignments.FindAsync([id], ct);
        if (pending is null)
            return false;

        // Same tenant-ownership check as ApproveAsync -- a cross-tenant actor must not be able
        // to kill another tenant's pending role request either.
        var actorTenantId = tenantContext.TenantId;
        if (actorTenantId is not null && pending.TenantId is not null && actorTenantId != pending.TenantId)
        {
            logger.LogWarning(
                "Rejecting rejection of pending assignment {Id}: actor tenant {ActorTenantId} does not own tenant {OwnerTenantId}.",
                id, actorTenantId, pending.TenantId);
            return false;
        }

        var reviewer = actor.IdentityId ?? "system";

        // Enforce 4-Eyes: the rejecter must be different from the requestor.
        if (pending.RequestedBy == reviewer)
            return false;

        if (!pending.Reject(reviewer, reason))
            return false;

        // Without this, RejectAsync was the one state transition in the whole 4-Eyes flow with
        // no audit trail at all -- a compliance reviewer could see a request was CREATED
        // (now that CreateAsync writes one too) and see one was APPROVED, but a rejection left
        // zero trace in the one subsystem whose purpose is being the audit log, visible only on
        // the PendingAssignment row itself, gated behind a DIFFERENT permission.
        context.AuditLog.Add(AuditEntry.Create(
            AuditAction.RoleAssignmentRejected,
            $"{pending.UserId}/{pending.RoleId}",
            reviewer,
            actor.IpAddress,
            actor.UserAgent,
            pending.TenantId));

        try
        {
            await context.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            logger.LogWarning("Concurrency conflict rejecting pending assignment {Id}.", id);
            return false;
        }

        logger.LogInformation("Pending assignment {Id} rejected by {Reviewer}.", id, reviewer);
        return true;
    }

    public async Task MarkExpiredBatchAsync(CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;

        // Fetched before the bulk update (ExecuteUpdateAsync doesn't materialize rows, so there
        // is no other way to know which ones it's about to touch) so each can get its own audit
        // entry -- without this, a lapsed request for a privileged role left no trace at all in
        // GET /api/auth/audit, even though every OTHER state transition on this aggregate
        // (CreateAsync, ApproveAsync, RejectAsync) already does.
        var toExpire = await context.PendingAssignments
            .Where(pa => pa.Status == AssignmentStatus.Pending && pa.ExpiresOn <= now)
            .Select(pa => new { pa.Id, pa.UserId, pa.RoleId, pa.RequestedBy, pa.TenantId })
            .ToListAsync(ct);

        if (toExpire.Count == 0)
        {
            logger.LogDebug("Expiry sweep: no pending assignments to expire.");
            return;
        }

        var count = await context.PendingAssignments
            .Where(pa => pa.Status == AssignmentStatus.Pending && pa.ExpiresOn <= now)
            .ExecuteUpdateAsync(
                s => s.SetProperty(pa => pa.Status, AssignmentStatus.Expired), ct);

        foreach (var pa in toExpire)
        {
            context.AuditLog.Add(AuditEntry.Create(
                AuditAction.RoleAssignmentExpired,
                $"{pa.UserId}/{pa.RoleId}",
                "system",
                null,
                null,
                pa.TenantId));
        }

        await context.SaveChangesAsync(ct);

        logger.LogInformation("Expiry sweep: marked {Count} pending assignment(s) as expired.", count);
    }
}
