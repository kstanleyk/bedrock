using Crestacle.Sentinel.Core.DTOs;

namespace Crestacle.Sentinel.Core.Interfaces;

public interface IUserRepository
{
    Task<PagedResult<UserDto>> GetAllWithRolesAsync(
        int page = 1, int pageSize = 50, string? search = null, CancellationToken ct = default);

    /// <summary>Returns a single user with their active roles, or null if not found.</summary>
    Task<UserDto?> GetByIdAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Returns a single user with their active roles, looked up by the external
    /// <c>IdentityId</c> (e.g. the consuming application's own user id, as a string) rather
    /// than Sentinel's internal primary key -- the two are architecturally distinct Guids.
    /// Callers that only have the external identity (e.g. a claims enricher called with the
    /// host application's own user id) must use this, not <see cref="GetByIdAsync"/>.
    /// </summary>
    Task<UserDto?> GetByIdentityIdAsync(string identityId, CancellationToken ct = default);

    /// <summary>Returns the external IdentityId for the given internal user ID, or null if not found.</summary>
    Task<string?> GetIdentityIdAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Provisions a Sentinel <c>User</c> row for an external identity (e.g. a just-registered
    /// Bedrock account) so it can subsequently be granted roles via <see cref="AddRoleAsync"/> --
    /// there was previously no library-level way to do this at all; a consumer had no path from
    /// "a user just registered with the auth provider" to "Sentinel knows this identity exists."
    /// </summary>
    /// <param name="identityId">
    /// The external auth system's own user id, as a string -- becomes <c>User.IdentityId</c>,
    /// globally unique by design (<see cref="Entities.User"/>'s own doc comment), not
    /// tenant-scoped.
    /// </param>
    /// <param name="email">The identity's email address.</param>
    /// <param name="fullName">Optional display name.</param>
    /// <param name="phone">Optional phone number.</param>
    /// <param name="tenantId">
    /// The tenant this user belongs to, or <see langword="null"/> for a single-tenant
    /// deployment. Stamped on the created row as-is -- not defaulted from the ambient
    /// <c>ITenantContext</c>, since this is most often called for an identity that has no
    /// ambient tenant session of its own yet (e.g. mid-registration, before any token exists).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The new (or, if <paramref name="identityId"/> already has a <c>User</c> row, the
    /// existing) row's internal id -- idempotent by design, since <c>IdentityId</c> is globally
    /// unique and a caller retrying a partially-failed sign-up must not produce a duplicate.
    /// </returns>
    Task<Guid> CreateAsync(
        string identityId, string email, string? fullName = null, string? phone = null, string? tenantId = null,
        CancellationToken ct = default);

    /// <summary>
    /// Assigns the role to the user. When <paramref name="expiresOn"/> is provided the
    /// assignment is time-bound and will stop granting permissions after that UTC instant.
    /// </summary>
    /// <exception cref="Exceptions.SentinelNotFoundException">
    /// Thrown when <paramref name="roleId"/> does not exist, or belongs to a different tenant
    /// than the current <c>ITenantContext</c> and is not global/shared (<c>Role.TenantId == null</c>).
    /// </exception>
    Task AddRoleAsync(Guid userId, Guid roleId, DateTime? expiresOn = null, CancellationToken ct = default);

    Task RemoveRoleAsync(Guid userId, Guid roleId, CancellationToken ct = default);

    /// <summary>
    /// Soft-deletes (stamps <c>RemovedOn</c>/<c>RemovedBy</c>) every <c>UserRole</c> row whose
    /// <c>ExpiresOn</c> has passed but that was never otherwise removed. Not required for
    /// correctness — <see cref="AddRoleAsync"/> and the PendingAssignment approval path already
    /// self-heal a stale expired row for the exact pair they touch before inserting a fresh one
    /// — this is bulk hygiene for rows nothing ever touches again, so they don't linger
    /// indefinitely and keep holding a slot in the active-assignment unique index.
    /// </summary>
    Task MarkExpiredRolesBatchAsync(CancellationToken ct = default);
}
