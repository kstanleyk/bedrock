namespace Crestacle.Sentinel.Core.Interfaces;

/// <summary>
/// Short-lived cache for resolved permission sets.
/// Sentinel ships a default in-memory implementation.
/// Replace with a distributed implementation (e.g. Redis) for multi-instance deployments.
/// </summary>
/// <remarks>
/// The <c>tenantId</c> parameter on every method below must be included in the implementation's
/// cache key, not just <c>identityId</c>. A user with real role memberships in more than one
/// tenant (the documented multi-tenancy model -- see <c>ITenantContext</c>) resolves a DIFFERENT
/// permission set per tenant; keying on identity alone would let whichever tenant's resolution
/// happens to run first silently serve its permission set to every other tenant that identity is
/// also a member of, for up to <c>SentinelOptions.PermissionCacheTtl</c>.
/// </remarks>
public interface IPermissionCache
{
    Task<HashSet<string>?> GetAsync(string identityId, string? tenantId, CancellationToken ct = default);
    Task SetAsync(string identityId, string? tenantId, HashSet<string> permissions, CancellationToken ct = default);
    Task InvalidateUserAsync(string identityId, string? tenantId, CancellationToken ct = default);
}
