using Crestacle.Sentinel.Core.Interfaces;

namespace Crestacle.Sentinel.EntityFramework.Caching;

/// <summary>
/// No-op <see cref="IPermissionCache"/> used as the default when a caller (e.g.
/// <see cref="Seeding.SentinelSeeder"/>, which host apps may construct directly rather than
/// through DI) doesn't supply a real cache. Never serves a stale entry because it never stores one.
/// </summary>
internal sealed class NullPermissionCache : IPermissionCache
{
    public Task<HashSet<string>?> GetAsync(string identityId, string? tenantId, CancellationToken ct = default)
        => Task.FromResult<HashSet<string>?>(null);

    public Task SetAsync(string identityId, string? tenantId, HashSet<string> permissions, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task InvalidateUserAsync(string identityId, string? tenantId, CancellationToken ct = default)
        => Task.CompletedTask;
}
