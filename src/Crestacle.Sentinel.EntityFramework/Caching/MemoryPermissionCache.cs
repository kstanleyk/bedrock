using Crestacle.Sentinel.Core.Interfaces;
using Microsoft.Extensions.Caching.Memory;

namespace Crestacle.Sentinel.EntityFramework.Caching;

/// <summary>
/// Default in-process permission cache backed by IMemoryCache.
/// Safe for single-server deployments; replace with a distributed implementation for multi-instance.
/// </summary>
internal sealed class MemoryPermissionCache(IMemoryCache memoryCache, SentinelOptions options) : IPermissionCache
{
    // tenantId is part of the key -- see IPermissionCache's own remarks for why: the same
    // identity can hold real role memberships in more than one tenant and resolves a different
    // permission set per tenant, so the key must distinguish them.
    private static string Key(string identityId, string? tenantId) => $"sentinel:perms:{tenantId ?? "_"}:{identityId}";

    public Task<HashSet<string>?> GetAsync(string identityId, string? tenantId, CancellationToken ct = default)
    {
        memoryCache.TryGetValue(Key(identityId, tenantId), out HashSet<string>? perms);
        return Task.FromResult(perms);
    }

    public Task SetAsync(string identityId, string? tenantId, HashSet<string> permissions, CancellationToken ct = default)
    {
        // TimeSpan.Zero means "no caching" — every request goes to the database.
        if (options.PermissionCacheTtl > TimeSpan.Zero)
            memoryCache.Set(Key(identityId, tenantId), permissions, options.PermissionCacheTtl);
        return Task.CompletedTask;
    }

    public Task InvalidateUserAsync(string identityId, string? tenantId, CancellationToken ct = default)
    {
        memoryCache.Remove(Key(identityId, tenantId));
        return Task.CompletedTask;
    }
}
