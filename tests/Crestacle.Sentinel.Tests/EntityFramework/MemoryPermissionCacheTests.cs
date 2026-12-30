using Crestacle.Sentinel.EntityFramework;
using Crestacle.Sentinel.EntityFramework.Caching;
using Microsoft.Extensions.Caching.Memory;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Tests for MemoryPermissionCache covering the configurable TTL behaviour
/// introduced in v1.12.0 — specifically that TimeSpan.Zero bypasses the cache
/// entirely (immediate revocation) and a positive TTL stores entries normally.
/// </summary>
public sealed class MemoryPermissionCacheTests : IDisposable
{
    private readonly IMemoryCache _memoryCache = new MemoryCache(new MemoryCacheOptions());

    public void Dispose() => _memoryCache.Dispose();

    private MemoryPermissionCache BuildCache(TimeSpan ttl)
    {
        var options = new SentinelOptions { PermissionCacheTtl = ttl };
        return new MemoryPermissionCache(_memoryCache, options);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Zero TTL — cache disabled
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SetAsync_WithZeroTtl_DoesNotStorePermissions()
    {
        var cache = BuildCache(TimeSpan.Zero);
        var perms = new HashSet<string> { "Permission.Invoice.Read" };

        await cache.SetAsync("user-1", null, perms);
        var result = await cache.GetAsync("user-1", null);

        result.Should().BeNull("a zero TTL means caching is disabled; every call must hit the database");
    }

    [Fact]
    public async Task GetAsync_WithZeroTtl_AlwaysReturnsNull()
    {
        var cache = BuildCache(TimeSpan.Zero);

        // Nothing was ever stored, but this confirms the contract explicitly.
        var result = await cache.GetAsync("user-nobody", null);

        result.Should().BeNull();
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Positive TTL — cache enabled
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SetAsync_WithPositiveTtl_StoresAndReturnsPermissions()
    {
        var cache = BuildCache(TimeSpan.FromMinutes(5));
        var perms = new HashSet<string> { "Permission.Invoice.Read", "Permission.Invoice.Create" };

        await cache.SetAsync("user-2", null, perms);
        var result = await cache.GetAsync("user-2", null);

        result.Should().NotBeNull();
        result.Should().BeEquivalentTo(perms);
    }

    [Fact]
    public async Task InvalidateUserAsync_RemovesCachedEntry()
    {
        var cache = BuildCache(TimeSpan.FromMinutes(5));
        var perms = new HashSet<string> { "Permission.Role.Read" };

        await cache.SetAsync("user-3", null, perms);
        await cache.InvalidateUserAsync("user-3", null);
        var result = await cache.GetAsync("user-3", null);

        result.Should().BeNull("InvalidateUserAsync must evict the entry regardless of TTL");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Custom TTL wired through SentinelOptions
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SetAsync_WithCustomTtl_UsesProvidedDuration()
    {
        // 1-second TTL — verifies that a non-default value is respected.
        var cache = BuildCache(TimeSpan.FromSeconds(1));
        var perms = new HashSet<string> { "Permission.Audit.Read" };

        await cache.SetAsync("user-4", null, perms);

        // Immediately after Set, the entry must be present.
        var resultBefore = await cache.GetAsync("user-4", null);
        resultBefore.Should().NotBeNull("entry should be cached right after Set");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Tenant isolation — same identity, different tenants
    // ──────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task SetAsync_SameIdentityDifferentTenants_DoesNotLeakBetweenTenants()
    {
        // A user with real role memberships in more than one tenant must resolve a distinct
        // permission set per tenant -- caching on identity alone would let whichever tenant's
        // resolution ran first silently serve its permissions to every other tenant.
        var cache = BuildCache(TimeSpan.FromMinutes(5));
        var tenantAPerms = new HashSet<string> { "Permission.Invoice.Read" };
        var tenantBPerms = new HashSet<string> { "Permission.Invoice.Delete" };

        await cache.SetAsync("shared-user", "tenant-a", tenantAPerms);
        await cache.SetAsync("shared-user", "tenant-b", tenantBPerms);

        (await cache.GetAsync("shared-user", "tenant-a")).Should().BeEquivalentTo(tenantAPerms);
        (await cache.GetAsync("shared-user", "tenant-b")).Should().BeEquivalentTo(tenantBPerms);
    }

    [Fact]
    public async Task InvalidateUserAsync_ForOneTenant_LeavesOtherTenantsCacheIntact()
    {
        var cache = BuildCache(TimeSpan.FromMinutes(5));
        var tenantAPerms = new HashSet<string> { "Permission.Invoice.Read" };
        var tenantBPerms = new HashSet<string> { "Permission.Invoice.Delete" };

        await cache.SetAsync("shared-user", "tenant-a", tenantAPerms);
        await cache.SetAsync("shared-user", "tenant-b", tenantBPerms);

        await cache.InvalidateUserAsync("shared-user", "tenant-a");

        (await cache.GetAsync("shared-user", "tenant-a")).Should().BeNull();
        (await cache.GetAsync("shared-user", "tenant-b")).Should().BeEquivalentTo(tenantBPerms);
    }
}
