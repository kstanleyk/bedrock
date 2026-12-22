using Crestacle.Bedrock.EntityFramework.Caching;
using FluentAssertions;
using Microsoft.Extensions.Caching.Memory;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Caching;

public sealed class MemoryBedrockCacheTests : IDisposable
{
    private readonly IMemoryCache _memoryCache = new MemoryCache(new MemoryCacheOptions());
    private readonly MemoryBedrockCache _cache;

    public MemoryBedrockCacheTests()
    {
        _cache = new MemoryBedrockCache(_memoryCache);
    }

    [Fact]
    public async Task SetAsync_ThenGetAsync_ReturnsStoredValue()
    {
        await _cache.SetAsync("key1", "value1", TimeSpan.FromMinutes(5));

        var result = await _cache.GetAsync("key1");

        result.Should().Be("value1");
    }

    [Fact]
    public async Task GetAsync_UnknownKey_ReturnsNull()
    {
        var result = await _cache.GetAsync("no-such-key");

        result.Should().BeNull();
    }

    [Fact]
    public async Task ExistsAsync_AfterSet_ReturnsTrue()
    {
        await _cache.SetAsync("exists-key", "v", TimeSpan.FromMinutes(1));

        var exists = await _cache.ExistsAsync("exists-key");

        exists.Should().BeTrue();
    }

    [Fact]
    public async Task ExistsAsync_UnknownKey_ReturnsFalse()
    {
        var exists = await _cache.ExistsAsync("ghost");

        exists.Should().BeFalse();
    }

    [Fact]
    public async Task RemoveAsync_ExistingKey_KeyNoLongerExists()
    {
        await _cache.SetAsync("remove-me", "val", TimeSpan.FromMinutes(1));

        await _cache.RemoveAsync("remove-me");

        var exists = await _cache.ExistsAsync("remove-me");
        exists.Should().BeFalse();
    }

    [Fact]
    public async Task SetAsync_Expired_ReturnsNull()
    {
        await _cache.SetAsync("expiring", "v", TimeSpan.FromMilliseconds(1));
        await Task.Delay(50);

        var result = await _cache.GetAsync("expiring");

        result.Should().BeNull();
    }

    // -------------------------------------------------------------------------
    // TryAcquireLockAsync / ReleaseLockAsync
    // -------------------------------------------------------------------------

    [Fact]
    public async Task TryAcquireLockAsync_KeyNotHeld_AcquiresAndReturnsTrue()
    {
        var acquired = await _cache.TryAcquireLockAsync("lock-key", TimeSpan.FromSeconds(5));

        acquired.Should().BeTrue();
    }

    [Fact]
    public async Task TryAcquireLockAsync_AlreadyHeld_ReturnsFalse()
    {
        await _cache.TryAcquireLockAsync("lock-key", TimeSpan.FromSeconds(5));

        var secondAttempt = await _cache.TryAcquireLockAsync("lock-key", TimeSpan.FromSeconds(5));

        secondAttempt.Should().BeFalse();
    }

    [Fact]
    public async Task ReleaseLockAsync_ThenTryAcquire_SucceedsAgain()
    {
        await _cache.TryAcquireLockAsync("lock-key", TimeSpan.FromSeconds(5));
        await _cache.ReleaseLockAsync("lock-key");

        var reacquired = await _cache.TryAcquireLockAsync("lock-key", TimeSpan.FromSeconds(5));

        reacquired.Should().BeTrue();
    }

    [Fact]
    public async Task TryAcquireLockAsync_ConcurrentCallersOnSeparateInstancesSharingTheUnderlyingCache_ExactlyOneWins()
    {
        // Regression: this test used to construct two separate MemoryBedrockCache instances and
        // assert the NX-gate was atomic across them "independent of which instance calls it" --
        // that claim was FALSE when it was written (the lock gate was a per-INSTANCE object, so
        // two instances raced with no mutual exclusion at all between them), making this test
        // flaky (~50% failure rate) rather than reliably red. The underlying IMemoryCache is
        // normally itself a singleton, so two MemoryBedrockCache instances wrapping it already
        // share the same NX-store -- the lock gate is now `static` specifically so this claim
        // is actually true, closing the gap regardless of how many instances get constructed
        // (production is additionally protected by the enforced AddSingleton<IBedrockCache,
        // MemoryBedrockCache>() registration, covered separately by BedrockCacheRegistrationTests).
        var second = new MemoryBedrockCache(_memoryCache);

        var results = await Task.WhenAll(
            Task.Run(() => _cache.TryAcquireLockAsync("race-key", TimeSpan.FromSeconds(5))),
            Task.Run(() => second.TryAcquireLockAsync("race-key", TimeSpan.FromSeconds(5))));

        results.Count(r => r).Should().Be(1, "exactly one of two concurrent racers must win an NX-style lock");
    }

    public void Dispose() => _memoryCache.Dispose();
}
