using Crestacle.Bedrock.Core.Exceptions;
using FluentAssertions;
using StackExchange.Redis;
using Xunit;

namespace Crestacle.Bedrock.Redis.Tests;

/// <summary>
/// Regression coverage for round-1's findings against a REAL Redis instance (never a mock of
/// <c>IDatabase</c>/<c>IConnectionMultiplexer</c>). Run with <c>BEDROCK_TEST_REDIS_CONNECTION</c>
/// set (e.g. <c>localhost:6379</c>) pointed at a throwaway Redis container
/// (<c>docker run -d -p 6379:6379 redis:7-alpine</c>); otherwise every test here self-skips.
/// </summary>
public sealed class RedisBedrockCacheTests : IDisposable
{
    private readonly IConnectionMultiplexer? _multiplexer;
    private readonly RedisBedrockCache? _cache;

    public RedisBedrockCacheTests()
    {
        var connectionString = Environment.GetEnvironmentVariable(RedisFactAttribute.EnvVar);
        if (string.IsNullOrEmpty(connectionString))
            return;

        _multiplexer = ConnectionMultiplexer.Connect(connectionString);
        _cache = new RedisBedrockCache(_multiplexer);
    }

    public void Dispose() => _multiplexer?.Dispose();

    private static string UniqueKey([System.Runtime.CompilerServices.CallerMemberName] string testName = "")
        => $"bedrock-redis-tests:{testName}:{Guid.NewGuid()}";

    [RedisFact]
    public async Task GetAsync_KeyHoldsAnEmptyString_ReturnsEmptyStringNotNull()
    {
        // Regression: value.HasValue is false for BOTH a missing key AND a key holding an empty
        // string -- the old `value.HasValue ? (string?)value : null` returned null for an
        // empty-string value, diverging from MemoryBedrockCache (which correctly returns "").
        var key = UniqueKey();
        await _cache!.SetAsync(key, "", TimeSpan.FromMinutes(1));

        var result = await _cache.GetAsync(key);

        result.Should().Be("", "an empty-string value must be distinguishable from a missing key");
        (await _cache.ExistsAsync(key)).Should().BeTrue();
    }

    [RedisFact]
    public async Task GetAsync_KeyDoesNotExist_ReturnsNull()
    {
        var result = await _cache!.GetAsync(UniqueKey());
        result.Should().BeNull();
    }

    [RedisFact]
    public async Task SetAsync_SubMillisecondPositiveExpiry_DoesNotThrowAndStoresTheValue()
    {
        // Regression (round 2): Redis's SET...PX/EXPIRE rejects anything below 1ms with a raw
        // RedisServerException ("invalid expire time") -- confirmed live down to a single tick.
        // ValidateExpiry previously only rejected expiry <= TimeSpan.Zero, so any positive
        // sub-millisecond TimeSpan reached Redis unclamped and threw there instead.
        // MemoryBedrockCache (via IMemoryCache) accepts this input without throwing, so this
        // must not throw either -- confirmed reachable from RefreshTokenService.RevokeAsync/
        // RevokeAllAsync, which compute ttl = expiresAt - UtcNow and only guard ttl > Zero.
        // Not asserting existence afterward: the clamped TTL is exactly 1ms, so checking
        // immediately after would itself race against the key's own natural expiry. The
        // defect this covers is the raw exception, not the value's observable lifetime.
        var act = async () => await _cache!.SetAsync(UniqueKey(), "v", TimeSpan.FromTicks(1));
        await act.Should().NotThrowAsync();
    }

    [RedisFact]
    public async Task SetAsync_ZeroExpiry_ThrowsArgumentOutOfRangeException()
    {
        // Regression: Redis previously threw a raw RedisServerException ("invalid expire
        // time") for a zero TTL, a DIFFERENT exception type than MemoryBedrockCache's
        // ArgumentOutOfRangeException for the identical input.
        var act = async () => await _cache!.SetAsync(UniqueKey(), "v", TimeSpan.Zero);
        await act.Should().ThrowAsync<ArgumentOutOfRangeException>();
    }

    [RedisFact]
    public async Task SetAsync_NegativeExpiry_ThrowsArgumentOutOfRangeException()
    {
        var act = async () => await _cache!.SetAsync(UniqueKey(), "v", TimeSpan.FromSeconds(-1));
        await act.Should().ThrowAsync<ArgumentOutOfRangeException>();
    }

    [RedisFact]
    public async Task TryAcquireLockAsync_ZeroTtl_ThrowsArgumentOutOfRangeException()
    {
        var act = async () => await _cache!.TryAcquireLockAsync(UniqueKey(), TimeSpan.Zero);
        await act.Should().ThrowAsync<ArgumentOutOfRangeException>();
    }

    [RedisFact]
    public async Task TryAcquireLockAsync_KeyNotHeld_AcquiresAndReturnsTrue()
    {
        var key = UniqueKey();
        (await _cache!.TryAcquireLockAsync(key, TimeSpan.FromSeconds(5))).Should().BeTrue();
        (await _cache.TryAcquireLockAsync(key, TimeSpan.FromSeconds(5))).Should().BeFalse(
            "a second caller must not acquire a lock already held");
    }

    [RedisFact]
    public async Task ReleaseLockAsync_ReleasesAnAcquiredLock()
    {
        var key = UniqueKey();
        await _cache!.TryAcquireLockAsync(key, TimeSpan.FromSeconds(5));
        await _cache.ReleaseLockAsync(key);

        (await _cache.TryAcquireLockAsync(key, TimeSpan.FromSeconds(5))).Should().BeTrue(
            "a released lock must be immediately re-acquirable");
    }

    [RedisFact]
    public async Task RemoveAsync_RemovesAStoredValue()
    {
        var key = UniqueKey();
        await _cache!.SetAsync(key, "v", TimeSpan.FromMinutes(1));
        await _cache.RemoveAsync(key);

        (await _cache.ExistsAsync(key)).Should().BeFalse();
        (await _cache.GetAsync(key)).Should().BeNull();
    }

    [Fact]
    public async Task GetAsync_RedisUnreachable_ThrowsBedrockCacheUnavailableException()
    {
        // Regression: a connectivity/timeout failure against Redis previously propagated as a
        // raw, unwrapped StackExchange.Redis exception -- forcing every caller (and every
        // consumer of this library) to reference that package directly just to handle an
        // outage predictably. Points at a port nothing is listening on, with a short connect
        // timeout, to force a real connection failure rather than simulating one. Doesn't need
        // BEDROCK_TEST_REDIS_CONNECTION -- it deliberately never reaches a real Redis instance.
        var config = new ConfigurationOptions
        {
            EndPoints = { "127.0.0.1:1" },
            ConnectTimeout = 500,
            ConnectRetry = 0,
            AbortOnConnectFail = false,
        };

        using var deadMultiplexer = await ConnectionMultiplexer.ConnectAsync(config);
        var deadCache = new RedisBedrockCache(deadMultiplexer);

        var act = async () => await deadCache.GetAsync(UniqueKey());
        await act.Should().ThrowAsync<BedrockCacheUnavailableException>();
    }

    [RedisFact]
    public async Task AllOperations_MultiplexerDisposed_SafeNoOpMatchingMemoryBedrockCache()
    {
        // Regression (round 4): RunAsync only caught RedisConnectionException/RedisTimeoutException/
        // qualifying RedisServerExceptions -- a disposed IConnectionMultiplexer throws a raw,
        // unwrapped ObjectDisposedException instead, diverging from MemoryBedrockCache, which
        // explicitly treats its own backing cache being disposed (e.g. during shutdown) as a safe
        // no-op. Reachable only via the IConnectionMultiplexer overload, whose caller owns the
        // connection and can dispose it while this cache is still in use elsewhere. Connects to a
        // real Redis instance first (so this is a genuine ObjectDisposedException, not a
        // connectivity failure from a dead endpoint), then disposes it before exercising every
        // method.
        var connectionString = Environment.GetEnvironmentVariable(RedisFactAttribute.EnvVar)!;
        var multiplexer = await ConnectionMultiplexer.ConnectAsync(connectionString);
        var cache = new RedisBedrockCache(multiplexer);
        multiplexer.Dispose();

        var key = UniqueKey();

        var setAct = async () => await cache.SetAsync(key, "v", TimeSpan.FromMinutes(1));
        await setAct.Should().NotThrowAsync();

        (await cache.GetAsync(key)).Should().BeNull();
        (await cache.ExistsAsync(key)).Should().BeFalse();
        (await cache.TryAcquireLockAsync(key, TimeSpan.FromSeconds(5))).Should().BeFalse();

        var removeAct = async () => await cache.RemoveAsync(key);
        await removeAct.Should().NotThrowAsync();

        var releaseAct = async () => await cache.ReleaseLockAsync(key);
        await releaseAct.Should().NotThrowAsync();
    }

    [RedisFact]
    public async Task SetAsync_ServerOutOfMemory_ThrowsBedrockCacheUnavailableException()
    {
        // Regression (round 2): RunAsync only caught RedisConnectionException/RedisTimeoutException
        // -- a server-reported OOM condition (writes refused under maxmemory + noeviction) is a
        // genuine "the cache is currently unavailable [for writes]" scenario, confirmed live, but
        // surfaced as a raw, unwrapped RedisServerException instead of the same
        // BedrockCacheUnavailableException a connectivity failure produces. Mutates the shared
        // test Redis instance's server config -- always restored in `finally`, even on failure,
        // so this test cannot leave other tests in this run running against a crippled instance.
        // CONFIG GET/SET require admin mode, which the shared _multiplexer (used by every other
        // test) deliberately doesn't enable -- a separate, admin-enabled connection for just
        // this one test.
        using var adminMultiplexer = await ConnectionMultiplexer.ConnectAsync(
            Environment.GetEnvironmentVariable(RedisFactAttribute.EnvVar) + ",allowAdmin=true");
        var server = adminMultiplexer.GetServer(adminMultiplexer.GetEndPoints()[0]);
        var originalMaxMemory = server.ConfigGet("maxmemory")[0].Value;
        var originalPolicy = server.ConfigGet("maxmemory-policy")[0].Value;

        try
        {
            server.ConfigSet("maxmemory", "100kb");
            server.ConfigSet("maxmemory-policy", "noeviction");

            // One SET of this size is enough to exceed 100kb once the instance already holds
            // whatever earlier tests in this run wrote.
            var act = async () => await _cache!.SetAsync(UniqueKey(), new string('x', 200_000), TimeSpan.FromMinutes(1));
            await act.Should().ThrowAsync<BedrockCacheUnavailableException>();
        }
        finally
        {
            server.ConfigSet("maxmemory", originalMaxMemory);
            server.ConfigSet("maxmemory-policy", originalPolicy);
        }
    }
}
