using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Services;
using StackExchange.Redis;

namespace Crestacle.Bedrock.Redis;

/// <summary>
/// Redis-backed <see cref="IBedrockCache"/> implementation for distributed deployments.
/// All operations are forwarded to the configured Redis database.
/// <see cref="TryAcquireLockAsync"/> uses <c>SET NX PX</c> for atomic distributed locking.
/// </summary>
/// <remarks>
/// <para>
/// <b>Encoding.</b> Values round-trip correctly for everything every current caller in this
/// codebase actually stores (large payloads, full Unicode including CJK/emoji/combining marks,
/// embedded NULs, CRLF, empty strings) -- confirmed live. The one confirmed exception is a C#
/// string containing an UNPAIRED UTF-16 surrogate (e.g. a lone <c>'\uD800'</c> with no matching
/// low surrogate): <c>MemoryBedrockCache</c> round-trips it exactly (strings are never
/// re-encoded there), but this class's UTF-8 encode/decode through <see cref="RedisValue"/>
/// replaces it with U+FFFD, confirmed live. No real caller can produce such a string today --
/// every non-JSON caller only ever stores a literal <c>"1"</c> or an integer's
/// <c>.ToString()</c>, and every JSON-based caller goes through <c>System.Text.Json</c>, which
/// itself throws on an unpaired surrogate escape before a value like that could ever reach this
/// class. Documented rather than fixed since there is no reachable path to trigger it.
/// </para>
/// <para>
/// <b>Lock fencing.</b> <see cref="ReleaseLockAsync"/> is an unconditional delete with no
/// ownership/fencing token (matching <c>IBedrockCache</c>'s own contract, and the sibling
/// in-process <c>MemoryBedrockCache</c>'s identical design). If a lock holder's critical
/// section outlives the <c>ttl</c> passed to <see cref="TryAcquireLockAsync"/>, a second
/// caller can acquire the now-expired lock, after which the first caller's delayed
/// <see cref="ReleaseLockAsync"/> call deletes the SECOND caller's live lock. For
/// <c>OtpSendLimiter</c>, <c>StepUpAttemptLimiter</c>, and <c>TotpService</c>, the critical
/// section under the lock is one or two fast Redis round trips against a TTL of several
/// seconds, so triggering this requires the section to stall past the TTL (a GC pause,
/// thread-pool starvation, a slow downstream call) rather than normal operation.
/// <c>RefreshTokenService.IssueAsync</c> is a materially different case: its 10-second-TTL
/// lock wraps several repository reads/writes, claims enrichment (itself possibly a cache miss
/// triggering a database call), JWT issuance, and a full unit-of-work
/// <c>SaveChangesAsync()</c> commit -- a real database transaction whose latency this library
/// does not bound. Under genuine database contention or load this critical section can
/// plausibly approach or exceed its 10-second TTL, not only under a GC pause or thread-pool
/// starvation -- a real limitation to be aware of before raising any lock's TTL or adding a new,
/// slower critical section under this lock, and the main reason to watch this one caller's
/// latency specifically if lock-fencing-related anomalies are ever suspected in production.
/// </para>
/// <para>
/// <b>Exception timing on an invalid TTL.</b> <see cref="SetAsync"/> and
/// <see cref="TryAcquireLockAsync"/> are <see langword="async"/> methods, so
/// <see cref="ClampExpiry"/>'s <see cref="ArgumentOutOfRangeException"/> for a non-positive
/// <c>TimeSpan</c> is captured onto the returned, already-faulted <see cref="Task"/> rather than
/// thrown synchronously at the call site -- confirmed live, it only surfaces when that
/// <c>Task</c> is awaited or otherwise observed. <c>MemoryBedrockCache.SetAsync</c> is a plain,
/// non-<see langword="async"/> method, so the identical <c>IMemoryCache</c>-thrown exception for
/// the same input throws synchronously, before any <c>Task</c> is even returned. No real caller
/// in this codebase (<c>OtpSendLimiter</c>, <c>StepUpAttemptLimiter</c>, <c>TotpService</c>,
/// <c>RefreshTokenService</c>, <c>AnomalyDetector</c>, <c>PasskeyService</c>,
/// <c>SessionService</c>, <c>CachingBedrockClaimsEnricher</c>, <c>BedrockCacheHealthCheck</c>)
/// calls either method without immediately <see langword="await"/>ing it, so this divergence is
/// confirmed but currently unreachable -- documented rather than fixed for the same reason as
/// the encoding divergence above.
/// </para>
/// <para>
/// <b>Outage behaviour.</b> This implementation deliberately does <em>not</em> retry or
/// circuit-break internally. A connectivity failure or command timeout against Redis is
/// translated into <see cref="BedrockCacheUnavailableException"/> (HTTP 503) rather than
/// silently failing open or closed -- this cache often guards security-relevant state (the
/// JTI blacklist, MFA/step-up rate limits, TOTP anti-replay), so this library does not make a
/// fail-open-vs-fail-closed call on your behalf during an outage. Configure retry/reconnect
/// behaviour on the <see cref="IConnectionMultiplexer"/> itself (e.g.
/// <c>ConfigurationOptions.ConnectRetry</c>, <c>ReconnectRetryPolicy</c>,
/// <c>AbortOnConnectFail</c>) if you want transient blips absorbed before they ever reach here.
/// </para>
/// </remarks>
public sealed class RedisBedrockCache : IBedrockCache
{
    private readonly IDatabase _db;

    public RedisBedrockCache(IConnectionMultiplexer multiplexer)
    {
        _db = multiplexer.GetDatabase();
    }

    /// <inheritdoc />
    public async Task SetAsync(string key, string value, TimeSpan expiry, CancellationToken ct = default)
    {
        expiry = ClampExpiry(expiry);
        await RunAsync(() => _db.StringSetAsync(key, value, expiry));
    }

    /// <inheritdoc />
    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        var value = await RunAsync(() => _db.StringGetAsync(key));

        // value.HasValue is false for BOTH a missing key AND a key holding an empty string --
        // only IsNull distinguishes "doesn't exist" from "exists, empty". Confirmed live: the
        // old `value.HasValue ? (string?)value : null` returned null for an empty-string value,
        // silently diverging from MemoryBedrockCache (which correctly returns "" there) and
        // breaking the "drop-in distributed replacement" contract this class exists to satisfy.
        return value.IsNull ? null : (string?)value;
    }

    /// <inheritdoc />
    public async Task RemoveAsync(string key, CancellationToken ct = default)
        => await RunAsync(() => _db.KeyDeleteAsync(key));

    /// <inheritdoc />
    public async Task<bool> ExistsAsync(string key, CancellationToken ct = default)
        => await RunAsync(() => _db.KeyExistsAsync(key));

    /// <inheritdoc />
    public async Task<bool> TryAcquireLockAsync(string key, TimeSpan ttl, CancellationToken ct = default)
    {
        ttl = ClampExpiry(ttl);
        return await RunAsync(() => _db.StringSetAsync(key, "1", ttl, When.NotExists));
    }

    /// <inheritdoc />
    public async Task ReleaseLockAsync(string key, CancellationToken ct = default)
        => await RunAsync(() => _db.KeyDeleteAsync(key));

    /// <summary>
    /// Rejects a non-positive TTL exactly like <c>IMemoryCache</c>'s own validation (which
    /// <c>MemoryBedrockCache</c> inherits for free), then clamps any smaller-than-1ms positive
    /// remainder up to Redis's own minimum granularity.
    /// </summary>
    /// <remarks>
    /// Redis's <c>SET ... PX</c>/<c>EXPIRE</c> commands reject anything below 1 millisecond
    /// with a raw <c>RedisServerException</c> ("invalid expire time") -- confirmed live down
    /// to a single tick (100ns). <c>IMemoryCache</c> has no such floor and accepts any positive
    /// <see cref="TimeSpan"/>, including sub-millisecond ones, without throwing. This matters
    /// on a real, security-relevant path: <c>RefreshTokenService.RevokeAsync</c>/
    /// <c>RevokeAllAsync</c> compute <c>ttl = expiresAt - DateTime.UtcNow</c> and only guard
    /// <c>ttl &gt; TimeSpan.Zero</c> before writing to the JTI blacklist -- a revoke call
    /// landing within ~1ms of the token's own natural expiry (plausible under load or clock
    /// skew) previously threw this raw exception out of a token-revocation flow instead of
    /// completing. Clamping up to the 1ms floor rather than throwing keeps both
    /// implementations' observable behaviour the same for this input: a sub-millisecond-TTL
    /// entry is, for any practical purpose, indistinguishable from "expires immediately"
    /// either way.
    /// </remarks>
    private static TimeSpan ClampExpiry(TimeSpan expiry)
    {
        if (expiry <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(expiry), expiry, "Expiry must be a positive TimeSpan.");

        var minimum = TimeSpan.FromMilliseconds(1);
        return expiry < minimum ? minimum : expiry;
    }

    /// <summary>
    /// Translates a Redis connectivity/timeout failure -- or a server-reported capacity/
    /// read-only/persistence-failure condition -- into <see cref="BedrockCacheUnavailableException"/>.
    /// Deliberately narrow: <see cref="RedisServerException"/> covers many distinct
    /// server-reported error conditions (including a caller misusing a key's data type), so
    /// only specific, well-known error-code prefixes that represent genuine backend
    /// unavailability for writes ("OOM" under <c>maxmemory</c>/<c>noeviction</c>, "READONLY"
    /// against a replica, "MISCONF" when <c>stop-writes-on-bgsave-error</c> -- Redis's own
    /// default -- has disabled writes after a failed background save, e.g. disk full or a
    /// permissions error) are translated here -- anything else still surfaces as itself rather
    /// than being misreported as "the cache is down". The "OOM" branch is confirmed live via a
    /// real <c>CONFIG SET maxmemory</c>/<c>noeviction</c> node (see the dedicated test in
    /// <c>Crestacle.Bedrock.Redis.Tests</c>). The "READONLY" branch's literal server-side error
    /// is reachable in principle (a Redis-unaware proxy routing a write to a replica the client
    /// itself doesn't know is a replica), but demoting a directly-connected multiplexer via a
    /// real <c>REPLICAOF</c> does NOT reach it in practice -- StackExchange.Redis's own
    /// client-side role-tracking refuses to route the write before ever reaching the server,
    /// surfacing as <see cref="RedisConnectionException"/> instead (still correctly translated,
    /// just via the other branch). The "MISCONF" branch is confirmed live by making a real
    /// container's RDB directory unwritable (<c>chmod 000</c> as root) and triggering a real
    /// failed <c>BGSAVE</c>, which is stock Redis's own default persistence posture in a disk-
    /// pressure/permissions outage -- not turned into a permanent automated test, since
    /// reproducing it requires root-level filesystem manipulation against the Redis host itself
    /// (not just a client-side <c>CONFIG SET</c>, since <c>dir</c> is a protected config Redis
    /// refuses to change at runtime) -- a meaningfully riskier operation to automate against a
    /// potentially-reused test instance than the self-contained OOM test, and this branch shares
    /// the exact same catch clause and prefix-match structure the OOM test already exercises.
    /// Confirmed a genuine connection-level AUTH failure also already falls under
    /// <see cref="RedisConnectionException"/> and needs no special-casing here.
    /// </summary>
    private static async Task<T> RunAsync<T>(Func<Task<T>> operation)
    {
        try
        {
            return await operation();
        }
        catch (Exception ex) when (ex is RedisConnectionException or RedisTimeoutException)
        {
            throw new BedrockCacheUnavailableException(
                "The distributed cache is currently unavailable.", ex);
        }
        catch (RedisServerException ex) when (IsCapacityOrReadOnlyError(ex))
        {
            throw new BedrockCacheUnavailableException(
                "The distributed cache is currently unavailable (out of memory or read-only replica).", ex);
        }
        catch (ObjectDisposedException)
        {
            // Parity with MemoryBedrockCache, which treats a disposed backing cache as a safe
            // no-op rather than an error (e.g. a shutdown race against an in-flight request).
            // This only reaches a real IConnectionMultiplexer supplied via the
            // WithRedisCache(IConnectionMultiplexer) overload -- that caller owns the instance
            // and can dispose it while this cache is still in use elsewhere; the string-overload's
            // own connection is never disposed out from under an in-flight call. default(T) is
            // RedisValue.Null for GetAsync (-> null, matching MemoryBedrockCache) and false for
            // every bool-returning operation (also matching); the three void-returning methods
            // discard T entirely, so it is unobservable there too.
            return default!;
        }
    }

    private static bool IsCapacityOrReadOnlyError(RedisServerException ex)
        => ex.Message.StartsWith("OOM", StringComparison.Ordinal)
        || ex.Message.StartsWith("READONLY", StringComparison.Ordinal)
        || ex.Message.StartsWith("MISCONF", StringComparison.Ordinal);
}
