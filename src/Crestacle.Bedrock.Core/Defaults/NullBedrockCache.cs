using Crestacle.Bedrock.Core.Interfaces.Services;

namespace Crestacle.Bedrock.Core.Defaults;

/// <summary>
/// No-op cache that always returns null / false.
/// Used as a fallback when no real <see cref="IBedrockCache"/> implementation is registered
/// (e.g. when running without the EntityFramework package).
/// </summary>
/// <remarks>
/// <b>Security-relevant:</b> with this cache in effect, the JWT bearer handler's access-token
/// jti-blacklist check (<c>ExistsAsync</c>) always returns <c>false</c>, so an already-issued
/// bearer access token is never rejected by any revocation event (logout, an admin lock,
/// <c>RevokeAllSessionsAsync</c>, refresh-token-reuse detection) -- it keeps authenticating on
/// every protected endpoint until it naturally expires. The refresh-token and API-key auth paths
/// are unaffected (both independently check lockout against the database on every call); only
/// the live bearer access token is at risk. See docs/security.md's "Distributed cache" section.
/// Register a real <see cref="IBedrockCache"/> (e.g. <c>MemoryBedrockCache</c> from
/// <c>Crestacle.Bedrock.EntityFramework</c>, or a Redis-backed implementation) in any deployment
/// where immediate cutoff on revocation is a requirement you depend on.
/// </remarks>
public sealed class NullBedrockCache : IBedrockCache
{
    public Task SetAsync(string key, string value, TimeSpan expiry, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task<string?> GetAsync(string key, CancellationToken ct = default)
        => Task.FromResult<string?>(null);

    public Task RemoveAsync(string key, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task<bool> ExistsAsync(string key, CancellationToken ct = default)
        => Task.FromResult(false);

    public Task<bool> TryAcquireLockAsync(string key, TimeSpan ttl, CancellationToken ct = default)
        => Task.FromResult(true);

    public Task ReleaseLockAsync(string key, CancellationToken ct = default)
        => Task.CompletedTask;
}
