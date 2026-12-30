namespace Crestacle.Bedrock.Core.Options;

/// <summary>
/// Settings for the optional <c>IBedrockClaimsEnricher</c> result cache.
/// When <see cref="Duration"/> is set, Bedrock wraps the registered enricher in a
/// caching decorator that stores the returned claims and roles in <c>IBedrockCache</c>
/// for the specified duration, eliminating one application DB round-trip per token refresh.
/// </summary>
/// <remarks>
/// The cache is keyed per-(tenant, user) (<c>Bedrock:claims:{tenantId}:{userId}</c> and
/// <c>Bedrock:roles:{tenantId}:{userId}</c>) -- tenant is included because the registered
/// <c>IBedrockClaimsEnricher</c> may itself resolve against the ambient tenant (e.g. Sentinel's
/// enrichers do), and an identity can legitimately hold different roles/permissions per tenant.
/// When a distributed cache (Redis) is configured, the cached data is shared across all pods.
/// Invalidate early by calling <c>IBedrockCache.RemoveAsync</c> on the relevant key after a role
/// change.
/// </remarks>
public sealed class ClaimsCacheOptions
{
    /// <summary>
    /// How long enricher results are cached per user. <c>null</c> (default) disables caching —
    /// the enricher is called on every token issuance and every refresh.
    /// Recommended starting value: <c>TimeSpan.FromMinutes(5)</c>.
    /// </summary>
    public TimeSpan? Duration { get; set; }
}
