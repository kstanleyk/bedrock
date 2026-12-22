namespace Crestacle.Bedrock.Core.Exceptions;

/// <summary>
/// Thrown when the configured <see cref="Interfaces.Services.IBedrockCache"/> backing store
/// (e.g. a Redis-backed implementation) is unreachable or a command timed out. Maps to HTTP
/// 503 Service Unavailable.
/// </summary>
/// <remarks>
/// This exists so a distributed cache implementation's connectivity failures surface as one
/// clean, library-specific, catchable type instead of a raw third-party exception (e.g.
/// <c>StackExchange.Redis.RedisConnectionException</c>) that would otherwise force every
/// caller -- and every consumer of this library -- to take a direct dependency on that
/// specific cache provider's package just to handle an outage predictably.
/// </remarks>
public sealed class BedrockCacheUnavailableException : BedrockException
{
    public BedrockCacheUnavailableException(string message, Exception inner)
        : base(message, inner, BedrockErrorCodes.CacheUnavailable) { }
}
