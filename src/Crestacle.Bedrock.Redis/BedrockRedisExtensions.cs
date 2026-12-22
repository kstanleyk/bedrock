using Crestacle.Bedrock.AspNetCore;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;

namespace Crestacle.Bedrock.Redis;

/// <summary>
/// Extension methods for wiring <see cref="RedisBedrockCache"/> into the Bedrock DI pipeline.
/// </summary>
public static class BedrockRedisExtensions
{
    /// <summary>
    /// Replaces the default <see cref="IBedrockCache"/> registration with a Redis-backed
    /// implementation that distributes cache entries across all pods via StackExchange.Redis.
    /// </summary>
    /// <remarks>
    /// Call this <em>last</em> -- after both <c>AddBedrockAspNetCore()</c> and
    /// <c>AddBedrockEntityFramework&lt;TContext&gt;()</c>. Either of those can otherwise claim
    /// the default <see cref="IBedrockCache"/> registration after this method runs if called
    /// afterward; calling this one last guarantees it is the one left standing regardless. The
    /// provided multiplexer is held internally by this cache only -- it is deliberately NOT
    /// registered under the public <see cref="IConnectionMultiplexer"/> DI service type (see
    /// the "Connection ownership" note below), so it does not affect, and cannot be affected
    /// by, anything else your own application registers under that type.
    /// </remarks>
    /// <param name="builder">The Bedrock builder returned by <c>AddBedrockAspNetCore()</c>.</param>
    /// <param name="multiplexer">
    /// A connected <see cref="IConnectionMultiplexer"/> instance (e.g. from
    /// <c>ConnectionMultiplexer.Connect("localhost")</c>). You own this instance -- disposing
    /// the DI container built from <paramref name="builder"/> will never dispose it on your
    /// behalf, since you may still be using it for other purposes.
    /// </param>
    /// <returns>The same builder instance for chaining.</returns>
    public static IBedrockBuilder WithRedisCache(
        this IBedrockBuilder builder,
        IConnectionMultiplexer multiplexer)
    {
        ReplaceConnection(builder, _ => multiplexer, ownsConnection: false);
        ReplaceCache(builder);
        return builder;
    }

    /// <summary>
    /// Replaces the default <see cref="IBedrockCache"/> registration with a Redis-backed
    /// implementation. The connection is established lazily using the provided
    /// <paramref name="configuration"/> string.
    /// </summary>
    /// <remarks>
    /// Call this <em>last</em> -- after both <c>AddBedrockAspNetCore()</c> and
    /// <c>AddBedrockEntityFramework&lt;TContext&gt;()</c>. Either of those can otherwise claim
    /// the default <see cref="IBedrockCache"/> registration after this method runs if called
    /// afterward; calling this one last guarantees it is the one left standing regardless.
    /// </remarks>
    /// <param name="builder">The Bedrock builder returned by <c>AddBedrockAspNetCore()</c>.</param>
    /// <param name="configuration">
    /// A StackExchange.Redis connection string (e.g. <c>"localhost:6379"</c> or a full
    /// configuration string with options).
    /// </param>
    /// <returns>The same builder instance for chaining.</returns>
    public static IBedrockBuilder WithRedisCache(
        this IBedrockBuilder builder,
        string configuration)
    {
        ReplaceConnection(builder, _ => ConnectionMultiplexer.Connect(configuration), ownsConnection: true);
        ReplaceCache(builder);
        return builder;
    }

    /// <summary>
    /// Connection ownership. This cache's own <see cref="IConnectionMultiplexer"/> is wrapped
    /// in a private <see cref="BedrockRedisConnection"/> holder rather than registered directly
    /// under the public <see cref="IConnectionMultiplexer"/> DI service type -- that type is
    /// generic and not namespaced to Bedrock, so a prior version of this method that removed
    /// and replaced the LAST <c>IConnectionMultiplexer</c> registration collided live with any
    /// unrelated <c>IConnectionMultiplexer</c> a host application registers for its own purposes
    /// (e.g. a SignalR Redis backplane): calling <c>WithRedisCache</c> after the host's own
    /// registration silently orphaned it; calling it before, with the host registering its own
    /// afterward via a plain <c>AddSingleton</c>, silently rebound this cache onto the HOST's
    /// connection via ordinary "last registration wins" DI resolution -- potentially a
    /// different Redis server than the one this method was configured to use, with no error.
    /// Confirmed live both ways. A private wrapper type removes the shared-slot collision
    /// entirely: nothing this method does can ever read, remove, or be overridden by any
    /// registration under the public <see cref="IConnectionMultiplexer"/> type again.
    /// </summary>
    private static void ReplaceConnection(
        IBedrockBuilder builder, Func<IServiceProvider, IConnectionMultiplexer> factory, bool ownsConnection)
    {
        var descriptor = builder.Services
            .LastOrDefault(d => d.ServiceType == typeof(BedrockRedisConnection));
        if (descriptor is not null)
            builder.Services.Remove(descriptor);

        builder.Services.AddSingleton(sp =>
        {
            try
            {
                return new BedrockRedisConnection(factory(sp), ownsConnection);
            }
            catch (RedisConnectionException ex)
            {
                // The string-configuration overload's ConnectionMultiplexer.Connect(...) call
                // runs lazily, INSIDE this factory, the first time IBedrockCache is resolved --
                // entirely outside RedisBedrockCache's own RunAsync translation, which only ever
                // sees failures on an ALREADY-connected multiplexer. With StackExchange.Redis's
                // default AbortOnConnectFail=true, an unreachable Redis at that moment threw this
                // raw exception straight out of GetRequiredService<IBedrockCache>() -- the exact
                // "connectivity failure during an outage" scenario this cache's own XML remarks
                // promise is translated into BedrockCacheUnavailableException, broken specifically
                // for the lazy-connect path. Confirmed live. .NET's DI container does not memoize
                // a failed singleton factory, so every subsequent resolution during a real outage
                // hit this same raw exception, not just the first.
                throw new BedrockCacheUnavailableException(
                    "The distributed cache is currently unavailable.", ex);
            }
        });
    }

    private static void ReplaceCache(IBedrockBuilder builder)
    {
        // Replace the default IBedrockCache (NullBedrockCache or MemoryBedrockCache).
        var descriptor = builder.Services
            .LastOrDefault(d => d.ServiceType == typeof(IBedrockCache));

        if (descriptor is not null)
            builder.Services.Remove(descriptor);

        builder.Services.AddSingleton<IBedrockCache>(
            sp => new RedisBedrockCache(sp.GetRequiredService<BedrockRedisConnection>().Multiplexer));
    }

    /// <summary>
    /// Private holder so this cache's <see cref="IConnectionMultiplexer"/> never shares DI's
    /// <see cref="IConnectionMultiplexer"/> service-type slot with anything else the host
    /// application registers under that same, generic, non-Bedrock-namespaced type. See
    /// <see cref="ReplaceConnection"/>'s own remarks for the collision this exists to avoid.
    /// </summary>
    /// <remarks>
    /// <paramref name="ownsConnection"/> distinguishes the two <c>WithRedisCache</c> overloads:
    /// the <c>IConnectionMultiplexer</c> overload's caller supplies and owns their own
    /// connection, so disposing this holder must never dispose it out from under them -- but the
    /// <c>string</c>-configuration overload's <c>ConnectionMultiplexer.Connect(...)</c> call
    /// creates a connection this library alone is responsible for. Before this type implemented
    /// <see cref="IDisposable"/> at all, that self-created connection was never disposed by
    /// anything -- confirmed live: disposing the owning <c>ServiceProvider</c> left it fully
    /// connected and usable afterward, leaking its sockets and background reconnect threads for
    /// the remainder of the process, one more per extra <c>ServiceProvider</c> built against the
    /// <c>string</c> overload (e.g. repeated test-host construction, per-tenant child
    /// containers). The .NET DI container disposes any singleton instance implementing
    /// <see cref="IDisposable"/> automatically when its own container is disposed, so
    /// implementing it here is sufficient -- no explicit disposal call site needed.
    /// </remarks>
    private sealed class BedrockRedisConnection(IConnectionMultiplexer multiplexer, bool ownsConnection) : IDisposable
    {
        public IConnectionMultiplexer Multiplexer { get; } = multiplexer;

        public void Dispose()
        {
            if (ownsConnection)
                Multiplexer.Dispose();
        }
    }
}
