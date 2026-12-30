using Crestacle.Bedrock.AspNetCore;
using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Bedrock.EntityFramework.Caching;
using Crestacle.Bedrock.EntityFramework.Extensions;
using FluentAssertions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using Xunit;

namespace Crestacle.Bedrock.Redis.Tests;

/// <summary>
/// Regression coverage for round-1's DI-wiring findings. These inspect the registered
/// <see cref="ServiceDescriptor"/> list directly rather than resolving/connecting anything --
/// a descriptor for <see cref="RedisBedrockCache"/> is always registered via a factory lambda
/// (<c>ImplementationFactory</c> set, <c>ImplementationType</c> null), while
/// <c>MemoryBedrockCache</c>/<c>NullBedrockCache</c> are registered via their concrete type
/// (<c>ImplementationType</c> set) -- enough to distinguish which cache would be constructed
/// without needing a live or even reachable Redis endpoint.
/// </summary>
public sealed class BedrockRedisExtensionsTests
{
    private static IBedrockBuilder NewBuilder()
        => new ServiceCollection()
            .AddLogging()
            .AddBedrockAspNetCore(opts => opts.Jwt.SigningKey = "Bedrock-Redis-Test-Signing-Key-32B!");

    private static bool ResolvesToRedis(IServiceCollection services)
    {
        var descriptor = services.LastOrDefault(d => d.ServiceType == typeof(IBedrockCache));
        return descriptor is not null && descriptor.ImplementationType is null;
    }

    [Fact]
    public void WithRedisCache_CalledLast_WinsOverEntityFrameworksDefault()
    {
        // The documented, canonical order: EF, then AspNetCore (already applied by NewBuilder),
        // then WithRedisCache last.
        var builder = NewBuilder();
        builder.Services.AddBedrockEntityFramework<BedrockContext>();
        using var multiplexer = ConnectionMultiplexer.Connect("127.0.0.1:1,abortConnect=false,connectTimeout=200");
        builder.WithRedisCache(multiplexer);

        ResolvesToRedis(builder.Services).Should().BeTrue();
    }

    [Fact]
    public void WithRedisCache_CalledBeforeAddBedrockEntityFramework_StillWins()
    {
        // Regression: AddBedrockEntityFramework<T>() used to register MemoryBedrockCache via an
        // UNCONDITIONAL AddSingleton, so calling it AFTER WithRedisCache silently discarded
        // Redis with no error -- IBedrockBuilder.Services exposes the raw IServiceCollection,
        // so this ordering is legal and was confirmed live to actually occur.
        var builder = NewBuilder();
        using var multiplexer = ConnectionMultiplexer.Connect("127.0.0.1:1,abortConnect=false,connectTimeout=200");
        builder.WithRedisCache(multiplexer);
        builder.Services.AddBedrockEntityFramework<BedrockContext>();

        ResolvesToRedis(builder.Services).Should().BeTrue(
            "a cache explicitly chosen via WithRedisCache must survive AddBedrockEntityFramework " +
            "being called afterward, regardless of call order");
    }

    [Fact]
    public void AddBedrockEntityFramework_CalledAfterAddBedrockAspNetCore_StillInstallsMemoryBedrockCache()
    {
        // Guards against a DIFFERENT regression the fix must not introduce: if
        // AddBedrockEntityFramework's default were made a blanket TryAdd (instead of
        // "upgrade only the Null placeholder"), calling AddBedrockAspNetCore() BEFORE
        // AddBedrockEntityFramework<T>() would let AspNetCore's own NullBedrockCache
        // placeholder win and MemoryBedrockCache would never be installed at all.
        var builder = NewBuilder();
        builder.Services.AddBedrockEntityFramework<BedrockContext>();

        var descriptor = builder.Services.LastOrDefault(d => d.ServiceType == typeof(IBedrockCache));
        descriptor.Should().NotBeNull();
        descriptor!.ImplementationType.Should().Be(typeof(MemoryBedrockCache),
            "AddBedrockEntityFramework must still upgrade the NullBedrockCache placeholder to MemoryBedrockCache " +
            "regardless of whether AddBedrockAspNetCore ran before or after it");
    }

    [Fact]
    public void WithRedisCache_CalledTwice_DoesNotLeaveDuplicateInternalConnectionRegistrations()
    {
        // Regression (round 1): neither overload removed its OWN prior internal connection
        // registration -- confirmed live that calling WithRedisCache twice left two live,
        // independently-connecting registrations, wasting a real connection to Redis per extra
        // call. (Round 3 moved this internal registration off the public IConnectionMultiplexer
        // service type entirely -- see the next test -- so this now asserts on IBedrockCache's
        // own descriptor count, the only externally-observable signal of the dedup.)
        var builder = NewBuilder();
        builder.WithRedisCache("127.0.0.1:1,abortConnect=false,connectTimeout=200");
        builder.WithRedisCache("127.0.0.1:2,abortConnect=false,connectTimeout=200");

        builder.Services.Count(d => d.ServiceType == typeof(IBedrockCache)).Should().Be(1);
    }

    [Fact]
    public void WithRedisCache_NeverRegistersUnderThePublicIConnectionMultiplexerServiceType()
    {
        // Regression (round 3): a prior version of this method registered its own connection
        // directly under the public IConnectionMultiplexer DI service type and removed/replaced
        // the LAST such registration on every call -- IConnectionMultiplexer is generic and not
        // namespaced to Bedrock, so this collided live with any unrelated IConnectionMultiplexer
        // a host application registers for its own purposes (e.g. a SignalR Redis backplane):
        // calling WithRedisCache after the host's own registration silently orphaned it; calling
        // it before, with the host registering its own afterward via a plain AddSingleton,
        // silently rebound this cache onto the HOST's connection via ordinary "last registration
        // wins" DI resolution -- potentially a different Redis server than the one configured.
        // Fix: this cache's connection is now held in a private wrapper type instead, so it can
        // never read, remove, or be overridden by anything under the public type again.
        var builder = NewBuilder();

        using var hostsOwnMultiplexer = ConnectionMultiplexer.Connect("127.0.0.1:1,abortConnect=false,connectTimeout=200");
        builder.Services.AddSingleton<IConnectionMultiplexer>(hostsOwnMultiplexer);

        builder.WithRedisCache("127.0.0.1:2,abortConnect=false,connectTimeout=200");

        var multiplexerDescriptors = builder.Services.Where(d => d.ServiceType == typeof(IConnectionMultiplexer)).ToList();
        multiplexerDescriptors.Should().ContainSingle(
            "WithRedisCache must never touch a registration under the public IConnectionMultiplexer " +
            "type that it didn't itself create");
        multiplexerDescriptors[0].ImplementationInstance.Should().BeSameAs(hostsOwnMultiplexer,
            "the host's own, completely unrelated IConnectionMultiplexer registration must survive untouched");

        ResolvesToRedis(builder.Services).Should().BeTrue(
            "IBedrockCache must still resolve to Redis even though an unrelated IConnectionMultiplexer is also registered");
    }

    [Fact]
    public void IBedrockCache_StillResolvesToBedrocksOwnConnection_EvenIfHostRegistersItsOwnMultiplexerAfterward()
    {
        // The other half of the round-3 collision: a host registering its OWN, unrelated
        // IConnectionMultiplexer AFTER WithRedisCache (e.g. a later module in the composition
        // root) used to silently rebind THIS cache onto the host's connection via ordinary
        // "last registration wins" DI resolution, since both shared the same public service
        // type. With the private wrapper, nothing the host registers under the public
        // IConnectionMultiplexer type afterward can affect what IBedrockCache resolves to.
        var builder = NewBuilder();
        builder.WithRedisCache("127.0.0.1:1,abortConnect=false,connectTimeout=200");

        using var hostsOwnMultiplexer = ConnectionMultiplexer.Connect("127.0.0.1:2,abortConnect=false,connectTimeout=200");
        builder.Services.AddSingleton<IConnectionMultiplexer>(hostsOwnMultiplexer);

        ResolvesToRedis(builder.Services).Should().BeTrue(
            "a host's own IConnectionMultiplexer registered afterward must not be able to " +
            "silently rebind this cache onto a different connection");
    }

    [Fact]
    public void GetRequiredService_IBedrockCache_RedisUnreachableAtResolutionTime_ThrowsBedrockCacheUnavailableException()
    {
        // Regression (round 3): the string-configuration overload's ConnectionMultiplexer.Connect(...)
        // call runs lazily, INSIDE the DI factory, the first time IBedrockCache is resolved --
        // entirely outside RedisBedrockCache's own exception translation, which only ever sees
        // failures on an ALREADY-connected multiplexer. With StackExchange.Redis's default
        // AbortOnConnectFail=true, an unreachable Redis at that moment threw a raw
        // RedisConnectionException straight out of GetRequiredService<IBedrockCache>() instead
        // of the documented, clean BedrockCacheUnavailableException. Deliberately omits
        // abortConnect=false (unlike every other test in this file) to force that exact path.
        var builder = NewBuilder();
        builder.WithRedisCache("127.0.0.1:1,connectTimeout=200,connectRetry=0");

        var provider = builder.Services.BuildServiceProvider();
        var act = () => provider.GetRequiredService<IBedrockCache>();

        act.Should().Throw<BedrockCacheUnavailableException>(
            "a connectivity failure at resolution time must surface the same clean, documented " +
            "exception a failure on an already-connected multiplexer does, not a raw " +
            "StackExchange.Redis type");
    }

    [RedisFact]
    public async Task WithRedisCache_StringOverload_DisposesItsOwnConnectionWhenServiceProviderIsDisposed()
    {
        // Regression (round 4): the private BedrockRedisConnection holder didn't implement
        // IDisposable at all, so the string-configuration overload's internally-created
        // ConnectionMultiplexer.Connect(...) connection was never disposed by anything --
        // confirmed live that it stayed fully connected and usable after the owning
        // ServiceProvider was disposed, leaking its sockets/reconnect threads for the rest of
        // the process. Observed here from the server side (CLIENT LIST count) rather than via
        // reflection into the private holder.
        var connectionString = Environment.GetEnvironmentVariable(RedisFactAttribute.EnvVar)!;
        using var observer = await ConnectionMultiplexer.ConnectAsync(connectionString + ",allowAdmin=true");
        var server = observer.GetServer(observer.GetEndPoints()[0]);
        var baseline = server.ClientList().Length;

        var builder = NewBuilder();
        builder.WithRedisCache(connectionString);
        var provider = builder.Services.BuildServiceProvider();

        await provider.GetRequiredService<IBedrockCache>().ExistsAsync($"bedrock-redis-tests:disposal:{Guid.NewGuid()}");

        server.ClientList().Length.Should().BeGreaterThan(baseline,
            "resolving IBedrockCache via the string overload must open a real connection to Redis");

        provider.Dispose();
        await Task.Delay(500);

        server.ClientList().Length.Should().Be(baseline,
            "disposing the ServiceProvider must close the connection this overload created " +
            "internally -- nothing else owns it, so nothing else will ever close it");
    }

    [RedisFact]
    public async Task WithRedisCache_MultiplexerOverload_NeverDisposesTheCallersConnection()
    {
        // The other half of the round-4 disposal fix: the IConnectionMultiplexer overload's
        // caller supplies and owns their own connection (they may still be using it for other
        // purposes), so disposing the DI container built from this builder must never dispose
        // it on their behalf.
        var connectionString = Environment.GetEnvironmentVariable(RedisFactAttribute.EnvVar)!;
        var callersMultiplexer = await ConnectionMultiplexer.ConnectAsync(connectionString);
        try
        {
            var builder = NewBuilder();
            builder.WithRedisCache(callersMultiplexer);
            var provider = builder.Services.BuildServiceProvider();

            await provider.GetRequiredService<IBedrockCache>().ExistsAsync($"bedrock-redis-tests:disposal:{Guid.NewGuid()}");
            provider.Dispose();

            var act = async () => await callersMultiplexer.GetDatabase().PingAsync();
            await act.Should().NotThrowAsync(
                "the caller owns this connection -- disposing the DI container must leave it " +
                "fully connected and usable afterward");
        }
        finally
        {
            callersMultiplexer.Dispose();
        }
    }
}
