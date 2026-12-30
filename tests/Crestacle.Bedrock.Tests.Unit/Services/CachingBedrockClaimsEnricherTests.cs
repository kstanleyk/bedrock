using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using FluentAssertions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Services;

/// <summary>
/// Regression coverage for the tenant-aware cache key on CachingBedrockClaimsEnricher. Before
/// this, the cache keyed on userId alone (`Bedrock:claims:{userId}`); an identity with real
/// role/permission differences per ambient tenant (a legitimate, documented scenario -- e.g.
/// when Sentinel is the registered IBedrockClaimsEnricher) could get whichever tenant's
/// resolution ran first served to every other tenant that identity is also a member of, for up
/// to ClaimsCacheOptions.Duration -- a cross-tenant privilege leak.
/// </summary>
public sealed class CachingBedrockClaimsEnricherTests
{
    private static readonly Guid UserId = Guid.NewGuid();

    private static IOptions<BedrockOptions> OptionsWithDuration(TimeSpan duration)
    {
        var options = new BedrockOptions { ClaimsCache = { Duration = duration } };
        return Microsoft.Extensions.Options.Options.Create(options);
    }

    private static ITenantContext TenantReturning(string? tenantId)
    {
        var ctx = Substitute.For<ITenantContext>();
        ctx.GetTenantId().Returns(tenantId);
        return ctx;
    }

    [Fact]
    public async Task EnrichAsync_SameUserDifferentTenants_DoesNotLeakBetweenTenants()
    {
        var inner = Substitute.For<IBedrockClaimsEnricher>();
        inner.EnrichAsync(UserId, Arg.Any<CancellationToken>())
            .Returns(
                _ => Task.FromResult<IDictionary<string, string>>(new Dictionary<string, string> { ["tenant"] = "a" }),
                _ => Task.FromResult<IDictionary<string, string>>(new Dictionary<string, string> { ["tenant"] = "b" }));

        var cache = new InMemoryBedrockCacheStub();

        var enricherA = new CachingBedrockClaimsEnricher(inner, cache, TenantReturning("tenant-a"), OptionsWithDuration(TimeSpan.FromMinutes(5)));
        var enricherB = new CachingBedrockClaimsEnricher(inner, cache, TenantReturning("tenant-b"), OptionsWithDuration(TimeSpan.FromMinutes(5)));

        var resultA = await enricherA.EnrichAsync(UserId);
        var resultB = await enricherB.EnrichAsync(UserId);

        resultA["tenant"].Should().Be("a");
        resultB["tenant"].Should().Be("b",
            "a cache hit for tenant-b must not be satisfied by tenant-a's cached claims");
    }

    [Fact]
    public async Task GetRolesAsync_SameUserDifferentTenants_DoesNotLeakBetweenTenants()
    {
        var inner = Substitute.For<IBedrockClaimsEnricher>();
        inner.GetRolesAsync(UserId, Arg.Any<CancellationToken>())
            .Returns(
                _ => Task.FromResult<IEnumerable<string>>(["tenant-a-role"]),
                _ => Task.FromResult<IEnumerable<string>>(["tenant-b-role"]));

        var cache = new InMemoryBedrockCacheStub();

        var enricherA = new CachingBedrockClaimsEnricher(inner, cache, TenantReturning("tenant-a"), OptionsWithDuration(TimeSpan.FromMinutes(5)));
        var enricherB = new CachingBedrockClaimsEnricher(inner, cache, TenantReturning("tenant-b"), OptionsWithDuration(TimeSpan.FromMinutes(5)));

        var rolesA = (await enricherA.GetRolesAsync(UserId)).ToList();
        var rolesB = (await enricherB.GetRolesAsync(UserId)).ToList();

        rolesA.Should().ContainSingle("tenant-a-role");
        rolesB.Should().ContainSingle("tenant-b-role");
    }

    [Fact]
    public async Task EnrichAsync_SameUserSameTenant_ServesFromCacheWithoutCallingInnerAgain()
    {
        var inner = Substitute.For<IBedrockClaimsEnricher>();
        inner.EnrichAsync(UserId, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IDictionary<string, string>>(new Dictionary<string, string> { ["x"] = "1" }));

        var cache = new InMemoryBedrockCacheStub();
        var enricher = new CachingBedrockClaimsEnricher(inner, cache, TenantReturning("tenant-a"), OptionsWithDuration(TimeSpan.FromMinutes(5)));

        await enricher.EnrichAsync(UserId);
        await enricher.EnrichAsync(UserId);

        await inner.Received(1).EnrichAsync(UserId, Arg.Any<CancellationToken>());
    }

    // A minimal real (non-mocked) IBedrockCache so this test exercises genuine key-collision
    // behavior rather than NSubstitute call matching.
    private sealed class InMemoryBedrockCacheStub : IBedrockCache
    {
        private readonly Dictionary<string, string> _store = [];

        public Task SetAsync(string key, string value, TimeSpan expiry, CancellationToken ct = default)
        {
            _store[key] = value;
            return Task.CompletedTask;
        }

        public Task<string?> GetAsync(string key, CancellationToken ct = default)
            => Task.FromResult(_store.GetValueOrDefault(key));

        public Task RemoveAsync(string key, CancellationToken ct = default)
        {
            _store.Remove(key);
            return Task.CompletedTask;
        }

        public Task<bool> ExistsAsync(string key, CancellationToken ct = default)
            => Task.FromResult(_store.ContainsKey(key));

        public Task<bool> TryAcquireLockAsync(string key, TimeSpan ttl, CancellationToken ct = default)
            => Task.FromResult(true);

        public Task ReleaseLockAsync(string key, CancellationToken ct = default)
            => Task.CompletedTask;
    }
}
