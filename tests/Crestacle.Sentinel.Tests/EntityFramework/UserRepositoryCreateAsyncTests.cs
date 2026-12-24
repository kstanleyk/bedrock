using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.Core.Interfaces;
using Crestacle.Sentinel.EntityFramework.Repositories;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Crestacle.Sentinel.Tests.EntityFramework;

/// <summary>
/// Regression coverage for UserRepository.CreateAsync — the previously-missing library-level
/// way to provision a Sentinel User row for a freshly-registered external identity (e.g.
/// Bedrock), so it can subsequently be granted a role via AddRoleAsync.
/// </summary>
public sealed class UserRepositoryCreateAsyncTests
{
    private static TestAuthDbContext BuildContext()
    {
        var opts = new DbContextOptionsBuilder<TestAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new TestAuthDbContext(opts);
    }

    private static UserRepository BuildRepo(TestAuthDbContext ctx, string? tenantId)
    {
        var actor = Substitute.For<ICurrentActor>();
        var cache = Substitute.For<IPermissionCache>();
        var tenantContext = Substitute.For<ITenantContext>();
        tenantContext.TenantId.Returns(tenantId);
        var eventPublisher = Substitute.For<ISentinelEventPublisher>();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance
            .CreateLogger<UserRepository>();

        return new UserRepository(ctx, actor, cache, tenantContext, eventPublisher, logger);
    }

    [Fact]
    public async Task CreateAsync_NewIdentity_CreatesUserRowAndReturnsItsId()
    {
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, "tenant-a");

        var userId = await repo.CreateAsync("bedrock-user-1", "owner@tenant-a.test", "Jane Owner", "+14155552671", "tenant-a");

        userId.Should().NotBeEmpty();
        var stored = await ctx.Users.SingleAsync(u => u.Id == userId);
        stored.IdentityId.Should().Be("bedrock-user-1");
        stored.Email.Should().Be("owner@tenant-a.test");
        stored.FullName.Should().Be("Jane Owner");
        stored.Phone.Should().Be("+14155552671");
        stored.TenantId.Should().Be("tenant-a");
    }

    [Fact]
    public async Task CreateAsync_IdentityAlreadyProvisioned_ReturnsExistingIdWithoutDuplicating()
    {
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, "tenant-a");

        var firstId = await repo.CreateAsync("bedrock-user-2", "owner2@tenant-a.test", tenantId: "tenant-a");
        var secondId = await repo.CreateAsync("bedrock-user-2", "owner2@tenant-a.test", tenantId: "tenant-a");

        secondId.Should().Be(firstId, "IdentityId is globally unique by design — a retry must not create a duplicate row");
        (await ctx.Users.CountAsync(u => u.IdentityId == "bedrock-user-2")).Should().Be(1);
    }

    [Fact]
    public async Task CreateAsync_NoOptionalFields_StillSucceeds()
    {
        await using var ctx = BuildContext();
        var repo = BuildRepo(ctx, tenantId: null);

        var userId = await repo.CreateAsync("bedrock-user-3", "minimal@example.test");

        var stored = await ctx.Users.SingleAsync(u => u.Id == userId);
        stored.FullName.Should().BeNull();
        stored.Phone.Should().BeNull();
        stored.TenantId.Should().BeNull();
    }
}
