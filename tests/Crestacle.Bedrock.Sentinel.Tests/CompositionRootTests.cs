using Crestacle.Bedrock.AspNetCore.Extensions;
using Crestacle.Bedrock.Core.Options;
using Crestacle.Bedrock.EntityFramework;
using Crestacle.Sentinel.Core.Entities;
using Crestacle.Sentinel.EntityFramework;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

using BedrockTenant  = Crestacle.Bedrock.Core.Interfaces.ITenantContext;
using SentinelTenant = Crestacle.Sentinel.Core.Interfaces.ITenantContext;

namespace Crestacle.Bedrock.Sentinel.Tests;

/// <summary>
/// Exercises the REAL <c>AddBedrockWithSentinel</c>/<c>AddSentinel</c> DI composition against a
/// real <see cref="ServiceProvider"/> -- unlike this project's other tests, nothing here is
/// mocked across the Bedrock/Sentinel seam. This gap (every other test substitutes every
/// dependency on both sides) is what let a real defect ship undetected: the documented
/// "single-tenant: no action required" default (docs/multi-tenancy.md) used to throw
/// <see cref="InvalidOperationException"/> the moment anything resolved Sentinel's
/// <see cref="SentinelTenant"/>, because the bridge resolved Bedrock's own (opt-in, unregistered
/// by default) <see cref="BedrockTenant"/> via <c>GetRequiredService</c> instead of tolerating its
/// absence the same way <see cref="BedrockContext"/> itself does.
/// </summary>
public sealed class CompositionRootTests
{
    private sealed class TestBedrockContext(DbContextOptions<TestBedrockContext> options)
        : BedrockContext(options);

    private sealed class TestSentinelContext(DbContextOptions<TestSentinelContext> options)
        : DbContext(options), IAuthDbContext
    {
        public DbSet<User> Users => Set<User>();
        public DbSet<Role> Roles => Set<Role>();
        public DbSet<Permission> Permissions => Set<Permission>();
        public DbSet<UserRole> UserRoles => Set<UserRole>();
        public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
        public DbSet<AuditEntry> AuditLog => Set<AuditEntry>();
        public DbSet<PermissionConflict> PermissionConflicts => Set<PermissionConflict>();
        public DbSet<PendingAssignment> PendingAssignments => Set<PendingAssignment>();
    }

    private sealed class FixedBedrockTenant(string? tenantId) : BedrockTenant
    {
        public string? GetTenantId() => tenantId;
    }

    private static IServiceCollection BuildHostServices()
    {
        var services = new ServiceCollection();
        services.AddDbContext<TestBedrockContext>(o => o.UseInMemoryDatabase(Guid.NewGuid().ToString()));
        services.AddDbContext<TestSentinelContext>(o => o.UseInMemoryDatabase(Guid.NewGuid().ToString()));

        services.AddBedrockWithSentinel<TestBedrockContext, TestSentinelContext>(
            configure: opts => opts.Jwt.SigningKey = new string('x', 64));

        return services;
    }

    [Fact]
    public void AddBedrockWithSentinel_SingleTenantDefault_ResolvesSentinelTenantWithoutThrowing()
    {
        // The exact documented single-tenant composition from docs/multi-tenancy.md: no
        // WithTenantContext<T>() call at all -- "no action required" per that doc.
        var services = BuildHostServices();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var act = () => scope.ServiceProvider.GetRequiredService<SentinelTenant>();

        act.Should().NotThrow();
    }

    [Fact]
    public void AddBedrockWithSentinel_SingleTenantDefault_SentinelTenantIdIsNull()
    {
        var services = BuildHostServices();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var sentinelTenant = scope.ServiceProvider.GetRequiredService<SentinelTenant>();

        sentinelTenant.TenantId.Should().BeNull();
    }

    [Fact]
    public void AddBedrockWithSentinel_WithBedrockTenantContextRegistered_ForwardsItsTenantId()
    {
        // Multi-tenant composition: the host additionally registers its own BedrockTenant,
        // exactly as the multi-tenancy doc instructs. Both libraries must see the same tenant.
        var services = BuildHostServices();
        services.AddScoped<BedrockTenant>(_ => new FixedBedrockTenant("acme"));

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var sentinelTenant = scope.ServiceProvider.GetRequiredService<SentinelTenant>();

        sentinelTenant.TenantId.Should().Be("acme");
    }
}
