using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Tests.Integration.Infrastructure.Postgres;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers.Postgres;

/// <summary>
/// Regression coverage for round-11's finding: ExternalIdentityConfiguration's unique index on
/// (Provider, ProviderUserId, TenantId) had no NULL-filter split, so two different userIds could
/// both successfully link the same (provider, providerUserId) pair whenever TenantId is null --
/// the default, single-tenant shape -- permanently corrupting the one-identity-one-account
/// invariant. Split into the same two partial indexes UserCredential's email index uses, for the
/// identical NULL-is-distinct-from-NULL reason.
/// </summary>
[Collection("Postgres")]
[Trait("Provider", "Postgres")]
public sealed class PostgresExternalIdentityUniquenessTests
{
    [PostgresFact]
    public async Task GlobalSingleTenant_SameProviderPair_SecondLinkViolatesTheUniqueIndex()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var first = ExternalIdentity.Create(Guid.NewGuid(), "google", "provider-user-1");
        db1.ExternalIdentities.Add(first);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var second = ExternalIdentity.Create(Guid.NewGuid(), "google", "provider-user-1");
        db2.ExternalIdentities.Add(second);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().ThrowAsync<DbUpdateException>(
            "two different accounts must not both be able to link the identical external " +
            "identity when TenantId is null -- the default, single-tenant shape");
    }

    [PostgresFact]
    public async Task TenantScoped_SameProviderPair_SecondLinkViolatesTheUniqueIndex()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var first = ExternalIdentity.Create(Guid.NewGuid(), "github", "provider-user-2", tenantId: "tenant-a");
        db1.ExternalIdentities.Add(first);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var second = ExternalIdentity.Create(Guid.NewGuid(), "github", "provider-user-2", tenantId: "tenant-a");
        db2.ExternalIdentities.Add(second);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().ThrowAsync<DbUpdateException>();
    }

    [PostgresFact]
    public async Task DifferentTenants_SameProviderPair_BothSucceed()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var tenantA = ExternalIdentity.Create(Guid.NewGuid(), "google", "shared-provider-user", tenantId: "tenant-a");
        db1.ExternalIdentities.Add(tenantA);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var tenantB = ExternalIdentity.Create(Guid.NewGuid(), "google", "shared-provider-user", tenantId: "tenant-b");
        db2.ExternalIdentities.Add(tenantB);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().NotThrowAsync(
            "the same external identity linked under two DIFFERENT tenants is not a duplicate");
    }
}
