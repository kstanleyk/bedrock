using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Tests.Integration.Infrastructure.Postgres;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Crestacle.Bedrock.Tests.Integration.Controllers.Postgres;

/// <summary>
/// Regression coverage for round-10's finding: CredentialRepository's email lookups were made
/// case-insensitive (ToLower() on both sides), but the uq_user_credentials_email_tenant unique
/// index remained on the raw, case-sensitive Email column -- so two concurrent registrations of
/// differently-cased variants of the same mailbox (e.g. "Case@Example.com" and
/// "case@example.com") could both pass the now-case-insensitive duplicate check before either
/// committed, and both inserts would succeed at the database level regardless. UserCredential
/// now carries a NormalizedEmail column with its own partial unique indexes
/// (uq_user_credentials_normalized_email_*), which is the real, database-enforced backstop this
/// test proves against real PostgreSQL -- not just the application-level check.
/// </summary>
[Collection("Postgres")]
[Trait("Provider", "Postgres")]
public sealed class PostgresEmailUniquenessTests
{
    [PostgresFact]
    public async Task TenantScoped_DifferentlyCasedVariant_ViolatesTheNormalizedEmailUniqueIndex()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var first = UserCredential.Create(Guid.NewGuid(), "Case@Example.com", "hash1", tenantId: "tenant-a");
        db1.UserCredentials.Add(first);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var second = UserCredential.Create(Guid.NewGuid(), "case@example.com", "hash2", tenantId: "tenant-a");
        db2.UserCredentials.Add(second);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().ThrowAsync<DbUpdateException>(
            "the real database constraint, not just the application-level case-insensitive " +
            "check, must reject a second account for the same mailbox under the same tenant");
    }

    [PostgresFact]
    public async Task GlobalSingleTenant_DifferentlyCasedVariant_ViolatesTheNormalizedEmailUniqueIndex()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var first = UserCredential.Create(Guid.NewGuid(), "Global@Example.com", "hash1");
        db1.UserCredentials.Add(first);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var second = UserCredential.Create(Guid.NewGuid(), "global@example.com", "hash2");
        db2.UserCredentials.Add(second);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().ThrowAsync<DbUpdateException>(
            "the null-tenant (single-tenant/global) partial index must also catch the " +
            "differently-cased duplicate -- a plain (NormalizedEmail, TenantId) index would " +
            "never catch this case, since SQL treats every NULL as distinct from every other NULL");
    }

    [PostgresFact]
    public async Task DifferentTenants_SameEmailDifferentCasing_BothSucceed()
    {
        using var db1 = PostgresDbContextFactory.Create();

        var tenantA = UserCredential.Create(Guid.NewGuid(), "Shared@Example.com", "hash1", tenantId: "tenant-a");
        db1.UserCredentials.Add(tenantA);
        await db1.SaveChangesAsync();

        using var db2 = PostgresDbContextFactory.CreateWithoutResettingSchema();
        var tenantB = UserCredential.Create(Guid.NewGuid(), "shared@example.com", "hash2", tenantId: "tenant-b");
        db2.UserCredentials.Add(tenantB);

        var act = async () => await db2.SaveChangesAsync();

        await act.Should().NotThrowAsync(
            "the same logical mailbox in two DIFFERENT tenants is not a duplicate -- uniqueness " +
            "is per-tenant, matching the pre-existing (Email, TenantId) index's own scope");
    }
}
