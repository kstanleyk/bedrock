using Crestacle.Bedrock.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Crestacle.Bedrock.EntityFramework.Configurations;

internal sealed class ExternalIdentityConfiguration : IEntityTypeConfiguration<ExternalIdentity>
{
    public void Configure(EntityTypeBuilder<ExternalIdentity> builder)
    {
        builder.ToTable("external_identities");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.Id).HasColumnName("id");
        builder.Property(e => e.UserId).HasColumnName("user_id").IsRequired();
        builder.Property(e => e.Provider).HasColumnName("provider").HasMaxLength(50).IsRequired();
        builder.Property(e => e.ProviderUserId).HasColumnName("provider_user_id").HasMaxLength(256).IsRequired();
        builder.Property(e => e.CreatedAt).HasColumnName("created_at").IsRequired();
        builder.Property(e => e.TenantId).HasColumnName("tenant_id").HasMaxLength(64);

        // Split into two partial indexes rather than one plain (Provider, ProviderUserId,
        // TenantId) unique index -- SQL Server/PostgreSQL unique indexes treat every NULL as
        // distinct from every other NULL, so a single index never catches a duplicate link when
        // TenantId is null (single-tenant deployments -- also the most common shape). The
        // tenant-scoped index leads with TenantId rather than Provider/ProviderUserId
        // deliberately -- EF Core (confirmed against the Sqlite provider, see
        // UserRoleConfiguration's identical note) silently drops the UNIQUE keyword from a
        // filtered index whose column list is an exact prefix of a second unique index's column
        // list, which (Provider, ProviderUserId) alone otherwise would be.
        builder.HasIndex(e => new { e.TenantId, e.Provider, e.ProviderUserId })
            .IsUnique()
            .HasFilter("[tenant_id] IS NOT NULL")
            .HasDatabaseName("uq_external_identities_provider_user_tenant_scoped");
        builder.HasIndex(e => new { e.Provider, e.ProviderUserId })
            .IsUnique()
            .HasFilter("[tenant_id] IS NULL")
            .HasDatabaseName("uq_external_identities_provider_user_global");

        builder.HasIndex(e => e.UserId)
            .HasDatabaseName("ix_external_identities_user_id");
    }
}
