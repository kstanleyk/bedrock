using Crestacle.Sentinel.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Crestacle.Sentinel.EntityFramework.Configurations;

internal sealed class PermissionConflictConfiguration : IEntityTypeConfiguration<PermissionConflict>
{
    public void Configure(EntityTypeBuilder<PermissionConflict> builder)
    {
        builder.ToTable("permission_conflicts", "rbac");
        builder.HasKey(pc => pc.Id);

        builder.Property(pc => pc.PermissionIdA).HasMaxLength(150).IsRequired();
        builder.Property(pc => pc.PermissionIdB).HasMaxLength(150).IsRequired();
        builder.Property(pc => pc.CreatedBy).HasMaxLength(256).IsRequired();
        builder.Property(pc => pc.TenantId).HasMaxLength(100);

        // Prevent duplicate conflict pairs per tenant. Split into two partial indexes rather
        // than one plain (PermissionIdA, PermissionIdB, TenantId) unique index -- SQL Server/
        // PostgreSQL unique indexes treat every NULL as distinct from every other NULL, so a
        // single index never catches a duplicate when TenantId is null (single-tenant
        // deployments -- also the most common shape). Without a real constraint backing the
        // null-tenant case, two concurrent AddConflictAsync calls for the identical pair only
        // collide via PostgreSQL's serializable-transaction read-write anti-dependency check at
        // COMMIT time, which raises a raw, unwrapped Npgsql.PostgresException neither
        // DbUpdateException nor InvalidOperationException catches -- confirmed live, this
        // escaped as an unhandled 500 instead of the documented 409. A real unique constraint
        // here means the race is instead caught during the INSERT itself, which EF Core does
        // wrap as DbUpdateException (the already-correctly-handled case, confirmed live against
        // RoleRepository.AddPermissionAsync's identical PK-collision shape). The tenant-scoped
        // index leads with TenantId rather than (PermissionIdA, PermissionIdB) deliberately --
        // EF Core (confirmed against the Sqlite provider, see UserRoleConfiguration's identical
        // note) silently drops the UNIQUE keyword from a filtered index whose column list is an
        // exact prefix of a second unique index's column list, which (PermissionIdA,
        // PermissionIdB) alone otherwise would be.
        builder.HasIndex(pc => new { pc.TenantId, pc.PermissionIdA, pc.PermissionIdB })
               .IsUnique()
               .HasFilter("[TenantId] IS NOT NULL")
               .HasDatabaseName("uq_permission_conflicts_pair_tenant_scoped");
        builder.HasIndex(pc => new { pc.PermissionIdA, pc.PermissionIdB })
               .IsUnique()
               .HasFilter("[TenantId] IS NULL")
               .HasDatabaseName("uq_permission_conflicts_pair_global");
    }
}
