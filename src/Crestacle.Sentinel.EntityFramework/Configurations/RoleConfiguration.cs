using Crestacle.Sentinel.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Crestacle.Sentinel.EntityFramework.Configurations;

internal sealed class RoleConfiguration : IEntityTypeConfiguration<Role>
{
    public void Configure(EntityTypeBuilder<Role> builder)
    {
        builder.ToTable("roles", "rbac");
        builder.HasKey(r => r.Id);
        builder.Property(r => r.Name).IsRequired().HasMaxLength(100);
        builder.Property(r => r.DisplayName).IsRequired().HasMaxLength(150);
        builder.Property(r => r.Type).IsRequired().HasConversion<string>().HasMaxLength(20);
        builder.Property(r => r.TenantId).HasMaxLength(100);
        builder.Property(r => r.RowVersion).IsRowVersion();

        // Role name is unique per tenant (null = global). Split into two partial indexes rather
        // than one plain (Name, TenantId) unique index -- SQL Server/PostgreSQL unique indexes
        // treat every NULL as distinct from every other NULL, so a single index never catches a
        // duplicate global role name (confirmed live against real PostgreSQL: two "Admin" rows
        // with TenantId = null both insert with no constraint violation). The tenant-scoped
        // index leads with TenantId rather than Name deliberately -- EF Core (confirmed against
        // the Sqlite provider) silently drops the UNIQUE keyword from a filtered index whose
        // column list is an exact prefix of a second unique index's column list, which Name
        // alone otherwise would be relative to (TenantId, Name).
        builder.HasIndex(r => new { r.TenantId, r.Name })
               .IsUnique()
               .HasFilter("[TenantId] IS NOT NULL")
               .HasDatabaseName("uq_roles_name_tenant_scoped");
        builder.HasIndex(r => r.Name)
               .IsUnique()
               .HasFilter("[TenantId] IS NULL")
               .HasDatabaseName("uq_roles_name_global");
        builder.HasIndex(r => r.TenantId);

        // Self-referential FK for role hierarchy.
        builder.HasOne(r => r.ParentRole)
               .WithMany(r => r.ChildRoles)
               .HasForeignKey(r => r.ParentRoleId)
               .IsRequired(false)
               .OnDelete(DeleteBehavior.Restrict);

        builder.HasMany(r => r.UserRoles)
               .WithOne(ur => ur.Role)
               .HasForeignKey(ur => ur.RoleId);

        builder.HasMany(r => r.RolePermissions)
               .WithOne(rp => rp.Role)
               .HasForeignKey(rp => rp.RoleId);
    }
}
