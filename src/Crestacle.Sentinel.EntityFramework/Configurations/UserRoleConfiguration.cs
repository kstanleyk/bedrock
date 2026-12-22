using Crestacle.Sentinel.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Crestacle.Sentinel.EntityFramework.Configurations;

internal sealed class UserRoleConfiguration : IEntityTypeConfiguration<UserRole>
{
    public void Configure(EntityTypeBuilder<UserRole> builder)
    {
        builder.ToTable("user_roles", "rbac");
        builder.HasKey(ur => ur.Id);

        builder.Property(ur => ur.RemovedBy).HasMaxLength(256);
        builder.Property(ur => ur.TenantId).HasMaxLength(100);

        // Unique constraint: only one active (non-removed) assignment per (user, role, tenant).
        // Application-level activeExists checks (UserRepository.AddRoleAsync,
        // PendingAssignmentRepository.ApproveAsync) are read-then-write and cannot close the
        // concurrent-request race on their own (two near-simultaneous approvals/assignments can
        // both read "no active row" before either commits) — these two partial indexes are the
        // actual backstop, enforced by the database itself regardless of timing. Split in two
        // because SQL Server/PostgreSQL unique indexes treat each NULL as distinct from every
        // other NULL, so a single index on (UserId, RoleId, TenantId) would never catch a
        // duplicate when TenantId is null (global/single-tenant assignments).
        // Default syntax below targets SQL Server; UseSentinelPostgreSqlConcurrency() in
        // ModelBuilderExtensions overrides both filters with PostgreSQL's quoting for that provider.
        //
        // The tenant-scoped index below leads with TenantId rather than (UserId, RoleId, TenantId)
        // deliberately -- EF Core (confirmed against the Sqlite provider; not investigated further
        // for SQL Server/Npgsql) silently drops the UNIQUE keyword from a filtered index whose
        // column list is an exact prefix of a second unique index's column list, which the global
        // index's (UserId, RoleId) otherwise would be. Reordering carries no semantic cost: every
        // query against this table filters by exact equality on each column regardless of their
        // physical order in the index.
        builder.HasIndex(ur => new { ur.TenantId, ur.UserId, ur.RoleId })
               .IsUnique()
               .HasFilter("[RemovedOn] IS NULL AND [TenantId] IS NOT NULL")
               .HasDatabaseName("ix_user_roles_active_tenant_scoped");
        builder.HasIndex(ur => new { ur.UserId, ur.RoleId })
               .IsUnique()
               .HasFilter("[RemovedOn] IS NULL AND [TenantId] IS NULL")
               .HasDatabaseName("ix_user_roles_active_global");
        builder.HasIndex(ur => ur.RemovedOn);   // fast filter on active assignments
        builder.HasIndex(ur => ur.ExpiresOn);   // fast filter on non-expired assignments
        builder.HasIndex(ur => ur.TenantId);

        builder.HasOne(ur => ur.User)
               .WithMany(u => u.UserRoles)
               .HasForeignKey(ur => ur.UserId);

        builder.HasOne(ur => ur.Role)
               .WithMany(r => r.UserRoles)
               .HasForeignKey(ur => ur.RoleId);
    }
}
