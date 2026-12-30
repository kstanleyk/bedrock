using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using FluentAssertions;
using NSubstitute;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Services;

/// <summary>
/// Regression coverage for round-12's finding: ConsentService had no ITenantContext dependency
/// at all, so every ConsentRecord's TenantId was always null regardless of the ambient
/// deployment's tenant. Worse than merely invisible: BedrockContext's query filter treats a
/// null-tenant row as visible to EVERY tenant (not hidden from any), so a tenant-A user's
/// consent record leaked into tenant-B's own ConsentRecord query.
/// </summary>
public sealed class ConsentServiceTenantTests
{
    private sealed class FixedTenantContext(string? tenantId) : ITenantContext
    {
        public string? GetTenantId() => tenantId;
    }

    [Fact]
    public async Task RecordConsentAsync_NoExplicitTenantId_DefaultsToAmbientTenantContext()
    {
        var consentRepo = Substitute.For<IConsentRepository>();
        var unitOfWork = Substitute.For<IBedrockUnitOfWork>();
        var service = new ConsentService(consentRepo, unitOfWork, new FixedTenantContext("tenant-a"));

        ConsentRecord? captured = null;
        await consentRepo.AddAsync(Arg.Do<ConsentRecord>(r => captured = r), Arg.Any<CancellationToken>());

        await service.RecordConsentAsync(Guid.NewGuid(), "PrivacyPolicy", "v1", "127.0.0.1", "test");

        captured.Should().NotBeNull();
        captured!.TenantId.Should().Be("tenant-a");
    }

    [Fact]
    public async Task RecordConsentAsync_ExplicitTenantId_OverridesTheAmbientContext()
    {
        var consentRepo = Substitute.For<IConsentRepository>();
        var unitOfWork = Substitute.For<IBedrockUnitOfWork>();
        var service = new ConsentService(consentRepo, unitOfWork, new FixedTenantContext("tenant-a"));

        ConsentRecord? captured = null;
        await consentRepo.AddAsync(Arg.Do<ConsentRecord>(r => captured = r), Arg.Any<CancellationToken>());

        await service.RecordConsentAsync(Guid.NewGuid(), "PrivacyPolicy", "v1", "127.0.0.1", "test", tenantId: "tenant-b");

        captured!.TenantId.Should().Be("tenant-b");
    }
}
