using Crestacle.Bedrock.AspNetCore.Services;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

namespace Crestacle.Bedrock.Tests.Unit.Services;

/// <summary>
/// Regression coverage for round-11's finding: AnomalyDetector.RecordDeviceAsync had no way to
/// stamp a tenant onto the new KnownDevice row it creates -- every recorded device was
/// tenant-less regardless of the ambient deployment's tenant. RecordDeviceAsync now accepts an
/// optional tenantId, and every CredentialService call site passes the authenticating
/// credential's own TenantId.
/// </summary>
public sealed class AnomalyDetectorTenantTests
{
    private static AnomalyDetector BuildDetector(out IKnownDeviceRepository deviceRepo)
    {
        deviceRepo = Substitute.For<IKnownDeviceRepository>();
        var cache = Substitute.For<IBedrockCache>();
        var options = Options.Create(new BedrockOptions());

        return new AnomalyDetector(deviceRepo, cache, options, NullLogger<AnomalyDetector>.Instance);
    }

    [Fact]
    public async Task RecordDeviceAsync_NewDevice_StampsTheGivenTenant()
    {
        var detector = BuildDetector(out var deviceRepo);
        deviceRepo.GetByFingerprintAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns((KnownDevice?)null);

        KnownDevice? captured = null;
        await deviceRepo.AddAsync(Arg.Do<KnownDevice>(d => captured = d), Arg.Any<CancellationToken>());

        await detector.RecordDeviceAsync(Guid.NewGuid(), "fingerprint-hash", "1.2", "Agent/1.0", "tenant-a");

        captured.Should().NotBeNull();
        captured!.TenantId.Should().Be("tenant-a");
    }
}
