using Crestacle.Bedrock.Core.Defaults;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;

namespace Crestacle.Bedrock.AspNetCore.Services;

internal sealed class ConsentService : IConsentService
{
    private readonly IConsentRepository _consentRepo;
    private readonly IBedrockUnitOfWork _unitOfWork;
    private readonly ITenantContext _tenantContext;

    public ConsentService(
        IConsentRepository consentRepo,
        IBedrockUnitOfWork unitOfWork,
        ITenantContext? tenantContext = null)
    {
        _consentRepo = consentRepo;
        _unitOfWork = unitOfWork;
        // ITenantContext is opt-in (only WithTenantContext<T>() registers it) -- same
        // NullTenantContext fallback every other sibling service uses.
        _tenantContext = tenantContext ?? new NullTenantContext();
    }

    public async Task RecordConsentAsync(
        Guid userId,
        string policyType,
        string policyVersion,
        string ipAddress,
        string userAgent,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        // Default to the ambient tenant context when the caller doesn't explicitly supply one --
        // without this, ConsentRecord.TenantId was always null regardless of the deployment
        // being genuinely multi-tenant, and BedrockContext's query filter treats a null-tenant
        // row as visible to EVERY tenant (not hidden from any), leaking it across boundaries.
        tenantId ??= _tenantContext.GetTenantId();

        var record = ConsentRecord.Create(userId, policyType, policyVersion, ipAddress, userAgent, tenantId);
        await _consentRepo.AddAsync(record, ct);
        await _unitOfWork.SaveChangesAsync(ct);
    }

    public Task<IReadOnlyList<ConsentRecord>> GetConsentHistoryAsync(Guid userId, CancellationToken ct = default)
        => _consentRepo.GetForUserAsync(userId, ct);
}
