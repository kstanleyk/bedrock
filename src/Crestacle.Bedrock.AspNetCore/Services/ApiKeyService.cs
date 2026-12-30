using Crestacle.Bedrock.Core.Defaults;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Microsoft.Extensions.Logging;

namespace Crestacle.Bedrock.AspNetCore.Services;

internal sealed partial class ApiKeyService : IApiKeyService
{
    private readonly IApiKeyRepository _apiKeyRepo;
    private readonly ICredentialRepository _credentialRepo;
    private readonly IAuditRepository _auditRepo;
    private readonly IBedrockUnitOfWork _unitOfWork;
    private readonly ITenantContext _tenantContext;
    private readonly ILogger<ApiKeyService> _logger;

    public ApiKeyService(
        IApiKeyRepository apiKeyRepo,
        ICredentialRepository credentialRepo,
        IAuditRepository auditRepo,
        IBedrockUnitOfWork unitOfWork,
        ILogger<ApiKeyService> logger,
        ITenantContext? tenantContext = null)
    {
        _apiKeyRepo = apiKeyRepo;
        _credentialRepo = credentialRepo;
        _auditRepo = auditRepo;
        _unitOfWork = unitOfWork;
        // ITenantContext is opt-in (only WithTenantContext<T>() registers it) -- same
        // NullTenantContext fallback BedrockContext/CredentialService/BedrockAdminService use.
        _tenantContext = tenantContext ?? new NullTenantContext();
        _logger = logger;
    }

    public async Task<CreateApiKeyResult> CreateAsync(
        Guid userId,
        string? name,
        string ipAddress,
        CancellationToken ct = default)
    {
        // Without this, ApiKeyService had no ICredentialRepository dependency at all and so
        // couldn't check lockout/suspension, unlike every other credential-issuing path in this
        // codebase -- a suspended account could still mint a brand-new, durable API key.
        // ApiKeyAuthenticationMiddleware independently re-checks lockout/suspension at USE time,
        // so this isn't a full bypass, but it still let a suspended account plant a credential
        // whose future usability depends only on the suspension being lifted, never re-verified
        // at issuance.
        var userCredential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");
        if (userCredential.IsLockedOut())
            throw new BedrockAccountLockedException(userCredential.LockoutEnd!.Value, userCredential.IsAdminLocked);
        if (userCredential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        // Without this, ApiKey.TenantId was always null regardless of the deployment being
        // genuinely multi-tenant -- ApiKeyAuthenticationMiddleware only adds a tenant_id claim
        // when the key actually has one, so BedrockContext's EF global query filter became a
        // complete no-op (CurrentTenantId == null branch) for every request authenticated via
        // that key, collapsing tenant isolation across every tenant-filtered entity for the
        // whole duration of that request.
        var tenantId = _tenantContext.GetTenantId();
        var (entity, rawKey) = ApiKey.Create(userId, name, tenantId: tenantId);

        await _apiKeyRepo.AddAsync(entity, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.ApiKeyCreated, ipAddress, "api",
                userId, metadata: entity.Prefix, tenantId: tenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);

        LogApiKeyCreated(_logger, userId, entity.Prefix);

        return new CreateApiKeyResult(rawKey, entity.Id, entity.Prefix, entity.Name, entity.CreatedAt, entity.ExpiresAt);
    }

    public async Task<IReadOnlyList<ApiKeySummary>> ListAsync(Guid userId, CancellationToken ct = default)
    {
        var keys = await _apiKeyRepo.GetForUserAsync(userId, ct);
        return keys
            .Select(k => new ApiKeySummary(k.Id, k.Prefix, k.Name, k.CreatedAt, k.LastUsedAt, k.ExpiresAt, k.IsActive))
            .ToList();
    }

    public async Task RevokeAsync(Guid keyId, Guid userId, string ipAddress, CancellationToken ct = default)
    {
        var keys = await _apiKeyRepo.GetForUserAsync(userId, ct);
        var key = keys.FirstOrDefault(k => k.Id == keyId);

        if (key is null)
            throw new BedrockNotFoundException("API key not found.");

        await _apiKeyRepo.RevokeAsync(keyId, userId, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.ApiKeyRevoked, ipAddress, "api",
                userId, metadata: key.Prefix, tenantId: key.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);

        LogApiKeyRevoked(_logger, userId, key.Prefix);
    }

    [LoggerMessage(4001, LogLevel.Information, "API key created for user {UserId} prefix={Prefix}")]
    private static partial void LogApiKeyCreated(ILogger logger, Guid userId, string prefix);

    [LoggerMessage(4002, LogLevel.Information, "API key revoked for user {UserId} prefix={Prefix}")]
    private static partial void LogApiKeyRevoked(ILogger logger, Guid userId, string prefix);
}
