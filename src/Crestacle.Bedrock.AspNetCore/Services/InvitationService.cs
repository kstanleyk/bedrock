using System.Security.Cryptography;
using System.Text;
using Crestacle.Bedrock.Core.Defaults;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Crestacle.Bedrock.AspNetCore.Services;

internal sealed partial class InvitationService : IInvitationService
{
    private readonly IInvitationRepository _invitationRepo;
    private readonly ICredentialService _credentialService;
    private readonly ICredentialRepository _credentialRepo;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly IAuditRepository _auditRepo;
    private readonly IBedrockUnitOfWork _unitOfWork;
    private readonly IEmailSender _emailSender;
    private readonly ITenantContext _tenantContext;
    private readonly BedrockOptions _options;
    private readonly ILogger<InvitationService> _logger;

    public InvitationService(
        IInvitationRepository invitationRepo,
        ICredentialService credentialService,
        ICredentialRepository credentialRepo,
        IRefreshTokenService refreshTokenService,
        IAuditRepository auditRepo,
        IBedrockUnitOfWork unitOfWork,
        IEmailSender emailSender,
        IOptions<BedrockOptions> options,
        ILogger<InvitationService> logger,
        ITenantContext? tenantContext = null)
    {
        _invitationRepo = invitationRepo;
        _credentialService = credentialService;
        _credentialRepo = credentialRepo;
        _refreshTokenService = refreshTokenService;
        _auditRepo = auditRepo;
        _unitOfWork = unitOfWork;
        _emailSender = emailSender;
        // ITenantContext is opt-in (only WithTenantContext<T>() registers it) -- same
        // NullTenantContext fallback BedrockContext/BedrockAdminService use.
        _tenantContext = tenantContext ?? new NullTenantContext();
        _options = options.Value;
        _logger = logger;
    }

    public async Task CreateInvitationAsync(
        Guid? invitedByUserId,
        string targetEmail,
        string? roleHint,
        string ipAddress,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetEmail);

        var rawToken = GenerateToken();
        var tokenHash = ComputeTokenHash(rawToken);
        var expiresAt = DateTime.UtcNow.Add(_options.TokenExpiry.Invitation);

        // Stamp from the ambient tenant context -- without this, every accepted invitation's
        // new UserCredential ends up TenantId == null (CredentialService.RegisterAsync has
        // nothing else to source a tenant from at accept time, since the acceptor isn't
        // authenticated yet), invisible to tenant-scoped admin isolation and defeating
        // multi-tenancy for this entire account-creation path.
        var invitation = Invitation.Create(
            tokenHash, targetEmail, invitedByUserId, roleHint, expiresAt, _tenantContext.GetTenantId());
        await _invitationRepo.AddAsync(invitation, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.InvitationCreated, ipAddress, "admin",
                invitedByUserId, metadata: targetEmail, tenantId: invitation.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);

        var url = BuildInvitationUrl(rawToken);
        await _emailSender.SendAsync(targetEmail, "You've been invited", $"Accept your invitation: {url}", ct);

        LogInvitationCreated(_logger, targetEmail, invitedByUserId);
    }

    public async Task<InvitationAcceptanceResult> AcceptInvitationAsync(
        string rawToken,
        string password,
        string ipAddress,
        string userAgent,
        CancellationToken ct = default)
    {
        var tokenHash = ComputeTokenHash(rawToken);
        var invitation = await _invitationRepo.GetByHashAsync(tokenHash, ct);
        if (invitation is null || !invitation.IsValid)
            throw new BedrockValidationException("Invitation is invalid or has expired.");

        var newUserId = Guid.NewGuid();

        // RegisterAsync validates password, hashes it, creates the credential in
        // PendingVerification state, and saves. sendVerificationEmail: false -- invitation
        // acceptance force-confirms the email itself two lines below, so a verification
        // token/email here would be genuinely dangling, never consumed. tenantId is the
        // INVITATION's own stamped tenant, not whatever ITenantContext might resolve right now
        // -- the acceptor has no session/claims yet to resolve an ambient tenant from, so the
        // only correct source of truth is the tenant the inviting admin created this invitation
        // under in the first place.
        await _credentialService.RegisterAsync(
            newUserId, invitation.TargetEmail, password,
            tenantId: invitation.TenantId, sendVerificationEmail: false, ct: ct);

        // Auto-confirm: load the freshly persisted credential and mark it Active.
        var credential = await _credentialRepo.GetByEmailAsync(invitation.TargetEmail, ct);
        credential!.ConfirmEmail();
        await _credentialRepo.UpdateAsync(credential, ct);

        invitation.Accept();
        await _invitationRepo.UpdateAsync(invitation, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.InvitationAccepted, ipAddress, userAgent,
                newUserId, metadata: invitation.TargetEmail, tenantId: invitation.TenantId), ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same invitation token can both load the
            // invitation (separate per-request DbContexts) before either save commits, both pass
            // the IsValid check above, and both call Accept() -- letting a single invitation
            // create two independent accounts. RowVersion makes the loser's save fail here
            // instead of silently succeeding twice -- surfaced identically to an
            // already-used/expired invitation, since that is exactly what this is from the
            // caller's perspective.
            throw new BedrockValidationException("Invitation is invalid or has expired.");
        }

        LogInvitationAccepted(_logger, invitation.TargetEmail, newUserId);

        var tokens = await _refreshTokenService.IssueAsync(
            newUserId, invitation.TargetEmail, [], ipAddress, userAgent, userAgent, ct: ct);

        return new InvitationAcceptanceResult(tokens, newUserId, invitation.TargetEmail, invitation.RoleHint, invitation.TenantId);
    }

    private string BuildInvitationUrl(string rawToken)
    {
        var baseUrl = _options.Email.FrontendBaseUrl.TrimEnd('/');
        return $"{baseUrl}{_options.Email.InvitationPath}?token={Uri.EscapeDataString(rawToken)}";
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string ComputeTokenHash(string rawToken)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    [LoggerMessage(3001, LogLevel.Information, "Invitation created for {TargetEmail} by admin {AdminId}")]
    private static partial void LogInvitationCreated(ILogger logger, string targetEmail, Guid? adminId);

    [LoggerMessage(3002, LogLevel.Information, "Invitation accepted for {TargetEmail} → new user {UserId}")]
    private static partial void LogInvitationAccepted(ILogger logger, string targetEmail, Guid userId);
}
