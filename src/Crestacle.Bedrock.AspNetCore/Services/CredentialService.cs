using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Crestacle.Bedrock.Core.Defaults;
using Crestacle.Bedrock.Core.DomainEvents;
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

internal sealed partial class CredentialService : ICredentialService
{
    private readonly ICredentialRepository _credentialRepo;
    private readonly IEmailVerificationTokenRepository _emailTokenRepo;
    private readonly IEmailChangeTokenRepository _emailChangeTokenRepo;
    private readonly IPasswordResetTokenRepository _resetTokenRepo;
    private readonly IMagicLinkTokenRepository _magicLinkTokenRepo;
    private readonly IPasswordHistoryRepository _historyRepo;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly IMfaChallengeRepository _mfaChallengeRepo;
    private readonly IOtpCodeRepository _otpCodeRepo;
    private readonly IRecoveryCodeRepository _recoveryCodeRepo;
    private readonly IAuditRepository _auditRepo;
    private readonly IBedrockUnitOfWork _unitOfWork;
    private readonly IPasswordHasher _hasher;
    private readonly IPasswordValidator _validator;
    private readonly ITokenService _tokenService;
    private readonly IMfaService _mfaService;
    private readonly IOtpService _otpService;
    private readonly IMfaPolicyService _mfaPolicy;
    private readonly IAnomalyDetector _anomalyDetector;
    private readonly IEmailSender _emailSender;
    private readonly ISmsSender _smsSender;
    private readonly IBedrockEventPublisher _eventPublisher;
    private readonly IBedrockCache _cache;
    private readonly OtpSendLimiter _otpSendLimiter;
    private readonly ITenantContext _tenantContext;
    private readonly BedrockOptions _options;
    private readonly ILogger<CredentialService> _logger;
    private readonly IBedrockTokenIssuer _tokenIssuer;
    private readonly IBedrockClaimsEnricher _enricher;

    public CredentialService(
        ICredentialRepository credentialRepo,
        IEmailVerificationTokenRepository emailTokenRepo,
        IEmailChangeTokenRepository emailChangeTokenRepo,
        IPasswordResetTokenRepository resetTokenRepo,
        IMagicLinkTokenRepository magicLinkTokenRepo,
        IPasswordHistoryRepository historyRepo,
        IRefreshTokenService refreshTokenService,
        IMfaChallengeRepository mfaChallengeRepo,
        IOtpCodeRepository otpCodeRepo,
        IRecoveryCodeRepository recoveryCodeRepo,
        IAuditRepository auditRepo,
        IBedrockUnitOfWork unitOfWork,
        IPasswordHasher hasher,
        IPasswordValidator validator,
        ITokenService tokenService,
        IMfaService mfaService,
        IOtpService otpService,
        IMfaPolicyService mfaPolicy,
        IAnomalyDetector anomalyDetector,
        IEmailSender emailSender,
        ISmsSender smsSender,
        IBedrockEventPublisher eventPublisher,
        IBedrockCache cache,
        OtpSendLimiter otpSendLimiter,
        IOptions<BedrockOptions> options,
        ILogger<CredentialService> logger,
        IBedrockTokenIssuer tokenIssuer,
        IBedrockClaimsEnricher claimsEnricher,
        ITenantContext? tenantContext = null)
    {
        _credentialRepo = credentialRepo;
        _emailTokenRepo = emailTokenRepo;
        _emailChangeTokenRepo = emailChangeTokenRepo;
        _resetTokenRepo = resetTokenRepo;
        _magicLinkTokenRepo = magicLinkTokenRepo;
        _historyRepo = historyRepo;
        _refreshTokenService = refreshTokenService;
        _mfaChallengeRepo = mfaChallengeRepo;
        _otpCodeRepo = otpCodeRepo;
        _recoveryCodeRepo = recoveryCodeRepo;
        _auditRepo = auditRepo;
        _unitOfWork = unitOfWork;
        _hasher = hasher;
        _validator = validator;
        _tokenService = tokenService;
        _mfaService = mfaService;
        _otpService = otpService;
        _mfaPolicy = mfaPolicy;
        _anomalyDetector = anomalyDetector;
        _emailSender = emailSender;
        _smsSender = smsSender;
        _eventPublisher = eventPublisher;
        _cache = cache;
        _otpSendLimiter = otpSendLimiter;
        // ITenantContext is opt-in (only WithTenantContext<T>() registers it) -- same
        // NullTenantContext fallback BedrockContext/BedrockAdminService/InvitationService use.
        _tenantContext = tenantContext ?? new NullTenantContext();
        _options = options.Value;
        _logger = logger;
        _tokenIssuer = tokenIssuer;
        _enricher = claimsEnricher;
    }

    // -------------------------------------------------------------------------
    // Registration & email
    // -------------------------------------------------------------------------

    public async Task RegisterAsync(
        Guid userId, string email, string password, string? tenantId = null, string? phoneNumber = null,
        bool sendVerificationEmail = true, CancellationToken ct = default)
    {
        // Default to the ambient tenant context when the caller doesn't explicitly supply one
        // (an explicit tenantId -- e.g. InvitationService.AcceptInvitationAsync propagating the
        // invitation's own stamped tenant -- always wins). Without this, BedrockAuthController's
        // self-service /auth/register never threaded any tenant through at all, so every
        // self-registered user ended up TenantId == null regardless of the deployment being
        // genuinely multi-tenant -- invisible to tenant-scoped admin isolation and defeating the
        // one mechanism docs/multi-tenancy.md documents as "automatic."
        tenantId ??= _tenantContext.GetTenantId();

        var (passwordValid, errors) = await _validator.IsValidAsync(password, ct);
        if (!passwordValid)
            throw new BedrockValidationException(errors);

        if (await _credentialRepo.ExistsByEmailAsync(email, ct))
            throw new BedrockValidationException("Email address is already registered.");

        var hash = _hasher.Hash(password);
        var credential = UserCredential.Create(userId, email, hash, tenantId, phoneNumber);
        await _credentialRepo.AddAsync(credential, ct);

        await _historyRepo.AddAsync(PasswordHistory.Create(userId, hash, tenantId), ct);

        // Invitation acceptance (InvitationService.AcceptInvitationAsync) registers with
        // sendVerificationEmail: false and force-confirms the email itself moments later in
        // the same operation -- a verification token/email here would be genuinely pointless
        // (dangling, never consumed) rather than just redundant.
        string? rawToken = null;
        if (sendVerificationEmail)
        {
            rawToken = GenerateToken();
            var tokenHash = ComputeTokenHash(rawToken);
            await _emailTokenRepo.AddAsync(
                EmailVerificationToken.Create(userId, tokenHash,
                    DateTime.UtcNow.Add(_options.TokenExpiry.EmailVerificationToken), tenantId), ct);
        }

        // Phone verification mirrors the email token above but reuses the generic OTP
        // infrastructure (OtpCode/IOtpService) the MFA login challenge already relies on,
        // rather than a second bespoke token entity -- a short numeric code is what an SMS
        // actually wants, not a long opaque token meant for a clickable link.
        string? rawPhoneCode = null;
        if (phoneNumber is not null)
        {
            rawPhoneCode = _otpService.GenerateCode();
            var codeHash = _otpService.HashCode(rawPhoneCode);
            await _otpCodeRepo.AddAsync(
                OtpCode.Create(userId, OtpPurpose.PhoneVerification, codeHash,
                    DateTime.UtcNow.Add(_options.TokenExpiry.OtpCode), tenantId), ct);
        }

        // ExistsByEmailAsync above is a read-then-write check and cannot, on its own, stop two
        // concurrent registrations for differently-cased variants of the same address from both
        // passing it before either commits -- uq_user_credentials_normalized_email_*'s partial
        // unique indexes are the real backstop, enforced by the database regardless of timing.
        // BedrockUnitOfWork.SaveChangesAsync translates the resulting DbUpdateException into the
        // identical BedrockValidationException ExistsByEmailAsync's own up-front check throws,
        // rather than this surfacing as an unhandled 500 for what is, to the loser of the race,
        // indistinguishable from "someone registered this email first."
        await _unitOfWork.SaveChangesAsync(ct);

        BedrockTelemetry.Registrations.Add(1);

        if (rawToken is not null)
        {
            await _emailSender.SendEmailVerificationAsync(email, BuildVerificationUrl(rawToken), ct);
            await _eventPublisher.PublishAsync(new EmailVerificationRequestedEvent(userId, email, DateTime.UtcNow), ct);
        }

        if (rawPhoneCode is not null)
        {
            await _smsSender.SendOtpAsync(phoneNumber!, rawPhoneCode, ct);
            await _eventPublisher.PublishAsync(new PhoneVerificationRequestedEvent(userId, phoneNumber!, DateTime.UtcNow), ct);
        }
    }

    public async Task ConfirmEmailAsync(string rawToken, CancellationToken ct = default)
    {
        var tokenHash = ComputeTokenHash(rawToken);
        var token = await _emailTokenRepo.GetByHashAsync(tokenHash, ct);

        if (token is null || !token.IsValid)
            throw new BedrockValidationException("The verification link is invalid or has expired.");

        var credential = await _credentialRepo.GetByUserIdAsync(token.UserId, ct)
            ?? throw new BedrockValidationException("The verification link is invalid or has expired.");

        token.MarkUsed();
        credential.ConfirmEmail();

        await _emailTokenRepo.UpdateAsync(token, ct);
        await _credentialRepo.UpdateAsync(credential, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.EmailVerified, "unknown", "unknown",
                credential.UserId, tenantId: credential.TenantId), ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same verification token can both load the
            // token (separate per-request DbContexts) before either save commits, both pass
            // the IsValid check above, and both call MarkUsed(). RowVersion makes the loser's
            // save fail here instead of silently consuming the token twice -- surfaced
            // identically to an already-used/expired token, since that is exactly what this is
            // from the caller's perspective.
            throw new BedrockValidationException("The verification link is invalid or has expired.");
        }

        LogEmailVerified(_logger, credential.UserId, credential.TenantId);
        await _eventPublisher.PublishAsync(new EmailVerifiedEvent(credential.UserId, DateTime.UtcNow), ct);
    }

    public async Task<Guid> VerifyPhoneAsync(string email, string code, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByEmailAsync(email, ct)
            ?? throw new BedrockValidationException("The verification code is invalid or has expired.");

        if (credential.PhoneNumber is null)
            throw new BedrockValidationException("No phone number is on file for this account.");

        var otp = await _otpCodeRepo.GetActiveByUserAndPurposeAsync(credential.UserId, OtpPurpose.PhoneVerification, ct);
        if (otp is null || !otp.IsActive || !_otpService.VerifyCode(code, otp.CodeHash))
            throw new BedrockValidationException("The verification code is invalid or has expired.");

        otp.MarkUsed();
        credential.ConfirmPhone();

        await _otpCodeRepo.UpdateAsync(otp, ct);
        await _credentialRepo.UpdateAsync(credential, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.PhoneVerified, "unknown", "unknown",
                credential.UserId, tenantId: credential.TenantId), ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Same TOCTOU shape ConfirmEmailAsync's own RowVersion check guards against --
            // two parallel requests presenting the same code can both load it and both pass
            // IsActive before either save commits; the loser's save fails here instead of
            // silently consuming the code twice.
            throw new BedrockValidationException("The verification code is invalid or has expired.");
        }

        LogPhoneVerified(_logger, credential.UserId, credential.TenantId);
        await _eventPublisher.PublishAsync(new PhoneVerifiedEvent(credential.UserId, DateTime.UtcNow), ct);

        return credential.UserId;
    }

    public async Task ResendConfirmationAsync(string email, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByEmailAsync(email, ct);

        if (credential is null || credential.EmailConfirmed)
            return;

        await _emailTokenRepo.InvalidateAllForUserAsync(credential.UserId, ct);

        var rawToken = GenerateToken();
        var tokenHash = ComputeTokenHash(rawToken);
        await _emailTokenRepo.AddAsync(
            EmailVerificationToken.Create(credential.UserId, tokenHash,
                DateTime.UtcNow.Add(_options.TokenExpiry.EmailVerificationToken),
                credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        await _emailSender.SendEmailVerificationAsync(email, BuildVerificationUrl(rawToken), ct);
    }

    // -------------------------------------------------------------------------
    // Password management
    // -------------------------------------------------------------------------

    public async Task ChangePasswordAsync(Guid userId, string currentPassword, string newPassword, string byIp, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching ResetPasswordAsync's own IsSuspended gate (its structural twin) and every
        // other auth-adjacent path -- without this, a currently-valid session on an account that
        // just got administratively suspended or locked out could still change its own password.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        if (!_hasher.Verify(currentPassword, credential.PasswordHash))
            throw new BedrockValidationException("Current password is incorrect.");

        var (passwordValid, errors) = await _validator.IsValidAsync(newPassword, ct);
        if (!passwordValid)
            throw new BedrockValidationException(errors);

        if (_options.Password.HistoryDepth > 0)
        {
            var history = await _historyRepo.GetRecentByUserAsync(userId, _options.Password.HistoryDepth, ct);
            if (await _validator.IsPreviouslyUsedAsync(newPassword, history.Select(h => h.PasswordHash), ct))
                throw new BedrockValidationException("Password has been used recently and cannot be reused.");
        }

        var newHash = _hasher.Hash(newPassword);
        credential.SetPassword(newHash);
        await _credentialRepo.UpdateAsync(credential, ct);

        await _historyRepo.AddAsync(PasswordHistory.Create(userId, newHash, credential.TenantId), ct);
        await _unitOfWork.SaveChangesAsync(ct);
        await _refreshTokenService.RevokeAllAsync(userId, byIp, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.PasswordChanged, byIp, "unknown",
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogPasswordChanged(_logger, userId, credential.TenantId);

        if (_options.Password.HistoryDepth > 0)
            await _historyRepo.PruneAsync(userId, _options.Password.HistoryDepth, ct);

        await _eventPublisher.PublishAsync(new PasswordChangedEvent(userId, DateTime.UtcNow), ct);
    }

    public async Task VerifyCurrentPasswordAsync(Guid userId, string password, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        if (!_hasher.Verify(password, credential.PasswordHash))
            throw new BedrockValidationException("Current password is incorrect.");
    }

    public async Task RequestPasswordResetAsync(string email, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByEmailAsync(email, ct);

        if (credential is null)
            return; // Always OK — no enumeration

        try
        {
            await _otpSendLimiter.GuardAsync(credential.UserId, OtpPurpose.PasswordReset, ct);
        }
        catch (BedrockRateLimitException)
        {
            // Always OK — no enumeration. The rate limit is enforced by silently dropping the
            // reset email rather than surfacing a 429, which would otherwise let an attacker
            // distinguish "email exists and is rate-limited" from "email doesn't exist" purely
            // from the HTTP response, defeating the existence-hiding discipline this endpoint
            // otherwise relies on (see RefreshTokenService.RevokeAsync's own comment on this).
            return;
        }

        await _resetTokenRepo.InvalidateAllForUserAsync(credential.UserId, ct);

        var rawToken = GenerateToken();
        var tokenHash = ComputeTokenHash(rawToken);
        await _resetTokenRepo.AddAsync(
            PasswordResetToken.Create(credential.UserId, tokenHash,
                DateTime.UtcNow.Add(_options.TokenExpiry.PasswordResetToken),
                credential.TenantId), ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.PasswordResetRequested, "unknown", "unknown",
                credential.UserId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        await _emailSender.SendPasswordResetAsync(email, BuildPasswordResetUrl(rawToken), ct);
        await _eventPublisher.PublishAsync(new PasswordResetRequestedEvent(credential.UserId, DateTime.UtcNow), ct);
    }

    public async Task ResetPasswordAsync(string rawToken, string newPassword, string byIp, CancellationToken ct = default)
    {
        var tokenHash = ComputeTokenHash(rawToken);
        var token = await _resetTokenRepo.GetByHashAsync(tokenHash, ct);

        if (token is null || !token.IsValid)
            throw new BedrockValidationException("The password reset link is invalid or has expired.");

        var credential = await _credentialRepo.GetByUserIdAsync(token.UserId, ct)
            ?? throw new BedrockValidationException("The password reset link is invalid or has expired.");

        // Matching every other auth path's IsSuspended gate (LoginFirstFactorAsync,
        // VerifyMagicLinkAsync, PasskeyService, RefreshTokenService, ExternalLoginService) --
        // without this, a password reset silently succeeded (new hash written, all sessions
        // revoked) for an administratively-suspended account.
        if (credential.IsSuspended)
            throw new BedrockValidationException("The password reset link is invalid or has expired.");

        var (passwordValid, errors) = await _validator.IsValidAsync(newPassword, ct);
        if (!passwordValid)
            throw new BedrockValidationException(errors);

        if (_options.Password.HistoryDepth > 0)
        {
            var history = await _historyRepo.GetRecentByUserAsync(token.UserId, _options.Password.HistoryDepth, ct);
            if (await _validator.IsPreviouslyUsedAsync(newPassword, history.Select(h => h.PasswordHash), ct))
                throw new BedrockValidationException("Password has been used recently and cannot be reused.");
        }

        token.MarkUsed();
        var newHash = _hasher.Hash(newPassword);
        credential.SetPassword(newHash);

        await _resetTokenRepo.UpdateAsync(token, ct);
        await _credentialRepo.UpdateAsync(credential, ct);
        await _historyRepo.AddAsync(PasswordHistory.Create(token.UserId, newHash, credential.TenantId), ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same reset token can both load the token
            // (separate per-request DbContexts) before either save commits, both pass the
            // IsValid check above, and both call MarkUsed() -- minting two independent password
            // resets from one reset token. RowVersion makes the loser's save fail here instead
            // of silently consuming the token twice -- surfaced identically to an
            // already-used/expired token, since that is exactly what this is from the caller's
            // perspective.
            throw new BedrockValidationException("The password reset link is invalid or has expired.");
        }

        await _refreshTokenService.RevokeAllAsync(token.UserId, byIp, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.PasswordReset, byIp, "unknown",
                token.UserId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogPasswordResetCompleted(_logger, token.UserId, credential.TenantId);

        if (_options.Password.HistoryDepth > 0)
            await _historyRepo.PruneAsync(token.UserId, _options.Password.HistoryDepth, ct);

        await _eventPublisher.PublishAsync(new PasswordResetCompletedEvent(token.UserId, DateTime.UtcNow), ct);
    }

    // -------------------------------------------------------------------------
    // Login — first factor
    // -------------------------------------------------------------------------

    public async Task<FirstFactorResult> LoginFirstFactorAsync(
        string email, string password, string ip, string userAgent, string fingerprintHash,
        CancellationToken ct = default)
    {
        using var activity = BedrockTelemetry.ActivitySource.StartActivity("bedrock.login");
        BedrockTelemetry.LoginAttempts.Add(1);

        if (_options.IpRateLimit.Enabled)
        {
            var raw = await _cache.GetAsync(
                $"Bedrock:ip-fail:{_anomalyDetector.ExtractIpBlock(ip)}", ct);
            if (raw is not null && int.Parse(raw) >= _options.IpRateLimit.MaxFailedAttemptsPerIp)
            {
                LogIpRateLimitExceeded(_logger, ip);
                throw new BedrockIpRateLimitException(_options.IpRateLimit.IpLockoutDuration);
            }
        }

        var credential = await _credentialRepo.GetByEmailAsync(email, ct);

        if (credential is null)
        {
            _ = _hasher.Hash(password); // constant-time: prevent email enumeration
            await IncrementIpFailCountAsync(ip, ct);
            // Stamped from the ambient tenant context -- there's no credential here to read a
            // tenant from, but leaving this null (this codebase's query filters treat a null
            // TenantId as visible to EVERY tenant, not hidden from any) leaked "someone tried an
            // unknown email from IP X at time Y" into every OTHER tenant's own audit log view in
            // a genuinely multi-tenant deployment, unlike every other branch of this same method
            // (e.g. the IsLockedOut branch just below), which already stamps from the real
            // credential's own tenant.
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.LoginFailed, ip, userAgent,
                    tenantId: _tenantContext.GetTenantId()), ct);
            await _unitOfWork.SaveChangesAsync(ct);
            LogLoginFailedUnknownUser(_logger, ip);
            BedrockTelemetry.LoginFailures.Add(1);
            activity?.SetTag("bedrock.result", "failed");
            return FirstFactorResult.Failed();
        }

        activity?.SetTag("bedrock.user_id", credential.UserId.ToString());
        activity?.SetTag("bedrock.tenant_id", credential.TenantId);

        if (credential.IsLockedOut())
        {
            // Constant-time: run the same Argon2id verify the wrong-password/unknown-user
            // branches pay for, so a locked-out account's response isn't measurably faster
            // and distinguishable from "wrong password" / "no such user" via timing.
            _ = _hasher.Verify(password, credential.PasswordHash);
            await IncrementIpFailCountAsync(ip, ct);
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.LoginFailed, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);
            await _unitOfWork.SaveChangesAsync(ct);
            LogLoginFailed(_logger, credential.UserId, credential.TenantId);
            BedrockTelemetry.LoginFailures.Add(1);
            activity?.SetTag("bedrock.result", "locked");
            return FirstFactorResult.Locked(credential.UserId, credential.LockoutEnd!.Value);
        }

        if (credential.IsSuspended)
        {
            // Already safe in practice today -- Anonymize() empties PasswordHash, so the real
            // Verify() below would fail regardless -- but checked explicitly anyway rather than
            // relying on that coincidence, matching every other auth path's new IsSuspended
            // check. Same constant-time rationale as the IsLockedOut branch above.
            _ = _hasher.Verify(password, credential.PasswordHash);
            await IncrementIpFailCountAsync(ip, ct);
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.LoginFailed, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);
            await _unitOfWork.SaveChangesAsync(ct);
            BedrockTelemetry.LoginFailures.Add(1);
            activity?.SetTag("bedrock.result", "locked");
            return FirstFactorResult.Locked(credential.UserId, DateTime.UtcNow.AddYears(100));
        }

        if (!_hasher.Verify(password, credential.PasswordHash))
        {
            await IncrementIpFailCountAsync(ip, ct);
            credential.RecordFailedLogin(_options.Lockout);
            await _credentialRepo.UpdateAsync(credential, ct);

            var auditType = credential.IsLockedOut() ? AuditEventType.AccountLocked : AuditEventType.LoginFailed;
            await _auditRepo.AddAsync(
                AuditEntry.Create(auditType, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);
            await _unitOfWork.SaveChangesAsync(ct);

            LogLoginFailed(_logger, credential.UserId, credential.TenantId);
            if (credential.IsLockedOut())
            {
                LogAccountLocked(_logger, credential.UserId, credential.TenantId);
                BedrockTelemetry.AccountLockouts.Add(1);
                await _emailSender.SendAccountLockedAsync(email, credential.LockoutEnd!.Value, ct);
                await _eventPublisher.PublishAsync(
                    new AccountLockedEvent(credential.UserId, credential.LockoutEnd!.Value, ip, DateTime.UtcNow), ct);
                BedrockTelemetry.LoginFailures.Add(1);
                activity?.SetTag("bedrock.result", "locked");
                return FirstFactorResult.Locked(credential.UserId, credential.LockoutEnd!.Value);
            }

            BedrockTelemetry.LoginFailures.Add(1);
            activity?.SetTag("bedrock.result", "failed");
            return FirstFactorResult.Failed();
        }

        // Password correct, but an admin-forced password expiry blocks login outright until the
        // user resets it via the forgot-password flow -- otherwise ExpirePasswordAsync sets a
        // field nothing ever enforces.
        if (credential.IsPasswordExpired())
        {
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.LoginBlockedPasswordExpired, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);
            await _unitOfWork.SaveChangesAsync(ct);
            activity?.SetTag("bedrock.result", "password_expired");
            return FirstFactorResult.PasswordExpired(credential.UserId);
        }

        // Password correct — stage all mutations; single save per code path below

        if (_hasher.NeedsRehash(credential.PasswordHash))
        {
            var rehashed = _hasher.Hash(password);
            credential.SetPassword(rehashed);
            await _historyRepo.AddAsync(PasswordHistory.Create(credential.UserId, rehashed, credential.TenantId), ct);
        }

        var wasLocked = credential.LockoutEnd.HasValue;
        credential.RecordSuccessfulLogin();
        await _credentialRepo.UpdateAsync(credential, ct);

        LogLoginSucceeded(_logger, credential.UserId, credential.TenantId);
        BedrockTelemetry.LoginSuccesses.Add(1);
        if (wasLocked)
            LogAccountUnlocked(_logger, credential.UserId, credential.TenantId);

        if (wasLocked)
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.AccountUnlocked, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.LoginSucceeded, ip, userAgent,
                credential.UserId, tenantId: credential.TenantId), ct);

        // Anomaly detection
        var ipBlock = _anomalyDetector.ExtractIpBlock(ip);
        var isAnomalous = _options.AnomalyDetection.Enabled
            && await _anomalyDetector.IsAnomalousAsync(credential.UserId, fingerprintHash, ipBlock, ct);

        if (isAnomalous)
        {
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.AnomalyDetected, ip, userAgent,
                    credential.UserId, tenantId: credential.TenantId), ct);
        }

        // MFA challenge: enrolled MFA OR anomaly-triggered (forces email OTP even without MFA)
        if ((credential.MfaEnabled && credential.MfaMethod.HasValue) || isAnomalous)
        {
            var method = (isAnomalous && !credential.MfaEnabled) || !credential.MfaMethod.HasValue
                ? MfaMethod.EmailOtp
                : credential.MfaMethod.Value;

            string? codeHash = null;

            if (method is MfaMethod.EmailOtp or MfaMethod.SmsOtp)
            {
                await _otpSendLimiter.GuardAsync(credential.UserId, OtpPurpose.Login, ct);
                await _otpCodeRepo.InvalidateAllForUserAsync(credential.UserId, OtpPurpose.Login, ct);
                var rawCode = _otpService.GenerateCode();
                codeHash = _otpService.HashCode(rawCode);
                await _otpCodeRepo.AddAsync(
                    OtpCode.Create(credential.UserId, OtpPurpose.Login, codeHash,
                        DateTime.UtcNow.Add(_options.TokenExpiry.OtpCode), credential.TenantId), ct);

                if (method == MfaMethod.EmailOtp)
                    await _emailSender.SendMfaOtpAsync(credential.Email, rawCode, ct);
                else
                    // credential.PhoneNumber is guaranteed non-null here -- SetupOtpAsync is the
                    // only place MfaMethod is ever set to SmsOtp, and it refuses to do so without
                    // a phone number on file.
                    await _smsSender.SendOtpAsync(credential.PhoneNumber!, rawCode, ct);
            }

            var challengeExpiry = DateTime.UtcNow.Add(_options.TokenExpiry.MfaChallenge);
            var challenge = MfaChallenge.Create(
                credential.UserId, method, codeHash, ip, userAgent, challengeExpiry, credential.TenantId);
            await _mfaChallengeRepo.AddAsync(challenge, ct);

            // Single save: credential update + login audit + anomaly audit (if any) + OTP code + challenge
            await _unitOfWork.SaveChangesAsync(ct);

            if (wasLocked)
                await _eventPublisher.PublishAsync(new AccountUnlockedEvent(credential.UserId, DateTime.UtcNow), ct);
            await _eventPublisher.PublishAsync(
                new LoginSucceededEvent(credential.UserId, ip, credential.MfaEnabled, DateTime.UtcNow), ct);

            if (isAnomalous)
                await _eventPublisher.PublishAsync(
                    new AnomalyDetectedEvent(credential.UserId, ip, fingerprintHash, DateTime.UtcNow), ct);

            var challengeToken = _tokenService.GenerateChallengeToken(challenge.Id, credential.UserId);
            BedrockTelemetry.MfaChallengesIssued.Add(1);
            activity?.SetTag("bedrock.mfa_required", true);
            activity?.SetTag("bedrock.result", "mfa_required");
            return FirstFactorResult.MfaRequired(credential.UserId,
                new MfaChallengeResult(challengeToken, method, challengeExpiry));
        }

        // Mandatory MFA policy check (delegated to MfaPolicyService)
        if (_mfaPolicy.IsMfaRequired(credential))
        {
            if (_mfaPolicy.GracePeriodExpired(credential))
            {
                await _unitOfWork.SaveChangesAsync(ct);
                if (wasLocked)
                    await _eventPublisher.PublishAsync(new AccountUnlockedEvent(credential.UserId, DateTime.UtcNow), ct);
                await _eventPublisher.PublishAsync(
                    new LoginSucceededEvent(credential.UserId, ip, false, DateTime.UtcNow), ct);
                var enrollmentToken = _tokenService.GenerateEnrollmentToken(credential.UserId);
                activity?.SetTag("bedrock.mfa_required", false);
                activity?.SetTag("bedrock.result", "success");
                return FirstFactorResult.EnrollmentRequired(credential.UserId, enrollmentToken);
            }

            if (!credential.MfaGracePeriodEndsAt.HasValue)
            {
                // First encounter: set grace period, record device, single save
                var gracePeriodEnd = _mfaPolicy.SetGracePeriod(credential);
                await _credentialRepo.UpdateAsync(credential, ct);
                await _anomalyDetector.RecordDeviceAsync(credential.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);
                await _unitOfWork.SaveChangesAsync(ct);
                if (wasLocked)
                    await _eventPublisher.PublishAsync(new AccountUnlockedEvent(credential.UserId, DateTime.UtcNow), ct);
                await _eventPublisher.PublishAsync(
                    new LoginSucceededEvent(credential.UserId, ip, false, DateTime.UtcNow), ct);
                activity?.SetTag("bedrock.mfa_required", false);
                activity?.SetTag("bedrock.result", "success");
                return FirstFactorResult.SuccessInGracePeriod(credential.UserId, gracePeriodEnd);
            }

            // Already in grace period: record device, single save
            await _anomalyDetector.RecordDeviceAsync(credential.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);
            await _unitOfWork.SaveChangesAsync(ct);
            if (wasLocked)
                await _eventPublisher.PublishAsync(new AccountUnlockedEvent(credential.UserId, DateTime.UtcNow), ct);
            await _eventPublisher.PublishAsync(
                new LoginSucceededEvent(credential.UserId, ip, false, DateTime.UtcNow), ct);
            activity?.SetTag("bedrock.mfa_required", false);
            activity?.SetTag("bedrock.result", "success");
            return FirstFactorResult.SuccessInGracePeriod(
                credential.UserId, credential.MfaGracePeriodEndsAt!.Value);
        }

        // Full success — record device, single save
        await _anomalyDetector.RecordDeviceAsync(credential.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);
        await _unitOfWork.SaveChangesAsync(ct);

        if (wasLocked)
            await _eventPublisher.PublishAsync(new AccountUnlockedEvent(credential.UserId, DateTime.UtcNow), ct);
        await _eventPublisher.PublishAsync(
            new LoginSucceededEvent(credential.UserId, ip, credential.MfaEnabled, DateTime.UtcNow), ct);

        activity?.SetTag("bedrock.mfa_required", false);
        activity?.SetTag("bedrock.result", "success");
        return FirstFactorResult.Success(credential.UserId, credential.MfaEnabled);
    }

    // -------------------------------------------------------------------------
    // Login — MFA verification
    // -------------------------------------------------------------------------

    public async Task<Guid> VerifyMfaAsync(
        string challengeToken, string code, string ip, string userAgent, string fingerprintHash,
        CancellationToken ct = default)
    {
        var challengeId = _tokenService.ValidateChallengeToken(challengeToken)
            ?? throw new BedrockValidationException("Invalid or expired challenge token.");

        var challenge = await _mfaChallengeRepo.GetByIdAsync(challengeId, ct)
            ?? throw new BedrockValidationException("Invalid or expired challenge token.");

        if (!challenge.IsValid)
            throw new BedrockValidationException("The MFA challenge has expired or already been used.");

        var credential = await _credentialRepo.GetByUserIdAsync(challenge.UserId, ct)
            ?? throw new BedrockValidationException("User not found.");

        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);

        // AnonymizeAsync never invalidates an already-issued MFA challenge -- without this, a
        // challenge created just before an account was anonymized could still be consumed here
        // afterward, minting a brand-new session for an erased account.
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        var verified = false;

        switch (challenge.Method)
        {
            case MfaMethod.Totp when credential.TotpSecretEncrypted is not null:
                verified = await _mfaService.VerifyTotp(credential.TotpSecretEncrypted, code, challenge.UserId, ct);
                break;

            case MfaMethod.EmailOtp:
            case MfaMethod.SmsOtp:
                if (challenge.CodeHash is not null)
                    verified = _otpService.VerifyCode(code, challenge.CodeHash);
                break;
        }

        // Recovery code fallback
        if (!verified)
        {
            var inputHash = ComputeTokenHash(code);
            var recoveryCode = await _recoveryCodeRepo.GetByHashAsync(challenge.UserId, inputHash, ct);
            if (recoveryCode?.IsAvailable == true && _mfaService.VerifyRecoveryCode(code, recoveryCode.CodeHash))
            {
                verified = true;
                recoveryCode.MarkUsed();
                await _recoveryCodeRepo.UpdateAsync(recoveryCode, ct);
                await _auditRepo.AddAsync(
                    AuditEntry.Create(AuditEventType.RecoveryCodeUsed, ip, userAgent,
                        challenge.UserId, tenantId: credential.TenantId), ct);
            }
        }

        if (!verified)
        {
            credential.RecordFailedLogin(_options.Lockout);
            await _credentialRepo.UpdateAsync(credential, ct);
            await _auditRepo.AddAsync(
                AuditEntry.Create(AuditEventType.MfaChallengeFailed, ip, userAgent,
                    challenge.UserId, tenantId: credential.TenantId), ct);
            await _unitOfWork.SaveChangesAsync(ct);

            if (credential.IsLockedOut())
            {
                await _eventPublisher.PublishAsync(
                    new AccountLockedEvent(credential.UserId, credential.LockoutEnd!.Value, ip, DateTime.UtcNow), ct);
                throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
            }

            throw new BedrockValidationException("The verification code is incorrect.");
        }

        challenge.MarkUsed();
        await _mfaChallengeRepo.UpdateAsync(challenge, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MfaChallengeSucceeded, ip, userAgent,
                challenge.UserId, tenantId: credential.TenantId), ct);

        // Record device on successful MFA completion — staged alongside challenge + audit.
        // Uses the SAME client-supplied fingerprintHash LoginFirstFactorAsync's anomaly check
        // is keyed on (not AnomalyDetector.ComputeFingerprint(userAgent, ip), a different value
        // space) so a device recorded here is actually recognized by a later plain-password login.
        var ipBlock = _anomalyDetector.ExtractIpBlock(ip);
        await _anomalyDetector.RecordDeviceAsync(challenge.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same challenge token (or, via the recovery
            // fallback above, the same backup code) can both load the record (separate
            // per-request DbContexts) before either save commits, both pass the IsValid /
            // IsAvailable check, and both call MarkUsed() -- minting two independent sessions
            // from one MFA code. MfaChallenge.RowVersion and RecoveryCode.RowVersion make the
            // loser's save fail here instead of silently succeeding twice -- surfaced
            // identically to an already-used/expired challenge, since that is exactly what this
            // is from the caller's perspective.
            throw new BedrockValidationException("The MFA challenge has expired or already been used.");
        }

        await _eventPublisher.PublishAsync(
            new MfaChallengeSucceededEvent(challenge.UserId, ip, DateTime.UtcNow), ct);

        return challenge.UserId;
    }

    // -------------------------------------------------------------------------
    // MFA enrollment
    // -------------------------------------------------------------------------

    public async Task<TotpSetupResult> SetupTotpAsync(Guid userId, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate -- without this, a
        // currently-valid session on an account that just got administratively suspended or
        // locked out could still enroll a brand-new MFA method.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        var issuer = string.IsNullOrEmpty(_options.Mfa.Issuer) ? "Bedrock" : _options.Mfa.Issuer;
        var (plainSecret, qrUri) = _mfaService.GenerateTotpSetup(credential.Email, issuer);
        var encryptedSecret = _mfaService.EncryptSecret(plainSecret);

        credential.SetTotpSecret(encryptedSecret);
        await _credentialRepo.UpdateAsync(credential, ct);
        await _unitOfWork.SaveChangesAsync(ct);

        return new TotpSetupResult(qrUri);
    }

    public async Task<RecoveryCodesResult> ConfirmTotpAsync(
        Guid userId, string code, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        if (credential.TotpSecretEncrypted is null)
            throw new BedrockValidationException("TOTP setup has not been initiated.");

        if (!await _mfaService.VerifyTotp(credential.TotpSecretEncrypted, code, ct: ct))
            throw new BedrockValidationException("The TOTP code is incorrect.");

        credential.ConfirmTotp();
        credential.EnableMfa(MfaMethod.Totp);
        await _credentialRepo.UpdateAsync(credential, ct);

        var plainCodes = _mfaService.GenerateRecoveryCodes(_options.Mfa.BackupCodeCount);
        await _recoveryCodeRepo.InvalidateAllForUserAsync(userId, ct);
        var codeEntities = plainCodes.Select(c =>
            RecoveryCode.Create(userId, ComputeTokenHash(c), credential.TenantId)).ToList();
        await _recoveryCodeRepo.AddRangeAsync(codeEntities, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MfaEnabled, ipAddress, userAgent,
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        await _eventPublisher.PublishAsync(new MfaEnabledEvent(userId, MfaMethod.Totp, DateTime.UtcNow), ct);

        return new RecoveryCodesResult(plainCodes);
    }

    public async Task<RecoveryCodesResult> SetupOtpAsync(
        Guid userId, MfaMethod method, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        if (method is not (MfaMethod.EmailOtp or MfaMethod.SmsOtp))
            throw new BedrockValidationException("Method must be EmailOtp or SmsOtp.");

        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        // SmsOtp has nowhere to deliver to without a phone number on file -- enforced here,
        // at the one place MfaMethod is ever set to SmsOtp, so every call site that later sends
        // an SMS OTP (LoginFirstFactorAsync, VerifyMagicLinkAsync) can rely on
        // credential.PhoneNumber being non-null whenever MfaMethod == SmsOtp, rather than each
        // needing its own fallback for a state that should never exist.
        if (method == MfaMethod.SmsOtp && credential.PhoneNumber is null)
            throw new BedrockValidationException("SMS OTP requires a phone number on file for this account.");

        credential.EnableMfa(method);
        await _credentialRepo.UpdateAsync(credential, ct);

        var plainCodes = _mfaService.GenerateRecoveryCodes(_options.Mfa.BackupCodeCount);
        await _recoveryCodeRepo.InvalidateAllForUserAsync(userId, ct);
        var codeEntities = plainCodes.Select(c =>
            RecoveryCode.Create(userId, ComputeTokenHash(c), credential.TenantId)).ToList();
        await _recoveryCodeRepo.AddRangeAsync(codeEntities, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MfaEnabled, ipAddress, userAgent,
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        await _eventPublisher.PublishAsync(new MfaEnabledEvent(userId, method, DateTime.UtcNow), ct);

        return new RecoveryCodesResult(plainCodes);
    }

    public async Task<RecoveryCodesResult> RegenerateRecoveryCodesAsync(
        Guid userId, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        if (!credential.MfaEnabled)
            throw new BedrockValidationException("MFA is not enabled for this user.");

        var plainCodes = _mfaService.GenerateRecoveryCodes(_options.Mfa.BackupCodeCount);
        await _recoveryCodeRepo.InvalidateAllForUserAsync(userId, ct);
        var codeEntities = plainCodes.Select(c =>
            RecoveryCode.Create(userId, ComputeTokenHash(c), credential.TenantId)).ToList();
        await _recoveryCodeRepo.AddRangeAsync(codeEntities, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.RecoveryCodesRegenerated, ipAddress, userAgent,
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        return new RecoveryCodesResult(plainCodes);
    }

    public async Task DisableMfaAsync(
        Guid userId, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate -- without this, a
        // currently-valid session on an account that just got administratively suspended or
        // locked out could still strip its own MFA protection.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        credential.DisableMfa();
        await _credentialRepo.UpdateAsync(credential, ct);

        await _recoveryCodeRepo.InvalidateAllForUserAsync(userId, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MfaDisabled, ipAddress, userAgent,
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        await _eventPublisher.PublishAsync(new MfaDisabledEvent(userId, DateTime.UtcNow), ct);
    }

    public Task<int> GetRemainingRecoveryCodeCountAsync(Guid userId, CancellationToken ct = default)
        => _recoveryCodeRepo.CountAvailableAsync(userId, ct);

    // -------------------------------------------------------------------------
    // Email change
    // -------------------------------------------------------------------------

    public async Task RequestEmailChangeAsync(
        Guid userId, string newEmail, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Matching every other auth-adjacent path's lockout/suspension gate.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        if (await _credentialRepo.ExistsByEmailAsync(newEmail, ct))
            throw new BedrockValidationException("This email address is already in use.");

        await _emailChangeTokenRepo.InvalidateAllForUserAsync(userId, ct);

        var rawToken = GenerateToken();
        var tokenHash = ComputeTokenHash(rawToken);
        await _emailChangeTokenRepo.AddAsync(
            EmailChangeToken.Create(userId, tokenHash, newEmail,
                DateTime.UtcNow.Add(_options.TokenExpiry.EmailChangeToken),
                credential.TenantId), ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.EmailChangeRequested, ipAddress, userAgent,
                userId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);

        await _emailSender.SendEmailChangeVerificationAsync(newEmail, BuildEmailChangeUrl(rawToken), ct);
        await _emailSender.SendEmailChangeNotificationAsync(credential.Email, ct);
    }

    public async Task ConfirmEmailChangeAsync(string rawToken, CancellationToken ct = default)
    {
        var tokenHash = ComputeTokenHash(rawToken);
        var token = await _emailChangeTokenRepo.GetByHashAsync(tokenHash, ct);

        if (token is null || !token.IsValid)
            throw new BedrockValidationException("The email change link is invalid or has expired.");

        var credential = await _credentialRepo.GetByUserIdAsync(token.UserId, ct)
            ?? throw new BedrockValidationException("The email change link is invalid or has expired.");

        // This endpoint is [AllowAnonymous] (just a valid token, no session) -- without this, an
        // email-change token requested before an account was suspended could still be redeemed
        // afterward, with zero authentication, to change a suspended account's login email.
        if (credential.IsSuspended)
            throw new BedrockValidationException("The email change link is invalid or has expired.");

        // Guard: another user may have registered the target address while the token was pending
        if (await _credentialRepo.ExistsByEmailAsync(token.NewEmail, ct))
            throw new BedrockValidationException("This email address is already in use.");

        token.MarkUsed();
        credential.ChangeEmail(token.NewEmail);

        await _emailChangeTokenRepo.UpdateAsync(token, ct);
        await _credentialRepo.UpdateAsync(credential, ct);

        try
        {
            await _unitOfWork.SaveChangesAsync(ct);
        }
        catch (BedrockConcurrencyException)
        {
            // Two parallel requests presenting the same email-change token can both load the
            // token (separate per-request DbContexts) before either save commits, both pass
            // the IsValid check above, and both call MarkUsed(). RowVersion makes the loser's
            // save fail here instead of silently consuming the token twice -- surfaced
            // identically to an already-used/expired token, since that is exactly what this is
            // from the caller's perspective.
            throw new BedrockValidationException("The email change link is invalid or has expired.");
        }

        await _refreshTokenService.RevokeAllAsync(credential.UserId, "email-change", ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.EmailChanged, "unknown", "unknown",
                credential.UserId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogEmailChanged(_logger, credential.UserId, credential.TenantId);
    }

    // -------------------------------------------------------------------------
    // Magic link (passwordless login)
    // -------------------------------------------------------------------------

    public async Task RequestMagicLinkAsync(
        string email, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByEmailAsync(email, ct);

        // IsSuspended -- not just IsLockedOut -- matching every other auth-adjacent path in this
        // file (LoginFirstFactorAsync, VerifyMagicLinkAsync, PasskeyService, RefreshTokenService,
        // ExternalLoginService all gate on it explicitly). Without this, Suspend() (which, unlike
        // Anonymize(), leaves the email untouched) still got a magic-link email sent and a token
        // persisted for an administratively-suspended account -- VerifyMagicLinkAsync's own
        // IsSuspended check stops it from ever being redeemed, but there's no reason to email or
        // mutate state for a suspended account in the first place.
        if (credential is null || !credential.EmailConfirmed || credential.IsLockedOut() || credential.IsSuspended)
            return;

        await _magicLinkTokenRepo.InvalidateAllForUserAsync(credential.UserId, ct);

        var rawToken = GenerateToken();
        var tokenHash = ComputeTokenHash(rawToken);
        await _magicLinkTokenRepo.AddAsync(
            MagicLinkToken.Create(credential.UserId, tokenHash,
                DateTime.UtcNow.Add(_options.TokenExpiry.MagicLinkToken),
                ipAddress, credential.TenantId), ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MagicLinkRequested, ipAddress, userAgent,
                credential.UserId, tenantId: credential.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);

        await _emailSender.SendMagicLinkAsync(email, BuildMagicLinkUrl(rawToken), ct);
        LogMagicLinkRequested(_logger, credential.UserId, credential.TenantId);
    }

    public async Task<FirstFactorResult> VerifyMagicLinkAsync(
        string rawToken, string ipAddress, string userAgent, string fingerprintHash,
        CancellationToken ct = default)
    {
        var tokenHash = ComputeTokenHash(rawToken);
        var token = await _magicLinkTokenRepo.GetByHashAsync(tokenHash, ct);

        if (token is null || !token.IsValid)
            return FirstFactorResult.Failed();

        var credential = await _credentialRepo.GetByUserIdAsync(token.UserId, ct);

        if (credential is null)
            return FirstFactorResult.Failed();

        if (credential.IsLockedOut())
            return FirstFactorResult.Locked(credential.UserId, credential.LockoutEnd!.Value);

        // AnonymizeAsync never invalidates an already-issued magic-link token -- without this, a
        // link emailed just before an account was anonymized could still be consumed here
        // afterward, minting a brand-new session for an erased account. Reuses the same
        // 100-year-out sentinel convention as AdminLock so the controller's existing Locked
        // handling (capped Retry-After, generic message) applies unchanged.
        if (credential.IsSuspended)
            return FirstFactorResult.Locked(credential.UserId, DateTime.UtcNow.AddYears(100));

        token.MarkUsed();
        await _magicLinkTokenRepo.UpdateAsync(token, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.MagicLinkConsumed, ipAddress, userAgent,
                credential.UserId, tenantId: credential.TenantId), ct);

        // Two parallel requests presenting the same magic-link token can both load the token
        // (separate per-request DbContexts) before either save commits, both pass the IsValid
        // check above, and both call MarkUsed() -- minting two independent sessions from one
        // link. RowVersion makes the loser's save throw BedrockConcurrencyException instead of
        // silently consuming the token twice. Whichever of the branches below runs, its save is
        // the first to persist MarkUsed() along that path, so each one must be guarded the same
        // way; surfaced identically to an invalid/expired token, since that is exactly what this
        // is from the caller's perspective.
        async Task<bool> TrySaveMagicLinkAsync()
        {
            try
            {
                await _unitOfWork.SaveChangesAsync(ct);
                return true;
            }
            catch (BedrockConcurrencyException)
            {
                return false;
            }
        }

        // Enrolled MFA challenge
        if (credential.MfaEnabled && credential.MfaMethod.HasValue)
        {
            string? codeHash = null;
            var method = credential.MfaMethod!.Value;

            if (method is MfaMethod.EmailOtp or MfaMethod.SmsOtp)
            {
                await _otpSendLimiter.GuardAsync(credential.UserId, OtpPurpose.Login, ct);
                await _otpCodeRepo.InvalidateAllForUserAsync(credential.UserId, OtpPurpose.Login, ct);
                var rawCode = _otpService.GenerateCode();
                codeHash = _otpService.HashCode(rawCode);
                await _otpCodeRepo.AddAsync(
                    OtpCode.Create(credential.UserId, OtpPurpose.Login, codeHash,
                        DateTime.UtcNow.Add(_options.TokenExpiry.OtpCode), credential.TenantId), ct);

                if (method == MfaMethod.EmailOtp)
                    await _emailSender.SendMfaOtpAsync(credential.Email, rawCode, ct);
                else
                    // credential.PhoneNumber is guaranteed non-null here -- SetupOtpAsync is the
                    // only place MfaMethod is ever set to SmsOtp, and it refuses to do so without
                    // a phone number on file.
                    await _smsSender.SendOtpAsync(credential.PhoneNumber!, rawCode, ct);
            }

            var challengeExpiry = DateTime.UtcNow.Add(_options.TokenExpiry.MfaChallenge);
            var challenge = MfaChallenge.Create(
                credential.UserId, method, codeHash, ipAddress, userAgent, challengeExpiry, credential.TenantId);
            await _mfaChallengeRepo.AddAsync(challenge, ct);

            if (!await TrySaveMagicLinkAsync())
                return FirstFactorResult.Failed();
            LogMagicLinkConsumed(_logger, credential.UserId, credential.TenantId);

            var challengeToken = _tokenService.GenerateChallengeToken(challenge.Id, credential.UserId);
            return FirstFactorResult.MfaRequired(credential.UserId,
                new MfaChallengeResult(challengeToken, method, challengeExpiry));
        }

        // Mandatory MFA policy check
        if (_mfaPolicy.IsMfaRequired(credential))
        {
            if (_mfaPolicy.GracePeriodExpired(credential))
            {
                if (!await TrySaveMagicLinkAsync())
                    return FirstFactorResult.Failed();
                LogMagicLinkConsumed(_logger, credential.UserId, credential.TenantId);
                var enrollmentToken = _tokenService.GenerateEnrollmentToken(credential.UserId);
                return FirstFactorResult.EnrollmentRequired(credential.UserId, enrollmentToken);
            }

            // Uses the client-supplied fingerprintHash (same value space LoginFirstFactorAsync's
            // anomaly check is keyed on), not AnomalyDetector.ComputeFingerprint(userAgent, ip) --
            // see VerifyMfaAsync's matching comment for why that distinction matters.
            var ipBlock = _anomalyDetector.ExtractIpBlock(ipAddress);

            if (!credential.MfaGracePeriodEndsAt.HasValue)
            {
                var gracePeriodEnd = _mfaPolicy.SetGracePeriod(credential);
                await _credentialRepo.UpdateAsync(credential, ct);
                await _anomalyDetector.RecordDeviceAsync(credential.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);
                if (!await TrySaveMagicLinkAsync())
                    return FirstFactorResult.Failed();
                LogMagicLinkConsumed(_logger, credential.UserId, credential.TenantId);
                return FirstFactorResult.SuccessInGracePeriod(credential.UserId, gracePeriodEnd);
            }

            await _anomalyDetector.RecordDeviceAsync(credential.UserId, fingerprintHash, ipBlock, userAgent, credential.TenantId, ct);
            if (!await TrySaveMagicLinkAsync())
                return FirstFactorResult.Failed();
            LogMagicLinkConsumed(_logger, credential.UserId, credential.TenantId);
            return FirstFactorResult.SuccessInGracePeriod(credential.UserId, credential.MfaGracePeriodEndsAt!.Value);
        }

        if (!await TrySaveMagicLinkAsync())
            return FirstFactorResult.Failed();
        LogMagicLinkConsumed(_logger, credential.UserId, credential.TenantId);
        return FirstFactorResult.Success(credential.UserId, credential.MfaEnabled);
    }

    // -------------------------------------------------------------------------
    // Account erasure
    // -------------------------------------------------------------------------

    public async Task AnonymizeAsync(Guid userId, string ipAddress, string? adminId = null, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct)
            ?? throw new BedrockValidationException("User not found.");

        var tenantId = credential.TenantId;
        credential.Anonymize();
        await _credentialRepo.UpdateAsync(credential, ct);
        await _unitOfWork.SaveChangesAsync(ct);

        await _refreshTokenService.RevokeAllAsync(userId, ipAddress, ct);

        // metadata carries the acting admin's id for an admin-triggered erasure (null for
        // self-service) -- previously this was the one destructive admin action whose audit
        // entry couldn't answer "which admin did this," unlike every sibling BedrockAdminService
        // action, which all record metadata: adminId.ToString().
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.AccountAnonymized, ipAddress, "unknown",
                userId, metadata: adminId, tenantId: tenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogAccountAnonymized(_logger, userId, tenantId);
    }

    // -------------------------------------------------------------------------
    // Impersonation
    // -------------------------------------------------------------------------

    public async Task<AccessTokenDescriptor> ImpersonateAsync(
        Guid adminUserId, Guid targetUserId, string ipAddress, string userAgent, CancellationToken ct = default)
    {
        var credential = await _credentialRepo.GetByUserIdAsync(targetUserId, ct)
            ?? throw new BedrockValidationException("User not found.");

        // Mints a token for the TARGET's own identity -- tenant, roles, claims all resolved
        // against targetUserId, never adminUserId -- so the consuming application's own
        // permission checks see exactly what the target would see. is_impersonation is the one
        // extra marker the consuming app's own authorization layer needs to tell this token
        // apart from a real session and enforce read-only -- Bedrock itself has no concept of
        // read-only vs. write actions to enforce that distinction.
        var extraClaims = await _enricher.EnrichAsync(targetUserId, ct);
        var roles = await _enricher.GetRolesAsync(targetUserId, ct);
        var claimsWithImpersonation = new Dictionary<string, string>(extraClaims)
        {
            ["impersonated_by"] = adminUserId.ToString(),
            ["is_impersonation"] = "true",
        };

        var tokenDescriptor = await _tokenIssuer.IssueAccessTokenAsync(
            targetUserId, credential.Email, roles, credential.TenantId, claimsWithImpersonation, ct);

        // metadata carries the acting admin's id -- the same "which admin did this" convention
        // AnonymizeAsync's own audit entry already follows, load-bearing here since every
        // impersonation token's own claims are the TARGET's, never the admin's, so without this
        // the audit trail would have no record of who actually initiated the session at all.
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.ImpersonationStarted, ipAddress, userAgent,
                targetUserId, metadata: adminUserId.ToString(), tenantId: credential.TenantId), ct);
        await _unitOfWork.SaveChangesAsync(ct);

        LogImpersonationStarted(_logger, adminUserId, targetUserId, credential.TenantId);
        return tokenDescriptor;
    }

    // -------------------------------------------------------------------------
    // Logging
    // -------------------------------------------------------------------------

    [LoggerMessage(1001, LogLevel.Information, "Login succeeded: userId={UserId} tenant={TenantId}")]
    private static partial void LogLoginSucceeded(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1002, LogLevel.Warning, "Login failed (unknown user): ip={Ip}")]
    private static partial void LogLoginFailedUnknownUser(ILogger logger, string ip);

    [LoggerMessage(1003, LogLevel.Warning, "Login failed: userId={UserId} tenant={TenantId}")]
    private static partial void LogLoginFailed(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1004, LogLevel.Warning, "Account locked: userId={UserId} tenant={TenantId}")]
    private static partial void LogAccountLocked(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1005, LogLevel.Information, "Account unlocked: userId={UserId} tenant={TenantId}")]
    private static partial void LogAccountUnlocked(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1006, LogLevel.Information, "Password changed: userId={UserId} tenant={TenantId}")]
    private static partial void LogPasswordChanged(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1007, LogLevel.Information, "Email verified: userId={UserId} tenant={TenantId}")]
    private static partial void LogEmailVerified(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1014, LogLevel.Information, "Phone verified: userId={UserId} tenant={TenantId}")]
    private static partial void LogPhoneVerified(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1015, LogLevel.Information, "Impersonation started: admin={AdminUserId} target={TargetUserId} tenant={TenantId}")]
    private static partial void LogImpersonationStarted(ILogger logger, Guid adminUserId, Guid targetUserId, string? tenantId);

    [LoggerMessage(1008, LogLevel.Information, "Password reset completed: userId={UserId} tenant={TenantId}")]
    private static partial void LogPasswordResetCompleted(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1009, LogLevel.Information, "Account anonymized: userId={UserId} tenant={TenantId}")]
    private static partial void LogAccountAnonymized(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1010, LogLevel.Information, "Email changed: userId={UserId} tenant={TenantId}")]
    private static partial void LogEmailChanged(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1011, LogLevel.Information, "Magic link requested: userId={UserId} tenant={TenantId}")]
    private static partial void LogMagicLinkRequested(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1012, LogLevel.Information, "Magic link consumed: userId={UserId} tenant={TenantId}")]
    private static partial void LogMagicLinkConsumed(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(1013, LogLevel.Warning, "IP rate limit exceeded: ip={Ip}")]
    private static partial void LogIpRateLimitExceeded(ILogger logger, string ip);

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private async Task IncrementIpFailCountAsync(string ip, CancellationToken ct)
    {
        if (!_options.IpRateLimit.Enabled)
            return;
        var ipBlock = _anomalyDetector.ExtractIpBlock(ip);
        var key = $"Bedrock:ip-fail:{ipBlock}";

        // The read-then-write below is not atomic on its own -- a scripted, parallelized
        // credential-stuffing run firing many failed logins from the same IP block
        // concurrently (rather than one at a time) can have them all read the same stale count
        // before any writes back the incremented value, so the real failure total races far
        // past MaxFailedAttemptsPerIp before the separate check in LoginFirstFactorAsync (which
        // reads this same key) ever sees it exceeded -- exactly the attack this limiter exists
        // to blunt. TryAcquireLockAsync/ReleaseLockAsync (the same primitive
        // RefreshTokenService.IssueAsync already uses) makes the read-increment-write atomic.
        var lockKey = $"Bedrock:ip-fail-lock:{ipBlock}";
        var lockAcquired = false;
        for (var attempt = 0; attempt < 20 && !lockAcquired; attempt++)
        {
            lockAcquired = await _cache.TryAcquireLockAsync(lockKey, TimeSpan.FromSeconds(5), ct);
            if (!lockAcquired)
                await Task.Delay(25, ct);
        }

        // Best-effort: this call sits inside a larger "record failure" flow that must still
        // complete and respond even if a sibling concurrent failure holds the lock for its full
        // duration -- one uncounted attempt under heavy concurrent attack is an acceptable
        // trade-off against blocking (or failing) the login response entirely.
        if (!lockAcquired)
            return;

        try
        {
            var raw = await _cache.GetAsync(key, ct);
            var count = raw is null ? 0 : int.Parse(raw);
            await _cache.SetAsync(key, (count + 1).ToString(), _options.IpRateLimit.IpLockoutWindow, ct);
        }
        finally
        {
            await _cache.ReleaseLockAsync(lockKey, ct);
        }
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

    private string BuildVerificationUrl(string rawToken)
    {
        var baseUrl = _options.Email.FrontendBaseUrl.TrimEnd('/');
        return $"{baseUrl}{_options.Email.EmailVerificationPath}?token={Uri.EscapeDataString(rawToken)}";
    }

    private string BuildPasswordResetUrl(string rawToken)
    {
        var baseUrl = _options.Email.FrontendBaseUrl.TrimEnd('/');
        return $"{baseUrl}{_options.Email.PasswordResetPath}?token={Uri.EscapeDataString(rawToken)}";
    }

    private string BuildEmailChangeUrl(string rawToken)
    {
        var baseUrl = _options.Email.FrontendBaseUrl.TrimEnd('/');
        return $"{baseUrl}{_options.Email.EmailChangePath}?token={Uri.EscapeDataString(rawToken)}";
    }

    private string BuildMagicLinkUrl(string rawToken)
    {
        var baseUrl = _options.Email.FrontendBaseUrl.TrimEnd('/');
        return $"{baseUrl}{_options.Email.MagicLinkPath}?token={Uri.EscapeDataString(rawToken)}";
    }
}
