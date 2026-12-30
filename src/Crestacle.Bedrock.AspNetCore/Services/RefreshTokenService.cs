using System.Diagnostics;
using Crestacle.Bedrock.Core;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Entities;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Crestacle.Bedrock.AspNetCore.Services;

internal sealed partial class RefreshTokenService : IRefreshTokenService
{
    private const string RevokedCacheKeyPrefix = "Bedrock:revoked:";

    /// <summary>
    /// Prefix for the idle-timeout cache marker, keyed by session ID. Written only by
    /// <see cref="IssueAsync"/> (login) and the heartbeat endpoint; read-only everywhere else
    /// (see <see cref="RefreshAsync"/> and the JWT bearer <c>OnTokenValidated</c> event) so that
    /// ordinary refreshes and background API traffic never extend a session's idle window.
    /// </summary>
    internal const string IdleCacheKeyPrefix = "Bedrock:idle:";

    private readonly IRefreshTokenRepository _refreshTokenRepo;
    private readonly ISessionRepository _sessionRepo;
    private readonly ICredentialRepository _credentialRepo;
    private readonly IAuditRepository _auditRepo;
    private readonly IBedrockUnitOfWork _unitOfWork;
    private readonly ITokenService _tokenService;
    private readonly IBedrockTokenIssuer _tokenIssuer;
    private readonly IBedrockClaimsEnricher _enricher;
    private readonly IBedrockCache _cache;
    private readonly BedrockOptions _options;
    private readonly IBedrockRealmProvider _realmProvider;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ILogger<RefreshTokenService> _logger;

    public RefreshTokenService(
        IRefreshTokenRepository refreshTokenRepo,
        ISessionRepository sessionRepo,
        ICredentialRepository credentialRepo,
        IAuditRepository auditRepo,
        IBedrockUnitOfWork unitOfWork,
        ITokenService tokenService,
        IBedrockTokenIssuer tokenIssuer,
        IBedrockClaimsEnricher enricher,
        IBedrockCache cache,
        IOptions<BedrockOptions> options,
        IBedrockRealmProvider realmProvider,
        IHttpContextAccessor httpContextAccessor,
        ILogger<RefreshTokenService> logger)
    {
        _refreshTokenRepo = refreshTokenRepo;
        _sessionRepo = sessionRepo;
        _credentialRepo = credentialRepo;
        _auditRepo = auditRepo;
        _unitOfWork = unitOfWork;
        _tokenService = tokenService;
        _tokenIssuer = tokenIssuer;
        _enricher = enricher;
        _cache = cache;
        _options = options.Value;
        _realmProvider = realmProvider;
        _httpContextAccessor = httpContextAccessor;
        _logger = logger;
    }

    /// <summary>
    /// Realm-aware refresh-token TTL, same mechanism as <c>MfaPolicyService</c>'s own
    /// realm-scoped reads -- resolved from the CURRENT request's <c>Host</c> header so a
    /// shorter-TTL realm's server-side token record genuinely expires when its own
    /// documented TTL says it should, not the base <c>BedrockOptions</c> value.
    /// </summary>
    private TimeSpan ResolveRefreshTokenExpiry()
    {
        var host = _httpContextAccessor.HttpContext?.Request.Host.Host;
        return _realmProvider.Resolve(host)?.RefreshTokenExpiry ?? _options.Jwt.RefreshTokenExpiry;
    }

    public async Task<TokenPair> IssueAsync(
        Guid userId,
        string email,
        IEnumerable<string> roles,
        string ip,
        string userAgent,
        string fingerprintHash,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        // Default to the issuing user's own tenant when the caller doesn't explicitly supply
        // one -- none of BedrockAuthController's three call sites (login, magic-link,
        // passkey/external-login-adjacent flows) ever pass tenantId explicitly, so without this
        // every RefreshToken/Session ever created at login was permanently tenant-less
        // regardless of the deployment being genuinely multi-tenant, the exact same defect class
        // already fixed for UserCredential/Invitation/ApiKey/PasskeyCredential/KnownDevice, but
        // at the single most common authentication path of all. Sourced from the user's own
        // credential (not the ambient ITenantContext) since at login time there is no JWT yet
        // for an ambient resolver to read a tenant claim from.
        tenantId ??= (await _credentialRepo.GetByUserIdAsync(userId, ct))?.TenantId;

        var lockKey = $"Bedrock:session-create-lock:{userId}";
        var lockAcquired = false;
        try
        {
            // Serialize concurrent logins for the same user so that the count-check,
            // eviction, and session creation are one atomic application-level operation.
            for (var attempt = 0; attempt < 20; attempt++)
            {
                if (await _cache.TryAcquireLockAsync(lockKey, TimeSpan.FromSeconds(10), ct))
                {
                    lockAcquired = true;
                    break;
                }
                await Task.Delay(50, ct);
            }

            if (!lockAcquired)
                throw new BedrockValidationException("Login is temporarily busy; please retry.");

            // Evict oldest session when the per-user limit is reached
            var activeCount = await _sessionRepo.CountActiveForUserAsync(userId, ct);
            if (activeCount >= _options.Session.MaxConcurrentSessions)
            {
                var oldest = await _sessionRepo.GetOldestActiveForUserAsync(userId, ct);
                if (oldest is not null)
                {
                    var oldToken = await _refreshTokenRepo.GetByHashAsync(oldest.TokenHash, ct);
                    if (oldToken is not null && oldToken.IsActive)
                    {
                        oldToken.Revoke(ip);
                        await _refreshTokenRepo.UpdateAsync(oldToken, ct);
                    }
                    oldest.Revoke(ip);
                    await _sessionRepo.UpdateAsync(oldest, ct);
                    LogSessionEvicted(_logger, userId, tenantId);
                }
            }

            var extraClaims = await _enricher.EnrichAsync(userId, ct);
            var resolvedRoles = await _enricher.GetRolesAsync(userId, ct);
            var rawRefresh = _tokenService.GenerateRefreshToken();
            var refreshHash = _tokenService.HashToken(rawRefresh);

            // Pre-generate the session ID so it can be embedded in the access token as `sid`
            // (idle-timeout enforcement reads this claim) and still match the Session row
            // created below from the SAME id. Defensive copy: IBedrockClaimsEnricher's contract
            // only guarantees a non-null IDictionary, not that every implementation's returned
            // instance tolerates further mutation.
            var sessionId = Guid.NewGuid();
            var claimsWithSid = new Dictionary<string, string>(extraClaims) { ["sid"] = sessionId.ToString() };
            var tokenDescriptor = await _tokenIssuer.IssueAccessTokenAsync(
                userId, email, resolvedRoles, tenantId, claimsWithSid, ct);

            var refreshToken = RefreshToken.Create(
                userId, refreshHash,
                DateTime.UtcNow.Add(ResolveRefreshTokenExpiry()), ip, tenantId);
            await _refreshTokenRepo.AddAsync(refreshToken, ct);

            var session = Session.Create(
                userId, refreshHash, fingerprintHash, ip, userAgent,
                DateTime.UtcNow.Add(ResolveRefreshTokenExpiry()), tenantId,
                accessTokenJti: tokenDescriptor.Jti,
                accessTokenExpiresAt: tokenDescriptor.ExpiresAt,
                id: sessionId);
            await _sessionRepo.AddAsync(session, ct);

            await _unitOfWork.SaveChangesAsync(ct);
            LogSessionCreated(_logger, userId, tenantId);

            // Seed the idle marker on login — unambiguous real presence (password/MFA just
            // completed) — so the very first request after login never fails the idle check
            // before any heartbeat has had a chance to fire. No-op when idle-timeout isn't
            // configured for this consumer.
            if (_options.Session.IdleTimeout.HasValue)
            {
                await _cache.SetAsync(
                    IdleCacheKeyPrefix + sessionId, "1", _options.Session.IdleTimeout.Value, ct);
            }

            return new TokenPair(tokenDescriptor.AccessToken, rawRefresh, tokenDescriptor.ExpiresAt);
        }
        finally
        {
            if (lockAcquired)
                await _cache.ReleaseLockAsync(lockKey, ct);
        }
    }

    public async Task<TokenPair> RefreshAsync(
        string rawRefreshToken,
        string ip,
        string userAgent,
        string fingerprintHash,
        CancellationToken ct = default)
    {
        using var activity = BedrockTelemetry.ActivitySource.StartActivity("bedrock.token.refresh");
        var oldHash = _tokenService.HashToken(rawRefreshToken);
        var existing = await _refreshTokenRepo.GetByHashAsync(oldHash, ct);

        // Reuse of an already-rotated token: RevokedAt is set (not merely expired) AND
        // ReplacedByTokenHash is populated, meaning THIS SPECIFIC token was legitimately
        // superseded by a real rotation before -- someone is presenting a token that was
        // already exchanged for a newer one, the classic refresh-token-theft signal.
        // Revoking just this one request would leave the CURRENT active token (the one
        // the legitimate holder is still using) untouched, letting an attacker who stole
        // an old token from a log/cache keep retrying it harmlessly forever while never
        // actually compromising the live session -- the actual defense is revoking the
        // whole rotation chain this token is the root of, invalidating the live token too,
        // which forces the legitimate holder to notice (their next refresh fails) and
        // re-authenticate.
        if (existing is not null && !existing.IsActive && existing.ReplacedByTokenHash is not null)
        {
            await RevokeRotationChainAsync(existing, ip, ct);
            LogReuseDetected(_logger, existing.UserId);
            throw new BedrockValidationException("The refresh token is invalid or has expired.", BedrockErrorCodes.InvalidToken);
        }

        if (existing is null || !existing.IsActive)
            throw new BedrockValidationException("The refresh token is invalid or has expired.", BedrockErrorCodes.InvalidToken);

        activity?.SetTag("bedrock.user_id", existing.UserId.ToString());
        var session = await _sessionRepo.GetByTokenHashAsync(oldHash, ct)
            ?? throw new BedrockValidationException("Session not found.", BedrockErrorCodes.InvalidToken);

        if (_options.Session.AbsoluteRefreshExpiry.HasValue &&
            session.CreatedAt.Add(_options.Session.AbsoluteRefreshExpiry.Value) <= DateTime.UtcNow)
        {
            throw new BedrockValidationException(
                "Session has exceeded its maximum lifetime. Please log in again.",
                BedrockErrorCodes.SessionExpired);
        }

        // Idle-timeout: read-only check against the cache marker only the heartbeat endpoint
        // (and login) ever write. Deliberately does NOT call _cache.SetAsync here — a refresh,
        // even a legitimate one, must never itself extend the idle window, or a session kept
        // alive purely by background polling (which triggers reactive refreshes on 401, see
        // the omni-app api client interceptor) would never go idle.
        if (_options.Session.IdleTimeout.HasValue &&
            !await _cache.ExistsAsync(IdleCacheKeyPrefix + session.Id, ct))
        {
            throw new BedrockValidationException(
                "Session has been idle too long. Please log in again.",
                BedrockErrorCodes.SessionIdleTimeout);
        }

        var credential = await _credentialRepo.GetByUserIdAsync(existing.UserId, ct)
            ?? throw new BedrockValidationException("User not found.", BedrockErrorCodes.AccountNotFound);

        // Without this check, an account locked (self-lockout or admin lock) after a session was
        // issued could keep refreshing indefinitely -- the whole point of a lock is to cut the
        // account off immediately, not just block new logins.
        if (credential.IsLockedOut())
            throw new BedrockAccountLockedException(credential.LockoutEnd!.Value, credential.IsAdminLocked);

        // Today AnonymizeAsync also revokes every refresh token (RevokeAllAsync), so this token
        // would already be rejected above as invalid/expired -- this check is deliberate defense
        // in depth, not coincidental coverage, so a future Suspend-only path that doesn't also
        // revoke tokens doesn't silently let a suspended account keep refreshing.
        if (credential.IsSuspended)
            throw BedrockAccountLockedException.ForSuspendedAccount();

        var extraClaims = await _enricher.EnrichAsync(existing.UserId, ct);
        var roles = await _enricher.GetRolesAsync(existing.UserId, ct);
        var newRaw = _tokenService.GenerateRefreshToken();
        var newHash = _tokenService.HashToken(newRaw);

        // Carry the stable session id forward across rotation as `sid` — unlike `jti`, which
        // changes on every refresh, `sid` must survive the session's whole life for idle-timeout
        // enforcement (RefreshAsync's own check above, and the JWT bearer OnTokenValidated event)
        // to track the same cache marker throughout. See the defensive-copy note in IssueAsync.
        var claimsWithSid = new Dictionary<string, string>(extraClaims) { ["sid"] = session.Id.ToString() };
        var tokenDescriptor = await _tokenIssuer.IssueAccessTokenAsync(
            existing.UserId, credential.Email, roles, existing.TenantId, claimsWithSid, ct);

        existing.Revoke(ip, newHash);
        await _refreshTokenRepo.UpdateAsync(existing, ct);

        var newToken = RefreshToken.Create(
            existing.UserId, newHash,
            DateTime.UtcNow.Add(ResolveRefreshTokenExpiry()), ip, existing.TenantId);
        await _refreshTokenRepo.AddAsync(newToken, ct);

        session.UpdateActivity(newHash, tokenDescriptor.Jti, tokenDescriptor.ExpiresAt);
        await _sessionRepo.UpdateAsync(session, ct);

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.TokenRefreshed, ip, userAgent,
                existing.UserId, tenantId: existing.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogTokenRefreshed(_logger, existing.UserId, existing.TenantId);
        BedrockTelemetry.TokenRefreshes.Add(1);

        return new TokenPair(tokenDescriptor.AccessToken, newRaw, tokenDescriptor.ExpiresAt);
    }

    public async Task RevokeAsync(
        string rawRefreshToken,
        string ip,
        string? accessTokenJti = null,
        TimeSpan? accessTokenRemainingLifetime = null,
        CancellationToken ct = default)
    {
        var tokenHash = _tokenService.HashToken(rawRefreshToken);
        var existing = await _refreshTokenRepo.GetByHashAsync(tokenHash, ct);

        if (existing is null || !existing.IsActive)
            return; // Always OK — no enumeration

        existing.Revoke(ip);
        await _refreshTokenRepo.UpdateAsync(existing, ct);

        var session = await _sessionRepo.GetByTokenHashAsync(tokenHash, ct);
        if (session is not null && session.IsActive)
        {
            session.Revoke(ip);
            await _sessionRepo.UpdateAsync(session, ct);
        }

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.TokenRevoked, ip, "unknown",
                existing.UserId, tenantId: existing.TenantId), ct);

        await _unitOfWork.SaveChangesAsync(ct);
        LogTokenRevoked(_logger, existing.UserId, existing.TenantId);

        // Blacklist the access token jti so in-flight requests are rejected immediately.
        // Prefer an explicitly-supplied jti/lifetime (a caller revoking its OWN current
        // session, which knows the access token it was just issued); otherwise fall back to
        // the session's own persisted AccessTokenJti/AccessTokenExpiresAt -- the same source
        // RevokeAllAsync already reads below -- so revoking by refresh token alone (no caller-
        // supplied jti, e.g. BedrockAuthController.Revoke/Logout) still blacklists the still-
        // live access token instead of leaving it valid until its natural expiry.
        var jti = !string.IsNullOrEmpty(accessTokenJti) ? accessTokenJti : session?.AccessTokenJti;
        var lifetime = accessTokenRemainingLifetime
            ?? (session?.AccessTokenExpiresAt is { } expiresAt ? expiresAt - DateTime.UtcNow : null);

        if (!string.IsNullOrEmpty(jti) && lifetime.HasValue && lifetime.Value > TimeSpan.Zero)
            await _cache.SetAsync(RevokedCacheKeyPrefix + jti, "1", lifetime.Value, ct);
    }

    public async Task RevokeAllAsync(Guid userId, string ip, CancellationToken ct = default)
    {
        var activeSessions = await _sessionRepo.GetActiveByUserAsync(userId, ct);

        // The user's own tenant, not left to default to null -- without this, every "all
        // sessions revoked" audit event (password change, admin lock, account deletion, etc.)
        // leaked into every OTHER tenant's own audit log view, since BedrockContext's query
        // filter treats a null-tenant AuditEntry as visible to every tenant, not hidden from any.
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct);

        await _refreshTokenRepo.RevokeAllForUserAsync(userId, ip, ct);
        await _sessionRepo.RevokeAllForUserAsync(userId, ip, ct);
        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.SessionRevoked, ip, "unknown", userId, tenantId: credential?.TenantId), ct);
        await _unitOfWork.SaveChangesAsync(ct);
        LogAllTokensRevoked(_logger, userId);

        foreach (var session in activeSessions)
        {
            if (string.IsNullOrEmpty(session.AccessTokenJti)) continue;

            // Use the per-session remaining lifetime so we don't over-cache tokens
            // that are already close to natural expiry.
            var ttl = session.AccessTokenExpiresAt.HasValue
                ? session.AccessTokenExpiresAt.Value - DateTime.UtcNow
                : _options.Jwt.AccessTokenExpiry;

            if (ttl > TimeSpan.Zero)
                await _cache.SetAsync(RevokedCacheKeyPrefix + session.AccessTokenJti, "1", ttl, ct);
        }
    }

    /// <summary>
    /// Walks the rotation chain forward from <paramref name="reusedToken"/> (an already-revoked
    /// token whose own <see cref="RefreshToken.ReplacedByTokenHash"/> is set -- i.e. it was
    /// legitimately rotated once already, and is now being presented again) via each successor's
    /// own <see cref="RefreshToken.ReplacedByTokenHash"/>, revoking every still-active token and
    /// its corresponding session found along the way, including the live tip of the chain. See
    /// <see cref="RefreshAsync"/>'s own remarks for why this is the correct response to reuse,
    /// not merely rejecting the reused token itself.
    /// </summary>
    private async Task RevokeRotationChainAsync(RefreshToken reusedToken, string ip, CancellationToken ct)
    {
        var currentHash = reusedToken.ReplacedByTokenHash;
        while (currentHash is not null)
        {
            var successor = await _refreshTokenRepo.GetByHashAsync(currentHash, ct);
            if (successor is null)
                break;

            if (successor.IsActive)
            {
                successor.Revoke(ip);
                await _refreshTokenRepo.UpdateAsync(successor, ct);

                var successorSession = await _sessionRepo.GetByTokenHashAsync(currentHash, ct);
                if (successorSession is not null && successorSession.IsActive)
                {
                    successorSession.Revoke(ip);
                    await _sessionRepo.UpdateAsync(successorSession, ct);
                }
            }

            currentHash = successor.ReplacedByTokenHash;
        }

        await _auditRepo.AddAsync(
            AuditEntry.Create(AuditEventType.AnomalyDetected, ip, "unknown", reusedToken.UserId,
                tenantId: reusedToken.TenantId), ct);
        await _unitOfWork.SaveChangesAsync(ct);
    }

    [LoggerMessage(2006, LogLevel.Warning, "Refresh token reuse detected -- rotation chain revoked: userId={UserId}")]
    private static partial void LogReuseDetected(ILogger logger, Guid userId);

    [LoggerMessage(2001, LogLevel.Debug, "Token refreshed: userId={UserId} tenant={TenantId}")]
    private static partial void LogTokenRefreshed(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(2002, LogLevel.Information, "Token revoked: userId={UserId} tenant={TenantId}")]
    private static partial void LogTokenRevoked(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(2003, LogLevel.Information, "All tokens revoked: userId={UserId}")]
    private static partial void LogAllTokensRevoked(ILogger logger, Guid userId);

    [LoggerMessage(2004, LogLevel.Debug, "Session created: userId={UserId} tenant={TenantId}")]
    private static partial void LogSessionCreated(ILogger logger, Guid userId, string? tenantId);

    [LoggerMessage(2005, LogLevel.Warning, "Session evicted (concurrent session limit reached): userId={UserId} tenant={TenantId}")]
    private static partial void LogSessionEvicted(ILogger logger, Guid userId, string? tenantId);
}
