using System.Security.Claims;
using Crestacle.Bedrock.AspNetCore.Authorization;
using Crestacle.Bedrock.AspNetCore.Middleware;
using Crestacle.Bedrock.AspNetCore.Models;
using Crestacle.Bedrock.Core;
using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces.Repositories;
using Crestacle.Bedrock.Core.Interfaces.Services;
using Crestacle.Bedrock.Core.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Crestacle.Bedrock.AspNetCore.Controllers;

[ApiController]
[Route("auth")]
public sealed class BedrockAuthController : ControllerBase
{
    /// <summary>
    /// Ceiling on the <c>Retry-After</c> header for a lockout response, matching
    /// <c>BedrockExceptionMiddleware</c>'s own cap -- an admin lock's 100-year-out sentinel would
    /// otherwise surface as a ~3-billion-second value, distinguishable from a normal timed lockout.
    /// </summary>
    private const int MaxRetryAfterSeconds = 86_400;

    private readonly ICredentialService _credentials;
    private readonly IRefreshTokenService _refreshTokens;
    private readonly ICredentialRepository _credentialRepo;
    private readonly IExternalLoginService _externalLogin;
    private readonly IInvitationService _invitations;
    private readonly ITokenService _tokenService;
    private readonly BedrockOptions _options;
    private readonly IBedrockRealmProvider _realmProvider;
    private readonly IBedrockCache _cache;

    public BedrockAuthController(
        ICredentialService credentials,
        IRefreshTokenService refreshTokens,
        ICredentialRepository credentialRepo,
        IExternalLoginService externalLogin,
        IInvitationService invitations,
        ITokenService tokenService,
        IOptions<BedrockOptions> options,
        IBedrockRealmProvider realmProvider,
        IBedrockCache cache)
    {
        _credentials = credentials;
        _refreshTokens = refreshTokens;
        _credentialRepo = credentialRepo;
        _externalLogin = externalLogin;
        _invitations = invitations;
        _tokenService = tokenService;
        _options = options.Value;
        _realmProvider = realmProvider;
        _cache = cache;
    }

    /// <summary>
    /// The current request's realm-scoped refresh-cookie name/TTL — resolved once per action
    /// from the <c>Host</c> header via <see cref="IBedrockRealmProvider"/>, falling back to the
    /// base <see cref="BedrockOptions"/> values (this action's own single-realm behavior,
    /// unchanged) when unresolved.
    /// </summary>
    private (string Name, TimeSpan Expiry) ResolveRefreshCookieSettings()
    {
        var realm = _realmProvider.Resolve(HttpContext.Request.Host.Host);
        return (realm?.RefreshCookieName ?? _options.Session.RefreshCookieName,
                realm?.RefreshTokenExpiry ?? _options.Jwt.RefreshTokenExpiry);
    }

    [HttpPost("register")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> Register(
        [FromBody] RegisterRequest request,
        CancellationToken ct)
    {
        await _credentials.RegisterAsync(Guid.NewGuid(), request.Email, request.Password, phoneNumber: request.PhoneNumber, ct: ct);
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("confirm-email")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> ConfirmEmail(
        [FromBody] ConfirmEmailRequest request,
        CancellationToken ct)
    {
        await _credentials.ConfirmEmailAsync(request.Token, ct);
        return Ok(BedrockResponse.Ok());
    }

    /// <summary>
    /// Confirms the phone number supplied at registration using the OTP code sent to it.
    /// Returns the verified account's user id (<see cref="BedrockResponse{T}"/>) since the
    /// caller — a not-yet-authenticated registrant — has no other way to learn it; <c>Register</c>
    /// itself returns no body.
    /// </summary>
    [HttpPost("verify-phone")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<Guid>>> VerifyPhone(
        [FromBody] VerifyPhoneRequest request,
        CancellationToken ct)
    {
        var userId = await _credentials.VerifyPhoneAsync(request.Email, request.Code, ct);
        return Ok(BedrockResponse<Guid>.Ok(userId));
    }

    [HttpPost("resend-confirmation")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> ResendConfirmation(
        [FromBody] ResendConfirmationRequest request,
        CancellationToken ct)
    {
        await _credentials.ResendConfirmationAsync(request.Email, ct);
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<LoginResponse>>> Login(
        [FromBody] LoginRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";
        var fingerprint = ResolveFingerprint(request.FingerprintHash, userAgent);

        var result = await _credentials.LoginFirstFactorAsync(
            request.Email, request.Password, ip, userAgent, fingerprint, ct);

        if (result.IsLockedOut)
        {
            Response.Headers["Retry-After"] =
                Math.Clamp((int)(result.LockoutEnd!.Value - DateTime.UtcNow).TotalSeconds, 0, MaxRetryAfterSeconds).ToString();
            return StatusCode(423, BedrockResponse<LoginResponse>.Fail("Account is locked."));
        }

        if (result.IsPasswordExpired)
        {
            return StatusCode(403, BedrockResponse<LoginResponse>.Fail(
                BedrockErrorCodes.PasswordExpired,
                "Your password has expired and must be reset before you can log in."));
        }

        if (!result.Succeeded)
            return Unauthorized(BedrockResponse<LoginResponse>.Fail("Invalid credentials."));

        if (result.RequiresEnrollment)
        {
            return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
                AccessToken: null,
                RefreshToken: null,
                AccessTokenExpiresAt: null,
                RequiresMfa: false,
                ChallengeToken: null,
                ChallengeMethod: null,
                ChallengeExpiresAt: null,
                RequiresEnrollment: true,
                EnrollmentToken: result.EnrollmentToken,
                MfaGracePeriodEndsAt: null)));
        }

        if (result.Challenge is not null)
        {
            return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
                AccessToken: null,
                RefreshToken: null,
                AccessTokenExpiresAt: null,
                RequiresMfa: true,
                ChallengeToken: result.Challenge.ChallengeToken,
                ChallengeMethod: result.Challenge.Method,
                ChallengeExpiresAt: result.Challenge.ExpiresAt,
                RequiresEnrollment: false,
                EnrollmentToken: null,
                MfaGracePeriodEndsAt: null)));
        }

        var tokens = await _refreshTokens.IssueAsync(
            result.UserId, request.Email, [], ip, userAgent, fingerprint, ct: ct);

        SetRefreshCookie(tokens.RefreshToken);

        return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
            AccessToken: tokens.AccessToken,
            RefreshToken: null,
            AccessTokenExpiresAt: tokens.AccessTokenExpiresAt,
            RequiresMfa: false,
            ChallengeToken: null,
            ChallengeMethod: null,
            ChallengeExpiresAt: null,
            RequiresEnrollment: false,
            EnrollmentToken: null,
            MfaGracePeriodEndsAt: result.MfaGracePeriodEndsAt)));
    }

    [HttpPost("verify-2fa")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<TokenResponse>>> VerifyMfa(
        [FromBody] VerifyMfaRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";
        var fingerprint = ResolveFingerprint(request.FingerprintHash, userAgent);

        var userId = await _credentials.VerifyMfaAsync(
            request.ChallengeToken, request.Code, ip, userAgent, fingerprint, ct);

        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct);
        var email = credential?.Email ?? string.Empty;

        var tokens = await _refreshTokens.IssueAsync(
            userId, email, [], ip, userAgent, fingerprint, ct: ct);

        SetRefreshCookie(tokens.RefreshToken);

        return Ok(BedrockResponse<TokenResponse>.Ok(
            new TokenResponse(tokens.AccessToken, null, tokens.AccessTokenExpiresAt)));
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<TokenResponse>>> Refresh(
        [FromBody] RefreshRequest request,
        CancellationToken ct)
    {
        var refreshToken = Request.Cookies[ResolveRefreshCookieSettings().Name] ?? request.RefreshToken;
        if (string.IsNullOrEmpty(refreshToken))
            return Unauthorized(BedrockResponse<TokenResponse>.Fail("No refresh token."));

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";
        var fingerprint = ResolveFingerprint(request.FingerprintHash, userAgent);

        var tokens = await _refreshTokens.RefreshAsync(
            refreshToken, ip, userAgent, fingerprint, ct);

        SetRefreshCookie(tokens.RefreshToken);

        return Ok(BedrockResponse<TokenResponse>.Ok(
            new TokenResponse(tokens.AccessToken, null, tokens.AccessTokenExpiresAt)));
    }

    [HttpPost("revoke")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> Revoke(
        [FromBody] RevokeRequest request,
        CancellationToken ct)
    {
        var refreshToken = Request.Cookies[ResolveRefreshCookieSettings().Name] ?? request.RefreshToken;
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (!string.IsNullOrEmpty(refreshToken))
            await _refreshTokens.RevokeAsync(refreshToken, ip, ct: ct);
        DeleteRefreshCookie();
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("logout")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> Logout(CancellationToken ct)
    {
        var refreshToken = Request.Cookies[ResolveRefreshCookieSettings().Name];
        if (!string.IsNullOrEmpty(refreshToken))
        {
            var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            await _refreshTokens.RevokeAsync(refreshToken, ip, ct: ct);
        }
        DeleteRefreshCookie();
        return Ok(BedrockResponse.Ok());
    }

    /// <summary>
    /// Records a genuine user-activity signal for the caller's session, extending its idle-
    /// timeout window by <c>SessionOptions.IdleTimeout</c>. The frontend should call this only
    /// in response to real user interaction (mouse/keyboard/touch), debounced to at most once
    /// every minute or so — never on a fixed interval, and never from request/response
    /// middleware that would also fire for background polling (that would defeat idle-timeout
    /// entirely; see <see cref="Refresh"/>'s own idle check for the same reasoning). Requires a
    /// valid, non-idle-expired access token, same as any other authenticated endpoint — this
    /// cannot resurrect a session that has already been rejected for having gone idle; it only
    /// prevents that from happening in the first place. No-ops with 200 when idle-timeout isn't
    /// configured, so callers never need to know server-side whether the feature is enabled.
    /// </summary>
    [HttpPost("heartbeat")]
    [Authorize(Policy = BedrockPolicyNames.Default)]
    public async Task<ActionResult<BedrockResponse>> Heartbeat(CancellationToken ct)
    {
        if (_options.Session.IdleTimeout.HasValue)
        {
            var sid = User.FindFirstValue("sid");
            if (!string.IsNullOrEmpty(sid))
            {
                await _cache.SetAsync(
                    "Bedrock:idle:" + sid, "1", _options.Session.IdleTimeout.Value, ct);
            }
            // A missing `sid` (pre-upgrade token, External-IDP mode) is not an error here —
            // OnTokenValidated already fails such requests closed before they reach this action
            // whenever idle-timeout is configured, so this branch is unreachable in practice;
            // left as a no-op rather than throwing, to stay inert if that enforcement is ever
            // bypassed or reordered.
        }
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("confirm-email-change")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> ConfirmEmailChange(
        [FromBody] ConfirmEmailChangeRequest request,
        CancellationToken ct)
    {
        await _credentials.ConfirmEmailChangeAsync(request.TokenHash, ct);
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("magic-link")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse>> RequestMagicLink(
        [FromBody] MagicLinkRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";

        await _credentials.RequestMagicLinkAsync(request.Email, ip, userAgent, ct);
        return Ok(BedrockResponse.Ok());
    }

    [HttpPost("external-login")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<LoginResponse>>> ExternalLogin(
        [FromBody] ExternalLoginRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";

        var result = await _externalLogin.ExternalLoginAsync(
            request.Provider, request.ProviderToken, ip, userAgent, ct);

        SetRefreshCookie(result.Tokens!.RefreshToken);

        return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
            AccessToken: result.Tokens.AccessToken,
            RefreshToken: null,
            AccessTokenExpiresAt: result.Tokens.AccessTokenExpiresAt,
            RequiresMfa: false,
            ChallengeToken: null,
            ChallengeMethod: null,
            ChallengeExpiresAt: null,
            RequiresEnrollment: false,
            EnrollmentToken: null,
            MfaGracePeriodEndsAt: null)));
    }

    [HttpPost("accept-invitation")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<LoginResponse>>> AcceptInvitation(
        [FromBody] AcceptInvitationRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";

        var result = await _invitations.AcceptInvitationAsync(
            request.TokenHash, request.Password, ip, userAgent, ct);

        SetRefreshCookie(result.Tokens.RefreshToken);

        return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
            AccessToken: result.Tokens.AccessToken,
            RefreshToken: null,
            AccessTokenExpiresAt: result.Tokens.AccessTokenExpiresAt,
            RequiresMfa: false,
            ChallengeToken: null,
            ChallengeMethod: null,
            ChallengeExpiresAt: null,
            RequiresEnrollment: false,
            EnrollmentToken: null,
            MfaGracePeriodEndsAt: null)));
    }

    [HttpPost("magic-link/verify")]
    [AllowAnonymous]
    public async Task<ActionResult<BedrockResponse<LoginResponse>>> VerifyMagicLink(
        [FromBody] VerifyMagicLinkRequest request,
        CancellationToken ct)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var userAgent = Request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent)) userAgent = "unknown";
        var fingerprint = ResolveFingerprint(request.FingerprintHash, userAgent);

        var result = await _credentials.VerifyMagicLinkAsync(request.TokenHash, ip, userAgent, fingerprint, ct);

        if (result.IsLockedOut)
        {
            Response.Headers["Retry-After"] =
                Math.Clamp((int)(result.LockoutEnd!.Value - DateTime.UtcNow).TotalSeconds, 0, MaxRetryAfterSeconds).ToString();
            return StatusCode(423, BedrockResponse<LoginResponse>.Fail("Account is locked."));
        }

        if (!result.Succeeded)
            return Unauthorized(BedrockResponse<LoginResponse>.Fail("Invalid or expired magic link."));

        if (result.RequiresEnrollment)
        {
            return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
                AccessToken: null,
                RefreshToken: null,
                AccessTokenExpiresAt: null,
                RequiresMfa: false,
                ChallengeToken: null,
                ChallengeMethod: null,
                ChallengeExpiresAt: null,
                RequiresEnrollment: true,
                EnrollmentToken: result.EnrollmentToken,
                MfaGracePeriodEndsAt: null)));
        }

        if (result.Challenge is not null)
        {
            return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
                AccessToken: null,
                RefreshToken: null,
                AccessTokenExpiresAt: null,
                RequiresMfa: true,
                ChallengeToken: result.Challenge.ChallengeToken,
                ChallengeMethod: result.Challenge.Method,
                ChallengeExpiresAt: result.Challenge.ExpiresAt,
                RequiresEnrollment: false,
                EnrollmentToken: null,
                MfaGracePeriodEndsAt: null)));
        }

        var credential = await _credentialRepo.GetByUserIdAsync(result.UserId, ct);
        var email = credential?.Email ?? string.Empty;

        var tokens = await _refreshTokens.IssueAsync(
            result.UserId, email, [], ip, userAgent, fingerprint, ct: ct);

        SetRefreshCookie(tokens.RefreshToken);

        return Ok(BedrockResponse<LoginResponse>.Ok(new LoginResponse(
            AccessToken: tokens.AccessToken,
            RefreshToken: null,
            AccessTokenExpiresAt: tokens.AccessTokenExpiresAt,
            RequiresMfa: false,
            ChallengeToken: null,
            ChallengeMethod: null,
            ChallengeExpiresAt: null,
            RequiresEnrollment: false,
            EnrollmentToken: null,
            MfaGracePeriodEndsAt: result.MfaGracePeriodEndsAt)));
    }

    /// <summary>
    /// Issues a short-lived enrollment token so an authenticated user can voluntarily
    /// enroll MFA before their grace period expires. Returns 409 if MFA is already enabled.
    /// </summary>
    [HttpPost("request-enrollment")]
    [Authorize(Policy = BedrockPolicyNames.Default)]
    public async Task<ActionResult<BedrockResponse<RequestEnrollmentResponse>>> RequestEnrollment(
        CancellationToken ct)
    {
        var userId = Guid.Parse(User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)!.Value);
        var credential = await _credentialRepo.GetByUserIdAsync(userId, ct);

        if (credential is { MfaEnabled: true })
            return Conflict(BedrockResponse<RequestEnrollmentResponse>.Fail("MFA is already enabled."));

        var token = _tokenService.GenerateEnrollmentToken(userId);
        return Ok(BedrockResponse<RequestEnrollmentResponse>.Ok(new RequestEnrollmentResponse(token)));
    }

    /// <summary>
    /// Corrected alongside this action becoming realm-aware: <c>Expires</c> previously
    /// hardcoded <c>AddDays(7)</c> regardless of the actual configured
    /// <c>Jwt.RefreshTokenExpiry</c> (7 days by coincidence matched the library's own
    /// default, masking the bug for every consumer using that default) — a realm with a
    /// shorter real TTL (e.g. 12 hours) would have shipped a cookie CLAIMING 7 days while
    /// the server-side token silently expired hours earlier. Now sourced from the same
    /// realm-resolved value the token's own real expiry uses, so the two can never diverge.
    /// </summary>
    private void SetRefreshCookie(string token)
    {
        var (name, expiry) = ResolveRefreshCookieSettings();
        Response.Cookies.Append(name, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = ToAspNetSameSite(_options.Session.RefreshCookieSameSite),
            Expires = DateTimeOffset.UtcNow.Add(expiry),
            Path = _options.Session.RefreshCookiePath,
        });
    }

    private static SameSiteMode ToAspNetSameSite(RefreshCookieSameSitePolicy policy) => policy switch
    {
        RefreshCookieSameSitePolicy.Strict => SameSiteMode.Strict,
        RefreshCookieSameSitePolicy.Lax => SameSiteMode.Lax,
        RefreshCookieSameSitePolicy.None => SameSiteMode.None,
        _ => throw new ArgumentOutOfRangeException(nameof(policy), policy, null),
    };

    private void DeleteRefreshCookie() =>
        Response.Cookies.Delete(ResolveRefreshCookieSettings().Name, new CookieOptions { Path = _options.Session.RefreshCookiePath });

    // device_fingerprint is varchar(128) (see SessionConfiguration/RefreshTokenConfiguration). When
    // a client sends no explicit FingerprintHash, this falls back to the raw User-Agent header —
    // headless Chrome/Chromium's default UA is 129 chars and overflows that column, turning every
    // login from a headless client into an unhandled 500 (Npgsql 22001). Truncate defensively so
    // the fallback always fits, regardless of how long a real client's UA string gets.
    private const int MaxFingerprintLength = 128;

    private static string ResolveFingerprint(string? fingerprintHash, string userAgent)
    {
        var fingerprint = fingerprintHash ?? userAgent;
        return fingerprint.Length > MaxFingerprintLength ? fingerprint[..MaxFingerprintLength] : fingerprint;
    }
}
