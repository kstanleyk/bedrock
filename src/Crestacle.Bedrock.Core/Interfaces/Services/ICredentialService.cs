using Crestacle.Bedrock.Core.DTOs;
using Crestacle.Bedrock.Core.Enumerations;
using Crestacle.Bedrock.Core.Exceptions;
using Crestacle.Bedrock.Core.Interfaces;

namespace Crestacle.Bedrock.Core.Interfaces.Services;

/// <summary>
/// Orchestrates credential registration, email verification, password management,
/// first-factor login, MFA verification, and MFA enrollment.
/// </summary>
public interface ICredentialService
{
    // -------------------------------------------------------------------------
    // Registration & email
    // -------------------------------------------------------------------------

    /// <summary>Creates a new user credential with the given email and password and sends a verification email.</summary>
    /// <param name="userId">The application-assigned user identifier.</param>
    /// <param name="email">The user's email address; must be unique across the tenant.</param>
    /// <param name="password">The plaintext password; validated against configured complexity rules before hashing.</param>
    /// <param name="tenantId">
    /// Explicit tenant identifier. When <see langword="null"/> (the default), falls back to the
    /// ambient <c>ITenantContext</c>'s current tenant, if one is registered -- pass this
    /// explicitly only when the correct tenant is NOT the ambient one (e.g. invitation
    /// acceptance, where the new user's tenant is the invitation's own stamped tenant, not
    /// whatever the unauthenticated acceptor's request happens to resolve to).
    /// </param>
    /// <param name="phoneNumber">
    /// Optional E.164 phone number. When supplied, a <see cref="OtpPurpose.PhoneVerification"/>
    /// OTP is generated and sent via <see cref="ISmsSender"/> in the same call, mirroring the
    /// email-verification token issued below — verify it with <see cref="VerifyPhoneAsync"/>.
    /// When <see langword="null"/> (the default), no phone is stored and no OTP is sent.
    /// </param>
    /// <param name="sendVerificationEmail">
    /// When <see langword="false"/>, skips creating an <c>EmailVerificationToken</c> and sending
    /// the verification email entirely — for callers (e.g. invitation acceptance) that will
    /// force-confirm the email themselves moments later in the same operation, where a
    /// verification token/email would be genuinely dangling, not merely redundant.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the email is already registered or the password fails complexity validation.</exception>
    Task RegisterAsync(
        Guid userId, string email, string password, string? tenantId = null, string? phoneNumber = null,
        bool sendVerificationEmail = true, CancellationToken ct = default);

    /// <summary>Activates an email address using the verification token sent during registration.</summary>
    /// <param name="rawToken">The raw token value from the verification link (not pre-hashed).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the token is invalid, already used, or expired.</exception>
    Task ConfirmEmailAsync(string rawToken, CancellationToken ct = default);

    /// <summary>
    /// Confirms a phone number using the OTP code sent during registration. Deliberately keyed
    /// by <paramref name="email"/> rather than a raw user id — the caller (a not-yet-authenticated
    /// registrant) never learns Bedrock's internal user id, since <c>Register</c> returns no
    /// body; email is already this library's own unique registration key.
    /// </summary>
    /// <param name="email">The email address the account was registered with.</param>
    /// <param name="code">The plaintext OTP code delivered by SMS.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified account's user id, so the caller can proceed (e.g. provisioning an authorization-side user record) without a second lookup.</returns>
    /// <exception cref="BedrockValidationException">Thrown when the email is unknown, no phone number is on file, or the code is invalid/expired.</exception>
    Task<Guid> VerifyPhoneAsync(string email, string code, CancellationToken ct = default);

    /// <summary>Re-sends the email verification message for an unconfirmed account.</summary>
    /// <param name="email">The email address of the unconfirmed account.</param>
    /// <param name="ct">Cancellation token.</param>
    Task ResendConfirmationAsync(string email, CancellationToken ct = default);

    /// <summary>
    /// Initiates an email address change. Validates the new address is not already in use,
    /// invalidates prior tokens, sends a confirmation link to the new address, and sends a
    /// security notice to the current address.
    /// </summary>
    /// <param name="userId">The authenticated user requesting the change.</param>
    /// <param name="newEmail">The new email address to change to.</param>
    /// <param name="ipAddress">The client IP address, recorded in the audit log.</param>
    /// <param name="userAgent">The client User-Agent, recorded in the audit log.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the new email is already registered.</exception>
    Task RequestEmailChangeAsync(Guid userId, string newEmail, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>
    /// Confirms an email change using the token sent to the new address. Updates the credential
    /// email, marks the token used, and revokes all active sessions (email change is a security event).
    /// </summary>
    /// <param name="rawToken">The raw token value from the confirmation link (not pre-hashed).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the token is invalid, expired, or the new email was claimed by another user.</exception>
    Task ConfirmEmailChangeAsync(string rawToken, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // Password management
    // -------------------------------------------------------------------------

    /// <summary>Changes the authenticated user's password after verifying the current one and revokes all active sessions.</summary>
    /// <param name="userId">The ID of the user changing their password.</param>
    /// <param name="currentPassword">The user's current plaintext password for verification.</param>
    /// <param name="newPassword">The new plaintext password; validated before being hashed and stored.</param>
    /// <param name="byIp">The IP address of the request, recorded in the audit log.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the current password is incorrect, the account is locked, or the new password fails validation.</exception>
    Task ChangePasswordAsync(Guid userId, string currentPassword, string newPassword, string byIp, CancellationToken ct = default);

    /// <summary>
    /// Verifies that <paramref name="password"/> is the user's current password, without
    /// changing anything. Used to gate destructive self-service actions (e.g. account deletion)
    /// that have no password field of their own to validate against.
    /// </summary>
    /// <param name="userId">The ID of the user to verify against.</param>
    /// <param name="password">The plaintext password to verify.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the password is incorrect or the user does not exist.</exception>
    Task VerifyCurrentPasswordAsync(Guid userId, string password, CancellationToken ct = default);

    /// <summary>Initiates a password reset by sending a reset-link email if the address is registered.</summary>
    /// <remarks>Always completes without error regardless of whether the email is known, to prevent user enumeration.</remarks>
    /// <param name="email">The email address to send the reset link to.</param>
    /// <param name="ct">Cancellation token.</param>
    Task RequestPasswordResetAsync(string email, CancellationToken ct = default);

    /// <summary>Completes a password reset using the token from the reset email and revokes all active sessions.</summary>
    /// <param name="rawToken">The raw token value from the password-reset link (not pre-hashed).</param>
    /// <param name="newPassword">The new plaintext password; validated before being hashed and stored.</param>
    /// <param name="byIp">The IP address of the request, recorded in the audit log.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="BedrockValidationException">Thrown when the token is invalid, expired, or the new password fails validation.</exception>
    Task ResetPasswordAsync(string rawToken, string newPassword, string byIp, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // Login
    // -------------------------------------------------------------------------

    /// <summary>
    /// Validates first-factor credentials and returns a <see cref="FirstFactorResult"/> describing
    /// the required next step: full success, MFA challenge, mandatory-MFA enrollment, or failure.
    /// </summary>
    /// <param name="email">The user's email address.</param>
    /// <param name="password">The plaintext password to verify.</param>
    /// <param name="ip">The client IP address, used for anomaly detection and audit logging.</param>
    /// <param name="userAgent">The client User-Agent header, used for device fingerprinting.</param>
    /// <param name="fingerprintHash">Pre-computed device fingerprint hash.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="FirstFactorResult"/> indicating the outcome and any required next step.</returns>
    Task<FirstFactorResult> LoginFirstFactorAsync(string email, string password, string ip, string userAgent, string fingerprintHash, CancellationToken ct = default);

    /// <summary>
    /// Completes MFA verification: validates the challenge token, verifies the supplied code
    /// (TOTP, OTP, or recovery code), and returns the user ID on success.
    /// The caller is responsible for issuing the token pair via <see cref="IRefreshTokenService"/>.
    /// </summary>
    /// <param name="challengeToken">The short-lived challenge JWT issued after successful first-factor authentication.</param>
    /// <param name="code">The TOTP code, OTP code, or recovery code supplied by the user.</param>
    /// <param name="ip">The client IP address for audit logging.</param>
    /// <param name="userAgent">The client User-Agent for audit logging.</param>
    /// <param name="fingerprintHash">
    /// The SAME client-supplied device fingerprint <see cref="LoginFirstFactorAsync"/> was
    /// called with (or its userAgent-derived fallback) — used to record the known-device row
    /// for this completed login. Must match the value space <see cref="LoginFirstFactorAsync"/>
    /// checks anomalies against; a different value space here (e.g. a hash derived only from
    /// userAgent+ip) would record a known-device row the next plain-password login's anomaly
    /// check can never match, permanently flagging an MFA-verified device as anomalous.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The authenticated user's ID.</returns>
    /// <exception cref="BedrockValidationException">Thrown when the challenge token is invalid, the code is incorrect, or the challenge has expired.</exception>
    Task<Guid> VerifyMfaAsync(string challengeToken, string code, string ip, string userAgent, string fingerprintHash, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // MFA enrollment
    // -------------------------------------------------------------------------

    /// <summary>Generates a TOTP secret, stores it encrypted on the credential, and returns the QR URI.</summary>
    /// <param name="userId">The user enrolling TOTP.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="TotpSetupResult"/> containing the plaintext secret and the <c>otpauth://</c> QR URI.</returns>
    Task<TotpSetupResult> SetupTotpAsync(Guid userId, CancellationToken ct = default);

    /// <summary>Confirms TOTP setup with the user's first code, activates MFA, and returns one-time recovery codes.</summary>
    /// <param name="userId">The user confirming TOTP enrollment.</param>
    /// <param name="code">The first 6-digit TOTP code from the authenticator app.</param>
    /// <param name="ipAddress">The requesting IP address, recorded on the audit entry.</param>
    /// <param name="userAgent">The User-Agent header of the request, recorded on the audit entry.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="RecoveryCodesResult"/> containing the plaintext recovery codes to display once.</returns>
    /// <exception cref="BedrockValidationException">Thrown when the TOTP code does not match the stored secret.</exception>
    Task<RecoveryCodesResult> ConfirmTotpAsync(
        Guid userId, string code, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>Activates email or SMS OTP as the MFA method and returns one-time recovery codes.</summary>
    /// <param name="userId">The user enrolling OTP-based MFA.</param>
    /// <param name="method">The OTP delivery method: <see cref="MfaMethod.EmailOtp"/> or <see cref="MfaMethod.SmsOtp"/>.</param>
    /// <param name="ipAddress">The requesting IP address, recorded on the audit entry.</param>
    /// <param name="userAgent">The User-Agent header of the request, recorded on the audit entry.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="RecoveryCodesResult"/> containing the plaintext recovery codes to display once.</returns>
    Task<RecoveryCodesResult> SetupOtpAsync(
        Guid userId, MfaMethod method, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>Regenerates backup recovery codes, invalidating any previously issued codes.</summary>
    /// <param name="userId">The user requesting new recovery codes.</param>
    /// <param name="ipAddress">The requesting IP address, recorded on the audit entry.</param>
    /// <param name="userAgent">The User-Agent header of the request, recorded on the audit entry.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="RecoveryCodesResult"/> containing the new plaintext recovery codes to display once.</returns>
    Task<RecoveryCodesResult> RegenerateRecoveryCodesAsync(
        Guid userId, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>Disables MFA for the user and invalidates all recovery codes.</summary>
    /// <param name="userId">The user disabling MFA.</param>
    /// <param name="ipAddress">The requesting IP address, recorded on the audit entry.</param>
    /// <param name="userAgent">The User-Agent header of the request, recorded on the audit entry.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DisableMfaAsync(Guid userId, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>Returns how many unused recovery codes the user has remaining.</summary>
    /// <param name="userId">The user to query.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The count of unused recovery codes.</returns>
    Task<int> GetRemainingRecoveryCodeCountAsync(Guid userId, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // Magic link (passwordless login)
    // -------------------------------------------------------------------------

    /// <summary>
    /// Sends a magic-link login email if the address belongs to an active account.
    /// Always completes without error regardless of whether the email is known, to prevent user enumeration.
    /// </summary>
    /// <param name="email">The email address to send the magic link to.</param>
    /// <param name="ipAddress">The client IP address, recorded in the audit log.</param>
    /// <param name="userAgent">The client User-Agent, recorded in the audit log.</param>
    /// <param name="ct">Cancellation token.</param>
    Task RequestMagicLinkAsync(string email, string ipAddress, string userAgent, CancellationToken ct = default);

    /// <summary>
    /// Authenticates a user via a magic-link token. Returns the same <see cref="FirstFactorResult"/>
    /// as <see cref="LoginFirstFactorAsync"/>: full success, MFA challenge, mandatory-MFA enrollment, or failure.
    /// </summary>
    /// <param name="rawToken">The raw token value from the magic-link URL (not pre-hashed).</param>
    /// <param name="ipAddress">The client IP address for audit logging.</param>
    /// <param name="userAgent">The client User-Agent for audit logging.</param>
    /// <param name="fingerprintHash">
    /// The same client-supplied device fingerprint <see cref="LoginFirstFactorAsync"/> is
    /// called with — see <see cref="VerifyMfaAsync"/>'s matching parameter for why the value
    /// space must be consistent across every first-factor path.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="FirstFactorResult"/> indicating the outcome and any required next step.</returns>
    Task<FirstFactorResult> VerifyMagicLinkAsync(string rawToken, string ipAddress, string userAgent, string fingerprintHash, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // Account erasure
    // -------------------------------------------------------------------------

    /// <summary>
    /// Anonymizes the credential for <paramref name="userId"/> to satisfy a GDPR/CCPA erasure
    /// request. Scrubs PII from the credential record, revokes all active sessions, and writes
    /// an immutable audit entry. Audit rows are intentionally retained as the security record.
    /// </summary>
    /// <param name="userId">The user whose credential should be anonymized.</param>
    /// <param name="ipAddress">
    /// The caller's IP, or the conventional literal <c>"admin"</c> for an admin-triggered erasure
    /// (matching every <c>BedrockAdminService</c> action's own convention) -- without a real
    /// caller distinguishing value, this is the one destructive admin-reachable action whose
    /// audit trail couldn't answer "who did this," unlike every sibling admin action.
    /// </param>
    /// <param name="adminId">
    /// The acting admin's id when this erasure was admin-triggered, or <see langword="null"/>
    /// for a self-service "delete my account" request. Recorded as the audit entry's metadata,
    /// mirroring <c>BedrockAdminService</c>'s own <c>metadata: adminId.ToString()</c> convention.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    Task AnonymizeAsync(Guid userId, string ipAddress, string? adminId = null, CancellationToken ct = default);

    // -------------------------------------------------------------------------
    // Impersonation
    // -------------------------------------------------------------------------

    /// <summary>
    /// Issues a short-lived access token for <paramref name="targetUserId"/>'s own identity
    /// (tenant, roles, claims -- never the admin's) for a read-only, audited support session.
    /// No session/challenge state is created or tracked -- this mints a token, it does not open
    /// a "sudo shell"; there is no corresponding "end impersonation" call because there is
    /// nothing server-side left open to close.
    /// </summary>
    /// <param name="adminUserId">The acting admin's own id -- recorded as the audit entry's
    /// metadata and embedded in the issued token as the <c>impersonated_by</c> claim, mirroring
    /// <see cref="AnonymizeAsync"/>'s own "which admin did this" convention.</param>
    /// <param name="targetUserId">The user being impersonated.</param>
    /// <param name="ipAddress">The acting admin's own IP, for the audit entry.</param>
    /// <param name="userAgent">The acting admin's own user agent, for the audit entry.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An <see cref="AccessTokenDescriptor"/> for the target's own identity, with an additional
    /// <c>is_impersonation=true</c> claim the consuming application's own authorization layer
    /// can use to enforce read-only (Bedrock itself has no concept of read-only vs. write
    /// actions to enforce that distinction).
    /// </returns>
    Task<AccessTokenDescriptor> ImpersonateAsync(
        Guid adminUserId, Guid targetUserId, string ipAddress, string userAgent, CancellationToken ct = default);
}
