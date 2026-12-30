# Security guide

This page describes Bedrock's security defaults and what you should review before going to production.

---

## Secure defaults

The following are enabled and hardened out of the box. You should not disable them without a specific reason.

**Password hashing.** Passwords are hashed with Argon2id. The `IPasswordHasher` interface is available for replacement, but Argon2id is strongly recommended.

**Clock skew.** JWT validation clock skew defaults to zero. This prevents tokens from being valid beyond their stated expiry due to clock drift. Only increase this if your deployment has unavoidable clock drift.

**Account lockout.** Accounts lock after 5 failed login attempts for 15 minutes by default (`LockoutOptions.Mode = LockoutMode.Fixed`). Set `Mode = LockoutMode.Progressive` to instead escalate the lockout duration on each repeat cycle (starting from `ProgressiveBaseDuration`, doubling each time, capped at `ProgressiveMaxDuration`) — this closes a mass-account-lockout risk the fixed mode has: with known valid emails (e.g. from a staff directory), an attacker needs only 5 wrong guesses per account to lock out every one of them for the full fixed duration. Progressive mode keeps the first lockout brief and only escalates against a genuinely sustained, repeated attack on the same account. Either mode: do not disable lockout outright.

**IP rate limiting.** After 100 failed attempts from a `/16` IP block within 10 minutes, that block is locked out for 15 minutes. This is enabled by default (`IpRateLimit.Enabled = true`).

**Anomaly detection.** Rapid IP changes within 10 minutes trigger a step-up challenge. This is enabled by default (`AnomalyDetection.Enabled = true`).

**Token scope enforcement.** Enrollment tokens cannot be used on regular endpoints. The `BedrockScopeMiddleware` enforces this at the HTTP layer.

**TOTP replay prevention.** TOTP codes cannot be reused within their validity window.

**Session concurrency limits.** A user can have at most 5 concurrent sessions by default. The oldest is revoked when the limit is exceeded.

---

## Production checklist

### JWT signing key

Use a randomly generated key of at least 32 characters. Do not use a predictable or short key.
This minimum length is enforced at startup — `BedrockOptions.Validate()` throws an
`InvalidOperationException` if `Jwt.SigningKey` is set but shorter than 32 characters, so a
weak HS256 key fails fast instead of just being discouraged by this doc. The check only
applies to the HS256 `SigningKey` path; an RS256 `SigningCertificate` is not length-checked.

```bash
# Generate a suitable key
openssl rand -base64 32
```

Store the key in a secrets manager (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault) — not in `appsettings.json` committed to source control.

For higher security, prefer RS256 (asymmetric) over HS256 (symmetric). With RS256, the private key never needs to leave the auth service:

```csharp
opts.Jwt.SigningCertificate = X509Certificate2.CreateFromPemFile(
    "/certs/signing.crt", "/certs/signing.key");
```

### Key rotation

Bedrock supports zero-downtime key rotation via the `PreviousSigningKey` / `PreviousSigningCertificate` fields. During the rotation window both keys are accepted for validation, while new tokens are signed with the new key:

```csharp
opts.Jwt.SigningKey = newKey;
opts.Jwt.PreviousSigningKey = oldKey;  // Remove after all old tokens expire
```

### HTTPS

Bedrock does not enforce HTTPS — that is the responsibility of your hosting infrastructure. Ensure all endpoints are served over TLS in production. Passkeys require HTTPS and will not work over plain HTTP.

### Passkey origins

The `PasskeyOptions.Origins` set must exactly match the origins your frontend is served from. An incorrect value will cause all passkey registrations and authentications to fail. Update from the default `"https://localhost"` before deploying:

```csharp
opts.Passkey.ServerDomain = "yourapp.com";
opts.Passkey.Origins = ["https://yourapp.com", "https://www.yourapp.com"];
```

### Passkey login and the anomaly/rate-limiting controls

Passkey login is a deliberate exception to the controls described above: a successful WebAuthn
assertion issues tokens directly, without running the anomaly detector, the mandatory-MFA
grace-period policy, or the IP failed-attempt rate limiter that gate password-based login. This
is intentional — a phishing-resistant, origin-bound WebAuthn assertion already satisfies both
authentication factors, so re-running first-factor-only controls against it adds friction
without a matching security benefit. Lockout is still enforced on this path (an admin lock or an
existing timed lockout blocks passkey login exactly as it blocks password login). If your
deployment needs anomaly detection on every login path regardless of method, compensate at the
application/infrastructure layer (e.g. a WAF or IP rule) rather than expecting it here.

### Distributed cache

`IBedrockCache` is what makes an already-issued bearer access token stop working immediately after a revocation event (logout, an admin lock, `RevokeAllSessionsAsync`, refresh-token-reuse detection) — the JWT bearer handler's `OnTokenValidated` hook rejects a token only if it finds its `jti` blacklisted in this cache; there is no independent database check on that path.

**This has two deployment-shape implications, both easy to miss:**

- **Which default is actually registered depends on which packages you reference.** `Crestacle.Bedrock.AspNetCore` on its own registers `NullBedrockCache` — a complete no-op whose `ExistsAsync` always returns `false` — as its fallback (`TryAddSingleton`, so anything registered first wins). `Crestacle.Bedrock.EntityFramework` registers the real in-memory `MemoryBedrockCache` instead. Almost every consumer references both packages (per [Getting Started](getting-started.md)) and so gets `MemoryBedrockCache` by registration order, but if your composition root references only `Crestacle.Bedrock.AspNetCore` (e.g. a custom persistence layer that doesn't use `Crestacle.Bedrock.EntityFramework`) and never registers its own `IBedrockCache`, **every access-token revocation check silently fails open** — a locked account's still-valid access token keeps authenticating on every protected endpoint until it naturally expires. The refresh-token and API-key auth paths are unaffected (they independently check `credential.IsLockedOut()` against the database on every call), so lockout still blocks new sessions and refreshes either way — only the live bearer access token is at risk, for at most its configured `AccessTokenExpiry`.
- **A single-pod in-memory cache (`MemoryBedrockCache`) does not share state across multiple pods.** In a multi-pod deployment, use Redis to ensure JTI blacklisting, IP rate limiting, OTP limits, and session locks work correctly across all instances. See [Redis integration](integrations/redis.md).

Either way: **always register a real, shared `IBedrockCache`** (`MemoryBedrockCache` for single-pod, Redis for multi-pod) in any deployment where "lock/revoke means immediate cutoff" is a requirement you depend on.

**`NullBedrockCache` silently fails open for every control that depends on `IBedrockCache`, not just jti blacklisting.** Its `TryAcquireLockAsync` always returns `true` (unconditional exclusive access to everyone) and `GetAsync`/`ExistsAsync` always return null/false, rather than failing closed. This is a *Crestacle.Bedrock.AspNetCore*-only-without-*EntityFramework* concern (see above) — registering `MemoryBedrockCache` or Redis fixes every item below at once. The full list of controls that silently stop working, none of them independently database-backed:

- **`MaxConcurrentSessions`** — `RefreshTokenService.IssueAsync` relies on `TryAcquireLockAsync` to serialize the per-user count-check/evict/create sequence. Under `NullBedrockCache`, concurrent logins for the same user race freely and the configured session cap can be silently exceeded, even within a single process — a strictly worse gap than the cross-pod one above, which at least holds within one pod when a real cache is registered.
- **IP rate limiting** (`IpRateLimitOptions`, documented above as "enabled by default") — `CredentialService.IncrementIpFailCountAsync` persists the per-IP failed-attempt counter entirely in the cache; under `NullBedrockCache` it never persists, so the limiter never trips.
- **OTP send limiting** (`OtpSendLimiter.GuardAsync`) — per-user/per-purpose OTP/SMS send-rate limiting is completely defeated; nothing stops a caller from spamming OTP sends.
- **Step-up attempt throttling** (`StepUpAttemptLimiter.RecordFailureAndCheckAsync`) — the single most security-relevant item on this list: the guess-throttle on a step-up challenge never trips, so an attacker holding a stolen access token can brute-force a step-up code unthrottled for the full challenge window instead of being shut down after `LockoutOptions.MaxStepUpVerifyAttempts`.
- **Anomaly detection's rapid-IP-change check** (`AnomalyDetector.IsAnomalousAsync`) — this specific check is cache-backed and never fires under `NullBedrockCache`; the device-based anomaly check is DB-backed and still works, so this is a partial, not total, degradation of anomaly detection.
- **Passkey ceremony state** (`PasskeyService`'s WebAuthn registration/authentication options) — stored in the cache with a short TTL; under `NullBedrockCache` every `CompleteRegistrationAsync`/`CompleteAuthenticationAsync` call unconditionally fails with "session has expired." This one fails *closed* (passkeys are simply non-functional, not a security gap) but is worth knowing about as a functional trap distinct from the fail-open items above.

Register a real `IBedrockCache` wherever any of the above is a requirement you depend on — which, in practice, means every production deployment.

### Email sender

The default `IEmailSender` is a no-op. Without a real implementation, email verification, password reset, magic links, and invitations will silently do nothing. Wire up a real sender before deploying.

### Common password deny-list

Enable the built-in deny-list to block the most commonly used passwords:

```csharp
opts.Password.CommonPasswordDenyListPath = "embedded";
```

For stronger protection, also enable HIBP breach detection — see [HIBP integration](integrations/hibp.md).

### MFA enforcement

`MandatoryRoles` is currently a global switch, **not** per-role scoped despite its name: setting
it to any non-empty list makes MFA mandatory for **every** credential, not just ones holding the
listed roles — `Crestacle.Bedrock.Core` has no concept of roles at all (that's a Sentinel/RBAC
concern in a separate package it doesn't depend on), so there is no way to check which roles the
credential being evaluated actually holds.

```csharp
// Makes MFA mandatory for every user, regardless of role — the role names here are
// currently only used to decide WHETHER to turn this on, not WHO it applies to.
opts.Mfa.MandatoryRoles = ["admin", "finance"];
```

Every credential gets a grace period (default: 14 days) to enrol before access is blocked.

---

## Token types and their purpose

Bedrock issues several token types with different lifetimes and scopes. Understanding them helps you configure appropriate expiry windows.

| Token type | Claim | Lifetime | Purpose |
|---|---|---|---|
| Access token | `token_type: "access"` | 15 min (default) | Authorises regular API requests |
| Refresh token | _(opaque, DB-backed)_ | 7 days (default) | Exchanges for new access/refresh pair |
| Challenge token | `token_type: "challenge"` | 5 min | Carries context during MFA at login |
| Enrollment token | `token_type: "enrollment"` | 15 min | Allows access to MFA setup endpoints only |
| Step-up token | `token_type: "step_up"` | 5 min | Single-use; required for sensitive operations |

The scope middleware rejects enrollment tokens on regular endpoints and regular tokens on enrollment endpoints. Step-up tokens are consumed on first use.

---

## Audit trail

All authentication events are recorded in the `AuditEntry` table. Query them via the admin audit endpoint:

```http
GET /api/bedrock/audit?eventType=LoginFailed&from=2025-01-01&to=2025-02-01
Authorization: Bearer <admin-token>
```

Retain audit logs in accordance with your compliance requirements. Consider exporting them to a SIEM via a custom `IBedrockEventPublisher`.

---

## Sensitive operations and step-up authentication

Operations like disabling MFA and viewing recovery codes require step-up authentication — the user must re-prove possession of their second factor even though they already hold a valid access token. This prevents an attacker who steals a session from making security-critical changes.

Endpoints marked with `[RequiresStepUp]` require an `X-Step-Up-Token` header containing a valid, unused step-up JWT. The token is single-use and expires in 5 minutes.

```
1. POST /api/bedrock/step-up/initiate  →  { challengeId, method }
2. POST /api/bedrock/step-up/verify    →  { stepUpToken }
3. POST /api/bedrock/2fa/disable
   X-Step-Up-Token: <stepUpToken>
```

**Conditional step-up on account-wide actions.** `change-password` and `DELETE /account` (self-deletion)
are reachable by every account, not just MFA-enabled ones — an unconditional `[RequiresStepUp]` on either
would make them permanently unreachable for any account without MFA, since step-up itself requires MFA
to initiate. Both are instead marked `[RequiresStepUpIfMfaEnabled]`: MFA-enabled accounts must present a
step-up token exactly like any other `[RequiresStepUp]` endpoint; accounts without MFA fall back to
their existing base check (current password) unchanged. `DELETE /account` additionally now requires the
current password in its request body for every account, regardless of MFA — previously it needed nothing
but a valid access token.
