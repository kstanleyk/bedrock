# Redis integration

By default Bedrock uses an in-memory cache (`MemoryBedrockCache`) for JTI blacklisting, IP rate limiting, OTP send limits, TOTP replay prevention, and session creation locks. This cache is process-local and is not shared across pods.

In multi-pod deployments you must replace it with a distributed cache, otherwise:

- A revoked token may still be accepted by other pods
- IP rate limits may not be enforced across the full fleet
- OTP send limits may be bypassed
- Distributed session creation locks will not work

The `Crestacle.Bedrock.Redis` package provides a Redis-backed `IBedrockCache` as a drop-in replacement.

---

## Install

```bash
dotnet add package Crestacle.Bedrock.Redis
```

---

## Registration

Pass a connection string:

```csharp
builder.Services
    .AddBedrockEntityFramework<AppDbContext>()
    .AddBedrockAspNetCore(opts => { ... })
    .WithRedisCache(builder.Configuration.GetConnectionString("Redis"))
    .AddBedrockControllers();
```

Or pass an existing `IConnectionMultiplexer` if you manage the Redis connection yourself:

```csharp
var redis = await ConnectionMultiplexer.ConnectAsync("localhost:6379");

builder.Services
    .AddBedrockEntityFramework<AppDbContext>()
    .AddBedrockAspNetCore(opts => { ... })
    .WithRedisCache(redis)
    .AddBedrockControllers();
```

---

## Cache key prefixes

All keys written by Bedrock use the `Bedrock:` prefix to avoid collisions with other applications sharing the same Redis instance:

| Key pattern | Purpose |
|---|---|
| `Bedrock:revoked:{jti}` | JTI blacklist (revoked tokens) |
| `Bedrock:ip-fail:{ipBlock}` | Failed login counts per `/16` IP block |
| `Bedrock:ip-fail-lock:{ipBlock}` | Distributed lock serializing the ip-fail counter's read-increment-write |
| `Bedrock:ipblock:{userId}` | Last-seen IP block per user, for rapid-IP-change anomaly detection |
| `Bedrock:otp-send-count:{userId}:{purpose}` | OTP send counts per user per purpose |
| `Bedrock:otp-send-lock:{userId}:{purpose}` | Distributed lock serializing the OTP send counter's read-increment-write |
| `Bedrock:stepup-attempt-count:{challengeId}` | Step-up (OTP/TOTP) verification attempt counts per challenge |
| `Bedrock:stepup-attempt-lock:{challengeId}` | Distributed lock serializing the step-up attempt counter |
| `Bedrock:totp-used:{userId}:{code}` | TOTP replay prevention (already-used codes) |
| `Bedrock:totp-verify-lock:{userId}:{code}` | Distributed lock serializing the TOTP anti-replay check-then-set |
| `Bedrock:session-create-lock:{userId}` | Distributed lock during session/refresh-token issuance |
| `Bedrock:passkey-reg:{userId}` | Pending WebAuthn registration options (FIDO2 challenge) |
| `Bedrock:passkey-auth:{challengeKey}` | Pending WebAuthn authentication options (FIDO2 challenge) |
| `Bedrock:claims:{tenantId}:{userId}` | Cached claims enricher results (if enabled) |
| `Bedrock:roles:{tenantId}:{userId}` | Cached role results (if enabled; populated via Sentinel) |
| `Bedrock:health-probe` | Cache health-check probe key |

---

## Single-node and development

The default in-memory cache is appropriate for:

- Single-node deployments
- Local development
- Integration tests

No configuration is required in these cases.
