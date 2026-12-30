# Crestacle.Bedrock.Redis

Redis-backed `IBedrockCache` implementation for [Crestacle.Bedrock](https://github.com/crestacle/bedrock).

## Installation

```bash
dotnet add package Crestacle.Bedrock.Redis
```

## Usage

Call `WithRedisCache` on the builder returned by `AddBedrockAspNetCore`:

```csharp
// Option A — pass a connection string (connection opened lazily at first use)
builder.Services
    .AddBedrockEntityFramework<AppDbContext>()
    .AddBedrockAspNetCore(opts => { ... })
    .WithRedisCache("localhost:6379")
    .AddBedrockControllers();

// Option B — pass a pre-created IConnectionMultiplexer (share with other Redis users)
var redis = await ConnectionMultiplexer.ConnectAsync("localhost:6379");
builder.Services
    .AddBedrockAspNetCore(opts => { ... })
    .WithRedisCache(redis);
```

`WithRedisCache` replaces the default in-memory `IBedrockCache` with `RedisBedrockCache`,
distributing all Bedrock cache entries (JTI revocation, OTP rate limits, session locks, TOTP
replay prevention) across every pod connected to the same Redis instance.

## Cache keys

| Prefix | Description |
|---|---|
| `Bedrock:revoked:{jti}` | Revoked JWT JTI blacklist entries |
| `Bedrock:ip-fail:{ipBlock}` | Failed login attempt counters per IP block |
| `Bedrock:ip-fail-lock:{ipBlock}` | Distributed lock serializing the ip-fail counter's read-increment-write |
| `Bedrock:ipblock:{userId}` | Last-seen IP block per user, for rapid-IP-change anomaly detection |
| `Bedrock:otp-send-count:{userId}:{purpose}` | OTP send-rate-limit windows |
| `Bedrock:otp-send-lock:{userId}:{purpose}` | Distributed lock serializing the OTP send counter's read-increment-write |
| `Bedrock:stepup-attempt-count:{challengeId}` | Step-up (OTP/TOTP) verification attempt counters per challenge |
| `Bedrock:stepup-attempt-lock:{challengeId}` | Distributed lock serializing the step-up attempt counter |
| `Bedrock:totp-used:{userId}:{code}` | TOTP replay-prevention nonces (already-used codes) |
| `Bedrock:totp-verify-lock:{userId}:{code}` | Distributed lock serializing the TOTP anti-replay check-then-set |
| `Bedrock:session-create-lock:{userId}` | Distributed lock for atomic session/refresh-token issuance |
| `Bedrock:passkey-reg:{userId}` | Pending WebAuthn registration options (FIDO2 challenge) |
| `Bedrock:passkey-auth:{challengeKey}` | Pending WebAuthn authentication options (FIDO2 challenge) |
| `Bedrock:claims:{tenantId}:{userId}` | Cached enricher claims (when `WithClaimsEnricherCache` is used) |
| `Bedrock:roles:{tenantId}:{userId}` | Cached enricher roles (when `WithClaimsEnricherCache` is used) |
| `Bedrock:health-probe` | Cache health-check probe key |

## Documentation

- [Redis integration guide](../../docs/integrations/redis.md) — when to use Redis, setup options, and cache key reference
