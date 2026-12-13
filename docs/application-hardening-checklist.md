# Application hardening checklist

This is a checklist for applications built on `Crestacle.Bedrock` + `Crestacle.Sentinel`, following the
same Clean Architecture shape (`*.Domain` / `*.Application` / `*.Infrastructure` / `*.WebApi`, a
React/Vite frontend) used across the Crestacle product family — currently: OMNI HMS, Agrovet, Asset
Aide, Bursary, Hiaca, Ledgerline, Orbit.

It exists because a 2026-12 external penetration test against a production OMNI HMS instance found 74
findings, and re-auditing them against OMNI's own source turned up a pattern worth generalizing: **every
finding that was a bug in Bedrock or Sentinel itself got fixed once, in this repo, and every consumer
gets it automatically on the next NuGet bump.** The findings that *didn't* generalize that way were bugs
in OMNI's own `Application`/`WebApi`/frontend code — code no other product shares, written independently
by each product against the same conventions. Those can exist, or not, in any other product in this
family, entirely independently of whether OMNI has fixed its own copy. This document is the generalized
form of that second category: a set of questions to ask your own codebase, not a list of OMNI's answers
to copy.

**What this document is not:**
- Not a replacement for [`security.md`](security.md) — that document is what *Bedrock itself* guarantees
  you (password hashing, lockout, rate limiting, token handling) and what you must configure correctly
  to get it. This document is about the code *you* write on top of Bedrock/Sentinel, which the library
  cannot audit or guarantee for you.
- Not a list of fixes to apply uniformly. Several items below (most importantly, object-level ownership
  checks) have a genuinely different correct answer depending on your product's domain and tenancy
  model. Where that's true, this document says so explicitly and gives you the question to answer, not
  an answer.
- Not a substitute for an actual penetration test before go-live. Use this to close the gaps a code
  review can find; still get a real one (see `security.md`'s production checklist).

**How to use it:** work through each section against your own repo. Where a section links to "OMNI's
resolution," that's one worked example of how a specific product reasoned about a specific question —
read it for the reasoning, not for the conclusion. Where you decide something genuinely needs no change
for your product (the way OMNI decided for object-level ownership), **record that decision somewhere
durable** (your repo's own gap-tracking doc, or a `design.md` alongside wherever you track hardening
work) with the reasoning, the same way OMNI's roadmap does — a decision with no recorded reasoning looks
identical to an oversight six months later.

---

## 0. Library version currency

Before auditing your own code, confirm you're not chasing a bug that's already fixed upstream.

- Check your `*.csproj`/`Directory.Packages.props` pinned version of `Crestacle.Bedrock.*` /
  `Crestacle.Sentinel.*` against the latest published version.
- Check [`pentest-hardening-plan.md`](pentest-hardening-plan.md) and [`quality-roadmap.md`](quality-roadmap.md)
  for what's been fixed since your pinned version — both documents name the exact commit/version each fix
  landed in.
- **This single check closes more real vulnerabilities, faster, than anything else in this
  document.** The OMNI pentest's most consequential finding wasn't a code defect at all — it was that
  the *deployed* instance was one NuGet version behind a hardening pass that had already shipped,
  upstream, days earlier. If your production deployment's Bedrock/Sentinel version is stale, that's
  almost certainly your highest-leverage fix, and it's a deploy, not development.

---

## 1. Authorization is opt-in, not opt-out — audit for the gap, and close it structurally

Every `Crestacle.Sentinel`-protected action needs an explicit `[MustHavePermission(Feature, Action)]` (or
deliberate `[AllowAnonymous]`). There is no global fallback policy requiring authentication by default in
this stack as shipped — a new controller action that forgets the attribute is unauthenticated by
construction, not because anything is broken, but because nothing requires it to opt in to being
protected.

- **Audit:** grep every controller action for the presence of `[MustHavePermission]` or
  `[AllowAnonymous]`. Any action with neither is a live gap today, not a future risk.
- **Structural fix, recommended for every consuming `WebApi` project regardless of audit outcome:** add
  a `FallbackPolicy` in `Program.cs`/`AddAuthorization(...)` requiring an authenticated user by default,
  so a future controller that forgets the attribute fails closed instead of open. This is defense in
  depth — it does not replace the per-action permission checks, it backstops the case where one was
  never added.
- Pay particular attention to **SignalR/WebSocket hubs** — they do not inherit the same per-action
  attribute convention MVC controllers do, and `MapHub<T>(...).RequireAuthorization()` only enforces
  "has a valid token," not any role/permission. If your product has a real-time hub, check its
  `OnConnectedAsync`/method-level authorization explicitly — this is exactly the shape of gap the OMNI
  pentest found in its queue-management hub: REST endpoints for the same feature were correctly
  permission-gated, the hub was not, because hub authorization isn't the same code path and isn't
  checked by the same review habit.

---

## 2. Object-level ownership checks (BOLA) — a decision, not a default

**This is the question every product in this family needs to answer independently, and the answer is
not the same for all of them.**

The question: once a user is authenticated and holds the right role/permission for an action, can they
act on *any* resource of that type, or only resources they're specifically entitled to (their own
account, their assigned customer/patient/case, their own branch)? A permission check alone (`can this
role update an X?`) says nothing about *which* X — a client-supplied id in the route or body is, by
default, trusted. If nothing checks it against the caller's actual entitlement, any authenticated holder
of the right role can act on every resource of that type in the system.

**OMNI's resolution, for context on how to reason about this, not as a template answer:** OMNI is a
single-tenant, single-facility, on-premises hospital system. The pentest found that any Doctor or
Nurse-role account could read and write any patient's clinical record regardless of assignment — no
"assigned clinician" concept existed in the domain at all. After explicit human review, OMNI decided
**not** to build a blocking ownership-check filter: in a small hospital, a clinician legitimately may
need to cover any patient (walk-in, emergency, shift handover), and a hard per-patient check would risk
blocking real care for a benefit this deployment shape doesn't actually need. OMNI closed this by making
every clinical read/write **fully attributable** (wiring up previously-unused audit logging — see §3)
instead of denying access. That is a considered trade of access-control for traceability, made
explicitly, for one specific domain and tenancy shape.

**Why this will not transfer to every sibling product:** any product with real multi-tenancy (separate
customers/organizations who must never see each other's data) or an inherently adversarial-insider model
(financial accounts, asset custody, anything where "any authenticated staff member" is not an acceptable
blast radius for a single compromised credential) needs the *opposite* answer — a real, enforced
ownership/tenant check, not an audit-only one. `Crestacle.Sentinel` already has first-class multi-tenant
support (`ITenantContext`, tenant-scoped roles and audit) for exactly this case — if your product is
multi-tenant, confirm every entity repository/query actually filters by `ITenantContext.TenantId` and
that `TenantId` can never resolve to `null` by accident (a documented single-tenant convention in
Sentinel that a genuinely multi-tenant host must not fall into unintentionally).

- **Audit, regardless of which answer your product needs:** for every "detail" or "mutate a specific
  resource" endpoint whose id comes from the client (route segment or body), trace whether anything
  checks that id against the caller's actual entitlement — tenant, assigned customer/case, account
  ownership, branch — or whether a valid permission claim alone is sufficient to reach any resource of
  that type.
- **Decide, explicitly, per product:** does this domain need a real ownership/tenant check, or is
  audit-only traceability the right trade for this deployment shape? Record the decision and reasoning.
- **If you need the enforcement version:** build it as a reusable `IAsyncActionFilter`/MediatR pipeline
  behavior validating the resource id against the caller's entitlement, applied once, not re-implemented
  per handler. (OMNI already has one such filter for facility-level scoping —
  `EnforceFacilityScopeAttribute` — as a model for the shape, even though OMNI didn't end up extending it
  to the patient level.)
- **A mechanical prerequisite to check for regardless of the decision above:** some command handlers may
  not even receive the resource's parent/owner id from the route at all (only the sub-resource's own id)
  — if so, there's nothing to check against even in principle, and nothing to log it against either.
  Fix this before either path (enforcement or audit-only) can work.

---

## 3. Audit logging on sensitive reads and writes

If your product has an audit-log mechanism (most products in this family do, via Sentinel's audit
infrastructure or an equivalent), check that it's actually *invoked* on the paths that matter, not just
present in the dependency graph.

- **Audit:** does every write handler touching sensitive domain data (financial transactions, personal
  records, account changes, anything you'd need to reconstruct "who did what" for after an incident)
  call the audit-log service? Does any *read* of similarly sensitive data get logged, or only writes?
- A common failure mode: the audit infrastructure is proven and actively used — just only for a subset
  of handlers (administrative actions, approvals) that happened to be built with it in mind from the
  start, while the domain's actual sensitive-data path (the one an attacker or insider would target) was
  never wired to it. Grep for your audit-log interface's usage and compare the handler list against your
  full command/query inventory — the gap is usually invisible until you do that comparison explicitly.
- If reads need logging too and your query handlers are numerous, prefer a cross-cutting mechanism (a
  MediatR pipeline behavior keyed off a marker interface on the sensitive queries) over hand-adding a log
  call to every handler — cheaper to keep correct as new queries are added later.

---

## 4. Input validation: bounds, not just presence

Numeric/measurement fields in domain validators commonly get a "must be positive" rule and nothing else.
For any field with a real-world plausible range (a measurement, a quantity, a duration, an amount),
check whether the upper bound is enforced too, or whether an absurd-but-technically-positive value
(a vital sign of 999, a quantity of 999999, an amount with no ceiling) is accepted and persisted. The
specific domain differs per product; the pattern — "only the trivial lower bound was ever added" — tends
to recur across validators written at different times by different people, so it's worth a full sweep
rather than a spot check.

---

## 5. Claims enrichment correctness

If your product has a custom claims enricher (populating JWT claims beyond what Bedrock issues by
default — roles, admin flags, tenant/branch context), check every method for a stubbed or
not-yet-implemented return (`Task.FromResult(Enumerable.Empty<...>())` or similar) left over from initial
scaffolding. This is easy to miss because it fails silently — the claim is simply always empty, nothing
throws, and anything gating on permission claims rather than the stubbed claim continues to work
correctly, masking the gap until something else (a future feature, an external integration) actually
reads the empty claim and gets nothing.

---

## 6. Permission re-use across differently-scoped endpoints

A permission is sometimes granted to a role for a narrow reason (populate a picker/dropdown with a list
of names) and that same permission check happens to also gate a much broader endpoint (a full
administrative collection with more fields, more rows, more sensitivity) that nobody intended to expose
to that role. This isn't a missing-check bug — the check is present and correctly enforced — it's a
scope mismatch between what the permission was created for and everywhere it's since been reused.

- **Audit:** for every permission that gates more than one endpoint, confirm every endpoint it gates is
  one you'd actually want that role to have. Pay particular attention to "lookup" permissions created to
  support a UI convenience (a dropdown, an autocomplete) — check whether the same permission also gates
  the full admin-facing version of that same resource collection.
- **Fix, when found:** don't revoke the permission (that breaks the dropdown it was built for) — split
  the narrow lookup shape from the broader collection into separately permissioned endpoints.

---

## 7. Frontend bundle and header hygiene

Low-severity individually, but consistently found across this product family's frontends because the
same build pipeline is shared:

- Strip developer comments from the production `index.html`/build output (via the build pipeline, not by
  hand) — these tend to accumulate internal hostnames, deployment runbook paths, and source file
  references over a project's life, none of which should ship to a public bundle.
  - Also: strip code comments from the `.ts` / `.tsx` output itself where the build doesn't already do
    so — the same disclosure risk applies to comments left in transpiled JS chunks, not just the HTML
    shell.
- Check CSP headers for a local-agent or internal-service URL (a print agent, a local helper process)
  disclosed both as a VITE env var *and* as a CSP directive — if one is already derivable from the
  other, only one needs to be present.
- Check for duplicate/conflicting CSP headers set by both the reverse proxy (nginx) and the application
  itself — browsers take the most restrictive, but a duplicate is a configuration-management smell worth
  resolving to one source of truth regardless.
- **Not recommended:** attempting to obfuscate the API surface itself (hiding route strings in a Vite
  SPA's own JS bundles). Every product in this family already requires real server-side authentication
  on every sensitive endpoint — that's the actual control, and it holds whether or not an attacker can
  read the route string in advance. Obfuscating a SPA's calls to its own documented REST API has a poor
  cost/benefit and isn't worth attempting.

---

## 8. Infrastructure / pre-go-live (applies per deployment, not per repo)

Generic to any VPS/cloud-hosted instance of any product in this family — repeat before every new
deployment, not just once:

- **SSH:** confirm the host's OpenSSH version is current (specifically, ≥ 9.8p1 — CVE-2024-6387
  "regreSSHion" affects earlier builds on glibc-based Linux with pre-authenticated RCE as root);
  password authentication disabled (key-only); port 22 restricted to an admin IP allowlist; fail2ban or
  equivalent installed.
- **Clock sync:** confirm NTP (`chrony`/`systemd-timesyncd`) is running and the host isn't drifted —
  multi-hour clock skew silently breaks TOTP validation windows, JWT expiry assumptions, and audit-log
  timestamp accuracy, in ways that are easy to miss until something time-sensitive starts failing
  intermittently.
- **Deployed-version currency:** re-confirm §0 against the specific host you're deploying to, not just
  against `dev` — a redeploy that doesn't actually update the running binary/package is indistinguishable
  from no redeploy at all until explicitly checked (e.g. hit a version/health endpoint, or check the
  running process's file timestamps).

---

## Provenance

Derived 2026-12-13 from a 74-finding external penetration test against a production OMNI HMS instance
(`medlinkcm.online`) and a subsequent code-level re-audit of OMNI's `dev` branch. Full findings register
and OMNI-specific remediation plan: OMNI HMS repo, `omni-api/docs/features/pentest-remediation/
roadmap.md` (not duplicated here — read it for the complete worked example this document generalizes
from, including which findings turned out to already be fixed upstream by this library before the
pentest even ran).

Recommended next step for each sibling product: work through §§1–7 against that product's own codebase
(an independent audit per repo — the whole point of this document is that passing it in one product says
nothing about any other), and §8 against each of that product's live deployments.
