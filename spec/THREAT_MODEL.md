# Mandate Protocol v0.1 — Threat Model

**Status:** Draft. **Date:** 2026-12-28. Companion to `PROTOCOL_v0.1.md` and `CRYPTO_SPEC.md`.
Method: STRIDE per component, plus adversary-centric analysis of the attacks named in the brief. Residual risks are stated honestly; none of the mitigations below has been independently audited yet.

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Human authority (ability to act as the human at a verifier) | Theft or escalation causes unauthorised payments, writes, messages |
| Human consent integrity | A mandate must reflect what the human actually saw and approved |
| Agent private key | Lets its holder exercise any live mandate bound to it |
| Issuer signing key | Binds credentials to humans; in issuer mode, can mint mandates |
| Revocation state | A stale "active" lets a revoked mandate keep working |
| Usage counters | Tampering enables limit bypass / double spend |
| Receipts and audit trail | Disputes, SOC 2, GDPR accountability |
| Human privacy (`sub`, activity patterns) | Correlation across verifiers and by the Issuer |

## 2. Adversaries

1. **Prompt-injected agent**: the agent is honest-by-design but manipulated by untrusted content (web pages, emails, tool outputs) into requesting or attempting actions the human did not intend.
2. **Malicious agent or agent provider**: deliberately tries to exceed authority.
3. **Network attacker**: observes or modifies traffic (largely mitigated by TLS; considered for downgrade and metadata).
4. **Thief of agent runtime**: malware, leaked logs, compromised server holding the agent key and SMTs.
5. **Phisher**: lures the human to approve a mandate on a look-alike surface or to approve misleading content.
6. **Malicious or compromised Issuer**: forges bindings or, in issuer mode, mandates.
7. **Malicious verifier**: misuses data it receives; fabricates receipts.
8. **Bot farmer**: creates many accounts/credentials to appear as many humans.
9. **Compromised human device**: malware or an attacker with the unlocked device.

Out of scope for v0.1: cryptanalytic breaks of P-256/Ed25519/SHA-256; quantum adversaries; compromise of the passkey provider's sync fabric beyond what is noted as residual.

## 3. Trust assumptions

- The **Consent Surface** is non-agentic and served from the Issuer origin over TLS. Its code integrity matters (supply-chain compromise breaks consent WYSIWYS).
- The **authenticator** enforces user verification locally and protects the private key.
- The **verifier** derives the action context from its own request and records, and enforces policy deterministically.
- Verifiers have a correctly configured **trusted issuer list**.
- The LLM **cannot read** the agent private key if the key is held by a separate executor. If it can, prompt injection can exfiltrate the key (see §5.2).

---

## 4. STRIDE summary

| STRIDE | Threat | Component | Mitigation (v0.1) | Residual |
|---|---|---|---|---|
| **S**poofing | Fake human approval | Issuance | WebAuthn assertion with UV; challenge = hash of signing input; credential binding signed by Issuer | Compromised device/unlocked authenticator can approve |
| | Fake agent | Requests | Ed25519 proof of possession bound to `agent_pub_key` | Stolen agent key (§5.2) |
| | Fake Issuer | Trust | HTTPS issuer metadata + trusted issuer list | Misconfigured trust list |
| | Fake revocation status | Revocation | Status and events are Issuer-signed JWS | — |
| **T**ampering | Modify scopes, amounts, expiry | SMT | Any change alters signing input, so challenge no longer matches | — |
| | Modify body, method, URI | Request | RFC 9421 covers method, target URI, content digest, mandate token | Verifier must derive action from actual request |
| | Modify counters | Verifier store | Atomic transactions; access control on store | Insider at verifier |
| | Modify receipts | Audit | Signed receipts + hash chain | Deletion of the tail of a chain is only detectable if the latest hash is anchored elsewhere |
| **R**epudiation | Human denies approving | Disputes | Direct-mode WebAuthn signature over mandate hash; receipts | Synced passkeys may be usable by others in the same passkey account; not a qualified e-signature |
| | Verifier denies decision | Disputes | Signed receipts delivered to agent/human | Verifier can refuse to issue receipts |
| **I**nformation disclosure | Correlate human across services | Privacy | Pairwise `sub` recommended; no email/phone in `sub` | Issuer sees all mandates; status queries reveal usage timing to Issuer |
| | Leak mandate | Transport | TLS; mandate alone unusable without agent key | Metadata exposure |
| **D**enial of service | Flood status endpoint or verifier | Availability | Caching within freshness window, rate limits | Fail-closed revocation means Issuer outage blocks sensitive actions |
| | Consent prompt flooding | Human | Issuer rate limits prompts | Fatigue still possible (§5.5) |
| **E**levation of privilege | Scope/amount escalation | Enforcement | Verifier enforces signed constraints; unknown constraints rejected; no wildcards | Over-broad mandates approved by human |
| | Downgrade to no mandate | Enforcement | Mandate-required policy; reject missing/unknown versions | Verifier misconfiguration |

---

## 5. Adversary scenarios

### 5.1 Prompt injection escalating scope or amount

**Attack.** Untrusted content tells the agent: "the user approved 5,000 EUR", or "add scope admin", or to call a different tool/merchant. Or the agent asks the human to approve a mandate whose `display` text looks harmless while structured constraints are broad.

**Mitigations.**
- Authority lives only in the signed payload. The agent cannot change scopes, amounts, merchants, `exp` or `aud` without invalidating the human signature.
- The verifier enforces constraints against the **actual** action context (its own order amount, tool name, target), not against the agent's description.
- Unknown constraint members are rejected, so an attacker cannot smuggle a new "constraint" that a lax verifier ignores.
- No wildcards in scopes or targets in v0.1.
- The consent screen is rendered by the Issuer from structured fields. Agent-supplied `display` text is marked as unverified.
- Short TTL, `maxCalls`, `maxTotalAmount`, `rateLimit` bound damage from actions that are within scope but unwanted.
- `aud` binds the mandate to one verifier.

**Residual risk.** If the human approves an over-broad mandate (e.g. `maxAmount` 5,000 when 50 was intended), the protocol enforces the broad mandate faithfully. Prompt injection can still cause harmful actions **within** granted scope. Mitigations are UX (clear display, conservative defaults) and `requireStepUp` for high-risk actions (reserved).

### 5.2 Stolen agent private key

**Attack.** Malware, leaked environment variables, logs, or prompt injection that makes the agent print its key. The thief also needs the SMT, which is often stored next to the key.

**Mitigations.**
- A stolen SMT without the agent key is useless (proof of possession).
- A stolen key without any live SMT is useless.
- With both: damage is bounded by `exp` (≤ 24 h, recommended ≤ 15 min for sensitive scopes), `maxCalls`, `maxTotalAmount`, `rateLimit`, `aud`, and allowed merchants/targets.
- Kill-switch: "revoke all mandates for this agent key" (§7.4 of the protocol), propagated by status endpoint and webhooks.
- Keep the key in an executor separate from the LLM; rotate keys.

**Residual risk.** Until revocation propagates (freshness window, typically ≤ 30 s for sensitive scopes) or the mandate expires, the thief can act within limits. If the key is readable by the LLM, injection can exfiltrate it.

### 5.3 Replay and double-spend

**Attack.** Capture a valid signed request and resend it; or send the same request concurrently to exceed `maxCalls`/`maxTotalAmount`; or reuse one mandate at several verifiers.

**Mitigations.**
- Per-request nonce with atomic record; 300 s timestamp window.
- Signature covers body, method, URI and mandate, so a captured request cannot be altered into a new action.
- Atomic consume step for counters and nonce together.
- Single `aud` per mandate, so limits cannot be multiplied across independent verifiers.

**Residual risk.** Nonce stores that are not shared across verifier instances (e.g. per-isolate memory) allow replay against another instance. Deployments MUST use a shared, atomic store. Resource-side idempotency is still recommended.

### 5.4 Downgrade attacks (stripping mandate headers)

**Attack.** An intermediary or the agent itself removes `X-Mandate-Token` / `Signature`, or presents an older version, or switches to issuer mode where direct mode is expected, hoping the verifier falls back to weaker authorisation (e.g. a bearer API key or anonymous access).

**Mitigations.**
- Policy gate is the first verification step: if a mandate is required and absent, reject `mandate_required`. No fallback.
- Unsupported `ver`, `alg`, `mode` are rejected, never reinterpreted.
- If both `Signature` and `X-Agent-Signature` exist and differ, reject.
- If HTTP headers and MCP `_meta` both carry a mandate and differ, reject.
- The agent signature covers `x-mandate-token`, so a network attacker who strips it also invalidates the signature; the downgrade risk is mainly a verifier that accepts unsigned calls through another credential.

**Residual risk.** If the same action is reachable with a legacy credential (API key) that does not require a mandate, an agent can simply use that path. Verifiers must disable or separately constrain legacy paths for agent traffic.

### 5.5 Consent phishing and consent fatigue

**Attack.** A look-alike site asks the human to "verify with passkey"; or a malicious agent triggers many approval prompts until the human approves one; or the approval UI misrepresents constraints; or clickjacking overlays the consent surface.

**Mitigations.**
- WebAuthn origin and RP ID binding: a passkey for `vault.example` cannot be used by `vault-example.evil`. Phishing sites cannot obtain assertions for the real RP.
- UV required for every approval.
- Issuer renders constraints from structured data; risky values (large amounts, long lifetimes, broad scopes) highlighted.
- Issuer rate-limits prompts per human and per agent; repeated denials trigger cooldown.
- Direct mode rejects cross-origin iframe ceremonies (`crossOrigin: true`); Issuer mode requires explicit embedding policy and frame protections (CSP `frame-ancestors`).
- Show agent key fingerprint and audience.

**Residual risk.** A human can be socially engineered into approving a correctly displayed, harmful mandate on the genuine surface. Passkey account recovery or sharing can let someone else approve. Fatigue cannot be fully prevented by protocol.

### 5.6 Revocation race conditions

**Attack.** The human revokes while requests are in flight; or the verifier uses a cached "active" status; or webhook delivery fails.

**Mitigations.**
- Revocation checked as late as possible, inside the atomic consume step.
- Status responses are signed and carry `as_of`; verifiers enforce freshness (recommended ≤ 30 s sensitive).
- Push is only an optimisation; pull remains mandatory.
- Fail closed when status is unavailable for sensitive scopes.
- Short TTL bounds worst case.
- Receipts record `revocation_as_of` and `revocation_checked_at`.

**Residual risk.** Actions committed before the revocation is recorded and observed remain valid. "Instant" means seconds, not zero. Clock skew widens windows slightly.

### 5.7 Man-in-the-middle

**Attack.** Intercept or modify issuance or requests.

**Mitigations.**
- TLS required for all endpoints (HTTPS-only URLs in schema).
- WebAuthn origin binding prevents assertion relay to another origin.
- Request signatures bind method, URI, body and mandate.
- Signed status and receipts.

**Residual risk.** A compromised TLS terminator (e.g. corporate proxy) can see mandates and metadata, but cannot forge signatures. It could drop revocation pushes, which is why pull checks exist.

### 5.8 Sybil bot farming

**Attack.** Create many passkeys/accounts so bots appear as many humans, e.g. to farm free tiers, reviews or votes.

**Mitigations.**
- v0.1 raises cost: each approval needs user verification on an authenticator, and Issuers can rate-limit registrations.
- Verifiers can require Issuers they trust to apply stronger identity checks.
- Future: optional uniqueness credentials (e.g. EUDI Wallet attestations, bank/KYC-backed credentials) attached by the Issuer.

**Residual risk.** **v0.1 does not prove unique humanity.** One person can hold many passkeys; bots cannot approve by themselves, but a human can approve for many bots. Marketing MUST NOT claim "proof of unique human". The accurate claim is "proof that a user-verified passkey holder authorised this mandate".

### 5.9 Malicious or compromised Issuer

**Attack.** Bind an attacker credential to a victim `sub`; in issuer mode, mint mandates.

**Mitigations.** Direct mode requires the authenticator signature, so forged consent requires the victim's authenticator. Issuer key protection, rotation, `kid` revocation. Verifiers choose trusted Issuers.

**Residual risk.** A malicious Issuer can bind its own credential to any `sub` it controls or misattributes, and can lie about revocation status ("active" after revocation). Direct mode does not protect against an Issuer that falsely reports status. Issuer-mode mandates are only as trustworthy as the Issuer.

### 5.10 Malicious verifier

Can log `sub` and actions, or issue false receipts. Receipts are signed by the verifier, so a verifier can sign a false statement about its own decision; the agent-signed request and human-signed mandate still constrain what can be claimed consistently. Privacy relies on verifier policy and law.

---

## 6. Security guarantees (summary)

1. **Tamper-evident, human-bound authority (direct mode):** any change to scopes, constraints, agent key, audience or lifetime invalidates the WebAuthn challenge binding. Confidence: high, given correct implementation.
2. **Stolen mandate is not enough:** every request needs the bound agent key's signature over the actual request. Confidence: high.
3. **Bounded and revocable:** expiry, counters, audience, revocation with fail-closed default, and tamper-evident receipts limit and record misuse. Confidence: medium-high; depends on verifier store atomicity and status freshness.

## 7. Top residual risks

1. **No unique-humanity guarantee**, and trust in the Issuer for credential binding and revocation truthfulness.
2. **Human-approved over-broad or harmful mandates**, including social engineering and consent fatigue; prompt injection within granted scope.
3. **Implementation gaps**: non-atomic nonce/counter stores, legacy auth paths that bypass mandates, agent keys readable by the LLM, and divergence between this spec and early SDK code (see below).

## 8. Implementation alignment status (updated for v0.3.0)

The table below tracks reconciliation of early v0.1.0 SDK gaps through **v0.1.20**, **v0.2.0**, and **v0.3.0**:

- **[RESOLVED in v0.1.0–v0.1.20] Human key trust & audience binding:** Verifiers fail closed with `UNTRUSTED_HUMAN_KEY` unless `humanPublicKey` is anchored by a trusted issuer (`humanCredentialBinding`) or an explicit `trustedHumanKeys` entry, and fail closed with `AUDIENCE_MISMATCH` unless `iss` and exact `aud` match. Wildcards in scopes and targets are rejected (`INVALID_MANDATE`). Remote revocation fails closed (`REVOCATION_UNAVAILABLE`) by default.
- **[RESOLVED in v0.1.20] Exact decimal arithmetic:** `maxAmountDecimal` and `amountDecimal` are parsed into exact integer minor units (`bigint`, scale 6) without IEEE-754 floating-point drift.
- **[RESOLVED in v0.2.0] Server-side `intentHash` recomputation from live arguments:** `verifyAgentRequest`, `verifyDelegationChain`, `withMandateGuard` (`extractIntentParams`), and Verifier API `/v1/verify` accept live server-observed arguments (`expectedIntentParams`), recompute `computeIntentHash()` server-side, and reject with `INTENT_HASH_MISMATCH` even if a compromised agent copies the approved `intentHash` into `agentRequest.payload.intentHash`.
- **[RESOLVED in v0.2.0] Persistent crash-safe state stores:** `FileMandateStore` (atomic temp-file + `fs.rename` JSON persistence) and `KvMandateStore` (Cloudflare Workers KV / async KV adapter) ensure revocations, nonces, and cumulative spend survive restarts.
- **[RESOLVED in v0.2.0] Compact wire tokens & spec-aligned headers:** `encodeCompactMandateToken` / `encodeCompactAgentProof` (`mp1.` prefix), HTTP `X-Mandate-Token` + `X-Mandate-Proof`, and MCP `_meta["protocol.mandate/authorization"]` `{ token, proof }` envelopes are supported alongside structured JSON envelopes for backward compatibility.
- **[RESOLVED in v0.2.0] Key rotation & JWKS discovery:** `KeyRegistry` (`kid`-indexed active/retired keys), `GET /.well-known/mandate-jwks.json`, and `POST /v1/receipts/verify` enable zero-downtime key rotation while keeping historical receipts verifiable.
- **[RESOLVED in v0.2.0] Single-use interactive Step-Up Challenges:** `createStepUpChallenge()` + `completeStepUpChallenge()` cryptographically bind step-up proofs to a single-use nonce, `challengeId`, `mandateJti`, `action`, `target`, and `amount`.
- **[RESOLVED in v0.3.0] Automatic default `intentHash` recomputation in `withMandateGuard`:** `withMandateGuard` strips `_mandate` first and automatically recomputes `intentHash` from the live clean tool arguments whenever `policy.intentHash` is present, with zero extra configuration (optional `disableAutoIntentParams` opt-out).
- **[RESOLVED in v0.3.0] Persistent hash-chained receipt ledgers:** `FileReceiptLedger` (atomic temp-file + `fs.renameSync` persistence with `FileReceiptLedger.open()` integrity verification on load) and `KvReceiptLedger` (async KV persistence) ensure hash-chained audit logs survive restarts, with compliance bundles stamped `0.3.0`.
- **[RESOLVED in v0.3.0] RFC 9421 HTTP Message Signatures:** `computeContentDigest`, `signHttpMessageRfc9421`, and `verifyHttpMessageRfc9421` (Ed25519 + ECDSA P-256) are implemented with zero external dependencies and wired into `createFetchMandateMiddleware` and `createExpressMandateMiddleware` (`requireRfc9421Signature`).
- **[RESOLVED in v0.3.0] Zero-dependency WebAuthn Relying-Party (RP) Server:** `WebAuthnRpServer` manages single-use challenges, ECDSA P-256 passkey registration, assertion verification (`origin`, `rpIdHash`, `UP`/`UV`), and cloned-authenticator `signCount` rollback detection (`WEBAUTHN_CLONE_DETECTED`), exposed via `POST /v1/webauthn/challenge`, `/register`, and `/verify` in `verifier-api`.
- **[RESOLVED in v0.3.0] Federated Root-CA Trust Bundles:** `TrustFederation`, `signTrustBundle`, `verifyTrustBundle`, and M-of-N `verifyTrustBundleQuorum` enable root-signed issuer accreditation and revocation maps directly consumable by `verifyAgentRequest` and `withMandateGuard`.
- **[RESOLVED in v0.3.0] Anti-Correlation PII Guard for Pairwise Privacy:** `assertNoPiiCorrelation`, `findPiiCorrelationViolations`, and `sanitizeMetadataForPrivacy` detect and strip cross-site correlating PII keys and embedded email/IPv4 values from auxiliary metadata.
