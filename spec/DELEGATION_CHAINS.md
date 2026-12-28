# Mandate Protocol — Cryptographic Sub-Delegation Chains & Privacy Extensions (v0.1.20)

This specification extends `PROTOCOL_v0.1.md` with four production-grade primitives introduced in **v0.1.20**, preserving 100% wire compatibility with `version: "0.1"` root mandates.

---

## 1. Cryptographic Sub-Delegation Chains

In multi-agent workflows, a human authorizes an **Orchestrator Agent (Agent A)**, which delegates narrower tasks to **Specialist Sub-Agents (Agent B, Agent C, …)**. Mandate Protocol v0.1.20 supports bounded sub-delegation chains with **strict mathematical attenuation** — no descendant can ever escalate privileges beyond its parent.

### 1.1 Chain Structure

```
Human (ES256 / WebAuthn Passkey)
  └─ signs Root SignedMandate (depth = 0, agentPublicKey = Key_A)
       └─ Agent A (Ed25519 Key_A) signs SignedSubMandate (depth = 1, delegatePublicKey = Key_B)
            └─ Agent B (Ed25519 Key_B) signs SignedSubMandate (depth = 2, delegatePublicKey = Key_C)
                 └─ Agent C (Ed25519 Key_C) signs SignedAgentRequest (mandateJti = SubMandate_2.jti)
```

### 1.2 Mathematical Attenuation Invariants

For every parent `P` and child `C` in the chain, the verifier MUST enforce all of the following fail-closed invariants. Any violation MUST reject with `ATTENUATION_VIOLATION`:

| Dimension | Attenuation Rule |
|-----------|------------------|
| **Lineage** | `C.parentJti == P.jti`, `C.rootJti == Root.jti`, `C.depth == P.depth + 1` |
| **Audience & Subject** | `C.aud == P.aud`, `C.sub == P.sub` |
| **Key Chaining** | `C.delegatorPublicKey == P.activeAgentKey` and valid Ed25519 signature (`INVALID_DELEGATION_SIGNATURE` on failure) |
| **Scopes** | `C.scopes ⊆ P.scopes`, non-empty, no wildcards (`*` forbidden) |
| **Targets** | `C.allowedTargets ⊆ P.allowedTargets`, non-empty, no wildcards |
| **Budget** | If `P.maxAmount` is set: `C.maxAmount <= P.maxAmount` (exact integer minor units, scale 10⁻⁶) and `C.currency == P.currency` |
| **Call Limit** | If `P.maxCalls` is set: `C.maxCalls <= P.maxCalls` |
| **Time Window** | `C.nbf >= P.nbf` (where root `nbf` defaults to `iat`), `C.exp <= P.exp`, and `C.nbf < C.exp` |
| **Policy Firewall** | `C.policy.intentHash` MUST NOT alter `P.policy.intentHash`; `C.policy.stepUpThreshold <= P.policy.stepUpThreshold`; `C.policy.allowedCountries ⊆ P.policy.allowedCountries`; every UTC hour in `C.policy.allowedUtcHours` MUST be allowed by `P.policy.allowedUtcHours` |

### 1.3 Bounded Depth & Cascading Revocation

- **Depth Bound:** Default `maxDelegationDepth = 3`. If `root.maxDelegationDepth` is set, the effective limit is `min(verifierMaxDepth, root.maxDelegationDepth)`. Setting `root.maxDelegationDepth = 0` disables sub-delegation entirely. Exceeding the bound MUST fail closed with `DELEGATION_DEPTH_EXCEEDED`.
- **Cascading Ancestor Revocation:** The verifier MUST check revocation status for **every** JTI in `[root.jti, sub_1.jti, ..., sub_k.jti]`:
  - If the root or any intermediate ancestor (`0 <= i < k`) is revoked, verification MUST fail closed with `PARENT_MANDATE_REVOKED`.
  - If the leaf sub-mandate (`i == k`) is revoked, verification MUST fail closed with `MANDATE_REVOKED`.
- **Cumulative Cross-Chain Accounting:** Every `ALLOW` decision charges `(amount, 1 call)` against **every** JTI in `[root.jti, ..., leaf.jti]`, preventing sibling sub-agents from collectively overspending a shared parent budget.

### 1.4 Chain Verification Algorithm

1. Verify root `SignedMandate` structure, `aud == expectedAudience`, trusted human key resolution (`trustedHumanKeys` or `trustedIssuers` binding), human ES256 / WebAuthn signature, root time window, and root revocation.
2. Check `subMandates.length <= effectiveMaxDepth`.
3. For each `sub` at index `i = 0 .. subMandates.length - 1`:
   1. Verify `sub.payload.delegatorPublicKey == current.activeAgentKey` and Ed25519 signature over `canonicalize(sub.payload)`.
   2. Verify all attenuation invariants against `current`.
   3. Verify `sub.payload.nbf <= now < sub.payload.exp`.
   4. Verify revocation status of `sub.payload.jti`.
   5. Advance `current` to the attenuated effective constraints.
4. If `agentRequest` is present, verify key binding (`agentPublicKey == leaf.delegatePublicKey`, `mandateJti == leaf.jti`), Ed25519 signature, timestamp skew, replay nonce, scopes, targets, policy firewall, and cumulative spend/calls across all chain ancestors.

---

## 2. Privacy-Preserving Pairwise Proof-of-Humanity (`sub`)

To prevent merchants from correlating a human across independent verifiers while preserving deterministic accountability per verifier, Mandate Protocol v0.1.20 defines pairwise pseudonymous subject identifiers:

```
sub = "did:mandate:pwh:" || BASE64URL(SHA-256("mandate-v0.1:pairwise-pwh:v1:" || canonical({ aud, key, salt? })))
```

- `key` is the normalized base64url SPKI encoding of the human's root public key.
- `aud` is the exact verifier audience URL (wildcards forbidden).
- `salt` is an optional issuer/epoch secret for rotation or unlinkability across epochs.

Properties:
1. **Deterministic per audience:** The same human produces the same `sub` for Merchant A across sessions.
2. **Unlinkable across audiences:** `sub(Human, Merchant A)` and `sub(Human, Merchant B)` are computationally unlinkable without knowledge of the human root key (and salt, if used).
3. **Verifiable binding:** A verifier or auditor holding the claimed root key can verify the derivation in constant time via `verifyPairwiseSubjectBinding`.

---

## 3. Prompt-Injection Policy Firewall & Exact Decimal Arithmetic

Optional `mandate.payload.policy` fields defend against prompt-injected agents even when the agent holds a valid delegated key:

- **Semantic Intent Binding (`intentHash`):** `SHA-256(canonical({ action, target, params }))`. If present on the mandate, `agentRequest.payload.intentHash` MUST match (`INTENT_HASH_MISMATCH`).
- **UTC Execution Window (`allowedUtcHours`):** Enforces `startHour..endHour` UTC (supporting overnight wrap-around windows such as `22..6`; rejects with `TIME_WINDOW_DENIED`).
- **Step-Up Human Approval (`stepUpThreshold`):** Requests whose amount exceeds `stepUpThreshold` MUST include `stepUpApproved: true` and a fresh human ES256 `stepUpProof` over `canonical({ mandateJti, nonce, amount, amountDecimal?, approvedAt })` signed by the trusted human key (`STEP_UP_REQUIRED`).
- **Geo-Fence (`allowedCountries`):** Enforces ISO 3166-1 alpha-2 country codes against server-observed and/or request country metadata (`GEO_DENIED`).
- **Exact Decimal Amounts (`amountDecimal` / `maxAmountDecimal`):** Parsed as integer micro-units (scale 10⁻⁶, `bigint`) to eliminate IEEE-754 floating-point drift. If both numeric and decimal string fields are present, they MUST be identical.

---

## 4. Tamper-Evident Hash-Chained Execution Receipt Ledger

Each signed `SignedExecutionReceipt` is appended to an append-only hash chain:

```
entryHash_i = BASE64URL(SHA-256(canonical({ index: i, prevHash: entryHash_{i-1}, receipt: receipt_i })))
```

with `prevHash_0 = "0".repeat(64)`. Any single-byte modification, deletion, insertion, or reordering breaks the chain at `brokenAtIndex`. Compliance bundles export both canonical JSON and a human-readable Markdown audit/chargeback defense report anchored by `chainHeadHash` and a binary SHA-256 `merkleRoot`.
