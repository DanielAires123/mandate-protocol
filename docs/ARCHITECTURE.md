# Mandate Protocol Architecture (v0.1.20)

This document describes how the pieces of Mandate Protocol fit together, from the human's passkey approval to the audit ledger a verifier keeps afterwards.

## Overview

A **mandate** is a signed, scoped, time-bounded and revocable permission that a human grants to an AI agent. The agent proves possession of its own key on every request, and the server that performs the action (an MCP tool, an HTTP API) verifies the whole chain before any side effect and records a signed receipt.

v0.1.20 adds four primitives on top of the v0.1 core, without changing the wire `version` string (`"0.1"`):

1. **Pairwise privacy subjects** (`did:mandate:pwh:…`) so the same human is not correlatable across verifiers.
2. **Sub-delegation chains** (`SignedSubMandate`) with strict attenuation, so an orchestrator agent can hand a narrower mandate to a specialist sub-agent.
3. **Policy firewall** (`intentHash`, UTC hour windows, step-up threshold, allowed countries) and exact decimal amounts.
4. **Hash-chained receipt ledger** with Markdown/JSON compliance export.

## Flow

```mermaid
flowchart TD
    H["Human Passkey<br/>(WebAuthn / ECDSA P-256, ES256)"]
    P["Pairwise Privacy sub<br/>did:mandate:pwh:… per audience"]
    R["Root Mandate<br/>scopes, targets, budget, expiry<br/>bound to Orchestrator Agent A key"]
    A["Orchestrator Agent A<br/>(Ed25519)"]
    S["Attenuated Sub-Mandate Chain<br/>Agent A → Specialist B → …<br/>scopes ⊆ parent, budget ≤ parent, exp ≤ parent"]
    B["Specialist Sub-Agent B<br/>signs each request (nonce, action, amount, intentHash)"]
    G["MCP Guard & Policy Firewall<br/>trusted human key, audience, chain signatures,<br/>attenuation, intentHash, time window, step-up,<br/>replay nonce, revocation (incl. ancestors)"]
    X["Protected MCP tool / API<br/>side effect runs only on ALLOW"]
    L["Hash-Chained Execution Receipt Ledger<br/>signed ALLOW/DENY receipts → entryHash chain → Merkle root"]
    C["Compliance bundle<br/>Markdown + JSON export"]
    K["Kill-switch<br/>revoke root jti → cascades to all descendants"]

    H --> P --> R
    H -- "ES256 signature" --> R
    R --> A --> S --> B
    B -- "MCP _meta protocol.mandate/authorization" --> G
    G -- "ALLOW" --> X
    G -- "signed receipt (ALLOW or DENY)" --> L
    X --> L
    L --> C
    K -. "PARENT_MANDATE_REVOKED" .-> G
```

## Components

| Component | Location | Role |
|---|---|---|
| Protocol spec | `spec/PROTOCOL_v0.1.md`, `spec/DELEGATION_CHAINS.md` | Wire format, verification rules, attenuation invariants, error codes |
| Crypto spec & vectors | `spec/CRYPTO_SPEC.md`, `spec/test-vectors/` | Canonical JSON, ES256/Ed25519 encodings, independently verifiable test vectors |
| SDK | `packages/sdk-ts` | Issue, sign, delegate, verify mandates and chains; privacy subjects; policy firewall; receipt ledger |
| MCP middleware | `packages/mcp-middleware` | `withMandateGuard` for MCP tools, plus Fetch and Express HTTP middleware |
| Verifier API | `packages/verifier-api` | HTTP service (Node and Cloudflare Workers): `/v1/verify`, `/v1/verify-chain`, `/v1/revoke`, `/v1/ledger`, `/v1/ledger/verify`, `/v1/receipts` |
| CLI | `packages/cli` | `mandate` binary: `keygen`, `pairwise-sub`, `issue`, `delegate`, `sign-request`, `verify`, `inspect` |
| Mandate Studio | `apps/demo` | Browser app: mandate signing, Delegation DAG, Red Team Attack Lab, Forensic Ledger, wire inspector, URL-hash sharing |
| Examples | `examples/` | Runnable Node scripts for multi-agent delegation and the MCP payment guard |

## Verification pipeline

For a request carrying a root mandate, an optional sub-mandate chain and a signed agent request, the verifier checks, in a fail-closed manner:

1. **Structure.** Well-formed payloads, no wildcards in scopes, targets or audience.
2. **Human trust.** The embedded human public key must match a pinned trusted key for the `sub`, or an issuer-signed credential binding from a trusted issuer.
3. **Human signature.** ES256 over the canonical root payload (or a WebAuthn assertion).
4. **Audience.** `aud` must equal the verifier's configured audience.
5. **Chain.** Each sub-mandate is signed by the parent's active agent key, links by `parentJti`/`rootJti`/`depth`, stays within the depth bound, and is attenuated on every dimension (scopes, targets, budget, currency, calls, time window, policy). Violations return `ATTENUATION_VIOLATION` or `DELEGATION_DEPTH_EXCEEDED`.
6. **Agent request.** Signed by the leaf agent key, fresh timestamp, unused nonce, `mandateJti` equal to the leaf.
7. **Constraints.** Scope, target, amount, currency and call limits against the effective (most attenuated) constraints.
8. **Policy firewall.** `intentHash` match, UTC hour window, step-up proof above the threshold, allowed countries.
9. **Revocation.** Every JTI in the chain is checked; a revoked ancestor returns `PARENT_MANDATE_REVOKED`. If revocation status cannot be determined, verification fails closed.
10. **Receipt.** Optionally, an Ed25519-signed execution receipt for the ALLOW or DENY decision, appended to the hash-chained ledger.

## Comparison

This table compares approaches at the level of what each is designed to do. It is not a security evaluation of any specific product.

| Capability | Mandate Protocol | OAuth 2.0 access tokens | Static API keys | Payment-rail-only protocols (e.g. agent payment mandates) | Biometric hardware orbs |
|---|---|---|---|---|---|
| Human approves specific scopes, limits and expiry | Yes, signed mandate | Partly: scopes and consent screens, usually not amount/target limits | No | Yes, for payment intents | Proves a person is present/unique, not what they authorized |
| Binds permission to a specific agent key | Yes (agent signs every request) | Usually bearer tokens (DPoP/mTLS optional) | No (bearer secret) | Depends on implementation | No |
| Multi-hop sub-delegation with enforced attenuation | Yes, `SignedSubMandate` chains | Token exchange (RFC 8693) can narrow scope; attenuation rules are not standardized for budgets/targets | No | Not the primary focus | No |
| Works for non-payment actions (MCP tools, APIs) | Yes | Yes | Yes | Focused on payments/commerce | No |
| Prompt-injection policy binding (`intentHash`) | Yes, optional | No | No | Payment intent is signed, scope varies | No |
| Instant per-mandate revocation / kill-switch | Yes, fails closed | Token revocation (RFC 7009) / introspection | Rotate the key | Depends on implementation | No |
| Signed allow/deny receipts and tamper-evident ledger | Yes | Not built in | Not built in | Varies | No |
| Pairwise pseudonymous subject per verifier | Yes, `did:mandate:pwh:…` | Pairwise subject identifiers exist in OIDC | No | Varies | Typically a single global identifier |
| Requires special hardware | No, uses platform passkeys | No | No | No | Yes |
| Maturity | Draft v0.1, not audited | Widely deployed standard | Ubiquitous | Emerging | Deployed by specific vendors |

Mandate Protocol is complementary to OAuth 2.0: an OAuth deployment can carry or sit beside mandates, and mandates add per-action agent binding, budget/target constraints, attenuation across agent hops, and signed receipts.

## v0.5.0 Additions: Adapters, Phone Wallet & Merchant API

- **Agent Framework Adapters (`packages/agent-adapters` & `packages/sdk-py/mandate_protocol/adapters/`):** Thin, zero-lock-in wrappers that translate OpenAI tool calls, Anthropic `tool_use` blocks, LangChain tools, and official MCP TypeScript / Python FastMCP handlers into standard Mandate verification + signed execution receipts.
- **Mandate Wallet PWA (`apps/wallet`):** An offline-first Progressive Web App running on the user's phone with non-extractable Web Crypto keys in IndexedDB, WebAuthn passkey protection, QR-code pass sharing to agents, and 1-tap revocation.
- **Merchant Observability API (`packages/verifier-api`):** Exposes `GET /v1/merchant/receipts`, `GET /v1/merchant/stats`, and `GET /v1/merchant/events` (SSE) alongside optional `merchantApiKey` Bearer authentication so merchants and MCP servers can monitor live mandated traffic, denials, and spend.
- **Recurring & Multi-Currency FX Budgets (`packages/sdk-ts/src/fx.ts`, `policy.ts`):** Calendar-period spend tracking (`daily`/`weekly`/`monthly`) persisted in all three stores, paired with signed FX rate tables using exact `bigint` ceiling conversion so cross-currency limits fail closed without rounding leakage.
