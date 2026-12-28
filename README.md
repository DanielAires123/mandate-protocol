# Mandate Protocol & Mandate Studio v0.4.0

**Passkey-signed, revocable, attenuable permissions for AI agents.**

> **A digital power of attorney for AI assistants.** Instead of handing an AI your full login or card — or approving every click yourself — you sign a strict, tamper-proof permission slip with your passkey: *"This AI can spend up to €150 on flights until Friday, and nothing else."* Any service the AI talks to can check that permission without learning who you are, anything beyond it is blocked automatically, you keep an instant kill-switch, and both sides get a tamper-proof receipt of what you actually approved.

Let a person approve exactly what an agent may do — which actions, on which targets, up to what budget, until when — and let your MCP server or API verify that approval cryptographically before acting. v0.1.20 extends this to **chains of agents**: an orchestrator can hand a strictly narrower mandate to a specialist sub-agent, and no descendant can ever escalate beyond what the human granted.

[Specification](./spec/PROTOCOL_v0.1.md) · [Delegation chains & v0.1.20 extensions](./spec/DELEGATION_CHAINS.md) · [Architecture](./docs/ARCHITECTURE.md) · [Changelog](./CHANGELOG.md) · [Security model](./spec/THREAT_MODEL.md) · [Mandate Studio](./apps/demo/)

## What's new in v0.4.0

v0.4.0 adds an everyday-user experience to Mandate Studio and enterprise controls for corporate and agent-ecosystem deployments:

- **Consumer "Mandate Wallet" View in Mandate Studio.** A new **Wallet View** tab presents AI permissions as Apple-Wallet-style AI Pass cards with a live spend meter, a 1-tap **Freeze / Kill-Switch**, an Apple Pay / Face ID style incoming permission approval sheet (including Face ID Step-Up for higher amounts), and a plain-English activity feed — alongside the existing developer studio tabs.
- **M-of-N Co-Signed Mandates.** `issueCoSignedMandate` / `verifyCoSignedMandate` require `threshold` distinct trusted human ES256 co-signers (e.g. 2-of-3 of CFO, CTO, Legal) for high-value corporate treasury mandates. Duplicate `signerId`s are counted once, and fewer than `threshold` valid distinct signatures are rejected with `MULTISIG_QUORUM_NOT_MET`.
- **Sliding-Window Velocity Controls.** Optional `policy.velocity` (`{ windowSeconds, maxCallsPerWindow?, maxAmountPerWindow? }`) stops runaway agent loops from draining a valid budget in milliseconds; bursts inside `[now - windowSeconds, now]` are rejected with `VELOCITY_LIMIT_EXCEEDED`. Velocity events persist in `InMemoryMandateStore`, `FileMandateStore` and `KvMandateStore`, and sub-mandates cannot loosen a parent's velocity limits.
- **Signed Kill-Switch Webhooks.** `buildRevocationWebhookEvent`, `signMandateWebhook` and `verifyMandateWebhook` deliver real-time `mandate.revoked` push notifications signed with `X-Mandate-Webhook-Timestamp` and `X-Mandate-Webhook-Signature` (`v1=<hex-hmac-sha256>` or `ed25519=<base64url>`), with constant-time verification and replay-window enforcement. The Verifier API exposes `POST /v1/webhooks/register` and dispatches signed revocation events on `POST /v1/revoke`.
- **Native Python SDK (`packages/sdk-py`).** The `mandate-protocol` Python package (built on `cryptography`) targets LangChain, CrewAI, AutoGen and FastMCP builders: canonical JSON, pairwise `did:mandate:pwh:…` subjects, `compute_intent_hash`, Ed25519 and ES256 (P1363 + DER) signing/verification, attenuation checks and plain-English descriptions, with verified bidirectional TypeScript ↔ Python signature interoperability.

## What's new in v0.3.0

v0.3.0 closes every remaining technical gap across the SDK, middleware, and verifier API:

- **Automatic default `intentHash` recomputation in `withMandateGuard`.** Every guarded MCP tool automatically strips `_mandate` and recomputes `policy.intentHash` from the live incoming tool arguments by default — zero extra configuration needed.
- **Persistent hash-chained receipt ledgers.** `FileReceiptLedger` (atomic file writes + integrity verification on `open()`) and `KvReceiptLedger` (Cloudflare Workers KV / async KV adapter) persist tamper-evident audit trails across restarts, with `0.3.0` compliance bundle metadata.
- **RFC 9421 HTTP Message Signatures.** Zero-dependency `computeContentDigest`, `signHttpMessageRfc9421`, and `verifyHttpMessageRfc9421` (`ed25519` & `ecdsa-p256-sha256`) wired into both `createFetchMandateMiddleware` and `createExpressMandateMiddleware` (`requireRfc9421Signature`).
- **WebAuthn Relying-Party (RP) Server.** Zero-dependency `WebAuthnRpServer` with single-use challenges, ECDSA P-256 registration & assertion verification, and `signCount` clone-rollback detection (`WEBAUTHN_CLONE_DETECTED`), exposed at `POST /v1/webauthn/challenge`, `/v1/webauthn/register`, and `/v1/webauthn/verify`.
- **Federated Root-CA Trust Bundles.** `TrustFederation`, `signTrustBundle`, `verifyTrustBundle`, and M-of-N `verifyTrustBundleQuorum` distribute root-signed issuer accreditation & revocation lists directly into `trustedIssuers`.
- **Anti-Correlation PII Guard.** `assertNoPiiCorrelation` and `sanitizeMetadataForPrivacy` recursively block or strip cross-site correlating PII keys and embedded email/IPv4 values to protect pairwise `did:mandate:pwh:…` subjects.

## What's new in v0.2.0

v0.2.0 closes the four main gaps listed for v0.1.20 and makes mandates easier to read, issue and approve:

- **Live argument `intentHash` recomputation.** Verifiers can recompute the approved-intent hash from the arguments they are about to execute (`expectedIntentParams`, or `extractIntentParams` in `withMandateGuard`). A compromised agent that copies the approved `intentHash` while changing, say, the payment recipient is rejected with `INTENT_HASH_MISMATCH`.
- **Persistent state stores.** `FileMandateStore` (atomic file writes) and `KvMandateStore` (Cloudflare Workers KV or any async KV adapter) keep revocations, nonces and cumulative spend across restarts.
- **Compact `mp1.` wire tokens.** `encodeCompactMandateToken` / `encodeCompactAgentProof` produce compact tokens sent as HTTP `X-Mandate-Token` + `X-Mandate-Proof` or MCP `_meta["protocol.mandate/authorization"]` `{ token, proof }`, alongside the structured JSON envelopes.
- **`KeyRegistry` + `/.well-known/mandate-jwks.json`.** `kid`-based verifier key rotation; retired keys stay published so old receipts remain verifiable via `POST /v1/receipts/verify`.
- **Single-use `StepUpChallenge`.** `createStepUpChallenge()` / `completeStepUpChallenge()` bind a high-value human approval to one challenge, nonce, mandate, action, target and amount.
- **`describeMandate` + `MANDATE_PRESETS`.** Plain-English summaries of any mandate, and starter policies (`travelConcierge`, `shoppingAssistant`, `devopsReadOnly`, `treasuryHighSecurity`).
- **`mandate describe <file>`.** The CLI prints the plain-English summary of a mandate or sub-mandate.
- **Mandate Studio.** A live plain-English "Digital Power of Attorney" card, one-click policy presets, an interactive Passkey Step-Up approval modal, and Red Team Attack #5 (argument tampering with a reused `intentHash`).

## What's new in v0.1.20

- **Cryptographic sub-delegation chains.** Human → Orchestrator Agent A → Specialist Sub-Agent B → … Each `SignedSubMandate` is signed by the delegating agent's Ed25519 key and must be attenuated: scopes and targets are subsets, budget, call limits and expiry can only shrink, and policy can only tighten. Violations are rejected with `ATTENUATION_VIOLATION`; chains deeper than the bound are rejected with `DELEGATION_DEPTH_EXCEEDED`.
- **Cascading kill-switch.** Revoking the human's root mandate (or any ancestor) blocks every descendant with `PARENT_MANDATE_REVOKED`.
- **Pairwise privacy subjects.** `did:mandate:pwh:…` derives a deterministic, per-audience pseudonymous `sub`, so different merchants cannot correlate the same human.
- **Prompt-injection policy firewall.** Optional `policy` claims: semantic `intentHash` bound to the human-approved action, UTC execution windows, step-up threshold requiring a fresh human ES256 `stepUpProof`, and allowed countries. Amounts can be exact decimal strings, compared as integer minor units.
- **Hash-chained receipt ledger.** Every signed ALLOW/DENY receipt can be appended to an append-only `ReceiptLedger`; tampering breaks the chain. Export a Markdown + JSON compliance / chargeback bundle with chain head hash and Merkle root.
- **`mandate` CLI.** Zero-dependency command line tool for keys, pairwise subjects, issuing, delegating, signing requests, verifying and inspecting.
- **Mandate Studio.** Browser app with a live Delegation DAG, a Red Team Attack Lab, a Forensic Ledger, a wire inspector and URL-hash mandate sharing.

> **v0.1 is a draft protocol, not a standard.** A passkey approval proves that someone who can unlock a registered authenticator approved the mandate; it is not proof of unique humanity, and it is not claimed to be legally equivalent to a qualified electronic signature. The packages are not yet published to npm — use them from this repository.

## Mandate Studio

Mandate Studio (`apps/demo/`) runs entirely in the browser with real WebCrypto (ECDSA P-256, Ed25519) and optional WebAuthn passkeys:

| Tab | What it shows |
|---|---|
| **Wallet View** (v0.4.0) | Consumer "Mandate Wallet": Apple-Wallet-style AI Pass cards, live spend meter, 1-tap Freeze / Kill-Switch, Apple Pay / Face ID style approval sheet, and a plain-English activity feed |
| **Mandate Studio** | Create, sign and inspect a human mandate with policy presets and a live plain-English "Digital Power of Attorney" preview; simulate agent requests, including an interactive Passkey Step-Up approval; kill-switch vault |
| **Delegation DAG** | Live graph of Human → Agent → Sub-Agent delegation, with each hop's attenuated scopes and budget |
| **Red Team Lab** | Five live attacks — prompt injection, scope escalation, token replay, kill-switch, and argument tampering with a reused `intentHash` (v0.2.0) — and the exact error code each one triggers |
| **Forensic Ledger** | Hash-chained receipts, tamper detection (edit an entry and watch verification fail), compliance report export |
| **2-Line MCP Guard** | Code for protecting an MCP tool with `withMandateGuard` |
| **Architecture** | How consent, agent requests, verification and revocation fit together |

A **Live Wire Inspector** drawer shows the MCP `_meta` / HTTP header traffic, and mandates can be shared as a URL hash snapshot.

```bash
cd apps/demo
npm install
npm run dev      # local dev server
npm run build    # static build in apps/demo/dist
```

## Quickstart: guard an MCP tool in 2 lines

```bash
# From the root of this repository:
cd packages
npm install
npm run build
npm test
```

```ts
import { InMemoryMandateStore, ReceiptLedger } from "@mandate-protocol/sdk";
import { withMandateGuard } from "@mandate-protocol/mcp-middleware"; // Line 1

// Use a persistent store (KV, Redis, Postgres) in production.
const store = new InMemoryMandateStore();
const ledger = new ReceiptLedger();

const createCharge = withMandateGuard( // Line 2
  async (args) => {
    // Runs only if the mandate (or delegation chain) is valid, in scope, within limits,
    // matches the approved intent, and is not revoked.
    return { content: [{ type: "text", text: `Charged ${args.amount} ${args.currency}` }] };
  },
  {
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    expectedAudience: "https://billing.example.com/mcp", // this server's audience (required)
    trustedHumanKeys: {
      // sub -> the human's registered P-256 public key (base64url SPKI or PEM),
      // or configure trustedIssuers to accept issuer-signed credential bindings.
      "human:alice": "<alice-passkey-public-key>",
    },
    store,
    ledger, // optional: append every signed receipt to the hash-chained ledger
    extractAmount: (args: { amount: number; currency: string }) => args.amount,
    extractCurrency: (args: { amount: number; currency: string }) => args.currency,
    // v0.2.0: recompute policy.intentHash from the live tool arguments (optional)
    extractIntentParams: (args: { amount: number; currency: string }) => args,
    returnMcpError: true, // return an MCP error result instead of throwing
  },
);

// Register createCharge as your MCP tool handler.
// The agent sends the mandate, its signed request and any sub-mandate chain in
// params._meta["protocol.mandate/authorization"] of the tools/call request.
```

```ts
// Kill-switch: revoke a mandate by its jti. Descendants of a revoked mandate are denied too.
store.revoke(mandateJti, "revoked by user");
```

On the client side, `encodeMcpMandateMeta(mandate, agentRequest, subMandates?)` from `@mandate-protocol/sdk` builds the `_meta` envelope. The legacy pre-release key `_meta.mandate` is still accepted on read; if both keys are present and differ, the request is rejected.

The same package also ships HTTP middleware: `createFetchMandateMiddleware` (Cloudflare Workers, Next.js, Hono, Deno, Bun, Node 20+) and `createExpressMandateMiddleware` (Express/Connect), both accepting the `X-Mandate-Chain` header.

## Sub-delegation in a few lines

```ts
import { createMandate, signMandate, issueSubMandate, verifyDelegationChain } from "@mandate-protocol/sdk";

// Human signs a root mandate for Orchestrator Agent A: EUR 500, flights and hotels.
const root = await signMandate(createMandate({
  iss: "https://consent.example", aud: "https://travel-api.example", sub,
  humanPublicKey: human.publicKeyBase64Url, agentPublicKey: agentA.publicKeyBase64Url,
  scopes: ["travel:book_flight", "travel:book_hotel"],
  allowedTargets: ["mcp://travel/book_flight", "mcp://travel/book_hotel"],
  maxAmountDecimal: "500.00", currency: "EUR",
}), human.privateKey);

// Agent A delegates a narrower mandate to Specialist B: EUR 150, flights only.
const subB = await issueSubMandate({
  parent: root, delegatePublicKey: agentB.publicKeyBase64Url,
  scopes: ["travel:book_flight"], allowedTargets: ["mcp://travel/book_flight"],
  maxAmountDecimal: "150.00",
}, agentA.privateKey);

const result = await verifyDelegationChain({
  rootMandate: root, subMandates: [subB], agentRequest,
  expectedAudience: "https://travel-api.example",
  trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  store,
});
```

## Runnable examples

Build the packages first (`cd packages && npm install && npm run build`), then from the repository root:

```bash
node examples/multi-agent-travel/run.mjs   # Human -> Agent A -> Sub-Agent B: allow, escalation, cascading revocation
node examples/mcp-payment-guard/run.mjs    # MCP payment guard: pairwise sub, describeMandate, intentHash firewall + live recomputation, compliance export
node examples/corporate-multisig/run.mjs   # v0.4.0: 2-of-3 co-signed treasury mandate, sliding-window velocity limit, signed kill-switch webhook
```

## Python SDK

The native Python SDK lives in [`packages/sdk-py/`](./packages/sdk-py/) (`mandate-protocol` v0.4.0, Python ≥ 3.10):

```bash
cd packages/sdk-py
python3 -m pip install -e .                          # installs the cryptography dependency
python3 -m unittest discover -s tests -v            # 8 tests, including TypeScript <-> Python interop
```

```python
from mandate_protocol import canonicalize, compute_intent_hash, describe_mandate, verify_mandate
```

## CLI

```bash
cd packages
node cli/dist/cli.js --help
node cli/dist/cli.js keygen --role human
node cli/dist/cli.js inspect <file.json>
node cli/dist/cli.js describe <mandate.json>   # plain-English summary
```

## How it works

1. **Consent & signing.** A consent surface (not the agent) shows the requested scopes, limits and expiry. The human approves with a passkey. The result is a Signed Mandate bound to the agent's public key, optionally using a pairwise `sub`.
2. **Delegation (optional).** The agent signs attenuated sub-mandates for specialist sub-agents.
3. **Agent request.** For each action the acting agent signs a request (action, target, amount, nonce, mandate id, optional intent hash) with its own Ed25519 key.
4. **Verification.** The MCP server or API verifies the human signature against a trusted human key, the delegation chain and its attenuation, audience, scope, constraints, policy firewall, expiry, replay and revocation of every ancestor, and returns a signed receipt.
5. **Audit.** Receipts are appended to a hash-chained ledger that can be exported as a compliance bundle.
6. **Revocation.** The human can revoke a mandate; verifiers consult the revocation store and deny with `MANDATE_REVOKED` or `PARENT_MANDATE_REVOKED`.

## Repository layout

| Path | Contents |
|---|---|
| [`spec/`](./spec/) | [`PROTOCOL_v0.1.md`](./spec/PROTOCOL_v0.1.md), [`DELEGATION_CHAINS.md`](./spec/DELEGATION_CHAINS.md), [`CRYPTO_SPEC.md`](./spec/CRYPTO_SPEC.md), [`THREAT_MODEL.md`](./spec/THREAT_MODEL.md), JSON Schemas (Draft 2020-12), test vectors, and a Portuguese security summary |
| [`packages/sdk-py/`](./packages/sdk-py/) | Native Python SDK (`mandate-protocol`) for LangChain, CrewAI, AutoGen and FastMCP |
| [`packages/`](./packages/) | TypeScript monorepo: [`sdk-ts`](./packages/sdk-ts/) (`@mandate-protocol/sdk`), [`mcp-middleware`](./packages/mcp-middleware/) (`@mandate-protocol/mcp-middleware`), [`verifier-api`](./packages/verifier-api/) (`@mandate-protocol/verifier-api`, Node + Cloudflare Workers), [`cli`](./packages/cli/) (`mandate`) |
| [`apps/demo/`](./apps/demo/) | Mandate Studio: interactive React + Vite app |
| [`examples/`](./examples/) | Runnable Node examples |
| [`docs/`](./docs/) | [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md), [`DESIGN_SYSTEM.md`](./docs/DESIGN_SYSTEM.md) |
| [`.github/workflows/`](./.github/workflows/) | CI and optional GitHub Pages deployment for Mandate Studio |

## Run the tests

```bash
cd packages
npm install
npm run build
npm test
```

Python SDK tests:

```bash
cd packages/sdk-py
python3 -m pip install cryptography
python3 -m unittest discover -s tests -v
```

Spec test vectors and schema validation (Python 3; vectors need the `cryptography` package, schemas need `jsonschema`):

```bash
cd spec/test-vectors
python3 validate_schemas.py
python3 verify_vectors.py
```

## Run the verifier API

```bash
cd packages
npm run start:verifier
```

Endpoints include `POST /v1/verify`, `POST /v1/verify-chain`, `POST /v1/revoke`, `GET /v1/ledger`, `POST /v1/ledger/verify`, `GET /v1/receipts`, `POST /v1/receipts/verify`, `GET /.well-known/mandate-jwks.json`, `POST /v1/webauthn/challenge`, `POST /v1/webauthn/register`, and `POST /v1/webauthn/verify`.

## Security Architecture & Verification

Mandate Protocol v0.3.0 implements end-to-end cryptographic enforcement across consent, delegation, transport, storage, privacy, and audit:

- **Fail-closed trust & federated roots:** Self-embedded human keys are never trusted; verifiers require explicit `trustedHumanKeys`, issuer-signed `humanCredentialBinding`, or root-signed `TrustFederation` bundles (single-root or M-of-N quorum) with issuer revocation enforcement. Audience mismatches, wildcard scopes/targets, and unreachable revocation endpoints fail closed by default.
- **Passkey Relying-Party & step-up proofs:** `WebAuthnRpServer` enforces single-use challenges, exact `origin` and `rpIdHash`, `UP`/`UV` flags, ECDSA P-256 verification, and `signCount` clone-rollback detection (`WEBAUTHN_CLONE_DETECTED`), alongside single-use `StepUpChallenge` approvals for high-value actions.
- **Prompt-injection & argument-tampering defense:** `withMandateGuard` automatically recomputes `policy.intentHash` server-side from live clean tool arguments by default, paired with exact `bigint` decimal budget arithmetic, UTC hour windows, and geo-fencing.
- **Transport integrity (RFC 9421):** HTTP Fetch and Express middlewares optionally enforce RFC 9421 HTTP Message Signatures (`Signature-Input`, `Signature`, `Content-Digest`) over method, authority, target URI, body digest, and mandate headers.
- **Crash-safe persistence & tamper-evident audit:** `FileMandateStore` / `KvMandateStore` persist revocations, replay nonces, and cumulative spend; `FileReceiptLedger` / `KvReceiptLedger` persist SHA-256 hash-chained receipts with integrity verification on load and `0.3.0` compliance bundle export.
- **Pairwise privacy hygiene:** `derivePairwiseSubject` prevents cross-audience subject correlation (`did:mandate:pwh:…`), reinforced by `assertNoPiiCorrelation` and `sanitizeMetadataForPrivacy` to prevent accidental PII leakage in auxiliary metadata.
- **Enterprise quorum, velocity and push revocation (v0.4.0):** M-of-N co-signed mandates deduplicate signers before counting quorum, sliding-window velocity limits cap calls and spend per window, and kill-switch `mandate.revoked` webhooks are signed (HMAC-SHA256 or Ed25519) and replay-protected.
- **Automated adversarial verification:** Every threat vector in [`spec/THREAT_MODEL.md`](./spec/THREAT_MODEL.md) is continuously tested by the automated monorepo security suite (`packages/sdk-ts/test/security-audit.test.ts`, middleware, verifier API, CLI, and 17/17 cross-language cryptographic test vectors in `spec/test-vectors/`).

## License

[MIT](./LICENSE) © 2026 Daniel Aires / Mandate Protocol contributors
