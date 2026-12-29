# Mandate Protocol & Mandate Studio v0.5.0

**Passkey-signed, revocable, attenuable permissions for AI agents.**

> **A digital power of attorney for AI assistants.** Instead of handing an AI your full login or card — or approving every click yourself — you sign a strict, tamper-proof permission slip with your passkey: *"This AI can spend up to €200 per month on flights, and nothing else."* Any service the AI talks to can check that permission without learning who you are, anything beyond it is blocked automatically, you keep an instant kill-switch, and both sides get a tamper-proof receipt of what you actually approved.

**Live Demos:** [Mandate Studio (Desktop & Developer)](https://danielaires123.github.io/mandate-protocol/) · [Mandate Wallet (Phone PWA)](https://danielaires123.github.io/mandate-protocol/wallet/)

[Specification](./spec/PROTOCOL_v0.1.md) · [Formal Model (TLA+)](./spec/formal/README.md) · [Architecture](./docs/ARCHITECTURE.md) · [Security Policy](./SECURITY.md) · [Publishing](./docs/PUBLISHING.md) · [Changelog](./CHANGELOG.md)

## What's new in v0.5.0

- **Real Browser Passkeys in Mandate Studio (`apps/demo`).** Uses the browser's real `navigator.credentials` Face ID / Touch ID / Windows Hello API to register and verify hardware-backed P-256 passkeys right in the browser, with a clearly labelled simulated fallback on devices without a platform authenticator.
- **Mandate Wallet PWA (`apps/wallet`).** An installable, offline-capable phone wallet (manifest, service worker, IndexedDB, non-extractable device signing keys, passkey unlock, QR code pass sharing, 1-tap kill-switch, and receipt history), live at [danielaires123.github.io/mandate-protocol/wallet/](https://danielaires123.github.io/mandate-protocol/wallet/).
- **Drop-In Agent Framework Adapters (`@mandate-protocol/agent-adapters` & `mandate_protocol.adapters`).** Protect tools in one line across the OpenAI Agents SDK, OpenAI Chat/Responses tool calls, Anthropic `tool_use`, LangChain, and the official MCP TypeScript and Python (FastMCP) SDKs.
- **Recurring & Multi-Currency FX Budgets.** Calendar-aligned recurring caps (`policy.recurringBudget`: daily / weekly / monthly, enforced with `RECURRING_BUDGET_EXCEEDED` → HTTP 402; sub-mandates cannot loosen parent caps) and signed FX rate tables (`signFxRateTable`, `verifyFxRateTable`, exact `bigint` ceiling `convertAmount`, fail-closed `FX_RATE_UNAVAILABLE` → HTTP 503).
- **Merchant Dashboard & API.** New Verifier API endpoints (`GET /v1/merchant/receipts`, `GET /v1/merchant/stats`, `GET /v1/merchant/events` SSE stream, optional `merchantApiKey` Bearer auth) plus a dedicated **Merchant** tab in Mandate Studio.
- **Fuzzing, Formal TLA+ Verification & `SECURITY.md`.** 17 seeded property-based fuzz tests covering canonicalization, signatures, tokens, delegation chains, budgets, and ledger tamper detection; an exhaustively checked TLA+ specification (**605,304 distinct reachable states**, 5 safety invariants verified); and a public vulnerability disclosure policy in [`SECURITY.md`](./SECURITY.md).

## Install

Packages are published via the automated GitHub Actions pipelines (see [`docs/PUBLISHING.md`](./docs/PUBLISHING.md) for registry activation):

```bash
# TypeScript / Node.js (>= 20)
npm install @mandate-protocol/sdk
npm install @mandate-protocol/agent-adapters      # OpenAI, Anthropic, LangChain, MCP adapters
npm install @mandate-protocol/mcp-middleware      # MCP, Fetch & Express middleware
npm install @mandate-protocol/verifier-api        # Standalone Verifier / Merchant API
npm install -g @mandate-protocol/cli              # mandate CLI

# Python (>= 3.10)
pip install mandate-protocol
```

Or build directly from this repository:

```bash
cd packages && npm ci && npm run build && npm test
```

## One-line framework adapters

### TypeScript (`@mandate-protocol/agent-adapters`)

```ts
import {
  guardOpenAITool,        // OpenAI Agents SDK & Chat/Responses tool calls
  guardAnthropicTool,     // Anthropic tool_use handlers
  guardLangChainTool,     // LangChain.js DynamicStructuredTool / Tool
  registerMandatedMcpTool // Official @modelcontextprotocol/sdk McpServer
} from "@mandate-protocol/agent-adapters";

// OpenAI / Anthropic / LangChain — wrap any tool handler in one line:
const guardedBookFlight = guardOpenAITool(bookFlightTool, guardOptions);
const guardedRefund = guardAnthropicTool("refund_order", refundHandler, guardOptions);
const guardedSearch = guardLangChainTool(langchainTool, guardOptions);

// Official MCP TypeScript SDK:
registerMandatedMcpTool(mcpServer, "payments_charge", schema, chargeHandler, guardOptions);
```

### Python (`mandate_protocol.adapters`)

```python
from mandate_protocol.adapters import (
    mandate_tool,          # Decorator for FastMCP (@mcp.tool()) & LangChain tools
    guard_openai_tool,     # OpenAI tool_call dispatcher
    guard_anthropic_tool,  # Anthropic tool_use dispatcher
)

@mcp.tool()
@mandate_tool(
    required_scope="expenses:reimburse",
    target="mcp://expenses/reimburse",
    expected_audience="https://mcp.expense.example",
    trusted_human_keys={sub: human.public_key_b64u},
    store=store,
)
async def reimburse(amount: float, currency: str, ctx=None):
    return {"status": "paid", "amount": amount, "currency": currency}
```

See [`examples/agent-adapters/`](./examples/agent-adapters/) for complete runnable scripts for OpenAI, Anthropic, MCP TypeScript, and Python FastMCP.

## Recurring & multi-currency FX budgets

```ts
import { createMandate, signFxRateTable } from "@mandate-protocol/sdk";

// Recurring calendar budget: up to €200/month, resetting on the 1st of each UTC month
const mandate = createMandate({
  iss: "https://wallet.example",
  sub,
  aud: "https://travel.example",
  humanPublicKey: human.publicKeyBase64Url,
  agentPublicKey: agent.publicKeyBase64Url,
  scopes: ["travel:book"],
  allowedTargets: ["mcp://travel/book"],
  currency: "EUR",
  policy: {
    recurringBudget: { period: "monthly", maxAmountDecimal: "200.00" },
    allowedCurrencies: ["EUR", "USD", "GBP"],
  },
});

// Signed FX rate table (verified fail-closed; conversions always round up in the human's favor)
const fxTable = await signFxRateTable(
  { baseCurrency: "EUR", rates: { USD: "1.08", GBP: "0.85" }, issuedAt: now, expiresAt: now + 3600 },
  fxAuthorityKeyPair,
);
```

## Merchant API & Dashboard

The Verifier API (`@mandate-protocol/verifier-api`) exposes live merchant observability alongside `/v1/verify`, `/v1/revoke`, `/v1/webhooks/register`, `/.well-known/mandate-jwks.json`, and `/v1/webauthn/*`:

- `GET /v1/merchant/receipts` — filterable list of signed allow/deny execution receipts
- `GET /v1/merchant/stats` — allow/deny counts, denial reason breakdown, and total verified spend
- `GET /v1/merchant/events` — Server-Sent Events (SSE) live stream of new receipts and revocations
- Optional `merchantApiKey` Bearer authentication for protected merchant dashboards

## Mandate Studio & Mandate Wallet

Open the hosted apps directly in your browser:

- **Mandate Studio:** [https://danielaires123.github.io/mandate-protocol/](https://danielaires123.github.io/mandate-protocol/) — Wallet View, Mandate Studio (real WebAuthn passkeys + presets + recurring/FX budgets), Merchant Dashboard, Delegation DAG, Red Team Lab, Forensic Ledger, 2-Line MCP Guard, and Live Wire Inspector.
- **Mandate Wallet PWA:** [https://danielaires123.github.io/mandate-protocol/wallet/](https://danielaires123.github.io/mandate-protocol/wallet/) — Installable phone wallet with offline support, IndexedDB storage, non-extractable device signing keys, QR code pass sharing, approval sheets, and 1-tap kill-switch.

Run locally:

```bash
cd apps/demo && npm ci && npm run dev     # Mandate Studio
cd apps/wallet && npm ci && npm run dev   # Mandate Wallet PWA
```

## Runnable examples

Build the TypeScript packages first (`cd packages && npm ci && npm run build`), then from the repository root:

```bash
node examples/multi-agent-travel/run.mjs                 # Human -> Agent A -> Sub-Agent B: allow, escalation, cascading revocation
node examples/mcp-payment-guard/run.mjs                  # MCP payment guard: pairwise sub, intentHash recomputation, compliance export
node examples/corporate-multisig/run.mjs                 # 2-of-3 co-signed treasury mandate, velocity limit, signed kill-switch webhook
node examples/agent-adapters/openai-style.mjs            # OpenAI tool_calls adapter
node examples/agent-adapters/anthropic-style.mjs         # Anthropic tool_use adapter
node examples/agent-adapters/mcp-server.mjs              # Official MCP SDK server adapter
python3 examples/agent-adapters/python_fastmcp_style.py  # Python FastMCP @mandate_tool decorator
```

## CLI

```bash
cd packages
node cli/dist/cli.js --help
node cli/dist/cli.js keygen --role human
node cli/dist/cli.js inspect <file.json>
node cli/dist/cli.js describe <mandate.json>   # plain-English summary
```

## Security & Formal Verification

Mandate Protocol combines fail-closed cryptographic checks, property-based fuzzing, and formal state-machine verification:

- **Fail-closed verification:** Self-embedded human keys are never trusted; verifiers require explicit `trustedHumanKeys`, issuer-signed `humanCredentialBinding`, or root-signed `TrustFederation` bundles. Audience mismatches, wildcard scopes/targets, missing FX rates, and unreachable revocation checks fail closed.
- **WebAuthn Relying-Party & step-up:** `WebAuthnRpServer` enforces single-use challenges, exact `origin` and `rpIdHash`, `UP`/`UV` flags, ECDSA P-256 verification, and `signCount` rollback detection (`WEBAUTHN_CLONE_DETECTED`).
- **Prompt-injection & transport defense:** Automatic server-side `intentHash` recomputation from live arguments, exact `bigint` fixed-point budget math, sliding-window velocity controls, M-of-N multisig quorum, signed kill-switch webhooks, and optional RFC 9421 HTTP Message Signatures.
- **Property-based fuzzing:** 17 seeded randomized fuzz tests (`packages/sdk-ts/test/fuzz-*.test.ts`) throw thousands of malformed, truncated, reordered, and tampered inputs at canonicalization, ES256/Ed25519 signatures, compact tokens, delegation chains, budgets, and the hash-chained receipt ledger.
- **Formal TLA+ model (`spec/formal/`):** Exhaustively checked with TLC (**3,163,993 states generated**, **605,304 distinct reachable states**, depth 13, 0 errors), proving all 5 safety invariants (`TypeOK`, `AttenuationInvariant`, `BudgetConservation`, `NoActionAfterRevocation`, `StepUpSingleUse`). Disabling attenuation in `MandateDelegationBroken.cfg` produces a 3-state counterexample violating `AttenuationInvariant`.
- **Vulnerability disclosure & audit status:** See [`SECURITY.md`](./SECURITY.md) for private reporting via GitHub Security Advisories. Mandate Protocol has **not yet undergone an independent third-party security audit**.

## Test Suites & Verification

| Suite | Command | Verified Count |
|---|---|---|
| TypeScript monorepo (`sdk-ts`, `mcp-middleware`, `verifier-api`, `cli`, `agent-adapters`, incl. 17 fuzz tests) | `cd packages && npm test` | **144 / 144** (102 + 14 + 14 + 7 + 7) |
| Python SDK & adapters (`packages/sdk-py`) | `python3 -m unittest discover -s packages/sdk-py/tests -v` | **12 / 12** |
| Cross-language spec test vectors | `cd spec/test-vectors && python3 verify_vectors.py` | **17 / 17** |
| TLA+ formal model (`spec/formal/`) | TLC on `MandateDelegation.cfg` + `MandateDelegationBroken.cfg` | **605,304 states, 5/5 invariants** |
| Runnable examples | `examples/*` (6 Node + 1 Python) | **7 / 7** |

## Repository layout

| Path | Contents |
|---|---|
| [`spec/`](./spec/) | [`PROTOCOL_v0.1.md`](./spec/PROTOCOL_v0.1.md), [`DELEGATION_CHAINS.md`](./spec/DELEGATION_CHAINS.md), [`CRYPTO_SPEC.md`](./spec/CRYPTO_SPEC.md), [`THREAT_MODEL.md`](./spec/THREAT_MODEL.md), JSON Schemas, test vectors, and [`formal/`](./spec/formal/) TLA+ model |
| [`packages/`](./packages/) | TypeScript workspaces: [`sdk-ts`](./packages/sdk-ts/), [`mcp-middleware`](./packages/mcp-middleware/), [`verifier-api`](./packages/verifier-api/), [`cli`](./packages/cli/), [`agent-adapters`](./packages/agent-adapters/), plus [`sdk-py`](./packages/sdk-py/) (Python) |
| [`apps/demo/`](./apps/demo/) | Mandate Studio: React + Vite developer & consumer studio with real WebAuthn passkeys and Merchant dashboard |
| [`apps/wallet/`](./apps/wallet/) | Mandate Wallet: installable offline-first Phone PWA |
| [`examples/`](./examples/) | 7 runnable end-to-end examples (TypeScript/Node & Python) |
| [`docs/`](./docs/) | [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md), [`PUBLISHING.md`](./docs/PUBLISHING.md), [`DESIGN_SYSTEM.md`](./docs/DESIGN_SYSTEM.md) |
| [`.github/workflows/`](./.github/workflows/) | CI (with TLA+ formal job), GitHub Pages deploy (Studio + Wallet), npm & PyPI publishing pipelines |

## License

[MIT](./LICENSE) © 2026 Daniel Aires / Mandate Protocol contributors
