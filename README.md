# Mandate Protocol & Mandate Studio v0.7.0

**Passkey-signed, revocable, attenuable permissions for AI agents.**

> **A digital power of attorney for AI assistants.** Instead of handing an AI your full login or card — or approving every click yourself — you sign a strict, tamper-proof permission slip with your passkey: *"This AI can spend up to €200 per month on flights, and nothing else."* Any service the AI talks to can check that permission without learning who you are, anything beyond it is blocked automatically, you keep an instant kill-switch, and both sides get a tamper-proof receipt of what you actually approved.

**Live Demos:** [Mandate Studio](https://danielaires123.github.io/mandate-protocol/) · [Mandate Wallet (Phone PWA)](https://danielaires123.github.io/mandate-protocol/wallet/)

[Connect a real AI agent](./docs/REAL_AGENT_QUICKSTART.md) · [Specification](./spec/PROTOCOL_v0.1.md) · [Formal Model (TLA+)](./spec/formal/README.md) · [Architecture](./docs/ARCHITECTURE.md) · [Security Policy](./SECURITY.md) · [Publishing](./docs/PUBLISHING.md) · [Changelog](./CHANGELOG.md)

## For everyone

**v0.6.0 is a plain-language redesign of both apps.** The security underneath is the same; what changed is how it is explained.

Think of a **permission pass** as a prepaid card with rules that you give to an AI assistant: *"You may book flights and hotels, spend up to €150, for the next 2 hours, and ask me with Face ID for anything over €80."* The assistant can do those things on your behalf. Anything outside the rules — a bigger purchase, a different kind of action, a wire transfer hidden in a scam web page — is refused automatically, and you can stop the assistant at any time with one tap.

- **Try it in your browser:** [Mandate Studio](https://danielaires123.github.io/mandate-protocol/) opens on a friendly Home screen with guided stories such as *"Book a flight"*, *"Scam blocked"*, *"Emergency stop"*, and *"Face ID check"*. No sign-up, and no real money is spent.
- **On your phone:** [Mandate Wallet](https://danielaires123.github.io/mandate-protocol/wallet/) lets you create a pass with a 5-step wizard, review it as a plain-English rule, approve requests that read like a bank notification, and stop an assistant instantly. Add it to your home screen to use it like an app.
- **Simple by default, full detail one tap away.** Both apps open in **Simple** mode, which uses everyday language. Switch to **Expert** to see signatures, hashes, and protocol fields, or open the technical view directly with [`?mode=expert`](https://danielaires123.github.io/mandate-protocol/?mode=expert). Technical words are underlined; tap one for a short explanation.

<p align="center">
  <img src="docs/screenshots/studio-after-desktop-home-simple.png" alt="Mandate Studio v0.6.0 Home screen in Simple mode: Let your AI assistant act for you — safely" width="820">
</p>

| Guided story: a scam is blocked | Studio on a phone |
|---|---|
| ![Guided story showing a €9,999 scam wire blocked automatically](docs/screenshots/studio-after-desktop-story-midflow.png) | ![Mandate Studio Home screen on a mobile phone](docs/screenshots/studio-after-mobile-home-simple.png) |

| Wallet: your passes | Wallet: blocked scam request | Wallet: review a new pass |
|---|---|---|
| ![Mandate Wallet home with a status line and travel pass](docs/screenshots/wallet-after-passes.png) | ![Wallet approval sheet: €9,999 blocked, no money spent](docs/screenshots/wallet-after-approval-scam.png) | ![Wallet create-pass wizard, step 5: plain-English review](docs/screenshots/wallet-after-create-step5-review.png) |

## What's new in v0.7.0

- **Real vs Practice data split.** Both Mandate Studio and Mandate Wallet now separate your real data from scripted examples. **My data / My wallet** starts completely empty and only holds passes, keys, and receipts you actually created. **Practice** keeps the guided scenarios and example passes behind a calm top bar and dashed Practice seal so nothing simulated is ever confused with real authority.
- **Connect a real AI agent.** Generate an ECDSA P-256 agent key with `mandate agent keygen`, bind its public key when creating a real pass in Mandate Wallet, sign requests with `mandate agent request`, and verify them live in the Wallet's **Check a real request** tool or via `mandate verify-request`. See the step-by-step [Real AI Agent Quickstart](./docs/REAL_AGENT_QUICKSTART.md).
- **Same-origin Wallet → Studio sync.** Mandate Studio reads your real passes from Mandate Wallet's IndexedDB on the same origin in read-only mode so you can inspect them on desktop.
- **Seal & Paper visual redesign.** Built around a single motif — the signed seal of authority — with a custom notched SVG seal mark (intact on active passes, verified checkmark on receipts, broken on stopped passes, dashed outline on Practice items), warm archival paper & charcoal neutrals, a deep treasury ink-green accent (`#165B44` light / `#2D9A72` dark), self-hosted **Fraunces** display typography (SIL OFL 1.1) with tabular figures for amounts, and printed-ticket pass cards with subtle paper grain and a perforated tear edge.
- **Repeatable UI & copy slop checker (`tools/slop-check/`).** Audited 20 desktop and mobile screens across both apps on 35 concrete visual and copy metrics:
  - **Before:** score **450.5** (9/35 passing)
  - **Interim pass:** score **48.4** (26/35 passing)
  - **Final v0.7.0:** score **0.0** (**35/35 passing**, 0 gradients, 0 glows, 0 em-dashes, 0 console errors)

<p align="center">
  <img src="docs/screenshots/v070-studio-home-light.png" alt="Mandate Studio v0.7.0 Home screen in warm archival paper light mode with Fraunces headings and seal emblem" width="820">
</p>

| Studio Home (dark mode) | Studio Practice Wallet (printed ticket) |
|---|---|
| ![Mandate Studio v0.7.0 dark mode](docs/screenshots/v070-studio-home-dark.png) | ![Mandate Studio v0.7.0 Practice wallet with dashed seal](docs/screenshots/v070-studio-wallet-practice.png) |

| Mandate Wallet: Real (honest empty state) | Mandate Wallet: Practice pass ticket |
|---|---|
| ![Mandate Wallet v0.7.0 Real space starts empty](docs/screenshots/v070-wallet-passes-real.png) | ![Mandate Wallet v0.7.0 Practice printed ticket pass](docs/screenshots/v070-wallet-passes-practice.png) |

## What's new in v0.6.0

- **Mandate Studio — plain-English Home screen.** The default tab is now *"Let your AI assistant act for you — safely."*, with a 3-step explainer (*You set the rules → Your AI acts within them → Stores check, anything else is blocked*), a 1-minute tour, and shortcuts to the stories and wallet.
- **Guided stories under "Try It".** Five everyday scenarios (book a flight, scam blocked, emergency stop, Face ID check, helper AI) play out step by step, each backed by the real browser security engine and a saved tamper-proof receipt. A *"What's happening under the hood"* panel reveals the cryptography on demand.
- **Simple / Expert mode.** Simple is the default; Expert (or `?mode=expert`) shows the full technical detail. A light/dark theme toggle is included.
- **Two-tier navigation.** Everyday tabs (**Home**, **Try It**, **My Wallet**, **Activity**) sit in the main menu; the developer tools (Delegation graph, Attack Lab, Forensic Ledger, MCP Guard, Merchant dashboard, and more) are grouped under **For developers**.
- **Glossary popovers & searchable glossary.** Technical terms such as *permission pass*, *emergency stop*, and *tamper-proof receipt* are explained in place via `<Explain>` popovers, with a searchable glossary for everything else.
- **Activity tab.** A plain-English feed of what your assistants did, what was allowed or blocked, and why.
- **Mandate Wallet — plain-language redesign.** Illustrated onboarding, a home status line (*"2 assistants active · €350 left · all safe"*) with one primary button (*Give an assistant permission*), a 5-step create-pass wizard ending in a plain-English review, bank-notification-style approval sheets (who, what, which store, budget left, and why something was blocked), glossary popovers, a Help/FAQ screen, and a *"Show technical details by default"* setting. Service worker cache bumped to `mandate-wallet-v0.6.0`.
- **Accessibility & mobile.** Visible focus states, `aria-live` announcements, reduced-motion support, AA contrast, and no horizontal scrolling on phones.
- **Version alignment.** All SDK packages (`@mandate-protocol/*` and Python `mandate-protocol`) are bumped to `0.6.0`. The wire protocol version stays `"0.1"`; all 17 v0.1 test vectors remain unchanged and passing.

<details>
<summary><strong>What's new in v0.5.0</strong></summary>

**v0.5.0 highlights**

- **Real Browser Passkeys in Mandate Studio (`apps/demo`).** Uses the browser's real `navigator.credentials` Face ID / Touch ID / Windows Hello API to register and verify hardware-backed P-256 passkeys right in the browser, with a clearly labelled simulated fallback on devices without a platform authenticator.
- **Mandate Wallet PWA (`apps/wallet`).** An installable, offline-capable phone wallet (manifest, service worker, IndexedDB, non-extractable device signing keys, passkey unlock, QR code pass sharing, 1-tap kill-switch, and receipt history), live at [danielaires123.github.io/mandate-protocol/wallet/](https://danielaires123.github.io/mandate-protocol/wallet/).
- **Drop-In Agent Framework Adapters (`@mandate-protocol/agent-adapters` & `mandate_protocol.adapters`).** Protect tools in one line across the OpenAI Agents SDK, OpenAI Chat/Responses tool calls, Anthropic `tool_use`, LangChain, and the official MCP TypeScript and Python (FastMCP) SDKs.
- **Recurring & Multi-Currency FX Budgets.** Calendar-aligned recurring caps (`policy.recurringBudget`: daily / weekly / monthly, enforced with `RECURRING_BUDGET_EXCEEDED` → HTTP 402; sub-mandates cannot loosen parent caps) and signed FX rate tables (`signFxRateTable`, `verifyFxRateTable`, exact `bigint` ceiling `convertAmount`, fail-closed `FX_RATE_UNAVAILABLE` → HTTP 503).
- **Merchant Dashboard & API.** New Verifier API endpoints (`GET /v1/merchant/receipts`, `GET /v1/merchant/stats`, `GET /v1/merchant/events` SSE stream, optional `merchantApiKey` Bearer auth) plus a dedicated **Merchant** tab in Mandate Studio.
- **Fuzzing, Formal TLA+ Verification & `SECURITY.md`.** 17 seeded property-based fuzz tests covering canonicalization, signatures, tokens, delegation chains, budgets, and ledger tamper detection; an exhaustively checked TLA+ specification (**605,304 distinct reachable states**, 5 safety invariants verified); and a public vulnerability disclosure policy in [`SECURITY.md`](./SECURITY.md).

</details>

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

- **Mandate Studio:** [https://danielaires123.github.io/mandate-protocol/](https://danielaires123.github.io/mandate-protocol/) — opens on the plain-English Home screen in Simple mode, with guided stories under **Try It**, **My Wallet**, and **Activity**. Add [`?mode=expert`](https://danielaires123.github.io/mandate-protocol/?mode=expert) for the technical view; developer tools (real WebAuthn passkeys, recurring/FX budgets, Merchant Dashboard, Delegation DAG, Red Team Lab, Forensic Ledger, MCP Guard, and Live Wire Inspector) live under **For developers**.
- **Mandate Wallet PWA:** [https://danielaires123.github.io/mandate-protocol/wallet/](https://danielaires123.github.io/mandate-protocol/wallet/) — Installable phone wallet with plain-language onboarding, a 5-step create-pass wizard, bank-notification-style approval sheets, Help/FAQ, offline support, IndexedDB storage, non-extractable device signing keys, QR code pass sharing, and 1-tap kill-switch.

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
| [`apps/demo/`](./apps/demo/) | Mandate Studio: React + Vite app with a plain-English Home, guided stories, Simple/Expert mode, real WebAuthn passkeys, and Merchant dashboard |
| [`apps/wallet/`](./apps/wallet/) | Mandate Wallet: installable offline-first phone PWA with plain-language passes, wizard, and approvals |
| [`examples/`](./examples/) | 7 runnable end-to-end examples (TypeScript/Node & Python) |
| [`docs/`](./docs/) | [`ARCHITECTURE.md`](./docs/ARCHITECTURE.md), [`PUBLISHING.md`](./docs/PUBLISHING.md), [`DESIGN_SYSTEM.md`](./docs/DESIGN_SYSTEM.md) |
| [`.github/workflows/`](./.github/workflows/) | CI (with TLA+ formal job), GitHub Pages deploy (Studio + Wallet), npm & PyPI publishing pipelines |

## License

[MIT](./LICENSE) © 2026 Daniel Aires / Mandate Protocol contributors
