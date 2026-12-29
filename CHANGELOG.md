# Changelog

All notable changes to Mandate Protocol and Mandate Studio are documented here.
The wire protocol version stays `"0.1"` across the 0.1.x, 0.2.0, 0.3.0, 0.4.0, 0.5.0, and 0.6.0 releases; the release numbers are milestones.

## [0.7.0] - 2026-12-29

### Real vs Practice Split & Live Agent Verification
- **Strict Real vs Practice spaces:** Separated real user data from scripted examples across both Mandate Studio (`apps/demo`) and Mandate Wallet (`apps/wallet`). Real spaces start empty with zero pre-filled sample passes; Practice screens show a calm top bar and dashed outline seal.
- **Provenance labels:** Every pass, approval, and verification result states its exact origin (passkey-signed, local device key, live cryptographic check, or scripted example).
- **Live external verification:** Added **Check a real request** (`VerifyRealTool` in Wallet and `StudioVerifyRealPanel` in Studio) to verify real signed `mp1.` agent requests and receipts locally.
- **CLI agent commands (`@mandate-protocol/cli`):** Added `mandate agent keygen`, `mandate agent request`, and `mandate verify-request`, plus `docs/REAL_AGENT_QUICKSTART.md`.
- **Wallet → Studio sync:** Added same-origin read-only IndexedDB sync so Mandate Studio displays real passes created in Mandate Wallet.

### Seal & Paper Redesign & Repeatable Slop Checker
- **Seal identity:** Introduced a custom notched SVG seal mark (`SealMark`) with intact, verified, broken, and dashed Practice variants, plus a one-shot 280ms stamp animation respecting `prefers-reduced-motion`.
- **Typography & palette:** Bundled self-hosted **Fraunces** 600 (SIL OFL 1.1) for headings and tabular currency figures alongside system UI sans-serif, warm archival paper/charcoal neutrals, deep treasury ink-green accent (`#165B44` light / `#2D9A72` dark), and printed-ticket pass cards with paper grain and perforated tear edges.
- **Slop checker (`tools/slop-check/`):** Added a zero-dependency headless Chrome + source-scan auditor covering 35 visual and copy metrics across 20 screens, improving the score from **450.5** (9/35) to **0.0** (**35/35 passing**).

## [0.6.0] - 2026-12-29

Mandate Protocol & Mandate Studio **v0.6.0** — a plain-language UX/UI redesign of Mandate Studio and Mandate Wallet, so that people outside cybersecurity and software development can understand what the product does, while every technical detail stays one tap away. Wire protocol version stays `"0.1"`; all 17 v0.1 test vectors remain unchanged and passing.

### Mandate Studio (`apps/demo`)

- **Plain-English Home screen** as the default tab: *"Let your AI assistant act for you — safely."*, a 3-step explainer, and clear calls to action (try a story, open the wallet, take the 1-minute tour).
- **5 guided stories under "Try It"** (book a flight, scam blocked, emergency stop, Face ID check, helper AI), each running the real browser security engine and saving a tamper-proof receipt, with an optional *"What's happening under the hood"* panel.
- **Simple / Expert mode:** Simple is the default; Expert reveals signatures, hashes, and protocol fields. `?mode=expert` opens the technical view directly.
- **Two-tier navigation:** Home / Try It / My Wallet / Activity in the main menu, with the technical tools grouped under a **For developers** dropdown.
- **Glossary:** `<Explain>` tap-to-explain popovers on technical terms plus a searchable glossary.
- **First-visit guided tour**, a new **Activity** tab with a plain-English feed, and a light/dark theme toggle.
- **Accessibility & mobile:** visible focus states, `aria-live` announcements, reduced-motion support, AA contrast, and no horizontal scrolling on phones.

### Mandate Wallet (`apps/wallet`)

- **Plain-language copy** throughout and **illustrated onboarding**.
- **Home status line** (*"2 assistants active · €350 left · all safe"*) with a single primary button (*Give an assistant permission*).
- **5-step create-pass wizard** ending in a plain-English review before approval.
- **Bank-notification-style approval sheets** showing who, what, which store, budget left, and a plain-English reason when something is blocked.
- **Glossary popovers**, a **Help/FAQ** screen, and a *"Show technical details by default"* setting.
- **Accessibility fixes**; service worker cache bumped to `mandate-wallet-v0.6.0`.

### Packaging

- All `@mandate-protocol/*` npm packages (including `agent-adapters`), the Python `mandate-protocol` package, and the SDK ledger/verifier version constants bumped to `0.6.0`.
- README refreshed with a "For everyone" section and v0.6.0 screenshots in `docs/screenshots/`.

## [0.5.0] - 2026-12-29

Mandate Protocol & Mandate Studio **v0.5.0** — real browser WebAuthn passkeys, installable Mandate Wallet PWA for phones, drop-in agent framework adapters (TS + Python), recurring & multi-currency FX budgets, Merchant Dashboard & API, property-based fuzzing, formal TLA+ verification, live GitHub Pages deployment, and automated npm/PyPI publishing pipelines. Wire protocol version stays `"0.1"`; all 17 v0.1 test vectors remain unchanged and passing.

### Apps (Mandate Studio & Mandate Wallet PWA)

- **Real Browser Passkeys in Mandate Studio (`apps/demo`).** Registers and authenticates real hardware-backed P-256 passkeys via `navigator.credentials` with in-browser WebAuthn verification and a clearly labelled simulated fallback when no platform authenticator is available.
- **Merchant Dashboard Tab & Recurring/FX UI (`apps/demo`).** New **Merchant** tab displaying allow/deny stats, denial reasons, and live receipts, plus recurring calendar budget and multi-currency FX controls in Mandate Studio.
- **Mandate Wallet PWA (`apps/wallet`).** New installable, offline-capable phone wallet (`manifest.webmanifest`, service worker, IndexedDB persistence, non-extractable device signing keys, passkey unlock, QR code pass sharing, approval sheets, 1-tap kill-switch, and receipt history).
- **Live GitHub Pages Hosting.** Automated workflow deploys Mandate Studio at `/mandate-protocol/` and Mandate Wallet PWA at `/mandate-protocol/wallet/`.

### Agent Framework Adapters

- **`@mandate-protocol/agent-adapters` (TypeScript):** One-line guards for OpenAI Agents SDK, OpenAI Chat/Responses tool calls, Anthropic `tool_use`, LangChain.js tools, and the official MCP TypeScript SDK.
- **`mandate_protocol.adapters` (Python):** `@mandate_tool` decorator for FastMCP / LangChain plus OpenAI and Anthropic tool dispatchers.
- **Examples:** Added `examples/agent-adapters/` (`openai-style.mjs`, `anthropic-style.mjs`, `mcp-server.mjs`, `python_fastmcp_style.py`).

### Core Protocol & Verifier API

- **Recurring Budgets (`policy.recurringBudget`).** Daily, weekly, and monthly UTC calendar-aligned spend caps enforced across `InMemoryMandateStore`, `FileMandateStore`, and `KvMandateStore` (`RECURRING_BUDGET_EXCEEDED` → HTTP 402); sub-mandates cannot exceed or drop a parent's recurring cap.
- **Signed Multi-Currency FX Rate Tables (`fx.ts`).** `signFxRateTable`, `verifyFxRateTable`, and exact `bigint` ceiling `convertAmount` so foreign-currency charges count conservatively against a mandate's base currency (`FX_RATE_UNAVAILABLE` → HTTP 503 when no trusted rate exists).
- **Merchant API (`verifier-api`).** `GET /v1/merchant/receipts`, `GET /v1/merchant/stats`, and `GET /v1/merchant/events` (SSE stream), with optional `merchantApiKey` Bearer authentication.
- **Spec Section 16:** Documented recurring budgets, signed FX tables, and merchant observability endpoints in `spec/PROTOCOL_v0.1.md`.

### Security Hardening & Formal Verification

- **Property-Based Fuzz Suite:** 17 seeded randomized fuzz tests (`packages/sdk-ts/test/fuzz-*.test.ts`); fixed a crash in `verifyExecutionReceipt` on null or malformed input so it rejects cleanly.
- **TLA+ Formal Model (`spec/formal/`):** Exhaustively checked with TLC (**605,304 distinct reachable states**, 3,163,993 generated, depth 13, 0 errors) proving all 5 safety invariants (`TypeOK`, `AttenuationInvariant`, `BudgetConservation`, `NoActionAfterRevocation`, `StepUpSingleUse`), plus a broken-attenuation config verified to catch privilege escalation in 3 states.
- **`SECURITY.md`:** Added public vulnerability disclosure policy and transparent audit status.

### Packaging & Publishing

- Publish-ready metadata, per-package READMEs, and LICENSE files across all 5 `@mandate-protocol/*` npm packages and Python `mandate-protocol` (`0.5.0`).
- Added `.github/workflows/publish-npm.yml`, `.github/workflows/publish-pypi.yml` (PyPI Trusted Publishing), and `docs/PUBLISHING.md`.
- Extended CI with `apps/wallet`, adapter examples, and a dedicated Java 21 TLA+/TLC `formal` job.

### Verification

- **144/144** TypeScript package tests (`sdk-ts` 102, `mcp-middleware` 14, `verifier-api` 14, `cli` 7, `agent-adapters` 7), **12/12** Python SDK & adapter tests, **17/17** spec test vectors, **605,304** TLA+ distinct states (5/5 invariants), **7/7** runnable examples, and clean production builds for both Mandate Studio and Mandate Wallet PWA.

## [0.4.0] - 2026-12-28

Mandate Protocol & Mandate Studio **v0.4.0** — a consumer "Mandate Wallet" experience plus enterprise governance, runaway-loop protection, push kill-switch delivery, and a native Python SDK. Wire protocol version stays `"0.1"`; all 17 v0.1 test vectors remain unchanged and passing.

### Mandate Studio

- **Consumer "Mandate Wallet" View.** New **Wallet View** tab with Apple-Wallet-style AI Pass cards, a live budget/spend meter, a 1-tap **Freeze / Kill-Switch**, an Apple Pay / Face ID style incoming permission approval sheet (including Face ID Step-Up), and a plain-English activity feed.

### SDK (`@mandate-protocol/sdk`)

- **M-of-N Co-Signed Mandates (`multisig.ts`).** `issueCoSignedMandate` and `verifyCoSignedMandate`; duplicate `signerId`s count once; insufficient quorum is rejected with `MULTISIG_QUORUM_NOT_MET`.
- **Sliding-Window Velocity Controls (`policy.ts`).** `policy.velocity` with `windowSeconds`, `maxCallsPerWindow` and `maxAmountPerWindow`; bursts are rejected with `VELOCITY_LIMIT_EXCEEDED`; velocity events persist across `InMemoryMandateStore`, `FileMandateStore` and `KvMandateStore`; sub-mandates cannot loosen parent velocity limits.
- **Signed Kill-Switch Webhooks (`webhooks.ts`).** `buildRevocationWebhookEvent`, `signMandateWebhook`, `verifyMandateWebhook` and `WEBHOOK_HEADERS`; HMAC-SHA256 (`v1=`) or Ed25519 (`ed25519=`) signatures with timestamp replay protection.

### Verifier API & MCP middleware

- `POST /v1/webhooks/register` subscribes merchants/MCP servers; `POST /v1/revoke` dispatches signed `mandate.revoked` webhooks to subscribers.

### Python SDK (`packages/sdk-py`)

- New native `mandate-protocol` Python package (Python ≥ 3.10, `cryptography`): canonical JSON, pairwise subjects, intent hashing, Ed25519 and ES256 (P1363 + DER), mandate signing/verification, attenuation, agent requests, and plain-English descriptions, with bidirectional TypeScript ↔ Python signature interoperability tests.

### Examples, CI & docs

- New runnable example `examples/corporate-multisig/run.mjs` (2-of-3 treasury mandate, velocity limit, signed kill-switch webhook).
- CI now runs the Python SDK tests and the corporate multisig example.
- Specification extended with a v0.4.0 extensions section.

### Verification

- 111/111 TypeScript package tests, 8/8 Python SDK tests, 17/17 spec test vectors, Mandate Studio type-check and production build, and all three runnable examples exit 0.

## [0.3.0] - 2026-12-28

Mandate Protocol & Mandate Studio **v0.3.0** — closes all remaining technical limitations from `v0.2.0` while remaining 100% backward compatible with wire version `"0.1"` and all 17 cryptographic test vectors.

### Closed technical limitations & new capabilities

- **Automatic default `intentHash` recomputation in `withMandateGuard`.** `withMandateGuard` now strips `_mandate` first and automatically recomputes `policy.intentHash` from the live clean tool arguments whenever `policy.intentHash` is present — no custom `extractIntentParams` required (with an explicit `disableAutoIntentParams` opt-out if ever needed).
- **Persistent hash-chained receipt ledgers (`FileReceiptLedger` & `KvReceiptLedger`).** Zero-dependency atomic file persistence (`FileReceiptLedger.open()` verifies hash-chain integrity on load and throws on tampering) and async KV persistence (`KvReceiptLedger`), plus compliance bundle protocol version updated to `0.3.0`.
- **RFC 9421 HTTP Message Signatures.** Zero-dependency WebCrypto implementation (`computeContentDigest`, `signHttpMessageRfc9421`, `verifyHttpMessageRfc9421`, `parseRfc9421SignatureInput`) supporting `ed25519` and `ecdsa-p256-sha256` over canonical signature bases (`@method`, `@authority`, `@target-uri`, `content-digest`, `x-mandate-token`), wired directly into `createFetchMandateMiddleware` and `createExpressMandateMiddleware` via `requireRfc9421Signature`.
- **Zero-dependency WebAuthn Relying-Party (RP) Server (`WebAuthnRpServer`).** Issues single-use cryptographic registration & authentication challenges with TTL, verifies `webauthn.create` / `webauthn.get` (`origin`, `rpIdHash`, `UP`/`UV` flags, ECDSA P-256 over `authenticatorData || SHA-256(clientDataJSON)`), and detects cloned authenticators via `signCount` rollback (`WEBAUTHN_CLONE_DETECTED`). Wired into `verifier-api` at `POST /v1/webauthn/challenge`, `POST /v1/webauthn/register`, and `POST /v1/webauthn/verify`.
- **Federated Root-CA Trust Bundles (`TrustFederation`).** `signTrustBundle`, `verifyTrustBundle`, and decentralized M-of-N `signTrustBundleQuorum` / `verifyTrustBundleQuorum` allow root authorities to accredit and revoke issuers; `TrustFederation.resolveTrustedIssuers()` outputs `trustedIssuers` maps directly consumable by `verifyAgentRequest` and `withMandateGuard`.
- **Anti-Correlation PII Guard for Pairwise Privacy.** `findPiiCorrelationViolations`, `assertNoPiiCorrelation`, and `sanitizeMetadataForPrivacy` recursively detect and strip cross-site correlating PII keys (`email`, `phone`, `ip`, `ipAddress`, `deviceId`, `userAgent`, `ssn`, `fullName`, `realName`) and embedded email/IPv4 string values so pairwise `did:mandate:pwh:...` subjects cannot be leaked via auxiliary metadata.
- **Automated Adversarial Threat-Model Security Suite.** Expanded test suite in `packages/sdk-ts/test/security-audit.test.ts`, `packages/mcp-middleware/test/v030-middleware.test.ts`, and `packages/verifier-api/test/v030-webauthn-rp.test.ts` covering every threat vector in `spec/THREAT_MODEL.md`.

## [0.2.0] - 2026-12-28

Mandate Protocol & Mandate Studio **v0.2.0**. The wire protocol version stays `"0.1"`, so v0.2.0 is backward compatible with v0.1.x mandates and all 17 v0.1 test vectors.

### Closed limitations (from v0.1.20)

- **Server-side `intentHash` recomputation from live arguments.** `verifyAgentRequest`, `verifyDelegationChain`, `withMandateGuard` (`extractIntentParams`) and Verifier API `POST /v1/verify` / `POST /v1/verify-chain` accept live server-observed arguments (`expectedIntentParams`), recompute `computeIntentHash()` on the server, and reject with `INTENT_HASH_MISMATCH` even when a compromised agent copies the approved `intentHash` while altering the arguments (for example the payment recipient).
- **Persistent, crash-safe state stores.** `FileMandateStore` (atomic temp-file write + `fs.rename`) and `KvMandateStore` (Cloudflare Workers KV or any async KV adapter) keep revocations, used nonces and cumulative spend across restarts.
- **Compact wire tokens and spec-aligned headers.** `encodeCompactMandateToken` / `encodeCompactAgentProof` produce `mp1.` tokens carried in HTTP `X-Mandate-Token` + `X-Mandate-Proof` and in MCP `_meta["protocol.mandate/authorization"]` as `{ token, proof }`. Structured JSON envelopes remain accepted.
- **Key rotation and JWKS discovery.** `KeyRegistry` tracks `kid`-indexed active and retired verifier keys; the Verifier API publishes `GET /.well-known/mandate-jwks.json` (retired keys stay listed for historical audit) and adds `POST /v1/receipts/verify`, so keys can rotate without breaking verification of older receipts.

### SDK (`@mandate-protocol/sdk`)

- New modules `stores.ts`, `keys.ts`, `stepup.ts` and `describe.ts`.
- **Single-use Step-Up challenges.** `createStepUpChallenge()` and `completeStepUpChallenge()` bind a human step-up approval to a challenge id, the agent request nonce, `mandateJti`, action, target and amount, with a short expiry (default 120 s). The policy firewall verifies challenge-bound `stepUpProof`s against the actual request.
- **Plain-English translator.** `describeMandate()` turns any mandate or sub-mandate into a jargon-free sentence for consent screens, logs and audits.
- **`MANDATE_PRESETS`.** Starter policies: `travelConcierge`, `shoppingAssistant`, `devopsReadOnly`, `treasuryHighSecurity`.
- New unit and adversarial tests for argument tampering, stores, compact tokens, key rotation and Step-Up challenges.

### MCP middleware (`@mandate-protocol/mcp-middleware`)

- `withMandateGuard` gains `extractIntentParams` for live `intentHash` recomputation.
- Accepts compact `{ token, proof }` MCP envelopes and compact HTTP headers alongside structured envelopes.

### Verifier API (`@mandate-protocol/verifier-api`)

- `expectedIntentParams` on `POST /v1/verify` and `POST /v1/verify-chain`.
- `GET /.well-known/mandate-jwks.json` and `POST /v1/receipts/verify`.

### CLI (`mandate`)

- New `mandate describe <file>` command prints the plain-English summary of a mandate or sub-mandate (`--json` for structured output).

### Mandate Studio (`apps/demo/`)

- Live plain-English **"Digital Power of Attorney"** preview card that updates as the mandate is edited.
- One-click policy presets.
- Interactive **Passkey Step-Up approval** card in the agent simulator: approve or deny a high-value action, with the challenge id shown on the receipt.
- Red Team Lab **Attack #5 — Argument-Tampering with Reused `intentHash`**, showing live server-side recomputation catching a silent recipient swap.
- Cleaner onboarding copy and layout; version labels updated to v0.2.0.

### Examples, spec and docs

- `examples/mcp-payment-guard/run.mjs` now prints `describeMandate()` and demonstrates the reused-`intentHash` recipient swap being denied by `extractIntentParams`.
- `spec/PROTOCOL_v0.1.md` section 14 (v0.2.0 extensions); `spec/THREAT_MODEL.md` section 8 updated with the resolved items.
- README updated for v0.2.0, including the revised known limitations.

### Verification

- 72/72 package tests, 17/17 spec test vectors, Mandate Studio type-check and production build, both runnable examples exit 0.

## [v0.1.20] - 2026-12-28

Release milestone: unified version `0.1.20` across all packages and Mandate Studio.

- Bumped `packages/` workspace root, `@mandate-protocol/sdk`, `@mandate-protocol/mcp-middleware`, `@mandate-protocol/verifier-api`, `@mandate-protocol/cli` and Mandate Studio to `0.1.20`.
- Internal `@mandate-protocol/sdk` dependency versions aligned to `0.1.20`.
- Verification: 50/50 package tests, 17/17 spec test vectors, Mandate Studio type-check and production build, both runnable examples.

## [v0.1.19] - 2026-12-28

- Added this changelog.
- Rewrote the README for Mandate Protocol v0.1.20 and Mandate Studio (Delegation DAG, Red Team Lab, Forensic Ledger, CLI, examples, known limitations).

## [v0.1.18] - 2026-12-28

- Added `docs/ARCHITECTURE.md`: component overview, Mermaid flow diagram, verification pipeline, and a comparison with OAuth 2.0, API keys, payment-rail-only protocols and biometric hardware.

## [v0.1.17] - 2026-12-28

- Added GitHub Actions CI (`.github/workflows/ci.yml`): package build and tests on Node 22, spec test vectors, Mandate Studio build, and both examples.
- Added optional GitHub Pages workflow (`.github/workflows/deploy-demo.yml`) for Mandate Studio (manual dispatch or demo changes on `main`).

## [v0.1.16] - 2026-12-28

- Added `examples/multi-agent-travel/run.mjs`: Human → Orchestrator Agent A → attenuated Specialist Sub-Agent B, with escalation and cascading revocation checks.
- Added `examples/mcp-payment-guard/run.mjs`: `withMandateGuard` with pairwise `did:mandate:pwh:…` subject, `intentHash` prompt-injection firewall, and compliance bundle export.

## [v0.1.15] - 2026-12-28

- Mandate Studio: Live Wire Inspector drawer showing MCP `_meta` / HTTP header traffic.
- Mandate Studio: share a mandate snapshot through the URL hash, with validation banner on load.
- Updated header, app shell, `index.html` and styles.

## [v0.1.14] - 2026-12-28

- Mandate Studio: Forensic Receipt Ledger tab with hash-chain verification, tamper detection, and compliance report export.

## [v0.1.13] - 2026-12-28

- Mandate Studio: Red Team Attack Lab with four live attacks — prompt injection, scope escalation, token replay, and kill-switch revocation.

## [v0.1.12] - 2026-12-28

- Mandate Studio: interactive Agent Mesh Delegation DAG visualizer for Human → Agent → Sub-Agent chains.

## [v0.1.11] - 2026-12-28

- Mandate Studio: browser WebCrypto engine (`studioCrypto.ts`) for sub-delegation chains, pairwise privacy subjects and the hash-chained ledger; extended studio types.

## [v0.1.10] - 2026-12-28

- Added `spec/DELEGATION_CHAINS.md`: sub-delegation chains, attenuation invariants, pairwise subjects, policy firewall and receipt ledger.
- `spec/PROTOCOL_v0.1.md`: added section 13 describing the v0.1.20 extensions.

## [v0.1.9] - 2026-12-28

- Added zero-dependency CLI `@mandate-protocol/cli` (`mandate`): `keygen`, `pairwise-sub`, `issue`, `delegate`, `sign-request`, `verify`, `inspect`.
- Registered `cli` as a workspace in `packages/package.json`.

## [v0.1.8] - 2026-12-28

- Verifier API: `POST /v1/verify-chain`, `GET /v1/ledger`, `POST /v1/ledger/verify`; `/v1/verify` enforces the policy firewall. Cloudflare Workers entry point updated.

## [v0.1.7] - 2026-12-28

- MCP middleware: `withMandateGuard`, Fetch and Express middleware accept sub-delegation chains (`subMandates`, `X-Mandate-Chain`), enforce the policy firewall, and append receipts to an optional `ReceiptLedger`.

## [v0.1.6] - 2026-12-28

- SDK: unit and adversarial security tests for privacy subjects, policy firewall, delegation chains and the receipt ledger.

## [v0.1.5] - 2026-12-28

- SDK: integrated the new primitives into core verification (`mandate.ts`), MCP/HTTP header encoding including `subMandates` (`headers.ts`), types and error codes (`types.ts`), and public exports (`index.ts`).

## [v0.1.4] - 2026-12-28

- SDK: tamper-evident hash-chained `ReceiptLedger`, Merkle root, and Markdown + JSON compliance bundle export (`ledger.ts`).

## [v0.1.3] - 2026-12-28

- SDK: cryptographic sub-delegation chains with attenuation checks, depth bound and cascading ancestor revocation (`delegation.ts`).

## [v0.1.2] - 2026-12-28

- SDK: prompt-injection policy firewall (`intentHash`, UTC hour windows, step-up proofs, allowed countries) and exact decimal minor-unit amounts (`policy.ts`).

## [v0.1.1] - 2026-12-28

- SDK: pairwise proof-of-humanity subject derivation `did:mandate:pwh:…` (`privacy.ts`).

## [v0.1.0] - 2026-12-28

- Initial release: Mandate Protocol v0.1 specification, JSON Schemas, crypto spec, threat model and test vectors.
- TypeScript SDK, MCP middleware (`withMandateGuard`, Fetch and Express), verifier API (Node and Cloudflare Workers).
- Interactive browser demo with WebCrypto ECDSA P-256 and WebAuthn passkeys.
- MIT license.
