# Changelog

All notable changes to Mandate Protocol and Mandate Studio are documented here.
The wire protocol version stays `"0.1"` across the 0.1.x releases; the 0.1.x numbers are release milestones.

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
