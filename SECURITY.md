# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release line of Mandate Protocol:

| Version | Supported |
|---|---|
| `0.5.x` | Yes |
| `0.4.x` | Critical security fixes only |
| `< 0.4.0` | No |

## Reporting a Vulnerability

**Please do not open public GitHub issues for suspected security vulnerabilities.**

Report vulnerabilities privately using **GitHub Private Vulnerability Reporting (Security Advisories)** on this repository:

- [Open a private security advisory on `DanielAires123/mandate-protocol`](https://github.com/DanielAires123/mandate-protocol/security/advisories/new)

### What to Include

To help us reproduce and triage the issue quickly, please include:

- Affected package(s) and version (e.g., `@mandate-protocol/sdk`, `@mandate-protocol/verifier-api`, `mandate-protocol` Python SDK, or `spec/`).
- A clear description of the vulnerability and its security impact (e.g., signature bypass, attenuation escalation, budget overspend, replay, or revocation bypass).
- Minimal reproduction steps, a failing test case, or a proof-of-concept payload (if applicable, include the PRNG seed or test vector).
- Any suggested mitigation or patch.

### Response Targets

- **Initial acknowledgement:** within **72 hours**
- **Triage & severity assessment:** within **7 days**
- **Fix & coordinated disclosure:** targeted within **30 days** for High/Critical issues (or an agreed timeline for complex protocol changes), with credit to the reporter unless anonymity is requested.

## Scope

### In Scope

- Core TypeScript SDK (`packages/sdk-ts` / `@mandate-protocol/sdk`)
- MCP middleware (`packages/mcp-middleware` / `@mandate-protocol/mcp-middleware`)
- Verifier API server (`packages/verifier-api` / `@mandate-protocol/verifier-api`)
- CLI (`packages/cli` / `@mandate-protocol/cli`)
- Python SDK (`packages/sdk-py` / `mandate-protocol`)
- Protocol specification, JSON schemas, and cryptographic test vectors (`spec/`)

### Out of Scope

- Social engineering or phishing against demo UI users
- Vulnerabilities in third-party browsers, operating systems, or authenticator hardware
- Denial-of-service against unauthenticated local development servers without rate limiting

## Threat Model

Mandate Protocol's assets, adversary classes (including prompt-injected agents, malicious agents, runtime key thieves, and compromised verifiers), trust assumptions, and residual risks are documented in:

- [`spec/THREAT_MODEL.md`](spec/THREAT_MODEL.md) — STRIDE analysis and adversary-centric mitigations
- [`spec/CRYPTO_SPEC.md`](spec/CRYPTO_SPEC.md) — Cryptographic algorithms, canonicalization, and signature formats
- [`spec/DELEGATION_CHAINS.md`](spec/DELEGATION_CHAINS.md) — Sub-delegation attenuation and cascading revocation rules

## Automated Assurance & Formal Verification

Mandate Protocol combines four layers of automated security testing:

1. **Cross-Language Cryptographic Test Vectors (`spec/test-vectors/`):** 17 deterministic vectors verifying canonical JSON, ES256/Ed25519 signatures, WebAuthn challenge binding, revocation events, and receipt verification across TypeScript and Python.
2. **Adversarial & Security Unit Tests (`packages/sdk-ts/test/security-audit.test.ts`, `v0120-adversarial.test.ts`):** Targeted regression tests for replay attacks, wildcard injection, scope/target bypass, algorithm confusion, and multisig quorum spoofing.
3. **Deterministic Property-Based / Fuzz Tests (`packages/sdk-ts/test/fuzz-*.test.ts`):** Seeded PRNG suites covering canonical JSON key-order independence and round-trip stability, garbage-input resilience across all signature/token/header/high-level verifiers, single-bit tamper rejection on every signed artifact, randomized parent/child delegation attenuation invariants, cascading ancestor revocation, exact fixed-point decimal parsing, budget conservation under random request sequences, and hash-chained receipt ledger tamper detection.
4. **Formal TLA+ Model Checking (`spec/formal/`):** Exhaustive TLC verification of delegation attenuation, chain-wide budget conservation, cascading revocation permanence, and single-use step-up challenges across 605,304 distinct reachable states (plus a negative broken-variant check confirming TLC catches attenuation violations).

## Audit Status

> **Important:** Mandate Protocol is an early-stage open-source specification and reference implementation. **No independent third-party security or cryptographic audit has been performed yet.**
>
> Before deploying Mandate Protocol to authorize high-value financial transactions or sensitive production actions, operators should perform an independent security review, pin trusted issuer/human keys, use durable atomic state stores for spend/nonce/revocation tracking, and enforce defense-in-depth limits at the merchant or payment processor layer.
