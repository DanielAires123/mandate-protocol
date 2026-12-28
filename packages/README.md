# Mandate Protocol v0.1 — Core Packages

Zero-paid-dependency TypeScript monorepo implementing **Signed Human-to-Agent Cryptographic Delegation** (compatible with Node 20+ and Cloudflare Workers via standard Web Crypto).

## Packages

- `sdk-ts/` (`@mandate-protocol/sdk`): ECDSA P-256 (ES256 / WebAuthn Passkey) human keys, Ed25519 agent & verifier keys, canonical JSON signing, `createMandate`, `signMandate`, `signAgentRequest`, `verifyAgentRequest`, `verifyWebAuthnAssertion`, `issueExecutionReceipt`, and HTTP/MCP header codecs.
- `mcp-middleware/` (`@mandate-protocol/mcp-middleware`): Drop-in `withMandateGuard` wrapper for MCP tool handlers, plus `createFetchMandateMiddleware` (Cloudflare Workers / Next.js / Fetch API) and `createExpressMandateMiddleware` (Express/Connect).
- `verifier-api/` (`@mandate-protocol/verifier-api`): Runnable Node HTTP server and Cloudflare Workers entrypoint exposing `GET /health`, `POST /v1/verify`, `POST /v1/revoke`, `GET /v1/status/:jti`, and `GET /v1/receipts`.

## Quick Start

```bash
cd /workspace/mandate-v01/packages
npm install
npm test
npm run start:verifier
```
