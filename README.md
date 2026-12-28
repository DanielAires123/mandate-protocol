# Mandate Protocol

**Passkey-signed, revocable permissions for AI agents.**

Let a person approve exactly what an agent may do — which actions, up to what limit, until when — and let your MCP server or API verify that approval cryptographically before acting.

[Read the spec](./spec/PROTOCOL_v0.1.md) · [Try the demo locally](./apps/demo/) · [Security model](./spec/THREAT_MODEL.md) · v0.1 draft

- **Human approval with a passkey.** The consent surface shows scopes, limits and expiry; approval requires WebAuthn user verification (ECDSA P-256 / ES256).
- **Bound to the agent.** Each mandate names the agent's Ed25519 public key, and the agent signs every request, so a stolen mandate token alone is useless.
- **Enforced by the server.** Signature, trusted human key, audience, scope, amount, currency, allowed targets, call limits, expiry, replay nonce and revocation are checked before any side effect.
- **Kill-switch.** Revoke one mandate by id; verification fails closed if revocation status cannot be checked.
- **Signed receipts.** Each allow/deny decision can produce an Ed25519-signed execution receipt for audit and disputes.
- **MCP-native transport.** Mandates travel in MCP `_meta` under the prefixed key `"protocol.mandate/authorization"` (see [spec §8.2](./spec/PROTOCOL_v0.1.md)).

> **v0.1 is a draft protocol, not a standard.** A passkey approval proves that someone who can unlock a registered authenticator approved the mandate; it is not proof of unique humanity, and it is not claimed to be legally equivalent to a qualified electronic signature. The packages are not yet published to npm — use them from this repository.

## Quickstart: guard an MCP tool in 2 lines

```bash
# From the root of this repository:
cd packages
npm install
npm run build
npm test
```

```ts
import { InMemoryMandateStore } from "@mandate-protocol/sdk";
import { withMandateGuard } from "@mandate-protocol/mcp-middleware"; // Line 1

// Use a persistent store (KV, Redis, Postgres) in production.
const store = new InMemoryMandateStore();

const createCharge = withMandateGuard( // Line 2
  async (args) => {
    // Runs only if the mandate is valid, in scope, within limits and not revoked.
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
    extractAmount: (args: { amount: number; currency: string }) => args.amount,
    extractCurrency: (args: { amount: number; currency: string }) => args.currency,
    returnMcpError: true, // return an MCP error result instead of throwing
  },
);

// Register createCharge as your MCP tool handler.
// The agent sends the mandate and its signed request in
// params._meta["protocol.mandate/authorization"] of the tools/call request.
```

```ts
// Kill-switch: revoke a mandate by its jti.
store.revoke(mandateJti, "revoked by user");
```

On the client side, `encodeMcpMandateMeta(mandate, agentRequest)` from `@mandate-protocol/sdk` builds the `_meta` envelope. The legacy pre-release key `_meta.mandate` is still accepted on read; if both keys are present and differ, the request is rejected.

The same package also ships HTTP middleware: `createFetchMandateMiddleware` (Cloudflare Workers, Next.js, Hono, Deno, Bun, Node 20+) and `createExpressMandateMiddleware` (Express/Connect).

## How it works

1. **Consent & signing.** A consent surface (not the agent) shows the requested scopes, limits and expiry. The human approves with a passkey. The result is a Signed Mandate Token bound to the agent's public key.
2. **Agent request.** For each action the agent signs a request (action, target, amount, nonce, mandate id) with its own Ed25519 key.
3. **Verification.** The MCP server or API verifies the human signature against a trusted human key (pinned key or issuer-signed credential binding), checks audience, scope, constraints, expiry, replay and revocation, and returns a signed receipt.
4. **Revocation.** The human can revoke a mandate; verifiers consult the revocation store and deny with `MANDATE_REVOKED`.

## Repository layout

| Path | Contents |
|---|---|
| [`spec/`](./spec/) | [`PROTOCOL_v0.1.md`](./spec/PROTOCOL_v0.1.md), [`CRYPTO_SPEC.md`](./spec/CRYPTO_SPEC.md), [`THREAT_MODEL.md`](./spec/THREAT_MODEL.md), JSON Schemas (Draft 2020-12), test vectors, and a Portuguese security summary |
| [`packages/`](./packages/) | TypeScript monorepo: [`sdk-ts`](./packages/sdk-ts/) (`@mandate-protocol/sdk`), [`mcp-middleware`](./packages/mcp-middleware/) (`@mandate-protocol/mcp-middleware`), [`verifier-api`](./packages/verifier-api/) (`@mandate-protocol/verifier-api`, Node + Cloudflare Workers) |
| [`apps/demo/`](./apps/demo/) | Interactive React + Vite demo using real WebCrypto ECDSA P-256 and WebAuthn passkeys in the browser |
| [`docs/`](./docs/) | [`DESIGN_SYSTEM.md`](./docs/DESIGN_SYSTEM.md) for the demo UI |

## Run the tests

```bash
cd packages
npm install
npm run build
npm test
```

Spec test vectors and schema validation (Python 3, standard library only):

```bash
cd spec/test-vectors
python3 validate_schemas.py
python3 verify_vectors.py
```

## Run the demo locally

```bash
cd apps/demo
npm install
npm run dev      # local dev server
npm run build    # static build in apps/demo/dist
```

## Run the verifier API

```bash
cd packages
npm run start:verifier
```

## Known limitations (v0.1)

- The reference implementation and the draft spec still differ in some wire details (for example HTTP header names and the internal shape of the MCP `_meta` envelope, and numeric vs decimal-string amounts). See the "observed divergence" section of [`spec/THREAT_MODEL.md`](./spec/THREAT_MODEL.md).
- `InMemoryMandateStore` is for development and tests; production deployments need a persistent, shared store for revocation, nonces and cumulative spend.
- This code has not undergone an independent security audit.

## License

[MIT](./LICENSE) © 2026 Daniel Aires / Mandate Protocol contributors
