import test from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  ReceiptLedger,
  computeIntentHash,
  createMandate,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  issueSubMandate,
  signAgentRequest,
  signMandate,
} from "@mandate-protocol/sdk";
import {
  MandateGuardError,
  createExpressMandateMiddleware,
  createFetchMandateMiddleware,
  withMandateGuard,
} from "../src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://mcp.billing.example";
const NOW = 1_760_000_000;

test("MCP guard v0.1.20: verifies 2-hop sub-delegation chain, enforces policy firewall, and appends to ReceiptLedger", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const ledger = new ReceiptLedger();
  const sub = "human:alice@example.com";

  const intentHash = await computeIntentHash({
    action: "payments:create",
    target: "mcp://billing/charge",
    params: { merchant: "acme", amount: 15 },
  });

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["payments:create", "orders:read"],
      allowedTargets: ["mcp://billing/charge"],
      maxAmount: 50,
      currency: "EUR",
      policy: { intentHash, allowedCountries: ["PT"] },
      nbf: NOW - 30,
      iat: NOW - 30,
      exp: NOW + 600,
    }),
    human.privateKey,
  );

  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["mcp://billing/charge"],
      maxAmount: 20,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 300,
    },
    agentA.privateKey,
  );

  const guarded = withMandateGuard(
    async (args: { amount: number; currency: string }, extra) => ({
      charged: args.amount,
      depth: extra.mandateContext.delegationDepth,
    }),
    {
      requiredScope: "payments:create",
      target: "mcp://billing/charge",
      store,
      ledger,
      expectedAudience: AUD,
      trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
      extractAmount: (a) => a.amount,
      extractCurrency: (a) => a.currency,
      extractCountry: () => "PT",
      verifierKeyPair: verifier,
      now: () => NOW,
    },
  );

  const goodReq = await signAgentRequest(
    {
      method: "MCP",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 15,
      currency: "EUR",
      intentHash,
      country: "PT",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );

  const result = await guarded(
    { amount: 15, currency: "EUR" },
    encodeMcpMandateMeta(root, goodReq, [subB]),
  );
  assert.deepEqual(result, { charged: 15, depth: 1 });

  // Prompt-injection wrong intentHash -> INTENT_HASH_MISMATCH + recorded in ledger
  const badReq = await signAgentRequest(
    {
      method: "MCP",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 1,
      currency: "EUR",
      intentHash: "forged-intent",
      country: "PT",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  await assert.rejects(
    () => guarded({ amount: 1, currency: "EUR" }, encodeMcpMandateMeta(root, badReq, [subB])),
    (err: unknown) => err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
  );

  assert.equal(ledger.size(), 2);
  const ledgerCheck = await ledger.verify();
  assert.equal(ledgerCheck.valid, true);
});

test("Fetch & Express middleware v0.1.20: X-Mandate-Chain header & ancestor revocation -> 403 PARENT_MANDATE_REVOKED", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const ledger = new ReceiptLedger();
  const sub = "human:bob@example.com";

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://mcp.billing.example/orders"],
      nbf: NOW - 30,
      iat: NOW - 30,
      exp: NOW + 600,
    }),
    human.privateKey,
  );
  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://mcp.billing.example/orders"],
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 300,
    },
    agentA.privateKey,
  );

  const fetchMw = createFetchMandateMiddleware({
    requiredScope: "orders:read",
    target: "https://mcp.billing.example/orders",
    store,
    ledger,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    now: () => NOW,
  });

  const req1 = await signAgentRequest(
    {
      method: "GET",
      target: "https://mcp.billing.example/orders",
      action: "orders:read",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );

  const httpReq = new Request("https://mcp.billing.example/orders", {
    method: "GET",
    headers: encodeMandateHeaders(root, req1, [subB]),
  });
  const resp = await fetchMw(httpReq, (_r, ctx) => new Response(JSON.stringify({ depth: ctx.delegationDepth })));
  assert.equal(resp.status, 200);
  const data = (await resp.json()) as { depth: number };
  assert.equal(data.depth, 1);

  // Revoke root and verify Express middleware returns 403 PARENT_MANDATE_REVOKED
  store.revoke(root.payload.jti, "kill-switch");
  const expressMw = createExpressMandateMiddleware({
    requiredScope: "orders:read",
    target: "https://mcp.billing.example/orders",
    store,
    ledger,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    now: () => NOW,
  });

  const req2 = await signAgentRequest(
    {
      method: "GET",
      target: "https://mcp.billing.example/orders",
      action: "orders:read",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  let status = 200;
  let body: { error?: { code?: string } } = {};
  await expressMw(
    {
      method: "GET",
      url: "https://mcp.billing.example/orders",
      headers: encodeMandateHeaders(root, req2, [subB]),
    },
    {
      status(c) {
        status = c;
        return this;
      },
      setHeader() {},
      json(b) {
        body = b as typeof body;
      },
    },
    () => {},
  );
  assert.equal(status, 403);
  assert.equal(body.error?.code, "PARENT_MANDATE_REVOKED");
  assert.equal(ledger.size(), 2);
});
