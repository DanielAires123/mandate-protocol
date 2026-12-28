import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  FileReceiptLedger,
  InMemoryMandateStore,
  computeIntentHash,
  createMandate,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signAgentRequest,
  signHttpMessageRfc9421,
  signMandate,
} from "@mandate-protocol/sdk";
import {
  MandateGuardError,
  createExpressMandateMiddleware,
  createFetchMandateMiddleware,
  withMandateGuard,
} from "../src/index.js";

const ISS = "https://consent.v030.example";
const AUD = "https://mcp.v030.example";
const NOW = 1_760_005_000;

test("v0.3.0 MCP guard: automatically recomputes intentHash from live cleanArgs WITHOUT extractIntentParams", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const dir = mkdtempSync(join(tmpdir(), "mandate-mcp-ledger-"));
  const ledgerPath = join(dir, "ledger.json");

  try {
    const ledger = new FileReceiptLedger(ledgerPath);
    const sub = "human:auto-intent@example.com";

    const approvedArgs = { recipientIban: "PT50000201231234567890154", amount: 50, currency: "EUR" };
    const intentHash = await computeIntentHash({
      action: "payments:transfer",
      target: "mcp://bank/transfer",
      params: approvedArgs,
    });

    const mandate = await signMandate(
      createMandate({
        iss: ISS,
        aud: AUD,
        sub,
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["payments:transfer"],
        allowedTargets: ["mcp://bank/transfer"],
        maxAmount: 100,
        currency: "EUR",
        policy: { intentHash },
        nbf: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 600,
      }),
      human.privateKey,
    );

    // Note: NO extractIntentParams supplied — v0.3.0 auto-recomputes from cleanArgs!
    const guarded = withMandateGuard(
      async (args: { recipientIban: string; amount: number; currency: string }) => ({
        ok: true,
        to: args.recipientIban,
      }),
      {
        requiredScope: "payments:transfer",
        target: "mcp://bank/transfer",
        store,
        ledger,
        expectedAudience: AUD,
        trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
        verifierKeyPair: verifier,
        now: () => NOW,
      },
    );

    // 1. Valid live args match intentHash -> ALLOW
    const reqOk = await signAgentRequest(
      {
        method: "POST",
      mandateJti: mandate.payload.jti,
        action: "payments:transfer",
        target: "mcp://bank/transfer",
        amount: 50,
        currency: "EUR",
        intentHash,
        nonce: globalThis.crypto.randomUUID(),
        timestamp: NOW,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const out = await guarded(
      { ...approvedArgs, _mandate: { mandate, agentRequest: reqOk } },
      {},
    );
    assert.deepEqual(out, { ok: true, to: approvedArgs.recipientIban });

    // 2. Prompt-injected agent reuses valid intentHash with tampered recipientIban -> BLOCKED automatically!
    const reqTampered = await signAgentRequest(
      {
        method: "POST",
      mandateJti: mandate.payload.jti,
        action: "payments:transfer",
        target: "mcp://bank/transfer",
        amount: 50,
        currency: "EUR",
        intentHash,
        nonce: globalThis.crypto.randomUUID(),
        timestamp: NOW,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    await assert.rejects(
      () =>
        guarded(
          {
            recipientIban: "EVIL999999999999999999999",
            amount: 50,
            currency: "EUR",
          },
          encodeMcpMandateMeta(mandate, reqTampered),
        ),
      (err: unknown) =>
        err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
    );

    // Verify FileReceiptLedger persisted both ALLOW and DENY receipts
    const reopened = await FileReceiptLedger.open(ledgerPath);
    assert.equal(reopened.size(), 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.3.0 HTTP Fetch & Express middlewares enforce RFC 9421 HTTP Message Signatures", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "human:rfc9421@example.com";
  const url = "https://mcp.v030.example/api/charge";

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: [url],
      maxAmount: 200,
      currency: "EUR",
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );

  const mwOptions = {
    requiredScope: "payments:create",
    target: url,
    store,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    requireRfc9421Signature: true,
    rfc9421PublicKeys: {
      "agent-k1": { publicKey: agent.publicKeyBase64Url, alg: "ed25519" as const },
    },
    now: () => NOW,
  };

  const fetchMw = createFetchMandateMiddleware(mwOptions);
  const body = JSON.stringify({ amount: 30, currency: "EUR" });

  // 1. Valid RFC 9421 signed Fetch Request -> 200
  const req1 = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: url,
      amount: 30,
      currency: "EUR",
      nonce: globalThis.crypto.randomUUID(),
      timestamp: NOW,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const baseHeaders = encodeMandateHeaders(mandate, req1);
  const rfcSig = await signHttpMessageRfc9421({
    method: "POST",
    url,
    headers: baseHeaders,
    body,
    privateKey: agent.privateKey,
    keyId: "agent-k1",
    alg: "ed25519",
    created: NOW,
  });

  const okResp = await fetchMw(
    new Request(url, {
      method: "POST",
      headers: { ...baseHeaders, ...rfcSig.headers },
      body,
    }),
    async (r) => new Response(JSON.stringify({ received: await r.text() }), { status: 200 }),
  );
  assert.equal(okResp.status, 200);

  // 2. Tampered body with same RFC 9421 signature -> 401 INVALID_AGENT_SIGNATURE
  const tamperedResp = await fetchMw(
    new Request(url, {
      method: "POST",
      headers: { ...baseHeaders, ...rfcSig.headers },
      body: JSON.stringify({ amount: 9999, currency: "EUR" }),
    }),
    async () => new Response("should not run", { status: 200 }),
  );
  assert.equal(tamperedResp.status, 401);

  // 3. Express middleware enforces RFC 9421 too
  const expressMw = createExpressMandateMiddleware(mwOptions);
  const req2 = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: url,
      amount: 20,
      currency: "EUR",
      nonce: globalThis.crypto.randomUUID(),
      timestamp: NOW,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const expressBaseHeaders = encodeMandateHeaders(mandate, req2);
  const expressSig = await signHttpMessageRfc9421({
    method: "POST",
    url,
    headers: expressBaseHeaders,
    body,
    privateKey: agent.privateKey,
    keyId: "agent-k1",
    alg: "ed25519",
    created: NOW,
  });

  let nextCalled = false;
  let statusCode = 200;
  const mockRes = {
    status(code: number) {
      statusCode = code;
      return this;
    },
    setHeader() {},
    json() {},
  };
  await expressMw(
    {
      method: "POST",
      url,
      headers: { ...expressBaseHeaders, ...expressSig.headers },
      rawBody: body,
    },
    mockRes,
    () => {
      nextCalled = true;
    },
  );
  assert.equal(nextCalled, true);
  assert.equal(statusCode, 200);
});

test("v0.3.0 MCP guard: disableAutoIntentParams allows explicit opt-out while keeping agent intentHash check", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "human:optout@example.com";
  const intentHash = await computeIntentHash({
    action: "orders:read",
    target: "mcp://orders/list",
    params: { scope: "summary" },
  });
  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["mcp://orders/list"],
      policy: { intentHash },
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );
  const guarded = withMandateGuard(async (args: { page: number }) => ({ page: args.page }), {
    requiredScope: "orders:read",
    target: "mcp://orders/list",
    store,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    disableAutoIntentParams: true,
    now: () => NOW,
  });
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "orders:read",
      target: "mcp://orders/list",
      intentHash,
      nonce: globalThis.crypto.randomUUID(),
      timestamp: NOW,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await guarded({ page: 1 }, encodeMcpMandateMeta(mandate, req));
  assert.deepEqual(res, { page: 1 });
});

test("v0.3.0 HTTP Fetch middleware rejects missing RFC 9421 signature when requireRfc9421Signature is enabled", async () => {
  const store = new InMemoryMandateStore();
  const url = "https://mcp.v030.example/api/no-sig";
  const mw = createFetchMandateMiddleware({
    requiredScope: "payments:create",
    target: url,
    store,
    expectedAudience: AUD,
    requireRfc9421Signature: true,
    now: () => NOW,
  });
  const resp = await mw(
    new Request(url, { method: "POST", body: "{}" }),
    async () => new Response("ok"),
  );
  assert.equal(resp.status, 401);
});
