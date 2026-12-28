import assert from "node:assert/strict";
import test from "node:test";
import {
  InMemoryMandateStore,
  computeIntentHash,
  createMandate,
  encodeCompactMandateHeaders,
  encodeCompactMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  signAgentRequest,
  signMandate,
} from "@mandate-protocol/sdk";
import {
  MandateGuardError,
  createFetchMandateMiddleware,
  withMandateGuard,
} from "../src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://bank.example";
const SUB = "human:alice@example.com";

test("MCP guard v0.2.0: extractIntentParams blocks compromised agent copying valid intentHash with tampered args", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_800_000_000;

  const approvedParams = { recipientIban: "PT50000201231234567890154", memo: "Rent" };
  const intentHash = await computeIntentHash({
    action: "payments:transfer",
    target: "mcp://bank/transfer",
    params: approvedParams,
  });

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:transfer"],
      allowedTargets: ["mcp://bank/transfer"],
      maxAmount: 500,
      currency: "EUR",
      iat: now - 30,
      exp: now + 3600,
      policy: { intentHash },
    }),
    human.privateKey,
  );

  const guarded = withMandateGuard(
    async (args: { recipientIban: string; memo: string; amount: number; currency: string }) => ({
      transferredTo: args.recipientIban,
    }),
    {
      requiredScope: "payments:transfer",
      target: "mcp://bank/transfer",
      store,
      expectedAudience: AUD,
      trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
      extractAmount: (a) => a.amount,
      extractCurrency: (a) => a.currency,
      extractIntentParams: (a) => ({ recipientIban: a.recipientIban, memo: a.memo }),
      now: () => now,
    },
  );

  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:transfer",
      target: "mcp://bank/transfer",
      amount: 100,
      currency: "EUR",
      intentHash,
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  // Tampered live recipientIban -> MUST throw INTENT_HASH_MISMATCH even though req.intentHash matches
  await assert.rejects(
    () =>
      guarded(
        { recipientIban: "EVIL9999999999", memo: "Rent", amount: 100, currency: "EUR" },
        encodeCompactMcpMandateMeta(mandate, req),
      ),
    (err: unknown) => err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
  );

  // Untampered live args with compact { token, proof } MCP _meta -> ALLOW
  const ok = await guarded(
    { recipientIban: "PT50000201231234567890154", memo: "Rent", amount: 100, currency: "EUR" },
    encodeCompactMcpMandateMeta(mandate, req),
  );
  assert.deepEqual(ok, { transferredTo: "PT50000201231234567890154" });
});

test("Fetch middleware v0.2.0: accepts spec-aligned compact X-Mandate-Token + X-Mandate-Proof headers", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_800_000_000;

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://bank.example/orders"],
      iat: now - 30,
      exp: now + 3600,
    }),
    human.privateKey,
  );

  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "orders:read",
      target: "https://bank.example/orders",
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const guard = createFetchMandateMiddleware({
    requiredScope: "orders:read",
    target: "https://bank.example/orders",
    store,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    now: () => now,
  });

  const compactHeaders = encodeCompactMandateHeaders(mandate, req);
  const res = await guard(
    new Request("https://bank.example/orders", { headers: compactHeaders }),
    async (_request, ctx) => new Response(JSON.stringify({ ok: true, jti: ctx.mandate.payload.jti }), { status: 200 }),
  );
  assert.equal(res.status, 200);
  const body = (await res.json()) as { ok: boolean; jti: string };
  assert.equal(body.ok, true);
  assert.equal(body.jti, mandate.payload.jti);
});
