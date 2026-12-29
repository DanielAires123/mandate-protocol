import assert from "node:assert/strict";
import test from "node:test";
import {
  KeyRegistry,
  computeIntentHash,
  createMandate,
  encodeCompactMandateHeaders,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signAgentRequest,
  signMandate,
  type SignedExecutionReceipt,
} from "@mandate-protocol/sdk";
import { createVerifierApp } from "../src/app.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://merchant.example";
const SUB = "human:alice@example.com";

test("VERIFIER API v0.2.0: /.well-known/mandate-jwks.json and /v1/receipts/verify with key rotation", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const k1 = await generateVerifierKeyPair();
  const k2 = await generateVerifierKeyPair();
  const keyRegistry = new KeyRegistry();

  const app = createVerifierApp({
    audience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    verifierKeyPair: k1,
    verifierKid: "v-k1",
    keyRegistry,
  });

  // Check /health reports v0.2.0
  const healthRes = await app.fetch(new Request("https://verifier.example/health"));
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as { sdkVersion: string };
  assert.equal(health.sdkVersion, "0.5.0");

  // Issue a receipt via /v1/verify
  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 100,
      currency: "EUR",
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: "https://merchant.example/pay",
      amount: 25,
      currency: "EUR",
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const verifyRes = await app.fetch(
    new Request("https://verifier.example/v1/verify", {
      method: "POST",
      headers: encodeCompactMandateHeaders(mandate, req),
    }),
  );
  assert.equal(verifyRes.status, 200);
  const verifyBody = (await verifyRes.json()) as { valid: boolean; receipt: SignedExecutionReceipt };
  assert.equal(verifyBody.valid, true);
  assert.ok(verifyBody.receipt);

  // Rotate keys: register k2 as primary, retire v-k1
  app.keyRegistry.registerKey("v-k2", k2, { setPrimary: true });
  app.keyRegistry.retireKey("v-k1");

  // GET /.well-known/mandate-jwks.json exposes both keys (active + retired)
  const jwksRes = await app.fetch(new Request("https://verifier.example/.well-known/mandate-jwks.json"));
  assert.equal(jwksRes.status, 200);
  const jwks = (await jwksRes.json()) as { keys: Array<{ kid: string; kty: string; status: string }> };
  assert.equal(jwks.keys.length, 2);
  assert.equal(jwks.keys.find((k) => k.kid === "v-k1")?.status, "retired");
  assert.equal(jwks.keys.find((k) => k.kid === "v-k2")?.status, "active");

  // POST /v1/receipts/verify succeeds using retired kid v-k1
  const okReceiptRes = await app.fetch(
    new Request("https://verifier.example/v1/receipts/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receipt: verifyBody.receipt, kid: "v-k1" }),
    }),
  );
  assert.equal(okReceiptRes.status, 200);
  const okReceipt = (await okReceiptRes.json()) as { valid: boolean; kid: string };
  assert.equal(okReceipt.valid, true);
  assert.equal(okReceipt.kid, "v-k1");

  // POST /v1/receipts/verify fails with wrong kid (v-k2) -> 422
  const wrongKeyRes = await app.fetch(
    new Request("https://verifier.example/v1/receipts/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receipt: verifyBody.receipt, kid: "v-k2" }),
    }),
  );
  assert.equal(wrongKeyRes.status, 422);

  // Unknown kid -> 422
  const unknownKidRes = await app.fetch(
    new Request("https://verifier.example/v1/receipts/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receipt: verifyBody.receipt, kid: "does-not-exist" }),
    }),
  );
  assert.equal(unknownKidRes.status, 422);
});

test("VERIFIER API v0.2.0: /v1/verify enforces server-side expectedIntentParams against argument tampering", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const app = createVerifierApp({
    audience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });

  const intentHash = await computeIntentHash({
    action: "payments:transfer",
    target: "https://merchant.example/wire",
    params: { recipientIban: "PT50000201231234567890154" },
  });

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:transfer"],
      allowedTargets: ["https://merchant.example/wire"],
      maxAmount: 200,
      currency: "EUR",
      policy: { intentHash },
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:transfer",
      target: "https://merchant.example/wire",
      amount: 100,
      currency: "EUR",
      intentHash,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const tamperedRes = await app.fetch(
    new Request("https://verifier.example/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        mandate,
        agentRequest: req,
        expectedAction: "payments:transfer",
        expectedTarget: "https://merchant.example/wire",
        expectedIntentParams: { recipientIban: "ATTACKER_IBAN_999" },
      }),
    }),
  );
  assert.equal(tamperedRes.status, 403);
  const tamperedBody = (await tamperedRes.json()) as { errorCode: string };
  assert.equal(tamperedBody.errorCode, "INTENT_HASH_MISMATCH");
});
