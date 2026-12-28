import test from "node:test";
import assert from "node:assert/strict";
import {
  computeIntentHash,
  createMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  issueSubMandate,
  signAgentRequest,
  signMandate,
  type ReceiptLedgerEntry,
} from "@mandate-protocol/sdk";
import { createVerifierApp } from "../src/app.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://api.merchant.example";

test("VERIFIER API v0.1.20: /v1/verify-chain, /v1/ledger, and /v1/ledger/verify (intact & tampered)", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const sub = "human:alice@example.com";

  const app = createVerifierApp({
    audience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  });

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["payments:create", "orders:read"],
      allowedTargets: ["https://api.merchant.example/pay"],
      maxAmount: 100,
      currency: "EUR",
      ttlSeconds: 3600,
    }),
    human.privateKey,
  );

  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://api.merchant.example/pay"],
      maxAmount: 40,
      ttlSeconds: 1800,
    },
    agentA.privateKey,
  );

  const reqB = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/pay",
      action: "payments:create",
      amount: 15,
      currency: "EUR",
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );

  // 1. POST /v1/verify-chain -> 200 ALLOW
  const chainRes = await app.fetch(
    new Request("http://verifier.local/v1/verify-chain", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rootMandate: root, subMandates: [subB], agentRequest: reqB }),
    }),
  );
  assert.equal(chainRes.status, 200);
  const chainBody = (await chainRes.json()) as { valid: boolean; delegationDepth: number };
  assert.equal(chainBody.valid, true);
  assert.equal(chainBody.delegationDepth, 1);

  // 2. Revoke root -> POST /v1/verify-chain -> 403 PARENT_MANDATE_REVOKED
  await app.fetch(
    new Request("http://verifier.local/v1/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jti: root.payload.jti, reason: "compromised" }),
    }),
  );
  const reqB2 = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/pay",
      action: "payments:create",
      amount: 5,
      currency: "EUR",
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  const revokedRes = await app.fetch(
    new Request("http://verifier.local/v1/verify-chain", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rootMandate: root, subMandates: [subB], agentRequest: reqB2 }),
    }),
  );
  assert.equal(revokedRes.status, 403);
  const revokedBody = (await revokedRes.json()) as { errorCode: string };
  assert.equal(revokedBody.errorCode, "PARENT_MANDATE_REVOKED");

  // 3. GET /v1/ledger -> 2 entries
  const ledgerRes = await app.fetch(new Request("http://verifier.local/v1/ledger"));
  assert.equal(ledgerRes.status, 200);
  const ledgerData = (await ledgerRes.json()) as { count: number; entries: ReceiptLedgerEntry[] };
  assert.equal(ledgerData.count, 2);

  // 4. POST /v1/ledger/verify (internal ledger) -> 200 valid
  const verifyOwn = await app.fetch(
    new Request("http://verifier.local/v1/ledger/verify", { method: "POST" }),
  );
  assert.equal(verifyOwn.status, 200);
  assert.equal(((await verifyOwn.json()) as { valid: boolean }).valid, true);

  // 5. POST /v1/ledger/verify with tampered entry -> 422 brokenAtIndex: 0
  const tampered = structuredClone(ledgerData.entries);
  tampered[0]!.receipt.payload.amount = 9999;
  const verifyBad = await app.fetch(
    new Request("http://verifier.local/v1/ledger/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ entries: tampered }),
    }),
  );
  assert.equal(verifyBad.status, 422);
  const badBody = (await verifyBad.json()) as { valid: boolean; brokenAtIndex: number };
  assert.equal(badBody.valid, false);
  assert.equal(badBody.brokenAtIndex, 0);
});

test("VERIFIER API v0.1.20: /v1/verify enforces policy firewall (INTENT_HASH_MISMATCH)", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const sub = "human:policy@example.com";
  const app = createVerifierApp({
    audience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  });

  const intentHash = await computeIntentHash({
    action: "payments:create",
    target: "https://api.merchant.example/pay",
    params: { sku: "SAFE-1" },
  });
  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://api.merchant.example/pay"],
      maxAmount: 50,
      currency: "EUR",
      policy: { intentHash },
      ttlSeconds: 600,
    }),
    human.privateKey,
  );
  const badReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/pay",
      action: "payments:create",
      amount: 10,
      currency: "EUR",
      intentHash: "wrong-hash",
      mandateJti: mandate.payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await app.fetch(
    new Request("http://verifier.local/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: badReq }),
    }),
  );
  assert.equal(res.status, 403);
  assert.equal(((await res.json()) as { errorCode: string }).errorCode, "INTENT_HASH_MISMATCH");
});
