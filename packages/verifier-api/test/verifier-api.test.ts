import test from "node:test";

const ISS = "https://vault.mandate.example";
const AUD = "https://api.merchant.example";
import assert from "node:assert/strict";
import {
  MANDATE_HEADERS,
  createMandate,
  decodeReceiptHeader,
  generateAgentKeyPair,
  generateHumanKeyPair,
  signAgentRequest,
  signMandate,
  verifyExecutionReceipt,
  type SignedExecutionReceipt,
} from "@mandate-protocol/sdk";
import { startVerifierServer } from "../src/index.js";

test("verifier HTTP API end-to-end: /health, /v1/verify, /v1/status/:jti, /v1/revoke, /v1/receipts", async () => {
  const [human, agent] = await Promise.all([generateHumanKeyPair(), generateAgentKeyPair()]);
  const running = await startVerifierServer({
    port: 0,
    host: "127.0.0.1",
    audience: AUD,
    trustedHumanKeys: { "human:daniel@example.pt": human.publicKeyBase64Url },
  });
  try {

    // 1. GET /health
    const healthRes = await fetch(`${running.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as {
      status: string;
      version: string;
      verifierPublicKey: string;
    };
    assert.equal(health.status, "ok");
    assert.equal(health.version, "0.1");
    assert.ok(health.verifierPublicKey);

    const payload = createMandate({
      sub: "human:daniel@example.pt",
      iss: ISS,
      aud: AUD,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      maxAmount: 20,
      currency: "EUR",
      allowedTargets: ["https://api.merchant.example/charge"],
    });
    const mandate = await signMandate(payload, human.privateKey);

    // 2. POST /v1/verify (valid €10 spend -> 200 ALLOW)
    const req10 = await signAgentRequest(
      {
        method: "POST",
        target: "https://api.merchant.example/charge",
        action: "payments:create",
        amount: 10,
        currency: "EUR",
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const verifyOkRes = await fetch(`${running.baseUrl}/v1/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req10 }),
    });
    assert.equal(verifyOkRes.status, 200);
    const verifyOkBody = (await verifyOkRes.json()) as {
      valid: boolean;
      decision: string;
      remainingBudget: number;
      receipt: SignedExecutionReceipt;
    };
    assert.equal(verifyOkBody.valid, true);
    assert.equal(verifyOkBody.decision, "ALLOW");
    assert.equal(verifyOkBody.remainingBudget, 10);
    assert.equal(await verifyExecutionReceipt(verifyOkBody.receipt, health.verifierPublicKey), true);
    const headerReceipt = decodeReceiptHeader(verifyOkRes.headers.get(MANDATE_HEADERS.RECEIPT) ?? "");
    assert.equal(headerReceipt?.payload.receiptId, verifyOkBody.receipt.payload.receiptId);

    // 3. POST /v1/verify (over-limit €25 vs €20 cap -> 403 AMOUNT_EXCEEDED)
    const req25 = await signAgentRequest(
      {
        method: "POST",
        target: "https://api.merchant.example/charge",
        action: "payments:create",
        amount: 25,
        currency: "EUR",
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const verifyOverRes = await fetch(`${running.baseUrl}/v1/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req25 }),
    });
    assert.equal(verifyOverRes.status, 403);
    const verifyOverBody = (await verifyOverRes.json()) as { valid: boolean; errorCode: string };
    assert.equal(verifyOverBody.valid, false);
    assert.equal(verifyOverBody.errorCode, "AMOUNT_EXCEEDED");

    // 4. POST /v1/verify (replay same €10 nonce -> 409 REPLAY_DETECTED)
    const replayRes = await fetch(`${running.baseUrl}/v1/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req10 }),
    });
    assert.equal(replayRes.status, 409);
    const replayBody = (await replayRes.json()) as { errorCode: string };
    assert.equal(replayBody.errorCode, "REPLAY_DETECTED");

    // 5. GET /v1/status/:jti before revocation
    const statusBeforeRes = await fetch(`${running.baseUrl}/v1/status/${encodeURIComponent(payload.jti)}`);
    assert.equal(statusBeforeRes.status, 200);
    const statusBefore = (await statusBeforeRes.json()) as {
      revoked: boolean;
      usage: { spent: number; calls: number };
    };
    assert.equal(statusBefore.revoked, false);
    assert.equal(statusBefore.usage.spent, 10);
    assert.equal(statusBefore.usage.calls, 1);

    // 6. POST /v1/revoke (instant kill-switch)
    const revokeRes = await fetch(`${running.baseUrl}/v1/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jti: payload.jti, reason: "Kill-switch triggered" }),
    });
    assert.equal(revokeRes.status, 200);
    const revokeBody = (await revokeRes.json()) as { revoked: boolean; jti: string };
    assert.equal(revokeBody.revoked, true);
    assert.equal(revokeBody.jti, payload.jti);

    // 7. Subsequent fresh request is immediately blocked with MANDATE_REVOKED
    const reqAfterRevoke = await signAgentRequest(
      {
        method: "POST",
        target: "https://api.merchant.example/charge",
        action: "payments:create",
        amount: 2,
        currency: "EUR",
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const blockedRes = await fetch(`${running.baseUrl}/v1/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: reqAfterRevoke }),
    });
    assert.equal(blockedRes.status, 403);
    const blockedBody = (await blockedRes.json()) as { errorCode: string };
    assert.equal(blockedBody.errorCode, "MANDATE_REVOKED");

    // 8. GET /v1/receipts returns full signed audit trail (1 ALLOW + 3 DENY = 4)
    const receiptsRes = await fetch(`${running.baseUrl}/v1/receipts?jti=${encodeURIComponent(payload.jti)}`);
    assert.equal(receiptsRes.status, 200);
    const receiptsBody = (await receiptsRes.json()) as {
      count: number;
      receipts: SignedExecutionReceipt[];
    };
    assert.equal(receiptsBody.count, 4);

    const denyReceiptsRes = await fetch(
      `${running.baseUrl}/v1/receipts?jti=${encodeURIComponent(payload.jti)}&decision=DENY`,
    );
    const denyReceiptsBody = (await denyReceiptsRes.json()) as { count: number };
    assert.equal(denyReceiptsBody.count, 3);
  } finally {
    await running.close();
  }
});

test("SECURITY (verifier API): forged key, wildcards, audience, revocation unavailable, caller cannot supply trust", async () => {
  const [human, attacker, agent] = await Promise.all([
    generateHumanKeyPair(),
    generateHumanKeyPair(),
    generateAgentKeyPair(),
  ]);
  const running = await startVerifierServer({
    port: 0,
    host: "127.0.0.1",
    audience: AUD,
    trustedHumanKeys: { "human:api-sec": human.publicKeyBase64Url },
    checkRemoteRevocation: async (url) => {
      if (url.includes("down")) throw new Error("revocation endpoint unreachable");
      return false;
    },
  });
  // Server with no audience configured must fail closed
  const unconfigured = await startVerifierServer({
    port: 0,
    host: "127.0.0.1",
    trustedHumanKeys: { "human:api-sec": human.publicKeyBase64Url },
  });
  try {
    const mk = (overrides: Partial<Parameters<typeof createMandate>[0]> = {}) =>
      createMandate({
        sub: "human:api-sec",
        iss: ISS,
        aud: AUD,
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["payments:create"],
        maxAmount: 20,
        currency: "EUR",
        allowedTargets: ["https://api.merchant.example/charge"],
        ...overrides,
      });
    const post = async (base: string, body: unknown) => {
      const res = await fetch(base + "/v1/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      return { status: res.status, body: (await res.json()) as { valid: boolean; errorCode?: string } };
    };
    const reqFor = (jti: string) =>
      signAgentRequest(
        {
          method: "POST",
          target: "https://api.merchant.example/charge",
          action: "payments:create",
          amount: 5,
          currency: "EUR",
          mandateJti: jti,
        },
        agent.privateKey,
        agent.publicKeyBase64Url,
      );

    // 1. Forged self-signed mandate embedding attacker key, claiming victim sub
    const forgedPayload = mk({ humanPublicKey: attacker.publicKeyBase64Url });
    const forged = await signMandate(forgedPayload, attacker.privateKey);
    const forgedRes = await post(running.baseUrl, {
      mandate: forged,
      agentRequest: await reqFor(forgedPayload.jti),
      // caller tries to inject its own trust anchors -> must be ignored
      trustedHumanKeys: { "human:api-sec": attacker.publicKeyBase64Url },
      expectedAudience: AUD,
    });
    assert.equal(forgedRes.body.valid, false);
    assert.equal(forgedRes.body.errorCode, "UNTRUSTED_HUMAN_KEY");
    assert.equal(forgedRes.status, 401);

    // 2. Wildcard target
    const wildPayload = { ...mk(), allowedTargets: ["*"] };
    const wild = await signMandate(wildPayload, human.privateKey);
    const wildRes = await post(running.baseUrl, { mandate: wild, agentRequest: await reqFor(wildPayload.jti) });
    assert.equal(wildRes.body.errorCode, "INVALID_MANDATE");
    assert.equal(wildRes.status, 400);

    // 3. Audience mismatch
    const audPayload = mk({ aud: "https://api.other.example" });
    const audM = await signMandate(audPayload, human.privateKey);
    const audRes = await post(running.baseUrl, { mandate: audM, agentRequest: await reqFor(audPayload.jti) });
    assert.equal(audRes.body.errorCode, "AUDIENCE_MISMATCH");

    // 3b. Unconfigured audience fails closed
    const p0 = mk();
    const m0 = await signMandate(p0, human.privateKey);
    const unconfRes = await post(unconfigured.baseUrl, { mandate: m0, agentRequest: await reqFor(p0.jti) });
    assert.equal(unconfRes.body.errorCode, "AUDIENCE_MISMATCH");

    // 4. Revocation endpoint unreachable -> 503 REVOCATION_UNAVAILABLE
    const revPayload = mk({ revocationUrl: "https://vault.mandate.example/down" });
    const revM = await signMandate(revPayload, human.privateKey);
    const revRes = await post(running.baseUrl, { mandate: revM, agentRequest: await reqFor(revPayload.jti) });
    assert.equal(revRes.body.errorCode, "REVOCATION_UNAVAILABLE");
    assert.equal(revRes.status, 503);

    // 5. Legit mandate still allowed
    const okRes = await post(running.baseUrl, { mandate: m0, agentRequest: await reqFor(p0.jti) });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body.valid, true);
  } finally {
    await running.close();
    await unconfigured.close();
  }
});
