import test from "node:test";
import assert from "node:assert/strict";
import {
  createMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  signAgentRequest,
  signMandate,
  verifyMandateWebhook,
  type SignedMandateWebhook,
} from "@mandate-protocol/sdk";
import { createVerifierApp } from "../src/app.js";

test("v0.4.0 Verifier API: POST /v1/webhooks/register + signed mandate.revoked delivery on POST /v1/revoke", async () => {
  const deliveries: Array<{ url: string; payload: SignedMandateWebhook }> = [];

  const app = createVerifierApp({
    audience: "https://api.merchant.example",
    deliverWebhook: async (url, payload) => {
      deliveries.push({ url, payload });
      return { ok: true, status: 200 };
    },
  });

  const badReg = await app.fetch(
    new Request("http://localhost/v1/webhooks/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "ftp://invalid", secret: "sec" }),
    }),
  );
  assert.equal(badReg.status, 400);

  const secret = "whsec_merchant_prod_123";
  const regRes = await app.fetch(
    new Request("http://localhost/v1/webhooks/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url: "https://merchant.example/webhooks/mandate",
        secret,
        events: ["mandate.revoked"],
      }),
    }),
  );
  assert.equal(regRes.status, 201);
  const regJson = (await regRes.json()) as { id: string; url: string; events: string[] };
  assert.ok(regJson.id);
  assert.equal(regJson.url, "https://merchant.example/webhooks/mandate");

  const revokeRes = await app.fetch(
    new Request("http://localhost/v1/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jti: "jti-kill-switch-42",
        reason: "Compromised sub-agent",
        revokedBy: "human:alice",
      }),
    }),
  );
  assert.equal(revokeRes.status, 200);
  const revokeJson = (await revokeRes.json()) as {
    revoked: boolean;
    jti: string;
    webhooksDelivered: number;
    webhookDeliveries: Array<{ ok: boolean; url: string }>;
  };
  assert.equal(revokeJson.revoked, true);
  assert.equal(revokeJson.webhooksDelivered, 1);
  assert.equal(deliveries.length, 1);

  const delivered = deliveries[0]!;
  assert.equal(delivered.url, "https://merchant.example/webhooks/mandate");
  const parsedEvent = JSON.parse(delivered.payload.rawBody) as { event: string; jti: string; reason: string };
  assert.equal(parsedEvent.event, "mandate.revoked");
  assert.equal(parsedEvent.jti, "jti-kill-switch-42");
  assert.equal(parsedEvent.reason, "Compromised sub-agent");

  const verified = await verifyMandateWebhook({
    rawBody: delivered.payload.rawBody,
    headers: delivered.payload.headers,
    secretOrPublicKey: secret,
  });
  assert.equal(verified.valid, true);
});

test("v0.4.0 Verifier API: webhook delivery error does not fail revocation and respects event filters", async () => {
  const deliveredUrls: string[] = [];
  const app = createVerifierApp({
    audience: "https://api.merchant.example",
    deliverWebhook: async (url) => {
      deliveredUrls.push(url);
      if (url.includes("failing")) {
        throw new Error("ECONNREFUSED");
      }
      return { ok: true, status: 200 };
    },
  });

  app.webhookRegistry.register({ url: "https://failing.example/hook", secret: "s1", events: ["mandate.revoked"] });
  app.webhookRegistry.register({ url: "https://healthy.example/hook", secret: "s2", events: ["*"] });
  app.webhookRegistry.register({ url: "https://other.example/hook", secret: "s3", events: ["other.event"] });

  const res = await app.fetch(
    new Request("http://localhost/v1/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jti: "jti-resilient-1" }),
    }),
  );
  assert.equal(res.status, 200);
  const body = (await res.json()) as {
    revoked: boolean;
    webhooksDelivered: number;
    webhookDeliveries: Array<{ ok: boolean; url: string; error?: string }>;
  };
  assert.equal(body.revoked, true);
  assert.equal(body.webhooksDelivered, 1);
  assert.equal(body.webhookDeliveries.length, 2);
  assert.deepEqual(deliveredUrls, ["https://failing.example/hook", "https://healthy.example/hook"]);
  assert.equal(body.webhookDeliveries[0]!.ok, false);
  assert.equal(body.webhookDeliveries[1]!.ok, true);
});

test("v0.4.0 Verifier API: POST /v1/verify returns HTTP 429 on VELOCITY_LIMIT_EXCEEDED", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const aud = "https://api.merchant.example";
  const now = Math.floor(Date.now() / 1000);

  const app = createVerifierApp({
    audience: aud,
    trustedHumanKeys: { "human:vel": human.publicKeyBase64Url },
  });

  const payload = createMandate({
    iss: "https://consent.example",
    aud,
    sub: "human:vel",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.merchant.example/pay"],
    maxAmount: 500,
    currency: "EUR",
    maxCalls: 10,
    iat: now - 10,
    exp: now + 3600,
    policy: { velocity: { windowSeconds: 60, maxCallsPerWindow: 1 } },
  });
  const mandate = await signMandate(payload, human.privateKey);

  const callVerify = async (nonce: string) => {
    const agentRequest = await signAgentRequest(
      {
        method: "POST",
        target: "https://api.merchant.example/pay",
        action: "payments:create",
        amount: 10,
        currency: "EUR",
        timestamp: now,
        nonce,
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    return app.fetch(
      new Request("http://localhost/v1/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ mandate, agentRequest }),
      }),
    );
  };

  const r1 = await callVerify("vel-1");
  assert.equal(r1.status, 200);

  const r2 = await callVerify("vel-2");
  assert.equal(r2.status, 429);
  const j2 = (await r2.json()) as { errorCode: string };
  assert.equal(j2.errorCode, "VELOCITY_LIMIT_EXCEEDED");
});
