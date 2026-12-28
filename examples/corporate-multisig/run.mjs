#!/usr/bin/env node
// Mandate Protocol v0.4.0 — Corporate Multisig Treasury example
//
// Demonstrates the v0.4.0 enterprise features end-to-end with the built @mandate-protocol/sdk:
//   1. 2-of-3 Co-Signed Corporate Treasury Mandate (CFO, CTO, Legal):
//      1 signature -> MULTISIG_QUORUM_NOT_MET; 2 distinct signatures -> ALLOW
//   2. Sliding-window velocity policy (max 2 calls / EUR 100 per 60 s):
//      calls 1 & 2 succeed; call 3 -> VELOCITY_LIMIT_EXCEEDED; recovers after the window slides
//   3. Signed Kill-Switch Webhook (mandate.revoked): HMAC-SHA256 and Ed25519 signatures,
//      with tampered-body and replayed (stale timestamp) deliveries rejected
//
// Run (after building the packages):
//   cd packages && npm install && npm run build && cd ..
//   node examples/corporate-multisig/run.mjs

import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  buildRevocationWebhookEvent,
  createMandate,
  describeMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  issueCoSignedMandate,
  signAgentRequest,
  signMandate,
  signMandateWebhook,
  verifyAgentRequest,
  verifyCoSignedMandate,
  verifyMandateWebhook,
} from "../../packages/sdk-ts/dist/src/index.js";

const ISS = "https://consent.acme-corp.example";
const AUD = "https://api.treasury.acme-corp.example";
const WIRE_TARGET = "https://api.treasury.acme-corp.example/wire";

const log = (...a) => console.log(...a);

async function main() {
  log("=== Mandate Protocol v0.4.0 — Corporate Multisig Treasury ===\n");

  // Fixed clock for deterministic, readable output.
  const t0 = Math.floor(Date.now() / 1000);

  // --- 1. 2-of-3 Co-Signed Corporate Treasury Mandate --------------------------
  log("[1] 2-of-3 Co-Signed Corporate Treasury Mandate");
  const cfo = await generateHumanKeyPair();
  const cto = await generateHumanKeyPair();
  const legal = await generateHumanKeyPair();
  const treasuryAgent = await generateAgentKeyPair();

  const treasuryPayload = createMandate({
    iss: ISS,
    aud: AUD,
    sub: "corp:acme-treasury",
    humanPublicKey: cfo.publicKeyBase64Url,
    agentPublicKey: treasuryAgent.publicKeyBase64Url,
    scopes: ["treasury:wire"],
    allowedTargets: [WIRE_TARGET],
    maxAmountDecimal: "250000.00",
    currency: "EUR",
    maxCalls: 1,
    iat: t0,
    exp: t0 + 3600,
  });

  const trustedExecutives = {
    "cfo@acme-corp.example": cfo.publicKeyBase64Url,
    "cto@acme-corp.example": cto.publicKeyBase64Url,
    "legal@acme-corp.example": legal.publicKeyBase64Url,
  };
  log("    Executives with registered keys: CFO, CTO, Legal (quorum: 2-of-3)");
  log("    Mandate: treasury:wire up to EUR 250,000.00, valid for 1 hour");

  const oneSignature = await issueCoSignedMandate(
    treasuryPayload,
    [{ signerId: "cfo@acme-corp.example", privateKey: cfo.privateKey }],
    2,
    t0,
  );
  const oneRes = await verifyCoSignedMandate(oneSignature, trustedExecutives, t0 + 5);
  assert.equal(oneRes.valid, false);
  assert.equal(oneRes.errorCode, "MULTISIG_QUORUM_NOT_MET");
  log(`    CFO alone signs (1 of 2 required)        -> ${oneRes.decision} ${oneRes.errorCode}`);

  const cfoTwice = await issueCoSignedMandate(
    treasuryPayload,
    [
      { signerId: "cfo@acme-corp.example", privateKey: cfo.privateKey },
      { signerId: "cfo@acme-corp.example", privateKey: cfo.privateKey },
    ],
    2,
    t0,
  );
  const dupRes = await verifyCoSignedMandate(cfoTwice, trustedExecutives, t0 + 5);
  assert.equal(dupRes.valid, false);
  assert.equal(dupRes.errorCode, "MULTISIG_QUORUM_NOT_MET");
  log(`    CFO signs twice (duplicate signer)       -> ${dupRes.decision} ${dupRes.errorCode}`);

  const quorum = await issueCoSignedMandate(
    treasuryPayload,
    [
      { signerId: "cfo@acme-corp.example", privateKey: cfo.privateKey },
      { signerId: "legal@acme-corp.example", privateKey: legal.privateKey },
    ],
    2,
    t0,
  );
  const quorumRes = await verifyCoSignedMandate(quorum, trustedExecutives, t0 + 5);
  assert.equal(quorumRes.valid, true);
  assert.equal(quorumRes.decision, "ALLOW");
  assert.deepEqual(quorumRes.validSigners, ["cfo@acme-corp.example", "legal@acme-corp.example"]);
  log(`    CFO + Legal sign (2 distinct of 3)       -> ${quorumRes.decision} (valid signers: ${quorumRes.validSigners.join(", ")})\n`);

  // --- 2. Sliding-window velocity policy ---------------------------------------
  log("[2] Sliding-Window Velocity Policy (max 2 calls / EUR 100 per 60 s)");
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();

  const velocityPayload = createMandate({
    iss: ISS,
    aud: AUD,
    sub: "corp:acme-finance-ops",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.acme-corp.example/pay"],
    maxAmountDecimal: "1000.00",
    currency: "EUR",
    maxCalls: 20,
    iat: t0,
    exp: t0 + 3600,
    policy: {
      velocity: { windowSeconds: 60, maxCallsPerWindow: 2, maxAmountPerWindow: 100 },
    },
  });
  const velocityMandate = await signMandate(velocityPayload, human.privateKey);
  const trustedHumanKeys = { "corp:acme-finance-ops": human.publicKeyBase64Url };
  log(`    ${describeMandate(velocityMandate)}`);

  const call = async (label, offsetSeconds, amount) => {
    const now = t0 + offsetSeconds;
    const req = await signAgentRequest(
      {
        method: "POST",
        target: "https://api.treasury.acme-corp.example/pay",
        action: "payments:create",
        amount,
        currency: "EUR",
        timestamp: now,
        nonce: `velocity-${label}`,
        mandateJti: velocityPayload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const res = await verifyAgentRequest({
      mandate: velocityMandate,
      agentRequest: req,
      store,
      now,
      expectedAudience: AUD,
      trustedHumanKeys,
    });
    const outcome = res.valid ? "ALLOW" : `DENY ${res.errorCode}`;
    log(`    ${label} at t+${String(offsetSeconds).padStart(2, " ")}s  EUR ${amount.toFixed(2).padStart(6, " ")}  -> ${outcome}`);
    return res;
  };

  const c1 = await call("Call 1", 1, 40);
  const c2 = await call("Call 2", 10, 45);
  const c3 = await call("Call 3", 20, 10);
  assert.equal(c1.valid, true, c1.reason);
  assert.equal(c2.valid, true, c2.reason);
  assert.equal(c3.valid, false);
  assert.equal(c3.errorCode, "VELOCITY_LIMIT_EXCEEDED");
  assert.equal(store.getUsage(velocityPayload.jti).calls, 2, "blocked call must not consume usage");

  const c4 = await call("Call 4", 75, 10);
  assert.equal(c4.valid, true, c4.reason);
  log("    (Call 4 succeeds because the 60 s window has slid past calls 1 and 2)\n");

  // --- 3. Signed Kill-Switch Webhook -------------------------------------------
  log("[3] Signed Kill-Switch Webhook (mandate.revoked)");
  store.revoke(velocityPayload.jti, "Kill-switch pressed by finance ops");
  const event = buildRevocationWebhookEvent({
    jti: velocityPayload.jti,
    reason: "Kill-switch pressed by finance ops",
    revokedBy: "corp:acme-finance-ops",
    revokedAt: t0 + 80,
  });
  assert.equal(event.event, "mandate.revoked");
  log(`    Event: ${event.event} (v${event.version}) jti=${event.jti}`);

  const secret = "whsec_acme_merchant_shared_secret";
  const signedHmac = await signMandateWebhook(event, secret, t0 + 80);
  log(`    HMAC delivery: ${signedHmac.headers["X-Mandate-Webhook-Signature"].slice(0, 20)}...`);

  const okHmac = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody,
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    now: t0 + 85,
  });
  assert.equal(okHmac.valid, true, okHmac.reason);
  log(`    Merchant verifies HMAC-SHA256 signature   -> VALID (${okHmac.algorithm})`);

  const tampered = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody.replace(velocityPayload.jti, "some-other-mandate"),
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    now: t0 + 85,
  });
  assert.equal(tampered.valid, false);
  log(`    Tampered body (jti swapped)               -> REJECTED (${tampered.reason})`);

  const stale = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody,
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    now: t0 + 80 + 3600,
  });
  assert.equal(stale.valid, false);
  log(`    Replayed 1 hour later                     -> REJECTED (${stale.reason})`);

  const issuerWebhookKey = await generateVerifierKeyPair();
  const signedEd = await signMandateWebhook(event, issuerWebhookKey.privateKey, t0 + 80);
  const okEd = await verifyMandateWebhook({
    rawBody: signedEd.rawBody,
    headers: signedEd.headers,
    secretOrPublicKey: issuerWebhookKey.publicKeyBase64Url,
    now: t0 + 85,
  });
  assert.equal(okEd.valid, true, okEd.reason);
  log(`    MCP server verifies Ed25519 signature     -> VALID (${okEd.algorithm})`);

  const wrongKey = await generateVerifierKeyPair();
  const badEd = await verifyMandateWebhook({
    rawBody: signedEd.rawBody,
    headers: signedEd.headers,
    secretOrPublicKey: wrongKey.publicKeyBase64Url,
    now: t0 + 85,
  });
  assert.equal(badEd.valid, false);
  log(`    Ed25519 signature checked with wrong key  -> REJECTED (${badEd.reason})\n`);

  log("All corporate multisig, velocity, and kill-switch webhook checks passed.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
