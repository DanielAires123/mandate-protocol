import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  FileMandateStore,
  InMemoryMandateStore,
  KvMandateStore,
  buildRevocationWebhookEvent,
  canonicalize,
  createMandate,
  signEd25519,
  describeMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  issueCoSignedMandate,
  signAgentRequest,
  signMandate,
  signMandateWebhook,
  verifyAgentRequest,
  verifyCoSignedMandate,
  verifyDelegationChain,
  verifyMandateWebhook,
  type KvNamespaceLike,
} from "../src/index.js";

const ISSUER = "https://consent.example";
const AUDIENCE = "https://api.treasury.example";

function makeMemoryKv(): KvNamespaceLike {
  const map = new Map<string, string>();
  return {
    async get(k) {
      return map.get(k) ?? null;
    },
    async put(k, v) {
      map.set(k, v);
    },
  };
}

test("v0.4.0 MULTISIG: 2-of-3 co-signed mandate succeeds with 2 distinct trusted signers", async () => {
  const cfo = await generateHumanKeyPair();
  const sec = await generateHumanKeyPair();
  const ceo = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = 1_800_000_000;

  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "corp:acme-treasury",
    humanPublicKey: cfo.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["treasury:wire"],
    allowedTargets: ["https://api.treasury.example/wire"],
    maxAmount: 50000,
    currency: "USD",
    maxCalls: 1,
    iat: now,
    exp: now + 3600,
  });

  const coSigned = await issueCoSignedMandate(
    payload,
    [
      { signerId: "cfo@acme.com", privateKey: cfo.privateKey },
      { signerId: "security@acme.com", privateKey: sec.privateKey },
    ],
    2,
    now,
  );

  const trustedSigners = {
    "cfo@acme.com": cfo.publicKeyBase64Url,
    "security@acme.com": sec.publicKeyBase64Url,
    "ceo@acme.com": ceo.publicKeyBase64Url,
  };

  const res = await verifyCoSignedMandate(coSigned, trustedSigners, now + 10);
  assert.equal(res.valid, true);
  assert.equal(res.decision, "ALLOW");
  assert.deepEqual(res.validSigners, ["cfo@acme.com", "security@acme.com"]);
  assert.equal(res.threshold, 2);
});

test("v0.4.0 MULTISIG: blocks duplicate-signer forgery, insufficient quorum, untrusted signer, and tampered payload", async () => {
  const cfo = await generateHumanKeyPair();
  const sec = await generateHumanKeyPair();
  const attacker = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = 1_800_000_000;

  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "corp:acme-treasury",
    humanPublicKey: cfo.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["treasury:wire"],
    allowedTargets: ["https://api.treasury.example/wire"],
    maxAmount: 50000,
    currency: "USD",
    iat: now,
    exp: now + 3600,
  });

  const trustedSigners = {
    "cfo@acme.com": cfo.publicKeyBase64Url,
    "security@acme.com": sec.publicKeyBase64Url,
  };

  const dupForged = await issueCoSignedMandate(
    payload,
    [
      { signerId: "cfo@acme.com", privateKey: cfo.privateKey },
      { signerId: "cfo@acme.com", privateKey: cfo.privateKey },
    ],
    2,
    now,
  );
  const dupRes = await verifyCoSignedMandate(dupForged, trustedSigners, now + 10);
  assert.equal(dupRes.valid, false);
  assert.equal(dupRes.errorCode, "MULTISIG_QUORUM_NOT_MET");
  assert.deepEqual(dupRes.validSigners, ["cfo@acme.com"]);

  const mixed = await issueCoSignedMandate(
    payload,
    [
      { signerId: "cfo@acme.com", privateKey: cfo.privateKey },
      { signerId: "attacker@evil.com", privateKey: attacker.privateKey },
    ],
    2,
    now,
  );
  const mixedRes = await verifyCoSignedMandate(mixed, trustedSigners, now + 10);
  assert.equal(mixedRes.valid, false);
  assert.equal(mixedRes.errorCode, "MULTISIG_QUORUM_NOT_MET");
  assert.deepEqual(mixedRes.invalidSigners, ["attacker@evil.com"]);

  const valid2 = await issueCoSignedMandate(
    payload,
    [
      { signerId: "cfo@acme.com", privateKey: cfo.privateKey },
      { signerId: "security@acme.com", privateKey: sec.privateKey },
    ],
    2,
    now,
  );
  const tampered = { ...valid2, payload: { ...valid2.payload, maxAmount: 999999 } };
  const tamperedRes = await verifyCoSignedMandate(tampered, trustedSigners, now + 10);
  assert.equal(tamperedRes.valid, false);
  assert.equal(tamperedRes.errorCode, "MULTISIG_QUORUM_NOT_MET");
  assert.equal(tamperedRes.validSigners.length, 0);

  const expiredRes = await verifyCoSignedMandate(valid2, trustedSigners, now + 4000);
  assert.equal(expiredRes.valid, false);
  assert.equal(expiredRes.errorCode, "MANDATE_EXPIRED");

  const earlyRes = await verifyCoSignedMandate(valid2, trustedSigners, now - 10);
  assert.equal(earlyRes.valid, false);
  assert.equal(earlyRes.errorCode, "MANDATE_NOT_YET_VALID");
});

test("v0.4.0 MULTISIG: rejects malformed input and invalid threshold", async () => {
  const res1 = await verifyCoSignedMandate(null, {});
  assert.equal(res1.valid, false);
  assert.equal(res1.errorCode, "MANDATE_MALFORMED");

  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = 1_800_000_000;
  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "corp:acme",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["treasury:wire"],
    allowedTargets: ["https://api.treasury.example/wire"],
    iat: now,
    exp: now + 3600,
  });

  await assert.rejects(() => issueCoSignedMandate(payload, [], 0));
  const badThreshold = await verifyCoSignedMandate(
    { payload, threshold: 0, coSignatures: [], alg: "ES256" },
    {},
    now + 10,
  );
  assert.equal(badThreshold.valid, false);
  assert.equal(badThreshold.errorCode, "INVALID_MANDATE");
});

test("v0.4.0 VELOCITY: maxCallsPerWindow stops runaway loops and recovers after sliding window passes", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const t0 = 1_800_000_000;

  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "human:alice",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.example/pay"],
    maxAmount: 1000,
    currency: "EUR",
    maxCalls: 10,
    iat: t0,
    exp: t0 + 3600,
    policy: {
      velocity: { windowSeconds: 60, maxCallsPerWindow: 2 },
    },
  });
  const mandate = await signMandate(payload, human.privateKey);
  const trustedHumanKeys = { "human:alice": human.publicKeyBase64Url };

  const makeReq = async (nonce: string, ts: number, amount = 10) =>
    signAgentRequest(
      {
        method: "POST",
        target: "https://api.treasury.example/pay",
        action: "payments:create",
        amount,
        currency: "EUR",
        timestamp: ts,
        nonce,
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );

  const r1 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("n1", t0 + 1),
    store,
    now: t0 + 1,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(r1.valid, true);

  const r2 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("n2", t0 + 10),
    store,
    now: t0 + 10,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(r2.valid, true);

  const r3 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("n3", t0 + 20),
    store,
    now: t0 + 20,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(r3.valid, false);
  assert.equal(r3.errorCode, "VELOCITY_LIMIT_EXCEEDED");
  assert.equal(store.getUsage(payload.jti).calls, 2);

  const r4 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("n4", t0 + 65),
    store,
    now: t0 + 65,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(r4.valid, true);
  assert.equal(store.getUsage(payload.jti).calls, 3);

  const desc = describeMandate(mandate);
  assert.ok(desc.includes("velocity limit"), `Expected velocity limit in description: ${desc}`);
});

test("v0.4.0 VELOCITY: maxAmountPerWindow works with FileMandateStore persistence and KvMandateStore", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const t0 = 1_800_000_000;

  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "human:bob",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.example/pay"],
    maxAmount: 500,
    currency: "USD",
    maxCalls: 20,
    iat: t0,
    exp: t0 + 3600,
    policy: {
      velocity: { windowSeconds: 120, maxAmountPerWindow: 100 },
    },
  });
  const mandate = await signMandate(payload, human.privateKey);
  const trustedHumanKeys = { "human:bob": human.publicKeyBase64Url };

  const makeReq = async (nonce: string, ts: number, amount: number) =>
    signAgentRequest(
      {
        method: "POST",
        target: "https://api.treasury.example/pay",
        action: "payments:create",
        amount,
        currency: "USD",
        timestamp: ts,
        nonce,
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );

  const dir = mkdtempSync(join(tmpdir(), "mandate-vel-"));
  try {
    const filePath = join(dir, "state.json");
    const fileStore1 = new FileMandateStore(filePath);
    const a1 = await verifyAgentRequest({
      mandate,
      agentRequest: await makeReq("f1", t0 + 1, 70),
      store: fileStore1,
      now: t0 + 1,
      expectedAudience: AUDIENCE,
      trustedHumanKeys,
    });
    assert.equal(a1.valid, true);

    const fileStore2 = new FileMandateStore(filePath);
    const a2 = await verifyAgentRequest({
      mandate,
      agentRequest: await makeReq("f2", t0 + 30, 40),
      store: fileStore2,
      now: t0 + 30,
      expectedAudience: AUDIENCE,
      trustedHumanKeys,
    });
    assert.equal(a2.valid, false);
    assert.equal(a2.errorCode, "VELOCITY_LIMIT_EXCEEDED");
    assert.equal(fileStore2.getUsage(payload.jti).spent, 70);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const kvStore = new KvMandateStore(makeMemoryKv());
  const k1 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("k1", t0 + 1, 60),
    store: kvStore,
    now: t0 + 1,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(k1.valid, true);

  const k2 = await verifyAgentRequest({
    mandate,
    agentRequest: await makeReq("k2", t0 + 5, 50),
    store: kvStore,
    now: t0 + 5,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(k2.valid, false);
  assert.equal(k2.errorCode, "VELOCITY_LIMIT_EXCEEDED");
});

test("v0.4.0 VELOCITY + DELEGATION: enforces velocity across delegation chain and blocks loosening in sub-mandate", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const t0 = 1_800_000_000;

  const rootPayload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "human:carol",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agentA.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.example/pay"],
    maxAmount: 500,
    currency: "EUR",
    maxCalls: 10,
    maxDelegationDepth: 2,
    iat: t0,
    exp: t0 + 3600,
    policy: {
      velocity: { windowSeconds: 60, maxCallsPerWindow: 2, maxAmountPerWindow: 100 },
    },
  });
  const root = await signMandate(rootPayload, human.privateKey);
  const trustedHumanKeys = { "human:carol": human.publicKeyBase64Url };

  const loosenedPayload = {
      version: "0.1" as const,
      jti: "sub-loosen-1",
      parentJti: rootPayload.jti,
      rootJti: rootPayload.jti,
      depth: 1,
      aud: AUDIENCE,
      sub: "human:carol",
      delegatorPublicKey: agentA.publicKeyBase64Url,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://api.treasury.example/pay"],
      maxAmount: 200,
      currency: "EUR",
      maxCalls: 5,
      nbf: t0,
      iat: t0,
      exp: t0 + 1800,
      policy: {
        velocity: { windowSeconds: 60, maxCallsPerWindow: 5, maxAmountPerWindow: 100 },
      },
  };
  const loosenedSub = {
    payload: loosenedPayload,
    delegatorSignature: await signEd25519(canonicalize(loosenedPayload), agentA.privateKey),
    alg: "EdDSA" as const,
  };

  const attRes = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [loosenedSub],
    store,
    now: t0 + 1,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(attRes.valid, false);
  assert.equal(attRes.errorCode, "ATTENUATION_VIOLATION");

  const tightPayload = {
      version: "0.1" as const,
      jti: "sub-tight-1",
      parentJti: rootPayload.jti,
      rootJti: rootPayload.jti,
      depth: 1,
      aud: AUDIENCE,
      sub: "human:carol",
      delegatorPublicKey: agentA.publicKeyBase64Url,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://api.treasury.example/pay"],
      maxAmount: 200,
      currency: "EUR",
      maxCalls: 5,
      nbf: t0,
      iat: t0,
      exp: t0 + 1800,
      policy: {
        velocity: { windowSeconds: 60, maxCallsPerWindow: 1, maxAmountPerWindow: 50 },
      },
  };
  const tightSub = {
    payload: tightPayload,
    delegatorSignature: await signEd25519(canonicalize(tightPayload), agentA.privateKey),
    alg: "EdDSA" as const,
  };

  const req1 = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.treasury.example/pay",
      action: "payments:create",
      amount: 25,
      currency: "EUR",
      timestamp: t0 + 2,
      nonce: "sub-n1",
      mandateJti: tightSub.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  const c1 = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [tightSub],
    agentRequest: req1,
    store,
    now: t0 + 2,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(c1.valid, true);

  const req2 = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.treasury.example/pay",
      action: "payments:create",
      amount: 10,
      currency: "EUR",
      timestamp: t0 + 10,
      nonce: "sub-n2",
      mandateJti: tightSub.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  const c2 = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [tightSub],
    agentRequest: req2,
    store,
    now: t0 + 10,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
  });
  assert.equal(c2.valid, false);
  assert.equal(c2.errorCode, "VELOCITY_LIMIT_EXCEEDED");
});

test("v0.4.0 WEBHOOKS: HMAC-SHA256 & Ed25519 sign/verify with tamper and replay protection", async () => {
  const now = 1_800_000_000;
  const event = buildRevocationWebhookEvent({
    jti: "mandate-jti-123",
    reason: "Panic kill-switch pressed by user",
    revokedBy: "human:alice",
    revokedAt: now,
  });
  assert.equal(event.event, "mandate.revoked");
  assert.equal(event.jti, "mandate-jti-123");

  const secret = "whsec_super_secret_key_v040";
  const signedHmac = await signMandateWebhook(event, secret, now);
  assert.ok(signedHmac.signature.startsWith("v1="));

  const okHmac = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody,
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    now: now + 30,
  });
  assert.equal(okHmac.valid, true);
  if (okHmac.valid) {
    assert.equal(okHmac.algorithm, "hmac-sha256");
  }

  const badBody = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody.replace("mandate-jti-123", "mandate-jti-999"),
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    now: now + 30,
  });
  assert.equal(badBody.valid, false);

  const badSecret = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody,
    headers: signedHmac.headers,
    secretOrPublicKey: "wrong_secret",
    now: now + 30,
  });
  assert.equal(badSecret.valid, false);

  const stale = await verifyMandateWebhook({
    rawBody: signedHmac.rawBody,
    headers: signedHmac.headers,
    secretOrPublicKey: secret,
    maxSkewSeconds: 60,
    now: now + 120,
  });
  assert.equal(stale.valid, false);

  const kp = await generateAgentKeyPair();
  const signedEd = await signMandateWebhook(event, kp.privateKey, now);
  assert.ok(signedEd.signature.startsWith("ed25519="));

  const okEd = await verifyMandateWebhook({
    rawBody: signedEd.rawBody,
    headers: signedEd.headers,
    secretOrPublicKey: kp.publicKeyBase64Url,
    now: now + 10,
  });
  assert.equal(okEd.valid, true);
  if (okEd.valid) {
    assert.equal(okEd.algorithm, "ed25519");
  }
});

test("v0.4.0 WEBHOOKS: rejects missing headers, malformed timestamp, and unsupported scheme", async () => {
  const missing = await verifyMandateWebhook({
    rawBody: "{}",
    headers: {},
    secretOrPublicKey: "sec",
  });
  assert.equal(missing.valid, false);

  const badTs = await verifyMandateWebhook({
    rawBody: "{}",
    headers: {
      "X-Mandate-Webhook-Timestamp": "not-a-number",
      "X-Mandate-Webhook-Signature": "v1=" + "a".repeat(64),
    },
    secretOrPublicKey: "sec",
  });
  assert.equal(badTs.valid, false);

  const badScheme = await verifyMandateWebhook({
    rawBody: "{}",
    headers: {
      "X-Mandate-Webhook-Timestamp": String(Math.floor(Date.now() / 1000)),
      "X-Mandate-Webhook-Signature": "md5=1234",
    },
    secretOrPublicKey: "sec",
  });
  assert.equal(badScheme.valid, false);
});

test("v0.4.0 MULTISIG: 3-of-3 quorum succeeds when all 3 trusted signers sign", async () => {
  const s1 = await generateHumanKeyPair();
  const s2 = await generateHumanKeyPair();
  const s3 = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = 1_800_000_000;
  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "corp:board",
    humanPublicKey: s1.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["treasury:wire"],
    allowedTargets: ["https://api.treasury.example/wire"],
    iat: now,
    exp: now + 3600,
  });
  const coSigned = await issueCoSignedMandate(
    payload,
    [
      { signerId: "s1", privateKey: s1.privateKey },
      { signerId: "s2", privateKey: s2.privateKey },
      { signerId: "s3", privateKey: s3.privateKey },
    ],
    3,
    now,
  );
  const res = await verifyCoSignedMandate(
    coSigned,
    { s1: s1.publicKeyBase64Url, s2: s2.publicKeyBase64Url, s3: s3.publicKeyBase64Url },
    now + 5,
  );
  assert.equal(res.valid, true);
  assert.equal(res.validSigners.length, 3);
});

test("v0.4.0 VELOCITY: single call exceeding maxAmountPerWindow is blocked even without prior events", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const t0 = 1_800_000_000;
  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "human:dave",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.example/pay"],
    maxAmount: 500,
    currency: "EUR",
    iat: t0,
    exp: t0 + 3600,
    policy: { velocity: { windowSeconds: 60, maxAmountPerWindow: 25 } },
  });
  const mandate = await signMandate(payload, human.privateKey);
  const req = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.treasury.example/pay",
      action: "payments:create",
      amount: 30,
      currency: "EUR",
      timestamp: t0 + 1,
      nonce: "single-big",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    now: t0 + 1,
    expectedAudience: AUDIENCE,
    trustedHumanKeys: { "human:dave": human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "VELOCITY_LIMIT_EXCEEDED");
});

test("v0.4.0 VELOCITY: invalid windowSeconds (<= 0) fails closed with INVALID_MANDATE", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const t0 = 1_800_000_000;
  const payload = createMandate({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "human:eve",
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.treasury.example/pay"],
    iat: t0,
    exp: t0 + 3600,
    policy: { velocity: { windowSeconds: 0, maxCallsPerWindow: 5 } },
  });
  const mandate = await signMandate(payload, human.privateKey);
  const req = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.treasury.example/pay",
      action: "payments:create",
      timestamp: t0 + 1,
      nonce: "bad-win",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    now: t0 + 1,
    expectedAudience: AUDIENCE,
    trustedHumanKeys: { "human:eve": human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "INVALID_MANDATE");
});

test("v0.4.0 WEBHOOKS: accepts Web Fetch Headers instance case-insensitively", async () => {
  const now = 1_800_000_000;
  const event = buildRevocationWebhookEvent({ jti: "jti-headers-test", revokedAt: now });
  const signed = await signMandateWebhook(event, "secret-headers", now);
  const h = new Headers();
  h.set("x-mandate-webhook-timestamp", String(signed.timestamp));
  h.set("x-mandate-webhook-signature", signed.signature);
  const ok = await verifyMandateWebhook({
    rawBody: signed.rawBody,
    headers: h,
    secretOrPublicKey: "secret-headers",
    now: now + 5,
  });
  assert.equal(ok.valid, true);
});
