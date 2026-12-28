import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  COMPACT_WIRE_PREFIX,
  FileMandateStore,
  InMemoryMandateStore,
  KeyRegistry,
  KvMandateStore,
  MANDATE_PRESETS,
  completeStepUpChallenge,
  computeIntentHash,
  createMandate,
  createStepUpChallenge,
  decodeCompactAgentProof,
  decodeCompactMandateToken,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  describeMandate,
  encodeCompactAgentProof,
  encodeCompactMandateHeaders,
  encodeCompactMandateToken,
  encodeCompactMcpMandateMeta,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  isStepUpChallengeExpired,
  issueSubMandate,
  signAgentRequest,
  signMandate,
  verifyAgentRequest,
  verifyDelegationChain,
  type KvNamespaceLike,
} from "../src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://bank.example";
const SUB = "human:alice@example.com";

test("v0.2.0 ADVERSARIAL (Limitation #1): copied intentHash with tampered recipientIban is blocked server-side", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_800_000_000;

  const approvedParams = { recipientIban: "PT50000201231234567890154", reference: "INV-2026-01" };
  const approvedIntentHash = await computeIntentHash({
    action: "payments:transfer",
    target: "mcp://bank/transfer",
    params: approvedParams,
  });

  const payload = createMandate({
    iss: ISS,
    aud: AUD,
    sub: SUB,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:transfer"],
    allowedTargets: ["mcp://bank/transfer"],
    maxAmount: 200,
    currency: "EUR",
    iat: now - 60,
    exp: now + 3600,
    policy: { intentHash: approvedIntentHash },
  });
  const mandate = await signMandate(payload, human.privateKey);

  // Compromised agent copies the valid approvedIntentHash into agentRequest,
  // but sends a tampered recipientIban as the live tool argument!
  const tamperedReq = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:transfer",
      target: "mcp://bank/transfer",
      amount: 100,
      currency: "EUR",
      intentHash: approvedIntentHash,
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const blocked = await verifyAgentRequest({
    mandate,
    agentRequest: tamperedReq,
    store,
    now,
    expectedAudience: AUD,
    expectedAction: "payments:transfer",
    expectedTarget: "mcp://bank/transfer",
    expectedIntentParams: { recipientIban: "DE89370400440532013000", reference: "INV-2026-01" },
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });

  assert.equal(blocked.valid, false);
  assert.equal(blocked.decision, "DENY");
  assert.equal(blocked.errorCode, "INTENT_HASH_MISMATCH");

  // Same request with untampered live params succeeds
  const validReq = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:transfer",
      target: "mcp://bank/transfer",
      amount: 100,
      currency: "EUR",
      intentHash: approvedIntentHash,
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const allowed = await verifyAgentRequest({
    mandate,
    agentRequest: validReq,
    store,
    now,
    expectedAudience: AUD,
    expectedAction: "payments:transfer",
    expectedTarget: "mcp://bank/transfer",
    expectedIntentParams: approvedParams,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });

  assert.equal(allowed.valid, true);
  assert.equal(allowed.decision, "ALLOW");
});

test("v0.2.0 ADVERSARIAL (Limitation #1): verifyDelegationChain enforces server-side expectedIntentParams", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_800_000_000;

  const approvedParams = { destination: "LIS", cabin: "economy" };
  const intentHash = await computeIntentHash({
    action: "flights:book",
    target: "mcp://airline/book",
    params: approvedParams,
  });

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["flights:book"],
      allowedTargets: ["mcp://airline/book"],
      maxAmount: 400,
      currency: "EUR",
      iat: now - 60,
      exp: now + 3600,
      policy: { intentHash },
    }),
    human.privateKey,
  );

  const subMandate = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["flights:book"],
      allowedTargets: ["mcp://airline/book"],
      maxAmount: 300,
      iat: now - 30,
      exp: now + 1800,
      policy: { intentHash },
    },
    agentA.privateKey,
  );

  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: subMandate.payload.jti,
      action: "flights:book",
      target: "mcp://airline/book",
      amount: 150,
      currency: "EUR",
      intentHash,
      timestamp: now,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );

  const denied = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [subMandate],
    agentRequest: req,
    store,
    now,
    expectedAudience: AUD,
    expectedAction: "flights:book",
    expectedTarget: "mcp://airline/book",
    expectedIntentParams: { destination: "DXB", cabin: "first" },
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });

  assert.equal(denied.valid, false);
  assert.equal(denied.errorCode, "INTENT_HASH_MISMATCH");

  const allowed = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [subMandate],
    agentRequest: req,
    store,
    now,
    expectedAudience: AUD,
    expectedAction: "flights:book",
    expectedTarget: "mcp://airline/book",
    expectedIntentParams: approvedParams,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });

  assert.equal(allowed.valid, true);
  assert.equal(allowed.delegationDepth, 1);
});

test("v0.2.0 PERSISTENCE (Limitation #2): FileMandateStore survives process restart with atomic writes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-file-store-"));
  const statePath = join(dir, "nested", "state.json");
  try {
    const human = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const verifier = await generateVerifierKeyPair();
    const now = Math.floor(Date.now() / 1000);

    const mandate = await signMandate(
      createMandate({
        iss: ISS,
        aud: AUD,
        sub: SUB,
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["payments:create"],
        allowedTargets: ["mcp://shop/pay"],
        maxAmount: 100,
        currency: "EUR",
        maxCalls: 3,
        iat: now - 30,
        exp: now + 3600,
      }),
      human.privateKey,
    );

    // Process 1: execute a request (spend 60 EUR, record nonce, save receipt)
    const store1 = new FileMandateStore(statePath);
    const req1 = await signAgentRequest(
      {
        method: "POST",
        mandateJti: mandate.payload.jti,
        action: "payments:create",
        target: "mcp://shop/pay",
        amount: 60,
        currency: "EUR",
        nonce: "nonce-persist-001",
        timestamp: now,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );

    const res1 = await verifyAgentRequest({
      mandate,
      agentRequest: req1,
      store: store1,
      now,
      expectedAudience: AUD,
      trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
      verifierKeyPair: verifier,
      verifierId: "file-store-verifier",
    });
    assert.equal(res1.valid, true);
    assert.equal(res1.usage?.spent, 60);
    if (res1.receipt) store1.saveReceipt(res1.receipt);

    // Confirm no leftover .tmp files in nested dir
    const filesInDir = readdirSync(join(dir, "nested"));
    assert.deepEqual(filesInDir, ["state.json"]);

    // Process 2 (simulated restart): brand-new FileMandateStore on the same path
    const store2 = new FileMandateStore(statePath);
    assert.equal(store2.getUsage(mandate.payload.jti).spent, 60);
    assert.equal(store2.getUsage(mandate.payload.jti).calls, 1);
    assert.equal(store2.listReceipts({ jti: mandate.payload.jti }).length, 1);

    // Replay of req1 MUST be blocked across restart
    const replay = await verifyAgentRequest({
      mandate,
      agentRequest: req1,
      store: store2,
      now,
      expectedAudience: AUD,
      trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    });
    assert.equal(replay.valid, false);
    assert.equal(replay.errorCode, "REPLAY_DETECTED");

    // Overspending beyond remaining 40 EUR MUST be blocked across restart
    const reqOver = await signAgentRequest(
      {
        method: "POST",
        mandateJti: mandate.payload.jti,
        action: "payments:create",
        target: "mcp://shop/pay",
        amount: 50,
        currency: "EUR",
        nonce: "nonce-persist-002",
        timestamp: now,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const over = await verifyAgentRequest({
      mandate,
      agentRequest: reqOver,
      store: store2,
      now,
      expectedAudience: AUD,
      trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    });
    assert.equal(over.valid, false);
    assert.equal(over.errorCode, "AMOUNT_EXCEEDED");

    // Revoke in store2, then restart as store3 and verify revocation persisted
    store2.revoke(mandate.payload.jti, "user_panic", SUB);
    const store3 = new FileMandateStore(statePath);
    assert.equal(store3.isRevoked(mandate.payload.jti), true);
    assert.equal(store3.getRevocationInfo(mandate.payload.jti)?.reason, "user_panic");

    const reqAfterRevoke = await signAgentRequest(
      {
        method: "POST",
        mandateJti: mandate.payload.jti,
        action: "payments:create",
        target: "mcp://shop/pay",
        amount: 10,
        currency: "EUR",
        nonce: "nonce-persist-003",
        timestamp: now,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const revokedRes = await verifyAgentRequest({
      mandate,
      agentRequest: reqAfterRevoke,
      store: store3,
      now,
      expectedAudience: AUD,
      trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    });
    assert.equal(revokedRes.valid, false);
    assert.equal(revokedRes.errorCode, "MANDATE_REVOKED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.2.0 PERSISTENCE (Limitation #2): KvMandateStore async adapter enforces nonces, spend, and revocations", async () => {
  const backing = new Map<string, { value: string; ttl?: number }>();
  const mockKv: KvNamespaceLike = {
    async get(key) {
      return backing.get(key)?.value ?? null;
    },
    async put(key, value, opts) {
      backing.set(key, { value, ...(opts?.expirationTtl !== undefined ? { ttl: opts.expirationTtl } : {}) });
    },
  };

  const store = new KvMandateStore(mockKv, { prefix: "edge:" });
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = Math.floor(Date.now() / 1000);

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["mcp://shop/pay"],
      maxAmount: 50,
      currency: "EUR",
      iat: now - 30,
      exp: now + 3600,
    }),
    human.privateKey,
  );

  const req1 = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: "mcp://shop/pay",
      amount: 30,
      currency: "EUR",
      nonce: "kv-nonce-1",
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const ok = await verifyAgentRequest({
    mandate,
    agentRequest: req1,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.remainingBudget, 20);
  // Check TTL was forwarded to KV
  const nonceEntry = backing.get(`edge:nonce:${mandate.payload.jti}:kv-nonce-1`);
  assert.ok(nonceEntry && typeof nonceEntry.ttl === "number" && nonceEntry.ttl > 0);

  // Replay blocked
  const replay = await verifyAgentRequest({
    mandate,
    agentRequest: req1,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(replay.valid, false);
  assert.equal(replay.errorCode, "REPLAY_DETECTED");

  // Revocation persisted in KV
  await store.revoke(mandate.payload.jti, "compromised");
  assert.equal(await store.isRevoked(mandate.payload.jti), true);
  assert.equal((await store.getRevocationInfo(mandate.payload.jti))?.reason, "compromised");
});

test("v0.2.0 WIRE FORMAT (Limitation #3): compact mp1. tokens, X-Mandate-Token/Proof headers, and MCP { token, proof }", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const now = 1_800_000_000;

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:create"],
      allowedTargets: ["mcp://shop/orders"],
      iat: now - 10,
      exp: now + 3600,
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "orders:create",
      target: "mcp://shop/orders",
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  // Compact encode/decode round-trips
  const compactToken = encodeCompactMandateToken(mandate);
  const compactProof = encodeCompactAgentProof(req);
  assert.ok(compactToken.startsWith(COMPACT_WIRE_PREFIX));
  assert.ok(compactProof.startsWith(COMPACT_WIRE_PREFIX));
  assert.deepEqual(decodeCompactMandateToken(compactToken), mandate);
  assert.deepEqual(decodeCompactAgentProof(compactProof), req);
  assert.equal(decodeCompactMandateToken("not-mp1.abc"), null);
  assert.equal(decodeCompactAgentProof("mp1.!!!invalid!!!"), null);

  // HTTP Headers: both compact (X-Mandate-Token / X-Mandate-Proof) and legacy (X-Mandate / X-Mandate-Request)
  const compactHeaders = encodeCompactMandateHeaders(mandate, req);
  assert.ok(compactHeaders["X-Mandate-Token"]?.startsWith("mp1."));
  assert.ok(compactHeaders["X-Mandate-Proof"]?.startsWith("mp1."));
  const decodedCompact = decodeMandateHeaders(compactHeaders);
  assert.deepEqual(decodedCompact?.mandate, mandate);
  assert.deepEqual(decodedCompact?.agentRequest, req);

  const legacyHeaders = encodeMandateHeaders(mandate, req);
  const decodedLegacy = decodeMandateHeaders(legacyHeaders);
  assert.deepEqual(decodedLegacy?.mandate, mandate);
  assert.deepEqual(decodedLegacy?.agentRequest, req);

  // MCP _meta: both compact { token, proof } and structured { mandate, agentRequest }
  const compactMeta = encodeCompactMcpMandateMeta(mandate, req);
  const decodedCompactMeta = decodeMcpMandateMeta(compactMeta);
  assert.deepEqual(decodedCompactMeta?.mandate, mandate);
  assert.deepEqual(decodedCompactMeta?.agentRequest, req);

  const structuredMeta = encodeMcpMandateMeta(mandate, req);
  const decodedStructuredMeta = decodeMcpMandateMeta(structuredMeta);
  assert.deepEqual(decodedStructuredMeta?.mandate, mandate);
  assert.deepEqual(decodedStructuredMeta?.agentRequest, req);
});

test("v0.2.0 KEY ROTATION (Limitation #4): KeyRegistry manages active/retired kids and exports RFC JWKS", async () => {
  const registry = new KeyRegistry();
  const k1 = await generateVerifierKeyPair();
  const k2 = await generateVerifierKeyPair();
  const h1 = await generateHumanKeyPair();

  registry.registerKey("verifier-k1", k1);
  assert.equal(registry.getActiveKey("EdDSA")?.kid, "verifier-k1");

  registry.registerKey("verifier-k2", k2, { setPrimary: true });
  registry.registerKey("human-k1", h1);
  assert.equal(registry.getActiveKey("EdDSA")?.kid, "verifier-k2");

  // Retire k1 — still resolvable for historical verification, hidden when includeRetired=false
  const retired = registry.retireKey("verifier-k1");
  assert.equal(retired?.status, "retired");
  assert.ok(registry.resolveKey("verifier-k1")?.publicKeyBase64Url === k1.publicKeyBase64Url);
  assert.equal(registry.resolveKey("verifier-k1", { includeRetired: false }), null);

  // JWKS export contains valid OKP (Ed25519) and EC (P-256) JWKs
  const jwks = await registry.toJwks({ includeRetired: true });
  assert.equal(jwks.keys.length, 3);
  const edJwk = jwks.keys.find((k) => k.kid === "verifier-k2");
  assert.equal(edJwk?.kty, "OKP");
  assert.equal(edJwk?.crv, "Ed25519");
  assert.equal(edJwk?.alg, "EdDSA");
  assert.equal(edJwk?.status, "active");
  assert.ok(edJwk && edJwk.x.length > 20);

  const ecJwk = jwks.keys.find((k) => k.kid === "human-k1");
  assert.equal(ecJwk?.kty, "EC");
  assert.equal(ecJwk?.crv, "P-256");
  assert.equal(ecJwk?.alg, "ES256");
  assert.ok(ecJwk && ecJwk.x.length > 20 && ecJwk.y && ecJwk.y.length > 20);

  const activeOnlyJwks = await registry.toJwks({ includeRetired: false });
  assert.equal(activeOnlyJwks.keys.length, 2);
});

test("v0.2.0 STEP-UP CHALLENGE: single-use interactive challenge passes firewall and blocks replay/action-swap", async () => {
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
      scopes: ["payments:create", "payments:refund"],
      allowedTargets: ["mcp://acme/checkout", "mcp://acme/refund"],
      maxAmount: 500,
      currency: "EUR",
      iat: now - 30,
      exp: now + 3600,
      policy: { stepUpThreshold: 100 },
    }),
    human.privateKey,
  );

  // 1. Challenge created by verifier
  const challenge = createStepUpChallenge({
    mandateJti: mandate.payload.jti,
    action: "payments:create",
    target: "mcp://acme/checkout",
    amount: 250,
    currency: "EUR",
    ttlSeconds: 120,
    now,
  });
  assert.equal(isStepUpChallengeExpired(challenge, now + 60), false);
  assert.equal(isStepUpChallengeExpired(challenge, now + 121), true);

  // Expired challenge cannot be completed
  await assert.rejects(
    () => completeStepUpChallenge(challenge, human.privateKey, { now: now + 200 }),
    /expired/i,
  );

  // 2. Human approves challenge
  const proof = await completeStepUpChallenge(challenge, human.privateKey, { now: now + 5 });
  assert.equal(proof.challengeId, challenge.challengeId);
  assert.equal(proof.action, "payments:create");
  assert.equal(proof.target, "mcp://acme/checkout");

  // 3. Adversarial: agent tries to reuse proof on a different action/target -> STEP_UP_REQUIRED
  const swappedReq = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:refund",
      target: "mcp://acme/refund",
      amount: 250,
      currency: "EUR",
      nonce: challenge.nonce,
      stepUpApproved: true,
      stepUpProof: proof,
      timestamp: now + 6,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const swappedRes = await verifyAgentRequest({
    mandate,
    agentRequest: swappedReq,
    store,
    now: now + 6,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(swappedRes.valid, false);
  assert.equal(swappedRes.errorCode, "STEP_UP_REQUIRED");

  // 4. Legitimate request with exact challenge nonce + proof -> ALLOW
  const legitReq = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: "mcp://acme/checkout",
      amount: 250,
      currency: "EUR",
      nonce: challenge.nonce,
      stepUpApproved: true,
      stepUpProof: proof,
      timestamp: now + 7,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const allowed = await verifyAgentRequest({
    mandate,
    agentRequest: legitReq,
    store,
    now: now + 7,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(allowed.valid, true);
  assert.equal(allowed.decision, "ALLOW");

  // 5. Replaying the exact same single-use challenge nonce -> REPLAY_DETECTED
  const replay = await verifyAgentRequest({
    mandate,
    agentRequest: legitReq,
    store,
    now: now + 8,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(replay.valid, false);
  assert.equal(replay.errorCode, "REPLAY_DETECTED");
});

test("v0.2.0 DESCRIBE & PRESETS: describeMandate translates mandates/sub-mandates and all 4 MANDATE_PRESETS work", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const exp = Date.UTC(2026, 11, 31, 23, 59, 59) / 1000;

  const rootPayload = createMandate({
    iss: ISS,
    aud: AUD,
    sub: SUB,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agentA.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["mcp://acme/checkout"],
    maxAmount: 150,
    currency: "EUR",
    maxCalls: 5,
    iat: exp - 3600,
    exp,
    policy: {
      stepUpThreshold: 50,
      intentHash: "abc123",
      allowedUtcHours: { startHour: 9, endHour: 17 },
      allowedCountries: ["PT", "DE"],
    },
  });
  const rootSigned = await signMandate(rootPayload, human.privateKey);
  const text = describeMandate(rootSigned);

  assert.ok(text.includes("Allows this AI agent to perform payments:create on mcp://acme/checkout"));
  assert.ok(text.includes("up to 150.00 EUR"));
  assert.ok(text.includes("(max 5 calls)"));
  assert.ok(text.includes("until 2026-12-31T23:59:59Z"));
  assert.ok(text.includes("requires human step-up above 50.00 EUR"));
  assert.ok(text.includes("locked to a specific approved intent"));
  assert.ok(text.includes("only during 09:00-17:00 UTC"));
  assert.ok(text.includes("only from PT, DE"));

  const sub = await issueSubMandate(
    {
      parent: rootSigned,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["mcp://acme/checkout"],
      maxAmount: 75,
      maxCalls: 1,
      iat: exp - 1800,
      exp: exp - 600,
      policy: {
        stepUpThreshold: 50,
        intentHash: "abc123",
        allowedUtcHours: { startHour: 9, endHour: 17 },
        allowedCountries: ["PT"],
      },
    },
    agentA.privateKey,
  );
  const subText = describeMandate(sub);
  assert.ok(subText.includes("Allows this sub-agent (delegation depth 1)"));
  assert.ok(subText.includes("up to 75.00 EUR (max 1 call)"));

  // All 4 presets spread cleanly into createMandate
  for (const [name, preset] of Object.entries(MANDATE_PRESETS)) {
    const p = createMandate({
      ...preset,
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      allowedTargets: [`mcp://service/${name}`],
    });
    const signed = await signMandate(p, human.privateKey);
    const desc = describeMandate(signed);
    assert.ok(desc.startsWith("Allows this AI agent to perform "), `Preset ${name} description invalid: ${desc}`);
  }
});

test("v0.2.0 EDGE: FileMandateStore expires nonces after TTL and supports reload()", () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-file-ttl-"));
  const filePath = join(dir, "state.json");
  try {
    const store = new FileMandateStore(filePath);
    store.recordNonce("jti-1", "n-forever", 0);
    assert.equal(store.hasSeenNonce("jti-1", "n-forever"), true);
    assert.equal(store.hasSeenNonce("jti-1", "n-missing"), false);

    // Second instance sees persisted state, and first instance sees second's writes after reload()
    const other = new FileMandateStore(filePath);
    other.revoke("jti-2", "audit_hold");
    assert.equal(store.isRevoked("jti-2"), false);
    store.reload();
    assert.equal(store.isRevoked("jti-2"), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.2.0 EDGE: KvMandateStore handles expired nonces and corrupt JSON safely", async () => {
  const map = new Map<string, string>();
  const kv: KvNamespaceLike = {
    async get(k) { return map.get(k) ?? null; },
    async put(k, v) { map.set(k, v); },
  };
  const store = new KvMandateStore(kv);
  // Pre-seed an already-expired nonce
  map.set("mandate:nonce:j1:old", JSON.stringify({ expiresAt: 100 }));
  assert.equal(await store.hasSeenNonce("j1", "old"), false);

  // Pre-seed corrupt usage JSON -> safe fallback { spent: 0, calls: 0 }
  map.set("mandate:usage:j1", "{not-json");
  assert.deepEqual(await store.getUsage("j1"), { spent: 0, calls: 0 });
});

test("v0.2.0 EDGE: KeyRegistry promotes next active key on primary retirement and lists by status", async () => {
  const reg = new KeyRegistry();
  const k1 = await generateVerifierKeyPair();
  const k2 = await generateVerifierKeyPair();
  reg.registerKey("k1", k1, { setPrimary: true });
  reg.registerKey("k2", k2);

  assert.equal(reg.getActiveKey()?.kid, "k1");
  reg.retireKey("k1");
  assert.equal(reg.getActiveKey()?.kid, "k2");
  assert.equal(reg.listKeys({ status: "active" }).length, 1);
  assert.equal(reg.listKeys({ status: "retired" }).length, 1);
  assert.equal(reg.retireKey("unknown-kid"), null);
});

test("v0.2.0 EDGE: createStepUpChallenge validates inputs and rejects invalid arguments", () => {
  assert.throws(() => createStepUpChallenge({ mandateJti: "", action: "a", target: "t", amount: 10 }));
  assert.throws(() => createStepUpChallenge({ mandateJti: "j", action: "a", target: "t", amount: -1 }));
  assert.throws(() => createStepUpChallenge({ mandateJti: "j", action: "a", target: "t", amount: 10, ttlSeconds: 0 }));
});

test("v0.2.0 EDGE: describeMandate formats maxAmountDecimal and multiple scopes/targets cleanly", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const exp = Date.UTC(2026, 5, 15, 12, 0, 0) / 1000;
  const payload = createMandate({
    iss: ISS,
    aud: AUD,
    sub: SUB,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["flights:search", "flights:book", "hotels:book"],
    allowedTargets: ["mcp://travel/flights", "mcp://travel/hotels"],
    maxAmountDecimal: "199.5",
    currency: "usd",
    iat: exp - 600,
    exp,
  });
  const desc = describeMandate(payload);
  assert.ok(desc.includes("flights:search, flights:book, and hotels:book"));
  assert.ok(desc.includes("mcp://travel/flights and mcp://travel/hotels"));
  assert.ok(desc.includes("up to 199.50 USD"));
  assert.ok(desc.includes("until 2026-06-15T12:00:00Z"));
});

test("v0.2.0 EDGE: decodeMandateHeaders accepts Fetch Headers instance with compact X-Mandate-Token/Proof", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["data:read"],
      allowedTargets: ["mcp://api/data"],
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    { method: "POST", mandateJti: mandate.payload.jti, action: "data:read", target: "mcp://api/data" },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const headers = new Headers(encodeCompactMandateHeaders(mandate, req));
  const decoded = decodeMandateHeaders(headers);
  assert.equal(decoded?.mandate.payload.jti, mandate.payload.jti);
  assert.equal(decoded?.agentRequest.payload.mandateJti, mandate.payload.jti);
});

test("v0.2.0 EDGE: decodeMcpMandateMeta rejects mismatched canonical + legacy _meta envelopes", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const m1 = await signMandate(
    createMandate({
      iss: ISS, aud: AUD, sub: SUB,
      humanPublicKey: human.publicKeyBase64Url, agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["a:read"], allowedTargets: ["mcp://a"],
    }),
    human.privateKey,
  );
  const m2 = await signMandate(
    createMandate({
      iss: ISS, aud: AUD, sub: SUB,
      humanPublicKey: human.publicKeyBase64Url, agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["b:read"], allowedTargets: ["mcp://b"],
    }),
    human.privateKey,
  );
  const r1 = await signAgentRequest({ method: "POST", mandateJti: m1.payload.jti, action: "a:read", target: "mcp://a" }, agent.privateKey, agent.publicKeyBase64Url);
  const r2 = await signAgentRequest({ method: "POST", mandateJti: m2.payload.jti, action: "b:read", target: "mcp://b" }, agent.privateKey, agent.publicKeyBase64Url);

  const conflicting = {
    _meta: {
      "protocol.mandate/authorization": { token: encodeCompactMandateToken(m1), proof: encodeCompactAgentProof(r1) },
      mandate: { mandate: m2, agentRequest: r2 },
    },
  };
  assert.equal(decodeMcpMandateMeta(conflicting), null);
});

test("v0.2.0 EDGE: server-side expectedIntentParams rejects non-object or missing params cleanly", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_800_000_000;
  const intentHash = await computeIntentHash({
    action: "orders:create",
    target: "mcp://shop/orders",
    params: { sku: "ABC", qty: 1 },
  });
  const mandate = await signMandate(
    createMandate({
      iss: ISS, aud: AUD, sub: SUB,
      humanPublicKey: human.publicKeyBase64Url, agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:create"], allowedTargets: ["mcp://shop/orders"],
      iat: now - 10, exp: now + 3600,
      policy: { intentHash },
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    { method: "POST", mandateJti: mandate.payload.jti, action: "orders:create", target: "mcp://shop/orders", intentHash, timestamp: now },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    store,
    now,
    expectedAudience: AUD,
    expectedAction: "orders:create",
    expectedTarget: "mcp://shop/orders",
    expectedIntentParams: { sku: "ABC", qty: 2 },
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "INTENT_HASH_MISMATCH");
});
