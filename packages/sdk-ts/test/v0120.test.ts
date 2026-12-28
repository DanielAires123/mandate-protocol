import test from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  ReceiptLedger,
  canonicalize,
  computeIntentHash,
  createMandate,
  derivePairwiseSubject,
  exportComplianceBundle,
  formatMinorUnitsToDecimal,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  isPairwiseSubject,
  issueSubMandate,
  parseDecimalToMinorUnits,
  signAgentRequest,
  signEd25519,
  signMandate,
  signStepUpProof,
  verifyAgentRequest,
  verifyDelegationChain,
  verifyLedger,
  verifyPairwiseSubjectBinding,
  type SignedSubMandate,
} from "../src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://merchant.example";
const NOW = 1_760_000_000; // 2025-10-09T08:53:20Z -> UTC hour 8

async function setupHierarchy() {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const agentC = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const sub = "human:alice@example.com";

  const rootPayload = createMandate({
    iss: ISS,
    aud: AUD,
    sub,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agentA.publicKeyBase64Url,
    scopes: ["payments:create", "orders:read", "shipping:book"],
    allowedTargets: ["https://merchant.example/pay", "https://merchant.example/orders"],
    maxAmount: 100,
    currency: "EUR",
    maxCalls: 5,
    nbf: NOW - 60,
    iat: NOW - 60,
    exp: NOW + 3600,
  });
  const rootMandate = await signMandate(rootPayload, human.privateKey);
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  return { human, agentA, agentB, agentC, verifier, sub, rootMandate, trustedHumanKeys };
}

test("DELEGATION: 2-hop chain Human -> Agent A -> Agent B verifies, issues receipt, and tracks usage", async () => {
  const { agentA, agentB, verifier, rootMandate, trustedHumanKeys } = await setupHierarchy();
  const store = new InMemoryMandateStore();

  const subB = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 40,
      currency: "EUR",
      maxCalls: 2,
      nbf: NOW - 30,
      iat: NOW - 30,
      exp: NOW + 1800,
    },
    agentA.privateKey,
  );

  const req = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 25,
      currency: "EUR",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );

  const res = await verifyDelegationChain({
    rootMandate,
    subMandates: [subB],
    agentRequest: req,
    store,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
    verifierKeyPair: verifier,
  });

  assert.equal(res.valid, true);
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.delegationDepth, 1);
  assert.equal(res.effectiveAgentPublicKey, agentB.publicKeyBase64Url);
  assert.deepEqual(res.chainJtis, [rootMandate.payload.jti, subB.payload.jti]);
  assert.equal(res.remainingBudget, 15);
  assert.ok(res.receipt);
  assert.equal(res.receipt.payload.delegationDepth, 1);
  assert.equal(store.getUsage(rootMandate.payload.jti).spent, 25);
  assert.equal(store.getUsage(subB.payload.jti).spent, 25);
});

test("DELEGATION: sibling sub-agents cannot collectively exceed root mandate budget", async () => {
  const { agentA, agentB, agentC, rootMandate, trustedHumanKeys } = await setupHierarchy();
  const store = new InMemoryMandateStore();

  const subB = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 70,
      currency: "EUR",
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1800,
    },
    agentA.privateKey,
  );
  const subC = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: agentC.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 70,
      currency: "EUR",
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1800,
    },
    agentA.privateKey,
  );

  const reqB = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 60,
      currency: "EUR",
      timestamp: NOW,
      mandateJti: subB.payload.jti,
    },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  const resB = await verifyAgentRequest({
    mandate: rootMandate,
    subMandates: [subB],
    agentRequest: reqB,
    store,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resB.valid, true);

  // Sibling C tries to spend €50 (within C's €70 cap, but 60 + 50 = 110 > root €100!)
  const reqC = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 50,
      currency: "EUR",
      timestamp: NOW,
      mandateJti: subC.payload.jti,
    },
    agentC.privateKey,
    agentC.publicKeyBase64Url,
  );
  const resC = await verifyAgentRequest({
    mandate: rootMandate,
    subMandates: [subC],
    agentRequest: reqC,
    store,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resC.valid, false);
  assert.equal(resC.errorCode, "AMOUNT_EXCEEDED");
});

test("ADVERSARIAL DELEGATION: scope escalation is blocked with ATTENUATION_VIOLATION", async () => {
  const { agentA, agentB, rootMandate, trustedHumanKeys } = await setupHierarchy();

  // Bypass issueSubMandate to craft a maliciously escalated sub-mandate signed by Agent A
  const maliciousPayload: SignedSubMandate["payload"] = {
    version: "0.1",
    jti: crypto.randomUUID(),
    parentJti: rootMandate.payload.jti,
    rootJti: rootMandate.payload.jti,
    depth: 1,
    aud: AUD,
    sub: rootMandate.payload.sub,
    delegatorPublicKey: agentA.publicKeyBase64Url,
    delegatePublicKey: agentB.publicKeyBase64Url,
    scopes: ["payments:create", "admin:delete_account"], // ESCALATED!
    allowedTargets: ["https://merchant.example/pay"],
    maxAmount: 50,
    currency: "EUR",
    nbf: NOW - 10,
    iat: NOW - 10,
    exp: NOW + 1000,
  };
  const maliciousSub: SignedSubMandate = {
    payload: maliciousPayload,
    delegatorSignature: await signEd25519(canonicalize(maliciousPayload), agentA.privateKey),
    alg: "EdDSA",
  };

  const res = await verifyDelegationChain({
    rootMandate,
    subMandates: [maliciousSub],
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "ATTENUATION_VIOLATION");
});

test("ADVERSARIAL DELEGATION: budget, currency, maxCalls, target, and TTL escalations are all blocked", async () => {
  const { agentA, agentB, rootMandate, trustedHumanKeys } = await setupHierarchy();

  const makeForged = async (overrides: Partial<SignedSubMandate["payload"]>): Promise<SignedSubMandate> => {
    const payload: SignedSubMandate["payload"] = {
      version: "0.1",
      jti: crypto.randomUUID(),
      parentJti: rootMandate.payload.jti,
      rootJti: rootMandate.payload.jti,
      depth: 1,
      aud: AUD,
      sub: rootMandate.payload.sub,
      delegatorPublicKey: agentA.publicKeyBase64Url,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 50,
      currency: "EUR",
      maxCalls: 3,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1000,
      ...overrides,
    };
    return {
      payload,
      delegatorSignature: await signEd25519(canonicalize(payload), agentA.privateKey),
      alg: "EdDSA",
    };
  };

  const cases = [
    await makeForged({ maxAmount: 150 }), // > 100
    await makeForged({ currency: "USD" }), // != EUR
    await makeForged({ maxCalls: 10 }), // > 5
    await makeForged({ allowedTargets: ["https://evil.example/drain"] }), // not in parent
    await makeForged({ exp: rootMandate.payload.exp + 1 }), // TTL escalation
    await makeForged({ nbf: (rootMandate.payload.nbf ?? rootMandate.payload.iat) - 10 }), // nbf escalation
  ];

  for (const c of cases) {
    const res = await verifyDelegationChain({
      rootMandate,
      subMandates: [c],
      now: NOW,
      expectedAudience: AUD,
      trustedHumanKeys,
    });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, "ATTENUATION_VIOLATION");
  }
});

test("ADVERSARIAL DELEGATION: depth exceeded and invalid delegator signature are blocked", async () => {
  const { agentA, agentB, agentC, rootMandate, trustedHumanKeys } = await setupHierarchy();
  const agentD = await generateAgentKeyPair();

  const sub1 = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 80,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 2000,
    },
    agentA.privateKey,
  );
  const sub2 = await issueSubMandate(
    {
      parent: sub1,
      delegatePublicKey: agentC.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 50,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1500,
    },
    agentB.privateKey,
  );
  const sub3 = await issueSubMandate(
    {
      parent: sub2,
      delegatePublicKey: agentD.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 20,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1000,
    },
    agentC.privateKey,
  );

  // Depth 3 passes with default maxDelegationDepth=3
  const ok3 = await verifyDelegationChain({
    rootMandate,
    subMandates: [sub1, sub2, sub3],
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(ok3.valid, true);
  assert.equal(ok3.delegationDepth, 3);

  // Fails when maxDelegationDepth is capped at 2
  const tooDeep = await verifyDelegationChain({
    rootMandate,
    subMandates: [sub1, sub2, sub3],
    maxDelegationDepth: 2,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(tooDeep.valid, false);
  assert.equal(tooDeep.errorCode, "DELEGATION_DEPTH_EXCEEDED");

  // Tampering with sub1 payload breaks delegator signature
  const tamperedSub1: SignedSubMandate = {
    ...sub1,
    payload: { ...sub1.payload, maxAmount: 79 },
  };
  const badSig = await verifyDelegationChain({
    rootMandate,
    subMandates: [tamperedSub1],
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(badSig.valid, false);
  assert.equal(badSig.errorCode, "INVALID_DELEGATION_SIGNATURE");
});

test("ADVERSARIAL DELEGATION: revoking root or intermediate ancestor invalidates all descendants (PARENT_MANDATE_REVOKED)", async () => {
  const { agentA, agentB, agentC, rootMandate, trustedHumanKeys } = await setupHierarchy();
  const store1 = new InMemoryMandateStore();
  const store2 = new InMemoryMandateStore();

  const sub1 = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 80,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 2000,
    },
    agentA.privateKey,
  );
  const sub2 = await issueSubMandate(
    {
      parent: sub1,
      delegatePublicKey: agentC.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 40,
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1500,
    },
    agentB.privateKey,
  );

  // Case 1: Revoke root mandate
  store1.revoke(rootMandate.payload.jti, "Emergency kill-switch");
  const resRoot = await verifyDelegationChain({
    rootMandate,
    subMandates: [sub1, sub2],
    store: store1,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resRoot.valid, false);
  assert.equal(resRoot.errorCode, "PARENT_MANDATE_REVOKED");

  // Case 2: Revoke intermediate sub1
  store2.revoke(sub1.payload.jti, "Orchestrator compromised");
  const resMid = await verifyDelegationChain({
    rootMandate,
    subMandates: [sub1, sub2],
    store: store2,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resMid.valid, false);
  assert.equal(resMid.errorCode, "PARENT_MANDATE_REVOKED");
});

test("PRIVACY: pairwise Proof-of-Humanity sub is deterministic, unlinkable across merchants, and verifiable", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();

  const subA1 = await derivePairwiseSubject(human.publicKeyBase64Url, "https://merchant-a.example");
  const subA2 = await derivePairwiseSubject(human.publicKeyBase64Url, "https://merchant-a.example");
  const subB = await derivePairwiseSubject(human.publicKeyBase64Url, "https://merchant-b.example");
  const subASalted = await derivePairwiseSubject(human.publicKeyBase64Url, "https://merchant-a.example", "epoch-2026");

  assert.equal(isPairwiseSubject(subA1), true);
  assert.equal(subA1, subA2);
  assert.notEqual(subA1, subB);
  assert.notEqual(subA1, subASalted);

  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub: subA1,
      humanRootPublicKeyBase64Url: human.publicKeyBase64Url,
      audience: "https://merchant-a.example",
    }),
    true,
  );
  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub: subA1,
      humanRootPublicKeyBase64Url: human.publicKeyBase64Url,
      audience: "https://merchant-b.example",
    }),
    false,
  );

  // Use pairwise sub directly in a real signed mandate
  const payload = createMandate({
    iss: ISS,
    aud: "https://merchant-a.example",
    sub: subA1,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["orders:read"],
    allowedTargets: ["https://merchant-a.example/orders"],
    iat: NOW - 10,
    exp: NOW + 600,
  });
  const mandate = await signMandate(payload, human.privateKey);
  const req = await signAgentRequest(
    {
      method: "GET",
      target: "https://merchant-a.example/orders",
      action: "orders:read",
      timestamp: NOW,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const verifyRes = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    now: NOW,
    expectedAudience: "https://merchant-a.example",
    trustedHumanKeys: { [subA1]: human.publicKeyBase64Url },
  });
  assert.equal(verifyRes.valid, true);
});

test("POLICY FIREWALL: semantic intentHash blocks prompt-injection parameter tampering", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const sub = "human:alice@example.com";

  const approvedIntentHash = await computeIntentHash({
    action: "payments:create",
    target: "https://merchant.example/pay",
    params: { recipient: "vendor-legit", sku: "BOOK-42", qty: 1 },
  });
  // Key-order invariant
  const sameHash = await computeIntentHash({
    action: "payments:create",
    target: "https://merchant.example/pay",
    params: { qty: 1, sku: "BOOK-42", recipient: "vendor-legit" },
  });
  assert.equal(approvedIntentHash, sameHash);

  const payload = createMandate({
    iss: ISS,
    aud: AUD,
    sub,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://merchant.example/pay"],
    maxAmount: 50,
    currency: "EUR",
    policy: { intentHash: approvedIntentHash },
    iat: NOW - 10,
    exp: NOW + 600,
  });
  const mandate = await signMandate(payload, human.privateKey);
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  // Prompt-injected agent tries to pay attacker instead
  const injectedHash = await computeIntentHash({
    action: "payments:create",
    target: "https://merchant.example/pay",
    params: { recipient: "attacker-iban", sku: "BOOK-42", qty: 1 },
  });
  const badReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 10,
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
      intentHash: injectedHash,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const denied = await verifyAgentRequest({
    mandate,
    agentRequest: badReq,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(denied.valid, false);
  assert.equal(denied.errorCode, "INTENT_HASH_MISMATCH");

  // Legitimate request with matching intentHash succeeds
  const goodReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 10,
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
      intentHash: approvedIntentHash,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const allowed = await verifyAgentRequest({
    mandate,
    agentRequest: goodReq,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(allowed.valid, true);
});

test("POLICY FIREWALL: allowedUtcHours, stepUpThreshold + stepUpProof, and allowedCountries", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const sub = "human:alice@example.com";
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  // Fixed timestamps: 10:00 UTC vs 20:00 UTC
  const utc10 = Math.floor(Date.UTC(2026, 11, 28, 10, 0, 0) / 1000);
  const utc20 = Math.floor(Date.UTC(2026, 11, 28, 20, 0, 0) / 1000);

  const payload = createMandate({
    iss: ISS,
    aud: AUD,
    sub,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://merchant.example/pay"],
    maxAmount: 500,
    currency: "EUR",
    policy: {
      allowedUtcHours: { startHour: 9, endHour: 17 },
      stepUpThreshold: 100,
      allowedCountries: ["PT", "DE"],
    },
    iat: utc10 - 60,
    exp: utc20 + 3600,
  });
  const mandate = await signMandate(payload, human.privateKey);

  // 1. Outside UTC window (20:00 UTC) -> TIME_WINDOW_DENIED
  const lateReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 50,
      currency: "EUR",
      country: "PT",
      timestamp: utc20,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const resLate = await verifyAgentRequest({
    mandate,
    agentRequest: lateReq,
    now: utc20,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resLate.valid, false);
  assert.equal(resLate.errorCode, "TIME_WINDOW_DENIED");

  // 2. Inside UTC window, disallowed country -> GEO_DENIED
  const badGeoReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 50,
      currency: "EUR",
      country: "RU",
      timestamp: utc10,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const resGeo = await verifyAgentRequest({
    mandate,
    agentRequest: badGeoReq,
    now: utc10,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resGeo.valid, false);
  assert.equal(resGeo.errorCode, "GEO_DENIED");

  // 3. Above stepUpThreshold (250 > 100) without stepUpProof -> STEP_UP_REQUIRED
  const noStepUpReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 250,
      currency: "EUR",
      country: "PT",
      timestamp: utc10,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const resNoStep = await verifyAgentRequest({
    mandate,
    agentRequest: noStepUpReq,
    now: utc10,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resNoStep.valid, false);
  assert.equal(resNoStep.errorCode, "STEP_UP_REQUIRED");

  // 4. Above stepUpThreshold WITH fresh human-signed stepUpProof -> ALLOW
  const nonce = crypto.randomUUID();
  const stepUpProof = await signStepUpProof(
    { mandateJti: payload.jti, nonce, amount: 250, approvedAt: utc10 - 5 },
    human.privateKey,
  );
  const stepUpReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 250,
      currency: "EUR",
      country: "PT",
      nonce,
      timestamp: utc10,
      mandateJti: payload.jti,
      stepUpApproved: true,
      stepUpProof,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const resStepOk = await verifyAgentRequest({
    mandate,
    agentRequest: stepUpReq,
    now: utc10,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(resStepOk.valid, true);
});

test("EXACT DECIMAL AMOUNTS: 0.10 + 0.20 = 0.30 without float drift, and dual-field smuggling is rejected", async () => {
  assert.equal(
    formatMinorUnitsToDecimal(parseDecimalToMinorUnits("0.10") + parseDecimalToMinorUnits("0.20")),
    "0.3",
  );

  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "human:alice@example.com";
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  const payload = createMandate({
    iss: ISS,
    aud: AUD,
    sub,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://merchant.example/pay"],
    maxAmountDecimal: "0.30",
    currency: "EUR",
    iat: NOW - 10,
    exp: NOW + 600,
  });
  const mandate = await signMandate(payload, human.privateKey);

  const r1 = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amountDecimal: "0.10",
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const r2 = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amountDecimal: "0.20",
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const r3 = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amountDecimal: "0.01",
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  assert.equal((await verifyAgentRequest({ mandate, agentRequest: r1, store, now: NOW, expectedAudience: AUD, trustedHumanKeys })).valid, true);
  assert.equal((await verifyAgentRequest({ mandate, agentRequest: r2, store, now: NOW, expectedAudience: AUD, trustedHumanKeys })).valid, true);
  const over = await verifyAgentRequest({ mandate, agentRequest: r3, store, now: NOW, expectedAudience: AUD, trustedHumanKeys });
  assert.equal(over.valid, false);
  assert.equal(over.errorCode, "AMOUNT_EXCEEDED");

  // Dual-field smuggling (amount != amountDecimal) -> MANDATE_MALFORMED
  const smuggle = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 0.01,
      amountDecimal: "99.99",
      currency: "EUR",
      timestamp: NOW,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const smuggleRes = await verifyAgentRequest({
    mandate,
    agentRequest: smuggle,
    store,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys,
  });
  assert.equal(smuggleRes.valid, false);
  assert.equal(smuggleRes.errorCode, "MANDATE_MALFORMED");
});

test("LEDGER: tamper-evident ReceiptLedger detects modification, deletion, reordering, and exports compliance bundle", async () => {
  const { agentA, verifier, rootMandate, trustedHumanKeys } = await setupHierarchy();
  const store = new InMemoryMandateStore();
  const ledger = new ReceiptLedger();

  for (const amt of [10, 20, 999]) {
    const req = await signAgentRequest(
      {
        method: "POST",
        target: "https://merchant.example/pay",
        action: "payments:create",
        amount: amt,
        currency: "EUR",
        timestamp: NOW,
        mandateJti: rootMandate.payload.jti,
      },
      agentA.privateKey,
      agentA.publicKeyBase64Url,
    );
    const res = await verifyAgentRequest({
      mandate: rootMandate,
      agentRequest: req,
      store,
      now: NOW,
      expectedAudience: AUD,
      trustedHumanKeys,
      verifierKeyPair: verifier,
    });
    assert.ok(res.receipt);
    await ledger.append(res.receipt, NOW);
  }

  assert.equal(ledger.size(), 3);
  const ok = await ledger.verify({ expectedVerifierPublicKey: verifier.publicKeyBase64Url });
  assert.equal(ok.valid, true);
  assert.equal(ok.count, 3);

  // Tamper 1: single-byte modification on entry 1
  const modified = ledger.getEntries();
  modified[1]!.receipt.payload.amount = 21;
  const modRes = await verifyLedger(modified);
  assert.equal(modRes.valid, false);
  assert.equal(modRes.brokenAtIndex, 1);

  // Tamper 2: delete middle entry
  const deleted = [ledger.getEntries()[0]!, ledger.getEntries()[2]!];
  const delRes = await verifyLedger(deleted);
  assert.equal(delRes.valid, false);
  assert.equal(delRes.brokenAtIndex, 1);

  // Tamper 3: reorder entries
  const reordered = [ledger.getEntries()[1]!, ledger.getEntries()[0]!, ledger.getEntries()[2]!];
  const reoRes = await verifyLedger(reordered);
  assert.equal(reoRes.valid, false);
  assert.equal(reoRes.brokenAtIndex, 0);

  // Export compliance bundle
  const bundle = await exportComplianceBundle(ledger.getEntries(), {
    organization: "Acme Payments Ltd",
    purpose: "Chargeback Defense #CB-2026-01",
    caseReference: "CB-2026-01",
  });
  assert.equal(bundle.verification.valid, true);
  assert.equal(bundle.summary.allowed, 2);
  assert.equal(bundle.summary.denied, 1);
  assert.equal(bundle.summary.totalAmountByCurrency["EUR"], 30);
  assert.ok(bundle.merkleRoot.length > 10);
  assert.ok(bundle.markdown.includes("VERIFIED (INTACT)"));
  assert.ok(JSON.parse(bundle.json).chainHeadHash === bundle.chainHeadHash);
});
