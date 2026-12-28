import test from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  ReceiptLedger,
  canonicalize,
  computeIntentHash,
  createMandate,
  derivePairwiseSubject,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  isUtcHourAllowed,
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
const NOW = 1_760_000_000;

test("ADVERSARIAL POLICY ATTENUATION: sub-mandate cannot override intentHash, raise stepUpThreshold, widen countries, or widen UTC hours", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const sub = "human:alice@example.com";
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  const rootIntent = await computeIntentHash({
    action: "payments:create",
    target: "https://merchant.example/pay",
    params: { sku: "ITEM-1" },
  });

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 200,
      currency: "EUR",
      policy: {
        intentHash: rootIntent,
        stepUpThreshold: 50,
        allowedCountries: ["PT", "DE"],
        allowedUtcHours: { startHour: 9, endHour: 17 },
      },
      nbf: NOW - 60,
      iat: NOW - 60,
      exp: NOW + 3600,
    }),
    human.privateKey,
  );

  const forgeSubWithPolicy = async (policy: SignedSubMandate["payload"]["policy"]): Promise<SignedSubMandate> => {
    const payload: SignedSubMandate["payload"] = {
      version: "0.1",
      jti: crypto.randomUUID(),
      parentJti: root.payload.jti,
      rootJti: root.payload.jti,
      depth: 1,
      aud: AUD,
      sub,
      delegatorPublicKey: agentA.publicKeyBase64Url,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 100,
      currency: "EUR",
      nbf: NOW - 10,
      iat: NOW - 10,
      exp: NOW + 1800,
      ...(policy !== undefined ? { policy } : {}),
    };
    return {
      payload,
      delegatorSignature: await signEd25519(canonicalize(payload), agentA.privateKey),
      alg: "EdDSA",
    };
  };

  const attacks = [
    await forgeSubWithPolicy({ intentHash: "different-intent-hash" }),
    await forgeSubWithPolicy({ stepUpThreshold: 150 }), // raised above 50
    await forgeSubWithPolicy({ allowedCountries: ["PT", "US"] }), // US not in parent
    await forgeSubWithPolicy({ allowedUtcHours: { startHour: 8, endHour: 18 } }), // wider than 9..17
  ];

  for (const atk of attacks) {
    const res = await verifyDelegationChain({
      rootMandate: root,
      subMandates: [atk],
      now: NOW,
      expectedAudience: AUD,
      trustedHumanKeys,
    });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, "ATTENUATION_VIOLATION");
  }
});

test("POLICY FIREWALL: wrap-around UTC hour window (22..6) allows overnight and blocks midday", () => {
  const overnight = { startHour: 22, endHour: 6 };
  assert.equal(isUtcHourAllowed(22, overnight), true);
  assert.equal(isUtcHourAllowed(23, overnight), true);
  assert.equal(isUtcHourAllowed(0, overnight), true);
  assert.equal(isUtcHourAllowed(5, overnight), true);
  assert.equal(isUtcHourAllowed(6, overnight), false);
  assert.equal(isUtcHourAllowed(12, overnight), false);
  assert.equal(isUtcHourAllowed(21, overnight), false);
});

test("ADVERSARIAL STEP-UP: forged human key or stale stepUpProof is rejected with STEP_UP_REQUIRED", async () => {
  const human = await generateHumanKeyPair();
  const attacker = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const sub = "human:alice@example.com";
  const trustedHumanKeys = { [sub]: human.publicKeyBase64Url };

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://merchant.example/pay"],
      maxAmount: 500,
      currency: "EUR",
      policy: { stepUpThreshold: 50 },
      iat: NOW - 600,
      exp: NOW + 3600,
    }),
    human.privateKey,
  );

  // Forged proof signed by attacker
  const nonce1 = crypto.randomUUID();
  const forgedProof = await signStepUpProof(
    { mandateJti: mandate.payload.jti, nonce: nonce1, amount: 200, approvedAt: NOW },
    attacker.privateKey,
  );
  const req1 = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 200,
      currency: "EUR",
      nonce: nonce1,
      timestamp: NOW,
      mandateJti: mandate.payload.jti,
      stepUpApproved: true,
      stepUpProof: forgedProof,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const r1 = await verifyAgentRequest({ mandate, agentRequest: req1, now: NOW, expectedAudience: AUD, trustedHumanKeys });
  assert.equal(r1.valid, false);
  assert.equal(r1.errorCode, "STEP_UP_REQUIRED");

  // Stale proof (500s old > 300s default maxStepUpAgeSeconds)
  const nonce2 = crypto.randomUUID();
  const staleProof = await signStepUpProof(
    { mandateJti: mandate.payload.jti, nonce: nonce2, amount: 200, approvedAt: NOW - 500 },
    human.privateKey,
  );
  const req2 = await signAgentRequest(
    {
      method: "POST",
      target: "https://merchant.example/pay",
      action: "payments:create",
      amount: 200,
      currency: "EUR",
      nonce: nonce2,
      timestamp: NOW,
      mandateJti: mandate.payload.jti,
      stepUpApproved: true,
      stepUpProof: staleProof,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const r2 = await verifyAgentRequest({ mandate, agentRequest: req2, now: NOW, expectedAudience: AUD, trustedHumanKeys });
  assert.equal(r2.valid, false);
  assert.equal(r2.errorCode, "STEP_UP_REQUIRED");
});

test("ADVERSARIAL GEO-FENCE: spoofed request country vs server-observed expectedCountry is rejected (GEO_DENIED)", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const sub = "human:alice@example.com";
  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      policy: { allowedCountries: ["PT"] },
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    {
      method: "GET",
      target: "https://merchant.example/orders",
      action: "orders:read",
      country: "PT", // Agent claims PT
      timestamp: NOW,
      mandateJti: mandate.payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    expectedCountry: "KP", // Server Geo-IP sees KP
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "GEO_DENIED");
});

test("ADVERSARIAL DELEGATION: root maxDelegationDepth=0 forbids any sub-delegation", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const sub = "human:alice@example.com";

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      maxDelegationDepth: 0,
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );
  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      nbf: NOW - 5,
      iat: NOW - 5,
      exp: NOW + 300,
    },
    agentA.privateKey,
  );
  const res = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [subB],
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "DELEGATION_DEPTH_EXCEEDED");
});

test("DELEGATION: revoking leaf sub-mandate returns MANDATE_REVOKED (distinct from PARENT_MANDATE_REVOKED)", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "human:alice@example.com";

  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );
  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      nbf: NOW - 5,
      iat: NOW - 5,
      exp: NOW + 300,
    },
    agentA.privateKey,
  );
  store.revoke(subB.payload.jti, "leaf revoked");
  const res = await verifyDelegationChain({
    rootMandate: root,
    subMandates: [subB],
    store,
    now: NOW,
    expectedAudience: AUD,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "MANDATE_REVOKED");
});

test("ADVERSARIAL DELEGATION: sub-mandate aud mismatch and parentJti mismatch are rejected", async () => {
  const human = await generateHumanKeyPair();
  const agentA = await generateAgentKeyPair();
  const agentB = await generateAgentKeyPair();
  const sub = "human:alice@example.com";
  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );

  for (const patch of [{ aud: "https://other.example" }, { parentJti: crypto.randomUUID() }]) {
    const payload: SignedSubMandate["payload"] = {
      version: "0.1",
      jti: crypto.randomUUID(),
      parentJti: root.payload.jti,
      rootJti: root.payload.jti,
      depth: 1,
      aud: AUD,
      sub,
      delegatorPublicKey: agentA.publicKeyBase64Url,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      nbf: NOW - 5,
      iat: NOW - 5,
      exp: NOW + 300,
      ...patch,
    };
    const forged: SignedSubMandate = {
      payload,
      delegatorSignature: await signEd25519(canonicalize(payload), agentA.privateKey),
      alg: "EdDSA",
    };
    const res = await verifyDelegationChain({
      rootMandate: root,
      subMandates: [forged],
      now: NOW,
      expectedAudience: AUD,
      trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, "ATTENUATION_VIOLATION");
  }
});

test("PRIVACY: verifyPairwiseSubjectBinding rejects wrong salt, wrong key, and non-pairwise sub", async () => {
  const human1 = await generateHumanKeyPair();
  const human2 = await generateHumanKeyPair();
  const sub = await derivePairwiseSubject(human1.publicKeyBase64Url, AUD, "salt-A");

  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub,
      humanRootPublicKeyBase64Url: human1.publicKeyBase64Url,
      audience: AUD,
      salt: "salt-A",
    }),
    true,
  );
  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub,
      humanRootPublicKeyBase64Url: human1.publicKeyBase64Url,
      audience: AUD,
      salt: "salt-B",
    }),
    false,
  );
  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub,
      humanRootPublicKeyBase64Url: human2.publicKeyBase64Url,
      audience: AUD,
      salt: "salt-A",
    }),
    false,
  );
  assert.equal(
    await verifyPairwiseSubjectBinding({
      sub: "human:alice@example.com",
      humanRootPublicKeyBase64Url: human1.publicKeyBase64Url,
      audience: AUD,
    }),
    false,
  );
});

test("EXACT DECIMAL: rejects negative strings, malformed strings, and >6 fractional digits", () => {
  assert.throws(() => parseDecimalToMinorUnits("-1.00"));
  assert.throws(() => parseDecimalToMinorUnits("abc"));
  assert.throws(() => parseDecimalToMinorUnits("1.0000001"));
  assert.equal(parseDecimalToMinorUnits("1.5000000"), 1_500_000n);
});

test("LEDGER: detects wrong expectedVerifierPublicKey and inserted entry", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const verifier1 = await generateVerifierKeyPair();
  const verifier2 = await generateVerifierKeyPair();
  const sub = "human:alice@example.com";
  const ledger = new ReceiptLedger();

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:read"],
      allowedTargets: ["https://merchant.example/orders"],
      iat: NOW - 10,
      exp: NOW + 600,
    }),
    human.privateKey,
  );

  for (let i = 0; i < 2; i++) {
    const req = await signAgentRequest(
      {
        method: "GET",
        target: "https://merchant.example/orders",
        action: "orders:read",
        timestamp: NOW,
        mandateJti: mandate.payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const res = await verifyAgentRequest({
      mandate,
      agentRequest: req,
      now: NOW,
      expectedAudience: AUD,
      trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
      verifierKeyPair: verifier1,
    });
    await ledger.append(res.receipt!, NOW);
  }

  // Wrong expectedVerifierPublicKey fails verification at index 0
  const wrongKey = await ledger.verify({ expectedVerifierPublicKey: verifier2.publicKeyBase64Url });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.brokenAtIndex, 0);

  // Inserting a duplicate entry in the middle breaks chain at index 1
  const entries = ledger.getEntries();
  const inserted = [entries[0]!, entries[0]!, entries[1]!];
  const insRes = await verifyLedger(inserted);
  assert.equal(insRes.valid, false);
  assert.equal(insRes.brokenAtIndex, 1);
});
