import test from "node:test";

const ISS = "https://vault.mandate.example";
const TRUSTED_HUMAN_KEYS: Record<string, string> = {};
const AUD = "https://api.merchant.example";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  attachWebAuthnAssertion,
  canonicalize,
  createMandate,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  decodeReceiptHeader,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  encodeReceiptHeader,
  fromBase64Url,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  matchScope,
  matchTarget,
  signCredentialBinding,
  attachCredentialBinding,
  p1363ToDer,
  sha256Base64Url,
  sha256Bytes,
  signAgentRequest,
  signES256,
  signMandate,
  toBase64Url,
  utf8ToBytes,
  verifyAgentRequest,
  verifyExecutionReceipt,
} from "../src/index.js";

test("canonicalize produces deterministic JSON regardless of key order", () => {
  const a = { z: 1, a: { d: 4, b: 2, ignored: undefined }, m: [3, 2, 1] };
  const b = { m: [3, 2, 1], a: { b: 2, d: 4 }, z: 1 };
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(canonicalize(a), '{"a":{"b":2,"d":4},"m":[3,2,1],"z":1}');
});

test("happy path: valid mandate + signed agent request + signed execution receipt", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const store = new InMemoryMandateStore();

  const payload = createMandate({
    sub: "human:daniel@example.pt",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create", "orders:read"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["https://api.merchant.example/v1/charge"],
    maxCalls: 5,
    ttlSeconds: 3600,
  });
    TRUSTED_HUMAN_KEYS["human:daniel@example.pt"] = human.publicKeyBase64Url;

  const signedMandate = await signMandate(payload, human.privateKey);
  const signedReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/v1/charge",
      action: "payments:create",
      amount: 12.5,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const res = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate: signedMandate,
    agentRequest: signedReq,
    store,
    verifierKeyPair: verifier,
    verifierId: "test-verifier",
  });

  assert.equal(res.valid, true);
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.usage?.spent, 12.5);
  assert.equal(res.usage?.calls, 1);
  assert.equal(res.remainingBudget, 7.5);
  assert.ok(res.receipt);
  assert.equal(res.receipt.payload.decision, "ALLOW");
  assert.equal(await verifyExecutionReceipt(res.receipt, verifier.publicKeyBase64Url), true);
});

test("blocks over-limit spend (€25 vs €20 cap) and cumulative spend exceeding €20", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const store = new InMemoryMandateStore();

  const payload = createMandate({
    sub: "human:daniel@example.pt",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["https://api.merchant.example/v1/charge"],
  });
    TRUSTED_HUMAN_KEYS["human:daniel@example.pt"] = human.publicKeyBase64Url;
  const signedMandate = await signMandate(payload, human.privateKey);

  // Attempt €25 against €20 cap
  const overReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/v1/charge",
      action: "payments:create",
      amount: 25,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const overRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate: signedMandate,
    agentRequest: overReq,
    store,
    verifierKeyPair: verifier,
  });
  assert.equal(overRes.valid, false);
  assert.equal(overRes.errorCode, "AMOUNT_EXCEEDED");
  assert.equal(overRes.remainingBudget, 20);
  assert.ok(overRes.receipt);
  assert.equal(overRes.receipt.payload.decision, "DENY");
  assert.equal(await verifyExecutionReceipt(overRes.receipt, verifier.publicKeyBase64Url), true);

  // Cumulative spend: €12 succeeds, then €10 fails (12 + 10 = 22 > 20)
  const req1 = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/v1/charge",
      action: "payments:create",
      amount: 12,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res1 = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate: signedMandate, agentRequest: req1, store });
  assert.equal(res1.valid, true);
  assert.equal(res1.remainingBudget, 8);

  const req2 = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.merchant.example/v1/charge",
      action: "payments:create",
      amount: 10,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res2 = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate: signedMandate, agentRequest: req2, store });
  assert.equal(res2.valid, false);
  assert.equal(res2.errorCode, "AMOUNT_EXCEEDED");
  assert.equal(res2.remainingBudget, 8);
});

test("blocks unauthorised scope, unauthorised target, currency mismatch, and maxCalls exceeded", async () => {
  const [human, agent] = await Promise.all([generateHumanKeyPair(), generateAgentKeyPair()]);
  const store = new InMemoryMandateStore();

  const payload = createMandate({
    sub: "human:alice",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["crm:read", "invoices:pay", "invoices:list"],
    maxAmount: 100,
    currency: "EUR",
    allowedTargets: ["mcp://crm/contacts", "mcp://crm/invoices"],
    maxCalls: 1,
  });
    TRUSTED_HUMAN_KEYS["human:alice"] = human.publicKeyBase64Url;
  const mandate = await signMandate(payload, human.privateKey);

  // Unauthorised scope
  const badScopeReq = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://crm/contacts", action: "crm:delete", mandateJti: payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const badScopeRes = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest: badScopeReq, store });
  assert.equal(badScopeRes.errorCode, "SCOPE_DENIED");

  // Unauthorised target
  const badTargetReq = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://evil/exfil", action: "crm:read", mandateJti: payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const badTargetRes = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest: badTargetReq, store });
  assert.equal(badTargetRes.errorCode, "TARGET_DENIED");

  // Currency mismatch
  const badCurrencyReq = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://crm/invoices",
      action: "invoices:pay",
      amount: 10,
      currency: "USD",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const badCurrencyRes = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest: badCurrencyReq, store });
  assert.equal(badCurrencyRes.errorCode, "CURRENCY_MISMATCH");

  // Valid exact scope consumes the 1 allowed call
  const okReq = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://crm/invoices",
      action: "invoices:pay",
      amount: 10,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const okRes = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest: okReq, store });
  assert.equal(okRes.valid, true);

  // Second call blocked by maxCalls
  const overCallsReq = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://crm/invoices",
      action: "invoices:list",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const overCallsRes = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest: overCallsReq, store });
  assert.equal(overCallsRes.errorCode, "MAX_CALLS_EXCEEDED");
});

test("blocks expired mandate, tampered payload, wrong agent key, replay nonce, and instant revocation", async () => {
  const [human, agent, rogueAgent] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateAgentKeyPair(),
  ]);
  const store = new InMemoryMandateStore();
  const baseNow = 1_760_000_000;

  const payload = createMandate({
    sub: "human:daniel",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["https://api.example/pay"],
    iat: baseNow,
    exp: baseNow + 60,
  });
    TRUSTED_HUMAN_KEYS["human:daniel"] = human.publicKeyBase64Url;
  const mandate = await signMandate(payload, human.privateKey);

  // 1. Expired mandate
  const reqAtExpiry = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.example/pay",
      action: "payments:create",
      amount: 5,
      currency: "EUR",
      timestamp: baseNow + 120,
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const expiredRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: reqAtExpiry,
    store,
    now: baseNow + 120,
  });
  assert.equal(expiredRes.errorCode, "MANDATE_EXPIRED");

  // 2. Tampered mandate payload (attacker raises maxAmount from 20 to 2000)
  const tamperedMandate = {
    ...mandate,
    payload: { ...mandate.payload, maxAmount: 2000 },
  };
  const validReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.example/pay",
      action: "payments:create",
      amount: 5,
      currency: "EUR",
      timestamp: baseNow + 10,
      nonce: "nonce-unique-1",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const tamperedRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate: tamperedMandate,
    agentRequest: validReq,
    store,
    now: baseNow + 10,
  });
  assert.equal(tamperedRes.errorCode, "INVALID_HUMAN_SIGNATURE");

  // 3. Wrong agent key (rogue agent tries to use human's mandate)
  const rogueReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.example/pay",
      action: "payments:create",
      amount: 5,
      currency: "EUR",
      timestamp: baseNow + 10,
      mandateJti: payload.jti,
    },
    rogueAgent.privateKey,
    rogueAgent.publicKeyBase64Url,
  );
  const rogueRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: rogueReq,
    store,
    now: baseNow + 10,
  });
  assert.equal(rogueRes.errorCode, "KEY_BINDING_MISMATCH");

  // 4. Tampered agent request payload (amount altered after agent signed)
  const tamperedAgentReq = {
    ...validReq,
    payload: { ...validReq.payload, amount: 15 },
  };
  const tamperedAgentRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: tamperedAgentReq,
    store,
    now: baseNow + 10,
  });
  assert.equal(tamperedAgentRes.errorCode, "INVALID_AGENT_SIGNATURE");

  // 5. First valid call succeeds, replaying the exact same signed request fails with REPLAY_DETECTED
  const firstOk = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: validReq,
    store,
    now: baseNow + 10,
  });
  assert.equal(firstOk.valid, true);

  const replayRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: validReq,
    store,
    now: baseNow + 11,
  });
  assert.equal(replayRes.errorCode, "REPLAY_DETECTED");

  // 6. Instant revocation kill-switch blocks subsequent fresh requests immediately
  store.revoke(payload.jti, "User pressed kill-switch");
  const freshReqAfterRevoke = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.example/pay",
      action: "payments:create",
      amount: 1,
      currency: "EUR",
      timestamp: baseNow + 12,
      nonce: "nonce-fresh-2",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const revokedRes = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate,
    agentRequest: freshReqAfterRevoke,
    store,
    now: baseNow + 12,
  });
  assert.equal(revokedRes.errorCode, "MANDATE_REVOKED");
});

test("verifies real WebAuthn Passkey ES256 assertion with ASN.1 DER signature", async () => {
  const [human, agent] = await Promise.all([generateHumanKeyPair(), generateAgentKeyPair()]);
  const store = new InMemoryMandateStore();
  const rpId = "vault.mandate.dev";
  const origin = "https://vault.mandate.dev";

  const payload = createMandate({
    sub: "human:passkey-user",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 50,
    currency: "EUR",
    allowedTargets: ["https://api.shop.example/checkout"],
  });
    TRUSTED_HUMAN_KEYS["human:passkey-user"] = human.publicKeyBase64Url;

  // Construct authentic WebAuthn authenticatorData (32B rpIdHash + 1B flags UP|UV + 4B signCount)
  const rpIdHash = await sha256Bytes(rpId);
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = 0x05; // UP (0x01) | UV (0x04)
  new DataView(authData.buffer).setUint32(33, 42, false);

  const challenge = await sha256Base64Url(canonicalize(payload));
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }),
  );
  const clientDataHash = await sha256Bytes(clientDataJSON);

  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  // Sign with P-256 and convert to ASN.1 DER (exact format returned by browser authenticators)
  const p1363SigBase64 = await signES256(signedData, human.privateKey);
  const derSig = p1363ToDer(fromBase64Url(p1363SigBase64));

  const passkeyMandate = attachWebAuthnAssertion(payload, {
    authenticatorData: toBase64Url(authData),
    clientDataJSON: toBase64Url(clientDataJSON),
    signature: toBase64Url(derSig),
  });

  const agentReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.shop.example/checkout",
      action: "payments:create",
      amount: 19.99,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const ok = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate: passkeyMandate,
    agentRequest: agentReq,
    store,
    webauthnOptions: {
      expectedRpId: rpId,
      expectedOrigin: origin,
      requireUserVerification: true,
    },
  });
  assert.equal(ok.valid, true);

  // Wrong RP ID must fail with INVALID_HUMAN_SIGNATURE
  const wrongRp = await verifyAgentRequest({
    trustedHumanKeys: TRUSTED_HUMAN_KEYS,
    expectedAudience: AUD,
    mandate: passkeyMandate,
    agentRequest: agentReq,
    webauthnOptions: { expectedRpId: "phishing.evil" },
  });
  assert.equal(wrongRp.errorCode, "INVALID_HUMAN_SIGNATURE");
});

test("HTTP header and MCP _meta serialization round-trip cleanly", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const payload = createMandate({
    sub: "human:header-test",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["crm:read"],
    allowedTargets: ["https://api.crm.example/deals"],
  });
    TRUSTED_HUMAN_KEYS["human:header-test"] = human.publicKeyBase64Url;
  const mandate = await signMandate(payload, human.privateKey);
  const agentRequest = await signAgentRequest(
    { method: "GET", target: "https://api.crm.example/deals", action: "crm:read", mandateJti: payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const headers = encodeMandateHeaders(mandate, agentRequest);
  const decodedFromObj = decodeMandateHeaders(headers);
  assert.deepEqual(decodedFromObj, { mandate, agentRequest });

  const webHeaders = new Headers(headers);
  const decodedFromWebHeaders = decodeMandateHeaders(webHeaders);
  assert.deepEqual(decodedFromWebHeaders, { mandate, agentRequest });

  const mcpMeta = encodeMcpMandateMeta(mandate, agentRequest);
  // Canonical MCP _meta key per PROTOCOL_v0.1.md §8.2
  assert.deepEqual(Object.keys(mcpMeta._meta), ["protocol.mandate/authorization"]);
  assert.deepEqual(decodeMcpMandateMeta(mcpMeta), { mandate, agentRequest });

  // Legacy pre-release key `_meta.mandate` is still accepted on read
  assert.deepEqual(
    decodeMcpMandateMeta({ _meta: { mandate: { mandate, agentRequest } } }),
    { mandate, agentRequest },
  );
  // Both keys present with identical envelopes: accepted
  assert.deepEqual(
    decodeMcpMandateMeta({
      _meta: {
        "protocol.mandate/authorization": { mandate, agentRequest },
        mandate: { mandate, agentRequest },
      },
    }),
    { mandate, agentRequest },
  );
  // Both keys present but differing: rejected
  assert.equal(
    decodeMcpMandateMeta({
      _meta: {
        "protocol.mandate/authorization": { mandate, agentRequest },
        mandate: { mandate: agentRequest, agentRequest: mandate },
      },
    }),
    null,
  );

  const verified = await verifyAgentRequest({ trustedHumanKeys: TRUSTED_HUMAN_KEYS, expectedAudience: AUD, mandate, agentRequest, verifierKeyPair: verifier });
  assert.ok(verified.receipt);
  const encodedReceipt = encodeReceiptHeader(verified.receipt);
  assert.deepEqual(decodeReceiptHeader(encodedReceipt), verified.receipt);
});

// ---------------------------------------------------------------------------
// Security regression tests (THREAT_MODEL.md §8 audit fixes)
// ---------------------------------------------------------------------------

async function secFixture(overrides: Partial<Parameters<typeof createMandate>[0]> = {}) {
  const [human, agent, issuer] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(), // Ed25519 issuer key
  ]);
  const payload = createMandate({
    sub: "human:sec-user",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["https://api.merchant.example/v1/charge"],
    ...overrides,
  });
  const request = (amount = 5) =>
    signAgentRequest(
      {
        method: "POST",
        target: "https://api.merchant.example/v1/charge",
        action: "payments:create",
        amount,
        currency: "EUR",
        mandateJti: payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
  return { human, agent, issuer, payload, request };
}

test("SECURITY: forged self-signed mandate with untrusted embedded humanPublicKey is REJECTED", async () => {
  const victim = await generateHumanKeyPair();
  const f = await secFixture();
  // Attacker impersonates the victim's sub but embeds and signs with their own key
  const forgedPayload = { ...f.payload, humanPublicKey: f.human.publicKeyBase64Url };
  const forged = await signMandate(forgedPayload, f.human.privateKey);
  const req = await f.request(20);

  // No trust anchors configured at all
  const none = await verifyAgentRequest({ mandate: forged, agentRequest: req, expectedAudience: AUD });
  assert.equal(none.valid, false);
  assert.equal(none.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Victim's real key pinned for the sub -> embedded attacker key rejected
  const pinned = await verifyAgentRequest({
    mandate: forged,
    agentRequest: req,
    expectedAudience: AUD,
    trustedHumanKeys: { "human:sec-user": victim.publicKeyBase64Url },
  });
  assert.equal(pinned.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Trusted issuer configured but no binding attached -> rejected
  const noBinding = await verifyAgentRequest({
    mandate: forged,
    agentRequest: req,
    expectedAudience: AUD,
    trustedIssuers: { [ISS]: f.issuer.publicKeyBase64Url },
  });
  assert.equal(noBinding.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Attacker self-signs a "binding" with their own issuer key (not trusted)
  const rogueIssuer = await generateVerifierKeyPair();
  const rogueBinding = await signCredentialBinding(
    { iss: ISS, sub: "human:sec-user", humanPublicKey: f.human.publicKeyBase64Url },
    rogueIssuer.privateKey,
  );
  const rogue = await verifyAgentRequest({
    mandate: attachCredentialBinding(forged, rogueBinding),
    agentRequest: req,
    expectedAudience: AUD,
    trustedIssuers: { [ISS]: f.issuer.publicKeyBase64Url },
  });
  assert.equal(rogue.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Legitimate mandate signed by the real human, pinned key -> ALLOW
  const legit = await verifyAgentRequest({
    mandate: await signMandate(f.payload, f.human.privateKey),
    agentRequest: req,
    expectedAudience: AUD,
    trustedHumanKeys: { "human:sec-user": f.human.publicKeyBase64Url },
  });
  assert.equal(legit.valid, true);
});

test("SECURITY: issuer-signed credential binding authorises the human key; tampering is rejected", async () => {
  const f = await secFixture();
  const binding = await signCredentialBinding(
    { iss: ISS, sub: "human:sec-user", humanPublicKey: f.human.publicKeyBase64Url },
    f.issuer.privateKey,
  );
  const mandate = attachCredentialBinding(await signMandate(f.payload, f.human.privateKey), binding);
  const trust = { expectedAudience: AUD, trustedIssuers: { [ISS]: f.issuer.publicKeyBase64Url } };

  const ok = await verifyAgentRequest({ mandate, agentRequest: await f.request(), ...trust });
  assert.equal(ok.valid, true);

  // Binding for a different subject
  const otherSub = await signCredentialBinding(
    { iss: ISS, sub: "human:someone-else", humanPublicKey: f.human.publicKeyBase64Url },
    f.issuer.privateKey,
  );
  const subMismatch = await verifyAgentRequest({
    mandate: { ...mandate, humanCredentialBinding: otherSub },
    agentRequest: await f.request(),
    ...trust,
  });
  assert.equal(subMismatch.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Binding claims a different issuer than mandate.iss
  const otherIss = await signCredentialBinding(
    { iss: "https://other-issuer.example", sub: "human:sec-user", humanPublicKey: f.human.publicKeyBase64Url },
    f.issuer.privateKey,
  );
  const issMismatch = await verifyAgentRequest({
    mandate: { ...mandate, humanCredentialBinding: otherIss },
    agentRequest: await f.request(),
    expectedAudience: AUD,
    trustedIssuers: { "https://other-issuer.example": f.issuer.publicKeyBase64Url },
  });
  assert.equal(issMismatch.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Tampered binding payload (swap key) breaks issuer signature
  const tampered = {
    ...binding,
    payload: { ...binding.payload, humanPublicKey: (await generateHumanKeyPair()).publicKeyBase64Url },
  };
  const tamperedRes = await verifyAgentRequest({
    mandate: { ...mandate, humanCredentialBinding: tampered },
    agentRequest: await f.request(),
    ...trust,
  });
  assert.equal(tamperedRes.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Valid binding for the human's key, but attacker swaps embedded key + re-signs with attacker key
  const attacker = await generateHumanKeyPair();
  const swapped = attachCredentialBinding(
    await signMandate({ ...f.payload, humanPublicKey: attacker.publicKeyBase64Url }, attacker.privateKey),
    binding,
  );
  const swappedRes = await verifyAgentRequest({ mandate: swapped, agentRequest: await f.request(), ...trust });
  assert.equal(swappedRes.errorCode, "UNTRUSTED_HUMAN_KEY");

  // Prototype-pollution style subject must not resolve inherited keys
  const proto = await verifyAgentRequest({
    mandate: await signMandate({ ...f.payload, sub: "constructor" }, f.human.privateKey),
    agentRequest: await f.request(),
    expectedAudience: AUD,
    trustedHumanKeys: {},
  });
  assert.equal(proto.errorCode, "UNTRUSTED_HUMAN_KEY");
});

test("SECURITY: trusted human key supplied as PEM is accepted", async () => {
  const f = await secFixture();
  const spki = fromBase64Url(f.human.publicKeyBase64Url);
  const b64 = Buffer.from(spki).toString("base64").match(/.{1,64}/g)!.join("\n");
  const pem = "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
  const res = await verifyAgentRequest({
    mandate: await signMandate(f.payload, f.human.privateKey),
    agentRequest: await f.request(),
    expectedAudience: AUD,
    trustedHumanKeys: { "human:sec-user": pem },
  });
  assert.equal(res.valid, true);
});

test("SECURITY: wildcard scopes and targets are rejected at creation and verification", async () => {
  const f = await secFixture();
  const base = {
    sub: "human:sec-user",
    iss: ISS,
    aud: AUD,
    humanPublicKey: f.human.publicKeyBase64Url,
    agentPublicKey: f.agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    allowedTargets: ["https://api.merchant.example/v1/charge"],
  };
  for (const scopes of [["*"], ["payments:*"], ["pay*ments"]]) {
    assert.throws(() => createMandate({ ...base, scopes }), /wildcard/i);
  }
  for (const allowedTargets of [["*"], ["https://api.merchant.example/*"], ["mcp://crm/*"]]) {
    assert.throws(() => createMandate({ ...base, allowedTargets }), /wildcard/i);
  }
  assert.throws(() => createMandate({ ...base, aud: "*" }), /wildcard/i);

  const trust = {
    expectedAudience: AUD,
    trustedHumanKeys: { "human:sec-user": f.human.publicKeyBase64Url },
  };
  // Hand-crafted (bypassing createMandate) wildcard mandates signed by the trusted human
  const wildScope = await signMandate({ ...f.payload, scopes: ["*"] }, f.human.privateKey);
  const wsRes = await verifyAgentRequest({ mandate: wildScope, agentRequest: await f.request(), ...trust });
  assert.equal(wsRes.valid, false);
  assert.equal(wsRes.errorCode, "INVALID_MANDATE");

  const prefixScope = await signMandate({ ...f.payload, scopes: ["payments:*"] }, f.human.privateKey);
  const psRes = await verifyAgentRequest({ mandate: prefixScope, agentRequest: await f.request(), ...trust });
  assert.equal(psRes.errorCode, "INVALID_MANDATE");

  const wildTarget = await signMandate({ ...f.payload, allowedTargets: ["*"] }, f.human.privateKey);
  const wtRes = await verifyAgentRequest({ mandate: wildTarget, agentRequest: await f.request(), ...trust });
  assert.equal(wtRes.errorCode, "INVALID_MANDATE");

  const prefixTarget = await signMandate(
    { ...f.payload, allowedTargets: ["https://api.merchant.example/*"] },
    f.human.privateKey,
  );
  const ptRes = await verifyAgentRequest({ mandate: prefixTarget, agentRequest: await f.request(), ...trust });
  assert.equal(ptRes.errorCode, "INVALID_MANDATE");

  // matchScope/matchTarget never honour wildcards
  assert.equal(matchScope(["*"], "payments:create"), false);
  assert.equal(matchScope(["payments:*"], "payments:create"), false);
  assert.equal(matchTarget(["https://api.merchant.example/*"], "https://api.merchant.example/v1/charge"), false);
});

test("SECURITY: audience mismatch (or missing verifier audience) is REJECTED", async () => {
  const f = await secFixture();
  const mandate = await signMandate(f.payload, f.human.privateKey);
  const trust = { trustedHumanKeys: { "human:sec-user": f.human.publicKeyBase64Url } };

  const mismatch = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    expectedAudience: "https://api.other-verifier.example",
  });
  assert.equal(mismatch.valid, false);
  assert.equal(mismatch.errorCode, "AUDIENCE_MISMATCH");

  const missing = await verifyAgentRequest({ mandate, agentRequest: await f.request(), ...trust });
  assert.equal(missing.errorCode, "AUDIENCE_MISMATCH");

  const noAud = await signMandate(
    { ...f.payload, aud: undefined as unknown as string },
    f.human.privateKey,
  );
  const noAudRes = await verifyAgentRequest({
    mandate: noAud,
    agentRequest: await f.request(),
    ...trust,
    expectedAudience: AUD,
  });
  assert.equal(noAudRes.errorCode, "INVALID_MANDATE");

  const noIss = await signMandate(
    { ...f.payload, iss: undefined as unknown as string },
    f.human.privateKey,
  );
  const noIssRes = await verifyAgentRequest({
    mandate: noIss,
    agentRequest: await f.request(),
    ...trust,
    expectedAudience: AUD,
  });
  assert.equal(noIssRes.errorCode, "INVALID_MANDATE");
});

test("SECURITY: unreachable remote revocation check fails closed (REVOCATION_UNAVAILABLE)", async () => {
  const f = await secFixture({ revocationUrl: "https://vault.mandate.example/v1/revocation" });
  const mandate = await signMandate(f.payload, f.human.privateKey);
  const trust = {
    expectedAudience: AUD,
    trustedHumanKeys: { "human:sec-user": f.human.publicKeyBase64Url },
  };
  const unreachable = async () => {
    throw new Error("ECONNREFUSED");
  };

  const down = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    checkRemoteRevocation: unreachable,
  });
  assert.equal(down.valid, false);
  assert.equal(down.errorCode, "REVOCATION_UNAVAILABLE");

  // Non-boolean answer is also treated as unavailable
  const garbage = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    checkRemoteRevocation: (async () => undefined) as unknown as (u: string, j: string) => Promise<boolean>,
  });
  assert.equal(garbage.errorCode, "REVOCATION_UNAVAILABLE");

  // Mandate declares revocationUrl but verifier has no checker and no store
  const noChecker = await verifyAgentRequest({ mandate, agentRequest: await f.request(), ...trust });
  assert.equal(noChecker.errorCode, "REVOCATION_UNAVAILABLE");

  // Explicit override permits fail-open
  const open = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    checkRemoteRevocation: unreachable,
    allowRevocationFailOpen: true,
  });
  assert.equal(open.valid, true);

  // Remote says revoked
  const revoked = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    checkRemoteRevocation: async () => true,
  });
  assert.equal(revoked.errorCode, "MANDATE_REVOKED");

  // Remote says active
  const active = await verifyAgentRequest({
    mandate,
    agentRequest: await f.request(),
    ...trust,
    checkRemoteRevocation: async () => false,
  });
  assert.equal(active.valid, true);
});
