import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  FileReceiptLedger,
  InMemoryMandateStore,
  KvReceiptLedger,
  TrustFederation,
  WebAuthnRpServer,
  assertNoPiiCorrelation,
  computeContentDigest,
  createMandate,
  findPiiCorrelationViolations,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  p1363ToDer,
  sanitizeMetadataForPrivacy,
  sha256Bytes,
  signAgentRequest,
  signES256,
  attachCredentialBinding,
  signCredentialBinding,
  signHttpMessageRfc9421,
  signMandate,
  signTrustBundle,
  signTrustBundleQuorum,
  toBase64Url,
  utf8ToBytes,
  verifyAgentRequest,
  verifyHttpMessageRfc9421,
  verifyTrustBundle,
  verifyTrustBundleQuorum,
  type KvNamespaceLike,
  type TrustBundlePayload,
} from "../src/index.js";

function createMemoryKv(): KvNamespaceLike & { raw: Map<string, string> } {
  const raw = new Map<string, string>();
  return {
    raw,
    async get(key: string) {
      return raw.get(key) ?? null;
    },
    async put(key: string, value: string) {
      raw.set(key, value);
    },
  };
}

async function buildAuthenticatorData(rpId: string, flags: number, signCount: number): Promise<string> {
  const rpIdHash = await sha256Bytes(rpId);
  const buf = new Uint8Array(37);
  buf.set(rpIdHash, 0);
  buf[32] = flags;
  const view = new DataView(buf.buffer);
  view.setUint32(33, signCount, false);
  return toBase64Url(buf);
}

async function signWebAuthnPayload(
  privateKey: CryptoKey,
  authenticatorDataB64Url: string,
  clientDataJSON: string,
  asDer = false,
): Promise<string> {
  const authBytes = Uint8Array.from(
    atob(authenticatorDataB64Url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (authenticatorDataB64Url.length % 4)) % 4)),
    (c) => c.charCodeAt(0),
  );
  const clientHash = await sha256Bytes(utf8ToBytes(clientDataJSON));
  const combined = new Uint8Array(authBytes.length + clientHash.length);
  combined.set(authBytes, 0);
  combined.set(clientHash, authBytes.length);
  const sigB64Url = await signES256(combined, privateKey);
  if (!asDer) return sigB64Url;
  const p1363 = Uint8Array.from(
    atob(sigB64Url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (sigB64Url.length % 4)) % 4)),
    (c) => c.charCodeAt(0),
  );
  return toBase64Url(p1363ToDer(p1363));
}

async function makeSignedReceipt(verifier: Awaited<ReturnType<typeof generateVerifierKeyPair>>, amount: number) {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const now = 1_760_000_000;
  const sub = "human:audit@example.com";
  const aud = "https://api.audit.example";

  const mandate = await signMandate(
    createMandate({
      iss: "https://consent.audit.example",
      aud,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["https://api.audit.example/pay"],
      maxAmount: 500,
      currency: "EUR",
      nbf: now - 10,
      iat: now - 10,
      exp: now + 600,
    }),
    human.privateKey,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "payments:create",
      target: "https://api.audit.example/pay",
      amount,
      currency: "EUR",
      nonce: globalThis.crypto.randomUUID(),
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    store,
    expectedAudience: aud,
    trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    now,
  });
  assert.equal(res.valid, true);
  assert.ok(res.receipt);
  return res.receipt!;
}

// ---------------------------------------------------------------------------
// 1. Persistent Hash-Chained Receipt Ledgers (FileReceiptLedger & KvReceiptLedger)
// ---------------------------------------------------------------------------

test("v0.3.0 AUDIT: FileReceiptLedger persists across restarts, exports v0.3.0 bundle, and detects tampering on open()", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-ledger-"));
  const filePath = join(dir, "receipts-ledger.json");
  try {
    const verifier = await generateVerifierKeyPair();
    const r1 = await makeSignedReceipt(verifier, 25);
    const r2 = await makeSignedReceipt(verifier, 40);

    const ledger1 = new FileReceiptLedger(filePath);
    await ledger1.append(r1, 1_760_000_001);
    await ledger1.append(r2, 1_760_000_002);
    const head1 = ledger1.getHeadHash();

    // Simulate process restart with FileReceiptLedger.open()
    const ledger2 = await FileReceiptLedger.open(filePath, {
      expectedVerifierPublicKey: verifier.publicKeyBase64Url,
    });
    assert.equal(ledger2.size(), 2);
    assert.equal(ledger2.getHeadHash(), head1);

    const bundle = await ledger2.exportComplianceBundle({
      organization: "Mandate Security Lab",
      purpose: "v0.3.0 Persistence Audit",
    });
    assert.equal(bundle.version, "0.6.0");
    assert.equal(bundle.verification.valid, true);
    assert.equal(bundle.summary.totalAmountByCurrency["EUR"], 65);
    assert.ok(bundle.markdown.includes("`0.6.0`"));

    // Tamper 1 byte in persisted JSON on disk
    const tampered = readFileSync(filePath, "utf8").replace('"amount": 25', '"amount": 99');
    writeFileSync(filePath, tampered, "utf8");

    await assert.rejects(
      () => FileReceiptLedger.open(filePath),
      /integrity check failed on load/i,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.3.0 AUDIT: KvReceiptLedger persists hash-chain in async KV and detects tampering", async () => {
  const kv = createMemoryKv();
  const verifier = await generateVerifierKeyPair();
  const r1 = await makeSignedReceipt(verifier, 10);
  const r2 = await makeSignedReceipt(verifier, 20);

  const kvLedger1 = new KvReceiptLedger(kv, { prefix: "test-ledger:" });
  await kvLedger1.append(r1, 1_760_000_010);
  await kvLedger1.append(r2, 1_760_000_020);

  // Fresh instance reading from same KV
  const kvLedger2 = new KvReceiptLedger(kv, { prefix: "test-ledger:" });
  assert.equal(await kvLedger2.size(), 2);
  const check = await kvLedger2.verify({ expectedVerifierPublicKey: verifier.publicKeyBase64Url });
  assert.equal(check.valid, true);

  const bundle = await kvLedger2.exportComplianceBundle({
    organization: "Edge Worker Inc.",
    purpose: "KV Audit",
  });
  assert.equal(bundle.version, "0.6.0");
  assert.equal(bundle.entryCount, 2);

  // Tamper KV payload directly
  const key = "test-ledger:entries";
  const raw = kv.raw.get(key)!;
  kv.raw.set(key, raw.replace('"amount":10', '"amount":1000'));
  const tamperedCheck = await kvLedger2.verify();
  assert.equal(tamperedCheck.valid, false);
  assert.equal(tamperedCheck.brokenAtIndex, 0);
});

// ---------------------------------------------------------------------------
// 2. RFC 9421 HTTP Message Signatures (Ed25519 + ECDSA P-256)
// ---------------------------------------------------------------------------

test("v0.3.0 AUDIT: RFC 9421 HTTP Message Signatures sign/verify (Ed25519 & P-256) and reject body/method/header tampering", async () => {
  const agent = await generateAgentKeyPair();
  const human = await generateHumanKeyPair();
  const now = 1_760_000_500;
  const url = "https://api.merchant.example/v1/charge?mode=live";
  const body = JSON.stringify({ amount: 42, currency: "EUR" });

  // Ed25519
  const signedEd = await signHttpMessageRfc9421({
    method: "POST",
    url,
    headers: { "x-mandate-token": "mp1.header.payload.sig" },
    body,
    privateKey: agent.privateKey,
    keyId: "agent-ed-k1",
    alg: "ed25519",
    created: now,
    expires: now + 120,
  });

  assert.equal(signedEd.contentDigest, await computeContentDigest(body));
  const mergedHeaders = {
    "x-mandate-token": "mp1.header.payload.sig",
    ...signedEd.headers,
  };

  const okEd = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: mergedHeaders,
    body,
    publicKey: agent.publicKeyBase64Url,
    expectedKeyId: "agent-ed-k1",
    now: now + 10,
  });
  assert.equal(okEd.valid, true);
  assert.equal(okEd.alg, "ed25519");

  // Body tampering rejected via Content-Digest
  const badBody = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: mergedHeaders,
    body: JSON.stringify({ amount: 4200, currency: "EUR" }),
    publicKey: agent.publicKeyBase64Url,
    now: now + 10,
  });
  assert.equal(badBody.valid, false);
  assert.match(badBody.reason ?? "", /Content-Digest mismatch/i);

  // Method tampering rejected
  const badMethod = await verifyHttpMessageRfc9421({
    method: "DELETE",
    url,
    headers: mergedHeaders,
    body,
    publicKey: agent.publicKeyBase64Url,
    now: now + 10,
  });
  assert.equal(badMethod.valid, false);

  // Covered header tampering rejected
  const badHeader = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: { ...mergedHeaders, "x-mandate-token": "mp1.forged.token.sig" },
    body,
    publicKey: agent.publicKeyBase64Url,
    now: now + 10,
  });
  assert.equal(badHeader.valid, false);

  // Expired signature rejected
  const expired = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: mergedHeaders,
    body,
    publicKey: agent.publicKeyBase64Url,
    now: now + 200,
  });
  assert.equal(expired.valid, false);
  assert.match(expired.reason ?? "", /expired/i);

  // ECDSA P-256
  const signedP256 = await signHttpMessageRfc9421({
    method: "PUT",
    url,
    body,
    privateKey: human.privateKey,
    keyId: "human-p256-k1",
    alg: "ecdsa-p256-sha256",
    created: now,
  });
  const okP256 = await verifyHttpMessageRfc9421({
    method: "PUT",
    url,
    headers: signedP256.headers,
    body,
    publicKey: human.publicKeyBase64Url,
    expectedKeyId: "human-p256-k1",
    now: now + 5,
  });
  assert.equal(okP256.valid, true);
  assert.equal(okP256.alg, "ecdsa-p256-sha256");
});

// ---------------------------------------------------------------------------
// 3. WebAuthn Relying-Party (RP) Server: Registration, Assertion, Replay & Clone Detection
// ---------------------------------------------------------------------------

test("v0.3.0 AUDIT: WebAuthnRpServer verifies registration/assertion, blocks challenge replay, and detects cloned signCount rollback", async () => {
  let clock = 1_760_001_000;
  const rp = new WebAuthnRpServer({
    rpId: "consent.mandate.example",
    expectedOrigin: "https://consent.mandate.example",
    requireUserVerification: true,
    now: () => clock,
  });

  const passkey = await generateHumanKeyPair();
  const credId = "cred-passkey-001";

  // 1. Registration
  const regChallenge = rp.createRegistrationChallenge({
    userId: "user-42",
    userName: "daniel@mandate.example",
  });
  const regClientData = JSON.stringify({
    type: "webauthn.create",
    challenge: regChallenge.challenge,
    origin: "https://consent.mandate.example",
  });
  const regAuthData = await buildAuthenticatorData("consent.mandate.example", 0x05, 1); // UP + UV, signCount = 1

  const regRes = await rp.verifyRegistration({
    challengeId: regChallenge.challengeId,
    credentialId: credId,
    clientDataJSON: regClientData,
    authenticatorData: regAuthData,
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
    transports: ["internal"],
  });
  assert.equal(regRes.valid, true);
  assert.equal(regRes.credential?.signCount, 1);

  // Replay of registration challenge must fail
  const regReplay = await rp.verifyRegistration({
    challengeId: regChallenge.challengeId,
    credentialId: "cred-replay",
    clientDataJSON: regClientData,
    authenticatorData: regAuthData,
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(regReplay.valid, false);
  assert.equal(regReplay.errorCode, "WEBAUTHN_CHALLENGE_INVALID");

  // 2. Valid assertion (signCount = 2, DER-encoded signature)
  const authCh1 = rp.createAuthenticationChallenge({ userId: "user-42" });
  const authClientData1 = JSON.stringify({
    type: "webauthn.get",
    challenge: authCh1.challenge,
    origin: "https://consent.mandate.example",
  });
  const authData1 = await buildAuthenticatorData("consent.mandate.example", 0x05, 2);
  const sig1 = await signWebAuthnPayload(passkey.privateKey, authData1, authClientData1, true);

  const assert1 = await rp.verifyAssertion({
    challengeId: authCh1.challengeId,
    credentialId: credId,
    clientDataJSON: authClientData1,
    authenticatorData: authData1,
    signatureBase64Url: sig1,
  });
  assert.equal(assert1.valid, true);
  assert.equal(assert1.signCount, 2);

  // Replay of authentication challenge must fail
  const assertReplay = await rp.verifyAssertion({
    challengeId: authCh1.challengeId,
    credentialId: credId,
    clientDataJSON: authClientData1,
    authenticatorData: authData1,
    signatureBase64Url: sig1,
  });
  assert.equal(assertReplay.valid, false);
  assert.equal(assertReplay.errorCode, "WEBAUTHN_CHALLENGE_INVALID");

  // 3. Cloned authenticator rollback (signCount = 2 <= stored 2, and signCount = 1 < 2)
  const authChClone = rp.createAuthenticationChallenge({ userId: "user-42" });
  const authClientDataClone = JSON.stringify({
    type: "webauthn.get",
    challenge: authChClone.challenge,
    origin: "https://consent.mandate.example",
  });
  const authDataClone = await buildAuthenticatorData("consent.mandate.example", 0x05, 2);
  const sigClone = await signWebAuthnPayload(passkey.privateKey, authDataClone, authClientDataClone);

  const cloneRes = await rp.verifyAssertion({
    challengeId: authChClone.challengeId,
    credentialId: credId,
    clientDataJSON: authClientDataClone,
    authenticatorData: authDataClone,
    signatureBase64Url: sigClone,
  });
  assert.equal(cloneRes.valid, false);
  assert.equal(cloneRes.errorCode, "WEBAUTHN_CLONE_DETECTED");

  // 4. Wrong origin rejected
  const authChOrigin = rp.createAuthenticationChallenge();
  const wrongOriginData = JSON.stringify({
    type: "webauthn.get",
    challenge: authChOrigin.challenge,
    origin: "https://evil-phish.example",
  });
  const authData3 = await buildAuthenticatorData("consent.mandate.example", 0x05, 3);
  const sig3 = await signWebAuthnPayload(passkey.privateKey, authData3, wrongOriginData);
  const originRes = await rp.verifyAssertion({
    challengeId: authChOrigin.challengeId,
    credentialId: credId,
    clientDataJSON: wrongOriginData,
    authenticatorData: authData3,
    signatureBase64Url: sig3,
  });
  assert.equal(originRes.valid, false);
  assert.equal(originRes.errorCode, "WEBAUTHN_ORIGIN_MISMATCH");
});

// ---------------------------------------------------------------------------
// 4. Federated Root-CA Trust Bundles & Multi-Root Quorum
// ---------------------------------------------------------------------------

test("v0.3.0 AUDIT: TrustFederation resolves root-signed issuer bundles, enforces revocation/expiry, and supports M-of-N quorum", async () => {
  const now = 1_760_002_000;
  const root1 = await generateAgentKeyPair();
  const root2 = await generateAgentKeyPair();
  const root3 = await generateAgentKeyPair();
  const attackerRoot = await generateAgentKeyPair();

  const goodIssuer = await generateAgentKeyPair();
  const revokedIssuer = await generateAgentKeyPair();

  const payload: TrustBundlePayload = {
    version: "0.3.0",
    bundleId: "bundle-eu-2026-01",
    rootId: "root-eu-1",
    sequence: 1,
    issuedAt: now - 60,
    expiresAt: now + 3600,
    issuers: [
      {
        iss: "https://issuer-good.example",
        publicKey: goodIssuer.publicKeyBase64Url,
        attestationLevel: "hardware",
        status: "active",
        accreditedAt: now - 86400,
      },
      {
        iss: "https://issuer-revoked.example",
        publicKey: revokedIssuer.publicKeyBase64Url,
        attestationLevel: "hardware",
        status: "revoked",
        accreditedAt: now - 86400,
        revokedAt: now - 100,
        revocationReason: "compromised-hsm",
      },
    ],
  };

  const bundle = await signTrustBundle(payload, root1.privateKey, root1.publicKeyBase64Url);
  const trustedIssuers = await TrustFederation.resolveTrustedIssuers(
    bundle,
    root1.publicKeyBase64Url,
    now,
  );
  assert.equal(trustedIssuers["https://issuer-good.example"], goodIssuer.publicKeyBase64Url);
  assert.equal(trustedIssuers["https://issuer-revoked.example"], undefined);

  // End-to-end mandate verification using federated trustedIssuers
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "did:mandate:pwh:federated-user-1";
  const aud = "https://shop.federated.example";

  const binding = await signCredentialBinding(
    {
      iss: "https://issuer-good.example",
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      iat: now - 10,
      exp: now + 3600,
    },
    goodIssuer.privateKey,
  );
  const mandate = attachCredentialBinding(
    await signMandate(
      createMandate({
        iss: "https://issuer-good.example",
        aud,
        sub,
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["orders:create"],
        allowedTargets: ["https://shop.federated.example/order"],
        nbf: now - 10,
        iat: now - 10,
        exp: now + 600,
      }),
      human.privateKey,
    ),
    binding,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "orders:create",
      target: "https://shop.federated.example/order",
      nonce: globalThis.crypto.randomUUID(),
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const allowRes = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    store,
    expectedAudience: aud,
    trustedIssuers,
    now,
  });
  assert.equal(allowRes.valid, true);

  // Expired bundle rejected
  const expiredCheck = await verifyTrustBundle(bundle, root1.publicKeyBase64Url, now + 4000);
  assert.equal(expiredCheck.valid, false);
  assert.match(expiredCheck.reason ?? "", /expired/i);

  // Forged root signature rejected
  const forgedBundle = await signTrustBundle(payload, attackerRoot.privateKey, root1.publicKeyBase64Url);
  const forgedCheck = await verifyTrustBundle(forgedBundle, root1.publicKeyBase64Url, now);
  assert.equal(forgedCheck.valid, false);

  // Multi-root 2-of-3 quorum
  const trustedRoots = {
    "root-1": root1.publicKeyBase64Url,
    "root-2": root2.publicKeyBase64Url,
    "root-3": root3.publicKeyBase64Url,
  };
  const quorumBundle = await signTrustBundleQuorum(payload, [
    { rootId: "root-1", privateKey: root1.privateKey, publicKeyBase64Url: root1.publicKeyBase64Url },
    { rootId: "root-2", privateKey: root2.privateKey, publicKeyBase64Url: root2.publicKeyBase64Url },
  ]);
  const q2 = await verifyTrustBundleQuorum(quorumBundle, trustedRoots, 2, now);
  assert.equal(q2.valid, true);
  assert.deepEqual(q2.verifiedRoots.sort(), ["root-1", "root-2"]);

  const q3 = await verifyTrustBundleQuorum(quorumBundle, trustedRoots, 3, now);
  assert.equal(q3.valid, false);
  assert.match(q3.reason ?? "", /quorum not met/i);
});

// ---------------------------------------------------------------------------
// 5. Anti-Correlation PII Guard for Pairwise Privacy
// ---------------------------------------------------------------------------

test("v0.3.0 AUDIT: Anti-Correlation PII Guard detects and strips cross-site correlating PII keys and values", () => {
  // Clean metadata passes
  assert.doesNotThrow(() =>
    assertNoPiiCorrelation({
      currency: "EUR",
      category: "flights",
      tier: "standard",
      nested: { region: "EU" },
    }),
  );

  // Dirty metadata with correlating keys and embedded email/IPv4
  const dirty = {
    currency: "EUR",
    email: "alice@example.com",
    deviceId: "iphone-16-pro-abc",
    nested: {
      ipAddress: "203.0.113.42",
      note: "contact bob@corp.example or 198.51.100.7",
      safeField: "ok",
    },
    tags: ["flight", "10.0.0.5", "economy"],
  };

  const violations = findPiiCorrelationViolations(dirty);
  assert.ok(violations.length >= 5);
  assert.throws(() => assertNoPiiCorrelation(dirty), /Pairwise privacy violation/i);

  const { sanitized, strippedPaths } = sanitizeMetadataForPrivacy(dirty);
  assert.ok(strippedPaths.includes("email"));
  assert.ok(strippedPaths.includes("deviceId"));
  assert.ok(strippedPaths.includes("nested.ipAddress"));
  assert.ok(strippedPaths.includes("nested.note"));
  assert.ok(strippedPaths.includes("tags[1]"));
  assert.deepEqual(sanitized, {
    currency: "EUR",
    nested: { safeField: "ok" },
    tags: ["flight", "economy"],
  });
  assert.doesNotThrow(() => assertNoPiiCorrelation(sanitized));
});

test("v0.3.0 AUDIT (EDGE): RFC 9421 rejects future created timestamp, stale maxAgeSeconds, wrong keyId, and missing headers", async () => {
  const agent = await generateAgentKeyPair();
  const now = 1_760_010_000;
  const url = "https://api.merchant.example/v1/order";
  const body = JSON.stringify({ item: "ticket" });

  const signed = await signHttpMessageRfc9421({
    method: "POST",
    url,
    body,
    privateKey: agent.privateKey,
    keyId: "k-edge-1",
    alg: "ed25519",
    created: now,
  });

  // Missing headers
  const missing = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: {},
    body,
    publicKey: agent.publicKeyBase64Url,
    now,
  });
  assert.equal(missing.valid, false);

  // Wrong expectedKeyId
  const wrongKey = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: signed.headers,
    body,
    publicKey: agent.publicKeyBase64Url,
    expectedKeyId: "k-other",
    now,
  });
  assert.equal(wrongKey.valid, false);
  assert.match(wrongKey.reason ?? "", /keyid mismatch/i);

  // Future created timestamp (> now + 60)
  const future = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: signed.headers,
    body,
    publicKey: agent.publicKeyBase64Url,
    now: now - 120,
  });
  assert.equal(future.valid, false);
  assert.match(future.reason ?? "", /future/i);

  // Exceeded maxAgeSeconds
  const stale = await verifyHttpMessageRfc9421({
    method: "POST",
    url,
    headers: signed.headers,
    body,
    publicKey: agent.publicKeyBase64Url,
    maxAgeSeconds: 60,
    now: now + 90,
  });
  assert.equal(stale.valid, false);
  assert.match(stale.reason ?? "", /maxAgeSeconds/i);
});

test("v0.3.0 AUDIT (EDGE): WebAuthnRpServer enforces expired challenge, UP/UV flags, rpIdHash, bad signature, and duplicate registration", async () => {
  let clock = 1_760_020_000;
  const rp = new WebAuthnRpServer({
    rpId: "edge.mandate.example",
    expectedOrigin: ["https://edge.mandate.example"],
    requireUserVerification: true,
    now: () => clock,
  });
  const passkey = await generateHumanKeyPair();
  const otherKey = await generateHumanKeyPair();

  // Expired registration challenge
  const expCh = rp.createRegistrationChallenge({ userId: "u1", userName: "u1", ttlSeconds: 10 });
  clock += 20;
  const expRes = await rp.verifyRegistration({
    challengeId: expCh.challengeId,
    credentialId: "c-exp",
    clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: expCh.challenge, origin: "https://edge.mandate.example" }),
    authenticatorData: await buildAuthenticatorData("edge.mandate.example", 0x05, 0),
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(expRes.valid, false);
  assert.equal(expRes.errorCode, "WEBAUTHN_CHALLENGE_EXPIRED");

  // Missing UV flag rejected
  const uvCh = rp.createRegistrationChallenge({ userId: "u1", userName: "u1" });
  const uvRes = await rp.verifyRegistration({
    challengeId: uvCh.challengeId,
    credentialId: "c-uv",
    clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: uvCh.challenge, origin: "https://edge.mandate.example" }),
    authenticatorData: await buildAuthenticatorData("edge.mandate.example", 0x01, 0), // UP only, no UV
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(uvRes.valid, false);
  assert.equal(uvRes.errorCode, "WEBAUTHN_USER_VERIFICATION_REQUIRED");

  // Wrong rpIdHash rejected
  const rpCh = rp.createRegistrationChallenge({ userId: "u1", userName: "u1" });
  const rpRes = await rp.verifyRegistration({
    challengeId: rpCh.challengeId,
    credentialId: "c-rp",
    clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: rpCh.challenge, origin: "https://edge.mandate.example" }),
    authenticatorData: await buildAuthenticatorData("other.example", 0x05, 0),
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(rpRes.valid, false);
  assert.equal(rpRes.errorCode, "WEBAUTHN_RP_ID_MISMATCH");

  // Valid registration then duplicate credentialId rejected
  const okCh = rp.createRegistrationChallenge({ userId: "u1", userName: "u1" });
  const okRes = await rp.verifyRegistration({
    challengeId: okCh.challengeId,
    credentialId: "c-valid",
    clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: okCh.challenge, origin: "https://edge.mandate.example" }),
    authenticatorData: await buildAuthenticatorData("edge.mandate.example", 0x05, 1),
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(okRes.valid, true);

  const dupCh = rp.createRegistrationChallenge({ userId: "u1", userName: "u1" });
  const dupRes = await rp.verifyRegistration({
    challengeId: dupCh.challengeId,
    credentialId: "c-valid",
    clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: dupCh.challenge, origin: "https://edge.mandate.example" }),
    authenticatorData: await buildAuthenticatorData("edge.mandate.example", 0x05, 1),
    publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
  });
  assert.equal(dupRes.valid, false);
  assert.equal(dupRes.errorCode, "WEBAUTHN_CREDENTIAL_EXISTS");

  // Assertion signed by wrong key rejected
  const badSigCh = rp.createAuthenticationChallenge({ userId: "u1" });
  const badClient = JSON.stringify({ type: "webauthn.get", challenge: badSigCh.challenge, origin: "https://edge.mandate.example" });
  const authData = await buildAuthenticatorData("edge.mandate.example", 0x05, 2);
  const wrongSig = await signWebAuthnPayload(otherKey.privateKey, authData, badClient);
  const badSigRes = await rp.verifyAssertion({
    challengeId: badSigCh.challengeId,
    credentialId: "c-valid",
    clientDataJSON: badClient,
    authenticatorData: authData,
    signatureBase64Url: wrongSig,
  });
  assert.equal(badSigRes.valid, false);
  assert.equal(badSigRes.errorCode, "WEBAUTHN_INVALID_SIGNATURE");
});

test("v0.3.0 AUDIT (EDGE): TrustFederation excludes revokedIssuers list and resolveTrustedIssuersQuorum works", async () => {
  const now = 1_760_030_000;
  const r1 = await generateAgentKeyPair();
  const r2 = await generateAgentKeyPair();
  const issA = await generateAgentKeyPair();
  const issB = await generateAgentKeyPair();

  const payload: TrustBundlePayload = {
    version: "0.3.0",
    bundleId: "bundle-quorum-edge",
    rootId: "quorum",
    sequence: 2,
    issuedAt: now - 30,
    expiresAt: now + 600,
    issuers: [
      { iss: "https://a.example", publicKey: issA.publicKeyBase64Url, attestationLevel: "hardware", status: "active", accreditedAt: now - 100 },
      { iss: "https://b.example", publicKey: issB.publicKeyBase64Url, attestationLevel: "enterprise", status: "active", accreditedAt: now - 100 },
    ],
    revokedIssuers: ["https://b.example"],
  };

  const qb = await signTrustBundleQuorum(payload, [
    { rootId: "r1", privateKey: r1.privateKey, publicKeyBase64Url: r1.publicKeyBase64Url },
    { rootId: "r2", privateKey: r2.privateKey, publicKeyBase64Url: r2.publicKeyBase64Url },
  ]);

  const resolved = await TrustFederation.resolveTrustedIssuersQuorum(
    qb,
    { r1: r1.publicKeyBase64Url, r2: r2.publicKeyBase64Url },
    2,
    now,
  );
  assert.equal(resolved["https://a.example"], issA.publicKeyBase64Url);
  assert.equal(resolved["https://b.example"], undefined);
});

test("v0.3.0 AUDIT (EDGE): Anti-Correlation PII Guard catches phone, ssn, userAgent, fullName, and realName", () => {
  const sample = {
    phone: "+351-910-000-000",
    ssn: "123-45-6789",
    userAgent: "Mozilla/5.0",
    fullName: "Daniel Aires",
    real_name: "Daniel",
    safe: 123,
  };
  const violations = findPiiCorrelationViolations(sample);
  assert.equal(violations.length, 5);
  const { sanitized, strippedPaths } = sanitizeMetadataForPrivacy(sample);
  assert.equal(strippedPaths.length, 5);
  assert.deepEqual(sanitized, { safe: 123 });
});

test("v0.3.0 THREAT MODEL (T1-T2): revoked federated issuer is rejected end-to-end with UNTRUSTED_HUMAN_KEY", async () => {
  const now = 1_760_040_000;
  const rootKey = await generateAgentKeyPair();
  const revokedIssuer = await generateAgentKeyPair();
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const sub = "did:mandate:pwh:revoked-iss-user";
  const aud = "https://shop.federated.example";

  const bundle = await signTrustBundle(
    {
      version: "0.3.0",
      bundleId: "bundle-revoked-check",
      rootId: "root-1",
      sequence: 1,
      issuedAt: now - 60,
      expiresAt: now + 3600,
      issuers: [
        {
          iss: "https://compromised-issuer.example",
          publicKey: revokedIssuer.publicKeyBase64Url,
          attestationLevel: "hardware",
          status: "revoked",
          accreditedAt: now - 1000,
          revokedAt: now - 10,
        },
      ],
    },
    rootKey.privateKey,
    rootKey.publicKeyBase64Url,
  );

  const trustedIssuers = await TrustFederation.resolveTrustedIssuers(bundle, rootKey.publicKeyBase64Url, now);
  const binding = await signCredentialBinding(
    {
      iss: "https://compromised-issuer.example",
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      iat: now - 10,
      exp: now + 600,
    },
    revokedIssuer.privateKey,
  );
  const mandate = attachCredentialBinding(
    await signMandate(
      createMandate({
        iss: "https://compromised-issuer.example",
        aud,
        sub,
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["orders:create"],
        allowedTargets: ["https://shop.federated.example/order"],
        nbf: now - 10,
        iat: now - 10,
        exp: now + 600,
      }),
      human.privateKey,
    ),
    binding,
  );
  const req = await signAgentRequest(
    {
      method: "POST",
      mandateJti: mandate.payload.jti,
      action: "orders:create",
      target: "https://shop.federated.example/order",
      nonce: globalThis.crypto.randomUUID(),
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const res = await verifyAgentRequest({
    mandate,
    agentRequest: req,
    store,
    expectedAudience: aud,
    trustedIssuers,
    now,
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "UNTRUSTED_HUMAN_KEY");
});

test("v0.3.0 THREAT MODEL (T3): FileReceiptLedger reload() picks up external appends and handles empty file cleanly", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-ledger-reload-"));
  const filePath = join(dir, "empty-ledger.json");
  try {
    writeFileSync(filePath, "", "utf8");
    const l1 = await FileReceiptLedger.open(filePath);
    assert.equal(l1.size(), 0);

    const verifier = await generateVerifierKeyPair();
    const r1 = await makeSignedReceipt(verifier, 12);
    const l2 = new FileReceiptLedger(filePath);
    await l2.append(r1, 1_760_040_001);

    l1.reload();
    assert.equal(l1.size(), 1);
    assert.equal((await l1.verify()).valid, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.3.0 THREAT MODEL (T4): RFC 9421 rejects signature swap between two different URLs with identical body", async () => {
  const agent = await generateAgentKeyPair();
  const now = 1_760_040_000;
  const body = JSON.stringify({ amount: 10 });
  const signed = await signHttpMessageRfc9421({
    method: "POST",
    url: "https://bank.example/v1/transfer?to=alice",
    body,
    privateKey: agent.privateKey,
    keyId: "k1",
    alg: "ed25519",
    created: now,
  });
  const res = await verifyHttpMessageRfc9421({
    method: "POST",
    url: "https://bank.example/v1/transfer?to=eve",
    headers: signed.headers,
    body,
    publicKey: agent.publicKeyBase64Url,
    now,
  });
  assert.equal(res.valid, false);
});

test("v0.3.0 THREAT MODEL (T5): WebAuthnRpServer rejects unknown credential and short authenticatorData", async () => {
  const rp = new WebAuthnRpServer({
    rpId: "t5.mandate.example",
    expectedOrigin: "https://t5.mandate.example",
  });
  const ch = rp.createAuthenticationChallenge();
  const res = await rp.verifyAssertion({
    challengeId: ch.challengeId,
    credentialId: "does-not-exist",
    clientDataJSON: JSON.stringify({ type: "webauthn.get", challenge: ch.challenge, origin: "https://t5.mandate.example" }),
    authenticatorData: toBase64Url(new Uint8Array(10)),
    signatureBase64Url: toBase64Url(new Uint8Array(64)),
  });
  assert.equal(res.valid, false);
  assert.equal(res.errorCode, "WEBAUTHN_CREDENTIAL_NOT_FOUND");
});

test("v0.3.0 THREAT MODEL (T6): WebAuthnRpServer listCredentials filters by userId", async () => {
  const rp = new WebAuthnRpServer({
    rpId: "t6.mandate.example",
    expectedOrigin: "https://t6.mandate.example",
  });
  const k1 = await generateHumanKeyPair();
  const k2 = await generateHumanKeyPair();

  for (const [uid, cid, key] of [
    ["alice", "cred-a", k1],
    ["bob", "cred-b", k2],
  ] as const) {
    const ch = rp.createRegistrationChallenge({ userId: uid, userName: uid });
    const reg = await rp.verifyRegistration({
      challengeId: ch.challengeId,
      credentialId: cid,
      clientDataJSON: JSON.stringify({ type: "webauthn.create", challenge: ch.challenge, origin: "https://t6.mandate.example" }),
      authenticatorData: await buildAuthenticatorData("t6.mandate.example", 0x01, 0),
      publicKeySpkiBase64Url: key.publicKeyBase64Url,
    });
    assert.equal(reg.valid, true);
  }
  assert.equal(rp.listCredentials().length, 2);
  assert.equal(rp.listCredentials("alice").length, 1);
  assert.equal(rp.getCredential("cred-b")?.userId, "bob");
});

test("v0.3.0 THREAT MODEL (T7): TrustFederation rejects bundle with invalid quorum threshold < 1", async () => {
  const r1 = await generateAgentKeyPair();
  const now = 1_760_040_000;
  const qb = await signTrustBundleQuorum(
    {
      version: "0.3.0",
      bundleId: "b-bad-q",
      rootId: "r1",
      sequence: 1,
      issuedAt: now - 10,
      expiresAt: now + 60,
      issuers: [],
    },
    [{ rootId: "r1", privateKey: r1.privateKey, publicKeyBase64Url: r1.publicKeyBase64Url }],
  );
  const res = await verifyTrustBundleQuorum(qb, { r1: r1.publicKeyBase64Url }, 0, now);
  assert.equal(res.valid, false);
});

test("v0.3.0 THREAT MODEL (T8): Anti-Correlation PII Guard handles nested arrays of objects with embedded emails/IPs", () => {
  const meta = {
    items: [
      { sku: "FLIGHT-1", note: "passenger@domain.org" },
      { sku: "HOTEL-2", client_ip: "192.0.2.1", nights: 2 },
    ],
  };
  const { sanitized, strippedPaths } = sanitizeMetadataForPrivacy(meta);
  assert.ok(strippedPaths.includes("items[0].note"));
  assert.ok(strippedPaths.includes("items[1].client_ip"));
  assert.doesNotThrow(() => assertNoPiiCorrelation(sanitized));
});
