import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  canonicalize,
  fromBase64Url,
  toBase64Url,
  generateHumanKeyPair,
  generateAgentKeyPair,
  generateVerifierKeyPair,
  signES256,
  verifyES256,
  signEd25519,
  verifyEd25519,
  derToP1363,
  p1363ToDer,
  verifyWebAuthnAssertion,
  decodeCompactMandateToken,
  decodeCompactAgentProof,
  decodeMandateHeaders,
  decodeHeaderObject,
  decodeReceiptHeader,
  decodeMcpMandateMeta,
  createMandate,
  signMandate,
  signAgentRequest,
  verifyAgentRequest,
  issueExecutionReceipt,
  verifyExecutionReceipt,
  issueCoSignedMandate,
  verifyCoSignedMandate,
  buildRevocationWebhookEvent,
  signMandateWebhook,
  verifyMandateWebhook,
  InMemoryMandateStore,
} from "../src/index.js";
import type {
  SignedMandate,
  SignedAgentRequest,
  SignedExecutionReceipt,
  CoSignedMandate,
} from "../src/index.js";

/**
 * Deterministic seeded PRNG (Mulberry32) so every fuzz failure is 100% reproducible.
 */
function createRng(seed: number) {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min: number, max: number): number =>
    min + Math.floor(next() * (max - min + 1));
  const bool = (p = 0.5): boolean => next() < p;
  const pick = <T>(arr: readonly T[]): T => arr[int(0, arr.length - 1)]!;
  const bytes = (len: number): Uint8Array => {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = int(0, 255);
    return out;
  };
  const asciiString = (minLen: number, maxLen: number): string => {
    const len = int(minLen, maxLen);
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/+=?!@#$%^&*()[]{} \"\\\n\t";
    let s = "";
    for (let i = 0; i < len; i++) s += chars[int(0, chars.length - 1)]!;
    return s;
  };
  const shuffle = <T>(arr: T[]): T[] => {
    const copy = [...arr];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = int(0, i);
      [copy[i], copy[j]] = [copy[j]!, copy[i]!];
    }
    return copy;
  };
  return { next, int, bool, pick, bytes, asciiString, shuffle };
}

type Rng = ReturnType<typeof createRng>;

function randomJsonValue(rng: Rng, depth = 0): unknown {
  if (depth >= 3) {
    const kind = rng.int(0, 4);
    if (kind === 0) return null;
    if (kind === 1) return rng.bool();
    if (kind === 2) return rng.int(-100000, 100000);
    if (kind === 3) return Math.round((rng.next() * 2000 - 1000) * 1000) / 1000;
    return rng.asciiString(0, 24);
  }
  const kind = rng.int(0, 6);
  if (kind <= 3) return randomJsonValue(rng, 3);
  if (kind === 4) {
    const len = rng.int(0, 6);
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) arr.push(randomJsonValue(rng, depth + 1));
    return arr;
  }
  const obj: Record<string, unknown> = {};
  const count = rng.int(0, 7);
  for (let i = 0; i < count; i++) {
    const key = rng.pick(["a", "b", "z", "m", "k0", "k1", "alpha", "beta", "zeta", "x_y", "0", "9", rng.asciiString(1, 8)]);
    obj[key] = randomJsonValue(rng, depth + 1);
  }
  return obj;
}

function permuteKeysDeep(value: unknown, rng: Rng): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => permuteKeysDeep(v, rng));
  const obj = value as Record<string, unknown>;
  const keys = rng.shuffle(Object.keys(obj));
  const out: Record<string, unknown> = {};
  for (const k of keys) {
    out[k] = permuteKeysDeep(obj[k], rng);
  }
  return out;
}

function flipSingleBitInBase64Url(b64u: string, rng: Rng): string {
  const raw = fromBase64Url(b64u);
  if (raw.length === 0) return "AA";
  const byteIdx = rng.int(0, raw.length - 1);
  const bitMask = 1 << rng.int(0, 7);
  const mutated = new Uint8Array(raw);
  mutated[byteIdx] = mutated[byteIdx]! ^ bitMask;
  return toBase64Url(mutated);
}

function mutateStringByte(str: string, rng: Rng): string {
  if (str.length === 0) return "x";
  const idx = rng.int(0, str.length - 1);
  const orig = str.charCodeAt(idx);
  const nextChar = orig === 97 ? "b" : "a";
  return str.slice(0, idx) + nextChar + str.slice(idx + 1);
}

describe("Fuzz: Canonical JSON & Base64url", () => {
  it("canonicalize is key-order independent and round-trip stable (500 iterations)", () => {
    const SEED = 0x51a70001;
    const rng = createRng(SEED);
    for (let i = 0; i < 500; i++) {
      const value = randomJsonValue(rng);
      const permuted = permuteKeysDeep(value, rng);
      const c1 = canonicalize(value);
      const c2 = canonicalize(permuted);
      assert.equal(c1, c2, `Key-order mismatch at iter=${i}, seed=${SEED}`);
      const parsed = JSON.parse(c1);
      const c3 = canonicalize(parsed);
      assert.equal(c1, c3, `Round-trip mismatch at iter=${i}, seed=${SEED}`);
    }
  });

  it("canonicalize handles edge values deterministically", () => {
    assert.equal(canonicalize({ b: undefined, a: 1 }), '{"a":1}');
    assert.equal(canonicalize([1, undefined, 3]), "[1,null,3]");
    assert.equal(canonicalize(-0), "0");
    assert.equal(canonicalize({}), "{}");
    assert.equal(canonicalize([]), "[]");
    assert.equal(canonicalize(""), '""');
    assert.equal(canonicalize({ z: "\n\t\"\\", a: "€🔑" }), canonicalize({ a: "€🔑", z: "\n\t\"\\" }));
    const withSpecial = Object.create(null) as Record<string, unknown>;
    withSpecial["constructor"] = 1;
    withSpecial["toString"] = 2;
    withSpecial["a"] = 3;
    assert.equal(canonicalize(withSpecial), '{"a":3,"constructor":1,"toString":2}');
  });

  it("toBase64Url / fromBase64Url round-trips 500 random byte arrays", () => {
    const SEED = 0x51a70002;
    const rng = createRng(SEED);
    for (let i = 0; i < 500; i++) {
      const len = rng.int(0, 256);
      const original = rng.bytes(len);
      const encoded = toBase64Url(original);
      assert.ok(!encoded.includes("+") && !encoded.includes("/") && !encoded.includes("="), `Non-base64url chars at iter=${i}, seed=${SEED}`);
      const decoded = fromBase64Url(encoded);
      assert.deepEqual(decoded, original, `Base64url round-trip failed at iter=${i}, seed=${SEED}`);
    }
  });
});

describe("Fuzz: Signature verification & token decoding never throw on garbage", () => {
  it("verifyES256 and verifyEd25519 return false (never throw) on 400 garbage inputs", async () => {
    const SEED = 0x51a70003;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const validEs256Sig = await signES256("hello-mandate", human.privateKey);
    const validEdSig = await signEd25519("hello-mandate", agent.privateKey);
    const validDerSig = toBase64Url(p1363ToDer(fromBase64Url(validEs256Sig)));

    const garbageSigs: string[] = [
      "",
      "!!!not-base64!!!",
      "====",
      "a",
      "ab",
      "abc",
      validEs256Sig.slice(0, 10),
      validEs256Sig + "AAAA",
      validEdSig.slice(0, 10),
      validEdSig + "AAAA",
      validDerSig,
      toBase64Url(new Uint8Array(0)),
      toBase64Url(new Uint8Array(63)),
      toBase64Url(new Uint8Array(65)),
      toBase64Url(new Uint8Array(128)),
    ];

    for (let i = 0; i < 400; i++) {
      const sig = i < garbageSigs.length
        ? garbageSigs[i]!
        : rng.bool(0.5)
          ? toBase64Url(rng.bytes(rng.int(0, 140)))
          : rng.asciiString(0, 100);
      const data = rng.bool(0.5) ? "hello-mandate" : rng.asciiString(0, 64);

      const esRes = await verifyES256(data, sig, human.publicKey);
      const edRes = await verifyEd25519(data, sig, agent.publicKey);
      assert.equal(typeof esRes, "boolean", `verifyES256 non-boolean at iter=${i}, seed=${SEED}`);
      assert.equal(typeof edRes, "boolean", `verifyEd25519 non-boolean at iter=${i}, seed=${SEED}`);
      if (sig !== validDerSig) {
        assert.equal(esRes, false, `verifyES256 unexpectedly accepted garbage at iter=${i}, seed=${SEED}`);
      }
      assert.equal(edRes, false, `verifyEd25519 unexpectedly accepted garbage at iter=${i}, seed=${SEED}`);

      if (i % 10 === 0) {
        const badKey = rng.bool(0.5) ? toBase64Url(rng.bytes(rng.int(0, 80))) : rng.asciiString(0, 40);
        assert.equal(await verifyES256("hello-mandate", validEs256Sig, badKey), false, `verifyES256 badKey iter=${i}, seed=${SEED}`);
        assert.equal(await verifyEd25519("hello-mandate", validEdSig, badKey), false, `verifyEd25519 badKey iter=${i}, seed=${SEED}`);
      }
    }
  });

  it("derToP1363 handles 300 random/malformed DER inputs cleanly", () => {
    const SEED = 0x51a70004;
    const rng = createRng(SEED);
    for (let i = 0; i < 300; i++) {
      const len = rng.int(0, 100);
      const raw = rng.bytes(len);
      if (rng.bool(0.3) && len >= 2) {
        raw[0] = 0x30;
        raw[1] = rng.int(0, 120);
      }
      try {
        const p1363 = derToP1363(raw, 32);
        assert.equal(p1363.length, 64, `derToP1363 returned non-64 length at iter=${i}, seed=${SEED}`);
      } catch (err) {
        assert.ok(err instanceof Error, `derToP1363 threw non-Error at iter=${i}, seed=${SEED}`);
      }
    }
  });

  it("verifyWebAuthnAssertion never throws on 100 malformed assertions", async () => {
    const SEED = 0x51a70005;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    for (let i = 0; i < 100; i++) {
      const res = await verifyWebAuthnAssertion({
        assertion: {
          authenticatorData: rng.bool(0.5) ? toBase64Url(rng.bytes(rng.int(0, 64))) : rng.asciiString(0, 40),
          clientDataJSON: rng.bool(0.5) ? toBase64Url(rng.bytes(rng.int(0, 64))) : rng.asciiString(0, 40),
          signature: rng.bool(0.5) ? toBase64Url(rng.bytes(rng.int(0, 80))) : rng.asciiString(0, 40),
        },
        expectedChallenge: "challenge-" + i,
        humanPublicKey: human.publicKeyBase64Url,
      });
      assert.equal(res.valid, false, `verifyWebAuthnAssertion accepted garbage at iter=${i}, seed=${SEED}`);
    }
  });

  it("mp1. compact tokens, headers, and MCP meta decoders never throw on 500 garbage inputs", () => {
    const SEED = 0x51a70006;
    const rng = createRng(SEED);
    const weirdInputs = [
      "",
      "mp1.",
      "mp1.a",
      "mp1.a.b",
      "mp1.a.b.c.d",
      "mp1.!!!.!!!",
      "mp2.eyJ9.sig",
      "null",
      "{}",
      "[]",
      '{"__proto__":{"polluted":true}}',
      toBase64Url(new TextEncoder().encode("{not-json")),
    ];

    for (let i = 0; i < 500; i++) {
      const token = i < weirdInputs.length
        ? weirdInputs[i]!
        : (rng.bool(0.5) ? "mp1." : "") +
          rng.asciiString(0, 40) +
          (rng.bool(0.5) ? "." + rng.asciiString(0, 40) : "");

      assert.doesNotThrow(() => {
        const m = decodeCompactMandateToken(token);
        assert.ok(m === null || typeof m === "object");
        const p = decodeCompactAgentProof(token);
        assert.ok(p === null || typeof p === "object");
        const h = decodeHeaderObject(token);
        assert.ok(h === null || typeof h !== "undefined");
        const r = decodeReceiptHeader(token);
        assert.ok(r === null || typeof r === "object");
        const bag = decodeMandateHeaders({
          "x-mandate": token,
          "x-mandate-proof": token,
          "x-mandate-chain": token,
        });
        assert.ok(bag === null || typeof bag === "object");
        const mcp = decodeMcpMandateMeta({
          _meta: { "protocol.mandate/authorization": rng.bool(0.5) ? token : { token, proof: token } },
        });
        assert.ok(mcp === null || typeof mcp === "object");
      }, `Decoder threw at iter=${i}, seed=${SEED}`);
    }
    assert.equal(({} as Record<string, unknown>)["polluted"], undefined, "Prototype pollution detected");
  });

  it("high-level verifiers never throw on null, empty, or malformed objects (100 iterations)", async () => {
    const SEED = 0x51a7000b;
    const rng = createRng(SEED);
    const malformed: unknown[] = [
      null,
      undefined,
      {},
      [],
      "not-an-object",
      42,
      { payload: null, humanSignature: "abc" },
      { payload: {}, humanSignature: 123 },
      { payload: { jti: "x", scopes: "not-array" }, humanSignature: "abc", alg: "ES256" },
      { payload: { jti: "x" }, verifierPublicKey: "bad", verifierSignature: "bad", alg: "EdDSA" },
    ];

    for (let i = 0; i < 100; i++) {
      const m = i < malformed.length ? malformed[i] : { payload: { jti: rng.asciiString(0, 10) }, humanSignature: rng.asciiString(0, 20) };
      const req = i < malformed.length ? malformed[(i + 3) % malformed.length] : { payload: { nonce: rng.asciiString(0, 10) }, agentSignature: rng.asciiString(0, 20) };

      const r1 = await verifyAgentRequest({
        mandate: m as SignedMandate,
        agentRequest: req as SignedAgentRequest,
        trustedHumanKeys: { "human:alice": "bad-key" },
        expectedAudience: "merchant:acme",
        store: new InMemoryMandateStore(),
      });
      assert.equal(r1.decision, "DENY", `verifyAgentRequest accepted garbage at iter=${i}, seed=${SEED}`);

      const r2 = await verifyExecutionReceipt(m as SignedExecutionReceipt);
      assert.equal(r2, false, `verifyExecutionReceipt accepted garbage at iter=${i}, seed=${SEED}`);

      const r3 = await verifyCoSignedMandate(m as CoSignedMandate, { cfo: "bad-key" });
      assert.equal(r3.valid, false, `verifyCoSignedMandate accepted garbage at iter=${i}, seed=${SEED}`);

      const r4 = await verifyMandateWebhook({
        rawBody: rng.asciiString(0, 40),
        headers: { "X-Mandate-Webhook-Signature": rng.asciiString(0, 30), "X-Mandate-Webhook-Timestamp": rng.asciiString(0, 15) },
        secretOrPublicKey: rng.asciiString(1, 20),
      });
      assert.equal(r4.valid, false, `verifyMandateWebhook accepted garbage at iter=${i}, seed=${SEED}`);
    }
  });
});

describe("Fuzz: Single-bit / single-byte tamper rejection across all signed artifacts", () => {
  it("rejects any single-bit/byte mutation on signed mandate or agent request (120 iterations)", async () => {
    const SEED = 0x51a70007;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const now = 1_760_000_000;

    const payload = createMandate({
      iss: "https://consent.example",
      sub: "human:alice",
      aud: "merchant:acme",
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["merchant:acme"],
      maxAmount: 250,
      currency: "EUR",
      maxCalls: 20,
      iat: now,
      exp: now + 3600,
    });
    const signedMandate = await signMandate(payload, human.privateKey);
    const baseReq = await signAgentRequest(
      {
        mandateJti: payload.jti,
        action: "payments:create",
        target: "merchant:acme",
        method: "POST",
        amount: 25,
        currency: "EUR",
        timestamp: now + 5,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );

    const trustedHumanKeys = { "human:alice": human.publicKeyBase64Url };

    const baseline = await verifyAgentRequest({
      mandate: signedMandate,
      agentRequest: baseReq,
      trustedHumanKeys,
      expectedAudience: "merchant:acme",
      store: new InMemoryMandateStore(),
      now: now + 5,
    });
    assert.equal(baseline.decision, "ALLOW");

    for (let i = 0; i < 120; i++) {
      const m: SignedMandate = structuredClone(signedMandate);
      const req: SignedAgentRequest = structuredClone(baseReq);
      const mode = i % 6;

      if (mode === 0) {
        m.humanSignature = flipSingleBitInBase64Url(m.humanSignature, rng);
      } else if (mode === 1) {
        const field = rng.pick(["sub", "aud", "maxAmount", "exp", "jti"] as const);
        if (field === "maxAmount") m.payload.maxAmount = (m.payload.maxAmount ?? 0) + 0.01;
        else if (field === "exp") m.payload.exp += 1;
        else m.payload[field] = mutateStringByte(m.payload[field], rng);
      } else if (mode === 2) {
        req.agentSignature = flipSingleBitInBase64Url(req.agentSignature, rng);
      } else if (mode === 3) {
        const field = rng.pick(["action", "target", "amount", "nonce", "timestamp"] as const);
        if (field === "amount") req.payload.amount = (req.payload.amount ?? 0) + 0.01;
        else if (field === "timestamp") req.payload.timestamp += 1;
        else req.payload[field] = mutateStringByte(req.payload[field], rng);
      } else if (mode === 4) {
        m.payload.scopes = ["payments:create", "payments:refund"];
      } else {
        req.agentPublicKey = flipSingleBitInBase64Url(req.agentPublicKey, rng);
      }

      const res = await verifyAgentRequest({
        mandate: m,
        agentRequest: req,
        trustedHumanKeys,
        expectedAudience: "merchant:acme",
        store: new InMemoryMandateStore(),
        now: now + 5,
      });
      assert.equal(res.decision, "DENY", `Tampered mandate/request accepted at iter=${i}, mode=${mode}, seed=${SEED}`);
    }
  });

  it("rejects any single-bit/byte mutation on signed execution receipts (100 iterations)", async () => {
    const SEED = 0x51a70008;
    const rng = createRng(SEED);
    const verifier = await generateVerifierKeyPair();
    const receipt = await issueExecutionReceipt(
      {
        decision: "ALLOW",
        mandateJti: "m-receipt-fuzz",
        humanSub: "human:alice",
        agentPublicKey: "agent-pk",
        action: "payments:create",
        target: "merchant:acme",
        amount: 42.5,
        currency: "EUR",
        requestNonce: "nonce-1",
        mandateHash: "mh-1",
        requestHash: "rh-1",
        verifierId: "verifier-1",
      },
      verifier,
    );
    assert.equal(await verifyExecutionReceipt(receipt, verifier.publicKeyBase64Url), true);

    for (let i = 0; i < 100; i++) {
      const tampered: SignedExecutionReceipt = structuredClone(receipt);
      const mode = i % 4;
      if (mode === 0) {
        tampered.verifierSignature = flipSingleBitInBase64Url(tampered.verifierSignature, rng);
      } else if (mode === 1) {
        tampered.payload.amount = (tampered.payload.amount ?? 0) + (rng.int(1, 100) / 100);
      } else if (mode === 2) {
        tampered.payload.action = mutateStringByte(tampered.payload.action, rng);
      } else {
        tampered.payload.decision = tampered.payload.decision === "ALLOW" ? "DENY" : "ALLOW";
      }
      const ok = await verifyExecutionReceipt(tampered, verifier.publicKeyBase64Url);
      assert.equal(ok, false, `Tampered receipt accepted at iter=${i}, mode=${mode}, seed=${SEED}`);
    }
  });

  it("rejects any single-bit/byte mutation on M-of-N co-signed mandates (100 iterations)", async () => {
    const SEED = 0x51a70009;
    const rng = createRng(SEED);
    const s1 = await generateHumanKeyPair();
    const s2 = await generateHumanKeyPair();
    const s3 = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const now = 1_760_000_000;

    const payload = createMandate({
      iss: "https://consent.example",
      sub: "org:treasury",
      aud: "bank:sepa",
      humanPublicKey: s1.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["wire:transfer"],
      allowedTargets: ["bank:sepa"],
      maxAmount: 50000,
      currency: "EUR",
      iat: now,
      exp: now + 3600,
    });
    const coSigned = await issueCoSignedMandate(
      payload,
      [
        { signerId: "cfo", privateKey: s1.privateKey },
        { signerId: "cto", privateKey: s2.privateKey },
      ],
      2,
      now,
    );
    const trustedSigners = {
      cfo: s1.publicKeyBase64Url,
      cto: s2.publicKeyBase64Url,
      legal: s3.publicKeyBase64Url,
    };
    const baseline = await verifyCoSignedMandate(coSigned, trustedSigners, now + 10);
    assert.equal(baseline.valid, true);

    for (let i = 0; i < 100; i++) {
      const tampered: CoSignedMandate = structuredClone(coSigned);
      const mode = i % 4;
      if (mode === 0) {
        const idx = rng.int(0, tampered.coSignatures.length - 1);
        tampered.coSignatures[idx]!.signature = flipSingleBitInBase64Url(tampered.coSignatures[idx]!.signature, rng);
      } else if (mode === 1) {
        tampered.payload.maxAmount = (tampered.payload.maxAmount ?? 0) + 1;
      } else if (mode === 2) {
        tampered.coSignatures[1] = structuredClone(tampered.coSignatures[0]!);
      } else {
        tampered.payload.aud = mutateStringByte(tampered.payload.aud, rng);
      }
      const res = await verifyCoSignedMandate(tampered, trustedSigners, now + 10);
      assert.equal(res.valid, false, `Tampered co-signed mandate accepted at iter=${i}, mode=${mode}, seed=${SEED}`);
    }
  });

  it("rejects any single-byte mutation on signed webhooks (HMAC-SHA256 and Ed25519, 100 iterations)", async () => {
    const SEED = 0x51a7000a;
    const rng = createRng(SEED);
    const secret = "whsec_fuzz_super_secret_key_0123456789";
    const edKey = await generateVerifierKeyPair();
    const now = 1_760_000_000;

    const event = buildRevocationWebhookEvent({
      jti: "m-webhook-fuzz",
      reason: "User pressed kill-switch",
      revokedBy: "human:alice",
      revokedAt: now,
    });
    const hmacSigned = await signMandateWebhook(event, secret, now);
    const edSigned = await signMandateWebhook(event, edKey.privateKey, now);

    assert.equal(
      (await verifyMandateWebhook({ rawBody: hmacSigned.rawBody, headers: hmacSigned.headers, secretOrPublicKey: secret, now })).valid,
      true,
    );
    assert.equal(
      (await verifyMandateWebhook({ rawBody: edSigned.rawBody, headers: edSigned.headers, secretOrPublicKey: edKey.publicKeyBase64Url, now })).valid,
      true,
    );

    for (let i = 0; i < 100; i++) {
      const useHmac = i % 2 === 0;
      const base = useHmac ? hmacSigned : edSigned;
      let rawBody = base.rawBody;
      const headers = { ...base.headers };

      const mode = rng.int(0, 2);
      if (mode === 0) {
        rawBody = mutateStringByte(rawBody, rng);
      } else if (mode === 1) {
        headers["X-Mandate-Webhook-Signature"] = mutateStringByte(headers["X-Mandate-Webhook-Signature"]!, rng);
      } else {
        headers["X-Mandate-Webhook-Timestamp"] = String(now + rng.int(1, 50));
      }

      const res = await verifyMandateWebhook(
        { rawBody, headers, secretOrPublicKey: useHmac ? secret : edKey.publicKeyBase64Url, now },
      );
      assert.equal(res.valid, false, `Tampered webhook accepted at iter=${i}, hmac=${useHmac}, mode=${mode}, seed=${SEED}`);
    }
  });
});
