import {
  bytesToUtf8,
  fromBase64Url,
  sha256Bytes,
  toBase64Url,
  toBufferSource,
  utf8ToBytes,
} from "./canonical.js";
import type { KeyPairBundle, WebAuthnAssertionProof, WebAuthnVerifyOptions } from "./types.js";

const subtle = (): SubtleCrypto => globalThis.crypto.subtle;

export async function generateHumanKeyPair(): Promise<KeyPairBundle> {
  const kp = (await subtle().generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const spki = new Uint8Array(await subtle().exportKey("spki", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle().exportKey("pkcs8", kp.privateKey));

  return {
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    publicKeyBase64Url: toBase64Url(spki),
    privateKeyBase64Url: toBase64Url(pkcs8),
    alg: "ES256",
  };
}

export async function generateAgentKeyPair(): Promise<KeyPairBundle> {
  const kp = (await subtle().generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const spki = new Uint8Array(await subtle().exportKey("spki", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle().exportKey("pkcs8", kp.privateKey));

  return {
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    publicKeyBase64Url: toBase64Url(spki),
    privateKeyBase64Url: toBase64Url(pkcs8),
    alg: "EdDSA",
  };
}

export async function generateVerifierKeyPair(): Promise<KeyPairBundle> {
  return generateAgentKeyPair();
}

/**
 * Decode a P-256 public key given as base64url SPKI, standard base64 SPKI, or PEM
 * ("-----BEGIN PUBLIC KEY-----"). Returns SPKI bytes.
 */
export function decodePublicKeyMaterial(key: string): Uint8Array<ArrayBuffer> {
  const trimmed = key.trim();
  if (trimmed.includes("-----BEGIN")) {
    const body = trimmed
      .replace(/-----BEGIN [A-Z ]+-----/g, "")
      .replace(/-----END [A-Z ]+-----/g, "")
      .replace(/\s+/g, "");
    const bin = atob(body);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return fromBase64Url(trimmed.replace(/\+/g, "-").replace(/\//g, "_"));
}

/** Export a P-256 public key (any supported encoding) as canonical base64url SPKI. */
export async function normalizeHumanPublicKey(key: CryptoKey | string): Promise<string> {
  const imported = await importHumanPublicKey(key);
  const spki = new Uint8Array(await subtle().exportKey("spki", imported));
  return toBase64Url(spki);
}

export async function importHumanPublicKey(key: CryptoKey | string): Promise<CryptoKey> {
  if (typeof key !== "string") return key;
  return subtle().importKey(
    "spki",
    decodePublicKeyMaterial(key),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
}

export async function importHumanPrivateKey(key: CryptoKey | string): Promise<CryptoKey> {
  if (typeof key !== "string") return key;
  return subtle().importKey(
    "pkcs8",
    fromBase64Url(key),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign"],
  );
}

export async function importAgentPublicKey(key: CryptoKey | string): Promise<CryptoKey> {
  if (typeof key !== "string") return key;
  return subtle().importKey("spki", fromBase64Url(key), { name: "Ed25519" }, true, ["verify"]);
}

export async function importAgentPrivateKey(key: CryptoKey | string): Promise<CryptoKey> {
  if (typeof key !== "string") return key;
  return subtle().importKey("pkcs8", fromBase64Url(key), { name: "Ed25519" }, true, ["sign"]);
}

export async function signES256(
  data: string | Uint8Array,
  privateKey: CryptoKey | string,
): Promise<string> {
  const key = await importHumanPrivateKey(privateKey);
  const bytes = typeof data === "string" ? utf8ToBytes(data) : toBufferSource(data);
  const sig = await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, key, bytes);
  return toBase64Url(new Uint8Array(sig));
}

export async function verifyES256(
  data: string | Uint8Array,
  signatureBase64Url: string,
  publicKey: CryptoKey | string,
): Promise<boolean> {
  try {
    const key = await importHumanPublicKey(publicKey);
    const bytes = typeof data === "string" ? utf8ToBytes(data) : toBufferSource(data);
    const rawSig = fromBase64Url(signatureBase64Url);
    // Raw IEEE P1363 ES256 signatures are always exactly 64 bytes. Detecting DER only by a
    // leading 0x30 byte is wrong: ~1/256 valid raw signatures start with 0x30 and would be
    // misparsed as DER and rejected. Use the length to choose the encoding, and fall back to
    // the other interpretation only if the first attempt fails.
    const alg = { name: "ECDSA", hash: "SHA-256" } as const;
    if (rawSig.length === 64) {
      if (await subtle().verify(alg, key, rawSig, bytes)) return true;
      if (rawSig[0] !== 0x30) return false;
      try {
        return await subtle().verify(alg, key, derToP1363(rawSig, 32), bytes);
      } catch {
        return false;
      }
    }
    if (rawSig[0] === 0x30) {
      return await subtle().verify(alg, key, derToP1363(rawSig, 32), bytes);
    }
    return await subtle().verify(alg, key, rawSig, bytes);
  } catch {
    return false;
  }
}

export async function signEd25519(
  data: string | Uint8Array,
  privateKey: CryptoKey | string,
): Promise<string> {
  const key = await importAgentPrivateKey(privateKey);
  const bytes = typeof data === "string" ? utf8ToBytes(data) : toBufferSource(data);
  const sig = await subtle().sign({ name: "Ed25519" }, key, bytes);
  return toBase64Url(new Uint8Array(sig));
}

export async function verifyEd25519(
  data: string | Uint8Array,
  signatureBase64Url: string,
  publicKey: CryptoKey | string,
): Promise<boolean> {
  try {
    const key = await importAgentPublicKey(publicKey);
    const bytes = typeof data === "string" ? utf8ToBytes(data) : toBufferSource(data);
    const sig = fromBase64Url(signatureBase64Url);
    return await subtle().verify({ name: "Ed25519" }, key, sig, bytes);
  } catch {
    return false;
  }
}

/**
 * Convert an ASN.1 DER-encoded ECDSA signature (as returned by WebAuthn authenticators)
 * into the raw IEEE P1363 (r || s) representation required by Web Crypto subtle.verify.
 */
export function derToP1363(der: Uint8Array, componentLength = 32): Uint8Array<ArrayBuffer> {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: missing SEQUENCE tag");
  }
  let offset = 2;
  if ((der[1]! & 0x80) !== 0) {
    const lenBytes = der[1]! & 0x7f;
    offset = 2 + lenBytes;
  }
  if (der[offset] !== 0x02) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: missing INTEGER tag for r");
  }
  const rLen = der[offset + 1]!;
  const rStart = offset + 2;
  const rEnd = rStart + rLen;
  if (rEnd >= der.length) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: truncated r");
  }

  const sTagOffset = rEnd;
  if (der[sTagOffset] !== 0x02) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: missing INTEGER tag for s");
  }
  const sLen = der[sTagOffset + 1]!;
  const sStart = sTagOffset + 2;
  const sEnd = sStart + sLen;
  if (sEnd > der.length) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: truncated s");
  }

  const out = new Uint8Array(componentLength * 2);
  const rSlice = stripLeadingZeros(der.subarray(rStart, rEnd));
  const sSlice = stripLeadingZeros(der.subarray(sStart, sEnd));
  if (rSlice.length > componentLength || sSlice.length > componentLength) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: component exceeds curve size");
  }
  out.set(rSlice, componentLength - rSlice.length);
  out.set(sSlice, componentLength * 2 - sSlice.length);
  return out;
}

/**
 * Convert a raw IEEE P1363 (r || s) ECDSA signature into ASN.1 DER format.
 */
export function p1363ToDer(p1363: Uint8Array): Uint8Array<ArrayBuffer> {
  if (p1363.length % 2 !== 0 || p1363.length === 0) {
    throw new Error("Invalid P1363 signature length");
  }
  const half = p1363.length / 2;
  const r = encodeDerInteger(p1363.subarray(0, half));
  const s = encodeDerInteger(p1363.subarray(half));
  const bodyLen = r.length + s.length;
  const out = new Uint8Array(2 + bodyLen);
  out[0] = 0x30;
  out[1] = bodyLen;
  out.set(r, 2);
  out.set(s, 2 + r.length);
  return out;
}

function stripLeadingZeros(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0x00) {
    i++;
  }
  return bytes.subarray(i);
}

function encodeDerInteger(raw: Uint8Array): Uint8Array {
  const trimmed = stripLeadingZeros(raw);
  const needsZeroPad = (trimmed[0]! & 0x80) !== 0;
  const len = trimmed.length + (needsZeroPad ? 1 : 0);
  const out = new Uint8Array(2 + len);
  out[0] = 0x02;
  out[1] = len;
  if (needsZeroPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Verifies a WebAuthn Passkey (ES256 / P-256) assertion whose challenge binds
 * to the SHA-256 base64url digest of the canonical mandate payload.
 */
export async function verifyWebAuthnAssertion(input: {
  assertion: WebAuthnAssertionProof;
  expectedChallenge: string;
  humanPublicKey: CryptoKey | string;
  options?: WebAuthnVerifyOptions;
}): Promise<{ valid: boolean; reason?: string; userVerified?: boolean; signCount?: number }> {
  try {
    const { assertion, expectedChallenge, humanPublicKey, options } = input;
    const authData = fromBase64Url(assertion.authenticatorData);
    const clientDataBytes = fromBase64Url(assertion.clientDataJSON);

    if (authData.length < 37) {
      return { valid: false, reason: "authenticatorData too short (< 37 bytes)" };
    }

    const flags = authData[32]!;
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    if (!userPresent) {
      return { valid: false, reason: "WebAuthn UP (User Present) flag is not set" };
    }
    if (options?.requireUserVerification && !userVerified) {
      return { valid: false, reason: "WebAuthn UV (User Verified) flag is required but not set" };
    }

    if (options?.expectedRpId) {
      const expectedRpHash = await sha256Bytes(options.expectedRpId);
      const actualRpHash = authData.subarray(0, 32);
      if (!constantTimeEqual(expectedRpHash, actualRpHash)) {
        return { valid: false, reason: "WebAuthn rpIdHash mismatch" };
      }
    }

    const clientData = JSON.parse(bytesToUtf8(clientDataBytes)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };

    if (clientData.type !== "webauthn.get") {
      return { valid: false, reason: "WebAuthn clientData.type must be webauthn.get" };
    }
    if (clientData.challenge !== expectedChallenge) {
      return { valid: false, reason: "WebAuthn challenge does not match mandate hash" };
    }
    if (options?.expectedOrigin && clientData.origin !== options.expectedOrigin) {
      return { valid: false, reason: "WebAuthn origin mismatch" };
    }

    const clientDataHash = await sha256Bytes(clientDataBytes);
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);

    const sigOk = await verifyES256(signedData, assertion.signature, humanPublicKey);
    if (!sigOk) {
      return { valid: false, reason: "WebAuthn ES256 signature verification failed" };
    }

    const view = new DataView(authData.buffer, authData.byteOffset + 33, 4);
    const signCount = view.getUint32(0, false);
    return { valid: true, userVerified, signCount };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "WebAuthn verification failed",
    };
  }
}
