import {
  canonicalize,
  computeJwkThumbprint,
  fromBase64Url,
  toBase64Url,
} from "./mandateCrypto";

const STORAGE_KEY = "mandate_studio_passkey_v1";
const encoder = new TextEncoder();

export interface VerifiedWebAuthnProof {
  ceremony: "registration" | "assertion";
  credentialId: string;
  keyThumbprint: string;
  rpId: string;
  rpIdHashHex: string;
  rpIdHashVerified: boolean;
  origin: string;
  originVerified: boolean;
  clientDataType: string;
  challengeB64Url: string;
  challengeVerified: boolean;
  flagsByte: number;
  userPresent: boolean;
  userVerified: boolean;
  signCount: number;
  previousSignCount: number;
  signCountMonotonic: boolean;
  signatureFormat: "ASN.1 DER → raw P1363" | "raw P1363" | "attestation";
  signatureVerified: boolean;
  publicKeySource: "getPublicKey() SPKI" | "CBOR COSE EC2 P-256";
  verifiedAt: string;
}

export interface StoredPasskeyCredential {
  credentialId: string;
  /** Base64url-encoded SubjectPublicKeyInfo (SPKI) ECDSA P-256 key (compatible with sdk-ts webauthn-rp.ts) */
  publicKeySpkiBase64Url: string;
  publicKeyJwk: JsonWebKey;
  keyThumbprint: string;
  rpId: string;
  userLabel: string;
  signCount: number;
  registeredAt: string;
  lastUsedAt?: string;
  publicKeySource: "getPublicKey() SPKI" | "CBOR COSE EC2 P-256";
  lastProof?: VerifiedWebAuthnProof;
}

export interface WebAuthnAssertionEnvelope {
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
  proof: VerifiedWebAuthnProof;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials) &&
    typeof PublicKeyCredential !== "undefined"
  );
}

export async function isPlatformAuthenticatorAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false;
  try {
    if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function") {
      return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    }
    return true;
  } catch {
    return false;
  }
}

export function loadStoredPasskey(): StoredPasskeyCredential | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredPasskeyCredential;
    if (!parsed?.credentialId || !parsed?.publicKeySpkiBase64Url) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function saveStoredPasskey(cred: StoredPasskeyCredential): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cred));
  } catch {
    // Ignore storage quota errors
  }
}

export function clearStoredPasskey(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
}

/* -------------------------------------------------------------------------- */
/* Minimal CBOR decoder for WebAuthn attestationObject & COSE EC2 P-256 keys  */
/* -------------------------------------------------------------------------- */

interface CborDecodeResult {
  value: unknown;
  offset: number;
}

function readCborLength(bytes: Uint8Array, offset: number, additional: number): { length: number; offset: number } {
  if (additional < 24) return { length: additional, offset };
  if (additional === 24) return { length: bytes[offset], offset: offset + 1 };
  if (additional === 25) {
    const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 2);
    return { length: view.getUint16(0, false), offset: offset + 2 };
  }
  if (additional === 26) {
    const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 4);
    return { length: view.getUint32(0, false), offset: offset + 4 };
  }
  throw new Error(`Unsupported CBOR additional info: ${additional}`);
}

function decodeCborItem(bytes: Uint8Array, startOffset: number): CborDecodeResult {
  if (startOffset >= bytes.length) {
    throw new Error("Unexpected end of CBOR input");
  }
  const initial = bytes[startOffset];
  const major = initial >> 5;
  const additional = initial & 0x1f;
  let offset = startOffset + 1;

  if (major === 0) {
    // Unsigned integer
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    return { value: length, offset: next };
  }
  if (major === 1) {
    // Negative integer: -1 - n
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    return { value: -1 - length, offset: next };
  }
  if (major === 2) {
    // Byte string
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    const slice = bytes.slice(next, next + length);
    return { value: slice, offset: next + length };
  }
  if (major === 3) {
    // UTF-8 text string
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    const slice = bytes.slice(next, next + length);
    return { value: new TextDecoder("utf-8").decode(slice), offset: next + length };
  }
  if (major === 4) {
    // Array
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    offset = next;
    const arr: unknown[] = [];
    for (let i = 0; i < length; i++) {
      const item = decodeCborItem(bytes, offset);
      arr.push(item.value);
      offset = item.offset;
    }
    return { value: arr, offset };
  }
  if (major === 5) {
    // Map (preserve numeric and string keys via Map)
    const { length, offset: next } = readCborLength(bytes, offset, additional);
    offset = next;
    const map = new Map<unknown, unknown>();
    for (let i = 0; i < length; i++) {
      const k = decodeCborItem(bytes, offset);
      const v = decodeCborItem(bytes, k.offset);
      map.set(k.value, v.value);
      offset = v.offset;
    }
    return { value: map, offset };
  }
  if (major === 6) {
    // Semantic tag — skip tag number and decode tagged item
    const { offset: next } = readCborLength(bytes, offset, additional);
    return decodeCborItem(bytes, next);
  }
  if (major === 7) {
    if (additional === 20) return { value: false, offset };
    if (additional === 21) return { value: true, offset };
    if (additional === 22) return { value: null, offset };
    if (additional === 23) return { value: undefined, offset };
  }
  throw new Error(`Unsupported CBOR major type ${major}`);
}

/* -------------------------------------------------------------------------- */
/* authenticatorData parsing & ASN.1 DER -> raw IEEE P1363 ECDSA conversion   */
/* -------------------------------------------------------------------------- */

interface ParsedAuthData {
  raw: Uint8Array<ArrayBuffer>;
  rpIdHash: Uint8Array;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  attestedCredentialDataIncluded: boolean;
  signCount: number;
  credentialId?: Uint8Array;
  cosePublicKeyBytes?: Uint8Array;
}

function parseAuthenticatorData(buffer: ArrayBuffer | Uint8Array): ParsedAuthData {
  const src = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const rawBuf = new ArrayBuffer(src.byteLength);
  const raw = new Uint8Array(rawBuf);
  raw.set(src);

  if (raw.byteLength < 37) {
    throw new Error(`authenticatorData too short (${raw.byteLength} bytes, expected >= 37)`);
  }

  const rpIdHash = raw.slice(0, 32);
  const flags = raw[32];
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const signCount = view.getUint32(33, false);

  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const attestedCredentialDataIncluded = (flags & 0x40) !== 0;

  let credentialId: Uint8Array | undefined;
  let cosePublicKeyBytes: Uint8Array | undefined;

  if (attestedCredentialDataIncluded && raw.byteLength > 55) {
    // Bytes 37..53 = 16-byte AAGUID; bytes 53..55 = uint16 credIdLen
    const credIdLen = view.getUint16(53, false);
    const credIdStart = 55;
    const credIdEnd = credIdStart + credIdLen;
    if (credIdEnd <= raw.byteLength) {
      credentialId = raw.slice(credIdStart, credIdEnd);
      cosePublicKeyBytes = raw.slice(credIdEnd);
    }
  }

  return {
    raw,
    rpIdHash,
    flags,
    userPresent,
    userVerified,
    attestedCredentialDataIncluded,
    signCount,
    credentialId,
    cosePublicKeyBytes,
  };
}

/**
 * Converts an ASN.1 DER-encoded ECDSA P-256 signature (from WebAuthn authenticators)
 * into a 64-byte raw IEEE P1363 (r || s) signature required by WebCrypto `crypto.subtle.verify`.
 */
export function derEcdsaToRaw(derBytes: Uint8Array): {
  raw: Uint8Array<ArrayBuffer>;
  format: "ASN.1 DER → raw P1363" | "raw P1363";
} {
  if (derBytes.length === 64 && derBytes[0] !== 0x30) {
    const buf = new ArrayBuffer(64);
    const raw = new Uint8Array(buf);
    raw.set(derBytes);
    return { raw, format: "raw P1363" };
  }

  if (derBytes.length < 8 || derBytes[0] !== 0x30) {
    throw new Error("Invalid ASN.1 DER ECDSA signature: missing SEQUENCE tag 0x30");
  }

  let offset = 1;
  // Sequence length (short or long form)
  let seqLen = derBytes[offset++];
  if ((seqLen & 0x80) !== 0) {
    const lenBytes = seqLen & 0x7f;
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | derBytes[offset++];
    }
  }

  const readInt32 = (): Uint8Array => {
    if (derBytes[offset++] !== 0x02) {
      throw new Error("Invalid ASN.1 DER ECDSA signature: missing INTEGER tag 0x02");
    }
    const intLen = derBytes[offset++];
    const slice = derBytes.slice(offset, offset + intLen);
    offset += intLen;

    // Strip leading 0x00 sign padding
    let start = 0;
    while (start < slice.length - 1 && slice[start] === 0x00) {
      start++;
    }
    const trimmed = slice.slice(start);
    if (trimmed.length > 32) {
      throw new Error(`ECDSA P-256 integer exceeds 32 bytes (${trimmed.length})`);
    }
    const out = new Uint8Array(32);
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };

  const r = readInt32();
  const s = readInt32();
  const buf = new ArrayBuffer(64);
  const raw = new Uint8Array(buf);
  raw.set(r, 0);
  raw.set(s, 32);
  return { raw, format: "ASN.1 DER → raw P1363" };
}

async function extractPublicKeyFromCose(coseBytes: Uint8Array): Promise<{
  spkiBase64Url: string;
  jwk: JsonWebKey;
}> {
  const decoded = decodeCborItem(coseBytes, 0).value;
  if (!(decoded instanceof Map)) {
    throw new Error("COSE public key is not a CBOR map");
  }
  const kty = decoded.get(1);
  const alg = decoded.get(3);
  const crv = decoded.get(-1);
  const xBytes = decoded.get(-2);
  const yBytes = decoded.get(-3);

  if (kty !== 2 || alg !== -7 || crv !== 1) {
    throw new Error(`Unsupported COSE key parameters (kty=${String(kty)}, alg=${String(alg)}, crv=${String(crv)}); expected EC2 ES256 P-256`);
  }
  if (!(xBytes instanceof Uint8Array) || !(yBytes instanceof Uint8Array) || xBytes.length !== 32 || yBytes.length !== 32) {
    throw new Error("Invalid COSE P-256 x/y coordinates");
  }

  const jwk: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    x: toBase64Url(xBytes),
    y: toBase64Url(yBytes),
    ext: true,
  };

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  const spki = await crypto.subtle.exportKey("spki", cryptoKey);
  return {
    spkiBase64Url: toBase64Url(spki),
    jwk,
  };
}

async function extractPublicKeyFromSpki(spkiBuffer: ArrayBuffer): Promise<{
  spkiBase64Url: string;
  jwk: JsonWebKey;
}> {
  const cryptoKey = await crypto.subtle.importKey(
    "spki",
    spkiBuffer,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  const jwk = await crypto.subtle.exportKey("jwk", cryptoKey);
  return {
    spkiBase64Url: toBase64Url(spkiBuffer),
    jwk,
  };
}

/* -------------------------------------------------------------------------- */
/* Real WebAuthn Registration & Assertion Verification Ceremonies             */
/* -------------------------------------------------------------------------- */

export async function registerDevicePasskey(
  userLabel = "owner@mandate.studio"
): Promise<StoredPasskeyCredential> {
  if (!isWebAuthnSupported()) {
    throw new Error(
      "WebAuthn Passkeys require HTTPS or localhost with a compatible browser authenticator."
    );
  }

  const rpId = window.location.hostname || "localhost";
  const expectedOrigin = window.location.origin;
  const challengeBytes = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(challengeBytes);
  const expectedChallengeB64Url = toBase64Url(challengeBytes);

  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: challengeBytes,
      rp: {
        name: "Mandate Studio",
        id: rpId,
      },
      user: {
        id: userId,
        name: userLabel,
        displayName: "Mandate Vault Owner",
      },
      pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 60000,
      attestation: "none",
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Passkey registration was cancelled.");
  }

  const response = credential.response as AuthenticatorAttestationResponse;

  // 1. Verify clientDataJSON
  const clientDataText = new TextDecoder("utf-8").decode(response.clientDataJSON);
  const clientData = JSON.parse(clientDataText) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };
  if (clientData.type !== "webauthn.create") {
    throw new Error(`Unexpected clientDataJSON.type "${String(clientData.type)}"`);
  }
  if (clientData.challenge !== expectedChallengeB64Url) {
    throw new Error("clientDataJSON.challenge mismatch during registration");
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`Origin mismatch: expected ${expectedOrigin}, got ${String(clientData.origin)}`);
  }

  // 2. Decode attestationObject (CBOR) to get authData
  const attestationMap = decodeCborItem(new Uint8Array(response.attestationObject), 0).value;
  if (!(attestationMap instanceof Map)) {
    throw new Error("Malformed attestationObject CBOR");
  }
  const authDataBytes = attestationMap.get("authData");
  if (!(authDataBytes instanceof Uint8Array)) {
    throw new Error("attestationObject missing authData");
  }
  const authData = parseAuthenticatorData(authDataBytes);

  // 3. Verify rpIdHash + UP + UV flags
  const expectedRpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(rpId)));
  const rpIdHashVerified = timingSafeEqual(authData.rpIdHash, expectedRpIdHash);
  if (!rpIdHashVerified) {
    throw new Error(`authenticatorData rpIdHash does not match rpId "${rpId}"`);
  }
  if (!authData.userPresent || !authData.userVerified) {
    throw new Error("Passkey did not assert User Presence (UP) and User Verification (UV).");
  }

  // 4. Extract public key: prefer getPublicKey() SPKI with CBOR COSE fallback
  let extracted: { spkiBase64Url: string; jwk: JsonWebKey };
  let publicKeySource: "getPublicKey() SPKI" | "CBOR COSE EC2 P-256";

  const spkiBuf =
    typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
  if (spkiBuf) {
    extracted = await extractPublicKeyFromSpki(spkiBuf);
    publicKeySource = "getPublicKey() SPKI";
  } else if (authData.cosePublicKeyBytes) {
    extracted = await extractPublicKeyFromCose(authData.cosePublicKeyBytes);
    publicKeySource = "CBOR COSE EC2 P-256";
  } else {
    throw new Error("Could not extract ECDSA P-256 public key from passkey attestation.");
  }

  const credentialId = toBase64Url(credential.rawId);
  const keyThumbprint = await computeJwkThumbprint(extracted.jwk);
  const nowIso = new Date().toISOString();

  const proof: VerifiedWebAuthnProof = {
    ceremony: "registration",
    credentialId,
    keyThumbprint,
    rpId,
    rpIdHashHex: bytesToHex(authData.rpIdHash),
    rpIdHashVerified,
    origin: clientData.origin,
    originVerified: true,
    clientDataType: clientData.type,
    challengeB64Url: expectedChallengeB64Url,
    challengeVerified: true,
    flagsByte: authData.flags,
    userPresent: authData.userPresent,
    userVerified: authData.userVerified,
    signCount: authData.signCount,
    previousSignCount: 0,
    signCountMonotonic: true,
    signatureFormat: "attestation",
    signatureVerified: true,
    publicKeySource,
    verifiedAt: nowIso,
  };

  const stored: StoredPasskeyCredential = {
    credentialId,
    publicKeySpkiBase64Url: extracted.spkiBase64Url,
    publicKeyJwk: extracted.jwk,
    keyThumbprint,
    rpId,
    userLabel,
    signCount: authData.signCount,
    registeredAt: nowIso,
    publicKeySource,
    lastProof: proof,
  };

  saveStoredPasskey(stored);
  return stored;
}

/**
 * Runs a real WebAuthn `navigator.credentials.get()` ceremony where the challenge is
 * SHA-256(canonicalize(challengePayload)), then cryptographically verifies:
 *  - clientDataJSON (type === "webauthn.get", challenge, origin)
 *  - authenticatorData (rpIdHash == SHA-256(rpId), UP + UV flags, monotonic signCount)
 *  - ECDSA P-256 signature (DER -> raw P1363) over authenticatorData || SHA-256(clientDataJSON)
 */
export async function approveWithDevicePasskey(
  stored: StoredPasskeyCredential,
  challengePayload: unknown
): Promise<{
  envelope: WebAuthnAssertionEnvelope;
  updatedCredential: StoredPasskeyCredential;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn Passkeys are not available in this browser context.");
  }

  const rpId = window.location.hostname || "localhost";
  const expectedOrigin = window.location.origin;

  // Challenge derived directly from SHA-256 of the exact canonical payload being approved
  const canonicalBytes = encoder.encode(canonicalize(challengePayload));
  const challengeDigest = await crypto.subtle.digest("SHA-256", canonicalBytes);
  const challengeBytes = new Uint8Array(challengeDigest);
  const expectedChallengeB64Url = toBase64Url(challengeBytes);

  const allowCredId = fromBase64Url(stored.credentialId);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes,
      rpId,
      allowCredentials: [{ id: allowCredId, type: "public-key" }],
      userVerification: "required",
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey approval was cancelled.");
  }

  const response = assertion.response as AuthenticatorAssertionResponse;

  // 1. Verify clientDataJSON
  const clientDataBytes = new Uint8Array(response.clientDataJSON);
  const clientDataText = new TextDecoder("utf-8").decode(clientDataBytes);
  const clientData = JSON.parse(clientDataText) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };

  if (clientData.type !== "webauthn.get") {
    throw new Error(`Expected clientDataJSON.type "webauthn.get", got "${String(clientData.type)}"`);
  }
  if (clientData.challenge !== expectedChallengeB64Url) {
    throw new Error("WebAuthn challenge mismatch: signed payload does not match request.");
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`WebAuthn origin mismatch: expected ${expectedOrigin}, got ${String(clientData.origin)}`);
  }

  // 2. Parse & verify authenticatorData
  const authData = parseAuthenticatorData(response.authenticatorData);
  const expectedRpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(rpId)));
  const rpIdHashVerified = timingSafeEqual(authData.rpIdHash, expectedRpIdHash);
  if (!rpIdHashVerified) {
    throw new Error(`authenticatorData rpIdHash mismatch for rpId "${rpId}"`);
  }
  if (!authData.userPresent || !authData.userVerified) {
    throw new Error("Passkey assertion missing required UP (User Presence) or UV (User Verification) flags.");
  }

  // Monotonic signCount check (0 -> 0 is valid per WebAuthn L2 for authenticators without counters)
  const previousSignCount = stored.signCount;
  const signCountMonotonic =
    (previousSignCount === 0 && authData.signCount === 0) ||
    authData.signCount > previousSignCount;
  if (!signCountMonotonic) {
    throw new Error(
      `Passkey signCount regression detected (got ${authData.signCount}, previous ${previousSignCount}) — possible cloned authenticator.`
    );
  }

  // 3. Verify ECDSA P-256 signature over authenticatorData || SHA-256(clientDataJSON)
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedBuf = new ArrayBuffer(authData.raw.byteLength + clientDataHash.byteLength);
  const signedData = new Uint8Array(signedBuf);
  signedData.set(authData.raw, 0);
  signedData.set(clientDataHash, authData.raw.byteLength);

  const { raw: rawSig, format: signatureFormat } = derEcdsaToRaw(new Uint8Array(response.signature));
  const spkiBytes = fromBase64Url(stored.publicKeySpkiBase64Url);
  const publicKey = await crypto.subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );

  const signatureVerified = await crypto.subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    publicKey,
    rawSig,
    signedData
  );
  if (!signatureVerified) {
    throw new Error("WebAuthn ECDSA P-256 assertion signature failed WebCrypto verification.");
  }

  const nowIso = new Date().toISOString();
  const proof: VerifiedWebAuthnProof = {
    ceremony: "assertion",
    credentialId: toBase64Url(assertion.rawId),
    keyThumbprint: stored.keyThumbprint,
    rpId,
    rpIdHashHex: bytesToHex(authData.rpIdHash),
    rpIdHashVerified,
    origin: clientData.origin,
    originVerified: true,
    clientDataType: clientData.type,
    challengeB64Url: expectedChallengeB64Url,
    challengeVerified: true,
    flagsByte: authData.flags,
    userPresent: authData.userPresent,
    userVerified: authData.userVerified,
    signCount: authData.signCount,
    previousSignCount,
    signCountMonotonic,
    signatureFormat,
    signatureVerified: true,
    publicKeySource: stored.publicKeySource,
    verifiedAt: nowIso,
  };

  const updatedCredential: StoredPasskeyCredential = {
    ...stored,
    signCount: authData.signCount,
    lastUsedAt: nowIso,
    lastProof: proof,
  };
  saveStoredPasskey(updatedCredential);

  return {
    envelope: {
      credential_id: toBase64Url(assertion.rawId),
      authenticator_data: toBase64Url(authData.raw),
      client_data_json: toBase64Url(clientDataBytes),
      signature: toBase64Url(response.signature),
      proof,
    },
    updatedCredential,
  };
}
