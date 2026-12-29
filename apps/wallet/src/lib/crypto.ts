import type {
  MandatePayload,
  PublicMandateSnapshot,
  ReceiptEntry,
  WalletPass,
  WebAuthnAssertionData,
} from "./types";

const encoder = new TextEncoder();

export function toBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(base64url: string): Uint8Array<ArrayBuffer> {
  const padded =
    base64url.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((base64url.length + 3) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Deterministic RFC-8785-style canonical JSON serialization */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
}

export function randomId(prefix: string): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `${prefix}_${toBase64Url(bytes)}`;
}

export function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function sha256Bytes(input: string | Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Base64Url(input: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await sha256Bytes(input);
  return toBase64Url(digest);
}

export async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const canonicalJwk = canonicalize({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const hash = await sha256Base64Url(canonicalJwk);
  return `sha256:${hash.slice(0, 16)}`;
}

/**
 * Generates a non-extractable ECDSA P-256 signing keypair for the person.
 * Private key has extractable=false and is stored directly in IndexedDB.
 */
export async function generateNonExtractableIdentity(): Promise<{
  keyPair: CryptoKeyPair;
  publicJwk: JsonWebKey;
  thumbprint: string;
}> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // non-extractable private key
    ["sign", "verify"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return { keyPair, publicJwk, thumbprint };
}

/** Generates a public key identity for an AI assistant pass */
export async function generateAgentIdentity(): Promise<{
  publicJwk: JsonWebKey;
  thumbprint: string;
}> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return { publicJwk, thumbprint };
}

export async function signCanonicalPayload(
  privateKey: CryptoKey,
  payload: unknown
): Promise<string> {
  const canonical = canonicalize(payload);
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    encoder.encode(canonical)
  );
  return toBase64Url(sig);
}

export async function verifyCanonicalSignature(
  publicJwk: JsonWebKey,
  payload: unknown,
  signatureBase64Url: string
): Promise<boolean> {
  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const canonical = canonicalize(payload);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      fromBase64Url(signatureBase64Url),
      encoder.encode(canonical)
    );
  } catch {
    return false;
  }
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    typeof navigator.credentials !== "undefined" &&
    typeof navigator.credentials.create === "function" &&
    typeof navigator.credentials.get === "function" &&
    window.isSecureContext
  );
}

export async function registerPasskey(displayName = "Mandate Owner"): Promise<{
  credentialId: string;
  rpId: string;
}> {
  if (!isWebAuthnAvailable()) {
    throw new Error("Passkeys require HTTPS or localhost with Face ID, Touch ID, or a security key.");
  }

  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  const rpId = window.location.hostname || "localhost";

  const credential = (await navigator.credentials.create({
    publicKey: {
      rp: {
        name: "Mandate Wallet",
        id: rpId,
      },
      user: {
        id: userId,
        name: "owner@mandate.wallet",
        displayName,
      },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 60000,
      attestation: "none",
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Passkey creation was cancelled.");
  }

  return {
    credentialId: toBase64Url(credential.rawId),
    rpId,
  };
}

/**
 * Triggers a real WebAuthn passkey prompt whose challenge is SHA-256(canonical(payload)).
 */
export async function authenticateWithPasskey(
  credentialId: string,
  payloadToApprove: unknown
): Promise<WebAuthnAssertionData> {
  if (!isWebAuthnAvailable()) {
    throw new Error("Passkey verification is unavailable in this browser context.");
  }

  const canonical = canonicalize(payloadToApprove);
  const challengeBytes = await sha256Bytes(canonical);
  const challengeBase64Url = toBase64Url(challengeBytes);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes,
      allowCredentials: [
        {
          id: fromBase64Url(credentialId),
          type: "public-key",
        },
      ],
      userVerification: "required",
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey approval was cancelled.");
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    credential_id: toBase64Url(assertion.rawId),
    authenticator_data: toBase64Url(response.authenticatorData),
    client_data_json: toBase64Url(response.clientDataJSON),
    signature: toBase64Url(response.signature),
    challenge_sha256: challengeBase64Url,
  };
}

export function buildPublicSnapshot(pass: WalletPass): PublicMandateSnapshot {
  return {
    version: "0.6.0",
    kind: "mandate_snapshot",
    payload: pass.payload,
    human_signature: pass.human_signature,
    ...(pass.webauthn_assertion ? { webauthn_assertion: pass.webauthn_assertion } : {}),
    shared_at: new Date().toISOString(),
  };
}

export function encodeMandateToken(pass: WalletPass): string {
  const snapshot = buildPublicSnapshot(pass);
  const canonical = canonicalize(snapshot);
  return `mp1.${toBase64Url(encoder.encode(canonical))}`;
}

/**
 * Compact QR-friendly token containing the core public mandate claims + signature thumbprint
 * so it scans fast and reliably on phone cameras while full mp1. token is one-tap copyable.
 */
export function encodeCompactQrToken(pass: WalletPass): string {
  const p: MandatePayload = pass.payload;
  const compact = {
    v: p.version,
    id: p.mandate_id,
    iss: p.issuer_key_thumbprint,
    ag: p.agent_name,
    agk: p.agent_key_thumbprint,
    sc: p.scopes,
    max: p.max_spend_cents,
    cur: p.currency,
    sch: p.budget_schedule,
    st: p.allowed_stores,
    exp: p.expires_at,
    sig: pass.human_signature.slice(0, 44),
  };
  return `mp1.${toBase64Url(encoder.encode(canonicalize(compact)))}`;
}

export const GENESIS_HASH = "sha256:0000000000000000000000000000000000000000000";

export function receiptHashableBody(entry: Omit<ReceiptEntry, "entry_hash">): unknown {
  return {
    index: entry.index,
    receipt_id: entry.receipt_id,
    timestamp: entry.timestamp,
    pass_id: entry.pass_id,
    agent_name: entry.agent_name,
    merchant: entry.merchant,
    scope: entry.scope,
    amount_cents: entry.amount_cents,
    currency: entry.currency,
    decision: entry.decision,
    reason_code: entry.reason_code,
    plain_summary: entry.plain_summary,
    detail: entry.detail,
    step_up_used: entry.step_up_used,
    prev_hash: entry.prev_hash,
    human_signature: entry.human_signature ?? null,
    webauthn_credential_id: entry.webauthn_credential_id ?? null,
  };
}

export async function computeReceiptEntryHash(
  entry: Omit<ReceiptEntry, "entry_hash">
): Promise<string> {
  const hash = await sha256Base64Url(canonicalize(receiptHashableBody(entry)));
  return `sha256:${hash}`;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenIndices: number[];
  message: string;
}

export async function verifyReceiptChain(
  receipts: ReceiptEntry[]
): Promise<ChainVerificationResult> {
  if (receipts.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      brokenIndices: [],
      message: "No receipts recorded yet. The chain will start with your first action.",
    };
  }

  const sorted = [...receipts].sort((a, b) => a.index - b.index);
  const brokenIndices: number[] = [];

  for (let i = 0; i < sorted.length; i++) {
    const entry = sorted[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : sorted[i - 1].entry_hash;
    if (entry.prev_hash !== expectedPrev) {
      brokenIndices.push(entry.index);
      continue;
    }
    const { entry_hash: storedHash, ...rest } = entry;
    const recomputed = await computeReceiptEntryHash(rest);
    if (recomputed !== storedHash) {
      brokenIndices.push(entry.index);
    }
  }

  if (brokenIndices.length === 0) {
    return {
      valid: true,
      checkedCount: sorted.length,
      brokenIndices: [],
      message: `All ${sorted.length} ${sorted.length === 1 ? "receipt" : "receipts"} verified. SHA-256 chain is intact with zero tampering.`,
    };
  }

  return {
    valid: false,
    checkedCount: sorted.length,
    brokenIndices,
    message: `Tampering detected at receipt #${brokenIndices.join(", #")}. Hash chain does not match.`,
  };
}
