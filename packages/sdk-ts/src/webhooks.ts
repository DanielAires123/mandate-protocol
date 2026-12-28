import { canonicalize, utf8ToBytes } from "./canonical.js";
import { signEd25519, verifyEd25519 } from "./crypto.js";

export const WEBHOOK_HEADERS = {
  TIMESTAMP: "x-mandate-webhook-timestamp",
  SIGNATURE: "x-mandate-webhook-signature",
} as const;

export interface RevocationWebhookEventInput {
  jti: string;
  reason?: string;
  revokedBy?: string;
  revokedAt?: number;
  eventId?: string;
}

export interface RevocationWebhookEvent {
  eventId: string;
  event: "mandate.revoked";
  version: "0.4";
  jti: string;
  revokedAt: number;
  reason?: string;
  revokedBy?: string;
}

export interface SignedMandateWebhook {
  rawBody: string;
  timestamp: number;
  signature: string;
  headers: {
    "Content-Type": "application/json";
    "X-Mandate-Webhook-Timestamp": string;
    "X-Mandate-Webhook-Signature": string;
  };
}

export type WebhookHeaderBag = Headers | Record<string, string | string[] | undefined>;

export interface VerifyMandateWebhookInput {
  rawBody: string;
  headers: WebhookHeaderBag;
  /** Shared HMAC secret (string) for v1=<hex> or Ed25519 public key (CryptoKey or base64url SPKI) for ed25519=<b64u> */
  secretOrPublicKey: string | CryptoKey;
  /** Maximum allowed timestamp skew in seconds (default: 300) */
  maxSkewSeconds?: number;
  /** Override current Unix time in seconds for deterministic testing */
  now?: number;
}

export type VerifyMandateWebhookResult =
  | { valid: true; timestamp: number; algorithm: "hmac-sha256" | "ed25519" }
  | { valid: false; reason: string };

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function timingSafeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function readHeaderCaseInsensitive(headers: WebhookHeaderBag, name: string): string | undefined {
  const lower = name.toLowerCase();
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(lower) ?? undefined;
  }
  const rec = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(rec)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0];
      return v;
    }
  }
  return undefined;
}

async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    utf8ToBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, utf8ToBytes(message));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Builds a canonical `mandate.revoked` kill-switch webhook event payload.
 */
export function buildRevocationWebhookEvent(input: RevocationWebhookEventInput): RevocationWebhookEvent {
  if (!input.jti || typeof input.jti !== "string") {
    throw new Error("buildRevocationWebhookEvent requires a non-empty jti");
  }
  return {
    eventId: input.eventId ?? globalThis.crypto.randomUUID(),
    event: "mandate.revoked",
    version: "0.4",
    jti: input.jti,
    revokedAt: input.revokedAt ?? Math.floor(Date.now() / 1000),
    ...(input.reason !== undefined ? { reason: input.reason } : {}),
    ...(input.revokedBy !== undefined ? { revokedBy: input.revokedBy } : {}),
  };
}

/**
 * Signs a webhook event with either:
 * - a shared HMAC-SHA256 secret string -> `X-Mandate-Webhook-Signature: v1=<hex-hmac-sha256>`
 * - an Ed25519 private CryptoKey -> `X-Mandate-Webhook-Signature: ed25519=<base64url>`
 */
export async function signMandateWebhook(
  event: RevocationWebhookEvent | Record<string, unknown>,
  secretOrEd25519PrivateKey: string | CryptoKey,
  timestamp?: number,
): Promise<SignedMandateWebhook> {
  const rawBody = canonicalize(event);
  const ts = timestamp ?? Math.floor(Date.now() / 1000);
  const signingInput = `${ts}.${rawBody}`;

  let signature: string;
  if (typeof secretOrEd25519PrivateKey === "string") {
    if (secretOrEd25519PrivateKey.length === 0) {
      throw new Error("signMandateWebhook: HMAC secret must be non-empty");
    }
    const hex = await computeHmacSha256Hex(secretOrEd25519PrivateKey, signingInput);
    signature = `v1=${hex}`;
  } else {
    const b64u = await signEd25519(signingInput, secretOrEd25519PrivateKey);
    signature = `ed25519=${b64u}`;
  }

  return {
    rawBody,
    timestamp: ts,
    signature,
    headers: {
      "Content-Type": "application/json",
      "X-Mandate-Webhook-Timestamp": String(ts),
      "X-Mandate-Webhook-Signature": signature,
    },
  };
}

/**
 * Verifies an incoming signed Mandate kill-switch webhook with constant-time HMAC
 * or Ed25519 verification and timestamp replay protection.
 */
export async function verifyMandateWebhook(
  input: VerifyMandateWebhookInput,
): Promise<VerifyMandateWebhookResult> {
  const { rawBody, headers, secretOrPublicKey } = input;
  const maxSkewSeconds = input.maxSkewSeconds ?? 300;
  const now = input.now ?? Math.floor(Date.now() / 1000);

  const tsRaw = readHeaderCaseInsensitive(headers, WEBHOOK_HEADERS.TIMESTAMP);
  const sigHeader = readHeaderCaseInsensitive(headers, WEBHOOK_HEADERS.SIGNATURE);

  if (!tsRaw || !sigHeader) {
    return { valid: false, reason: "Missing X-Mandate-Webhook-Timestamp or X-Mandate-Webhook-Signature header" };
  }

  if (!/^\d+$/.test(tsRaw.trim())) {
    return { valid: false, reason: "Malformed X-Mandate-Webhook-Timestamp header" };
  }
  const timestamp = Number.parseInt(tsRaw.trim(), 10);
  if (!Number.isSafeInteger(timestamp)) {
    return { valid: false, reason: "Invalid X-Mandate-Webhook-Timestamp value" };
  }

  if (Math.abs(now - timestamp) > maxSkewSeconds) {
    return {
      valid: false,
      reason: `Webhook timestamp skew exceeds ${maxSkewSeconds}s replay window`,
    };
  }

  const signingInput = `${timestamp}.${rawBody}`;
  const trimmedSig = sigHeader.trim();

  if (trimmedSig.startsWith("v1=")) {
    if (typeof secretOrPublicKey !== "string" || secretOrPublicKey.length === 0) {
      return { valid: false, reason: "HMAC v1 signature requires a non-empty string secret" };
    }
    const providedHex = trimmedSig.slice(3).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(providedHex)) {
      return { valid: false, reason: "Malformed v1 HMAC signature" };
    }
    const expectedHex = await computeHmacSha256Hex(secretOrPublicKey, signingInput);
    if (!timingSafeEqualString(providedHex, expectedHex)) {
      return { valid: false, reason: "Webhook HMAC-SHA256 signature mismatch" };
    }
    return { valid: true, timestamp, algorithm: "hmac-sha256" };
  }

  if (trimmedSig.startsWith("ed25519=")) {
    const providedSig = trimmedSig.slice("ed25519=".length);
    if (!providedSig) {
      return { valid: false, reason: "Empty ed25519 webhook signature" };
    }
    const ok = await verifyEd25519(signingInput, providedSig, secretOrPublicKey);
    if (!ok) {
      return { valid: false, reason: "Webhook Ed25519 signature verification failed" };
    }
    return { valid: true, timestamp, algorithm: "ed25519" };
  }

  return { valid: false, reason: "Unsupported webhook signature scheme (expected v1= or ed25519=)" };
}
