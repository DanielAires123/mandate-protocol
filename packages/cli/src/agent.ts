/**
 * Mandate Protocol v0.7.0 — Real Agent Key & Request Signing (WebCrypto ECDSA P-256)
 *
 * Byte-for-byte interoperable with Mandate Wallet (apps/wallet) and Mandate Studio (apps/demo)
 * mp1. tokens, canonical JSON, JWK thumbprints, and SHA-256 intent hashes.
 */
import { existsSync, readFileSync } from "node:fs";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64Url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString("base64url");
}

export function fromBase64Url(b64u: string): Uint8Array<ArrayBuffer> {
  const buf = Buffer.from(b64u, "base64url");
  const ab = new ArrayBuffer(buf.length);
  const out = new Uint8Array(ab);
  out.set(buf);
  return out;
}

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

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", encoder.encode(input));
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

function randomId(prefix: string): string {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}_${toBase64Url(bytes)}`;
}

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export interface AgentKeyFile {
  kind: "mandate_agent_key";
  version: "0.7.0";
  alg: "ES256";
  thumbprint: string;
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
  createdAt: string;
}

export interface WalletMandatePayload {
  version: string;
  mandate_id: string;
  issuer_key_thumbprint: string;
  issuer_public_jwk: JsonWebKey;
  issuer_auth_method: string;
  agent_name: string;
  agent_key_thumbprint: string;
  agent_public_jwk: JsonWebKey;
  scopes: string[];
  max_spend_cents: number;
  step_up_threshold_cents: number;
  currency: string;
  allowed_stores: string[];
  issued_at: string;
  expires_at: string;
  [k: string]: unknown;
}

export interface WalletMandateSnapshot {
  version: string;
  kind: "mandate_snapshot";
  payload: WalletMandatePayload;
  human_signature: string;
  shared_at?: string;
}

export interface WalletAgentRequestPayload {
  version: "0.7.0";
  mandate_id: string;
  request_id: string;
  nonce: string;
  timestamp: string;
  action: string;
  amount_cents: number;
  currency: string;
  target: string;
  description: string;
  agent_key_thumbprint: string;
  intent_hash: string;
}

export interface SignedWalletAgentRequest {
  version: "0.7.0";
  kind: "mandate_agent_request";
  alg: "ES256";
  payload: WalletAgentRequestPayload;
  agent_public_jwk: JsonWebKey;
  agent_signature: string;
}

export async function generateWalletAgentKey(): Promise<AgentKeyFile> {
  const kp = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicJwk = await globalThis.crypto.subtle.exportKey("jwk", kp.publicKey);
  const privateJwk = await globalThis.crypto.subtle.exportKey("jwk", kp.privateKey);
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return {
    kind: "mandate_agent_key",
    version: "0.7.0",
    alg: "ES256",
    thumbprint,
    publicJwk,
    privateJwk,
    createdAt: new Date().toISOString(),
  };
}

export function decodeMp1OrJson<T = unknown>(inputOrPath: string): T {
  let raw = inputOrPath.trim();
  if (!raw.startsWith("mp1.") && !raw.startsWith("{") && existsSync(raw)) {
    raw = readFileSync(raw, "utf8").trim();
  }
  if (raw.startsWith("mp1.")) {
    const b64 = raw.slice(4).trim();
    const bytes = fromBase64Url(b64);
    return JSON.parse(decoder.decode(bytes)) as T;
  }
  return JSON.parse(raw) as T;
}

export function encodeMp1(obj: unknown): string {
  return `mp1.${toBase64Url(encoder.encode(canonicalize(obj)))}`;
}

export async function computeWalletIntentHash(fields: {
  mandate_id: string;
  action: string;
  amount_cents: number;
  currency: string;
  target: string;
  nonce: string;
  timestamp: string;
}): Promise<string> {
  const h = await sha256Base64Url(canonicalize(fields));
  return `sha256:${h}`;
}

export async function signWalletAgentRequest(params: {
  mandateId: string;
  action: string;
  amountCents: number;
  currency: string;
  target: string;
  description?: string;
  keyFile: AgentKeyFile;
}): Promise<SignedWalletAgentRequest> {
  const timestamp = new Date().toISOString();
  const nonce = randomNonce();
  const intent_hash = await computeWalletIntentHash({
    mandate_id: params.mandateId,
    action: params.action,
    amount_cents: params.amountCents,
    currency: params.currency.toUpperCase(),
    target: params.target,
    nonce,
    timestamp,
  });

  const thumbprint = params.keyFile.thumbprint || (await computeJwkThumbprint(params.keyFile.publicJwk));
  const payload: WalletAgentRequestPayload = {
    version: "0.7.0",
    mandate_id: params.mandateId,
    request_id: randomId("req"),
    nonce,
    timestamp,
    action: params.action,
    amount_cents: params.amountCents,
    currency: params.currency.toUpperCase(),
    target: params.target,
    description:
      params.description ??
      `${params.action} ${(params.amountCents / 100).toFixed(2)} ${params.currency.toUpperCase()} at ${params.target}`,
    agent_key_thumbprint: thumbprint,
    intent_hash,
  };

  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    params.keyFile.privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    encoder.encode(canonicalize(payload))
  );

  return {
    version: "0.7.0",
    kind: "mandate_agent_request",
    alg: "ES256",
    payload,
    agent_public_jwk: params.keyFile.publicJwk,
    agent_signature: toBase64Url(sigBuf),
  };
}

export async function verifyCanonicalEcdsa(
  publicJwk: JsonWebKey,
  payload: unknown,
  signatureBase64Url: string
): Promise<boolean> {
  try {
    const publicKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      fromBase64Url(signatureBase64Url),
      encoder.encode(canonicalize(payload))
    );
  } catch {
    return false;
  }
}

export interface WalletRequestVerifyResult {
  decision: "ALLOW" | "STEP_UP_REQUIRED" | "DENY";
  reason_code: string;
  message: string;
  checks: {
    pass_signature_valid: boolean;
    agent_signature_valid: boolean;
    agent_key_bound: boolean;
    intent_hash_valid: boolean;
    not_expired: boolean;
    not_revoked: boolean;
    scope_allowed: boolean;
    store_allowed: boolean;
    within_budget: boolean;
  };
  remaining_after_cents: number;
}

export async function verifyWalletAgentRequest(params: {
  passSnapshot: WalletMandateSnapshot;
  request: SignedWalletAgentRequest;
  spentCents?: number;
  revoked?: boolean;
}): Promise<WalletRequestVerifyResult> {
  const { passSnapshot, request } = params;
  const spentCents = params.spentCents ?? 0;
  const revoked = params.revoked ?? false;
  const p = passSnapshot.payload;
  const r = request.payload;

  const passSigValid = await verifyCanonicalEcdsa(
    p.issuer_public_jwk,
    p,
    passSnapshot.human_signature
  );
  const agentSigValid = await verifyCanonicalEcdsa(
    request.agent_public_jwk,
    r,
    request.agent_signature
  );
  const reqThumb = await computeJwkThumbprint(request.agent_public_jwk);
  const agentKeyBound =
    reqThumb === p.agent_key_thumbprint && r.agent_key_thumbprint === p.agent_key_thumbprint;

  const expectedIntent = await computeWalletIntentHash({
    mandate_id: r.mandate_id,
    action: r.action,
    amount_cents: r.amount_cents,
    currency: r.currency,
    target: r.target,
    nonce: r.nonce,
    timestamp: r.timestamp,
  });
  const intentValid = r.intent_hash === expectedIntent;
  const notExpired = new Date(p.expires_at).getTime() > Date.now();
  const notRevoked = !revoked;
  const scopeAllowed = p.scopes.includes(r.action);
  const storeAllowed =
    !p.allowed_stores ||
    p.allowed_stores.length === 0 ||
    p.allowed_stores.some(
      (s) =>
        s.toLowerCase() === r.target.toLowerCase() ||
        r.target.toLowerCase().endsWith("." + s.toLowerCase()) ||
        r.target.toLowerCase().includes(s.toLowerCase())
    );
  const remainingBefore = Math.max(0, p.max_spend_cents - spentCents);
  const withinBudget =
    r.currency.toUpperCase() === p.currency.toUpperCase() &&
    r.amount_cents >= 0 &&
    r.amount_cents <= remainingBefore;

  const checks = {
    pass_signature_valid: passSigValid,
    agent_signature_valid: agentSigValid,
    agent_key_bound: agentKeyBound,
    intent_hash_valid: intentValid,
    not_expired: notExpired,
    not_revoked: notRevoked,
    scope_allowed: scopeAllowed,
    store_allowed: storeAllowed,
    within_budget: withinBudget,
  };

  if (!passSigValid) {
    return { decision: "DENY", reason_code: "INVALID_PASS_SIGNATURE", message: "Human pass signature verification failed.", checks, remaining_after_cents: remainingBefore };
  }
  if (r.mandate_id !== p.mandate_id) {
    return { decision: "DENY", reason_code: "MANDATE_ID_MISMATCH", message: "Request mandate_id does not match this pass.", checks, remaining_after_cents: remainingBefore };
  }
  if (!agentSigValid) {
    return { decision: "DENY", reason_code: "INVALID_AGENT_SIGNATURE", message: "Agent ECDSA P-256 signature is invalid or request was tampered with.", checks, remaining_after_cents: remainingBefore };
  }
  if (!intentValid) {
    return { decision: "DENY", reason_code: "INTENT_HASH_MISMATCH", message: "Request intent_hash does not match payload fields.", checks, remaining_after_cents: remainingBefore };
  }
  if (!agentKeyBound) {
    return { decision: "DENY", reason_code: "AGENT_KEY_MISMATCH", message: "Signing agent key does not match the public key bound to this pass.", checks, remaining_after_cents: remainingBefore };
  }
  if (!notRevoked) {
    return { decision: "DENY", reason_code: "MANDATE_REVOKED", message: "This pass has been frozen or revoked.", checks, remaining_after_cents: remainingBefore };
  }
  if (!notExpired) {
    return { decision: "DENY", reason_code: "MANDATE_EXPIRED", message: "This pass has expired.", checks, remaining_after_cents: remainingBefore };
  }
  if (!scopeAllowed) {
    return { decision: "DENY", reason_code: "SCOPE_NOT_ALLOWED", message: `Action "${r.action}" is not permitted by this pass.`, checks, remaining_after_cents: remainingBefore };
  }
  if (!storeAllowed) {
    return { decision: "DENY", reason_code: "STORE_NOT_ALLOWED", message: `Store "${r.target}" is not in the allowed stores list.`, checks, remaining_after_cents: remainingBefore };
  }
  if (!withinBudget) {
    return { decision: "DENY", reason_code: "BUDGET_EXCEEDED", message: `Requested amount exceeds remaining budget (${(remainingBefore / 100).toFixed(2)} ${p.currency}).`, checks, remaining_after_cents: remainingBefore };
  }
  if (p.step_up_threshold_cents > 0 && r.amount_cents > p.step_up_threshold_cents) {
    return {
      decision: "STEP_UP_REQUIRED",
      reason_code: "STEP_UP_REQUIRED",
      message: "Amount exceeds step-up threshold; human passkey confirmation required.",
      checks,
      remaining_after_cents: remainingBefore - r.amount_cents,
    };
  }
  return {
    decision: "ALLOW",
    reason_code: "OK",
    message: "Verified live: pass signature, agent key binding, intent hash, store, scope, and budget all passed.",
    checks,
    remaining_after_cents: remainingBefore - r.amount_cents,
  };
}
