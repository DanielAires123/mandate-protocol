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
    version: "0.7.0",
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


export async function generateExtractableAgentKey(): Promise<import("./types").ExportedAgentKey> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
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

export async function parseAgentPublicKeyInput(raw: string): Promise<{
  publicJwk: JsonWebKey;
  thumbprint: string;
}> {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("Paste a public JWK or agent.key.json output.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error("Could not parse JSON. Paste the publicJwk JSON from 'mandate agent keygen'.");
  }
  const obj = parsed as Record<string, unknown>;
  const candidate = (obj.publicJwk ?? obj.agent_public_jwk ?? obj) as JsonWebKey;
  if (!candidate || candidate.kty !== "EC" || candidate.crv !== "P-256" || !candidate.x || !candidate.y) {
    throw new Error("Key must be an ECDSA P-256 JWK with kty EC, crv P-256, x, and y.");
  }
  // Strip private 'd' if user pasted full key file
  const publicJwk: JsonWebKey = {
    kty: candidate.kty,
    crv: candidate.crv,
    x: candidate.x,
    y: candidate.y,
    ext: true,
    key_ops: ["verify"],
  };
  // Validate by importing into WebCrypto
  await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return { publicJwk, thumbprint };
}

export function decodeMp1OrJson<T = Record<string, unknown>>(input: string): T {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Paste an mp1. token or JSON payload first.");
  if (trimmed.startsWith("mp1.")) {
    const bytes = fromBase64Url(trimmed.slice(4).trim());
    const text = new TextDecoder().decode(bytes);
    return JSON.parse(text) as T;
  }
  return JSON.parse(trimmed) as T;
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

export interface LiveVerificationChecks {
  pass_signature_valid: boolean;
  agent_signature_valid: boolean;
  agent_key_bound: boolean;
  intent_hash_valid: boolean;
  not_expired: boolean;
  not_revoked: boolean;
  scope_allowed: boolean;
  store_allowed: boolean;
  within_budget: boolean;
}

export interface LiveRequestVerificationOutcome {
  kind: "agent_request";
  decision: "ALLOW" | "STEP_UP_REQUIRED" | "DENY";
  reason_code: import("./types").ReasonCode;
  plain_summary: string;
  detail: string;
  matched_pass: WalletPass | null;
  request: import("./types").SignedWalletAgentRequest;
  checks: LiveVerificationChecks;
  verified_ms: number;
  remaining_after_cents: number;
}

export interface LiveReceiptVerificationOutcome {
  kind: "receipt";
  valid: boolean;
  receipt_id: string;
  recomputed_hash: string;
  stored_hash: string;
  verified_ms: number;
  plain_summary: string;
  detail: string;
}

export type LiveVerificationOutcome =
  | LiveRequestVerificationOutcome
  | LiveReceiptVerificationOutcome;

export async function verifyExternalInputAgainstPasses(
  rawInput: string,
  passes: WalletPass[],
  usedNonces?: Set<string>
): Promise<LiveVerificationOutcome> {
  const t0 = performance.now();
  const doc = decodeMp1OrJson<Record<string, unknown>>(rawInput);

  // Case 1: Receipt verification
  if (typeof doc.receipt_id === "string" && typeof doc.entry_hash === "string") {
    const entry = doc as unknown as ReceiptEntry;
    const { entry_hash: storedHash, ...rest } = entry;
    const recomputed = await computeReceiptEntryHash(rest);
    const valid = recomputed === storedHash;
    const verified_ms = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
    return {
      kind: "receipt",
      valid,
      receipt_id: entry.receipt_id,
      recomputed_hash: recomputed,
      stored_hash: storedHash,
      verified_ms,
      plain_summary: valid
        ? `Receipt ${entry.receipt_id} is genuine and untampered.`
        : `Tampering detected: receipt ${entry.receipt_id} hash does not match its contents.`,
      detail: valid
        ? `SHA-256 hash matches (${recomputed.slice(0, 26)}…).`
        : `Expected ${storedHash.slice(0, 26)}…, recomputed ${recomputed.slice(0, 26)}…`,
    };
  }

  // Case 2: Extract SignedWalletAgentRequest from direct token/JSON or MCP _meta envelope
  let req: import("./types").SignedWalletAgentRequest | null = null;
  if (doc.kind === "mandate_agent_request" && doc.payload && doc.agent_signature) {
    req = doc as unknown as import("./types").SignedWalletAgentRequest;
  } else if (doc.params && typeof doc.params === "object") {
    const meta = (doc.params as Record<string, unknown>)._meta as Record<string, unknown> | undefined;
    if (meta?.["mandate-protocol/request"]) {
      req = meta["mandate-protocol/request"] as import("./types").SignedWalletAgentRequest;
    } else if (typeof meta?.["mandate-protocol/token"] === "string") {
      req = decodeMp1OrJson<import("./types").SignedWalletAgentRequest>(meta["mandate-protocol/token"]);
    }
  } else if (doc._meta && typeof doc._meta === "object") {
    const meta = doc._meta as Record<string, unknown>;
    if (meta["mandate-protocol/request"]) {
      req = meta["mandate-protocol/request"] as import("./types").SignedWalletAgentRequest;
    } else if (typeof meta["mandate-protocol/token"] === "string") {
      req = decodeMp1OrJson<import("./types").SignedWalletAgentRequest>(meta["mandate-protocol/token"]);
    }
  }

  if (!req || !req.payload || !req.agent_public_jwk || !req.agent_signature) {
    throw new Error(
      "Unrecognized payload. Paste an mp1. signed agent request , from 'mandate agent request', an MCP _meta JSON payload, or a receipt JSON."
    );
  }

  const r = req.payload;
  const pass = passes.find((p) => p.id === r.mandate_id || p.payload.mandate_id === r.mandate_id) ?? null;

  const agentSigValid = await verifyCanonicalSignature(
    req.agent_public_jwk,
    r,
    req.agent_signature
  );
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

  if (!pass) {
    const verified_ms = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
    return {
      kind: "agent_request",
      decision: "DENY",
      reason_code: "MANDATE_ID_MISMATCH",
      plain_summary: `No real pass in your wallet matches mandate ID "${r.mandate_id}".`,
      detail: "Create a real pass first, export it, and sign a request against that pass.",
      matched_pass: null,
      request: req,
      checks: {
        pass_signature_valid: false,
        agent_signature_valid: agentSigValid,
        agent_key_bound: false,
        intent_hash_valid: intentValid,
        not_expired: false,
        not_revoked: false,
        scope_allowed: false,
        store_allowed: false,
        within_budget: false,
      },
      verified_ms,
      remaining_after_cents: 0,
    };
  }

  const p = pass.payload;
  const passSigValid = await verifyCanonicalSignature(p.issuer_public_jwk, p, pass.human_signature);
  const reqThumb = await computeJwkThumbprint(req.agent_public_jwk);
  const agentKeyBound =
    reqThumb === p.agent_key_thumbprint && r.agent_key_thumbprint === p.agent_key_thumbprint;
  const notExpired = new Date(p.expires_at).getTime() > Date.now();
  const notRevoked = !pass.frozen;
  const scopeAllowed = p.scopes.includes(r.action as import("./types").PassScope);
  const storeAllowed =
    !p.allowed_stores ||
    p.allowed_stores.length === 0 ||
    p.allowed_stores.some(
      (s) =>
        s.toLowerCase() === r.target.toLowerCase() ||
        r.target.toLowerCase().endsWith("." + s.toLowerCase()) ||
        r.target.toLowerCase().includes(s.toLowerCase())
    );
  const remainingBefore = Math.max(0, p.max_spend_cents - pass.spent_cents);
  const currencyMatch = r.currency.toUpperCase() === p.currency.toUpperCase();
  const withinBudget = currencyMatch && r.amount_cents >= 0 && r.amount_cents <= remainingBefore;
  const isReplay = Boolean(usedNonces && usedNonces.has(r.nonce));

  const checks: LiveVerificationChecks = {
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

  const verified_ms = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
  const fmtAmt = `${(r.amount_cents / 100).toFixed(2)} ${r.currency.toUpperCase()}`;

  const deny = (
    reason_code: import("./types").ReasonCode,
    plain_summary: string,
    detail: string
  ): LiveRequestVerificationOutcome => ({
    kind: "agent_request",
    decision: "DENY",
    reason_code,
    plain_summary,
    detail,
    matched_pass: pass,
    request: req!,
    checks,
    verified_ms,
    remaining_after_cents: remainingBefore,
  });

  if (!passSigValid) {
    return deny("INVALID_PASS_SIGNATURE", "Blocked: your pass signature failed verification.", "Human ECDSA P-256 signature on this pass is invalid.");
  }
  if (!agentSigValid) {
    return deny("INVALID_SIGNATURE", `Blocked: ${fmtAmt} at ${r.target} was tampered with or has an invalid agent signature.`, "ECDSA P-256 signature verification over the canonical request payload failed.");
  }
  if (!intentValid) {
    return deny("INTENT_HASH_MISMATCH", "Blocked: request contents do not match its signed intent hash.", `Expected ${expectedIntent.slice(0, 24)}…, got ${r.intent_hash.slice(0, 24)}…`);
  }
  if (!agentKeyBound) {
    return deny("AGENT_KEY_MISMATCH", "Blocked: this request was signed by a different AI agent key than the one on your pass.", `Pass bound to ${p.agent_key_thumbprint}, request signed by ${reqThumb}.`);
  }
  if (isReplay) {
    return deny("NONCE_REPLAY", "Blocked: this request nonce was already used (replay protection).", `Nonce ${r.nonce} was already verified.`);
  }
  if (!notRevoked) {
    return deny("PASS_FROZEN", `Blocked: "${p.agent_name}" pass is frozen.`, "Unfreeze the pass before accepting new requests.");
  }
  if (!notExpired) {
    return deny("PASS_EXPIRED", `Blocked: "${p.agent_name}" pass has expired.`, `Expired at ${p.expires_at}.`);
  }
  if (!scopeAllowed) {
    return deny("SCOPE_DENIED", `Blocked: "${r.action}" is not allowed on this pass.`, `Allowed actions: ${p.scopes.join(", ")}.`);
  }
  if (!storeAllowed) {
    return deny("STORE_NOT_ALLOWED", `Blocked: "${r.target}" is not in your allowed stores list.`, `Allowed stores: ${p.allowed_stores.join(", ")}.`);
  }
  if (!currencyMatch) {
    return deny("CURRENCY_MISMATCH", `Blocked: request currency ${r.currency} does not match pass currency ${p.currency}.`, "Currency mismatch.");
  }
  if (!withinBudget) {
    return deny("BUDGET_EXCEEDED", `Blocked: ${fmtAmt} exceeds the ${(remainingBefore / 100).toFixed(2)} ${p.currency} remaining on "${p.agent_name}".`, `Requested ${r.amount_cents} cents with ${remainingBefore} cents remaining.`);
  }
  if (p.step_up_threshold_cents && r.amount_cents > p.step_up_threshold_cents) {
    return {
      kind: "agent_request",
      decision: "STEP_UP_REQUIRED",
      reason_code: "STEP_UP_REQUIRED",
      plain_summary: `Verified signature for ${fmtAmt} at ${r.target}, needs your extra confirmation because it is above your ${(p.step_up_threshold_cents / 100).toFixed(2)} ${p.currency} check limit.`,
      detail: "All cryptographic and policy checks passed; awaiting human step-up approval.",
      matched_pass: pass,
      request: req,
      checks,
      verified_ms,
      remaining_after_cents: remainingBefore - r.amount_cents,
    };
  }

  return {
    kind: "agent_request",
    decision: "ALLOW",
    reason_code: "OK",
    plain_summary: `Allowed ${fmtAmt} at ${r.target} for "${p.agent_name}", verified live.`,
    detail: `Pass signature, agent key binding (${reqThumb}), intent hash, store, scope, and budget all verified in ${verified_ms} ms.`,
    matched_pass: pass,
    request: req,
    checks,
    verified_ms,
    remaining_after_cents: remainingBefore - r.amount_cents,
  };
}
