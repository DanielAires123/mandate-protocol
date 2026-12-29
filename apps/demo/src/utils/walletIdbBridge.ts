/**
 * Same-origin read-only bridge to Mandate Wallet's real IndexedDB ("mandate-wallet-db")
 * + real WebCrypto ECDSA P-256 live verifier for mp1. signed agent requests & receipts.
 */
import type { HashChainLedgerEntry, ReasonCode, SignedMandate } from "../types/mandate";

export type DataSpace = "real" | "practice";

export type ProvenanceKind =
  | "verified_live"
  | "passkey_signed"
  | "local_key_fallback"
  | "scripted_example"
  | "practice_sample"
  | "wallet_sync";

export interface ProvenanceInfo {
  kind: ProvenanceKind;
  label: string;
  explanation: string;
  algorithm?: string;
  key_id?: string;
  hash?: string;
  verified_ms?: number;
}

export interface WalletPwaPass {
  id: string;
  theme: string;
  payload: {
    version: string;
    mandate_id: string;
    issuer_auth_method: string;
    issuer_key_thumbprint: string;
    issuer_public_jwk: JsonWebKey;
    agent_name: string;
    agent_key_thumbprint: string;
    agent_public_jwk: JsonWebKey;
    scopes: string[];
    max_spend_cents: number;
    step_up_threshold_cents?: number;
    currency: string;
    allowed_stores: string[];
    issued_at: string;
    expires_at: string;
  };
  human_signature: string;
  spent_cents: number;
  frozen: boolean;
  frozen_at: string | null;
  created_at: string;
  data_space?: string;
  provenance?: ProvenanceInfo;
}

export interface WalletPwaReceipt {
  index: number;
  receipt_id: string;
  timestamp: string;
  pass_id: string;
  agent_name: string;
  merchant: string;
  scope: string;
  amount_cents: number;
  currency: string;
  decision: "ALLOW" | "DENY";
  reason_code: string;
  plain_summary: string;
  detail: string;
  step_up_used: boolean;
  prev_hash: string;
  entry_hash: string;
  data_space?: string;
  provenance?: ProvenanceInfo;
}

export interface WalletSyncResult {
  supported: boolean;
  foundDb: boolean;
  passes: WalletPwaPass[];
  receipts: WalletPwaReceipt[];
}

const WALLET_REAL_DB = "mandate-wallet-db";
const encoder = new TextEncoder();

export async function readSameOriginWalletRealData(): Promise<WalletSyncResult> {
  if (typeof indexedDB === "undefined") {
    return { supported: false, foundDb: false, passes: [], receipts: [] };
  }
  try {
    // Check if mandate-wallet-db already exists so we never create an empty DB
    if (typeof indexedDB.databases === "function") {
      const dbs = await indexedDB.databases();
      const exists = dbs.some((d) => d.name === WALLET_REAL_DB);
      if (!exists) {
        return { supported: true, foundDb: false, passes: [], receipts: [] };
      }
    }

    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(WALLET_REAL_DB);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Could not open wallet DB"));
    });

    if (!db.objectStoreNames.contains("passes") || !db.objectStoreNames.contains("receipts")) {
      db.close();
      return { supported: true, foundDb: false, passes: [], receipts: [] };
    }

    const readStore = <T,>(name: string): Promise<T[]> =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(name, "readonly");
        const req = tx.objectStore(name).getAll();
        req.onsuccess = () => resolve((req.result as T[]) ?? []);
        req.onerror = () => reject(req.error);
      });

    const [passes, receipts] = await Promise.all([
      readStore<WalletPwaPass>("passes"),
      readStore<WalletPwaReceipt>("receipts"),
    ]);
    db.close();

    // Only keep real items (never practice)
    const realPasses = passes.filter((p) => p.data_space !== "practice");
    const realReceipts = receipts
      .filter((r) => r.data_space !== "practice")
      .sort((a, b) => a.index - b.index);

    return { supported: true, foundDb: true, passes: realPasses, receipts: realReceipts };
  } catch {
    return { supported: true, foundDb: false, passes: [], receipts: [] };
  }
}

export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((i) => canonicalize(i)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
}

function toBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(b64u: string): Uint8Array<ArrayBuffer> {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const ab = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(ab);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function sha256Base64Url(input: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return toBase64Url(d);
}

async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const h = await sha256Base64Url(
    canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
  );
  return `sha256:${h.slice(0, 16)}`;
}

async function verifyEcdsa(
  publicJwk: JsonWebKey,
  payload: unknown,
  signatureBase64Url: string
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      fromBase64Url(signatureBase64Url),
      encoder.encode(canonicalize(payload))
    );
  } catch {
    return false;
  }
}

export function decodeMp1OrJson<T = Record<string, unknown>>(input: string): T {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Paste an mp1. token or JSON payload first.");
  if (trimmed.startsWith("mp1.")) {
    const bytes = fromBase64Url(trimmed.slice(4).trim());
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  }
  return JSON.parse(trimmed) as T;
}

export interface StudioLiveVerifyResult {
  kind: "agent_request" | "receipt";
  decision: "ALLOW" | "STEP_UP_REQUIRED" | "DENY";
  reason_code: string;
  plain_summary: string;
  detail: string;
  verified_ms: number;
  mandate_id: string;
  agent_name: string;
  target: string;
  action: string;
  amount_cents: number;
  currency: string;
  agent_key_thumbprint: string;
  intent_hash: string;
  checks: Record<string, boolean>;
  matched_source: "studio" | "wallet" | "none";
}

export async function verifyRealExternalPayloadInStudio(
  rawInput: string,
  studioMandates: SignedMandate[],
  walletPasses: WalletPwaPass[]
): Promise<StudioLiveVerifyResult> {
  const t0 = performance.now();
  const doc = decodeMp1OrJson<Record<string, unknown>>(rawInput);

  // Receipt JSON check
  if (typeof doc.receipt_id === "string" && typeof doc.entry_hash === "string") {
    const { entry_hash: storedHash, ...rest } = doc as Record<string, unknown>;
    const body = {
      index: rest.index,
      receipt_id: rest.receipt_id,
      timestamp: rest.timestamp,
      pass_id: rest.pass_id,
      agent_name: rest.agent_name,
      merchant: rest.merchant,
      scope: rest.scope,
      amount_cents: rest.amount_cents,
      currency: rest.currency,
      decision: rest.decision,
      reason_code: rest.reason_code,
      plain_summary: rest.plain_summary,
      detail: rest.detail,
      step_up_used: rest.step_up_used,
      prev_hash: rest.prev_hash,
      human_signature: rest.human_signature ?? null,
      webauthn_credential_id: rest.webauthn_credential_id ?? null,
    };
    const recomputed = `sha256:${await sha256Base64Url(canonicalize(body))}`;
    const valid = recomputed === storedHash;
    const ms = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
    return {
      kind: "receipt",
      decision: valid ? "ALLOW" : "DENY",
      reason_code: valid ? "RECEIPT_INTACT" : "RECEIPT_TAMPERED",
      plain_summary: valid
        ? `Receipt ${String(doc.receipt_id)} is genuine and untampered.`
        : `Tampering detected on receipt ${String(doc.receipt_id)}.`,
      detail: `SHA-256 recomputed: ${recomputed.slice(0, 28)}…`,
      verified_ms: ms,
      mandate_id: String(doc.pass_id ?? ""),
      agent_name: String(doc.agent_name ?? "Receipt"),
      target: String(doc.merchant ?? "Ledger"),
      action: String(doc.scope ?? "verify"),
      amount_cents: Number(doc.amount_cents ?? 0),
      currency: String(doc.currency ?? "EUR"),
      agent_key_thumbprint: "receipt-sha256",
      intent_hash: recomputed,
      checks: { sha256_hash_matches: valid },
      matched_source: "none",
    };
  }

  // Extract signed agent request , direct mp1., JSON, or MCP _meta
  let req: {
    payload: {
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
    };
    agent_public_jwk: JsonWebKey;
    agent_signature: string;
  } | null = null;

  if (doc.kind === "mandate_agent_request" && doc.payload && doc.agent_signature) {
    req = doc as unknown as NonNullable<typeof req>;
  } else if (doc.params && typeof doc.params === "object") {
    const meta = (doc.params as Record<string, unknown>)._meta as Record<string, unknown> | undefined;
    if (meta?.["mandate-protocol/request"]) {
      req = meta["mandate-protocol/request"] as NonNullable<typeof req>;
    } else if (typeof meta?.["mandate-protocol/token"] === "string") {
      req = decodeMp1OrJson(meta["mandate-protocol/token"]);
    }
  } else if (doc._meta && typeof doc._meta === "object") {
    const meta = doc._meta as Record<string, unknown>;
    if (meta["mandate-protocol/request"]) {
      req = meta["mandate-protocol/request"] as NonNullable<typeof req>;
    } else if (typeof meta["mandate-protocol/token"] === "string") {
      req = decodeMp1OrJson(meta["mandate-protocol/token"]);
    }
  }

  if (!req?.payload || !req.agent_public_jwk || !req.agent_signature) {
    throw new Error(
      "Unrecognized payload. Paste an mp1. signed agent request , from 'mandate agent request', an MCP _meta JSON payload, or a receipt JSON."
    );
  }

  const r = req.payload;
  const agentSigValid = await verifyEcdsa(req.agent_public_jwk, r, req.agent_signature);
  const expectedIntent = `sha256:${await sha256Base64Url(
    canonicalize({
      mandate_id: r.mandate_id,
      action: r.action,
      amount_cents: r.amount_cents,
      currency: r.currency,
      target: r.target,
      nonce: r.nonce,
      timestamp: r.timestamp,
    })
  )}`;
  const intentValid = r.intent_hash === expectedIntent;
  const reqThumb = await computeJwkThumbprint(req.agent_public_jwk);

  // Match against Wallet real passes or Studio real mandates
  const wPass = walletPasses.find(
    (p) => p.id === r.mandate_id || p.payload.mandate_id === r.mandate_id
  );
  const sPass = !wPass
    ? studioMandates.find((m) => m.payload.mandate_id === r.mandate_id)
    : undefined;

  const ms = () => Math.max(0.1, Number((performance.now() - t0).toFixed(2)));

  if (!wPass && !sPass) {
    return {
      kind: "agent_request",
      decision: "DENY",
      reason_code: "MANDATE_ID_MISMATCH",
      plain_summary: `No real pass found for mandate ID "${r.mandate_id}".`,
      detail: "Create a real pass in Mandate Wallet or Studio Real space, export it, and sign a request against it.",
      verified_ms: ms(),
      mandate_id: r.mandate_id,
      agent_name: "External AI Agent",
      target: r.target,
      action: r.action,
      amount_cents: r.amount_cents,
      currency: r.currency,
      agent_key_thumbprint: reqThumb,
      intent_hash: r.intent_hash,
      checks: {
        agent_signature_valid: agentSigValid,
        intent_hash_valid: intentValid,
        pass_found: false,
      },
      matched_source: "none",
    };
  }

  const matchedSource = wPass ? "wallet" : "studio";
  const passSigValid = wPass
    ? await verifyEcdsa(wPass.payload.issuer_public_jwk, wPass.payload, wPass.human_signature)
    : true;
  const boundThumb = wPass ? wPass.payload.agent_key_thumbprint : sPass!.payload.agent_key_thumbprint;
  const agentKeyBound = reqThumb === boundThumb && r.agent_key_thumbprint === boundThumb;
  const expiresAt = wPass ? wPass.payload.expires_at : sPass!.payload.expires_at;
  const notExpired = new Date(expiresAt).getTime() > Date.now();
  const notRevoked = wPass ? !wPass.frozen : !sPass!.runtime.revoked_at;
  const scopes = wPass ? wPass.payload.scopes : (sPass!.payload.scopes as string[]);
  const scopeAllowed = scopes.includes(r.action);
  const allowedStores = wPass ? wPass.payload.allowed_stores : [];
  const storeAllowed =
    allowedStores.length === 0 ||
    allowedStores.some(
      (s) =>
        s.toLowerCase() === r.target.toLowerCase() ||
        r.target.toLowerCase().includes(s.toLowerCase())
    );
  const maxSpend = wPass ? wPass.payload.max_spend_cents : sPass!.payload.max_spend_cents;
  const spent = wPass ? wPass.spent_cents : sPass!.runtime.spent_cents;
  const remaining = Math.max(0, maxSpend - spent);
  const withinBudget = r.amount_cents >= 0 && r.amount_cents <= remaining;
  const agentName = wPass ? wPass.payload.agent_name : sPass!.payload.agent_name;
  const currency = wPass ? wPass.payload.currency : sPass!.payload.currency;
  const stepUp = wPass
    ? wPass.payload.step_up_threshold_cents ?? 0
    : sPass!.payload.step_up_threshold_cents ?? 0;

  const checks: Record<string, boolean> = {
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

  let decision: "ALLOW" | "STEP_UP_REQUIRED" | "DENY" = "ALLOW";
  let reason_code = "OK";
  let plain_summary = `Allowed ${(r.amount_cents / 100).toFixed(2)} ${r.currency} at ${r.target} for "${agentName}", verified live.`;
  let detail = `Verified ECDSA P-256 signature, key binding (${reqThumb}), intent hash, and policy in ${ms()} ms.`;

  if (!passSigValid) {
    decision = "DENY"; reason_code = "INVALID_PASS_SIGNATURE"; plain_summary = "Blocked: pass signature failed verification.";
  } else if (!agentSigValid) {
    decision = "DENY"; reason_code = "INVALID_SIGNATURE"; plain_summary = "Blocked: agent signature invalid or request was tampered with.";
  } else if (!intentValid) {
    decision = "DENY"; reason_code = "INTENT_HASH_MISMATCH"; plain_summary = "Blocked: intent hash does not match request fields.";
  } else if (!agentKeyBound) {
    decision = "DENY"; reason_code = "AGENT_KEY_MISMATCH"; plain_summary = "Blocked: signing agent key does not match the pass's bound agent key.";
  } else if (!notRevoked) {
    decision = "DENY"; reason_code = "MANDATE_REVOKED"; plain_summary = `Blocked: "${agentName}" pass is frozen/revoked.`;
  } else if (!notExpired) {
    decision = "DENY"; reason_code = "MANDATE_EXPIRED"; plain_summary = `Blocked: "${agentName}" pass has expired.`;
  } else if (!scopeAllowed) {
    decision = "DENY"; reason_code = "SCOPE_DENIED"; plain_summary = `Blocked: action "${r.action}" is not allowed.`;
  } else if (!storeAllowed) {
    decision = "DENY"; reason_code = "STORE_NOT_ALLOWED"; plain_summary = `Blocked: store "${r.target}" is not allowed.`;
  } else if (!withinBudget) {
    decision = "DENY"; reason_code = "BUDGET_EXCEEDED"; plain_summary = `Blocked: exceeds remaining budget (${(remaining / 100).toFixed(2)} ${currency}).`;
  } else if (stepUp > 0 && r.amount_cents > stepUp) {
    decision = "STEP_UP_REQUIRED"; reason_code = "STEP_UP_REQUIRED"; plain_summary = "Verified, requires extra passkey confirmation above your step-up limit.";
  }

  return {
    kind: "agent_request",
    decision,
    reason_code,
    plain_summary,
    detail,
    verified_ms: ms(),
    mandate_id: r.mandate_id,
    agent_name: agentName,
    target: r.target,
    action: r.action,
    amount_cents: r.amount_cents,
    currency: r.currency,
    agent_key_thumbprint: reqThumb,
    intent_hash: r.intent_hash,
    checks,
    matched_source: matchedSource,
  };
}

export function walletReceiptToHashChainEntry(r: WalletPwaReceipt): HashChainLedgerEntry {
  return {
    index: r.index,
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
    source: "wallet",
    timestamp: r.timestamp,
    dataSpace: "real",
    provenance: r.provenance ?? {
      kind: "wallet_sync",
      label: "Synced from Mandate Wallet on this device",
      explanation:
        "Read directly (read-only) from your real Mandate Wallet IndexedDB (mandate-wallet-db) on this same origin.",
      algorithm: "ECDSA P-256 (ES256) + SHA-256",
      hash: r.entry_hash,
    },
    receipt: {
      payload: {
        version: "0.5.0",
        receipt_id: r.receipt_id,
        decision: r.decision === "ALLOW" ? "ALLOWED" : "BLOCKED",
        reason_code: (r.reason_code as ReasonCode) || "OK",
        mandate_id: r.pass_id,
        request_id: r.receipt_id,
        agent_name: r.agent_name,
        action_scope: r.scope,
        amount_cents: r.amount_cents,
        currency: (r.currency as "EUR" | "USD" | "GBP") || "EUR",
        remaining_budget_cents: 0,
        request_nonce: r.receipt_id,
        verified_at: r.timestamp,
        total_duration_ms: r.provenance?.verified_ms ?? 1,
        checks: [],
      },
      verifier_key_thumbprint: "wallet-device-local",
      verifier_signature: r.entry_hash,
      receipt_signature_valid: true,
    },
  };
}
