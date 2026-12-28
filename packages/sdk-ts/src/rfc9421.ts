import { sha256Bytes, toBase64Url, utf8ToBytes } from "./canonical.js";
import { signES256, signEd25519, verifyES256, verifyEd25519 } from "./crypto.js";
import type { HeaderBag } from "./headers.js";

export type Rfc9421Algorithm = "ed25519" | "ecdsa-p256-sha256";

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function fromBase64(input: string): Uint8Array<ArrayBuffer> {
  const binary = atob(input.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function timingSafeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function getHeaderValue(
  headers: HeaderBag | Record<string, string | string[] | undefined> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined;
  const lower = name.toLowerCase();
  if (typeof (headers as Headers).get === "function") {
    const val = (headers as Headers).get(lower);
    return val === null ? undefined : val.trim();
  }
  const bag = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(bag)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v.map((s) => s.trim()).join(", ");
      return typeof v === "string" ? v.trim() : undefined;
    }
  }
  return undefined;
}

/**
 * Computes an RFC 9530 / RFC 9421 SHA-256 Content-Digest header value:
 *   sha-256=:<base64>:
 */
export async function computeContentDigest(body: string | Uint8Array): Promise<string> {
  const digest = await sha256Bytes(body);
  return `sha-256=:${toBase64(digest)}:`;
}

function resolveComponentValue(
  component: string,
  method: string,
  url: string,
  headers: Record<string, string>,
): string {
  const lower = component.toLowerCase();
  if (lower === "@method") {
    return method.toUpperCase();
  }
  if (lower === "@target-uri") {
    return url;
  }
  if (lower === "@authority" || lower === "@path" || lower === "@query" || lower === "@scheme") {
    const parsed = new URL(url);
    if (lower === "@authority") return parsed.host.toLowerCase();
    if (lower === "@path") return parsed.pathname;
    if (lower === "@query") return parsed.search || "?";
    return parsed.protocol.replace(/:$/, "").toLowerCase();
  }
  const val = headers[lower];
  if (val === undefined) {
    throw new Error(`RFC 9421: missing covered header component "${component}"`);
  }
  return val.trim();
}

function flattenHeaders(
  headers?: HeaderBag | Record<string, string | string[] | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (typeof (headers as Headers).forEach === "function") {
    (headers as Headers).forEach((value, key) => {
      out[key.toLowerCase()] = value.trim();
    });
    return out;
  }
  for (const [k, v] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.map((s) => s.trim()).join(", ") : v.trim();
  }
  return out;
}

function buildSignatureParamsValue(
  coveredComponents: string[],
  created: number,
  keyId: string,
  alg: Rfc9421Algorithm,
  expires?: number,
): string {
  const list = coveredComponents.map((c) => `"${c.toLowerCase()}"`).join(" ");
  let params = `(${list});created=${created}`;
  if (expires !== undefined) {
    params += `;expires=${expires}`;
  }
  params += `;keyid="${keyId}";alg="${alg}"`;
  return params;
}

function buildSignatureBase(
  coveredComponents: string[],
  method: string,
  url: string,
  headers: Record<string, string>,
  signatureParamsValue: string,
): string {
  const lines: string[] = [];
  for (const comp of coveredComponents) {
    const lower = comp.toLowerCase();
    const val = resolveComponentValue(lower, method, url, headers);
    lines.push(`"${lower}": ${val}`);
  }
  lines.push(`"@signature-params": ${signatureParamsValue}`);
  return lines.join("\n");
}

export interface SignHttpMessageRfc9421Input {
  method: string;
  url: string;
  headers?: HeaderBag | Record<string, string | string[] | undefined>;
  body?: string | Uint8Array;
  privateKey: CryptoKey | string;
  keyId: string;
  alg: Rfc9421Algorithm;
  coveredComponents?: string[];
  created?: number;
  expires?: number;
  label?: string;
}

export interface SignHttpMessageRfc9421Result {
  label: string;
  signatureInput: string;
  signature: string;
  contentDigest?: string;
  signatureBase: string;
  coveredComponents: string[];
  headers: Record<string, string>;
}

/**
 * Signs an HTTP message according to RFC 9421 (HTTP Message Signatures) using WebCrypto
 * Ed25519 or ECDSA P-256 (SHA-256).
 */
export async function signHttpMessageRfc9421(
  input: SignHttpMessageRfc9421Input,
): Promise<SignHttpMessageRfc9421Result> {
  const label = input.label ?? "sig1";
  const created = input.created ?? Math.floor(Date.now() / 1000);
  const flatHeaders = flattenHeaders(input.headers);

  let contentDigest: string | undefined;
  const requestedDigest =
    input.body !== undefined ||
    (input.coveredComponents?.some((c) => c.toLowerCase() === "content-digest") ?? false);

  if (requestedDigest) {
    contentDigest = await computeContentDigest(input.body ?? "");
    flatHeaders["content-digest"] = contentDigest;
  }

  let coveredComponents: string[];
  if (input.coveredComponents && input.coveredComponents.length > 0) {
    coveredComponents = input.coveredComponents.map((c) => c.toLowerCase());
  } else {
    coveredComponents = ["@method", "@authority", "@target-uri"];
    if (contentDigest !== undefined) {
      coveredComponents.push("content-digest");
    }
    if (flatHeaders["x-mandate-token"] !== undefined) {
      coveredComponents.push("x-mandate-token");
    }
  }

  const signatureParamsValue = buildSignatureParamsValue(
    coveredComponents,
    created,
    input.keyId,
    input.alg,
    input.expires,
  );
  const signatureBase = buildSignatureBase(
    coveredComponents,
    input.method,
    input.url,
    flatHeaders,
    signatureParamsValue,
  );

  const baseBytes = utf8ToBytes(signatureBase);
  const sigB64Url =
    input.alg === "ed25519"
      ? await signEd25519(baseBytes, input.privateKey)
      : await signES256(baseBytes, input.privateKey);

  // Convert base64url signature to standard base64 for RFC 8941 byte sequence :<base64>:
  const sigNormalized = sigB64Url.replace(/-/g, "+").replace(/_/g, "/");
  const sigPad = (4 - (sigNormalized.length % 4)) % 4;
  const sigBase64 = sigNormalized + "=".repeat(sigPad);

  const signatureInput = `${label}=${signatureParamsValue}`;
  const signature = `${label}=:${sigBase64}:`;

  const outHeaders: Record<string, string> = {
    "Signature-Input": signatureInput,
    Signature: signature,
  };
  if (contentDigest !== undefined) {
    outHeaders["Content-Digest"] = contentDigest;
  }

  return {
    label,
    signatureInput,
    signature,
    ...(contentDigest !== undefined ? { contentDigest } : {}),
    signatureBase,
    coveredComponents,
    headers: outHeaders,
  };
}

export interface ParsedSignatureInput {
  label: string;
  rawParams: string;
  coveredComponents: string[];
  created?: number;
  expires?: number;
  keyId?: string;
  alg?: Rfc9421Algorithm;
}

/**
 * Parses an RFC 9421 Signature-Input header value.
 */
export function parseRfc9421SignatureInput(
  headerValue: string,
  expectedLabel?: string,
): ParsedSignatureInput | null {
  const trimmed = headerValue.trim();
  const eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) return null;

  const label = trimmed.slice(0, eqIdx).trim();
  if (expectedLabel && label !== expectedLabel) return null;

  const rawParams = trimmed.slice(eqIdx + 1).trim();
  const match = rawParams.match(/^\(([^)]*)\)(.*)$/);
  if (!match) return null;

  const innerList = match[1]!.trim();
  const paramTail = match[2]!;

  const coveredComponents: string[] = [];
  if (innerList.length > 0) {
    const compMatches = innerList.matchAll(/"([^"]+)"/g);
    for (const m of compMatches) {
      coveredComponents.push(m[1]!.toLowerCase());
    }
  }

  let created: number | undefined;
  let expires: number | undefined;
  let keyId: string | undefined;
  let alg: Rfc9421Algorithm | undefined;

  for (const part of paramTail.split(";")) {
    const p = part.trim();
    if (!p) continue;
    const pEq = p.indexOf("=");
    if (pEq <= 0) continue;
    const k = p.slice(0, pEq).trim().toLowerCase();
    const v = p.slice(pEq + 1).trim();
    if (k === "created") {
      const n = Number(v);
      if (Number.isFinite(n)) created = n;
    } else if (k === "expires") {
      const n = Number(v);
      if (Number.isFinite(n)) expires = n;
    } else if (k === "keyid") {
      keyId = v.replace(/^"|"$/g, "");
    } else if (k === "alg") {
      const a = v.replace(/^"|"$/g, "");
      if (a === "ed25519" || a === "ecdsa-p256-sha256") {
        alg = a;
      }
    }
  }

  return {
    label,
    rawParams,
    coveredComponents,
    ...(created !== undefined ? { created } : {}),
    ...(expires !== undefined ? { expires } : {}),
    ...(keyId !== undefined ? { keyId } : {}),
    ...(alg !== undefined ? { alg } : {}),
  };
}

export interface VerifyHttpMessageRfc9421Input {
  method: string;
  url: string;
  headers: HeaderBag | Record<string, string | string[] | undefined>;
  body?: string | Uint8Array;
  publicKey: CryptoKey | string;
  expectedKeyId?: string;
  maxAgeSeconds?: number;
  now?: number;
  label?: string;
}

export interface VerifyHttpMessageRfc9421Result {
  valid: boolean;
  keyId?: string;
  alg?: Rfc9421Algorithm;
  coveredComponents?: string[];
  created?: number;
  expires?: number;
  reason?: string;
}

/**
 * Verifies an RFC 9421 HTTP Message Signature (Signature-Input, Signature, and Content-Digest).
 */
export async function verifyHttpMessageRfc9421(
  input: VerifyHttpMessageRfc9421Input,
): Promise<VerifyHttpMessageRfc9421Result> {
  const sigInputHeader = getHeaderValue(input.headers, "signature-input");
  const sigHeader = getHeaderValue(input.headers, "signature");

  if (!sigInputHeader || !sigHeader) {
    return { valid: false, reason: "Missing Signature-Input or Signature header" };
  }

  const parsed = parseRfc9421SignatureInput(sigInputHeader, input.label);
  if (!parsed) {
    return { valid: false, reason: "Malformed RFC 9421 Signature-Input header" };
  }

  if (!parsed.alg) {
    return { valid: false, reason: "Missing or unsupported RFC 9421 alg parameter" };
  }
  if (!parsed.keyId) {
    return { valid: false, reason: "Missing RFC 9421 keyid parameter" };
  }
  if (input.expectedKeyId && parsed.keyId !== input.expectedKeyId) {
    return {
      valid: false,
      keyId: parsed.keyId,
      reason: `RFC 9421 keyid mismatch: expected "${input.expectedKeyId}", got "${parsed.keyId}"`,
    };
  }

  const now = input.now ?? Math.floor(Date.now() / 1000);
  const maxAge = input.maxAgeSeconds ?? 300;
  if (parsed.created !== undefined) {
    if (parsed.created > now + 60) {
      return { valid: false, keyId: parsed.keyId, reason: "RFC 9421 signature created timestamp is in the future" };
    }
    if (now - parsed.created > maxAge) {
      return { valid: false, keyId: parsed.keyId, reason: "RFC 9421 signature exceeded maxAgeSeconds" };
    }
  }
  if (parsed.expires !== undefined && now > parsed.expires) {
    return { valid: false, keyId: parsed.keyId, reason: "RFC 9421 signature has expired" };
  }

  // Extract raw signature bytes from `label=:<base64>:`
  const sigRegex = new RegExp(`^${parsed.label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}=:([A-Za-z0-9+/=]+):$`);
  const sigMatch = sigHeader.trim().match(sigRegex);
  if (!sigMatch) {
    return { valid: false, keyId: parsed.keyId, reason: "Malformed RFC 9421 Signature header" };
  }

  const flatHeaders = flattenHeaders(input.headers);

  // Verify Content-Digest if covered or present
  if (
    parsed.coveredComponents.includes("content-digest") ||
    flatHeaders["content-digest"] !== undefined
  ) {
    const headerDigest = flatHeaders["content-digest"];
    if (!headerDigest) {
      return { valid: false, keyId: parsed.keyId, reason: "Missing Content-Digest header" };
    }
    const recomputedDigest = await computeContentDigest(input.body ?? "");
    if (!timingSafeEqualString(headerDigest, recomputedDigest)) {
      return { valid: false, keyId: parsed.keyId, reason: "Content-Digest mismatch (body tampered)" };
    }
  }

  let signatureBase: string;
  try {
    signatureBase = buildSignatureBase(
      parsed.coveredComponents,
      input.method,
      input.url,
      flatHeaders,
      parsed.rawParams,
    );
  } catch (err) {
    return {
      valid: false,
      keyId: parsed.keyId,
      reason: err instanceof Error ? err.message : "Failed to reconstruct RFC 9421 signature base",
    };
  }

  const sigBytes = fromBase64(sigMatch[1]!);
  const sigB64Url = toBase64Url(sigBytes);
  const baseBytes = utf8ToBytes(signatureBase);

  const ok =
    parsed.alg === "ed25519"
      ? await verifyEd25519(baseBytes, sigB64Url, input.publicKey)
      : await verifyES256(baseBytes, sigB64Url, input.publicKey);

  if (!ok) {
    return {
      valid: false,
      keyId: parsed.keyId,
      alg: parsed.alg,
      coveredComponents: parsed.coveredComponents,
      reason: "RFC 9421 cryptographic signature verification failed",
    };
  }

  return {
    valid: true,
    keyId: parsed.keyId,
    alg: parsed.alg,
    coveredComponents: parsed.coveredComponents,
    ...(parsed.created !== undefined ? { created: parsed.created } : {}),
    ...(parsed.expires !== undefined ? { expires: parsed.expires } : {}),
  };
}
