import type {
  SignedAgentRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
} from "./types.js";

export const MANDATE_HEADERS = {
  MANDATE: "x-mandate",
  REQUEST: "x-mandate-request",
  SUB_MANDATES: "x-mandate-chain",
  RECEIPT: "x-mandate-receipt",
  /** Spec-aligned compact mandate token header */
  TOKEN: "x-mandate-token",
  /** Spec-aligned compact agent request proof header */
  PROOF: "x-mandate-proof",
} as const;

/** Prefix for Mandate Protocol v1 compact URL-safe wire tokens */
export const COMPACT_WIRE_PREFIX = "mp1." as const;

/** Canonical MCP `_meta` key per PROTOCOL_v0.1.md §8.2 */
export const MCP_MANDATE_META_KEY = "protocol.mandate/authorization" as const;
/** Legacy MCP `_meta` key accepted on read during transition */
export const MCP_MANDATE_META_LEGACY_KEY = "mandate" as const;

function utf8ToBase64Url(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToUtf8(b64url: string): string {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64url.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function encodeHeaderObject(obj: unknown): string {
  return utf8ToBase64Url(JSON.stringify(obj));
}

export function decodeHeaderObject<T>(headerValue: string): T | null {
  try {
    return JSON.parse(base64UrlToUtf8(headerValue.trim())) as T;
  } catch {
    return null;
  }
}

/**
 * Encodes a SignedMandate as a compact URL-safe wire token (`mp1.<base64url>`).
 */
export function encodeCompactMandateToken(mandate: SignedMandate): string {
  return `${COMPACT_WIRE_PREFIX}${encodeHeaderObject(mandate)}`;
}

/**
 * Decodes a compact `mp1.<base64url>` wire token back into a SignedMandate.
 */
export function decodeCompactMandateToken(token: string): SignedMandate | null {
  if (typeof token !== "string") return null;
  const trimmed = token.trim();
  if (!trimmed.startsWith(COMPACT_WIRE_PREFIX)) return null;
  const decoded = decodeHeaderObject<Partial<SignedMandate>>(trimmed.slice(COMPACT_WIRE_PREFIX.length));
  if (!decoded || typeof decoded !== "object" || !decoded.payload || typeof decoded.humanSignature !== "string") {
    return null;
  }
  return decoded as SignedMandate;
}

/**
 * Encodes a SignedAgentRequest as a compact URL-safe agent proof (`mp1.<base64url>`).
 */
export function encodeCompactAgentProof(agentRequest: SignedAgentRequest): string {
  return `${COMPACT_WIRE_PREFIX}${encodeHeaderObject(agentRequest)}`;
}

/**
 * Decodes a compact `mp1.<base64url>` agent proof back into a SignedAgentRequest.
 */
export function decodeCompactAgentProof(proof: string): SignedAgentRequest | null {
  if (typeof proof !== "string") return null;
  const trimmed = proof.trim();
  if (!trimmed.startsWith(COMPACT_WIRE_PREFIX)) return null;
  const decoded = decodeHeaderObject<Partial<SignedAgentRequest>>(trimmed.slice(COMPACT_WIRE_PREFIX.length));
  if (!decoded || typeof decoded !== "object" || !decoded.payload || typeof decoded.agentSignature !== "string") {
    return null;
  }
  return decoded as SignedAgentRequest;
}

export function encodeMandateHeaders(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
  subMandates?: SignedSubMandate[],
): Record<string, string> {
  return {
    "X-Mandate": encodeHeaderObject(mandate),
    "X-Mandate-Request": encodeHeaderObject(agentRequest),
    ...(subMandates && subMandates.length > 0
      ? { "X-Mandate-Chain": encodeHeaderObject(subMandates) }
      : {}),
  };
}

/**
 * Encodes spec-aligned compact HTTP headers (`X-Mandate-Token` + `X-Mandate-Proof`).
 */
export function encodeCompactMandateHeaders(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
  subMandates?: SignedSubMandate[],
): Record<string, string> {
  return {
    "X-Mandate-Token": encodeCompactMandateToken(mandate),
    "X-Mandate-Proof": encodeCompactAgentProof(agentRequest),
    ...(subMandates && subMandates.length > 0
      ? { "X-Mandate-Chain": encodeHeaderObject(subMandates) }
      : {}),
  };
}

export function encodeReceiptHeader(receipt: SignedExecutionReceipt): string {
  return encodeHeaderObject(receipt);
}

export function decodeReceiptHeader(value: string): SignedExecutionReceipt | null {
  return decodeHeaderObject<SignedExecutionReceipt>(value);
}

export type HeaderBag =
  | Headers
  | Record<string, string | string[] | undefined>;

function readHeader(headers: HeaderBag, name: string): string | null {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name);
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0] ?? null;
      return v ?? null;
    }
  }
  return null;
}

function decodeMandateValue(raw: string): SignedMandate | null {
  const trimmed = raw.trim();
  if (trimmed.startsWith(COMPACT_WIRE_PREFIX)) {
    return decodeCompactMandateToken(trimmed);
  }
  return decodeHeaderObject<SignedMandate>(trimmed);
}

function decodeProofValue(raw: string): SignedAgentRequest | null {
  const trimmed = raw.trim();
  if (trimmed.startsWith(COMPACT_WIRE_PREFIX)) {
    return decodeCompactAgentProof(trimmed);
  }
  return decodeHeaderObject<SignedAgentRequest>(trimmed);
}

export interface DecodedMandateHeaders {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
  subMandates?: SignedSubMandate[];
}

/**
 * Decodes Mandate HTTP headers, seamlessly accepting BOTH spec-aligned compact headers
 * (`X-Mandate-Token` + `X-Mandate-Proof`) and structured base64url JSON headers
 * (`X-Mandate` + `X-Mandate-Request`), plus optional `X-Mandate-Chain`.
 */
export function decodeMandateHeaders(
  headers: HeaderBag,
): DecodedMandateHeaders | null {
  const rawToken = readHeader(headers, MANDATE_HEADERS.TOKEN);
  const rawProof = readHeader(headers, MANDATE_HEADERS.PROOF);
  const rawMandate = rawToken ?? readHeader(headers, MANDATE_HEADERS.MANDATE);
  const rawRequest = rawProof ?? readHeader(headers, MANDATE_HEADERS.REQUEST);
  if (!rawMandate || !rawRequest) return null;

  const mandate = decodeMandateValue(rawMandate);
  const agentRequest = decodeProofValue(rawRequest);
  if (!mandate || !agentRequest) return null;

  const rawChain = readHeader(headers, MANDATE_HEADERS.SUB_MANDATES);
  let subMandates: SignedSubMandate[] | undefined;
  if (rawChain) {
    const parsed = decodeHeaderObject<SignedSubMandate[]>(rawChain);
    if (!Array.isArray(parsed)) return null;
    subMandates = parsed;
  }

  return {
    mandate,
    agentRequest,
    ...(subMandates !== undefined ? { subMandates } : {}),
  };
}

export interface McpMandateEnvelope {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
  subMandates?: SignedSubMandate[];
}

export interface McpCompactMandateEnvelope {
  token: string;
  proof: string;
  subMandates?: SignedSubMandate[];
}

export type McpMandateMeta = {
  _meta: {
    [MCP_MANDATE_META_KEY]: McpMandateEnvelope;
  };
};

export type McpCompactMandateMeta = {
  _meta: {
    [MCP_MANDATE_META_KEY]: McpCompactMandateEnvelope;
  };
};

function asEnvelope(value: unknown): McpMandateEnvelope | null {
  if (!value || typeof value !== "object") return null;
  const v = value as {
    mandate?: SignedMandate;
    agentRequest?: SignedAgentRequest;
    token?: string;
    proof?: string;
    subMandates?: SignedSubMandate[];
  };
  if (v.subMandates !== undefined && !Array.isArray(v.subMandates)) return null;

  // Structured JSON envelope: { mandate, agentRequest }
  if (v.mandate && v.agentRequest) {
    return {
      mandate: v.mandate,
      agentRequest: v.agentRequest,
      ...(v.subMandates !== undefined ? { subMandates: v.subMandates } : {}),
    };
  }

  // Spec-aligned compact envelope: { token, proof }
  if (typeof v.token === "string" && typeof v.proof === "string") {
    const mandate = decodeCompactMandateToken(v.token);
    const agentRequest = decodeCompactAgentProof(v.proof);
    if (!mandate || !agentRequest) return null;
    return {
      mandate,
      agentRequest,
      ...(v.subMandates !== undefined ? { subMandates: v.subMandates } : {}),
    };
  }

  return null;
}

/**
 * Wraps mandate + signed agent request (+ optional subMandates chain) into the canonical MCP
 * `_meta["protocol.mandate/authorization"]` structure (PROTOCOL_v0.1.md §8.2).
 */
export function encodeMcpMandateMeta(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
  subMandates?: SignedSubMandate[],
): McpMandateMeta {
  return {
    _meta: {
      [MCP_MANDATE_META_KEY]: {
        mandate,
        agentRequest,
        ...(subMandates && subMandates.length > 0 ? { subMandates } : {}),
      },
    },
  };
}

/**
 * Wraps mandate + signed agent request into the spec-aligned compact MCP
 * `_meta["protocol.mandate/authorization"]` `{ token, proof }` structure.
 */
export function encodeCompactMcpMandateMeta(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
  subMandates?: SignedSubMandate[],
): McpCompactMandateMeta {
  return {
    _meta: {
      [MCP_MANDATE_META_KEY]: {
        token: encodeCompactMandateToken(mandate),
        proof: encodeCompactAgentProof(agentRequest),
        ...(subMandates && subMandates.length > 0 ? { subMandates } : {}),
      },
    },
  };
}

/**
 * Extracts mandate + signed agent request (+ optional subMandates) from MCP extra/`_meta`
 * or tool args (`_mandate`). Accepts BOTH structured `{ mandate, agentRequest }` envelopes
 * and compact `{ token, proof }` wire envelopes.
 */
export function decodeMcpMandateMeta(
  source: unknown,
): McpMandateEnvelope | null {
  if (!source || typeof source !== "object") return null;
  const obj = source as Record<string, unknown>;

  const meta = obj["_meta"];
  if (meta && typeof meta === "object") {
    const m = meta as Record<string, unknown>;
    const hasCanonical = m[MCP_MANDATE_META_KEY] !== undefined;
    const hasLegacy = m[MCP_MANDATE_META_LEGACY_KEY] !== undefined;
    if (hasCanonical || hasLegacy) {
      const canonical = asEnvelope(m[MCP_MANDATE_META_KEY]);
      const legacy = asEnvelope(m[MCP_MANDATE_META_LEGACY_KEY]);
      if (hasCanonical && hasLegacy) {
        if (!canonical || !legacy) return null;
        if (JSON.stringify(canonical) !== JSON.stringify(legacy)) return null;
        return canonical;
      }
      return hasCanonical ? canonical : legacy;
    }
  }

  const direct = asEnvelope(obj);
  if (direct) return direct;

  return asEnvelope(obj["_mandate"]);
}
