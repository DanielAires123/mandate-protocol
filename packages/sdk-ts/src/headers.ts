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
} as const;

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

export interface DecodedMandateHeaders {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
  subMandates?: SignedSubMandate[];
}

export function decodeMandateHeaders(
  headers: HeaderBag,
): DecodedMandateHeaders | null {
  const rawMandate = readHeader(headers, MANDATE_HEADERS.MANDATE);
  const rawRequest = readHeader(headers, MANDATE_HEADERS.REQUEST);
  if (!rawMandate || !rawRequest) return null;

  const mandate = decodeHeaderObject<SignedMandate>(rawMandate);
  const agentRequest = decodeHeaderObject<SignedAgentRequest>(rawRequest);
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

export type McpMandateMeta = {
  _meta: {
    [MCP_MANDATE_META_KEY]: McpMandateEnvelope;
  };
};

function asEnvelope(value: unknown): McpMandateEnvelope | null {
  if (!value || typeof value !== "object") return null;
  const v = value as {
    mandate?: SignedMandate;
    agentRequest?: SignedAgentRequest;
    subMandates?: SignedSubMandate[];
  };
  if (v.mandate && v.agentRequest) {
    if (v.subMandates !== undefined && !Array.isArray(v.subMandates)) return null;
    return {
      mandate: v.mandate,
      agentRequest: v.agentRequest,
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
 * Extracts mandate + signed agent request (+ optional subMandates) from MCP extra/`_meta`
 * or tool args (`_mandate`).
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
