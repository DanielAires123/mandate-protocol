import { bytesToUtf8, fromBase64Url, toBase64Url, utf8ToBytes } from "./canonical.js";
import type { SignedAgentRequest, SignedExecutionReceipt, SignedMandate } from "./types.js";

export const MANDATE_HEADERS = {
  MANDATE: "x-mandate",
  AGENT_REQUEST: "x-mandate-request",
  RECEIPT: "x-mandate-receipt",
} as const;

export type HeaderBag =
  | Headers
  | Record<string, string | string[] | undefined>;

function encodeJsonHeader(value: unknown): string {
  return toBase64Url(utf8ToBytes(JSON.stringify(value)));
}

function decodeJsonHeader<T>(encoded: string): T {
  const json = bytesToUtf8(fromBase64Url(encoded));
  return JSON.parse(json) as T;
}

function readHeader(headers: HeaderBag, name: string): string | undefined {
  const lower = name.toLowerCase();
  if (typeof (headers as Headers).get === "function") {
    const val = (headers as Headers).get(lower);
    return val ?? undefined;
  }
  const rec = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(rec)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

export function encodeMandateHeaders(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
): Record<string, string> {
  return {
    [MANDATE_HEADERS.MANDATE]: encodeJsonHeader(mandate),
    [MANDATE_HEADERS.AGENT_REQUEST]: encodeJsonHeader(agentRequest),
  };
}

export function decodeMandateHeaders(
  headers: HeaderBag,
): { mandate: SignedMandate; agentRequest: SignedAgentRequest } | null {
  const rawMandate = readHeader(headers, MANDATE_HEADERS.MANDATE);
  const rawReq = readHeader(headers, MANDATE_HEADERS.AGENT_REQUEST);
  if (!rawMandate || !rawReq) return null;
  try {
    return {
      mandate: decodeJsonHeader<SignedMandate>(rawMandate),
      agentRequest: decodeJsonHeader<SignedAgentRequest>(rawReq),
    };
  } catch {
    return null;
  }
}

export function encodeReceiptHeader(receipt: SignedExecutionReceipt): string {
  return encodeJsonHeader(receipt);
}

export function decodeReceiptHeader(encoded: string): SignedExecutionReceipt | null {
  try {
    return decodeJsonHeader<SignedExecutionReceipt>(encoded);
  } catch {
    return null;
  }
}

export interface McpMandateEnvelope {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
}

/**
 * Canonical MCP `_meta` key for Mandate Protocol v0.1 (PROTOCOL_v0.1.md §8.2).
 * MCP requires prefixed keys in reverse-DNS form (`prefix/` + name).
 */
export const MCP_MANDATE_META_KEY = "protocol.mandate/authorization" as const;

/** Legacy pre-release key, accepted on read only for backward compatibility. Never emitted. */
export const MCP_MANDATE_META_LEGACY_KEY = "mandate" as const;

export type McpMandateMeta = {
  _meta: { [MCP_MANDATE_META_KEY]: McpMandateEnvelope };
};

function asEnvelope(value: unknown): McpMandateEnvelope | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Partial<McpMandateEnvelope>;
  if (v.mandate && v.agentRequest && typeof v.mandate === "object" && typeof v.agentRequest === "object") {
    return { mandate: v.mandate, agentRequest: v.agentRequest };
  }
  return null;
}

/**
 * Wraps mandate + signed agent request into the canonical MCP
 * `_meta["protocol.mandate/authorization"]` structure (PROTOCOL_v0.1.md §8.2).
 */
export function encodeMcpMandateMeta(
  mandate: SignedMandate,
  agentRequest: SignedAgentRequest,
): McpMandateMeta {
  return {
    _meta: {
      [MCP_MANDATE_META_KEY]: { mandate, agentRequest },
    },
  };
}

/**
 * Extracts mandate + signed agent request from MCP extra/`_meta` or tool args (`_mandate`).
 *
 * Reads `_meta["protocol.mandate/authorization"]` first, then falls back to the legacy
 * `_meta.mandate` key. If both keys are present and carry different envelopes, the request
 * is rejected (returns null), matching the transition rule in PROTOCOL_v0.1.md §8.2.
 */
export function decodeMcpMandateMeta(
  source: unknown,
): McpMandateEnvelope | null {
  if (!source || typeof source !== "object") return null;
  const obj = source as Record<string, unknown>;

  // 1. Check extra._meta (canonical key, then legacy fallback)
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

  // 2. Check direct { mandate, agentRequest }
  const direct = asEnvelope(obj);
  if (direct) return direct;

  // 3. Check args._mandate
  return asEnvelope(obj["_mandate"]);
}
