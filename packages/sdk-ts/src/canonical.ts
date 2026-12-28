const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Copy a Uint8Array view into a standalone ArrayBuffer-backed Uint8Array
 * for strict Web Crypto BufferSource compatibility across TS 5.7+, Node 20+, and Workers.
 */
export function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export function utf8ToBytes(str: string): Uint8Array<ArrayBuffer> {
  return toBufferSource(textEncoder.encode(str));
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/**
 * RFC 4648 base64url encoding without padding (zero Node Buffer dependency).
 */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * RFC 4648 base64url decoding (zero Node Buffer dependency).
 */
export function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Deterministic canonical JSON serialization (sorted keys, undefined object keys omitted).
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalize(item))).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const entries = keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k]));
  return "{" + entries.join(",") + "}";
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const data = typeof input === "string" ? utf8ToBytes(input) : toBufferSource(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Base64Url(input: string | Uint8Array): Promise<string> {
  return toBase64Url(await sha256Bytes(input));
}
