import { canonicalize, sha256Base64Url } from "./canonical.js";
import { normalizeHumanPublicKey } from "./crypto.js";

export const PAIRWISE_SUBJECT_PREFIX = "did:mandate:pwh:";
const PAIRWISE_DOMAIN_TAG = "mandate-v0.1:pairwise-pwh:v1:";

/**
 * Constant-time string comparison (prevents timing leaks when comparing digests).
 */
function timingSafeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Returns true if the subject identifier uses the Mandate pairwise Proof-of-Humanity DID format.
 */
export function isPairwiseSubject(sub: string): boolean {
  return (
    typeof sub === "string" &&
    sub.startsWith(PAIRWISE_SUBJECT_PREFIX) &&
    sub.length > PAIRWISE_SUBJECT_PREFIX.length
  );
}

/**
 * Privacy-preserving pairwise Proof-of-Humanity subject derivation.
 *
 * Computes a deterministic, unlinkable per-audience pseudonymous `sub`
 * (`did:mandate:pwh:<base64url-sha256>`) using SHA-256 domain separation over the
 * normalized human root public key, the verifier audience, and an optional secret salt.
 *
 * Merchant A and Merchant B each see a consistent, verifiable human subject for their own
 * audience, while neither can correlate the human across different audiences.
 */
export async function derivePairwiseSubject(
  humanRootPublicKeyBase64Url: string,
  audience: string,
  salt?: string,
): Promise<string> {
  if (typeof humanRootPublicKeyBase64Url !== "string" || humanRootPublicKeyBase64Url.trim().length === 0) {
    throw new Error("derivePairwiseSubject requires a non-empty humanRootPublicKeyBase64Url");
  }
  if (typeof audience !== "string" || audience.trim().length === 0) {
    throw new Error("derivePairwiseSubject requires a non-empty audience");
  }
  if (audience.includes("*")) {
    throw new Error("derivePairwiseSubject: wildcards are not allowed in audience");
  }

  // Normalize key material if it is a valid P-256 SPKI/PEM key; otherwise preserve trimmed string
  let normalizedKey = humanRootPublicKeyBase64Url.trim();
  try {
    normalizedKey = await normalizeHumanPublicKey(normalizedKey);
  } catch {
    // Allow non-P256 raw base64url root keys as well for flexibility in tests/future curves
  }

  const material: Record<string, string> = {
    aud: audience.trim(),
    key: normalizedKey,
  };
  if (salt !== undefined && salt.length > 0) {
    material["salt"] = salt;
  }

  const preimage = PAIRWISE_DOMAIN_TAG + canonicalize(material);
  const digest = await sha256Base64Url(preimage);
  return PAIRWISE_SUBJECT_PREFIX + digest;
}

export interface VerifyPairwiseSubjectBindingInput {
  /** Subject claim from the mandate payload (e.g. "did:mandate:pwh:...") */
  sub: string;
  /** Claimed human root public key (base64url SPKI or PEM) */
  humanRootPublicKeyBase64Url: string;
  /** Verifier audience the mandate is bound to */
  audience: string;
  /** Optional salt used during derivation */
  salt?: string;
}

/**
 * Verifies that a mandate's `sub` matches the deterministic pairwise Proof-of-Humanity
 * derivation for the given human root public key, audience, and optional salt.
 */
export async function verifyPairwiseSubjectBinding(
  input: VerifyPairwiseSubjectBindingInput,
): Promise<boolean> {
  if (!isPairwiseSubject(input.sub)) {
    return false;
  }
  try {
    const expected = await derivePairwiseSubject(
      input.humanRootPublicKeyBase64Url,
      input.audience,
      input.salt,
    );
    return timingSafeEqualString(input.sub, expected);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Anti-Correlation PII Guard for Pairwise Privacy (v0.3.0)
// ---------------------------------------------------------------------------

const CORRELATING_PII_KEYS = new Set([
  "email",
  "emailaddress",
  "phone",
  "phonenumber",
  "ip",
  "ipaddress",
  "clientip",
  "deviceid",
  "useragent",
  "ssn",
  "fullname",
  "realname",
]);

const EMAIL_VALUE_REGEX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const IPV4_VALUE_REGEX =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;

function normalizeKeyName(key: string): string {
  return key.toLowerCase().replace(/[_\-\s]/g, "");
}

export interface PiiCorrelationViolation {
  path: string;
  reason: string;
}

function inspectValueForPii(
  value: unknown,
  path: string,
  violations: PiiCorrelationViolation[],
): void {
  if (typeof value === "string") {
    if (EMAIL_VALUE_REGEX.test(value)) {
      violations.push({ path, reason: "value contains an email address" });
    } else if (IPV4_VALUE_REGEX.test(value)) {
      violations.push({ path, reason: "value contains an IPv4 address" });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      inspectValueForPii(value[i], `${path}[${i}]`, violations);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const childPath = path ? `${path}.${k}` : k;
      if (CORRELATING_PII_KEYS.has(normalizeKeyName(k))) {
        violations.push({ path: childPath, reason: `correlating PII key "${k}"` });
      } else {
        inspectValueForPii(v, childPath, violations);
      }
    }
  }
}

/**
 * Scans an auxiliary metadata object for cross-site correlating PII keys
 * (email, phone, ip, ipAddress, deviceId, userAgent, ssn, fullName, realName)
 * or values containing email / IPv4 addresses.
 */
export function findPiiCorrelationViolations(
  metadata: Record<string, unknown>,
): PiiCorrelationViolation[] {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    return [];
  }
  const violations: PiiCorrelationViolation[] = [];
  inspectValueForPii(metadata, "", violations);
  return violations;
}

/**
 * Asserts that an auxiliary metadata payload contains no cross-site correlating PII.
 * Throws an Error listing every offending field if any PII is detected.
 */
export function assertNoPiiCorrelation(metadata: Record<string, unknown>): void {
  const violations = findPiiCorrelationViolations(metadata);
  if (violations.length > 0) {
    const details = violations.map((v) => `${v.path} (${v.reason})`).join(", ");
    throw new Error(`Pairwise privacy violation: correlating PII detected in metadata: ${details}`);
  }
}

function sanitizeValue(
  value: unknown,
  path: string,
  strippedPaths: string[],
): { keep: boolean; value: unknown } {
  if (typeof value === "string") {
    if (EMAIL_VALUE_REGEX.test(value) || IPV4_VALUE_REGEX.test(value)) {
      strippedPaths.push(path);
      return { keep: false, value: undefined };
    }
    return { keep: true, value };
  }
  if (Array.isArray(value)) {
    const cleanArr: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      const res = sanitizeValue(value[i], `${path}[${i}]`, strippedPaths);
      if (res.keep) {
        cleanArr.push(res.value);
      }
    }
    return { keep: true, value: cleanArr };
  }
  if (value !== null && typeof value === "object") {
    const cleanObj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const childPath = path ? `${path}.${k}` : k;
      if (CORRELATING_PII_KEYS.has(normalizeKeyName(k))) {
        strippedPaths.push(childPath);
        continue;
      }
      const res = sanitizeValue(v, childPath, strippedPaths);
      if (res.keep) {
        cleanObj[k] = res.value;
      }
    }
    return { keep: true, value: cleanObj };
  }
  return { keep: true, value };
}

export interface SanitizedMetadataResult {
  sanitized: Record<string, unknown>;
  strippedPaths: string[];
}

/**
 * Returns a deep-sanitized copy of `metadata` with all cross-site correlating PII keys
 * and email/IPv4 string values stripped, along with the list of removed paths.
 */
export function sanitizeMetadataForPrivacy(
  metadata: Record<string, unknown>,
): SanitizedMetadataResult {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    return { sanitized: {}, strippedPaths: [] };
  }
  const strippedPaths: string[] = [];
  const res = sanitizeValue(metadata, "", strippedPaths);
  return {
    sanitized: (res.value as Record<string, unknown>) ?? {},
    strippedPaths,
  };
}
