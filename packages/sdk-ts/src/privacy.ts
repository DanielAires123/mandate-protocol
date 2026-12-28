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
