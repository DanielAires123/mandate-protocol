import { canonicalize } from "./canonical.js";
import { signES256, verifyES256 } from "./crypto.js";
import type { MandateErrorCode, MandatePayload } from "./types.js";

export interface CoSignerInput {
  /** Unique identifier of the human co-signer (e.g. "cfo@acme.com", "security@acme.com") */
  signerId: string;
  /** ECDSA P-256 private key (CryptoKey or base64url PKCS8) */
  privateKey: CryptoKey | string;
}

export interface CoSignatureEntry {
  signerId: string;
  /** Base64url ES256 signature over canonicalize(payload) */
  signature: string;
  /** Unix timestamp (seconds) when this co-signer signed */
  signedAt: number;
  alg: "ES256";
}

export interface CoSignedMandate {
  payload: MandatePayload;
  /** Minimum number of distinct trusted human co-signers required (M in M-of-N) */
  threshold: number;
  coSignatures: CoSignatureEntry[];
  alg: "ES256";
}

export interface VerifyCoSignedMandateResult {
  valid: boolean;
  decision: "ALLOW" | "DENY";
  errorCode?: MandateErrorCode;
  reason?: string;
  validSigners: string[];
  invalidSigners: string[];
  threshold: number;
}

/**
 * Issues an M-of-N co-signed mandate for high-value / corporate treasury workflows.
 * Each co-signer signs the exact canonical JSON representation of `payload` with ES256.
 */
export async function issueCoSignedMandate(
  payload: MandatePayload,
  signers: CoSignerInput[],
  threshold: number,
  signedAt?: number,
): Promise<CoSignedMandate> {
  if (!Number.isInteger(threshold) || threshold < 1) {
    throw new Error("issueCoSignedMandate: threshold must be a positive integer (>= 1)");
  }
  if (!Array.isArray(signers)) {
    throw new Error("issueCoSignedMandate: signers must be an array");
  }

  const canonical = canonicalize(payload);
  const ts = signedAt ?? Math.floor(Date.now() / 1000);
  const coSignatures: CoSignatureEntry[] = [];

  for (const signer of signers) {
    if (!signer.signerId || typeof signer.signerId !== "string") {
      throw new Error("issueCoSignedMandate: each signer must have a non-empty signerId");
    }
    const signature = await signES256(canonical, signer.privateKey);
    coSignatures.push({
      signerId: signer.signerId,
      signature,
      signedAt: ts,
      alg: "ES256",
    });
  }

  return {
    payload,
    threshold,
    coSignatures,
    alg: "ES256",
  };
}

/**
 * Verifies an M-of-N co-signed mandate against a map of trusted human signer public keys.
 * - Deduplicates `signerId` so the same signer cannot sign twice to forge quorum.
 * - Verifies each ES256 signature against `trustedSigners[signerId]`.
 * - Checks mandate time validity (`nbf`/`iat` and `exp`).
 * - Requires at least `threshold` valid distinct signatures, else rejects with `MULTISIG_QUORUM_NOT_MET`.
 */
export async function verifyCoSignedMandate(
  coSignedMandate: CoSignedMandate | null | undefined,
  trustedSigners: Record<string, string>,
  now?: number,
): Promise<VerifyCoSignedMandateResult> {
  if (!coSignedMandate || !coSignedMandate.payload || !Array.isArray(coSignedMandate.coSignatures)) {
    return {
      valid: false,
      decision: "DENY",
      errorCode: "MANDATE_MALFORMED",
      reason: "Co-signed mandate is missing payload or coSignatures",
      validSigners: [],
      invalidSigners: [],
      threshold: coSignedMandate?.threshold ?? 0,
    };
  }

  const { payload, threshold, coSignatures } = coSignedMandate;
  if (!Number.isInteger(threshold) || threshold < 1) {
    return {
      valid: false,
      decision: "DENY",
      errorCode: "INVALID_MANDATE",
      reason: "Co-signed mandate threshold must be a positive integer",
      validSigners: [],
      invalidSigners: [],
      threshold,
    };
  }

  const effectiveNow = now ?? Math.floor(Date.now() / 1000);
  const effectiveNbf = payload.nbf ?? payload.iat;
  if (effectiveNow < effectiveNbf) {
    return {
      valid: false,
      decision: "DENY",
      errorCode: "MANDATE_NOT_YET_VALID",
      reason: "Co-signed mandate is not yet valid (now < nbf/iat)",
      validSigners: [],
      invalidSigners: [],
      threshold,
    };
  }
  if (effectiveNow >= payload.exp) {
    return {
      valid: false,
      decision: "DENY",
      errorCode: "MANDATE_EXPIRED",
      reason: "Co-signed mandate has expired (now >= exp)",
      validSigners: [],
      invalidSigners: [],
      threshold,
    };
  }

  const canonical = canonicalize(payload);
  const seenSignerIds = new Set<string>();
  const validSigners: string[] = [];
  const invalidSigners: string[] = [];

  for (const entry of coSignatures) {
    if (!entry || typeof entry.signerId !== "string" || entry.signerId.length === 0) {
      continue;
    }
    // Deduplicate signerId so a single signer cannot submit multiple signatures to forge quorum
    if (seenSignerIds.has(entry.signerId)) {
      continue;
    }
    seenSignerIds.add(entry.signerId);

    const trustedKey = trustedSigners[entry.signerId];
    if (!trustedKey || !entry.signature || typeof entry.signature !== "string") {
      invalidSigners.push(entry.signerId);
      continue;
    }

    const ok = await verifyES256(canonical, entry.signature, trustedKey);
    if (ok) {
      validSigners.push(entry.signerId);
    } else {
      invalidSigners.push(entry.signerId);
    }
  }

  if (validSigners.length < threshold) {
    return {
      valid: false,
      decision: "DENY",
      errorCode: "MULTISIG_QUORUM_NOT_MET",
      reason: `Co-signed mandate requires at least ${threshold} valid distinct trusted signer(s), got ${validSigners.length}`,
      validSigners,
      invalidSigners,
      threshold,
    };
  }

  return {
    valid: true,
    decision: "ALLOW",
    validSigners,
    invalidSigners,
    threshold,
  };
}
