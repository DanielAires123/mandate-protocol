import { canonicalize, utf8ToBytes } from "./canonical.js";
import { signEd25519, verifyEd25519 } from "./crypto.js";

const TRUST_BUNDLE_DOMAIN_TAG = "mandate-trust-bundle-v0.3:";

export type IssuerAttestationLevel = "hardware" | "software" | "enterprise" | "government";

export interface AccreditedIssuer {
  /** Issuer identifier (matches humanCredentialBinding.iss) */
  iss: string;
  /** Issuer Ed25519 public key (base64url SPKI) */
  publicKey: string;
  /** Attestation assurance tier */
  attestationLevel: IssuerAttestationLevel;
  /** Current accreditation status */
  status: "active" | "revoked";
  name?: string;
  accreditedAt: number;
  revokedAt?: number;
  revocationReason?: string;
}

export interface TrustBundlePayload {
  version: "0.3.0";
  bundleId: string;
  rootId: string;
  sequence: number;
  issuedAt: number;
  expiresAt: number;
  issuers: AccreditedIssuer[];
  /** Optional explicit list of revoked issuer IDs (in addition to status === "revoked") */
  revokedIssuers?: string[];
}

export interface SignedTrustBundle {
  payload: TrustBundlePayload;
  rootPublicKey: string;
  signature: string;
}

export interface QuorumTrustSignature {
  rootId: string;
  rootPublicKey: string;
  signature: string;
}

export interface QuorumSignedTrustBundle {
  payload: TrustBundlePayload;
  signatures: QuorumTrustSignature[];
}

export interface TrustBundleVerificationResult {
  valid: boolean;
  reason?: string;
  activeIssuers?: AccreditedIssuer[];
  revokedIssuers?: string[];
}

export interface QuorumTrustBundleVerificationResult extends TrustBundleVerificationResult {
  verifiedRoots: string[];
}

function bundleSigningBytes(payload: TrustBundlePayload): Uint8Array<ArrayBuffer> {
  return utf8ToBytes(TRUST_BUNDLE_DOMAIN_TAG + canonicalize(payload));
}

function validateBundleStructureAndExpiry(
  payload: TrustBundlePayload,
  now: number,
): string | null {
  if (!payload || typeof payload !== "object") {
    return "Trust bundle payload is missing";
  }
  if (!payload.bundleId || !payload.rootId || !Array.isArray(payload.issuers)) {
    return "Trust bundle payload is missing required fields";
  }
  if (typeof payload.expiresAt !== "number" || typeof payload.issuedAt !== "number") {
    return "Trust bundle timestamps are invalid";
  }
  if (now > payload.expiresAt) {
    return `Trust bundle "${payload.bundleId}" expired at ${payload.expiresAt}`;
  }
  if (payload.issuedAt > now + 300) {
    return `Trust bundle "${payload.bundleId}" issuedAt is in the future`;
  }
  return null;
}

function partitionIssuers(payload: TrustBundlePayload): {
  activeIssuers: AccreditedIssuer[];
  revokedIssuers: string[];
} {
  const revokedSet = new Set<string>(payload.revokedIssuers ?? []);
  for (const issuer of payload.issuers) {
    if (issuer.status === "revoked") {
      revokedSet.add(issuer.iss);
    }
  }
  const activeIssuers = payload.issuers.filter(
    (issuer) => issuer.status === "active" && !revokedSet.has(issuer.iss),
  );
  return {
    activeIssuers,
    revokedIssuers: Array.from(revokedSet),
  };
}

/**
 * Signs a federated TrustBundlePayload with a Root Federation Authority Ed25519 key.
 */
export async function signTrustBundle(
  payload: TrustBundlePayload,
  rootPrivateKey: CryptoKey | string,
  rootPublicKeyBase64Url: string,
): Promise<SignedTrustBundle> {
  const signature = await signEd25519(bundleSigningBytes(payload), rootPrivateKey);
  return {
    payload: structuredClone(payload),
    rootPublicKey: rootPublicKeyBase64Url,
    signature,
  };
}

/**
 * Verifies a signed trust bundle against a pinned Root Federation Authority Ed25519 public key.
 */
export async function verifyTrustBundle(
  bundle: SignedTrustBundle,
  trustedRootPublicKey: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<TrustBundleVerificationResult> {
  if (!bundle || !bundle.payload || !bundle.signature) {
    return { valid: false, reason: "Malformed SignedTrustBundle" };
  }
  if (bundle.rootPublicKey !== trustedRootPublicKey) {
    return { valid: false, reason: "Trust bundle rootPublicKey does not match trusted root key" };
  }
  const structErr = validateBundleStructureAndExpiry(bundle.payload, now);
  if (structErr) {
    return { valid: false, reason: structErr };
  }
  const ok = await verifyEd25519(
    bundleSigningBytes(bundle.payload),
    bundle.signature,
    trustedRootPublicKey,
  );
  if (!ok) {
    return { valid: false, reason: "Trust bundle root Ed25519 signature verification failed" };
  }
  const { activeIssuers, revokedIssuers } = partitionIssuers(bundle.payload);
  return {
    valid: true,
    activeIssuers,
    revokedIssuers,
  };
}

/**
 * Signs a TrustBundlePayload with multiple Root Authorities for decentralized M-of-N quorum trust.
 */
export async function signTrustBundleQuorum(
  payload: TrustBundlePayload,
  signers: Array<{ rootId: string; privateKey: CryptoKey | string; publicKeyBase64Url: string }>,
): Promise<QuorumSignedTrustBundle> {
  const bytes = bundleSigningBytes(payload);
  const signatures: QuorumTrustSignature[] = [];
  for (const signer of signers) {
    const signature = await signEd25519(bytes, signer.privateKey);
    signatures.push({
      rootId: signer.rootId,
      rootPublicKey: signer.publicKeyBase64Url,
      signature,
    });
  }
  return {
    payload: structuredClone(payload),
    signatures,
  };
}

/**
 * Verifies a quorum-signed trust bundle against a map of trusted root authorities (rootId -> Ed25519 pubkey).
 * Requires at least `threshold` distinct trusted roots to have validly signed the bundle.
 */
export async function verifyTrustBundleQuorum(
  bundle: QuorumSignedTrustBundle,
  trustedRoots: Record<string, string>,
  threshold: number,
  now: number = Math.floor(Date.now() / 1000),
): Promise<QuorumTrustBundleVerificationResult> {
  if (!bundle || !bundle.payload || !Array.isArray(bundle.signatures)) {
    return { valid: false, verifiedRoots: [], reason: "Malformed QuorumSignedTrustBundle" };
  }
  if (threshold < 1) {
    return { valid: false, verifiedRoots: [], reason: "Quorum threshold must be >= 1" };
  }
  const structErr = validateBundleStructureAndExpiry(bundle.payload, now);
  if (structErr) {
    return { valid: false, verifiedRoots: [], reason: structErr };
  }

  const bytes = bundleSigningBytes(bundle.payload);
  const verifiedSet = new Set<string>();

  for (const sig of bundle.signatures) {
    const expectedPubKey = trustedRoots[sig.rootId];
    if (!expectedPubKey || sig.rootPublicKey !== expectedPubKey) continue;
    if (verifiedSet.has(sig.rootId)) continue;
    const ok = await verifyEd25519(bytes, sig.signature, expectedPubKey);
    if (ok) {
      verifiedSet.add(sig.rootId);
    }
  }

  const verifiedRoots = Array.from(verifiedSet);
  if (verifiedRoots.length < threshold) {
    return {
      valid: false,
      verifiedRoots,
      reason: `Trust bundle quorum not met: ${verifiedRoots.length}/${threshold} valid trusted root signatures`,
    };
  }

  const { activeIssuers, revokedIssuers } = partitionIssuers(bundle.payload);
  return {
    valid: true,
    verifiedRoots,
    activeIssuers,
    revokedIssuers,
  };
}

/**
 * Federated Root-CA Trust Bundle resolver.
 * Produces `trustedIssuers` maps directly consumable by `verifyAgentRequest` and `withMandateGuard`.
 */
export class TrustFederation {
  static async resolveTrustedIssuers(
    bundle: SignedTrustBundle,
    rootPublicKey: string,
    now?: number,
  ): Promise<Record<string, string>> {
    const verification = await verifyTrustBundle(bundle, rootPublicKey, now);
    if (!verification.valid || !verification.activeIssuers) {
      throw new Error(verification.reason ?? "Trust bundle verification failed");
    }
    const map: Record<string, string> = {};
    for (const issuer of verification.activeIssuers) {
      map[issuer.iss] = issuer.publicKey;
    }
    return map;
  }

  static async resolveTrustedIssuersQuorum(
    bundle: QuorumSignedTrustBundle,
    trustedRoots: Record<string, string>,
    threshold: number,
    now?: number,
  ): Promise<Record<string, string>> {
    const verification = await verifyTrustBundleQuorum(bundle, trustedRoots, threshold, now);
    if (!verification.valid || !verification.activeIssuers) {
      throw new Error(verification.reason ?? "Quorum trust bundle verification failed");
    }
    const map: Record<string, string> = {};
    for (const issuer of verification.activeIssuers) {
      map[issuer.iss] = issuer.publicKey;
    }
    return map;
  }
}
