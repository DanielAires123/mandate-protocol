export type MandateErrorCode =
  | "MANDATE_MISSING"
  | "MANDATE_MALFORMED"
  | "INVALID_HUMAN_SIGNATURE"
  | "INVALID_AGENT_SIGNATURE"
  | "KEY_BINDING_MISMATCH"
  | "MANDATE_EXPIRED"
  | "MANDATE_NOT_YET_VALID"
  | "SCOPE_DENIED"
  | "TARGET_DENIED"
  | "CURRENCY_MISMATCH"
  | "AMOUNT_EXCEEDED"
  | "MAX_CALLS_EXCEEDED"
  | "REPLAY_DETECTED"
  | "TIMESTAMP_SKEW"
  | "MANDATE_REVOKED"
  | "REVOCATION_CHECK_FAILED"
  /** Embedded human key is not bound to the subject by a trusted issuer or an explicit trusted-key entry */
  | "UNTRUSTED_HUMAN_KEY"
  /** Mandate is structurally invalid or contains forbidden wildcards */
  | "INVALID_MANDATE"
  /** Mandate audience does not match this verifier (or verifier audience not configured) */
  | "AUDIENCE_MISMATCH"
  /** Revocation status could not be determined; verification fails closed */
  | "REVOCATION_UNAVAILABLE";

export interface MandatePayload {
  /** Protocol version */
  version: "0.1";
  /** Unique Mandate ID (UUID v4) */
  jti: string;
  /** Issuer / Consent Surface identifier (HTTPS URL) that bound the human credential */
  iss: string;
  /** Single verifier audience this mandate is valid for (exact match, no wildcards) */
  aud: string;
  /** Human subject identifier (e.g. "human:alice@example.com" or DID) */
  sub: string;
  /**
   * Base64url-encoded SPKI ECDSA P-256 public key of the authorizing human.
   * UNTRUSTED on its own: verifiers only accept it if it matches an issuer-signed
   * credential binding or an explicitly configured trustedHumanKeys entry.
   */
  humanPublicKey: string;
  /** Base64url-encoded SPKI Ed25519 public key of the delegated agent */
  agentPublicKey: string;
  /** Authorized action scopes (exact match only; wildcards such as "*" or "payments:*" are rejected) */
  scopes: string[];
  /** Optional cumulative monetary cap for this mandate */
  maxAmount?: number;
  /** Optional ISO-4217 currency code (e.g. "EUR", "USD") */
  currency?: string;
  /** Authorized targets (exact match only; any entry containing "*" is rejected) */
  allowedTargets: string[];
  /** Optional maximum number of requests allowed under this mandate */
  maxCalls?: number;
  /** Issued-at Unix timestamp in seconds */
  iat: number;
  /** Expiration Unix timestamp in seconds */
  exp: number;
  /** Optional URL to query live revocation status */
  revocationUrl?: string;
  /** Optional additional non-sensitive metadata */
  metadata?: Record<string, string | number | boolean>;
}

export interface WebAuthnAssertionProof {
  /** Base64url-encoded WebAuthn authenticatorData */
  authenticatorData: string;
  /** Base64url-encoded WebAuthn clientDataJSON */
  clientDataJSON: string;
  /** Base64url-encoded ECDSA P-256 signature (ASN.1 DER or raw 64-byte P1363) */
  signature: string;
}

export interface HumanCredentialBindingPayload {
  version: "0.1";
  /** Issuer that registered the human credential */
  iss: string;
  /** Human subject the credential belongs to */
  sub: string;
  /** Base64url SPKI (or PEM) ECDSA P-256 public key bound to sub */
  humanPublicKey: string;
  /** Binding issuance time (Unix seconds) */
  iat: number;
  /** Optional binding expiry (Unix seconds) */
  exp?: number;
}

/** Issuer-signed (Ed25519) statement binding a human public key to (iss, sub). */
export interface HumanCredentialBinding {
  payload: HumanCredentialBindingPayload;
  /** Base64url Ed25519 signature by the issuer over canonicalize(payload) */
  issuerSignature: string;
  alg: "EdDSA";
}

export interface SignedMandate {
  payload: MandatePayload;
  /** Optional issuer-signed credential binding for payload.humanPublicKey */
  humanCredentialBinding?: HumanCredentialBinding;
  /** Base64url-encoded ES256 signature over canonical JSON of payload (empty when using webauthn assertion) */
  humanSignature: string;
  alg: "ES256";
  /** Optional WebAuthn Passkey assertion proving human presence/verification */
  webauthn?: WebAuthnAssertionProof;
}

export interface AgentRequestPayload {
  /** HTTP method or protocol verb (e.g. "POST", "MCP_TOOL") */
  method: string;
  /** Target endpoint or MCP URI (e.g. "https://api.merchant.example/pay" or "mcp://billing/charge") */
  target: string;
  /** Action / scope being requested (e.g. "payments:create") */
  action: string;
  /** Optional monetary amount requested in this call */
  amount?: number;
  /** Optional ISO-4217 currency code */
  currency?: string;
  /** Request timestamp in Unix seconds */
  timestamp: number;
  /** Unique per-request replay-protection nonce */
  nonce: string;
  /** Mandate JTI this request invokes */
  mandateJti: string;
  /** Optional SHA-256 base64url hash of the request body/arguments */
  bodyHash?: string;
}

export interface SignedAgentRequest {
  payload: AgentRequestPayload;
  /** Base64url-encoded SPKI Ed25519 public key of the signing agent */
  agentPublicKey: string;
  /** Base64url-encoded Ed25519 signature over canonical JSON of payload */
  agentSignature: string;
  alg: "EdDSA";
}

export interface ExecutionReceiptPayload {
  receiptId: string;
  version: "0.1";
  decision: "ALLOW" | "DENY";
  errorCode?: MandateErrorCode;
  reason?: string;
  mandateJti: string | null;
  humanSub: string | null;
  agentPublicKey: string | null;
  action: string;
  target: string;
  amount?: number;
  currency?: string;
  cumulativeSpend?: number;
  remainingBudget?: number;
  callCount?: number;
  requestNonce: string | null;
  mandateHash: string | null;
  requestHash: string | null;
  verifiedAt: number;
  verifierId: string;
}

export interface SignedExecutionReceipt {
  payload: ExecutionReceiptPayload;
  verifierPublicKey: string;
  verifierSignature: string;
  alg: "EdDSA";
}

export interface RevocationRecord {
  jti: string;
  revokedAt: number;
  reason?: string;
  revokedBy?: string;
}

export interface MandateUsage {
  spent: number;
  calls: number;
  lastUsedAt?: number;
}

export interface MandateStateStore {
  isRevoked(jti: string): Promise<boolean> | boolean;
  revoke(jti: string, reason?: string, revokedBy?: string): Promise<RevocationRecord> | RevocationRecord;
  getRevocationInfo(jti: string): Promise<RevocationRecord | null> | RevocationRecord | null;
  hasSeenNonce(jti: string, nonce: string): Promise<boolean> | boolean;
  recordNonce(jti: string, nonce: string, ttlSeconds?: number): Promise<void> | void;
  getUsage(jti: string): Promise<MandateUsage> | MandateUsage;
  recordUsage(jti: string, amountDelta: number, callsDelta: number): Promise<MandateUsage> | MandateUsage;
}

export interface KeyPairBundle {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyBase64Url: string;
  privateKeyBase64Url: string;
  alg: "ES256" | "EdDSA";
}

export interface WebAuthnVerifyOptions {
  expectedRpId?: string;
  expectedOrigin?: string;
  requireUserVerification?: boolean;
}

export interface VerifyAgentRequestOptions {
  mandate: SignedMandate | null | undefined;
  agentRequest: SignedAgentRequest | null | undefined;
  store?: MandateStateStore;
  /** Override current Unix time in seconds (useful for deterministic tests) */
  now?: number;
  /** Maximum allowed clock skew for request.payload.timestamp in seconds (default: 300) */
  maxTimestampSkewSeconds?: number;
  /** Optional expected target to cross-check against agentRequest.payload.target */
  expectedTarget?: string;
  /** Optional expected action/scope to cross-check against agentRequest.payload.action */
  expectedAction?: string;
  /** Optional expected amount to cross-check against agentRequest.payload.amount */
  expectedAmount?: number;
  /** Optional expected currency to cross-check against agentRequest.payload.currency */
  expectedCurrency?: string;
  /**
   * Explicitly trusted human keys: maps mandate `sub` -> P-256 public key
   * (base64url SPKI or PEM). The embedded humanPublicKey must match.
   */
  trustedHumanKeys?: Record<string, string>;
  /**
   * Trusted issuers: maps issuer `iss` -> issuer Ed25519 public key
   * (base64url SPKI). Used to verify `mandate.humanCredentialBinding`.
   */
  trustedIssuers?: Record<string, string>;
  /**
   * This verifier's own audience identifier. REQUIRED: verification fails closed
   * with AUDIENCE_MISMATCH if omitted or if mandate.aud differs.
   */
  expectedAudience?: string;
  /** Optional remote revocation checker for mandate.payload.revocationUrl */
  checkRemoteRevocation?: (url: string, jti: string) => Promise<boolean>;
  /**
   * DANGEROUS: if true, a failing remote revocation checker does not deny the request.
   * Default false (fail closed with REVOCATION_UNAVAILABLE).
   */
  allowRevocationFailOpen?: boolean;
  /** Optional WebAuthn verification constraints when mandate uses Passkey proof */
  webauthnOptions?: WebAuthnVerifyOptions;
  /** If provided, automatically issues a signed cryptographic execution receipt */
  verifierKeyPair?: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">;
  /** Identifier of the verifier issuing the receipt */
  verifierId?: string;
}

export interface VerifyAgentRequestResult {
  valid: boolean;
  decision: "ALLOW" | "DENY";
  errorCode?: MandateErrorCode;
  reason?: string;
  usage?: MandateUsage;
  remainingBudget?: number;
  receipt?: SignedExecutionReceipt;
}
