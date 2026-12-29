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
  | "REVOCATION_UNAVAILABLE"
  /** Child sub-mandate attempted to escalate privileges beyond its parent */
  | "ATTENUATION_VIOLATION"
  /** Sub-delegation chain exceeds allowed maximum depth */
  | "DELEGATION_DEPTH_EXCEEDED"
  /** Delegating agent Ed25519 signature on a sub-mandate failed verification */
  | "INVALID_DELEGATION_SIGNATURE"
  /** Root mandate or an intermediate ancestor sub-mandate has been revoked */
  | "PARENT_MANDATE_REVOKED"
  /** Prompt-injection firewall: request intentHash does not match mandate policy.intentHash */
  | "INTENT_HASH_MISMATCH"
  /** Request arrived outside mandate policy.allowedUtcHours */
  | "TIME_WINDOW_DENIED"
  /** Request amount exceeds policy.stepUpThreshold without a valid fresh human step-up proof */
  | "STEP_UP_REQUIRED"
  /** Request country is missing or outside policy.allowedCountries */
  | "GEO_DENIED"
  /** M-of-N co-signed mandate did not meet required distinct trusted signer quorum */
  | "MULTISIG_QUORUM_NOT_MET"
  /** Request exceeded sliding-window velocity call or spend rate limit */
  | "VELOCITY_LIMIT_EXCEEDED"
  /** Request exceeded the mandate's recurring period budget (day/week/month) */
  | "RECURRING_BUDGET_EXCEEDED"
  /** Cross-currency request could not be converted (missing, expired, untrusted, or incomplete FX rate table) */
  | "FX_RATE_UNAVAILABLE";

export interface UtcHourWindow {
  /** Inclusive UTC start hour (0-23) */
  startHour: number;
  /** Exclusive UTC end hour (0-23); if endHour < startHour, window wraps past midnight; if equal, matches that single hour */
  endHour: number;
}

export interface VelocityLimit {
  /** Sliding window duration in seconds (must be > 0) */
  windowSeconds: number;
  /** Optional maximum number of allowed calls within the sliding window */
  maxCallsPerWindow?: number;
  /** Optional maximum cumulative monetary amount within the sliding window */
  maxAmountPerWindow?: number;
}

export interface VelocityEvent {
  /** Unix timestamp (seconds) of the executed call */
  timestamp: number;
  /** Monetary amount of the executed call (0 for non-monetary calls) */
  amount: number;
}

export type RecurringBudgetPeriod = "day" | "week" | "month";

export interface RecurringBudget {
  /** Exact decimal string cap per period (e.g. "200" or "200.00") */
  amount: string;
  /** ISO-4217 currency code for the recurring cap (e.g. "EUR", "USD") */
  currency: string;
  /** Calendar-aligned UTC reset period */
  period: RecurringBudgetPeriod;
  /** Optional anchor: ISO date ("YYYY-MM-DD") or day-of-month ("1".."31") for monthly resets (defaults to 1st) */
  anchor?: string;
  /** Timezone for calendar alignment (only "UTC" is supported in v0.5.0) */
  timezone?: "UTC";
}

export interface FxPolicy {
  /** Optional allowlist of ISO-4217 currency codes permitted for cross-currency requests */
  allowedCurrencies?: string[];
  /** Optional maximum age in seconds since FxRateTable.issuedAt */
  maxRateAgeSeconds?: number;
}

export interface FxRateTablePayload {
  /** Base ISO-4217 currency code (e.g. "EUR") */
  base: string;
  /** Decimal string exchange rates: 1 base = rates[CCY] units of CCY */
  rates: Record<string, string>;
  /** Unix timestamp (seconds) when the FX rate table was issued */
  issuedAt: number;
  /** Unix timestamp (seconds) after which the FX rate table MUST be rejected */
  expiresAt: number;
  /** Trusted FX issuer identifier */
  issuer: string;
  /** Key identifier for issuer key rotation */
  kid: string;
}

export interface FxRateTable extends FxRateTablePayload {
  /** Signing algorithm ("EdDSA" or "ES256") */
  alg?: "ES256" | "EdDSA";
  /** Base64url signature over canonicalize({ base, rates, issuedAt, expiresAt, issuer, kid }) */
  signature: string;
}

export interface MandatePolicy {
  /** Canonical SHA-256 base64url digest of the human-approved semantic action intent */
  intentHash?: string;
  /** Allowed UTC execution time window */
  allowedUtcHours?: UtcHourWindow;
  /** Monetary amount above which a fresh human-signed stepUpProof is required */
  stepUpThreshold?: number;
  /** Allowed ISO 3166-1 alpha-2 country codes (case-insensitive) */
  allowedCountries?: string[];
  /** Optional sliding-window velocity controls to stop runaway agent loops */
  velocity?: VelocityLimit;
  /** Optional calendar-aligned UTC recurring spend budget (day/week/month) */
  recurringBudget?: RecurringBudget;
  /** Optional multi-currency FX conversion policy */
  fx?: FxPolicy;
}

export interface StepUpProof {
  /** Base64url ES256 signature by the human key over canonical({ mandateJti, nonce, [challengeId, action, target,] amount, amountDecimal?, approvedAt }) */
  humanSignature: string;
  /** Unix timestamp (seconds) when the human approved the step-up */
  approvedAt: number;
  alg: "ES256";
  /** Optional interactive StepUpChallenge ID when created via completeStepUpChallenge() */
  challengeId?: string;
  /** Optional action bound into an interactive StepUpChallenge proof */
  action?: string;
  /** Optional target bound into an interactive StepUpChallenge proof */
  target?: string;
}

export interface MandatePayload {
  /** Protocol version */
  version: "0.1";
  /** Unique Mandate ID (UUID v4) */
  jti: string;
  /** Issuer / Consent Surface identifier (HTTPS URL) that bound the human credential */
  iss: string;
  /** Single verifier audience this mandate is valid for (exact match, no wildcards) */
  aud: string;
  /** Human subject identifier (e.g. "human:alice@example.com" or pairwise "did:mandate:pwh:...") */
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
  /** Optional exact decimal string monetary cap (parsed as integer minor units without floating-point drift) */
  maxAmountDecimal?: string;
  /** Optional ISO-4217 currency code (e.g. "EUR", "USD") */
  currency?: string;
  /** Authorized targets (exact match only; any entry containing "*" is rejected) */
  allowedTargets: string[];
  /** Optional maximum number of requests allowed under this mandate */
  maxCalls?: number;
  /** Optional not-before Unix timestamp in seconds (defaults to iat when omitted) */
  nbf?: number;
  /** Issued-at Unix timestamp in seconds */
  iat: number;
  /** Expiration Unix timestamp in seconds */
  exp: number;
  /** Optional maximum allowed sub-delegation depth (0 forbids sub-delegation) */
  maxDelegationDepth?: number;
  /** Optional prompt-injection policy firewall constraints */
  policy?: MandatePolicy;
  /** Optional URL to query live revocation status */
  revocationUrl?: string;
  /** Optional additional non-sensitive metadata */
  metadata?: Record<string, string | number | boolean>;
}

export interface SubMandatePayload {
  /** Protocol version */
  version: "0.1";
  /** Unique Sub-Mandate ID (UUID v4) */
  jti: string;
  /** JTI of the immediate parent mandate or sub-mandate */
  parentJti: string;
  /** JTI of the root Human Mandate */
  rootJti: string;
  /** Delegation depth: 1 = direct child of root Human Mandate, 2 = grandchild, etc. */
  depth: number;
  /** Single verifier audience — MUST equal parent aud */
  aud: string;
  /** Human subject — MUST equal parent sub */
  sub: string;
  /** Base64url-encoded SPKI Ed25519 public key of the delegating agent */
  delegatorPublicKey: string;
  /** Base64url-encoded SPKI Ed25519 public key of the specialist sub-agent */
  delegatePublicKey: string;
  /** Attenuated scopes (strict subset of parent scopes, no wildcards) */
  scopes: string[];
  /** Attenuated targets (strict subset of parent allowedTargets, no wildcards) */
  allowedTargets: string[];
  /** Optional attenuated cumulative monetary cap (<= parent maxAmount) */
  maxAmount?: number;
  /** Optional exact decimal string attenuated cap */
  maxAmountDecimal?: string;
  /** Optional ISO-4217 currency code (must match parent currency) */
  currency?: string;
  /** Optional attenuated max calls (<= parent maxCalls) */
  maxCalls?: number;
  /** Not-before Unix timestamp in seconds (>= parent nbf/iat) */
  nbf: number;
  /** Issued-at Unix timestamp in seconds */
  iat: number;
  /** Expiration Unix timestamp in seconds (<= parent exp) */
  exp: number;
  /** Optional attenuated policy constraints */
  policy?: MandatePolicy;
  /** Optional additional non-sensitive metadata */
  metadata?: Record<string, string | number | boolean>;
}

export interface SignedSubMandate {
  payload: SubMandatePayload;
  /** Base64url-encoded Ed25519 signature by delegatorPublicKey over canonical JSON of payload */
  delegatorSignature: string;
  alg: "EdDSA";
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
  /** HTTP method or "MCP" */
  method: string;
  /** Target endpoint or MCP URI (e.g. "https://api.merchant.example/pay" or "mcp://billing/charge") */
  target: string;
  /** Action / scope being requested (e.g. "payments:create") */
  action: string;
  /** Optional monetary amount requested in this call */
  amount?: number;
  /** Optional exact decimal string monetary amount (parsed as integer minor units) */
  amountDecimal?: string;
  /** Optional ISO-4217 currency code */
  currency?: string;
  /** Request timestamp in Unix seconds */
  timestamp: number;
  /** Unique per-request replay-protection nonce */
  nonce: string;
  /** Mandate (or leaf SubMandate) JTI this request invokes */
  mandateJti: string;
  /** Optional SHA-256 base64url hash of the request body/arguments */
  bodyHash?: string;
  /** Optional canonical intent hash for prompt-injection policy firewall */
  intentHash?: string;
  /** Optional flag indicating human step-up approval was obtained */
  stepUpApproved?: boolean;
  /** Optional human-signed fresh step-up proof */
  stepUpProof?: StepUpProof;
  /** Optional ISO 3166-1 alpha-2 country code */
  country?: string;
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
  /** Delegation depth when executed via a sub-delegation chain (0 = direct root mandate) */
  delegationDepth?: number;
  /** Ordered list of JTIs in the verified delegation chain [rootJti, ...subJtis] */
  chainJtis?: string[];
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
  /** Optional sliding-window velocity event reader (returns events with timestamp >= sinceTimestamp) */
  getVelocityEvents?(jti: string, sinceTimestamp: number): Promise<VelocityEvent[]> | VelocityEvent[];
  /** Optional sliding-window velocity event writer */
  recordVelocityEvent?(jti: string, event: VelocityEvent, pruneBeforeTimestamp?: number): Promise<void> | void;
  /** Optional per-period recurring budget usage reader */
  getPeriodUsage?(jti: string, periodKey: string): Promise<MandateUsage> | MandateUsage;
  /** Optional per-period recurring budget usage writer */
  recordPeriodUsage?(
    jti: string,
    periodKey: string,
    amountDelta: number,
    callsDelta: number,
  ): Promise<MandateUsage> | MandateUsage;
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
  /** Optional ordered chain of sub-delegations [depth 1, depth 2, ...] */
  subMandates?: SignedSubMandate[];
  /** Maximum permitted delegation depth (default: 3) */
  maxDelegationDepth?: number;
  store?: MandateStateStore;
  /** Override current Unix time in seconds (useful for deterministic tests) */
  now?: number;
  /** Maximum allowed clock skew for request.payload.timestamp in seconds (default: 300) */
  maxTimestampSkewSeconds?: number;
  /** Maximum allowed age of a stepUpProof in seconds (default: 300) */
  maxStepUpAgeSeconds?: number;
  /** Optional expected target to cross-check against agentRequest.payload.target */
  expectedTarget?: string;
  /** Optional expected action/scope to cross-check against agentRequest.payload.action */
  expectedAction?: string;
  /** Optional expected amount to cross-check against agentRequest.payload.amount */
  expectedAmount?: number;
  /** Optional expected currency to cross-check against agentRequest.payload.currency */
  expectedCurrency?: string;
  /** Optional server-observed ISO-2 country code for policy.allowedCountries enforcement */
  expectedCountry?: string;
  /**
   * Optional live server-observed tool/request arguments. When provided alongside
   * mandate.payload.policy.intentHash, the verifier recomputes computeIntentHash()
   * directly from these live arguments and rejects with INTENT_HASH_MISMATCH on any tampering.
   */
  expectedIntentParams?: Record<string, unknown>;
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
  /** Optional signed FX rate table for cross-currency mandate limits */
  fxRateTable?: FxRateTable;
  /**
   * Trusted FX issuers: maps FX issuer -> public key (base64url SPKI or PEM),
   * or FX issuer -> { [kid]: publicKey }.
   */
  trustedFxIssuers?: Record<string, string | Record<string, string>>;
}

export interface VerifyAgentRequestResult {
  valid: boolean;
  decision: "ALLOW" | "DENY";
  errorCode?: MandateErrorCode;
  reason?: string;
  usage?: MandateUsage;
  remainingBudget?: number;
  receipt?: SignedExecutionReceipt;
  /** Delegation depth of the verified mandate (0 = direct root human mandate) */
  delegationDepth?: number;
  /** Public key of the effective executing agent (leaf delegate in a chain) */
  effectiveAgentPublicKey?: string;
  /** Ordered chain of JTIs [rootJti, ...subMandateJtis] */
  chainJtis?: string[];
}
