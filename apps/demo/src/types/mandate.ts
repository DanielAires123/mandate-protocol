import type { VerifiedWebAuthnProof } from "../crypto/webauthnPasskey";

export type MandateScope =
  | "purchase"
  | "travel:book_flight"
  | "payments:create"
  | "infra:read_logs"
  | "crm:read"
  | "crm:write"
  | "email:draft";

export type CurrencyCode = "EUR" | "USD" | "GBP" | "CHF" | "JPY";

export type RecurringPeriod = "daily" | "weekly" | "monthly";

export interface RecurringBudgetConfig {
  period: RecurringPeriod;
  reset_label: string;
  period_start_at: string;
  next_reset_at: string;
}

export type AuthMethod = "ecdsa-p256-local" | "webauthn-passkey";

export type MandateStatus = "ACTIVE" | "REVOKED" | "EXPIRED";

export type ReasonCode =
  | "OK"
  | "INVALID_HUMAN_SIGNATURE"
  | "INVALID_SIGNATURE"
  | "REPLAY_DETECTED"
  | "MANDATE_REVOKED"
  | "MANDATE_EXPIRED"
  | "SCOPE_DENIED"
  | "AMOUNT_EXCEEDED"
  | "STEP_UP_REQUIRED"
  | "ATTENUATION_VIOLATION"
  | "TARGET_DENIED"
  | "INTENT_HASH_MISMATCH";

export interface MandatePayload {
  version: "0.1" | "0.1.20" | "0.2.0" | "0.5.0";
  mandate_id: string;
  issuer_auth_method: AuthMethod;
  issuer_key_thumbprint: string;
  issuer_public_jwk: JsonWebKey;
  webauthn_credential_id?: string;
  agent_name: string;
  agent_key_thumbprint: string;
  agent_public_jwk: JsonWebKey;
  scopes: MandateScope[];
  max_spend_cents: number;
  step_up_threshold_cents?: number;
  target_audience?: string;
  max_calls?: number;
  recurring_budget?: RecurringBudgetConfig;
  currency: CurrencyCode;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface DemoProvenanceInfo {
  kind: "verified_live" | "passkey_signed" | "local_key_fallback" | "scripted_example" | "practice_sample" | "wallet_sync";
  label: string;
  explanation: string;
  algorithm?: string;
  key_id?: string;
  hash?: string;
  verified_ms?: number;
}

export interface SignedMandate {
  dataSpace?: "real" | "practice";
  provenance?: DemoProvenanceInfo;
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: {
    credential_id: string;
    authenticator_data: string;
    client_data_json: string;
    signature: string;
    proof?: VerifiedWebAuthnProof;
  };
  /** In-memory runtime tracking , not part of the signed payload */
  runtime: {
    agentPrivateKey: CryptoKey;
    spent_cents: number;
    revoked_at: string | null;
    period_reset_at?: string;
  };
}

/** Public-only shareable mandate snapshot . NEVER contains private keys or runtime state */
export interface PublicMandateSnapshot {
  version: "0.1.20" | "0.2.0" | "0.5.0";
  kind: "mandate_snapshot";
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: SignedMandate["webauthn_assertion"];
  shared_at: string;
}

export interface StepUpChallenge {
  challenge_id: string;
  mandate_id: string;
  request_id: string;
  action_scope: string;
  amount_cents: number;
  threshold_cents: number;
  currency: CurrencyCode;
  original_amount_cents?: number;
  original_currency?: CurrencyCode;
  fx_rate?: number;
  target: string;
  description: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
}

export interface SignedStepUpApproval {
  challenge: StepUpChallenge;
  human_key_thumbprint: string;
  human_signature: string;
  approved_at: string;
  approval_mode?: "webauthn-passkey" | "simulated-local";
  webauthn_proof?: VerifiedWebAuthnProof;
}

export interface SubMandatePayload {
  version: "0.1.20" | "0.2.0" | "0.5.0";
  mandate_id: string;
  parent_mandate_id: string;
  depth: number;
  max_depth: number;
  delegator_agent_name: string;
  delegator_key_thumbprint: string;
  delegator_public_jwk: JsonWebKey;
  sub_agent_name: string;
  sub_agent_key_thumbprint: string;
  sub_agent_public_jwk: JsonWebKey;
  scopes: string[];
  max_spend_cents: number;
  currency: CurrencyCode;
  audience: string;
  pairwise_sub: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface SignedSubMandate {
  payload: SubMandatePayload;
  parent_agent_signature: string;
  runtime: {
    subAgentPrivateKey: CryptoKey;
    spent_cents: number;
    revoked_at: string | null;
  };
}

export interface ActionRequestPayload {
  request_id: string;
  mandate_id: string;
  action_scope: string;
  amount_cents: number;
  currency: CurrencyCode;
  target: string;
  description: string;
  timestamp: string;
  nonce: string;
  intent_hash?: string;
}

export interface SignedActionRequest {
  payload: ActionRequestPayload;
  agent_signature: string;
  /** True if the simulator intentionally mutated payload after signing */
  simulated_tamper?: boolean;
  /** True if the simulator intentionally reused a previous nonce */
  simulated_replay?: boolean;
}

export interface VerificationStep {
  id:
    | "HUMAN_MANDATE_SIGNATURE"
    | "DELEGATION_CHAIN_SIGNATURE"
    | "ATTENUATION_INVARIANT_CHECK"
    | "AGENT_REQUEST_SIGNATURE"
    | "INTENT_HASH_CHECK"
    | "TARGET_POLICY_CHECK"
    | "NONCE_REPLAY_CHECK"
    | "REVOCATION_CHECK"
    | "TTL_EXPIRY_CHECK"
    | "SCOPE_POLICY_CHECK"
    | "SPEND_BUDGET_CHECK"
    | "STEP_UP_THRESHOLD_CHECK";
  label: string;
  status: "PASS" | "FAIL" | "SKIPPED";
  detail: string;
  duration_ms: number;
}

export interface ExecutionReceiptPayload {
  version: "0.1" | "0.1.20" | "0.2.0" | "0.5.0";
  receipt_id: string;
  decision: "ALLOWED" | "BLOCKED";
  reason_code: ReasonCode;
  mandate_id: string;
  parent_mandate_id?: string;
  request_id: string;
  agent_name: string;
  action_scope: string;
  /** Amount settled in the pass currency (e.g. EUR) */
  amount_cents: number;
  currency: CurrencyCode;
  /** If cross-currency, original charge amount & currency before demo FX conversion */
  original_amount_cents?: number;
  original_currency?: CurrencyCode;
  fx_rate?: number;
  remaining_budget_cents: number;
  request_nonce: string;
  pairwise_sub?: string;
  step_up_challenge_id?: string;
  verified_at: string;
  total_duration_ms: number;
  checks: VerificationStep[];
}

export interface SignedExecutionReceipt {
  payload: ExecutionReceiptPayload;
  verifier_key_thumbprint: string;
  verifier_public_jwk?: JsonWebKey;
  verifier_signature: string;
  receipt_signature_valid?: boolean;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  mandate_id: string;
  agent_name: string;
  action_scope: string;
  amount_cents: number;
  description: string;
  decision: "ALLOWED" | "BLOCKED";
  reason_code: ReasonCode;
  receipt: SignedExecutionReceipt;
  simulated_tamper?: boolean;
  simulated_replay?: boolean;
}

export type LedgerSource = "wallet" | "sandbox" | "delegation-dag" | "red-team-lab" | "verifier-api";

export interface HashChainLedgerEntry {
  dataSpace?: "real" | "practice";
  provenance?: DemoProvenanceInfo;
  index: number;
  prevHash: string;
  entryHash: string;
  source: LedgerSource;
  timestamp: string;
  receipt: SignedExecutionReceipt;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenIndex: number | null;
  reason: string;
  expectedHash?: string;
  actualHash?: string;
}

export interface LiveWirePacket {
  id: string;
  capturedAt: string;
  source: LedgerSource;
  decision: "ALLOWED" | "BLOCKED";
  reasonCode: ReasonCode;
  mcpJsonRpc: Record<string, unknown>;
  httpHeaders: Record<string, string>;
}

export interface RevocationWebhookEvent {
  id: string;
  event: "mandate.revoked";
  mandate_id: string;
  agent_name: string;
  revoked_at: string;
  issuer_key_thumbprint: string;
  webhook_signature: string;
  source: "local-kill-switch" | "verifier-api-sse";
  delivery_status: "VERIFIED";
}
