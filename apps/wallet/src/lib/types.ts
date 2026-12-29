export type Currency = "EUR" | "USD" | "GBP";

export type PassTheme = "travel" | "shopping" | "readonly" | "custom";

export type DataSpace = "real" | "practice";

export type ProvenanceKind =
  | "verified_live"
  | "passkey_signed"
  | "local_key_fallback"
  | "scripted_example"
  | "practice_sample";

export interface ProvenanceInfo {
  kind: ProvenanceKind;
  label: string;
  explanation: string;
  algorithm?: string;
  key_id?: string;
  hash?: string;
  verified_ms?: number;
}

export type PassScope =
  | "purchase"
  | "travel:book_flight"
  | "payments:create"
  | "email:draft"
  | "crm:read"
  | "infra:read_logs";

export type AuthMode = "passkey" | "demo";

export interface OneTimeBudgetSchedule {
  kind: "one_time";
}

export interface RecurringMonthlyBudgetSchedule {
  kind: "recurring_monthly";
  /** Day of month (1..28) when the budget resets */
  reset_day: number;
}

export type BudgetSchedule = OneTimeBudgetSchedule | RecurringMonthlyBudgetSchedule;

export interface WalletIdentity {
  id: string;
  label: string;
  thumbprint: string;
  public_jwk: JsonWebKey;
  auth_mode: AuthMode;
  passkey_credential_id?: string;
  passkey_rp_id?: string;
  created_at: string;
}

export interface WebAuthnAssertionData {
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
  challenge_sha256: string;
}

export interface ExportedAgentKey {
  kind: "mandate_agent_key";
  version: "0.7.0";
  alg: "ES256";
  thumbprint: string;
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
  createdAt: string;
}

export interface MandatePayload {
  version: "0.5.0" | "0.6.0" | "0.7.0";
  mandate_id: string;
  issuer_auth_method: "webauthn-passkey" | "ecdsa-p256-local";
  issuer_key_thumbprint: string;
  issuer_public_jwk: JsonWebKey;
  webauthn_credential_id?: string;
  agent_name: string;
  agent_key_thumbprint: string;
  agent_public_jwk: JsonWebKey;
  scopes: PassScope[];
  max_spend_cents: number;
  step_up_threshold_cents?: number;
  currency: Currency;
  budget_schedule: BudgetSchedule;
  allowed_stores: string[];
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface WalletPass {
  id: string;
  theme: PassTheme;
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: WebAuthnAssertionData;
  spent_cents: number;
  /** Tracks which monthly reset period spent_cents belongs to (e.g. "2026-12") */
  budget_period_key: string;
  frozen: boolean;
  frozen_at: string | null;
  created_at: string;
  data_space?: DataSpace;
  provenance?: ProvenanceInfo;
}

export interface PublicMandateSnapshot {
  version: "0.5.0" | "0.6.0" | "0.7.0";
  kind: "mandate_snapshot";
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: WebAuthnAssertionData;
  shared_at: string;
}

export interface WalletAgentRequestPayload {
  version: string;
  mandate_id: string;
  request_id: string;
  nonce: string;
  timestamp: string;
  action: string;
  amount_cents: number;
  currency: string;
  target: string;
  description: string;
  agent_key_thumbprint: string;
  intent_hash: string;
}

export interface SignedWalletAgentRequest {
  version: string;
  kind: "mandate_agent_request";
  alg: "ES256";
  payload: WalletAgentRequestPayload;
  agent_public_jwk: JsonWebKey;
  agent_signature: string;
}

export type ReasonCode =
  | "OK"
  | "PASS_FROZEN"
  | "PASS_EXPIRED"
  | "SCOPE_DENIED"
  | "STORE_NOT_ALLOWED"
  | "BUDGET_EXCEEDED"
  | "STEP_UP_REQUIRED"
  | "CURRENCY_MISMATCH"
  | "USER_DECLINED"
  | "INVALID_SIGNATURE"
  | "INVALID_PASS_SIGNATURE"
  | "AGENT_KEY_MISMATCH"
  | "INTENT_HASH_MISMATCH"
  | "MANDATE_ID_MISMATCH"
  | "NONCE_REPLAY";

export interface PendingRequest {
  id: string;
  pass_id: string;
  agent_name: string;
  merchant: string;
  merchant_domain: string;
  scope: PassScope;
  amount_cents: number;
  currency: Currency;
  description: string;
  scenario: "normal" | "step_up" | "scam" | "custom" | "real_agent";
  created_at: string;
  status: "pending" | "approved" | "blocked";
  resolved_reason?: ReasonCode;
  data_space?: DataSpace;
  provenance?: ProvenanceInfo;
  signed_request?: SignedWalletAgentRequest;
}

export interface ReceiptEntry {
  index: number;
  receipt_id: string;
  timestamp: string;
  pass_id: string;
  agent_name: string;
  merchant: string;
  scope: PassScope;
  amount_cents: number;
  currency: Currency;
  decision: "ALLOW" | "DENY";
  reason_code: ReasonCode;
  plain_summary: string;
  detail: string;
  step_up_used: boolean;
  prev_hash: string;
  entry_hash: string;
  human_signature?: string;
  webauthn_credential_id?: string;
  data_space?: DataSpace;
  provenance?: ProvenanceInfo;
}

export interface PublicWalletBackup {
  format: "mandate-wallet-backup";
  version: "0.5.0" | "0.6.0" | "0.7.0";
  exported_at: string;
  note: "Public wallet data and receipts only. Private signing keys never leave the device.";
  data_space?: DataSpace;
  identity: WalletIdentity | null;
  passes: WalletPass[];
  receipts: ReceiptEntry[];
}
