export type Currency = "EUR" | "USD" | "GBP";

export type PassTheme = "travel" | "shopping" | "readonly" | "custom";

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

export interface MandatePayload {
  version: "0.5.0" | "0.6.0";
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
}

export interface PublicMandateSnapshot {
  version: "0.5.0" | "0.6.0";
  kind: "mandate_snapshot";
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: WebAuthnAssertionData;
  shared_at: string;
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
  | "USER_DECLINED";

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
  scenario: "normal" | "step_up" | "scam" | "custom";
  created_at: string;
  status: "pending" | "approved" | "blocked";
  resolved_reason?: ReasonCode;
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
}

export interface PublicWalletBackup {
  format: "mandate-wallet-backup";
  version: "0.5.0" | "0.6.0";
  exported_at: string;
  note: "Public wallet data and receipts only. Private signing keys never leave the device.";
  identity: WalletIdentity | null;
  passes: WalletPass[];
  receipts: ReceiptEntry[];
}
