export type MandateScope = "purchase" | "crm:read" | "crm:write" | "email:draft";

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
  | "AMOUNT_EXCEEDED";

export interface MandatePayload {
  version: "0.1";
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
  currency: "EUR";
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface SignedMandate {
  payload: MandatePayload;
  human_signature: string;
  webauthn_assertion?: {
    credential_id: string;
    authenticator_data: string;
    client_data_json: string;
    signature: string;
  };
  /** In-memory runtime tracking (not part of the signed payload) */
  runtime: {
    agentPrivateKey: CryptoKey;
    spent_cents: number;
    revoked_at: string | null;
  };
}

export interface ActionRequestPayload {
  request_id: string;
  mandate_id: string;
  action_scope: string;
  amount_cents: number;
  currency: "EUR";
  target: string;
  description: string;
  timestamp: string;
  nonce: string;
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
    | "AGENT_REQUEST_SIGNATURE"
    | "NONCE_REPLAY_CHECK"
    | "REVOCATION_CHECK"
    | "TTL_EXPIRY_CHECK"
    | "SCOPE_POLICY_CHECK"
    | "SPEND_BUDGET_CHECK";
  label: string;
  status: "PASS" | "FAIL" | "SKIPPED";
  detail: string;
  duration_ms: number;
}

export interface ExecutionReceiptPayload {
  version: "0.1";
  receipt_id: string;
  decision: "ALLOWED" | "BLOCKED";
  reason_code: ReasonCode;
  mandate_id: string;
  request_id: string;
  agent_name: string;
  action_scope: string;
  amount_cents: number;
  currency: "EUR";
  remaining_budget_cents: number;
  request_nonce: string;
  verified_at: string;
  total_duration_ms: number;
  checks: VerificationStep[];
}

export interface SignedExecutionReceipt {
  payload: ExecutionReceiptPayload;
  verifier_key_thumbprint: string;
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
