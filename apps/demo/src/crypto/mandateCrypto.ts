import type {
  ActionRequestPayload,
  AuthMethod,
  CurrencyCode,
  ExecutionReceiptPayload,
  MandatePayload,
  MandateScope,
  ReasonCode,
  RecurringPeriod,
  RevocationWebhookEvent,
  SignedActionRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedStepUpApproval,
  StepUpChallenge,
  VerificationStep,
} from "../types/mandate";
import {
  buildRecurringBudget,
  convertCurrencyConservative,
  formatMoney,
} from "../utils/budgetFx";
import type {
  StoredPasskeyCredential,
  WebAuthnAssertionEnvelope,
} from "./webauthnPasskey";

const encoder = new TextEncoder();

export function toBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(base64url: string): Uint8Array<ArrayBuffer> {
  const padded = base64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((base64url.length + 3) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Deterministic RFC-8785-style canonical JSON serialization */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
}

export function randomId(prefix: string): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `${prefix}_${toBase64Url(bytes)}`;
}

export function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function sha256Base64Url(input: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toBase64Url(digest);
}

export async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const canonicalJwk = canonicalize({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const hash = await sha256Base64Url(canonicalJwk);
  return `sha256:${hash.slice(0, 16)}`;
}

export async function generateEcdsaKeyPair(): Promise<{
  keyPair: CryptoKeyPair;
  publicJwk: JsonWebKey;
  thumbprint: string;
}> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return { keyPair, publicJwk, thumbprint };
}

export async function signCanonicalPayload(privateKey: CryptoKey, payload: unknown): Promise<string> {
  const data = encoder.encode(canonicalize(payload));
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    data
  );
  return toBase64Url(sig);
}

export async function verifyCanonicalPayload(
  publicJwk: JsonWebKey,
  payload: unknown,
  signatureB64Url: string
): Promise<boolean> {
  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const data = encoder.encode(canonicalize(payload));
    const sigBytes = fromBase64Url(signatureB64Url);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      publicKey,
      sigBytes,
      data
    );
  } catch {
    return false;
  }
}

export interface PasskeyRegistration {
  credentialId: string;
  rawId: Uint8Array<ArrayBuffer>;
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials &&
    typeof PublicKeyCredential !== "undefined"
  );
}

export interface IssueMandateInput {
  agentName: string;
  scopes: MandateScope[];
  maxSpendCents: number;
  stepUpThresholdCents?: number;
  targetAudience?: string;
  maxCalls?: number;
  ttlMinutes: number;
  recurringPeriod?: RecurringPeriod | null;
  authMethod: AuthMethod;
  humanKey: {
    keyPair: CryptoKeyPair;
    publicJwk: JsonWebKey;
    thumbprint: string;
  };
  passkey?: PasskeyRegistration | null;
  passkeyCredential?: StoredPasskeyCredential | null;
  webauthnEnvelope?: WebAuthnAssertionEnvelope | null;
}

/** Creates a fresh agent ECDSA P-256 keypair, embeds its public JWK in the mandate, and signs with the human key (and optionally verified WebAuthn Passkey). */
export async function issueSignedMandate(input: IssueMandateInput): Promise<SignedMandate> {
  const agentKey = await generateEcdsaKeyPair();
  const now = new Date();
  const recurringBudget = input.recurringPeriod
    ? buildRecurringBudget(input.recurringPeriod, now)
    : undefined;
  const expires = recurringBudget
    ? new Date(Math.max(now.getTime() + input.ttlMinutes * 60 * 1000, Date.parse(recurringBudget.next_reset_at)))
    : new Date(now.getTime() + input.ttlMinutes * 60 * 1000);

  const webauthnCredId =
    input.webauthnEnvelope?.credential_id ??
    input.passkeyCredential?.credentialId ??
    input.passkey?.credentialId;

  const payload: MandatePayload = {
    version: "0.5.0",
    mandate_id: randomId("mnd"),
    issuer_auth_method: input.webauthnEnvelope ? "webauthn-passkey" : input.authMethod,
    issuer_key_thumbprint: input.humanKey.thumbprint,
    issuer_public_jwk: input.humanKey.publicJwk,
    webauthn_credential_id:
      input.webauthnEnvelope || input.authMethod === "webauthn-passkey"
        ? webauthnCredId
        : undefined,
    agent_name: input.agentName.trim() || "autonomous-agent-v1",
    agent_key_thumbprint: agentKey.thumbprint,
    agent_public_jwk: agentKey.publicJwk,
    scopes: [...input.scopes],
    max_spend_cents: input.maxSpendCents,
    ...(typeof input.stepUpThresholdCents === "number" && input.stepUpThresholdCents > 0
      ? { step_up_threshold_cents: input.stepUpThresholdCents }
      : {}),
    ...(input.targetAudience ? { target_audience: input.targetAudience } : {}),
    ...(typeof input.maxCalls === "number" && input.maxCalls > 0 ? { max_calls: input.maxCalls } : {}),
    ...(recurringBudget ? { recurring_budget: recurringBudget } : {}),
    currency: "EUR",
    issued_at: now.toISOString(),
    expires_at: expires.toISOString(),
    nonce: randomNonce(),
  };

  const humanSignature = await signCanonicalPayload(input.humanKey.keyPair.privateKey, payload);

  return {
    payload,
    human_signature: humanSignature,
    webauthn_assertion: input.webauthnEnvelope ?? undefined,
    runtime: {
      agentPrivateKey: agentKey.keyPair.privateKey,
      spent_cents: 0,
      revoked_at: null,
      period_reset_at: recurringBudget?.next_reset_at,
    },
  };
}

export interface BuildAgentActionInput {
  mandate: SignedMandate;
  actionScope: string;
  amountCents: number;
  currency?: CurrencyCode;
  target: string;
  description: string;
  tamperPayload?: boolean;
  replayNonce?: string | null;
}

/** Agent signs its action request with its real ECDSA P-256 private key. Optional tamper mutates payload after signing. */
export async function buildSignedAgentAction(input: BuildAgentActionInput): Promise<SignedActionRequest> {
  const payload: ActionRequestPayload = {
    request_id: randomId("req"),
    mandate_id: input.mandate.payload.mandate_id,
    action_scope: input.actionScope,
    amount_cents: input.amountCents,
    currency: input.currency ?? "EUR",
    target: input.target,
    description: input.description,
    timestamp: new Date().toISOString(),
    nonce: input.replayNonce ?? randomNonce(),
  };

  const agentSignature = await signCanonicalPayload(input.mandate.runtime.agentPrivateKey, payload);

  const finalPayload: ActionRequestPayload = input.tamperPayload
    ? {
        ...payload,
        amount_cents: payload.amount_cents > 0 ? payload.amount_cents * 10 : 99900,
        description: `${payload.description} [TAMPERED IN TRANSIT]`,
      }
    : payload;

  return {
    payload: finalPayload,
    agent_signature: agentSignature,
    simulated_tamper: Boolean(input.tamperPayload),
    simulated_replay: Boolean(input.replayNonce),
  };
}

export interface VerifierContext {
  verifierKey: {
    keyPair: CryptoKeyPair;
    publicJwk: JsonWebKey;
    thumbprint: string;
  };
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
  stepUpApproval?: SignedStepUpApproval | null;
  usedStepUpChallengeIds?: Set<string>;
}

/** Edge Verifier Engine: validates cryptographic & policy checks (including Recurring Budget, Multi-Currency FX & Passkey Step-Up) and signs an ExecutionReceipt. */
export async function verifyAgentAction(
  mandate: SignedMandate,
  request: SignedActionRequest,
  ctx: VerifierContext
): Promise<{
  receipt: SignedExecutionReceipt;
  updatedSpentCents: number;
  consumedNonce: string | null;
  stepUpChallenge?: StepUpChallenge;
  consumedStepUpChallengeId?: string | null;
}> {
  const totalStart = performance.now();
  const checks: VerificationStep[] = [];
  let decision: "ALLOWED" | "BLOCKED" = "ALLOWED";
  let reasonCode: ReasonCode = "OK";

  const fail = (
    id: VerificationStep["id"],
    label: string,
    detail: string,
    code: ReasonCode,
    durationMs: number
  ) => {
    checks.push({ id, label, status: "FAIL", detail, duration_ms: Number(durationMs.toFixed(2)) });
    decision = "BLOCKED";
    reasonCode = code;
  };

  const skipRemaining = (remaining: Array<{ id: VerificationStep["id"]; label: string }>) => {
    for (const r of remaining) {
      checks.push({
        id: r.id,
        label: r.label,
        status: "SKIPPED",
        detail: "Skipped after earlier hard failure",
        duration_ms: 0,
      });
    }
  };

  // Multi-currency conservative FX conversion (rounds UP in human's favour)
  const fx = convertCurrencyConservative(
    request.payload.amount_cents,
    request.payload.currency,
    mandate.payload.currency
  );
  const effectiveAmountCents = fx.convertedCents;

  // Recurring budget period reset check
  let effectiveSpentCents = mandate.runtime.spent_cents;
  if (
    mandate.payload.recurring_budget &&
    mandate.runtime.period_reset_at &&
    Date.now() >= Date.parse(mandate.runtime.period_reset_at)
  ) {
    effectiveSpentCents = 0;
  }

  // 1. Human Mandate Signature (real WebCrypto ECDSA P-256 verify)
  const t1 = performance.now();
  const humanSigOk = await verifyCanonicalPayload(
    mandate.payload.issuer_public_jwk,
    mandate.payload,
    mandate.human_signature
  );
  const d1 = performance.now() - t1;
  if (!humanSigOk) {
    fail(
      "HUMAN_MANDATE_SIGNATURE",
      "Human Mandate Signature (ECDSA P-256)",
      "Mandate signature failed cryptographic verification against issuer JWK.",
      "INVALID_HUMAN_SIGNATURE",
      d1
    );
    skipRemaining([
      { id: "AGENT_REQUEST_SIGNATURE", label: "Agent Request Signature (Bound Key)" },
      { id: "NONCE_REPLAY_CHECK", label: "Nonce Replay Protection" },
      { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
      { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
      { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
      { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
    ]);
  } else {
    const passkeyNote = mandate.webauthn_assertion
      ? ` + WebAuthn Passkey (${mandate.webauthn_assertion.credential_id.slice(0, 10)}…)`
      : "";
    checks.push({
      id: "HUMAN_MANDATE_SIGNATURE",
      label: "Human Mandate Signature (ECDSA P-256)",
      status: "PASS",
      detail: `Verified against ${mandate.payload.issuer_key_thumbprint}${passkeyNote}`,
      duration_ms: Number(d1.toFixed(2)),
    });
  }

  // 2. Agent Request Signature (real WebCrypto ECDSA P-256 verify against bound agent JWK)
  if (decision === "ALLOWED") {
    const t2 = performance.now();
    const agentSigOk = await verifyCanonicalPayload(
      mandate.payload.agent_public_jwk,
      request.payload,
      request.agent_signature
    );
    const d2 = performance.now() - t2;
    if (!agentSigOk) {
      fail(
        "AGENT_REQUEST_SIGNATURE",
        "Agent Request Signature (Bound Key)",
        "ECDSA P-256 verification failed: payload was tampered with or signed by an unauthorized key.",
        "INVALID_SIGNATURE",
        d2
      );
      skipRemaining([
        { id: "NONCE_REPLAY_CHECK", label: "Nonce Replay Protection" },
        { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "AGENT_REQUEST_SIGNATURE",
        label: "Agent Request Signature (Bound Key)",
        status: "PASS",
        detail: `Verified against bound agent key ${mandate.payload.agent_key_thumbprint}`,
        duration_ms: Number(d2.toFixed(2)),
      });
    }
  }

  // 3. Nonce Replay Check
  if (decision === "ALLOWED") {
    const t3 = performance.now();
    const alreadySeen = ctx.seenNonces.has(request.payload.nonce);
    const d3 = performance.now() - t3;
    if (alreadySeen) {
      fail(
        "NONCE_REPLAY_CHECK",
        "Nonce Replay Protection",
        `Nonce ${request.payload.nonce.slice(0, 12)}… was already consumed in a previous request.`,
        "REPLAY_DETECTED",
        d3
      );
      skipRemaining([
        { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "NONCE_REPLAY_CHECK",
        label: "Nonce Replay Protection",
        status: "PASS",
        detail: `Fresh unique nonce ${request.payload.nonce.slice(0, 12)}…`,
        duration_ms: Number(d3.toFixed(2)),
      });
    }
  }

  // 4. Kill-Switch Revocation Check
  if (decision === "ALLOWED") {
    const t4 = performance.now();
    const isRevoked =
      ctx.revokedMandateIds.has(mandate.payload.mandate_id) || mandate.runtime.revoked_at !== null;
    const d4 = performance.now() - t4;
    if (isRevoked) {
      fail(
        "REVOCATION_CHECK",
        "Kill-Switch Revocation List",
        `Mandate ${mandate.payload.mandate_id} was revoked by human Kill-Switch.`,
        "MANDATE_REVOKED",
        d4
      );
      skipRemaining([
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "REVOCATION_CHECK",
        label: "Kill-Switch Revocation List",
        status: "PASS",
        detail: "Mandate is active (not present in revocation edge cache)",
        duration_ms: Number(d4.toFixed(2)),
      });
    }
  }

  // 5. TTL Expiry Check
  if (decision === "ALLOWED") {
    const t5 = performance.now();
    const nowMs = Date.now();
    const expiresMs = new Date(mandate.payload.expires_at).getTime();
    const d5 = performance.now() - t5;
    if (nowMs > expiresMs) {
      fail(
        "TTL_EXPIRY_CHECK",
        "Mandate TTL Expiry",
        `Mandate expired at ${mandate.payload.expires_at}.`,
        "MANDATE_EXPIRED",
        d5
      );
      skipRemaining([
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      const secsLeft = Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
      const recurringNote = mandate.payload.recurring_budget
        ? ` · Recurring (${mandate.payload.recurring_budget.reset_label})`
        : "";
      checks.push({
        id: "TTL_EXPIRY_CHECK",
        label: "Mandate TTL Expiry",
        status: "PASS",
        detail: `Valid (${Math.floor(secsLeft / 60)}m ${secsLeft % 60}s remaining${recurringNote})`,
        duration_ms: Number(d5.toFixed(2)),
      });
    }
  }

  // 6. Allowed Scope Policy Check
  if (decision === "ALLOWED") {
    const t6 = performance.now();
    const scopeAllowed = (mandate.payload.scopes as string[]).includes(request.payload.action_scope);
    const d6 = performance.now() - t6;
    if (!scopeAllowed) {
      fail(
        "SCOPE_POLICY_CHECK",
        "Allowed Scope Policy",
        `Requested scope "${request.payload.action_scope}" is NOT in allowed set [${mandate.payload.scopes.join(", ")}].`,
        "SCOPE_DENIED",
        d6
      );
      skipRemaining([{ id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" }]);
    } else {
      checks.push({
        id: "SCOPE_POLICY_CHECK",
        label: "Allowed Scope Policy",
        status: "PASS",
        detail: `Scope "${request.payload.action_scope}" authorized by human mandate`,
        duration_ms: Number(d6.toFixed(2)),
      });
    }
  }

  // 7. Spend Budget Check (FX-aware + recurring-period-aware)
  let updatedSpentCents = effectiveSpentCents;
  let stepUpChallenge: StepUpChallenge | undefined;
  let consumedStepUpChallengeId: string | null = null;
  let projectedSpendReady = false;
  let projectedSpent = effectiveSpentCents;

  if (decision === "ALLOWED") {
    const t7 = performance.now();
    projectedSpent = effectiveSpentCents + effectiveAmountCents;
    const d7 = performance.now() - t7;
    const fxNote = fx.isCrossCurrency ? ` [${fx.summaryText}]` : "";
    const recurringNote = mandate.payload.recurring_budget
      ? ` (${mandate.payload.recurring_budget.period} window)`
      : "";
    if (projectedSpent > mandate.payload.max_spend_cents) {
      const remaining = Math.max(0, mandate.payload.max_spend_cents - effectiveSpentCents);
      fail(
        "SPEND_BUDGET_CHECK",
        "Cumulative Spend Limit",
        `Requested ${formatMoney(effectiveAmountCents, mandate.payload.currency)}${fxNote} exceeds remaining budget ${formatMoney(remaining, mandate.payload.currency)} (cap ${formatMoney(mandate.payload.max_spend_cents, mandate.payload.currency)}${recurringNote}).`,
        "AMOUNT_EXCEEDED",
        d7
      );
    } else {
      projectedSpendReady = true;
      const remainingAfter = mandate.payload.max_spend_cents - projectedSpent;
      checks.push({
        id: "SPEND_BUDGET_CHECK",
        label: "Cumulative Spend Limit",
        status: "PASS",
        detail: `Within cap: ${formatMoney(effectiveAmountCents, mandate.payload.currency)}${fxNote} · ${formatMoney(remainingAfter, mandate.payload.currency)} remaining of ${formatMoney(mandate.payload.max_spend_cents, mandate.payload.currency)}${recurringNote}`,
        duration_ms: Number(d7.toFixed(2)),
      });
    }
  }

  // 8. Single-Use Human Step-Up Threshold Check
  if (decision === "ALLOWED" && projectedSpendReady) {
    const threshold = mandate.payload.step_up_threshold_cents ?? 0;
    const t8 = performance.now();
    if (threshold > 0 && effectiveAmountCents > threshold) {
      const approval = ctx.stepUpApproval;
      const alreadyUsed =
        approval && ctx.usedStepUpChallengeIds?.has(approval.challenge.challenge_id);
      const matchesAction =
        approval &&
        approval.challenge.mandate_id === mandate.payload.mandate_id &&
        approval.challenge.request_id === request.payload.request_id &&
        approval.challenge.amount_cents === effectiveAmountCents &&
        approval.challenge.action_scope === request.payload.action_scope &&
        Date.now() < Date.parse(approval.challenge.expires_at);

      if (approval && !alreadyUsed && matchesAction) {
        const stepUpSigOk = await verifyCanonicalPayload(
          mandate.payload.issuer_public_jwk,
          approval.challenge,
          approval.human_signature
        );
        const d8 = performance.now() - t8;
        if (stepUpSigOk) {
          updatedSpentCents = projectedSpent;
          consumedStepUpChallengeId = approval.challenge.challenge_id;
          const modeLabel =
            approval.approval_mode === "webauthn-passkey" && approval.webauthn_proof
              ? `WebAuthn Passkey verified (signCount ${approval.webauthn_proof.signCount}, UV+UP)`
              : `Simulated local key ${approval.human_key_thumbprint}`;
          checks.push({
            id: "STEP_UP_THRESHOLD_CHECK",
            label: "Human Passkey Step-Up Approval",
            status: "PASS",
            detail: `Single-use challenge ${approval.challenge.challenge_id} approved · ${modeLabel}`,
            duration_ms: Number(d8.toFixed(2)),
          });
        } else {
          fail(
            "STEP_UP_THRESHOLD_CHECK",
            "Human Passkey Step-Up Approval",
            "Step-Up ECDSA P-256 signature failed verification against human issuer key.",
            "STEP_UP_REQUIRED",
            d8
          );
        }
      } else {
        const d8 = performance.now() - t8;
        const now = new Date();
        stepUpChallenge = {
          challenge_id: randomId("stp"),
          mandate_id: mandate.payload.mandate_id,
          request_id: request.payload.request_id,
          action_scope: request.payload.action_scope,
          amount_cents: effectiveAmountCents,
          threshold_cents: threshold,
          currency: mandate.payload.currency,
          ...(fx.isCrossCurrency
            ? {
                original_amount_cents: fx.originalCents,
                original_currency: fx.originalCurrency,
                fx_rate: fx.rate,
              }
            : {}),
          target: request.payload.target,
          description: request.payload.description,
          nonce: randomNonce(),
          issued_at: now.toISOString(),
          expires_at: new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
        };
        fail(
          "STEP_UP_THRESHOLD_CHECK",
          "Human Passkey Step-Up Approval",
          `Amount ${formatMoney(effectiveAmountCents, mandate.payload.currency)} exceeds ${formatMoney(threshold, mandate.payload.currency)} step-up threshold — awaiting single-use human Passkey approval (${stepUpChallenge.challenge_id}).`,
          "STEP_UP_REQUIRED",
          d8
        );
      }
    } else {
      updatedSpentCents = projectedSpent;
      if (threshold > 0) {
        const d8 = performance.now() - t8;
        checks.push({
          id: "STEP_UP_THRESHOLD_CHECK",
          label: "Human Passkey Step-Up Approval",
          status: "PASS",
          detail: `${formatMoney(effectiveAmountCents, mandate.payload.currency)} is within ${formatMoney(threshold, mandate.payload.currency)} auto-approve threshold`,
          duration_ms: Number(d8.toFixed(2)),
        });
      }
    }
  }

  const totalDuration = Number((performance.now() - totalStart).toFixed(2));
  const remainingBudgetCents = Math.max(0, mandate.payload.max_spend_cents - updatedSpentCents);

  const receiptPayload: ExecutionReceiptPayload = {
    version: "0.5.0",
    receipt_id: randomId("rcpt"),
    decision,
    reason_code: reasonCode,
    mandate_id: mandate.payload.mandate_id,
    request_id: request.payload.request_id,
    agent_name: mandate.payload.agent_name,
    action_scope: request.payload.action_scope,
    amount_cents: effectiveAmountCents,
    currency: mandate.payload.currency,
    ...(fx.isCrossCurrency
      ? {
          original_amount_cents: fx.originalCents,
          original_currency: fx.originalCurrency,
          fx_rate: fx.rate,
        }
      : {}),
    remaining_budget_cents: remainingBudgetCents,
    request_nonce: request.payload.nonce,
    ...(consumedStepUpChallengeId ? { step_up_challenge_id: consumedStepUpChallengeId } : {}),
    verified_at: new Date().toISOString(),
    total_duration_ms: totalDuration,
    checks,
  };

  const verifierSignature = await signCanonicalPayload(
    ctx.verifierKey.keyPair.privateKey,
    receiptPayload
  );
  const receiptSignatureValid = await verifyCanonicalPayload(
    ctx.verifierKey.publicJwk,
    receiptPayload,
    verifierSignature
  );

  return {
    receipt: {
      payload: receiptPayload,
      verifier_key_thumbprint: ctx.verifierKey.thumbprint,
      verifier_public_jwk: ctx.verifierKey.publicJwk,
      verifier_signature: verifierSignature,
      receipt_signature_valid: receiptSignatureValid,
    },
    updatedSpentCents,
    consumedNonce: decision === "ALLOWED" ? request.payload.nonce : null,
    ...(stepUpChallenge ? { stepUpChallenge } : {}),
    consumedStepUpChallengeId,
  };
}

export async function signRevocationWebhook(
  mandate: SignedMandate,
  verifierKey: { keyPair: CryptoKeyPair; thumbprint: string }
): Promise<RevocationWebhookEvent> {
  const revokedAt = new Date().toISOString();
  const eventBody = {
    event: "mandate.revoked" as const,
    mandate_id: mandate.payload.mandate_id,
    agent_name: mandate.payload.agent_name,
    revoked_at: revokedAt,
    issuer_key_thumbprint: mandate.payload.issuer_key_thumbprint,
  };
  const signature = await signCanonicalPayload(verifierKey.keyPair.privateKey, eventBody);
  return {
    id: randomId("whk"),
    ...eventBody,
    webhook_signature: signature,
    source: "local-kill-switch",
    delivery_status: "VERIFIED",
  };
}

export function formatEur(cents: number): string {
  return `€${(cents / 100).toFixed(2)}`;
}
