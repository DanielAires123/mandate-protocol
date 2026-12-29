import { canonicalize, sha256Base64Url } from "./canonical.js";
import {
  normalizeHumanPublicKey,
  signES256,
  signEd25519,
  verifyES256,
  verifyEd25519,
  verifyWebAuthnAssertion,
} from "./crypto.js";
import { verifyDelegationChain } from "./delegation.js";
import { resolveAmountInTargetCurrency } from "./fx.js";
import {
  checkRecurringBudget,
  checkVelocityLimit,
  getRecurringBudgetPeriod,
  minorUnitsToNumber,
  parseDecimalToMinorUnits,
  resolveExactAmount,
  validateRecurringBudget,
  verifyPolicyFirewall,
} from "./policy.js";
import type {
  AgentRequestPayload,
  ExecutionReceiptPayload,
  HumanCredentialBinding,
  KeyPairBundle,
  MandateErrorCode,
  MandatePayload,
  MandatePolicy,
  MandateUsage,
  SignedAgentRequest,
  SignedExecutionReceipt,
  SignedMandate,
  StepUpProof,
  VerifyAgentRequestOptions,
  VerifyAgentRequestResult,
  WebAuthnAssertionProof,
} from "./types.js";

export interface CreateMandateInput {
  jti?: string;
  /** Issuer / Consent Surface identifier (required) */
  iss: string;
  /** Single verifier audience (required; wildcards forbidden) */
  aud: string;
  sub: string;
  humanPublicKey: string;
  agentPublicKey: string;
  scopes: string[];
  maxAmount?: number;
  /** Optional exact decimal string monetary cap (e.g. "19.99") */
  maxAmountDecimal?: string;
  currency?: string;
  allowedTargets: string[];
  maxCalls?: number;
  /** Optional not-before Unix seconds (defaults to iat when omitted) */
  nbf?: number;
  /** Issued-at Unix seconds (defaults to now) */
  iat?: number;
  /** Explicit expiry Unix seconds (takes precedence over ttlSeconds) */
  exp?: number;
  /** Lifetime in seconds if exp is omitted (defaults to 3600 = 1 hour) */
  ttlSeconds?: number;
  /** Optional maximum allowed sub-delegation depth (0 forbids sub-delegation) */
  maxDelegationDepth?: number;
  /** Optional prompt-injection policy firewall constraints */
  policy?: MandatePolicy;
  revocationUrl?: string;
  metadata?: Record<string, string | number | boolean>;
}

export function createMandate(input: CreateMandateInput): MandatePayload {
  const now = Math.floor(Date.now() / 1000);
  const iat = input.iat ?? now;
  const exp = input.exp ?? iat + (input.ttlSeconds ?? 3600);

  if (!input.sub || !input.humanPublicKey || !input.agentPublicKey) {
    throw new Error("createMandate requires sub, humanPublicKey, and agentPublicKey");
  }
  if (!input.iss || typeof input.iss !== "string") {
    throw new Error("createMandate requires iss (issuer identifier)");
  }
  if (!input.aud || typeof input.aud !== "string") {
    throw new Error("createMandate requires aud (single verifier audience)");
  }
  if (input.aud.includes("*") || input.iss.includes("*")) {
    throw new Error("createMandate: wildcards are not allowed in iss or aud");
  }
  if (!Array.isArray(input.scopes) || input.scopes.length === 0) {
    throw new Error("createMandate requires at least one scope");
  }
  if (!Array.isArray(input.allowedTargets) || input.allowedTargets.length === 0) {
    throw new Error("createMandate requires at least one allowedTarget");
  }
  assertNoWildcards(input.scopes, "scopes");
  assertNoWildcards(input.allowedTargets, "allowedTargets");
  if (input.maxAmount !== undefined && (typeof input.maxAmount !== "number" || input.maxAmount < 0)) {
    throw new Error("maxAmount must be a non-negative number");
  }
  const amtCheck = resolveExactAmount(input.maxAmount, input.maxAmountDecimal);
  if (!amtCheck.valid) {
    throw new Error("createMandate: " + (amtCheck.reason ?? "invalid maxAmount/maxAmountDecimal"));
  }
  if (
    input.maxDelegationDepth !== undefined &&
    (!Number.isInteger(input.maxDelegationDepth) || input.maxDelegationDepth < 0)
  ) {
    throw new Error("createMandate: maxDelegationDepth must be a non-negative integer");
  }

  return {
    version: "0.1",
    jti: input.jti ?? globalThis.crypto.randomUUID(),
    iss: input.iss,
    aud: input.aud,
    sub: input.sub,
    humanPublicKey: input.humanPublicKey,
    agentPublicKey: input.agentPublicKey,
    scopes: [...input.scopes],
    ...(input.maxAmount !== undefined ? { maxAmount: input.maxAmount } : {}),
    ...(input.maxAmountDecimal !== undefined ? { maxAmountDecimal: input.maxAmountDecimal } : {}),
    ...(input.currency !== undefined ? { currency: input.currency.toUpperCase() } : {}),
    allowedTargets: [...input.allowedTargets],
    ...(input.maxCalls !== undefined ? { maxCalls: input.maxCalls } : {}),
    ...(input.nbf !== undefined ? { nbf: input.nbf } : {}),
    iat,
    exp,
    ...(input.maxDelegationDepth !== undefined ? { maxDelegationDepth: input.maxDelegationDepth } : {}),
    ...(input.policy !== undefined ? { policy: { ...input.policy } } : {}),
    ...(input.revocationUrl !== undefined ? { revocationUrl: input.revocationUrl } : {}),
    ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
  };
}

function assertNoWildcards(values: string[], field: string): void {
  for (const v of values) {
    if (typeof v !== "string" || v.length === 0) {
      throw new Error("createMandate: " + field + " entries must be non-empty strings");
    }
    if (v.includes("*")) {
      throw new Error("createMandate: wildcards are not allowed in " + field + ' (got "' + v + '")');
    }
  }
}

export function hasWildcardOrInvalid(values: unknown): boolean {
  if (!Array.isArray(values) || values.length === 0) return true;
  return values.some((v) => typeof v !== "string" || v.length === 0 || v.includes("*"));
}

function ownLookup(record: Record<string, string> | undefined, key: string): string | undefined {
  if (!record || typeof record !== "object" || typeof key !== "string") return undefined;
  if (!Object.prototype.hasOwnProperty.call(record, key)) return undefined;
  const v = record[key];
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

async function keysEqual(a: string, b: string): Promise<boolean> {
  try {
    return (await normalizeHumanPublicKey(a)) === (await normalizeHumanPublicKey(b));
  } catch {
    return false;
  }
}

export interface SignCredentialBindingInput {
  iss: string;
  sub: string;
  humanPublicKey: string;
  iat?: number;
  exp?: number;
}

/**
 * Issuer-side: sign a credential binding that ties a human P-256 public key to (iss, sub).
 * Signed with the issuer's Ed25519 private key.
 */
export async function signCredentialBinding(
  input: SignCredentialBindingInput,
  issuerPrivateKey: CryptoKey | string,
): Promise<HumanCredentialBinding> {
  if (!input.iss || !input.sub || !input.humanPublicKey) {
    throw new Error("signCredentialBinding requires iss, sub, and humanPublicKey");
  }
  const payload: HumanCredentialBinding["payload"] = {
    version: "0.1",
    iss: input.iss,
    sub: input.sub,
    humanPublicKey: await normalizeHumanPublicKey(input.humanPublicKey),
    iat: input.iat ?? Math.floor(Date.now() / 1000),
    ...(input.exp !== undefined ? { exp: input.exp } : {}),
  };
  const issuerSignature = await signEd25519(canonicalize(payload), issuerPrivateKey);
  return { payload, issuerSignature, alg: "EdDSA" };
}

/** Attach an issuer-signed credential binding to a signed mandate. */
export function attachCredentialBinding(
  mandate: SignedMandate,
  binding: HumanCredentialBinding,
): SignedMandate {
  return { ...mandate, humanCredentialBinding: binding };
}

export type TrustResolution =
  | { ok: true; key: string; via: "trustedHumanKeys" | "issuerBinding" }
  | { ok: false; reason: string };

/**
 * Resolve the human public key that the verifier is willing to trust for this mandate.
 * The self-embedded payload.humanPublicKey is NEVER trusted on its own.
 */
export async function resolveTrustedHumanKey(
  mandate: SignedMandate,
  options: VerifyAgentRequestOptions,
  now: number,
): Promise<TrustResolution> {
  const mp = mandate.payload;
  const embedded = mp.humanPublicKey;
  if (typeof embedded !== "string" || embedded.length === 0) {
    return { ok: false, reason: "Mandate payload is missing humanPublicKey" };
  }

  // 1. Explicit trusted key for this subject
  const pinned = ownLookup(options.trustedHumanKeys, mp.sub);
  if (pinned !== undefined) {
    if (await keysEqual(pinned, embedded)) {
      return { ok: true, key: pinned, via: "trustedHumanKeys" };
    }
    return {
      ok: false,
      reason: 'Embedded humanPublicKey does not match the trusted key configured for sub "' + mp.sub + '"',
    };
  }

  // 2. Issuer-signed credential binding
  const binding = mandate.humanCredentialBinding;
  if (binding) {
    const bp = binding.payload;
    if (!bp || typeof bp !== "object" || binding.alg !== "EdDSA" || typeof binding.issuerSignature !== "string") {
      return { ok: false, reason: "Credential binding is malformed" };
    }
    if (bp.version !== "0.1") {
      return { ok: false, reason: "Credential binding has unsupported version" };
    }
    const issuerKey = ownLookup(options.trustedIssuers, bp.iss);
    if (issuerKey === undefined) {
      return { ok: false, reason: 'Credential binding issuer "' + String(bp.iss) + '" is not a trusted issuer' };
    }
    if (bp.iss !== mp.iss) {
      return { ok: false, reason: "Credential binding iss does not match mandate iss" };
    }
    if (bp.sub !== mp.sub) {
      return { ok: false, reason: "Credential binding sub does not match mandate sub" };
    }
    if (bp.exp !== undefined && (typeof bp.exp !== "number" || now >= bp.exp)) {
      return { ok: false, reason: "Credential binding has expired" };
    }
    const sigOk = await verifyEd25519(canonicalize(bp), binding.issuerSignature, issuerKey);
    if (!sigOk) {
      return { ok: false, reason: "Credential binding issuer signature is invalid" };
    }
    if (typeof bp.humanPublicKey !== "string" || !(await keysEqual(bp.humanPublicKey, embedded))) {
      return { ok: false, reason: "Embedded humanPublicKey does not match the issuer-bound credential key" };
    }
    return { ok: true, key: bp.humanPublicKey, via: "issuerBinding" };
  }

  return {
    ok: false,
    reason:
      'No trusted human key for sub "' +
      mp.sub +
      '" and no issuer-signed credential binding; self-embedded humanPublicKey is not trusted',
  };
}

export async function signMandate(
  payload: MandatePayload,
  humanPrivateKey: CryptoKey | string,
): Promise<SignedMandate> {
  const canonical = canonicalize(payload);
  const humanSignature = await signES256(canonical, humanPrivateKey);
  return {
    payload,
    humanSignature,
    alg: "ES256",
  };
}

/**
 * Attach a real WebAuthn Passkey assertion to a MandatePayload.
 * The WebAuthn challenge MUST equal sha256Base64Url(canonicalize(payload)).
 */
export function attachWebAuthnAssertion(
  payload: MandatePayload,
  webauthn: WebAuthnAssertionProof,
): SignedMandate {
  return {
    payload,
    humanSignature: "",
    alg: "ES256",
    webauthn,
  };
}

export interface SignAgentRequestInput {
  method: string;
  target: string;
  action: string;
  amount?: number;
  amountDecimal?: string;
  currency?: string;
  timestamp?: number;
  nonce?: string;
  mandateJti: string;
  bodyHash?: string;
  intentHash?: string;
  stepUpApproved?: boolean;
  stepUpProof?: StepUpProof;
  country?: string;
}

export async function signAgentRequest(
  input: SignAgentRequestInput,
  agentPrivateKey: CryptoKey | string,
  agentPublicKey: string,
): Promise<SignedAgentRequest> {
  const payload: AgentRequestPayload = {
    method: input.method.toUpperCase(),
    target: input.target,
    action: input.action,
    ...(input.amount !== undefined ? { amount: input.amount } : {}),
    ...(input.amountDecimal !== undefined ? { amountDecimal: input.amountDecimal } : {}),
    ...(input.currency !== undefined ? { currency: input.currency.toUpperCase() } : {}),
    timestamp: input.timestamp ?? Math.floor(Date.now() / 1000),
    nonce: input.nonce ?? globalThis.crypto.randomUUID(),
    mandateJti: input.mandateJti,
    ...(input.bodyHash !== undefined ? { bodyHash: input.bodyHash } : {}),
    ...(input.intentHash !== undefined ? { intentHash: input.intentHash } : {}),
    ...(input.stepUpApproved !== undefined ? { stepUpApproved: input.stepUpApproved } : {}),
    ...(input.stepUpProof !== undefined ? { stepUpProof: input.stepUpProof } : {}),
    ...(input.country !== undefined ? { country: input.country.trim().toUpperCase() } : {}),
  };
  const canonical = canonicalize(payload);
  const agentSignature = await signEd25519(canonical, agentPrivateKey);
  return {
    payload,
    agentPublicKey,
    agentSignature,
    alg: "EdDSA",
  };
}

/** Exact-match scope check. Wildcards are never honoured. */
export function matchScope(allowedScopes: string[], requestedAction: string): boolean {
  if (!Array.isArray(allowedScopes) || typeof requestedAction !== "string" || requestedAction.includes("*")) {
    return false;
  }
  return allowedScopes.some(
    (pattern) => typeof pattern === "string" && !pattern.includes("*") && pattern === requestedAction,
  );
}

/** Exact-match target check. Wildcards are never honoured. */
export function matchTarget(allowedTargets: string[], requestedTarget: string): boolean {
  if (!Array.isArray(allowedTargets) || typeof requestedTarget !== "string" || requestedTarget.includes("*")) {
    return false;
  }
  return allowedTargets.some(
    (pattern) => typeof pattern === "string" && !pattern.includes("*") && pattern === requestedTarget,
  );
}

export async function issueExecutionReceipt(
  payload: Omit<ExecutionReceiptPayload, "receiptId" | "version" | "verifiedAt"> & {
    receiptId?: string;
    verifiedAt?: number;
  },
  verifierKeyPair: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">,
): Promise<SignedExecutionReceipt> {
  const fullPayload: ExecutionReceiptPayload = {
    receiptId: payload.receiptId ?? globalThis.crypto.randomUUID(),
    version: "0.1",
    decision: payload.decision,
    ...(payload.errorCode !== undefined ? { errorCode: payload.errorCode } : {}),
    ...(payload.reason !== undefined ? { reason: payload.reason } : {}),
    mandateJti: payload.mandateJti,
    humanSub: payload.humanSub,
    agentPublicKey: payload.agentPublicKey,
    action: payload.action,
    target: payload.target,
    ...(payload.amount !== undefined ? { amount: payload.amount } : {}),
    ...(payload.currency !== undefined ? { currency: payload.currency } : {}),
    ...(payload.cumulativeSpend !== undefined ? { cumulativeSpend: payload.cumulativeSpend } : {}),
    ...(payload.remainingBudget !== undefined ? { remainingBudget: payload.remainingBudget } : {}),
    ...(payload.callCount !== undefined ? { callCount: payload.callCount } : {}),
    requestNonce: payload.requestNonce,
    mandateHash: payload.mandateHash,
    requestHash: payload.requestHash,
    verifiedAt: payload.verifiedAt ?? Math.floor(Date.now() / 1000),
    verifierId: payload.verifierId,
    ...(payload.delegationDepth !== undefined ? { delegationDepth: payload.delegationDepth } : {}),
    ...(payload.chainJtis !== undefined ? { chainJtis: [...payload.chainJtis] } : {}),
  };
  const canonical = canonicalize(fullPayload);
  const verifierSignature = await signEd25519(canonical, verifierKeyPair.privateKey);
  return {
    payload: fullPayload,
    verifierPublicKey: verifierKeyPair.publicKeyBase64Url,
    verifierSignature,
    alg: "EdDSA",
  };
}

export async function verifyExecutionReceipt(
  receipt: SignedExecutionReceipt,
  expectedVerifierPublicKey?: string,
): Promise<boolean> {
  if (
    !receipt ||
    typeof receipt !== "object" ||
    !receipt.payload ||
    typeof receipt.payload !== "object" ||
    typeof receipt.verifierSignature !== "string" ||
    typeof receipt.verifierPublicKey !== "string"
  ) {
    return false;
  }
  if (expectedVerifierPublicKey && receipt.verifierPublicKey !== expectedVerifierPublicKey) {
    return false;
  }
  const canonical = canonicalize(receipt.payload);
  return verifyEd25519(canonical, receipt.verifierSignature, receipt.verifierPublicKey);
}

export async function verifyAgentRequest(
  options: VerifyAgentRequestOptions,
): Promise<VerifyAgentRequestResult> {
  // Seamless delegation chain verification when subMandates are provided
  if (options.subMandates && options.subMandates.length > 0) {
    const { mandate, subMandates, ...rest } = options;
    return verifyDelegationChain({
      ...rest,
      rootMandate: mandate,
      subMandates,
    });
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const maxSkew = options.maxTimestampSkewSeconds ?? 300;
  const verifierId = options.verifierId ?? "mandate-verifier-v0.1";
  const { mandate, agentRequest, store } = options;

  const buildResult = async (
    decision: "ALLOW" | "DENY",
    errorCode?: MandateErrorCode,
    reason?: string,
    extra?: { usage?: { spent: number; calls: number; lastUsedAt?: number }; remainingBudget?: number },
  ): Promise<VerifyAgentRequestResult> => {
    let receipt: SignedExecutionReceipt | undefined;
    if (options.verifierKeyPair) {
      const mandateHash = mandate?.payload ? await sha256Base64Url(canonicalize(mandate.payload)) : null;
      const requestHash = agentRequest?.payload
        ? await sha256Base64Url(canonicalize(agentRequest.payload))
        : null;
      const resolvedReqAmt = agentRequest?.payload
        ? resolveExactAmount(agentRequest.payload.amount, agentRequest.payload.amountDecimal)
        : null;
      receipt = await issueExecutionReceipt(
        {
          decision,
          ...(errorCode !== undefined ? { errorCode } : {}),
          ...(reason !== undefined ? { reason } : {}),
          mandateJti: mandate?.payload?.jti ?? agentRequest?.payload?.mandateJti ?? null,
          humanSub: mandate?.payload?.sub ?? null,
          agentPublicKey: agentRequest?.agentPublicKey ?? mandate?.payload?.agentPublicKey ?? null,
          action: agentRequest?.payload?.action ?? options.expectedAction ?? "unknown",
          target: agentRequest?.payload?.target ?? options.expectedTarget ?? "unknown",
          ...(resolvedReqAmt?.valid && resolvedReqAmt.hasAmount
            ? { amount: resolvedReqAmt.numeric }
            : {}),
          ...(agentRequest?.payload?.currency !== undefined
            ? { currency: agentRequest.payload.currency }
            : {}),
          ...(extra?.usage !== undefined
            ? { cumulativeSpend: extra.usage.spent, callCount: extra.usage.calls }
            : {}),
          ...(extra?.remainingBudget !== undefined
            ? { remainingBudget: extra.remainingBudget }
            : {}),
          requestNonce: agentRequest?.payload?.nonce ?? null,
          mandateHash,
          requestHash,
          verifiedAt: now,
          verifierId,
        },
        options.verifierKeyPair,
      );
    }

    return {
      valid: decision === "ALLOW",
      decision,
      ...(errorCode !== undefined ? { errorCode } : {}),
      ...(reason !== undefined ? { reason } : {}),
      ...(extra?.usage !== undefined ? { usage: extra.usage } : {}),
      ...(extra?.remainingBudget !== undefined ? { remainingBudget: extra.remainingBudget } : {}),
      ...(receipt !== undefined ? { receipt } : {}),
    };
  };

  // 1. Presence & structural check
  if (!mandate || !agentRequest) {
    return buildResult("DENY", "MANDATE_MISSING", "Both signed mandate and signed agent request are required");
  }
  if (!mandate.payload || !agentRequest.payload || mandate.payload.version !== "0.1") {
    return buildResult("DENY", "MANDATE_MALFORMED", "Mandate or agent request payload is malformed");
  }

  const mp = mandate.payload;
  const rp = agentRequest.payload;

  // 1b. Required issuer & audience claims; reject wildcards in the mandate
  if (typeof mp.iss !== "string" || mp.iss.length === 0 || typeof mp.aud !== "string" || mp.aud.length === 0) {
    return buildResult("DENY", "INVALID_MANDATE", "Mandate must include non-empty iss and aud claims");
  }
  if (typeof mp.sub !== "string" || mp.sub.length === 0) {
    return buildResult("DENY", "MANDATE_MALFORMED", "Mandate must include a non-empty sub claim");
  }
  if (mp.aud.includes("*") || mp.iss.includes("*")) {
    return buildResult("DENY", "INVALID_MANDATE", "Wildcards are not allowed in iss or aud");
  }
  if (hasWildcardOrInvalid(mp.scopes)) {
    return buildResult("DENY", "INVALID_MANDATE", "Mandate scopes must be non-empty exact strings; wildcards are not allowed");
  }
  if (hasWildcardOrInvalid(mp.allowedTargets)) {
    return buildResult("DENY", "INVALID_MANDATE", "Mandate allowedTargets must be non-empty exact strings; wildcards are not allowed");
  }

  // 1c. Audience binding: verifier must declare its own audience and it must match exactly
  if (typeof options.expectedAudience !== "string" || options.expectedAudience.length === 0) {
    return buildResult(
      "DENY",
      "AUDIENCE_MISMATCH",
      "Verifier audience (expectedAudience) is not configured; refusing to verify unbound mandate",
    );
  }
  if (mp.aud !== options.expectedAudience) {
    return buildResult(
      "DENY",
      "AUDIENCE_MISMATCH",
      'Mandate audience "' + mp.aud + '" does not match verifier audience "' + options.expectedAudience + '"',
    );
  }

  // 1d. Resolve the TRUSTED human key (never trust the self-embedded key blindly)
  const trust = await resolveTrustedHumanKey(mandate, options, now);
  if (!trust.ok) {
    return buildResult("DENY", "UNTRUSTED_HUMAN_KEY", trust.reason);
  }
  const trustedHumanKey = trust.key;

  // 2. Verify human signature on mandate (direct ES256 or WebAuthn Passkey assertion) with the trusted key
  const canonicalMandate = canonicalize(mp);
  if (mandate.webauthn) {
    const challenge = await sha256Base64Url(canonicalMandate);
    const webauthnCheck = await verifyWebAuthnAssertion({
      assertion: mandate.webauthn,
      expectedChallenge: challenge,
      humanPublicKey: trustedHumanKey,
      options: options.webauthnOptions,
    });
    if (!webauthnCheck.valid) {
      return buildResult(
        "DENY",
        "INVALID_HUMAN_SIGNATURE",
        webauthnCheck.reason ?? "Invalid WebAuthn Passkey assertion on mandate",
      );
    }
  } else {
    if (!mandate.humanSignature) {
      return buildResult("DENY", "INVALID_HUMAN_SIGNATURE", "Missing human signature on mandate");
    }
    const humanSigOk = await verifyES256(canonicalMandate, mandate.humanSignature, trustedHumanKey);
    if (!humanSigOk) {
      return buildResult("DENY", "INVALID_HUMAN_SIGNATURE", "Human ES256 signature verification failed");
    }
  }

  // 3. Verify key binding & mandate JTI binding
  if (agentRequest.agentPublicKey !== mp.agentPublicKey) {
    return buildResult(
      "DENY",
      "KEY_BINDING_MISMATCH",
      "Agent public key does not match the agentPublicKey bound in the human mandate",
    );
  }
  if (rp.mandateJti !== mp.jti) {
    return buildResult(
      "DENY",
      "KEY_BINDING_MISMATCH",
      "Agent request mandateJti does not match mandate payload jti",
    );
  }

  // 4. Verify agent Ed25519 signature over canonical request payload
  const canonicalRequest = canonicalize(rp);
  const agentSigOk = await verifyEd25519(
    canonicalRequest,
    agentRequest.agentSignature,
    mp.agentPublicKey,
  );
  if (!agentSigOk) {
    return buildResult("DENY", "INVALID_AGENT_SIGNATURE", "Agent Ed25519 signature verification failed");
  }

  // 5. Time validity (mandate window + request freshness)
  const effectiveNbf = mp.nbf ?? mp.iat;
  if (now < effectiveNbf) {
    return buildResult("DENY", "MANDATE_NOT_YET_VALID", "Mandate is not yet valid (now < nbf/iat)");
  }
  if (now >= mp.exp) {
    return buildResult("DENY", "MANDATE_EXPIRED", "Mandate has expired (now >= exp)");
  }
  if (Math.abs(now - rp.timestamp) > maxSkew) {
    return buildResult(
      "DENY",
      "TIMESTAMP_SKEW",
      `Agent request timestamp skew exceeds ${maxSkew}s window`,
    );
  }

  // 6. Revocation check (local kill-switch + optional remote revocation URL)
  if (store) {
    const locallyRevoked = await store.isRevoked(mp.jti);
    if (locallyRevoked) {
      return buildResult("DENY", "MANDATE_REVOKED", "Mandate has been revoked");
    }
  }
  if (options.checkRemoteRevocation) {
    let remoteFailure: string | undefined;
    try {
      const remotelyRevoked = await options.checkRemoteRevocation(mp.revocationUrl ?? "", mp.jti);
      if (remotelyRevoked === true) {
        return buildResult("DENY", "MANDATE_REVOKED", "Mandate has been revoked remotely");
      }
      if (remotelyRevoked !== false) {
        remoteFailure = "Remote revocation checker returned a non-boolean result";
      }
    } catch (err) {
      remoteFailure = err instanceof Error ? err.message : "Remote revocation check failed";
    }
    if (remoteFailure !== undefined && options.allowRevocationFailOpen !== true) {
      return buildResult("DENY", "REVOCATION_UNAVAILABLE", "Revocation status unavailable: " + remoteFailure);
    }
  } else if (mp.revocationUrl && !store && options.allowRevocationFailOpen !== true) {
    return buildResult(
      "DENY",
      "REVOCATION_UNAVAILABLE",
      "Mandate declares revocationUrl but no revocation checker or state store is configured",
    );
  }

  // 7. Replay nonce protection
  if (!rp.nonce || typeof rp.nonce !== "string") {
    return buildResult("DENY", "MANDATE_MALFORMED", "Agent request missing replay-protection nonce");
  }
  if (store) {
    const seen = await store.hasSeenNonce(mp.jti, rp.nonce);
    if (seen) {
      return buildResult("DENY", "REPLAY_DETECTED", `Nonce "${rp.nonce}" has already been used`);
    }
  }

  // Resolve exact decimal amounts (prevents IEEE-754 drift and dual-field smuggling)
  const reqAmt = resolveExactAmount(rp.amount, rp.amountDecimal);
  if (!reqAmt.valid) {
    return buildResult("DENY", "MANDATE_MALFORMED", reqAmt.reason ?? "Invalid request amount");
  }
  const maxAmt = resolveExactAmount(mp.maxAmount, mp.maxAmountDecimal);
  if (!maxAmt.valid) {
    return buildResult("DENY", "INVALID_MANDATE", maxAmt.reason ?? "Invalid mandate maxAmount");
  }

  // 8. Cross-check expected server-side parameters (prevents signed-header vs actual-arg mismatch)
  if (options.expectedAction && rp.action !== options.expectedAction) {
    return buildResult(
      "DENY",
      "SCOPE_DENIED",
      `Signed request action "${rp.action}" does not match expected action "${options.expectedAction}"`,
    );
  }
  if (options.expectedTarget && rp.target !== options.expectedTarget) {
    return buildResult(
      "DENY",
      "TARGET_DENIED",
      `Signed request target "${rp.target}" does not match expected target "${options.expectedTarget}"`,
    );
  }
  if (options.expectedAmount !== undefined) {
    const expMinor = parseDecimalToMinorUnits(options.expectedAmount);
    if (reqAmt.minorUnits !== expMinor) {
      return buildResult(
        "DENY",
        "AMOUNT_EXCEEDED",
        `Signed request amount (${reqAmt.numeric}) does not match actual invocation amount (${options.expectedAmount})`,
      );
    }
  }
  if (
    options.expectedCurrency &&
    rp.currency &&
    rp.currency.toUpperCase() !== options.expectedCurrency.toUpperCase()
  ) {
    return buildResult(
      "DENY",
      "CURRENCY_MISMATCH",
      `Signed request currency "${rp.currency}" does not match expected "${options.expectedCurrency}"`,
    );
  }

  // 9. Scope check
  if (!matchScope(mp.scopes, rp.action)) {
    return buildResult(
      "DENY",
      "SCOPE_DENIED",
      `Action "${rp.action}" is not permitted by mandate scopes [${mp.scopes.join(", ")}]`,
    );
  }

  // 10. Allowed target check
  if (!matchTarget(mp.allowedTargets, rp.target)) {
    return buildResult(
      "DENY",
      "TARGET_DENIED",
      `Target "${rp.target}" is not permitted by mandate allowedTargets`,
    );
  }

  // 10a. Currency & optional signed FX conversion into mandate currency
  const currentUsage = store ? await store.getUsage(mp.jti) : { spent: 0, calls: 0 };
  const fxAmtRes = await resolveAmountInTargetCurrency({
    reqAmtMinorUnits: reqAmt.minorUnits,
    ...(rp.currency !== undefined ? { reqCurrency: rp.currency } : {}),
    ...(mp.currency !== undefined ? { targetCurrency: mp.currency } : {}),
    ...(mp.policy?.fx !== undefined ? { fxPolicy: mp.policy.fx } : {}),
    ...(options.fxRateTable !== undefined ? { fxRateTable: options.fxRateTable } : {}),
    ...(options.trustedFxIssuers !== undefined ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
    now,
  });
  if (!fxAmtRes.ok) {
    return buildResult("DENY", fxAmtRes.errorCode, fxAmtRes.reason, { usage: currentUsage });
  }
  const effectiveAmtMinorUnits = fxAmtRes.minorUnits;
  const effectiveAmtNumeric = fxAmtRes.numeric;

  // 10b. Prompt-Injection Policy Firewall (intentHash, UTC hours, step-up proof, geo-fence)
  const policyRes = await verifyPolicyFirewall({
    policy: mp.policy,
    agentRequest,
    mandateJti: mp.jti,
    trustedHumanKey,
    now,
    effectiveAmountMinorUnits: effectiveAmtMinorUnits,
    expectedAction: options.expectedAction ?? rp.action,
    expectedTarget: options.expectedTarget ?? rp.target,
    ...(options.expectedIntentParams !== undefined ? { expectedIntentParams: options.expectedIntentParams } : {}),
    ...(options.expectedCountry !== undefined ? { expectedCountry: options.expectedCountry } : {}),
    ...(options.maxStepUpAgeSeconds !== undefined ? { maxStepUpAgeSeconds: options.maxStepUpAgeSeconds } : {}),
  });
  if (!policyRes.ok) {
    return buildResult("DENY", policyRes.errorCode, policyRes.reason);
  }

  // 11. Call count & cumulative monetary spend check (exact integer minor units)
  if (mp.maxCalls !== undefined && currentUsage.calls + 1 > mp.maxCalls) {
    return buildResult(
      "DENY",
      "MAX_CALLS_EXCEEDED",
      `Call limit exceeded (${currentUsage.calls + 1} > ${mp.maxCalls})`,
      { usage: currentUsage },
    );
  }

  if (maxAmt.hasAmount) {
    const spentMinor = parseDecimalToMinorUnits(currentUsage.spent);
    const projectedMinor = spentMinor + effectiveAmtMinorUnits;
    if (projectedMinor > maxAmt.minorUnits) {
      const remaining = Math.max(0, minorUnitsToNumber(maxAmt.minorUnits - spentMinor));
      return buildResult(
        "DENY",
        "AMOUNT_EXCEEDED",
        `Amount ${effectiveAmtNumeric} exceeds remaining mandate budget (spent ${currentUsage.spent} + ${effectiveAmtNumeric} > max ${maxAmt.numeric})`,
        { usage: currentUsage, remainingBudget: remaining },
      );
    }
  }

  // 11b. Sliding-window velocity check (stops runaway agent loops before committing usage)
  if (mp.policy?.velocity) {
    const velEvents = store?.getVelocityEvents
      ? await store.getVelocityEvents(mp.jti, now - mp.policy.velocity.windowSeconds)
      : [];
    const velRes = checkVelocityLimit(mp.policy.velocity, velEvents, effectiveAmtMinorUnits, now);
    if (!velRes.ok) {
      return buildResult("DENY", velRes.errorCode, velRes.reason, { usage: currentUsage });
    }
  }

  // 11c. Calendar-aligned recurring budget check (before committing nonce or usage)
  let recurringCommit: { periodKey: string; amountNumeric: number } | undefined;
  if (mp.policy?.recurringBudget) {
    const validatedRb = validateRecurringBudget(mp.policy.recurringBudget);
    if (!validatedRb.ok) {
      return buildResult("DENY", "INVALID_MANDATE", validatedRb.reason, { usage: currentUsage });
    }
    const rbAmtRes = await resolveAmountInTargetCurrency({
      reqAmtMinorUnits: reqAmt.minorUnits,
      ...(rp.currency !== undefined ? { reqCurrency: rp.currency } : {}),
      targetCurrency: validatedRb.currency,
      ...(mp.policy.fx !== undefined ? { fxPolicy: mp.policy.fx } : {}),
      ...(options.fxRateTable !== undefined ? { fxRateTable: options.fxRateTable } : {}),
      ...(options.trustedFxIssuers !== undefined ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
      now,
    });
    if (!rbAmtRes.ok) {
      return buildResult("DENY", rbAmtRes.errorCode, rbAmtRes.reason, { usage: currentUsage });
    }
    const period = getRecurringBudgetPeriod(mp.policy.recurringBudget, now);
    const periodUsage = store?.getPeriodUsage
      ? await store.getPeriodUsage(mp.jti, period.periodKey)
      : { spent: 0, calls: 0 };
    const rbRes = checkRecurringBudget(mp.policy.recurringBudget, periodUsage, rbAmtRes.minorUnits, now);
    if (!rbRes.ok) {
      return buildResult("DENY", rbRes.errorCode, rbRes.reason, { usage: currentUsage });
    }
    recurringCommit = { periodKey: period.periodKey, amountNumeric: rbAmtRes.numeric };
  }

  // 12. Commit nonce & usage to store
  let updatedUsage: MandateUsage = {
    spent: minorUnitsToNumber(parseDecimalToMinorUnits(currentUsage.spent) + effectiveAmtMinorUnits),
    calls: currentUsage.calls + 1,
    lastUsedAt: now,
  };
  if (store) {
    const ttl = Math.max(60, mp.exp - now + maxSkew);
    await store.recordNonce(mp.jti, rp.nonce, ttl);
    updatedUsage = await store.recordUsage(mp.jti, effectiveAmtNumeric, 1);
    if (mp.policy?.velocity && store.recordVelocityEvent) {
      await store.recordVelocityEvent(
        mp.jti,
        { timestamp: now, amount: effectiveAmtNumeric },
        now - mp.policy.velocity.windowSeconds,
      );
    }
    if (recurringCommit && store.recordPeriodUsage) {
      await store.recordPeriodUsage(mp.jti, recurringCommit.periodKey, recurringCommit.amountNumeric, 1);
    }
  }

  const remainingBudget = maxAmt.hasAmount
    ? Math.max(0, minorUnitsToNumber(maxAmt.minorUnits - parseDecimalToMinorUnits(updatedUsage.spent)))
    : undefined;

  return buildResult("ALLOW", undefined, undefined, {
    usage: updatedUsage,
    ...(remainingBudget !== undefined ? { remainingBudget } : {}),
  });
}
