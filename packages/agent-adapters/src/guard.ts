import {
  computeIntentHash,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  verifyAgentRequest,
  type HeaderBag,
  type MandateErrorCode,
  type McpMandateEnvelope,
  type SignedMandate,
} from "@mandate-protocol/sdk";
import type { MandateContext, McpToolExtra } from "@mandate-protocol/mcp-middleware";
import type {
  AdapterGuardOptions,
  MandateAllowInfo,
  MandateDenialPayload,
  ProofSource,
} from "./types.js";

/**
 * Returns a plain-English explanation suitable for surfacing directly to an LLM
 * or end user when a Mandate Protocol check denies a tool call.
 */
export function describeErrorCode(
  code: MandateErrorCode,
  fallbackReason?: string,
): string {
  switch (code) {
    case "MANDATE_MISSING":
      return "This tool call is missing a signed human mandate authorization proof.";
    case "MANDATE_MALFORMED":
    case "INVALID_MANDATE":
      return "The attached mandate proof is malformed or structurally invalid.";
    case "UNTRUSTED_HUMAN_KEY":
      return "The human signer key on this mandate is not trusted by this server.";
    case "INVALID_HUMAN_SIGNATURE":
      return "The human signature on this mandate failed cryptographic verification.";
    case "INVALID_AGENT_SIGNATURE":
      return "The agent signature on this tool request is invalid.";
    case "INVALID_DELEGATION_SIGNATURE":
      return "A sub-mandate delegation signature in the authorization chain is invalid.";
    case "KEY_BINDING_MISMATCH":
      return "The agent signing this request does not match the agent authorized by the mandate.";
    case "MANDATE_EXPIRED":
      return "This mandate has expired and can no longer authorize tool calls.";
    case "MANDATE_NOT_YET_VALID":
      return "This mandate is not active yet.";
    case "TIMESTAMP_SKEW":
      return "The agent request timestamp is outside the allowed clock skew window.";
    case "AUDIENCE_MISMATCH":
      return "This mandate was issued for a different service audience.";
    case "SCOPE_DENIED":
      return "This mandate does not grant permission for the requested tool action.";
    case "TARGET_DENIED":
      return "This mandate does not allow calling this target tool or endpoint.";
    case "CURRENCY_MISMATCH":
      return "The requested currency does not match the mandate's authorized currency.";
    case "AMOUNT_EXCEEDED":
      return "This request exceeds the remaining spending budget authorized by the human.";
    case "MAX_CALLS_EXCEEDED":
      return "This mandate has reached its maximum allowed number of tool calls.";
    case "VELOCITY_LIMIT_EXCEEDED":
      return "This request exceeded the mandate's sliding-window rate or spend velocity limit.";
    case "REPLAY_DETECTED":
      return "This signed agent request nonce was already used (replay blocked).";
    case "MANDATE_REVOKED":
    case "PARENT_MANDATE_REVOKED":
      return "This mandate was revoked by the human (kill-switch active).";
    case "REVOCATION_CHECK_FAILED":
    case "REVOCATION_UNAVAILABLE":
      return "Could not verify revocation status; failing closed for safety.";
    case "INTENT_HASH_MISMATCH":
      return "Tool arguments do not match the cryptographically signed intentHash (possible argument tampering or prompt injection).";
    case "TIME_WINDOW_DENIED":
      return "This mandate only permits execution during specific UTC hours.";
    case "GEO_DENIED":
      return "This request originated from a country not permitted by the mandate.";
    case "STEP_UP_REQUIRED":
      return "This amount requires a fresh human step-up approval (e.g. Face ID / passkey confirmation) before proceeding.";
    case "MULTISIG_QUORUM_NOT_MET":
      return "This high-value action does not have enough co-signer approvals to meet the mandate quorum.";
    case "ATTENUATION_VIOLATION":
    case "DELEGATION_DEPTH_EXCEEDED":
      return "The delegated sub-mandate exceeds the scope or depth permitted by its parent mandate.";
    default:
      return fallbackReason ?? "Mandate verification denied this tool call.";
  }
}

export function isStepUpPossible(
  code: MandateErrorCode,
  mandate?: SignedMandate,
): boolean {
  if (code === "STEP_UP_REQUIRED") return true;
  if (
    code === "AMOUNT_EXCEEDED" &&
    mandate?.payload?.policy?.stepUpThreshold !== undefined
  ) {
    return true;
  }
  return false;
}

export function extractEnvelopeFromSource(
  source: ProofSource,
): McpMandateEnvelope | null {
  if (!source || typeof source !== "object") return null;
  if (typeof Headers !== "undefined" && source instanceof Headers) {
    return decodeMandateHeaders(source);
  }
  const fromMeta = decodeMcpMandateMeta(source);
  if (fromMeta) return fromMeta;

  const rec = source as Record<string, unknown>;
  if (rec["headers"] && typeof rec["headers"] === "object") {
    const fromHeaders = decodeMandateHeaders(rec["headers"] as HeaderBag);
    if (fromHeaders) return fromHeaders;
  }
  // Check if source itself is a flat header map
  const asHeaders = decodeMandateHeaders(rec as HeaderBag);
  if (asHeaders) return asHeaders;

  return null;
}

export function stripProofFields<T extends Record<string, unknown>>(args: T): T {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k === "_mandate" || k === "_meta") continue;
    clean[k] = v;
  }
  return clean as T;
}

export type GuardExecutionResult<TResult> =
  | {
      allowed: true;
      result: TResult;
      info: MandateAllowInfo;
    }
  | {
      allowed: false;
      denial: MandateDenialPayload;
    };

/**
 * Core adapter guard used by OpenAI, Anthropic, and LangChain adapters.
 * Verifies the mandate + agent request + intentHash binding, records audit receipts,
 * and returns a discriminated union (never throws a MandateGuardError).
 */
export async function executeWithMandateGuard<
  TArgs extends Record<string, unknown>,
  TResult,
>(
  toolName: string,
  rawArgs: TArgs,
  extra: unknown,
  options: AdapterGuardOptions<TArgs>,
  handler: (
    cleanArgs: TArgs,
    mandateContext: MandateContext,
  ) => Promise<TResult> | TResult,
): Promise<GuardExecutionResult<TResult>> {
  const cleanArgs = stripProofFields(rawArgs);

  let envelope: McpMandateEnvelope | null =
    extractEnvelopeFromSource(extra as ProofSource) ??
    extractEnvelopeFromSource(rawArgs as ProofSource);

  if (!envelope && options.resolveProof) {
    const resolved = await options.resolveProof({
      toolName,
      args: cleanArgs,
      extra,
    });
    envelope = extractEnvelopeFromSource(resolved);
  }

  const expectedAmount = options.extractAmount
    ? options.extractAmount(cleanArgs)
    : undefined;
  const expectedCurrency = options.extractCurrency
    ? options.extractCurrency(cleanArgs)
    : undefined;
  const expectedCountry = options.extractCountry
    ? options.extractCountry(cleanArgs, (extra ?? {}) as McpToolExtra)
    : undefined;

  let expectedIntentParams: Record<string, unknown> | undefined;
  if (options.extractIntentParams) {
    expectedIntentParams = options.extractIntentParams(cleanArgs);
  } else if (
    !options.disableAutoIntentParams &&
    (envelope?.mandate?.payload?.policy?.intentHash ||
      envelope?.agentRequest?.payload?.intentHash)
  ) {
    expectedIntentParams = cleanArgs;
  }

  // Verify agent-signed intentHash against live tool args even when mandate.policy.intentHash
  // is not pinned (defends against argument tampering between agent signing and tool execution).
  if (
    envelope &&
    !options.disableAutoIntentParams &&
    envelope.agentRequest?.payload?.intentHash &&
    expectedIntentParams !== undefined
  ) {
    const recomputed = await computeIntentHash({
      action: options.requiredScope,
      target: options.target,
      params: expectedIntentParams,
    });
    if (recomputed !== envelope.agentRequest.payload.intentHash) {
      const denial: MandateDenialPayload = {
        allowed: false,
        denied: true,
        errorCode: "INTENT_HASH_MISMATCH",
        reason:
          "Live tool arguments do not match agentRequest.payload.intentHash (argument tampering detected)",
        plainEnglishReason: describeErrorCode("INTENT_HASH_MISMATCH"),
        stepUpPossible: false,
      };
      if (options.onDecision) {
        await options.onDecision({
          decision: "DENY",
          errorCode: "INTENT_HASH_MISMATCH",
        });
      }
      return { allowed: false, denial };
    }
  }

  const verifyResult = await verifyAgentRequest({
    mandate: envelope?.mandate,
    agentRequest: envelope?.agentRequest,
    ...(envelope?.subMandates ? { subMandates: envelope.subMandates } : {}),
    ...(options.maxDelegationDepth !== undefined
      ? { maxDelegationDepth: options.maxDelegationDepth }
      : {}),
    ...(options.maxStepUpAgeSeconds !== undefined
      ? { maxStepUpAgeSeconds: options.maxStepUpAgeSeconds }
      : {}),
    store: options.store,
    expectedAudience: options.expectedAudience,
    ...(options.trustedHumanKeys
      ? { trustedHumanKeys: options.trustedHumanKeys }
      : {}),
    ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
    ...(options.allowRevocationFailOpen !== undefined
      ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
      : {}),
    expectedAction: options.requiredScope,
    expectedTarget: options.target,
    ...(expectedAmount !== undefined ? { expectedAmount } : {}),
    ...(expectedCurrency !== undefined ? { expectedCurrency } : {}),
    ...(expectedCountry !== undefined ? { expectedCountry } : {}),
    ...(expectedIntentParams !== undefined ? { expectedIntentParams } : {}),
    ...(options.checkRemoteRevocation
      ? { checkRemoteRevocation: options.checkRemoteRevocation }
      : {}),
    ...(options.webauthnOptions
      ? { webauthnOptions: options.webauthnOptions }
      : {}),
    ...(options.verifierKeyPair
      ? { verifierKeyPair: options.verifierKeyPair }
      : {}),
    ...(options.verifierId ? { verifierId: options.verifierId } : {}),
    ...(options.now ? { now: options.now() } : {}),
  });

  if (options.ledger && verifyResult.receipt) {
    await options.ledger.append(
      verifyResult.receipt,
      options.now ? options.now() : undefined,
    );
  }

  if (options.onDecision) {
    await options.onDecision({
      decision: verifyResult.decision,
      ...(verifyResult.errorCode ? { errorCode: verifyResult.errorCode } : {}),
      ...(verifyResult.receipt ? { receipt: verifyResult.receipt } : {}),
    });
  }

  if (!verifyResult.valid || !envelope) {
    const code: MandateErrorCode = verifyResult.errorCode ?? "MANDATE_MISSING";
    const reason = verifyResult.reason ?? "Mandate verification failed";
    const denial: MandateDenialPayload = {
      allowed: false,
      denied: true,
      errorCode: code,
      reason,
      plainEnglishReason: describeErrorCode(code, reason),
      stepUpPossible: isStepUpPossible(code, envelope?.mandate),
      ...(verifyResult.receipt?.payload?.receiptId
        ? { receiptId: verifyResult.receipt.payload.receiptId }
        : {}),
    };
    return { allowed: false, denial };
  }

  const mandateContext: MandateContext = {
    mandate: envelope.mandate,
    agentRequest: envelope.agentRequest,
    ...(envelope.subMandates ? { subMandates: envelope.subMandates } : {}),
    ...(verifyResult.delegationDepth !== undefined
      ? { delegationDepth: verifyResult.delegationDepth }
      : {}),
    ...(verifyResult.effectiveAgentPublicKey !== undefined
      ? { effectiveAgentPublicKey: verifyResult.effectiveAgentPublicKey }
      : {}),
    ...(verifyResult.chainJtis !== undefined
      ? { chainJtis: verifyResult.chainJtis }
      : {}),
    ...(verifyResult.usage !== undefined ? { usage: verifyResult.usage } : {}),
    ...(verifyResult.remainingBudget !== undefined
      ? { remainingBudget: verifyResult.remainingBudget }
      : {}),
    ...(verifyResult.receipt !== undefined
      ? { receipt: verifyResult.receipt }
      : {}),
  };

  const result = await handler(cleanArgs, mandateContext);
  return {
    allowed: true,
    result,
    info: {
      ...(verifyResult.receipt?.payload?.receiptId
        ? { receiptId: verifyResult.receipt.payload.receiptId }
        : {}),
      ...(verifyResult.remainingBudget !== undefined
        ? { remainingBudget: verifyResult.remainingBudget }
        : {}),
      mandateContext,
    },
  };
}

export function attachReceiptToResult(
  result: unknown,
  receiptId: string | undefined,
  includeReceiptId: boolean | undefined,
): unknown {
  if (includeReceiptId === false || !receiptId) return result;
  if (result && typeof result === "object" && !Array.isArray(result)) {
    return {
      ...(result as Record<string, unknown>),
      _mandateReceiptId: receiptId,
    };
  }
  return result;
}

export function formatSerializedAllow(
  result: unknown,
  receiptId: string | undefined,
  includeReceiptId: boolean | undefined,
): string {
  const enriched = attachReceiptToResult(result, receiptId, includeReceiptId);
  if (typeof enriched === "string") {
    return includeReceiptId !== false && receiptId
      ? `${enriched}\n[mandate_receipt:${receiptId}]`
      : enriched;
  }
  return JSON.stringify(enriched);
}

export function formatSerializedDenial(denial: MandateDenialPayload): string {
  return JSON.stringify(denial);
}
