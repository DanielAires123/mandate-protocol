import { canonicalize, sha256Base64Url } from "./canonical.js";
import { signEd25519, verifyES256, verifyEd25519, verifyWebAuthnAssertion } from "./crypto.js";
import {
  hasWildcardOrInvalid,
  issueExecutionReceipt,
  matchScope,
  matchTarget,
  resolveTrustedHumanKey,
} from "./mandate.js";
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
  MandateErrorCode,
  MandatePayload,
  MandatePolicy,
  SignedAgentRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
  SubMandatePayload,
  VerifyAgentRequestOptions,
  VerifyAgentRequestResult,
} from "./types.js";

export const DEFAULT_MAX_DELEGATION_DEPTH = 3;

export interface IssueSubMandateInput {
  /** Immediate parent: either the root Human SignedMandate or a parent SignedSubMandate */
  parent: SignedMandate | SignedSubMandate;
  /** Optional explicit sub-mandate JTI (defaults to UUID v4) */
  jti?: string;
  /** Base64url SPKI Ed25519 public key of the specialist sub-agent receiving delegation */
  delegatePublicKey: string;
  /** Attenuated scopes — MUST be a subset of parent scopes (no wildcards) */
  scopes: string[];
  /** Attenuated targets — MUST be a subset of parent allowedTargets (no wildcards) */
  allowedTargets: string[];
  /** Optional attenuated cumulative monetary cap (MUST be <= parent maxAmount) */
  maxAmount?: number;
  /** Optional exact decimal string attenuated cap */
  maxAmountDecimal?: string;
  /** Optional ISO-4217 currency code (must match parent currency if parent specifies one) */
  currency?: string;
  /** Optional attenuated max calls (MUST be <= parent maxCalls) */
  maxCalls?: number;
  /** Not-before Unix seconds (defaults to parent nbf/iat or now, whichever is later) */
  nbf?: number;
  /** Issued-at Unix seconds (defaults to now) */
  iat?: number;
  /** Explicit expiry Unix seconds (MUST be <= parent exp) */
  exp?: number;
  /** Lifetime in seconds if exp is omitted (clamped to parent exp if not exceeding) */
  ttlSeconds?: number;
  /** Optional policy constraints (can only tighten parent policy) */
  policy?: MandatePolicy;
  /** Optional non-sensitive metadata */
  metadata?: Record<string, string | number | boolean>;
}

function isSignedSubMandate(m: SignedMandate | SignedSubMandate): m is SignedSubMandate {
  return "delegatorSignature" in m;
}

interface EffectiveConstraints {
  jti: string;
  rootJti: string;
  depth: number;
  aud: string;
  sub: string;
  activeAgentKey: string;
  scopes: string[];
  allowedTargets: string[];
  maxAmountMinorUnits?: bigint;
  currency?: string;
  maxCalls?: number;
  nbf: number;
  exp: number;
  policy?: MandatePolicy;
}

function constraintsFromRoot(mp: MandatePayload): { ok: true; value: EffectiveConstraints } | { ok: false; reason: string } {
  const maxAmt = resolveExactAmount(mp.maxAmount, mp.maxAmountDecimal);
  if (!maxAmt.valid) {
    return { ok: false, reason: maxAmt.reason ?? "Invalid root mandate maxAmount" };
  }
  return {
    ok: true,
    value: {
      jti: mp.jti,
      rootJti: mp.jti,
      depth: 0,
      aud: mp.aud,
      sub: mp.sub,
      activeAgentKey: mp.agentPublicKey,
      scopes: [...mp.scopes],
      allowedTargets: [...mp.allowedTargets],
      ...(maxAmt.hasAmount ? { maxAmountMinorUnits: maxAmt.minorUnits } : {}),
      ...(mp.currency !== undefined ? { currency: mp.currency.toUpperCase() } : {}),
      ...(mp.maxCalls !== undefined ? { maxCalls: mp.maxCalls } : {}),
      nbf: mp.nbf ?? mp.iat,
      exp: mp.exp,
      ...(mp.policy !== undefined ? { policy: mp.policy } : {}),
    },
  };
}

function constraintsFromSub(sp: SubMandatePayload): { ok: true; value: EffectiveConstraints } | { ok: false; reason: string } {
  const maxAmt = resolveExactAmount(sp.maxAmount, sp.maxAmountDecimal);
  if (!maxAmt.valid) {
    return { ok: false, reason: maxAmt.reason ?? "Invalid sub-mandate maxAmount" };
  }
  return {
    ok: true,
    value: {
      jti: sp.jti,
      rootJti: sp.rootJti,
      depth: sp.depth,
      aud: sp.aud,
      sub: sp.sub,
      activeAgentKey: sp.delegatePublicKey,
      scopes: [...sp.scopes],
      allowedTargets: [...sp.allowedTargets],
      ...(maxAmt.hasAmount ? { maxAmountMinorUnits: maxAmt.minorUnits } : {}),
      ...(sp.currency !== undefined ? { currency: sp.currency.toUpperCase() } : {}),
      ...(sp.maxCalls !== undefined ? { maxCalls: sp.maxCalls } : {}),
      nbf: sp.nbf,
      exp: sp.exp,
      ...(sp.policy !== undefined ? { policy: sp.policy } : {}),
    },
  };
}

function mergeAttenuatedPolicy(
  parentPolicy: MandatePolicy | undefined,
  childPolicy: MandatePolicy | undefined,
): { ok: true; policy?: MandatePolicy } | { ok: false; reason: string } {
  if (!parentPolicy && !childPolicy) {
    return { ok: true };
  }
  const merged: MandatePolicy = { ...(parentPolicy ?? {}) };
  if (!childPolicy) {
    return { ok: true, policy: merged };
  }

  // intentHash: if parent fixed an intentHash, child cannot alter it
  if (childPolicy.intentHash !== undefined) {
    if (parentPolicy?.intentHash !== undefined && childPolicy.intentHash !== parentPolicy.intentHash) {
      return { ok: false, reason: "Child sub-mandate cannot override parent policy.intentHash" };
    }
    merged.intentHash = childPolicy.intentHash;
  }

  // stepUpThreshold: child may only tighten (<= parent)
  if (childPolicy.stepUpThreshold !== undefined) {
    let childTh: bigint;
    try {
      childTh = parseDecimalToMinorUnits(childPolicy.stepUpThreshold);
    } catch {
      return { ok: false, reason: "Child policy.stepUpThreshold is invalid" };
    }
    if (parentPolicy?.stepUpThreshold !== undefined) {
      const parentTh = parseDecimalToMinorUnits(parentPolicy.stepUpThreshold);
      if (childTh > parentTh) {
        return {
          ok: false,
          reason: `Child policy.stepUpThreshold (${childPolicy.stepUpThreshold}) exceeds parent (${parentPolicy.stepUpThreshold})`,
        };
      }
    }
    merged.stepUpThreshold = childPolicy.stepUpThreshold;
  }

  // allowedCountries: child must be a subset of parent allowedCountries
  if (childPolicy.allowedCountries !== undefined) {
    if (!Array.isArray(childPolicy.allowedCountries) || childPolicy.allowedCountries.length === 0) {
      return { ok: false, reason: "Child policy.allowedCountries must be a non-empty array" };
    }
    const childNorm = childPolicy.allowedCountries.map((c) => c.trim().toUpperCase());
    if (parentPolicy?.allowedCountries !== undefined) {
      const parentSet = new Set(parentPolicy.allowedCountries.map((c) => c.trim().toUpperCase()));
      for (const c of childNorm) {
        if (!parentSet.has(c)) {
          return {
            ok: false,
            reason: `Child policy.allowedCountries includes "${c}" not permitted by parent`,
          };
        }
      }
    }
    merged.allowedCountries = childNorm;
  }

  // allowedUtcHours: if parent set a window, every hour allowed by child must be allowed by parent
  if (childPolicy.allowedUtcHours !== undefined) {
    const cw = childPolicy.allowedUtcHours;
    if (
      !Number.isInteger(cw.startHour) ||
      !Number.isInteger(cw.endHour) ||
      cw.startHour < 0 ||
      cw.startHour > 23 ||
      cw.endHour < 0 ||
      cw.endHour > 23
    ) {
      return { ok: false, reason: "Child policy.allowedUtcHours has invalid hour bounds" };
    }
    if (parentPolicy?.allowedUtcHours !== undefined) {
      const pw = parentPolicy.allowedUtcHours;
      const inWindow = (h: number, w: { startHour: number; endHour: number }): boolean =>
        w.startHour === w.endHour
          ? h === w.startHour
          : w.startHour < w.endHour
            ? h >= w.startHour && h < w.endHour
            : h >= w.startHour || h < w.endHour;
      for (let h = 0; h < 24; h++) {
        if (inWindow(h, cw) && !inWindow(h, pw)) {
          return {
            ok: false,
            reason: `Child policy.allowedUtcHours permits UTC hour ${h} which is forbidden by parent`,
          };
        }
      }
    }
    merged.allowedUtcHours = cw;
  }

  // velocity: child may only tighten limits (windowSeconds >= parent, maxCalls/maxAmount <= parent)
  if (childPolicy.velocity !== undefined) {
    const cv = childPolicy.velocity;
    if (typeof cv.windowSeconds !== "number" || !Number.isFinite(cv.windowSeconds) || cv.windowSeconds <= 0) {
      return { ok: false, reason: "Child policy.velocity.windowSeconds must be a positive number" };
    }
    if (parentPolicy?.velocity !== undefined) {
      const pv = parentPolicy.velocity;
      if (cv.windowSeconds < pv.windowSeconds) {
        return {
          ok: false,
          reason: `Child policy.velocity.windowSeconds (${cv.windowSeconds}) cannot be shorter than parent (${pv.windowSeconds})`,
        };
      }
      if (pv.maxCallsPerWindow !== undefined) {
        if (cv.maxCallsPerWindow === undefined || cv.maxCallsPerWindow > pv.maxCallsPerWindow) {
          return {
            ok: false,
            reason: `Child policy.velocity.maxCallsPerWindow cannot exceed parent (${pv.maxCallsPerWindow})`,
          };
        }
      }
      if (pv.maxAmountPerWindow !== undefined) {
        if (cv.maxAmountPerWindow === undefined || parseDecimalToMinorUnits(cv.maxAmountPerWindow) > parseDecimalToMinorUnits(pv.maxAmountPerWindow)) {
          return {
            ok: false,
            reason: `Child policy.velocity.maxAmountPerWindow cannot exceed parent (${pv.maxAmountPerWindow})`,
          };
        }
      }
    }
    merged.velocity = cv;
  }

  // recurringBudget: child cannot drop parent's recurring cap and cannot exceed parent's limit
  if (childPolicy.recurringBudget !== undefined) {
    const childVal = validateRecurringBudget(childPolicy.recurringBudget);
    if (!childVal.ok) {
      return { ok: false, reason: childVal.reason };
    }
    if (parentPolicy?.recurringBudget !== undefined) {
      const parentVal = validateRecurringBudget(parentPolicy.recurringBudget);
      if (!parentVal.ok) {
        return { ok: false, reason: parentVal.reason };
      }
      if (childVal.currency !== parentVal.currency) {
        return {
          ok: false,
          reason: `Child policy.recurringBudget.currency ("${childVal.currency}") must match parent ("${parentVal.currency}")`,
        };
      }
      if (childPolicy.recurringBudget.period !== parentPolicy.recurringBudget.period) {
        return {
          ok: false,
          reason: `Child policy.recurringBudget.period ("${childPolicy.recurringBudget.period}") must match parent ("${parentPolicy.recurringBudget.period}")`,
        };
      }
      if (childPolicy.recurringBudget.period === "month" && childVal.anchorDay !== parentVal.anchorDay) {
        return {
          ok: false,
          reason: `Child policy.recurringBudget.anchor (day ${childVal.anchorDay}) must match parent (day ${parentVal.anchorDay})`,
        };
      }
      if (childVal.limitMinorUnits > parentVal.limitMinorUnits) {
        return {
          ok: false,
          reason: `Child policy.recurringBudget.amount (${childPolicy.recurringBudget.amount}) exceeds parent (${parentPolicy.recurringBudget.amount})`,
        };
      }
    }
    merged.recurringBudget = childPolicy.recurringBudget;
  }

  // fx: child may only tighten allowedCurrencies and maxRateAgeSeconds
  if (childPolicy.fx !== undefined) {
    const pfx = parentPolicy?.fx;
    const cfx = childPolicy.fx;
    const mergedFx = { ...(pfx ?? {}) };

    if (cfx.allowedCurrencies !== undefined) {
      if (!Array.isArray(cfx.allowedCurrencies) || cfx.allowedCurrencies.length === 0) {
        return { ok: false, reason: "Child policy.fx.allowedCurrencies must be a non-empty array" };
      }
      const childNorm = cfx.allowedCurrencies.map((c) => c.trim().toUpperCase());
      if (pfx?.allowedCurrencies !== undefined) {
        const parentSet = new Set(pfx.allowedCurrencies.map((c) => c.trim().toUpperCase()));
        for (const c of childNorm) {
          if (!parentSet.has(c)) {
            return {
              ok: false,
              reason: `Child policy.fx.allowedCurrencies includes "${c}" not permitted by parent`,
            };
          }
        }
      }
      mergedFx.allowedCurrencies = childNorm;
    }

    if (cfx.maxRateAgeSeconds !== undefined) {
      if (typeof cfx.maxRateAgeSeconds !== "number" || !Number.isFinite(cfx.maxRateAgeSeconds) || cfx.maxRateAgeSeconds < 0) {
        return { ok: false, reason: "Child policy.fx.maxRateAgeSeconds must be a non-negative number" };
      }
      if (pfx?.maxRateAgeSeconds !== undefined && cfx.maxRateAgeSeconds > pfx.maxRateAgeSeconds) {
        return {
          ok: false,
          reason: `Child policy.fx.maxRateAgeSeconds (${cfx.maxRateAgeSeconds}) exceeds parent (${pfx.maxRateAgeSeconds})`,
        };
      }
      mergedFx.maxRateAgeSeconds = cfx.maxRateAgeSeconds;
    }

    merged.fx = mergedFx;
  }

  return { ok: true, policy: merged };
}

/**
 * Checks mathematical attenuation from `parent` constraints to `child` SubMandatePayload.
 */
function checkAttenuation(
  parent: EffectiveConstraints,
  child: SubMandatePayload,
): { ok: true; effective: EffectiveConstraints } | { ok: false; reason: string } {
  if (child.parentJti !== parent.jti) {
    return { ok: false, reason: `Child parentJti ("${child.parentJti}") does not match parent jti ("${parent.jti}")` };
  }
  if (child.rootJti !== parent.rootJti) {
    return { ok: false, reason: `Child rootJti ("${child.rootJti}") does not match root jti ("${parent.rootJti}")` };
  }
  if (child.depth !== parent.depth + 1) {
    return { ok: false, reason: `Child depth (${child.depth}) must equal parent depth + 1 (${parent.depth + 1})` };
  }
  if (child.aud !== parent.aud) {
    return { ok: false, reason: `Child aud ("${child.aud}") must equal parent aud ("${parent.aud}")` };
  }
  if (child.sub !== parent.sub) {
    return { ok: false, reason: `Child sub ("${child.sub}") must equal parent sub ("${parent.sub}")` };
  }
  if (child.delegatorPublicKey !== parent.activeAgentKey) {
    return { ok: false, reason: "Child delegatorPublicKey does not match parent's delegated agent public key" };
  }
  if (!child.delegatePublicKey || typeof child.delegatePublicKey !== "string") {
    return { ok: false, reason: "Child delegatePublicKey is required" };
  }

  // Scopes: non-empty, no wildcards, subset of parent scopes
  if (hasWildcardOrInvalid(child.scopes)) {
    return { ok: false, reason: "Child scopes must be non-empty exact strings without wildcards" };
  }
  const parentScopeSet = new Set(parent.scopes);
  for (const s of child.scopes) {
    if (!parentScopeSet.has(s)) {
      return { ok: false, reason: `Scope escalation: child scope "${s}" is not in parent scopes` };
    }
  }

  // Targets: non-empty, no wildcards, subset of parent allowedTargets
  if (hasWildcardOrInvalid(child.allowedTargets)) {
    return { ok: false, reason: "Child allowedTargets must be non-empty exact strings without wildcards" };
  }
  const parentTargetSet = new Set(parent.allowedTargets);
  for (const t of child.allowedTargets) {
    if (!parentTargetSet.has(t)) {
      return { ok: false, reason: `Target escalation: child target "${t}" is not in parent allowedTargets` };
    }
  }

  // Time window: child.nbf >= parent.nbf && child.exp <= parent.exp && child.nbf < child.exp
  if (typeof child.nbf !== "number" || typeof child.exp !== "number" || typeof child.iat !== "number") {
    return { ok: false, reason: "Child sub-mandate must include numeric nbf, iat, and exp" };
  }
  if (child.nbf < parent.nbf) {
    return { ok: false, reason: `Time escalation: child nbf (${child.nbf}) is earlier than parent nbf (${parent.nbf})` };
  }
  if (child.exp > parent.exp) {
    return { ok: false, reason: `TTL escalation: child exp (${child.exp}) exceeds parent exp (${parent.exp})` };
  }
  if (child.nbf >= child.exp) {
    return { ok: false, reason: `Invalid time window: child nbf (${child.nbf}) >= child exp (${child.exp})` };
  }

  // Monetary cap: child maxAmount <= parent maxAmount, same currency
  const childAmt = resolveExactAmount(child.maxAmount, child.maxAmountDecimal);
  if (!childAmt.valid) {
    return { ok: false, reason: childAmt.reason ?? "Invalid child maxAmount" };
  }
  const childCurrency = child.currency?.toUpperCase();
  if (parent.currency !== undefined && childCurrency !== undefined && childCurrency !== parent.currency) {
    return {
      ok: false,
      reason: `Currency escalation: child currency "${childCurrency}" does not match parent "${parent.currency}"`,
    };
  }
  let effectiveMaxAmount = parent.maxAmountMinorUnits;
  if (childAmt.hasAmount) {
    if (parent.maxAmountMinorUnits !== undefined && childAmt.minorUnits > parent.maxAmountMinorUnits) {
      return {
        ok: false,
        reason: `Budget escalation: child maxAmount (${minorUnitsToNumber(childAmt.minorUnits)}) exceeds parent maxAmount (${minorUnitsToNumber(parent.maxAmountMinorUnits)})`,
      };
    }
    effectiveMaxAmount = childAmt.minorUnits;
  }
  const effectiveCurrency = childCurrency ?? parent.currency;

  // Call cap: child maxCalls <= parent maxCalls
  let effectiveMaxCalls = parent.maxCalls;
  if (child.maxCalls !== undefined) {
    if (!Number.isInteger(child.maxCalls) || child.maxCalls < 0) {
      return { ok: false, reason: "Child maxCalls must be a non-negative integer" };
    }
    if (parent.maxCalls !== undefined && child.maxCalls > parent.maxCalls) {
      return {
        ok: false,
        reason: `Call-limit escalation: child maxCalls (${child.maxCalls}) exceeds parent maxCalls (${parent.maxCalls})`,
      };
    }
    effectiveMaxCalls = child.maxCalls;
  }

  // Policy attenuation
  const policyMerge = mergeAttenuatedPolicy(parent.policy, child.policy);
  if (!policyMerge.ok) {
    return { ok: false, reason: policyMerge.reason };
  }

  return {
    ok: true,
    effective: {
      jti: child.jti,
      rootJti: child.rootJti,
      depth: child.depth,
      aud: child.aud,
      sub: child.sub,
      activeAgentKey: child.delegatePublicKey,
      scopes: [...child.scopes],
      allowedTargets: [...child.allowedTargets],
      ...(effectiveMaxAmount !== undefined ? { maxAmountMinorUnits: effectiveMaxAmount } : {}),
      ...(effectiveCurrency !== undefined ? { currency: effectiveCurrency } : {}),
      ...(effectiveMaxCalls !== undefined ? { maxCalls: effectiveMaxCalls } : {}),
      nbf: child.nbf,
      exp: child.exp,
      ...(policyMerge.policy !== undefined ? { policy: policyMerge.policy } : {}),
    },
  };
}

/**
 * Issues and signs an attenuated child SubMandate from an Orchestrator Agent to a Specialist Sub-Agent.
 * Enforces mathematical attenuation upfront and signs with the delegating agent's Ed25519 key.
 */
export async function issueSubMandate(
  input: IssueSubMandateInput,
  delegatorPrivateKey: CryptoKey | string,
): Promise<SignedSubMandate> {
  const parentConstraintsRes = isSignedSubMandate(input.parent)
    ? constraintsFromSub(input.parent.payload)
    : constraintsFromRoot(input.parent.payload);

  if (!parentConstraintsRes.ok) {
    throw new Error(`issueSubMandate: invalid parent mandate — ${parentConstraintsRes.reason}`);
  }
  const parent = parentConstraintsRes.value;

  const now = Math.floor(Date.now() / 1000);
  const iat = input.iat ?? now;
  const nbf = input.nbf ?? Math.max(parent.nbf, iat);
  const exp = input.exp ?? (input.ttlSeconds !== undefined ? iat + input.ttlSeconds : parent.exp);

  const payload: SubMandatePayload = {
    version: "0.1",
    jti: input.jti ?? globalThis.crypto.randomUUID(),
    parentJti: parent.jti,
    rootJti: parent.rootJti,
    depth: parent.depth + 1,
    aud: parent.aud,
    sub: parent.sub,
    delegatorPublicKey: parent.activeAgentKey,
    delegatePublicKey: input.delegatePublicKey,
    scopes: [...input.scopes],
    allowedTargets: [...input.allowedTargets],
    ...(input.maxAmount !== undefined ? { maxAmount: input.maxAmount } : {}),
    ...(input.maxAmountDecimal !== undefined ? { maxAmountDecimal: input.maxAmountDecimal } : {}),
    ...(input.currency !== undefined
      ? { currency: input.currency.toUpperCase() }
      : parent.currency !== undefined
        ? { currency: parent.currency }
        : {}),
    ...(input.maxCalls !== undefined ? { maxCalls: input.maxCalls } : {}),
    nbf,
    iat,
    exp,
    ...(input.policy !== undefined ? { policy: input.policy } : {}),
    ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
  };

  const att = checkAttenuation(parent, payload);
  if (!att.ok) {
    throw new Error(`issueSubMandate attenuation error: ${att.reason}`);
  }

  const delegatorSignature = await signEd25519(canonicalize(payload), delegatorPrivateKey);
  return {
    payload,
    delegatorSignature,
    alg: "EdDSA",
  };
}

export interface VerifyDelegationChainOptions extends Omit<VerifyAgentRequestOptions, "mandate" | "agentRequest" | "subMandates"> {
  rootMandate: SignedMandate | null | undefined;
  subMandates: SignedSubMandate[];
  /** Optional signed agent request from the leaf sub-agent; if provided, verified against the attenuated chain */
  agentRequest?: SignedAgentRequest | null | undefined;
}

/**
 * Verifies a full Human -> Agent A -> ... -> Specialist Agent N delegation chain with
 * strict mathematical attenuation, fail-closed ancestor revocation, and optional leaf request verification.
 */
export async function verifyDelegationChain(
  options: VerifyDelegationChainOptions,
): Promise<VerifyAgentRequestResult> {
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const maxSkew = options.maxTimestampSkewSeconds ?? 300;
  const verifierId = options.verifierId ?? "mandate-verifier-v0.1";
  const { rootMandate, subMandates, agentRequest, store } = options;

  const chainJtis: string[] = [];
  if (rootMandate?.payload?.jti) chainJtis.push(rootMandate.payload.jti);
  if (Array.isArray(subMandates)) {
    for (const s of subMandates) {
      if (s?.payload?.jti) chainJtis.push(s.payload.jti);
    }
  }

  const buildResult = async (
    decision: "ALLOW" | "DENY",
    errorCode?: MandateErrorCode,
    reason?: string,
    extra?: {
      usage?: { spent: number; calls: number; lastUsedAt?: number };
      remainingBudget?: number;
      effectiveAgentPublicKey?: string;
      delegationDepth?: number;
    },
  ): Promise<VerifyAgentRequestResult> => {
    let receipt: SignedExecutionReceipt | undefined;
    if (options.verifierKeyPair) {
      const mandateHash = rootMandate?.payload
        ? await sha256Base64Url(canonicalize({ root: rootMandate.payload, subMandates: subMandates.map((s) => s?.payload) }))
        : null;
      const requestHash = agentRequest?.payload
        ? await sha256Base64Url(canonicalize(agentRequest.payload))
        : null;
      receipt = await issueExecutionReceipt(
        {
          decision,
          ...(errorCode !== undefined ? { errorCode } : {}),
          ...(reason !== undefined ? { reason } : {}),
          mandateJti:
            chainJtis[chainJtis.length - 1] ??
            agentRequest?.payload?.mandateJti ??
            null,
          humanSub: rootMandate?.payload?.sub ?? null,
          agentPublicKey:
            agentRequest?.agentPublicKey ??
            extra?.effectiveAgentPublicKey ??
            rootMandate?.payload?.agentPublicKey ??
            null,
          action: agentRequest?.payload?.action ?? options.expectedAction ?? "chain:verify",
          target: agentRequest?.payload?.target ?? options.expectedTarget ?? "chain:verify",
          ...(agentRequest?.payload?.amount !== undefined ? { amount: agentRequest.payload.amount } : {}),
          ...(agentRequest?.payload?.currency !== undefined ? { currency: agentRequest.payload.currency } : {}),
          ...(extra?.usage !== undefined
            ? { cumulativeSpend: extra.usage.spent, callCount: extra.usage.calls }
            : {}),
          ...(extra?.remainingBudget !== undefined ? { remainingBudget: extra.remainingBudget } : {}),
          requestNonce: agentRequest?.payload?.nonce ?? null,
          mandateHash,
          requestHash,
          verifiedAt: now,
          verifierId,
          delegationDepth: extra?.delegationDepth ?? (Array.isArray(subMandates) ? subMandates.length : 0),
          chainJtis,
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
      delegationDepth: extra?.delegationDepth ?? (Array.isArray(subMandates) ? subMandates.length : 0),
      ...(extra?.effectiveAgentPublicKey !== undefined
        ? { effectiveAgentPublicKey: extra.effectiveAgentPublicKey }
        : {}),
      chainJtis,
    };
  };

  // 1. Structural checks on root mandate
  if (!rootMandate || !rootMandate.payload || rootMandate.payload.version !== "0.1") {
    return buildResult("DENY", "MANDATE_MISSING", "Valid root Human Mandate is required");
  }
  if (!Array.isArray(subMandates)) {
    return buildResult("DENY", "MANDATE_MALFORMED", "subMandates must be an array");
  }

  const mp = rootMandate.payload;
  if (typeof mp.iss !== "string" || mp.iss.length === 0 || typeof mp.aud !== "string" || mp.aud.length === 0) {
    return buildResult("DENY", "INVALID_MANDATE", "Root mandate must include non-empty iss and aud claims");
  }
  if (typeof mp.sub !== "string" || mp.sub.length === 0) {
    return buildResult("DENY", "MANDATE_MALFORMED", "Root mandate must include a non-empty sub claim");
  }
  if (mp.aud.includes("*") || mp.iss.includes("*")) {
    return buildResult("DENY", "INVALID_MANDATE", "Wildcards are not allowed in root iss or aud");
  }
  if (hasWildcardOrInvalid(mp.scopes) || hasWildcardOrInvalid(mp.allowedTargets)) {
    return buildResult("DENY", "INVALID_MANDATE", "Root mandate scopes and allowedTargets must be non-empty exact strings");
  }

  // 2. Audience binding
  if (typeof options.expectedAudience !== "string" || options.expectedAudience.length === 0) {
    return buildResult(
      "DENY",
      "AUDIENCE_MISMATCH",
      "Verifier audience (expectedAudience) is not configured; refusing to verify unbound delegation chain",
    );
  }
  if (mp.aud !== options.expectedAudience) {
    return buildResult(
      "DENY",
      "AUDIENCE_MISMATCH",
      `Root mandate audience "${mp.aud}" does not match verifier audience "${options.expectedAudience}"`,
    );
  }

  // 3. Max delegation depth check
  const configuredMaxDepth = options.maxDelegationDepth ?? DEFAULT_MAX_DELEGATION_DEPTH;
  const effectiveMaxDepth =
    mp.maxDelegationDepth !== undefined
      ? Math.min(configuredMaxDepth, mp.maxDelegationDepth)
      : configuredMaxDepth;
  if (subMandates.length > effectiveMaxDepth) {
    return buildResult(
      "DENY",
      "DELEGATION_DEPTH_EXCEEDED",
      `Delegation chain depth (${subMandates.length}) exceeds maximum allowed depth (${effectiveMaxDepth})`,
    );
  }

  // 4. Resolve trusted human key and verify root human signature
  const trust = await resolveTrustedHumanKey(
    rootMandate,
    {
      mandate: rootMandate,
      agentRequest: agentRequest ?? null,
      ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
      ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
    },
    now,
  );
  if (!trust.ok) {
    return buildResult("DENY", "UNTRUSTED_HUMAN_KEY", trust.reason);
  }
  const trustedHumanKey = trust.key;

  const canonicalRoot = canonicalize(mp);
  if (rootMandate.webauthn) {
    const challenge = await sha256Base64Url(canonicalRoot);
    const webauthnCheck = await verifyWebAuthnAssertion({
      assertion: rootMandate.webauthn,
      expectedChallenge: challenge,
      humanPublicKey: trustedHumanKey,
      options: options.webauthnOptions,
    });
    if (!webauthnCheck.valid) {
      return buildResult(
        "DENY",
        "INVALID_HUMAN_SIGNATURE",
        webauthnCheck.reason ?? "Invalid WebAuthn Passkey assertion on root mandate",
      );
    }
  } else {
    if (!rootMandate.humanSignature) {
      return buildResult("DENY", "INVALID_HUMAN_SIGNATURE", "Missing human signature on root mandate");
    }
    const humanSigOk = await verifyES256(canonicalRoot, rootMandate.humanSignature, trustedHumanKey);
    if (!humanSigOk) {
      return buildResult("DENY", "INVALID_HUMAN_SIGNATURE", "Root human ES256 signature verification failed");
    }
  }

  // 5. Root time validity
  const rootNbf = mp.nbf ?? mp.iat;
  if (now < rootNbf) {
    return buildResult("DENY", "MANDATE_NOT_YET_VALID", "Root mandate is not yet valid");
  }
  if (now >= mp.exp) {
    return buildResult("DENY", "MANDATE_EXPIRED", "Root mandate has expired");
  }

  // Helper for fail-closed revocation check on any JTI in the chain
  const checkRevoked = async (jti: string, isAncestor: boolean): Promise<{ ok: true } | { ok: false; code: MandateErrorCode; reason: string }> => {
    const revokedCode: MandateErrorCode = isAncestor ? "PARENT_MANDATE_REVOKED" : "MANDATE_REVOKED";
    if (store && (await store.isRevoked(jti))) {
      return {
        ok: false,
        code: revokedCode,
        reason: isAncestor
          ? `Ancestor mandate "${jti}" has been revoked; all descendant delegations are invalidated`
          : `Mandate "${jti}" has been revoked`,
      };
    }
    if (options.checkRemoteRevocation) {
      let remoteFailure: string | undefined;
      try {
        const remotelyRevoked = await options.checkRemoteRevocation(mp.revocationUrl ?? "", jti);
        if (remotelyRevoked === true) {
          return {
            ok: false,
            code: revokedCode,
            reason: isAncestor
              ? `Ancestor mandate "${jti}" has been revoked remotely`
              : `Mandate "${jti}" has been revoked remotely`,
          };
        }
        if (remotelyRevoked !== false) {
          remoteFailure = "Remote revocation checker returned a non-boolean result";
        }
      } catch (err) {
        remoteFailure = err instanceof Error ? err.message : "Remote revocation check failed";
      }
      if (remoteFailure !== undefined && options.allowRevocationFailOpen !== true) {
        return { ok: false, code: "REVOCATION_UNAVAILABLE", reason: "Revocation status unavailable: " + remoteFailure };
      }
    } else if (mp.revocationUrl && !store && options.allowRevocationFailOpen !== true) {
      return {
        ok: false,
        code: "REVOCATION_UNAVAILABLE",
        reason: "Root mandate declares revocationUrl but no revocation checker or state store is configured",
      };
    }
    return { ok: true };
  };

  // Check root revocation (if subMandates exist, root is an ancestor -> PARENT_MANDATE_REVOKED)
  const rootRev = await checkRevoked(mp.jti, subMandates.length > 0);
  if (!rootRev.ok) {
    return buildResult("DENY", rootRev.code, rootRev.reason);
  }

  // 6. Walk and verify each sub-mandate link
  const rootConstraintsRes = constraintsFromRoot(mp);
  if (!rootConstraintsRes.ok) {
    return buildResult("DENY", "INVALID_MANDATE", rootConstraintsRes.reason);
  }

  const allConstraints: EffectiveConstraints[] = [rootConstraintsRes.value];
  let current = rootConstraintsRes.value;

  for (let i = 0; i < subMandates.length; i++) {
    const sub = subMandates[i];
    if (!sub || !sub.payload || sub.payload.version !== "0.1" || sub.alg !== "EdDSA" || !sub.delegatorSignature) {
      return buildResult("DENY", "MANDATE_MALFORMED", `Sub-mandate at depth ${i + 1} is malformed`);
    }

    // Verify delegator Ed25519 signature using parent's active agent key BEFORE accepting claims
    if (sub.payload.delegatorPublicKey !== current.activeAgentKey) {
      return buildResult(
        "DENY",
        "INVALID_DELEGATION_SIGNATURE",
        `Sub-mandate at depth ${i + 1} delegatorPublicKey does not match parent agent key`,
      );
    }
    const sigOk = await verifyEd25519(
      canonicalize(sub.payload),
      sub.delegatorSignature,
      current.activeAgentKey,
    );
    if (!sigOk) {
      return buildResult(
        "DENY",
        "INVALID_DELEGATION_SIGNATURE",
        `Sub-mandate at depth ${i + 1} failed Ed25519 delegator signature verification`,
      );
    }

    // Strict mathematical attenuation check
    const att = checkAttenuation(current, sub.payload);
    if (!att.ok) {
      return buildResult("DENY", "ATTENUATION_VIOLATION", att.reason);
    }

    // Time window of this sub-mandate
    if (now < sub.payload.nbf) {
      return buildResult("DENY", "MANDATE_NOT_YET_VALID", `Sub-mandate at depth ${i + 1} is not yet valid`);
    }
    if (now >= sub.payload.exp) {
      return buildResult("DENY", "MANDATE_EXPIRED", `Sub-mandate at depth ${i + 1} has expired`);
    }

    // Revocation check (intermediate links are ancestors -> PARENT_MANDATE_REVOKED; leaf -> MANDATE_REVOKED)
    const isAncestor = i < subMandates.length - 1;
    const subRev = await checkRevoked(sub.payload.jti, isAncestor);
    if (!subRev.ok) {
      return buildResult("DENY", subRev.code, subRev.reason);
    }

    current = att.effective;
    allConstraints.push(current);
  }

  // If no agentRequest was provided, chain verification alone succeeded
  if (!agentRequest) {
    return buildResult("ALLOW", undefined, undefined, {
      effectiveAgentPublicKey: current.activeAgentKey,
      delegationDepth: current.depth,
    });
  }

  // 7. Verify leaf SignedAgentRequest against the attenuated leaf constraints
  if (!agentRequest.payload) {
    return buildResult("DENY", "MANDATE_MALFORMED", "Agent request payload is malformed");
  }
  const rp = agentRequest.payload;

  if (agentRequest.agentPublicKey !== current.activeAgentKey) {
    return buildResult(
      "DENY",
      "KEY_BINDING_MISMATCH",
      "Agent public key does not match the leaf delegatePublicKey of the delegation chain",
    );
  }
  if (rp.mandateJti !== current.jti) {
    return buildResult(
      "DENY",
      "KEY_BINDING_MISMATCH",
      `Agent request mandateJti ("${rp.mandateJti}") does not match leaf sub-mandate jti ("${current.jti}")`,
    );
  }

  const agentSigOk = await verifyEd25519(
    canonicalize(rp),
    agentRequest.agentSignature,
    current.activeAgentKey,
  );
  if (!agentSigOk) {
    return buildResult("DENY", "INVALID_AGENT_SIGNATURE", "Leaf agent Ed25519 signature verification failed");
  }

  if (Math.abs(now - rp.timestamp) > maxSkew) {
    return buildResult("DENY", "TIMESTAMP_SKEW", `Agent request timestamp skew exceeds ${maxSkew}s window`);
  }

  if (!rp.nonce || typeof rp.nonce !== "string") {
    return buildResult("DENY", "MANDATE_MALFORMED", "Agent request missing replay-protection nonce");
  }
  if (store && (await store.hasSeenNonce(current.jti, rp.nonce))) {
    return buildResult("DENY", "REPLAY_DETECTED", `Nonce "${rp.nonce}" has already been used`);
  }

  // Resolve exact request amount
  const reqAmt = resolveExactAmount(rp.amount, rp.amountDecimal);
  if (!reqAmt.valid) {
    return buildResult("DENY", "MANDATE_MALFORMED", reqAmt.reason ?? "Invalid request amount");
  }

  // Cross-check expected server-side parameters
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

  // Scope & target checks against attenuated leaf
  if (!matchScope(current.scopes, rp.action)) {
    return buildResult(
      "DENY",
      "SCOPE_DENIED",
      `Action "${rp.action}" is not permitted by attenuated scopes [${current.scopes.join(", ")}]`,
    );
  }
  if (!matchTarget(current.allowedTargets, rp.target)) {
    return buildResult(
      "DENY",
      "TARGET_DENIED",
      `Target "${rp.target}" is not permitted by attenuated allowedTargets`,
    );
  }

  // Currency & optional signed FX conversion into leaf mandate currency
  const fxAmtRes = await resolveAmountInTargetCurrency({
    reqAmtMinorUnits: reqAmt.minorUnits,
    ...(rp.currency !== undefined ? { reqCurrency: rp.currency } : {}),
    ...(current.currency !== undefined ? { targetCurrency: current.currency } : {}),
    ...(current.policy?.fx !== undefined ? { fxPolicy: current.policy.fx } : {}),
    ...(options.fxRateTable !== undefined ? { fxRateTable: options.fxRateTable } : {}),
    ...(options.trustedFxIssuers !== undefined ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
    now,
  });
  if (!fxAmtRes.ok) {
    return buildResult("DENY", fxAmtRes.errorCode, fxAmtRes.reason, {
      effectiveAgentPublicKey: current.activeAgentKey,
      delegationDepth: current.depth,
    });
  }
  const effectiveAmtMinorUnits = fxAmtRes.minorUnits;
  const effectiveAmtNumeric = fxAmtRes.numeric;

  // Policy firewall (intentHash, UTC hours, step-up proof signed by trustedHumanKey, geo-fence)
  const policyRes = await verifyPolicyFirewall({
    policy: current.policy,
    agentRequest,
    mandateJti: current.jti,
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

  // Cumulative budget & call-limit enforcement across EVERY link in the chain (prevents sibling overspend)
  for (const link of allConstraints) {
    const linkUsage = store ? await store.getUsage(link.jti) : { spent: 0, calls: 0 };
    if (link.maxCalls !== undefined && linkUsage.calls + 1 > link.maxCalls) {
      return buildResult(
        "DENY",
        "MAX_CALLS_EXCEEDED",
        `Call limit exceeded on mandate "${link.jti}" (${linkUsage.calls + 1} > ${link.maxCalls})`,
        { usage: linkUsage, effectiveAgentPublicKey: current.activeAgentKey, delegationDepth: current.depth },
      );
    }
    if (link.maxAmountMinorUnits !== undefined) {
      const spentMinor = parseDecimalToMinorUnits(linkUsage.spent);
      const projectedMinor = spentMinor + effectiveAmtMinorUnits;
      if (projectedMinor > link.maxAmountMinorUnits) {
        return buildResult(
          "DENY",
          "AMOUNT_EXCEEDED",
          `Amount ${effectiveAmtNumeric} exceeds remaining budget on mandate "${link.jti}" (spent ${linkUsage.spent} + ${effectiveAmtNumeric} > max ${minorUnitsToNumber(link.maxAmountMinorUnits)})`,
          {
            usage: linkUsage,
            remainingBudget: Math.max(0, minorUnitsToNumber(link.maxAmountMinorUnits - spentMinor)),
            effectiveAgentPublicKey: current.activeAgentKey,
            delegationDepth: current.depth,
          },
        );
      }
    }
  }

  // Sliding-window velocity enforcement across every link in the chain with a velocity policy
  for (const link of allConstraints) {
    if (link.policy?.velocity) {
      const velEvents = store?.getVelocityEvents
        ? await store.getVelocityEvents(link.jti, now - link.policy.velocity.windowSeconds)
        : [];
      const velRes = checkVelocityLimit(link.policy.velocity, velEvents, effectiveAmtMinorUnits, now);
      if (!velRes.ok) {
        return buildResult("DENY", velRes.errorCode, velRes.reason, {
          effectiveAgentPublicKey: current.activeAgentKey,
          delegationDepth: current.depth,
        });
      }
    }
  }

  // Recurring budget enforcement across every link in the chain (before committing usage)
  const recurringCommits: Array<{ jti: string; periodKey: string; amountNumeric: number }> = [];
  for (const link of allConstraints) {
    if (link.policy?.recurringBudget) {
      const validatedRb = validateRecurringBudget(link.policy.recurringBudget);
      if (!validatedRb.ok) {
        return buildResult("DENY", "INVALID_MANDATE", validatedRb.reason, {
          effectiveAgentPublicKey: current.activeAgentKey,
          delegationDepth: current.depth,
        });
      }
      const rbAmtRes = await resolveAmountInTargetCurrency({
        reqAmtMinorUnits: reqAmt.minorUnits,
        ...(rp.currency !== undefined ? { reqCurrency: rp.currency } : {}),
        targetCurrency: validatedRb.currency,
        ...(link.policy.fx !== undefined ? { fxPolicy: link.policy.fx } : {}),
        ...(options.fxRateTable !== undefined ? { fxRateTable: options.fxRateTable } : {}),
        ...(options.trustedFxIssuers !== undefined ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
        now,
      });
      if (!rbAmtRes.ok) {
        return buildResult("DENY", rbAmtRes.errorCode, rbAmtRes.reason, {
          effectiveAgentPublicKey: current.activeAgentKey,
          delegationDepth: current.depth,
        });
      }
      const period = getRecurringBudgetPeriod(link.policy.recurringBudget, now);
      const periodUsage = store?.getPeriodUsage
        ? await store.getPeriodUsage(link.jti, period.periodKey)
        : { spent: 0, calls: 0 };
      const rbRes = checkRecurringBudget(link.policy.recurringBudget, periodUsage, rbAmtRes.minorUnits, now);
      if (!rbRes.ok) {
        return buildResult("DENY", rbRes.errorCode, rbRes.reason, {
          effectiveAgentPublicKey: current.activeAgentKey,
          delegationDepth: current.depth,
        });
      }
      recurringCommits.push({
        jti: link.jti,
        periodKey: period.periodKey,
        amountNumeric: rbAmtRes.numeric,
      });
    }
  }

  // Commit nonce & usage across the chain
  let leafUsage = { spent: effectiveAmtNumeric, calls: 1, lastUsedAt: now };
  if (store) {
    const ttl = Math.max(60, current.exp - now + maxSkew);
    await store.recordNonce(current.jti, rp.nonce, ttl);
    for (const link of allConstraints) {
      const u = await store.recordUsage(link.jti, effectiveAmtNumeric, 1);
      if (link.policy?.velocity && store.recordVelocityEvent) {
        await store.recordVelocityEvent(
          link.jti,
          { timestamp: now, amount: effectiveAmtNumeric },
          now - link.policy.velocity.windowSeconds,
        );
      }
      if (link.jti === current.jti) {
        leafUsage = { ...u, lastUsedAt: u.lastUsedAt ?? now };
      }
    }
    if (store.recordPeriodUsage) {
      for (const rc of recurringCommits) {
        await store.recordPeriodUsage(rc.jti, rc.periodKey, rc.amountNumeric, 1);
      }
    }
  }

  const remainingBudget =
    current.maxAmountMinorUnits !== undefined
      ? Math.max(
          0,
          minorUnitsToNumber(current.maxAmountMinorUnits - parseDecimalToMinorUnits(leafUsage.spent)),
        )
      : undefined;

  return buildResult("ALLOW", undefined, undefined, {
    usage: leafUsage,
    ...(remainingBudget !== undefined ? { remainingBudget } : {}),
    effectiveAgentPublicKey: current.activeAgentKey,
    delegationDepth: current.depth,
  });
}
