import { canonicalize, sha256Base64Url } from "./canonical.js";
import { signES256, verifyES256 } from "./crypto.js";
import type {
  MandateErrorCode,
  MandatePolicy,
  SignedAgentRequest,
  StepUpProof,
  UtcHourWindow,
  VelocityEvent,
  VelocityLimit,
} from "./types.js";

/** Fixed-point scale (6 decimal places = micro-units) for exact integer arithmetic without float drift */
export const AMOUNT_DECIMAL_SCALE = 6;
const SCALE_FACTOR = 1_000_000n;
const DECIMAL_PATTERN = /^(\d+)(?:\.(\d+))?$/;

/**
 * Safely parses a non-negative decimal string or finite number into exact integer minor units
 * (default scale = 6 decimal places) without IEEE-754 floating-point drift.
 */
export function parseDecimalToMinorUnits(
  value: string | number,
  scale: number = AMOUNT_DECIMAL_SCALE,
): bigint {
  let str: string;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) {
      throw new Error(`Invalid non-negative decimal amount: ${String(value)}`);
    }
    str = value.toFixed(scale);
  } else if (typeof value === "string") {
    str = value.trim();
  } else {
    throw new Error("Amount must be a decimal string or non-negative number");
  }

  const match = DECIMAL_PATTERN.exec(str);
  if (!match) {
    throw new Error(`Malformed decimal amount string: "${str}"`);
  }
  const intPart = match[1] ?? "0";
  const fracRaw = match[2] ?? "";
  if (fracRaw.length > scale) {
    // Allow trailing zeros beyond scale, reject non-zero precision loss
    const extra = fracRaw.slice(scale);
    if (/[1-9]/.test(extra)) {
      throw new Error(`Decimal amount "${str}" exceeds maximum precision of ${scale} decimal places`);
    }
  }
  const fracPadded = fracRaw.slice(0, scale).padEnd(scale, "0");
  const factor = 10n ** BigInt(scale);
  return BigInt(intPart) * factor + BigInt(fracPadded);
}

/**
 * Formats integer minor units back into a canonical trimmed decimal string.
 */
export function formatMinorUnitsToDecimal(
  units: bigint,
  scale: number = AMOUNT_DECIMAL_SCALE,
): string {
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const factor = 10n ** BigInt(scale);
  const intPart = abs / factor;
  const fracPart = (abs % factor).toString().padStart(scale, "0").replace(/0+$/, "");
  const body = fracPart.length > 0 ? `${intPart.toString()}.${fracPart}` : intPart.toString();
  return negative ? `-${body}` : body;
}

/**
 * Converts minor units (scale 6) back to a JS number rounded cleanly to 6 decimals.
 */
export function minorUnitsToNumber(units: bigint): number {
  return Number(units) / Number(SCALE_FACTOR);
}

export interface ResolvedAmount {
  valid: boolean;
  minorUnits: bigint;
  numeric: number;
  hasAmount: boolean;
  reason?: string;
}

/**
 * Resolves numeric `amount` and/or exact decimal string `amountDecimal` into integer minor units.
 * If both are supplied, verifies they are mathematically identical to prevent dual-field smuggling.
 */
export function resolveExactAmount(
  amount?: number,
  amountDecimal?: string,
): ResolvedAmount {
  if (amount === undefined && amountDecimal === undefined) {
    return { valid: true, minorUnits: 0n, numeric: 0, hasAmount: false };
  }
  try {
    let fromNum: bigint | undefined;
    let fromDec: bigint | undefined;
    if (amount !== undefined) {
      fromNum = parseDecimalToMinorUnits(amount);
    }
    if (amountDecimal !== undefined) {
      fromDec = parseDecimalToMinorUnits(amountDecimal);
    }
    if (fromNum !== undefined && fromDec !== undefined && fromNum !== fromDec) {
      return {
        valid: false,
        minorUnits: 0n,
        numeric: 0,
        hasAmount: true,
        reason: `Numeric amount (${amount}) does not match amountDecimal ("${amountDecimal}")`,
      };
    }
    const minorUnits = fromDec ?? fromNum ?? 0n;
    return {
      valid: true,
      minorUnits,
      numeric: minorUnitsToNumber(minorUnits),
      hasAmount: true,
    };
  } catch (err) {
    return {
      valid: false,
      minorUnits: 0n,
      numeric: 0,
      hasAmount: true,
      reason: err instanceof Error ? err.message : "Invalid amount format",
    };
  }
}

export interface SemanticIntentInput {
  action: string;
  target: string;
  params: Record<string, unknown>;
}

/**
 * Computes the canonical SHA-256 base64url digest of a human-approved action intent.
 * Bind this digest into `mandate.payload.policy.intentHash` to prevent prompt-injected
 * agents from mutating action parameters (e.g. changing a recipient, SKU, or destination).
 */
export async function computeIntentHash(intent: SemanticIntentInput): Promise<string> {
  if (typeof intent.action !== "string" || intent.action.length === 0) {
    throw new Error("computeIntentHash requires a non-empty action");
  }
  if (typeof intent.target !== "string" || intent.target.length === 0) {
    throw new Error("computeIntentHash requires a non-empty target");
  }
  if (!intent.params || typeof intent.params !== "object" || Array.isArray(intent.params)) {
    throw new Error("computeIntentHash requires a params object");
  }
  const canonical = canonicalize({
    action: intent.action,
    target: intent.target,
    params: intent.params,
  });
  return sha256Base64Url(canonical);
}

export interface SignStepUpProofInput {
  mandateJti: string;
  nonce: string;
  amount: number;
  amountDecimal?: string;
  approvedAt?: number;
}

/**
 * Human-side: signs a fresh step-up approval proof (ES256) authorizing a specific
 * high-value agent request above `policy.stepUpThreshold`.
 */
export async function signStepUpProof(
  input: SignStepUpProofInput,
  humanPrivateKey: CryptoKey | string,
): Promise<StepUpProof> {
  const approvedAt = input.approvedAt ?? Math.floor(Date.now() / 1000);
  const signable = {
    mandateJti: input.mandateJti,
    nonce: input.nonce,
    amount: input.amount,
    ...(input.amountDecimal !== undefined ? { amountDecimal: input.amountDecimal } : {}),
    approvedAt,
  };
  const humanSignature = await signES256(canonicalize(signable), humanPrivateKey);
  return {
    humanSignature,
    approvedAt,
    alg: "ES256",
  };
}

/**
 * Checks whether a UTC hour (0-23) falls inside a configured UtcHourWindow.
 * - Normal window (startHour < endHour): startHour <= hour < endHour (e.g. 9..17 = 09:00-16:59 UTC).
 * - Wrap-around window (startHour > endHour): hour >= startHour || hour < endHour (e.g. 22..6).
 * - Single-hour window (startHour === endHour): hour === startHour.
 */
export function isUtcHourAllowed(hour: number, window: UtcHourWindow): boolean {
  if (
    !Number.isInteger(window.startHour) ||
    !Number.isInteger(window.endHour) ||
    window.startHour < 0 ||
    window.startHour > 23 ||
    window.endHour < 0 ||
    window.endHour > 23
  ) {
    return false;
  }
  if (window.startHour === window.endHour) {
    return hour === window.startHour;
  }
  if (window.startHour < window.endHour) {
    return hour >= window.startHour && hour < window.endHour;
  }
  return hour >= window.startHour || hour < window.endHour;
}

export interface VerifyPolicyFirewallInput {
  policy: MandatePolicy | undefined;
  agentRequest: SignedAgentRequest;
  mandateJti: string;
  trustedHumanKey: string;
  now: number;
  effectiveAmountMinorUnits: bigint;
  expectedCountry?: string;
  expectedAction?: string;
  expectedTarget?: string;
  expectedIntentParams?: Record<string, unknown>;
  maxStepUpAgeSeconds?: number;
}

export type PolicyFirewallResult =
  | { ok: true }
  | { ok: false; errorCode: MandateErrorCode; reason: string };

/**
 * Evaluates all prompt-injection policy firewall rules on a mandate against a signed agent request.
 * Fails closed on any missing or mismatched policy proof.
 */
export async function verifyPolicyFirewall(
  input: VerifyPolicyFirewallInput,
): Promise<PolicyFirewallResult> {
  const { policy, agentRequest, mandateJti, trustedHumanKey, now, effectiveAmountMinorUnits } = input;
  if (!policy) {
    return { ok: true };
  }

  const rp = agentRequest.payload;

  // 1. Semantic intent binding (anti-prompt-injection)
  if (policy.intentHash !== undefined) {
    if (typeof policy.intentHash !== "string" || policy.intentHash.length === 0) {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.intentHash must be a non-empty string",
      };
    }
    if (typeof rp.intentHash !== "string" || rp.intentHash !== policy.intentHash) {
      return {
        ok: false,
        errorCode: "INTENT_HASH_MISMATCH",
        reason:
          "Agent request intentHash does not match the human-approved policy.intentHash (possible prompt injection)",
      };
    }
    if (input.expectedIntentParams !== undefined) {
      const effectiveAction = input.expectedAction ?? rp.action;
      const effectiveTarget = input.expectedTarget ?? rp.target;
      let recomputedHash: string;
      try {
        recomputedHash = await computeIntentHash({
          action: effectiveAction,
          target: effectiveTarget,
          params: input.expectedIntentParams,
        });
      } catch (err) {
        return {
          ok: false,
          errorCode: "INTENT_HASH_MISMATCH",
          reason:
            err instanceof Error
              ? `Failed to recompute intentHash from live arguments: ${err.message}`
              : "Failed to recompute intentHash from live arguments",
        };
      }
      if (recomputedHash !== policy.intentHash) {
        return {
          ok: false,
          errorCode: "INTENT_HASH_MISMATCH",
          reason:
            "Server-recomputed intentHash from live arguments does not match mandate policy.intentHash (argument tampering detected)",
        };
      }
    }
  }

  // 2. UTC execution time window
  if (policy.allowedUtcHours !== undefined) {
    const currentUtcHour = new Date(now * 1000).getUTCHours();
    if (!isUtcHourAllowed(currentUtcHour, policy.allowedUtcHours)) {
      return {
        ok: false,
        errorCode: "TIME_WINDOW_DENIED",
        reason: `Current UTC hour (${currentUtcHour}:00) is outside allowed window [${policy.allowedUtcHours.startHour}:00, ${policy.allowedUtcHours.endHour}:00)`,
      };
    }
  }

  // 3. Step-up human approval threshold
  if (policy.stepUpThreshold !== undefined) {
    let thresholdMinor: bigint;
    try {
      thresholdMinor = parseDecimalToMinorUnits(policy.stepUpThreshold);
    } catch {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.stepUpThreshold is invalid",
      };
    }

    if (effectiveAmountMinorUnits > thresholdMinor) {
      const maxAge = input.maxStepUpAgeSeconds ?? 300;
      const proof = rp.stepUpProof;
      if (rp.stepUpApproved !== true || !proof || typeof proof !== "object") {
        return {
          ok: false,
          errorCode: "STEP_UP_REQUIRED",
          reason: `Request amount exceeds step-up threshold (${policy.stepUpThreshold}) and lacks stepUpApproved + stepUpProof`,
        };
      }
      if (proof.alg !== "ES256" || typeof proof.humanSignature !== "string" || typeof proof.approvedAt !== "number") {
        return {
          ok: false,
          errorCode: "STEP_UP_REQUIRED",
          reason: "Malformed stepUpProof on high-value request",
        };
      }
      if (Math.abs(now - proof.approvedAt) > maxAge) {
        return {
          ok: false,
          errorCode: "STEP_UP_REQUIRED",
          reason: `stepUpProof is stale (age exceeds ${maxAge}s)`,
        };
      }
      const isChallengeBound =
        proof.challengeId !== undefined || proof.action !== undefined || proof.target !== undefined;
      if (isChallengeBound) {
        if (
          typeof proof.challengeId !== "string" ||
          proof.challengeId.length === 0 ||
          proof.action !== rp.action ||
          proof.target !== rp.target
        ) {
          return {
            ok: false,
            errorCode: "STEP_UP_REQUIRED",
            reason: "Challenge-bound stepUpProof does not match request action/target",
          };
        }
      }
      const signable = isChallengeBound
        ? {
            mandateJti,
            nonce: rp.nonce,
            challengeId: proof.challengeId,
            action: proof.action,
            target: proof.target,
            amount: rp.amount ?? minorUnitsToNumber(effectiveAmountMinorUnits),
            ...(rp.amountDecimal !== undefined ? { amountDecimal: rp.amountDecimal } : {}),
            approvedAt: proof.approvedAt,
          }
        : {
            mandateJti,
            nonce: rp.nonce,
            amount: rp.amount ?? minorUnitsToNumber(effectiveAmountMinorUnits),
            ...(rp.amountDecimal !== undefined ? { amountDecimal: rp.amountDecimal } : {}),
            approvedAt: proof.approvedAt,
          };
      const sigOk = await verifyES256(canonicalize(signable), proof.humanSignature, trustedHumanKey);
      if (!sigOk) {
        return {
          ok: false,
          errorCode: "STEP_UP_REQUIRED",
          reason: "stepUpProof human ES256 signature verification failed",
        };
      }
    }
  }

  // 4. Geo-fence country policy
  if (policy.allowedCountries !== undefined) {
    if (!Array.isArray(policy.allowedCountries) || policy.allowedCountries.length === 0) {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.allowedCountries must be a non-empty array of ISO-2 country codes",
      };
    }
    const allowedSet = new Set(policy.allowedCountries.map((c) => c.trim().toUpperCase()));
    const serverCountry = input.expectedCountry?.trim().toUpperCase();
    const requestCountry = rp.country?.trim().toUpperCase();

    if (serverCountry && requestCountry && serverCountry !== requestCountry) {
      return {
        ok: false,
        errorCode: "GEO_DENIED",
        reason: `Request country "${requestCountry}" does not match server-observed country "${serverCountry}"`,
      };
    }
    const effectiveCountry = serverCountry ?? requestCountry;
    if (!effectiveCountry) {
      return {
        ok: false,
        errorCode: "GEO_DENIED",
        reason: "Country metadata is required by mandate policy.allowedCountries",
      };
    }
    if (!allowedSet.has(effectiveCountry)) {
      return {
        ok: false,
        errorCode: "GEO_DENIED",
        reason: `Country "${effectiveCountry}" is not permitted by mandate policy.allowedCountries [${[...allowedSet].join(", ")}]`,
      };
    }
  }

  return { ok: true };
}

/**
 * Evaluates sliding-window velocity controls ([now - windowSeconds, now]) to stop runaway
 * agent loops from draining a valid budget or hammering an API in milliseconds.
 */
export function checkVelocityLimit(
  velocity: VelocityLimit,
  events: VelocityEvent[],
  incomingAmountMinorUnits: bigint,
  now: number,
): PolicyFirewallResult {
  if (
    typeof velocity.windowSeconds !== "number" ||
    !Number.isFinite(velocity.windowSeconds) ||
    velocity.windowSeconds <= 0
  ) {
    return {
      ok: false,
      errorCode: "INVALID_MANDATE",
      reason: "Mandate policy.velocity.windowSeconds must be a positive number",
    };
  }

  const windowStart = now - velocity.windowSeconds;
  const activeEvents = events.filter((e) => e.timestamp >= windowStart && e.timestamp <= now);

  if (velocity.maxCallsPerWindow !== undefined) {
    if (!Number.isInteger(velocity.maxCallsPerWindow) || velocity.maxCallsPerWindow < 0) {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.velocity.maxCallsPerWindow must be a non-negative integer",
      };
    }
    if (activeEvents.length + 1 > velocity.maxCallsPerWindow) {
      return {
        ok: false,
        errorCode: "VELOCITY_LIMIT_EXCEEDED",
        reason: `Velocity call limit exceeded (${activeEvents.length + 1} > ${velocity.maxCallsPerWindow} calls in ${velocity.windowSeconds}s window)`,
      };
    }
  }

  if (velocity.maxAmountPerWindow !== undefined) {
    let maxWindowMinor: bigint;
    try {
      maxWindowMinor = parseDecimalToMinorUnits(velocity.maxAmountPerWindow);
    } catch {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.velocity.maxAmountPerWindow is invalid",
      };
    }

    let windowSpentMinor = 0n;
    for (const ev of activeEvents) {
      if (typeof ev.amount === "number" && Number.isFinite(ev.amount) && ev.amount > 0) {
        windowSpentMinor += parseDecimalToMinorUnits(ev.amount);
      }
    }
    if (windowSpentMinor + incomingAmountMinorUnits > maxWindowMinor) {
      return {
        ok: false,
        errorCode: "VELOCITY_LIMIT_EXCEEDED",
        reason: `Velocity spend limit exceeded (${minorUnitsToNumber(windowSpentMinor + incomingAmountMinorUnits)} > ${velocity.maxAmountPerWindow} in ${velocity.windowSeconds}s window)`,
      };
    }
  }

  return { ok: true };
}
