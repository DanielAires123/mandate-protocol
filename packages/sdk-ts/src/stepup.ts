import { canonicalize, toBase64Url } from "./canonical.js";
import { signES256 } from "./crypto.js";
import type { StepUpProof } from "./types.js";

export interface CreateStepUpChallengeInput {
  mandateJti: string;
  action: string;
  target: string;
  amount: number;
  amountDecimal?: string;
  currency?: string;
  /** Lifetime of the challenge in seconds (default: 120) */
  ttlSeconds?: number;
  /** Optional override for current Unix timestamp in seconds */
  now?: number;
}

export interface StepUpChallenge {
  challengeId: string;
  mandateJti: string;
  /** Fresh single-use cryptographic nonce (agent MUST use this exact nonce on the stepped-up request) */
  nonce: string;
  action: string;
  target: string;
  amount: number;
  amountDecimal?: string;
  currency?: string;
  issuedAt: number;
  expiresAt: number;
}

function randomChallengeNonce(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Verifier / Consent-surface side: creates a short-lived, single-use interactive
 * Step-Up Challenge bound to a specific mandate JTI, action, target, and amount.
 */
export function createStepUpChallenge(input: CreateStepUpChallengeInput): StepUpChallenge {
  if (!input.mandateJti || typeof input.mandateJti !== "string") {
    throw new Error("createStepUpChallenge requires a non-empty mandateJti");
  }
  if (!input.action || typeof input.action !== "string") {
    throw new Error("createStepUpChallenge requires a non-empty action");
  }
  if (!input.target || typeof input.target !== "string") {
    throw new Error("createStepUpChallenge requires a non-empty target");
  }
  if (typeof input.amount !== "number" || !Number.isFinite(input.amount) || input.amount < 0) {
    throw new Error("createStepUpChallenge requires a non-negative finite amount");
  }
  const ttlSeconds = input.ttlSeconds ?? 120;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error("createStepUpChallenge ttlSeconds must be positive");
  }

  const issuedAt = input.now ?? Math.floor(Date.now() / 1000);
  return {
    challengeId: globalThis.crypto.randomUUID(),
    mandateJti: input.mandateJti,
    nonce: randomChallengeNonce(),
    action: input.action,
    target: input.target,
    amount: input.amount,
    ...(input.amountDecimal !== undefined ? { amountDecimal: input.amountDecimal } : {}),
    ...(input.currency !== undefined ? { currency: input.currency } : {}),
    issuedAt,
    expiresAt: issuedAt + ttlSeconds,
  };
}

/**
 * Checks whether a StepUpChallenge has expired.
 */
export function isStepUpChallengeExpired(challenge: StepUpChallenge, now?: number): boolean {
  const current = now ?? Math.floor(Date.now() / 1000);
  return current > challenge.expiresAt;
}

/**
 * Human side: completes an interactive Step-Up Challenge by signing an ES256 proof
 * cryptographically bound to the exact challengeId, nonce, mandateJti, action, target, and amount.
 * The resulting StepUpProof passes verifyPolicyFirewall when policy.stepUpThreshold is exceeded.
 */
export async function completeStepUpChallenge(
  challenge: StepUpChallenge,
  humanPrivateKey: CryptoKey | string,
  options?: { now?: number },
): Promise<StepUpProof> {
  const approvedAt = options?.now ?? Math.floor(Date.now() / 1000);
  if (approvedAt > challenge.expiresAt) {
    throw new Error("Step-up challenge has expired");
  }

  const signable = {
    mandateJti: challenge.mandateJti,
    nonce: challenge.nonce,
    challengeId: challenge.challengeId,
    action: challenge.action,
    target: challenge.target,
    amount: challenge.amount,
    ...(challenge.amountDecimal !== undefined ? { amountDecimal: challenge.amountDecimal } : {}),
    approvedAt,
  };

  const humanSignature = await signES256(canonicalize(signable), humanPrivateKey);
  return {
    humanSignature,
    approvedAt,
    alg: "ES256",
    challengeId: challenge.challengeId,
    action: challenge.action,
    target: challenge.target,
  };
}
