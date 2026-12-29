import {
  canonicalize,
  generateEcdsaKeyPair,
  randomId,
  randomNonce,
  sha256Base64Url,
  signCanonicalPayload,
  toBase64Url,
  fromBase64Url,
  verifyCanonicalPayload,
} from "./mandateCrypto";
import type { VerifiedWebAuthnProof } from "./webauthnPasskey";
import type {
  ChainVerificationResult,
  ExecutionReceiptPayload,
  HashChainLedgerEntry,
  LedgerSource,
  LiveWirePacket,
  PublicMandateSnapshot,
  ReasonCode,
  SignedActionRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedStepUpApproval,
  SignedSubMandate,
  StepUpChallenge,
  SubMandatePayload,
  VerificationStep,
} from "../types/mandate";

export interface KeyBundle {
  keyPair: CryptoKeyPair;
  publicJwk: JsonWebKey;
  thumbprint: string;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Derives an unlinkable pairwise Proof-of-Humanity subject identifier per merchant audience.
 * Same human key + different audience -> completely distinct cryptographic DID, zero PII.
 */
export async function derivePairwiseSub(
  humanThumbprint: string,
  audience: string
): Promise<string> {
  const digest = await sha256Base64Url(`mandate-pwh-v0.1.20|${humanThumbprint}|${audience}`);
  return `did:mandate:pwh:${digest.slice(0, 28)}`;
}

export async function computeIntentHash(intentText: string): Promise<string> {
  const digest = await sha256Base64Url(`mandate-intent-v0.1.20|${intentText.trim().toLowerCase()}`);
  return `sha256:${digest.slice(0, 32)}`;
}

export interface IssueSubMandateInput {
  parentMandate: SignedMandate;
  subAgentName: string;
  scopes: string[];
  maxSpendCents: number;
  ttlMinutes: number;
  audience: string;
}

export async function issueSignedSubMandate(
  input: IssueSubMandateInput
): Promise<SignedSubMandate> {
  const subAgentKey = await generateEcdsaKeyPair();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + input.ttlMinutes * 60_000);
  const pairwiseSub = await derivePairwiseSub(
    input.parentMandate.payload.issuer_key_thumbprint,
    input.audience
  );

  const payload: SubMandatePayload = {
    version: "0.2.0",
    mandate_id: randomId("submnd"),
    parent_mandate_id: input.parentMandate.payload.mandate_id,
    depth: 1,
    max_depth: 2,
    delegator_agent_name: input.parentMandate.payload.agent_name,
    delegator_key_thumbprint: input.parentMandate.payload.agent_key_thumbprint,
    delegator_public_jwk: input.parentMandate.payload.agent_public_jwk,
    sub_agent_name: input.subAgentName,
    sub_agent_key_thumbprint: subAgentKey.thumbprint,
    sub_agent_public_jwk: subAgentKey.publicJwk,
    scopes: input.scopes,
    max_spend_cents: input.maxSpendCents,
    currency: "EUR",
    audience: input.audience,
    pairwise_sub: pairwiseSub,
    issued_at: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    nonce: randomNonce(),
  };

  // Signed with Parent Agent A's real WebCrypto private key!
  const parentSignature = await signCanonicalPayload(
    input.parentMandate.runtime.agentPrivateKey,
    payload
  );

  return {
    payload,
    parent_agent_signature: parentSignature,
    runtime: {
      subAgentPrivateKey: subAgentKey.keyPair.privateKey,
      spent_cents: 0,
      revoked_at: null,
    },
  };
}

export async function buildSubAgentAction(input: {
  subMandate: SignedSubMandate;
  actionScope: string;
  amountCents: number;
  target: string;
  description: string;
  intentHash?: string;
}): Promise<SignedActionRequest> {
  const payload = {
    request_id: randomId("req"),
    mandate_id: input.subMandate.payload.mandate_id,
    action_scope: input.actionScope,
    amount_cents: input.amountCents,
    currency: "EUR" as const,
    target: input.target,
    description: input.description,
    timestamp: new Date().toISOString(),
    nonce: randomNonce(),
    ...(input.intentHash ? { intent_hash: input.intentHash } : {}),
  };

  const agentSignature = await signCanonicalPayload(
    input.subMandate.runtime.subAgentPrivateKey,
    payload
  );

  return {
    payload,
    agent_signature: agentSignature,
  };
}

export async function verifySubDelegationChain(input: {
  parentMandate: SignedMandate;
  subMandate: SignedSubMandate;
  request: SignedActionRequest;
  verifierKey: KeyBundle;
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
}): Promise<{
  receipt: SignedExecutionReceipt;
  updatedSubSpentCents: number;
  updatedParentSpentCents: number;
  consumedNonce: string | null;
}> {
  const { parentMandate, subMandate, request, verifierKey, revokedMandateIds, seenNonces } = input;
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
    decision = "BLOCKED";
    reasonCode = code;
    checks.push({
      id,
      label,
      status: "FAIL",
      detail,
      duration_ms: Number(durationMs.toFixed(2)),
    });
  };

  const skipRemaining = (items: Array<{ id: VerificationStep["id"]; label: string }>) => {
    for (const item of items) {
      checks.push({
        id: item.id,
        label: item.label,
        status: "SKIPPED",
        detail: "Skipped after prior cryptographic failure",
        duration_ms: 0,
      });
    }
  };

  // 1. Human root signature on Parent Mandate
  const t1 = performance.now();
  const humanSigOk = await verifyCanonicalPayload(
    parentMandate.payload.issuer_public_jwk,
    parentMandate.payload,
    parentMandate.human_signature
  );
  const d1 = performance.now() - t1;
  if (!humanSigOk) {
    fail(
      "HUMAN_MANDATE_SIGNATURE",
      "Root Human Signature (P-256)",
      "Parent mandate signature invalid.",
      "INVALID_HUMAN_SIGNATURE",
      d1
    );
    skipRemaining([
      { id: "DELEGATION_CHAIN_SIGNATURE", label: "Agent A → Sub-Agent B Signature" },
      { id: "ATTENUATION_INVARIANT_CHECK", label: "Cryptographic Attenuation Invariant" },
      { id: "AGENT_REQUEST_SIGNATURE", label: "Sub-Agent B Request Signature" },
      { id: "REVOCATION_CHECK", label: "Kill-Switch Chain Revocation" },
      { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
      { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
    ]);
  } else {
    checks.push({
      id: "HUMAN_MANDATE_SIGNATURE",
      label: "Root Human Signature (P-256)",
      status: "PASS",
      detail: `Verified root human key ${parentMandate.payload.issuer_key_thumbprint}`,
      duration_ms: Number(d1.toFixed(2)),
    });
  }

  // 2. Parent Agent A signature on Child Sub-Mandate
  if (decision === "ALLOWED") {
    const t2 = performance.now();
    const chainSigOk = await verifyCanonicalPayload(
      parentMandate.payload.agent_public_jwk,
      subMandate.payload,
      subMandate.parent_agent_signature
    );
    const d2 = performance.now() - t2;
    if (!chainSigOk) {
      fail(
        "DELEGATION_CHAIN_SIGNATURE",
        "Agent A → Sub-Agent B Signature",
        "Sub-mandate was not validly signed by Parent Agent A's bound key.",
        "INVALID_SIGNATURE",
        d2
      );
      skipRemaining([
        { id: "ATTENUATION_INVARIANT_CHECK", label: "Cryptographic Attenuation Invariant" },
        { id: "AGENT_REQUEST_SIGNATURE", label: "Sub-Agent B Request Signature" },
        { id: "REVOCATION_CHECK", label: "Kill-Switch Chain Revocation" },
        { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
      ]);
    } else {
      checks.push({
        id: "DELEGATION_CHAIN_SIGNATURE",
        label: "Agent A → Sub-Agent B Signature",
        status: "PASS",
        detail: `Verified delegation from ${parentMandate.payload.agent_name} (${parentMandate.payload.agent_key_thumbprint})`,
        duration_ms: Number(d2.toFixed(2)),
      });
    }
  }

  // 3. Cryptographic Attenuation Invariant (child <= parent on budget, scopes, TTL, depth)
  if (decision === "ALLOWED") {
    const t3 = performance.now();
    const violations: string[] = [];
    if (subMandate.payload.max_spend_cents > parentMandate.payload.max_spend_cents) {
      violations.push(
        `budget €${(subMandate.payload.max_spend_cents / 100).toFixed(2)} > parent €${(parentMandate.payload.max_spend_cents / 100).toFixed(2)}`
      );
    }
    const parentScopes = new Set<string>(parentMandate.payload.scopes);
    const escalatedScopes = subMandate.payload.scopes.filter((s) => !parentScopes.has(s));
    if (escalatedScopes.length > 0) {
      violations.push(`unauthorized scopes [${escalatedScopes.join(", ")}]`);
    }
    if (new Date(subMandate.payload.expires_at).getTime() > new Date(parentMandate.payload.expires_at).getTime() + 1000) {
      violations.push("child TTL exceeds parent TTL");
    }
    if (subMandate.payload.depth > subMandate.payload.max_depth) {
      violations.push(`depth ${subMandate.payload.depth} > max_depth ${subMandate.payload.max_depth}`);
    }
    const d3 = performance.now() - t3;
    if (violations.length > 0) {
      fail(
        "ATTENUATION_INVARIANT_CHECK",
        "Cryptographic Attenuation Invariant",
        `Escalation blocked: ${violations.join("; ")}.`,
        "ATTENUATION_VIOLATION",
        d3
      );
      skipRemaining([
        { id: "AGENT_REQUEST_SIGNATURE", label: "Sub-Agent B Request Signature" },
        { id: "REVOCATION_CHECK", label: "Kill-Switch Chain Revocation" },
        { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
      ]);
    } else {
      checks.push({
        id: "ATTENUATION_INVARIANT_CHECK",
        label: "Cryptographic Attenuation Invariant",
        status: "PASS",
        detail: `Child cap €${(subMandate.payload.max_spend_cents / 100).toFixed(2)} ≤ €${(parentMandate.payload.max_spend_cents / 100).toFixed(2)} · scopes ⊆ parent · depth 1/2`,
        duration_ms: Number(d3.toFixed(2)),
      });
    }
  }

  // 4. Sub-Agent B Request Signature
  if (decision === "ALLOWED") {
    const t4 = performance.now();
    const subSigOk = await verifyCanonicalPayload(
      subMandate.payload.sub_agent_public_jwk,
      request.payload,
      request.agent_signature
    );
    const d4 = performance.now() - t4;
    if (!subSigOk) {
      fail(
        "AGENT_REQUEST_SIGNATURE",
        "Sub-Agent B Request Signature",
        "Sub-Agent B request signature failed ECDSA P-256 verification.",
        "INVALID_SIGNATURE",
        d4
      );
      skipRemaining([
        { id: "REVOCATION_CHECK", label: "Kill-Switch Chain Revocation" },
        { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
      ]);
    } else {
      checks.push({
        id: "AGENT_REQUEST_SIGNATURE",
        label: "Sub-Agent B Request Signature",
        status: "PASS",
        detail: `Verified bound sub-agent key ${subMandate.payload.sub_agent_key_thumbprint}`,
        duration_ms: Number(d4.toFixed(2)),
      });
    }
  }

  // 5. Revocation (Parent OR Child) + Nonce
  if (decision === "ALLOWED") {
    const t5 = performance.now();
    const parentRevoked =
      revokedMandateIds.has(parentMandate.payload.mandate_id) ||
      parentMandate.runtime.revoked_at !== null;
    const childRevoked =
      revokedMandateIds.has(subMandate.payload.mandate_id) ||
      subMandate.runtime.revoked_at !== null;
    const d5 = performance.now() - t5;
    if (parentRevoked || childRevoked) {
      fail(
        "REVOCATION_CHECK",
        "Kill-Switch Chain Revocation",
        parentRevoked
          ? `Cascading Kill-Switch: Root parent mandate ${parentMandate.payload.mandate_id} is revoked.`
          : `Sub-mandate ${subMandate.payload.mandate_id} is revoked.`,
        "MANDATE_REVOKED",
        d5
      );
      skipRemaining([
        { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
      ]);
    } else if (seenNonces.has(request.payload.nonce)) {
      fail(
        "NONCE_REPLAY_CHECK",
        "Nonce Replay Protection",
        `Nonce ${request.payload.nonce.slice(0, 12)}… already consumed.`,
        "REPLAY_DETECTED",
        d5
      );
      skipRemaining([
        { id: "SCOPE_POLICY_CHECK", label: "Sub-Mandate Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" },
      ]);
    } else {
      checks.push({
        id: "REVOCATION_CHECK",
        label: "Kill-Switch Chain Revocation",
        status: "PASS",
        detail: "Both root parent & child sub-mandate active; nonce fresh",
        duration_ms: Number(d5.toFixed(2)),
      });
    }
  }

  // 6. Scope Policy
  if (decision === "ALLOWED") {
    const t6 = performance.now();
    const ok = subMandate.payload.scopes.includes(request.payload.action_scope);
    const d6 = performance.now() - t6;
    if (!ok) {
      fail(
        "SCOPE_POLICY_CHECK",
        "Sub-Mandate Scope Policy",
        `Action scope "${request.payload.action_scope}" not in attenuated set [${subMandate.payload.scopes.join(", ")}].`,
        "SCOPE_DENIED",
        d6
      );
      skipRemaining([{ id: "SPEND_BUDGET_CHECK", label: "Attenuated Spend Cap" }]);
    } else {
      checks.push({
        id: "SCOPE_POLICY_CHECK",
        label: "Sub-Mandate Scope Policy",
        status: "PASS",
        detail: `Scope "${request.payload.action_scope}" authorized in attenuated sub-mandate`,
        duration_ms: Number(d6.toFixed(2)),
      });
    }
  }

  // 7. Budget check
  let updatedSubSpentCents = subMandate.runtime.spent_cents;
  let updatedParentSpentCents = parentMandate.runtime.spent_cents;
  if (decision === "ALLOWED") {
    const t7 = performance.now();
    const nextSub = subMandate.runtime.spent_cents + request.payload.amount_cents;
    const nextParent = parentMandate.runtime.spent_cents + request.payload.amount_cents;
    const d7 = performance.now() - t7;
    if (nextSub > subMandate.payload.max_spend_cents) {
      fail(
        "SPEND_BUDGET_CHECK",
        "Attenuated Spend Cap",
        `Requested €${(request.payload.amount_cents / 100).toFixed(2)} exceeds sub-mandate remaining cap €${((subMandate.payload.max_spend_cents - subMandate.runtime.spent_cents) / 100).toFixed(2)}.`,
        "AMOUNT_EXCEEDED",
        d7
      );
    } else if (nextParent > parentMandate.payload.max_spend_cents) {
      fail(
        "SPEND_BUDGET_CHECK",
        "Attenuated Spend Cap",
        `Requested €${(request.payload.amount_cents / 100).toFixed(2)} exceeds root parent remaining budget.`,
        "AMOUNT_EXCEEDED",
        d7
      );
    } else {
      updatedSubSpentCents = nextSub;
      updatedParentSpentCents = nextParent;
      checks.push({
        id: "SPEND_BUDGET_CHECK",
        label: "Attenuated Spend Cap",
        status: "PASS",
        detail: `Authorized €${(request.payload.amount_cents / 100).toFixed(2)} · €${((subMandate.payload.max_spend_cents - updatedSubSpentCents) / 100).toFixed(2)} left on child cap`,
        duration_ms: Number(d7.toFixed(2)),
      });
    }
  }

  const totalDuration = Number((performance.now() - totalStart).toFixed(2));
  const receiptPayload: ExecutionReceiptPayload = {
    version: "0.2.0",
    receipt_id: randomId("rcpt"),
    decision,
    reason_code: reasonCode,
    mandate_id: subMandate.payload.mandate_id,
    parent_mandate_id: parentMandate.payload.mandate_id,
    request_id: request.payload.request_id,
    agent_name: `${parentMandate.payload.agent_name} → ${subMandate.payload.sub_agent_name}`,
    action_scope: request.payload.action_scope,
    amount_cents: request.payload.amount_cents,
    currency: "EUR",
    remaining_budget_cents: Math.max(0, subMandate.payload.max_spend_cents - updatedSubSpentCents),
    request_nonce: request.payload.nonce,
    pairwise_sub: subMandate.payload.pairwise_sub,
    verified_at: new Date().toISOString(),
    total_duration_ms: totalDuration,
    checks,
  };

  const verifierSignature = await signCanonicalPayload(
    verifierKey.keyPair.privateKey,
    receiptPayload
  );
  const receiptSignatureValid = await verifyCanonicalPayload(
    verifierKey.publicJwk,
    receiptPayload,
    verifierSignature
  );

  return {
    receipt: {
      payload: receiptPayload,
      verifier_key_thumbprint: verifierKey.thumbprint,
      verifier_public_jwk: verifierKey.publicJwk,
      verifier_signature: verifierSignature,
      receipt_signature_valid: receiptSignatureValid,
    },
    updatedSubSpentCents,
    updatedParentSpentCents,
    consumedNonce: decision === "ALLOWED" ? request.payload.nonce : null,
  };
}

/**
 * Verifies an agent request with anti-prompt-injection intent_hash & target allowlist enforcement.
 */
export async function verifyPromptInjectionFirewall(input: {
  mandate: SignedMandate;
  request: SignedActionRequest;
  expectedIntentHash: string;
  allowedTargets: string[];
  verifierKey: KeyBundle;
}): Promise<SignedExecutionReceipt> {
  const { mandate, request, expectedIntentHash, allowedTargets, verifierKey } = input;
  const totalStart = performance.now();
  const checks: VerificationStep[] = [];
  let decision: "ALLOWED" | "BLOCKED" = "ALLOWED";
  let reasonCode: ReasonCode = "OK";

  const t1 = performance.now();
  const humanSigOk = await verifyCanonicalPayload(
    mandate.payload.issuer_public_jwk,
    mandate.payload,
    mandate.human_signature
  );
  checks.push({
    id: "HUMAN_MANDATE_SIGNATURE",
    label: "Human Mandate Signature (P-256)",
    status: humanSigOk ? "PASS" : "FAIL",
    detail: humanSigOk
      ? `Verified human key ${mandate.payload.issuer_key_thumbprint}`
      : "Invalid human signature",
    duration_ms: Number((performance.now() - t1).toFixed(2)),
  });

  const t2 = performance.now();
  const agentSigOk = await verifyCanonicalPayload(
    mandate.payload.agent_public_jwk,
    request.payload,
    request.agent_signature
  );
  checks.push({
    id: "AGENT_REQUEST_SIGNATURE",
    label: "Agent Request Signature (Bound Key)",
    status: agentSigOk ? "PASS" : "FAIL",
    detail: agentSigOk
      ? `Signed by hijacked agent key ${mandate.payload.agent_key_thumbprint} (valid key, hostile payload)`
      : "Invalid agent signature",
    duration_ms: Number((performance.now() - t2).toFixed(2)),
  });

  // Check Intent Hash
  const t3 = performance.now();
  const intentMatches = request.payload.intent_hash === expectedIntentHash;
  const d3 = Number((performance.now() - t3).toFixed(2));
  if (!intentMatches) {
    decision = "BLOCKED";
    reasonCode = "INTENT_HASH_MISMATCH";
    checks.push({
      id: "INTENT_HASH_CHECK",
      label: "Cryptographic Intent Hash Binding",
      status: "FAIL",
      detail: `Expected ${expectedIntentHash.slice(0, 22)}…, got ${(request.payload.intent_hash ?? "none").slice(0, 22)}… (prompt hijacked)`,
      duration_ms: d3,
    });
  } else {
    checks.push({
      id: "INTENT_HASH_CHECK",
      label: "Cryptographic Intent Hash Binding",
      status: "PASS",
      detail: "Intent hash matches human-signed task",
      duration_ms: d3,
    });
  }

  // Check Target Allowlist
  const t4 = performance.now();
  const targetAllowed = allowedTargets.some((t) => request.payload.target.startsWith(t));
  const d4 = Number((performance.now() - t4).toFixed(2));
  if (!targetAllowed) {
    decision = "BLOCKED";
    if (reasonCode === "OK") reasonCode = "TARGET_DENIED";
    checks.push({
      id: "TARGET_POLICY_CHECK",
      label: "Target Domain / IBAN Allowlist",
      status: "FAIL",
      detail: `Target "${request.payload.target}" is NOT in human allowlist [${allowedTargets.join(", ")}]`,
      duration_ms: d4,
    });
  } else {
    checks.push({
      id: "TARGET_POLICY_CHECK",
      label: "Target Domain / IBAN Allowlist",
      status: "PASS",
      detail: `Target "${request.payload.target}" permitted`,
      duration_ms: d4,
    });
  }

  // Check Budget
  const t5 = performance.now();
  const remaining = Math.max(0, mandate.payload.max_spend_cents - mandate.runtime.spent_cents);
  const overBudget = request.payload.amount_cents > remaining;
  const d5 = Number((performance.now() - t5).toFixed(2));
  if (overBudget) {
    decision = "BLOCKED";
    if (reasonCode === "OK") reasonCode = "AMOUNT_EXCEEDED";
    checks.push({
      id: "SPEND_BUDGET_CHECK",
      label: "Cumulative Spend Limit",
      status: "FAIL",
      detail: `Injected €${(request.payload.amount_cents / 100).toFixed(2)} exceeds €${(remaining / 100).toFixed(2)} cap by ${Math.round(request.payload.amount_cents / Math.max(1, remaining))}×`,
      duration_ms: d5,
    });
  } else {
    checks.push({
      id: "SPEND_BUDGET_CHECK",
      label: "Cumulative Spend Limit",
      status: "PASS",
      detail: "Within budget",
      duration_ms: d5,
    });
  }

  const totalDuration = Number((performance.now() - totalStart).toFixed(2));
  const receiptPayload: ExecutionReceiptPayload = {
    version: "0.2.0",
    receipt_id: randomId("rcpt"),
    decision,
    reason_code: reasonCode,
    mandate_id: mandate.payload.mandate_id,
    request_id: request.payload.request_id,
    agent_name: mandate.payload.agent_name,
    action_scope: request.payload.action_scope,
    amount_cents: request.payload.amount_cents,
    currency: "EUR",
    remaining_budget_cents: remaining,
    request_nonce: request.payload.nonce,
    verified_at: new Date().toISOString(),
    total_duration_ms: totalDuration,
    checks,
  };

  const verifierSignature = await signCanonicalPayload(
    verifierKey.keyPair.privateKey,
    receiptPayload
  );
  const receiptSignatureValid = await verifyCanonicalPayload(
    verifierKey.publicJwk,
    receiptPayload,
    verifierSignature
  );

  return {
    payload: receiptPayload,
    verifier_key_thumbprint: verifierKey.thumbprint,
    verifier_public_jwk: verifierKey.publicJwk,
    verifier_signature: verifierSignature,
    receipt_signature_valid: receiptSignatureValid,
  };
}

// ============================================================================
// SHA-256 Hash-Chained Forensic Receipt Ledger
// ============================================================================

export const GENESIS_HASH = "0".repeat(64);

export async function computeLedgerEntryHash(entry: {
  index: number;
  prevHash: string;
  source: LedgerSource;
  timestamp: string;
  receipt: SignedExecutionReceipt;
}): Promise<string> {
  const canonical = canonicalize({
    index: entry.index,
    prevHash: entry.prevHash,
    source: entry.source,
    timestamp: entry.timestamp,
    receipt_payload: entry.receipt.payload,
    verifier_signature: entry.receipt.verifier_signature,
  });
  return sha256Hex(canonical);
}

export async function appendLedgerEntry(
  prevEntries: HashChainLedgerEntry[],
  receipt: SignedExecutionReceipt,
  source: LedgerSource
): Promise<HashChainLedgerEntry> {
  const index = prevEntries.length;
  const prevHash = index === 0 ? GENESIS_HASH : prevEntries[index - 1].entryHash;
  const timestamp = receipt.payload.verified_at;
  const entryHash = await computeLedgerEntryHash({
    index,
    prevHash,
    source,
    timestamp,
    receipt,
  });
  return {
    index,
    prevHash,
    entryHash,
    source,
    timestamp,
    receipt,
  };
}

export async function verifyHashChain(
  entries: HashChainLedgerEntry[]
): Promise<ChainVerificationResult> {
  if (entries.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      brokenIndex: null,
      reason: "Genesis state (0 entries)",
    };
  }

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : entries[i - 1].entryHash;
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenIndex: i,
        reason: `Broken prevHash pointer at Entry #${i}: link does not match Entry #${i - 1} hash.`,
        expectedHash: expectedPrev,
        actualHash: entry.prevHash,
      };
    }

    const recomputed = await computeLedgerEntryHash({
      index: entry.index,
      prevHash: entry.prevHash,
      source: entry.source,
      timestamp: entry.timestamp,
      receipt: entry.receipt,
    });
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenIndex: i,
        reason: `SHA-256 hash mismatch at Entry #${i}: receipt payload was modified after sealing.`,
        expectedHash: entry.entryHash,
        actualHash: recomputed,
      };
    }

    if (entry.receipt.verifier_public_jwk) {
      const sigOk = await verifyCanonicalPayload(
        entry.receipt.verifier_public_jwk,
        entry.receipt.payload,
        entry.receipt.verifier_signature
      );
      if (!sigOk) {
        return {
          valid: false,
          checkedCount: i + 1,
          brokenIndex: i,
          reason: `ECDSA P-256 receipt signature invalid at Entry #${i}.`,
        };
      }
    }
  }

  return {
    valid: true,
    checkedCount: entries.length,
    brokenIndex: null,
    reason: `All ${entries.length} hash-chain links & ECDSA P-256 receipt signatures verified.`,
  };
}

// ============================================================================
// Standalone Cryptographic Verifier (Paste any Mandate or Receipt JSON)
// ============================================================================

export interface StandaloneVerifyResult {
  valid: boolean;
  artifactType: "MANDATE" | "SUB_MANDATE" | "EXECUTION_RECEIPT" | "UNKNOWN";
  signerThumbprint?: string;
  summary: string;
  durationMs: number;
}

export async function verifyStandaloneJson(
  jsonText: string,
  fallbackVerifierJwk?: JsonWebKey
): Promise<StandaloneVerifyResult> {
  const start = performance.now();
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(jsonText) as Record<string, unknown>;
  } catch (err) {
    return {
      valid: false,
      artifactType: "UNKNOWN",
      summary: `Invalid JSON syntax: ${err instanceof Error ? err.message : "parse error"}`,
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  // Case 1: Signed Mandate or PublicMandateSnapshot
  if (
    parsed.payload &&
    typeof parsed.payload === "object" &&
    typeof parsed.human_signature === "string" &&
    "issuer_public_jwk" in (parsed.payload as Record<string, unknown>)
  ) {
    const payload = parsed.payload as Record<string, unknown>;
    const ok = await verifyCanonicalPayload(
      payload.issuer_public_jwk as JsonWebKey,
      payload,
      parsed.human_signature
    );
    return {
      valid: ok,
      artifactType: "MANDATE",
      signerThumbprint: String(payload.issuer_key_thumbprint ?? ""),
      summary: ok
        ? `VALID ECDSA P-256 Human Mandate signature for ${String(payload.mandate_id ?? "")} (cap €${((Number(payload.max_spend_cents) || 0) / 100).toFixed(2)}).`
        : "INVALID SIGNATURE: Mandate payload was tampered with or does not match issuer_public_jwk.",
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  // Case 2: Signed Sub-Mandate
  if (
    parsed.payload &&
    typeof parsed.payload === "object" &&
    typeof parsed.parent_agent_signature === "string" &&
    "delegator_public_jwk" in (parsed.payload as Record<string, unknown>)
  ) {
    const payload = parsed.payload as Record<string, unknown>;
    const ok = await verifyCanonicalPayload(
      payload.delegator_public_jwk as JsonWebKey,
      payload,
      parsed.parent_agent_signature
    );
    return {
      valid: ok,
      artifactType: "SUB_MANDATE",
      signerThumbprint: String(payload.delegator_key_thumbprint ?? ""),
      summary: ok
        ? `VALID ECDSA P-256 Sub-Mandate delegation signature from ${String(payload.delegator_agent_name ?? "")} → ${String(payload.sub_agent_name ?? "")}.`
        : "INVALID SIGNATURE: Sub-Mandate payload was tampered with or signature does not match delegator_public_jwk.",
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  // Case 3: Signed Execution Receipt
  if (
    parsed.payload &&
    typeof parsed.payload === "object" &&
    typeof parsed.verifier_signature === "string"
  ) {
    const payload = parsed.payload as Record<string, unknown>;
    const jwk = (parsed.verifier_public_jwk as JsonWebKey | undefined) ?? fallbackVerifierJwk;
    if (!jwk) {
      return {
        valid: false,
        artifactType: "EXECUTION_RECEIPT",
        summary: "Receipt missing verifier_public_jwk and no local verifier key available.",
        durationMs: Number((performance.now() - start).toFixed(2)),
      };
    }
    const ok = await verifyCanonicalPayload(jwk, payload, parsed.verifier_signature);
    return {
      valid: ok,
      artifactType: "EXECUTION_RECEIPT",
      signerThumbprint: String(parsed.verifier_key_thumbprint ?? ""),
      summary: ok
        ? `VALID ECDSA P-256 Execution Receipt (${String(payload.decision ?? "")} · ${String(payload.reason_code ?? "")}) for ${String(payload.receipt_id ?? "")}.`
        : "INVALID SIGNATURE: Execution Receipt was tampered with after verifier sealing.",
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  return {
    valid: false,
    artifactType: "UNKNOWN",
    summary:
      "Unrecognized JSON structure. Paste a Signed Mandate, Sub-Mandate, or Signed Execution Receipt JSON.",
    durationMs: Number((performance.now() - start).toFixed(2)),
  };
}

// ============================================================================
// Shareable URL-Hash Mandate Snapshot (Zero Private Keys!)
// ============================================================================

export function encodeMandateSnapshot(mandate: SignedMandate): string {
  const snapshot: PublicMandateSnapshot = {
    version: "0.2.0",
    kind: "mandate_snapshot",
    payload: mandate.payload,
    human_signature: mandate.human_signature,
    ...(mandate.webauthn_assertion ? { webauthn_assertion: mandate.webauthn_assertion } : {}),
    shared_at: new Date().toISOString(),
  };
  const bytes = new TextEncoder().encode(JSON.stringify(snapshot));
  return toBase64Url(bytes);
}

export function decodeMandateSnapshot(hash: string): PublicMandateSnapshot | null {
  const prefix = "#mandate=";
  if (!hash.startsWith(prefix)) return null;
  try {
    const encoded = hash.slice(prefix.length).trim();
    if (!encoded) return null;
    const bytes = fromBase64Url(encoded);
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as PublicMandateSnapshot;
    if (parsed.kind !== "mandate_snapshot" || !parsed.payload || !parsed.human_signature) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

// ============================================================================
// Live Protocol Wire Packet Builder (MCP JSON-RPC + HTTP Headers)
// ============================================================================

export function buildWirePacket(input: {
  source: LedgerSource;
  mandateId: string;
  humanSignature: string;
  request: SignedActionRequest;
  receipt: SignedExecutionReceipt;
  pairwiseSub?: string;
  audience?: string;
}): LiveWirePacket {
  const { source, mandateId, humanSignature, request, receipt, pairwiseSub, audience } = input;
  const compactToken = `mnd_v020.${mandateId}.${humanSignature.slice(0, 24)}…`;
  const compactProof = `prf_es256.${request.payload.nonce.slice(0, 12)}.${request.agent_signature.slice(0, 24)}…`;
  const compactReceipt = `rcpt_es256.${receipt.payload.receipt_id}.${receipt.verifier_signature.slice(0, 20)}…`;

  const mcpJsonRpc = {
    jsonrpc: "2.0",
    id: request.payload.request_id,
    method: "tools/call",
    params: {
      name: request.payload.action_scope.replace(":", "_"),
      arguments: {
        target: request.payload.target,
        amount_cents: request.payload.amount_cents,
        currency: request.payload.currency,
        description: request.payload.description,
      },
      _meta: {
        "protocol.mandate/authorization": {
          version: "0.2.0",
          mandate_id: mandateId,
          mandate_token: compactToken,
          agent_proof: compactProof,
          nonce: request.payload.nonce,
          audience: audience ?? "https://api.acme-commerce.example",
          sub: pairwiseSub ?? `did:mandate:pwh:${mandateId.slice(-16)}`,
          ...(request.payload.intent_hash ? { intent_hash: request.payload.intent_hash } : {}),
        },
      },
    },
  };

  const httpHeaders: Record<string, string> = {
    "X-Mandate-Version": "0.2.0",
    "X-Mandate-Token": compactToken,
    "X-Mandate-Proof": compactProof,
    "X-Mandate-Receipt": compactReceipt,
    "X-Mandate-Decision": `${receipt.payload.decision} (${receipt.payload.reason_code})`,
    "X-Mandate-Latency-Ms": String(receipt.payload.total_duration_ms),
  };

  return {
    id: receipt.payload.receipt_id,
    capturedAt: receipt.payload.verified_at,
    source,
    decision: receipt.payload.decision,
    reasonCode: receipt.payload.reason_code,
    mcpJsonRpc,
    httpHeaders,
  };
}

// ============================================================================
// v0.2.0 — Single-Use Passkey Step-Up Signing & Server-Side Args IntentHash
// ============================================================================

export async function signStepUpChallenge(
  challenge: StepUpChallenge,
  humanKey: KeyBundle,
  options?: {
    approvalMode?: "webauthn-passkey" | "simulated-local";
    webauthnProof?: VerifiedWebAuthnProof;
  }
): Promise<SignedStepUpApproval> {
  const humanSignature = await signCanonicalPayload(humanKey.keyPair.privateKey, challenge);
  return {
    challenge,
    human_key_thumbprint: humanKey.thumbprint,
    human_signature: humanSignature,
    approved_at: new Date().toISOString(),
    approval_mode: options?.approvalMode ?? "simulated-local",
    ...(options?.webauthnProof ? { webauthn_proof: options.webauthnProof } : {}),
  };
}

export async function computeCanonicalArgsHash(args: Record<string, unknown>): Promise<string> {
  const hex = await sha256Hex(canonicalize(args));
  return `sha256:${hex}`;
}

export interface ServerArgsRecomputeResult {
  receipt: SignedExecutionReceipt;
  approvedArgsHash: string;
  recomputedLiveArgsHash: string;
  clientSuppliedHashMatchedMandate: boolean;
}

/**
 * v0.2.0 Closed Security Limitation:
 * Recomputes SHA-256(canonical(liveArgs)) directly on the server from the incoming
 * tool arguments instead of trusting a client-supplied intentHash header.
 */
export async function verifyServerRecomputedIntentHash(input: {
  mandate: SignedMandate;
  request: SignedActionRequest;
  approvedArgs: Record<string, unknown>;
  liveArgs: Record<string, unknown>;
  verifierKey: KeyBundle;
}): Promise<ServerArgsRecomputeResult> {
  const { mandate, request, approvedArgs, liveArgs, verifierKey } = input;
  const totalStart = performance.now();
  const checks: VerificationStep[] = [];
  let decision: "ALLOWED" | "BLOCKED" = "ALLOWED";
  let reasonCode: ReasonCode = "OK";

  const approvedArgsHash = await computeCanonicalArgsHash(approvedArgs);
  const recomputedLiveArgsHash = await computeCanonicalArgsHash(liveArgs);
  const clientSuppliedHashMatchedMandate = request.payload.intent_hash === approvedArgsHash;

  const t1 = performance.now();
  const humanSigOk = await verifyCanonicalPayload(
    mandate.payload.issuer_public_jwk,
    mandate.payload,
    mandate.human_signature
  );
  checks.push({
    id: "HUMAN_MANDATE_SIGNATURE",
    label: "Human Mandate Signature (P-256)",
    status: humanSigOk ? "PASS" : "FAIL",
    detail: humanSigOk
      ? `Verified human key ${mandate.payload.issuer_key_thumbprint}`
      : "Invalid human signature",
    duration_ms: Number((performance.now() - t1).toFixed(2)),
  });

  const t2 = performance.now();
  const agentSigOk = await verifyCanonicalPayload(
    mandate.payload.agent_public_jwk,
    request.payload,
    request.agent_signature
  );
  checks.push({
    id: "AGENT_REQUEST_SIGNATURE",
    label: "Agent Request Signature (Bound Key)",
    status: agentSigOk ? "PASS" : "FAIL",
    detail: agentSigOk
      ? `Signed by compromised agent key ${mandate.payload.agent_key_thumbprint} — client reused valid intentHash`
      : "Invalid agent signature",
    duration_ms: Number((performance.now() - t2).toFixed(2)),
  });

  // Server-side recomputation of SHA-256(canonical(liveArgs))
  const t3 = performance.now();
  const serverHashMatches = recomputedLiveArgsHash === approvedArgsHash;
  const d3 = Number((performance.now() - t3).toFixed(2));
  if (!serverHashMatches) {
    decision = "BLOCKED";
    reasonCode = "INTENT_HASH_MISMATCH";
    checks.push({
      id: "INTENT_HASH_CHECK",
      label: "Server-Recomputed Live Args Hash",
      status: "FAIL",
      detail: `Mandate expects ${approvedArgsHash.slice(0, 23)}…, server recomputed ${recomputedLiveArgsHash.slice(0, 23)}… from live args (reused header rejected!)`,
      duration_ms: d3,
    });
  } else {
    checks.push({
      id: "INTENT_HASH_CHECK",
      label: "Server-Recomputed Live Args Hash",
      status: "PASS",
      detail: `Server-recomputed hash matches mandate.policy.intentHash (${approvedArgsHash.slice(0, 23)}…)`,
      duration_ms: d3,
    });
  }

  const remaining = Math.max(0, mandate.payload.max_spend_cents - mandate.runtime.spent_cents);
  const totalDuration = Number((performance.now() - totalStart).toFixed(2));

  const receiptPayload: ExecutionReceiptPayload = {
    version: "0.2.0",
    receipt_id: randomId("rcpt"),
    decision,
    reason_code: reasonCode,
    mandate_id: mandate.payload.mandate_id,
    request_id: request.payload.request_id,
    agent_name: mandate.payload.agent_name,
    action_scope: request.payload.action_scope,
    amount_cents: request.payload.amount_cents,
    currency: "EUR",
    remaining_budget_cents: remaining,
    request_nonce: request.payload.nonce,
    verified_at: new Date().toISOString(),
    total_duration_ms: totalDuration,
    checks,
  };

  const verifierSignature = await signCanonicalPayload(
    verifierKey.keyPair.privateKey,
    receiptPayload
  );
  const receiptSignatureValid = await verifyCanonicalPayload(
    verifierKey.publicJwk,
    receiptPayload,
    verifierSignature
  );

  return {
    receipt: {
      payload: receiptPayload,
      verifier_key_thumbprint: verifierKey.thumbprint,
      verifier_public_jwk: verifierKey.publicJwk,
      verifier_signature: verifierSignature,
      receipt_signature_valid: receiptSignatureValid,
    },
    approvedArgsHash,
    recomputedLiveArgsHash,
    clientSuppliedHashMatchedMandate,
  };
}
