import type {
  MandatePayload,
  PublicMandateSnapshot,
  ReasonCode,
  RecurringBudgetConfig,
  SignedMandate,
} from "../types/mandate";
import { formatMoney } from "./budgetFx";

export interface MandatePlainEnglishConfig {
  agentName?: string;
  scopes: string[];
  maxSpendCents: number;
  stepUpThresholdCents?: number;
  ttlMinutes?: number;
  expiresAt?: string;
  issuedAt?: string;
  targetAudience?: string;
  maxCalls?: number;
  recurringBudget?: RecurringBudgetConfig;
}

export type DescribeMandateInput =
  | MandatePlainEnglishConfig
  | MandatePayload
  | SignedMandate
  | PublicMandateSnapshot;

const FRIENDLY_SCOPES: Record<string, string> = {
  "travel:book_flight": "booking flights",
  purchase: "making purchases",
  "payments:create": "sending payments",
  "email:draft": "drafting emails",
  "crm:read": "reading customer info",
  "crm:delete_all": "deleting all customer records",
  "admin:delete_db": "deleting the database",
};

export function friendlyScopeLabel(scope: string): string {
  return FRIENDLY_SCOPES[scope] ?? scope.replace(/[:_]/g, " ");
}

export function friendlyReasonLabel(code: ReasonCode | string): {
  title: string;
  explanation: string;
} {
  switch (code) {
    case "ALLOW":
      return {
        title: "Approved",
        explanation: "This stayed within your permission pass rules.",
      };
    case "AMOUNT_EXCEEDED":
      return {
        title: "Blocked — Over your spending limit",
        explanation: "Your AI tried to spend more than the cap you set.",
      };
    case "SCOPE_DENIED":
      return {
        title: "Blocked — Not allowed by your pass",
        explanation: "Your AI tried an action that wasn't on your approved list.",
      };
    case "STEP_UP_REQUIRED":
      return {
        title: "Paused — Needs your extra Face ID check",
        explanation: "This purchase is above your auto-approve limit, so we asked you first.",
      };
    case "MANDATE_REVOKED":
      return {
        title: "Blocked — Pass was stopped",
        explanation: "You hit the emergency stop button, so this pass no longer works.",
      };
    case "MANDATE_EXPIRED":
      return {
        title: "Blocked — Pass expired",
        explanation: "The time limit on this permission pass ran out.",
      };
    case "REPLAY_DETECTED":
      return {
        title: "Blocked — Duplicate request",
        explanation: "Someone tried to reuse an old approval ticket twice.",
      };
    case "INTENT_HASH_MISMATCH":
      return {
        title: "Blocked — Details were changed",
        explanation: "The amount or recipient was altered after you approved it.",
      };
    case "ATTENUATION_VIOLATION":
      return {
        title: "Blocked — Helper AI asked for too much power",
        explanation: "A helper AI cannot get a bigger budget or wider rules than your main pass.",
      };
    case "AUDIENCE_MISMATCH":
      return {
        title: "Blocked — Wrong store",
        explanation: "This pass is locked to a different store.",
      };
    case "CALL_LIMIT_EXCEEDED":
      return {
        title: "Blocked — Too many uses",
        explanation: "This pass reached its maximum number of allowed actions.",
      };
    default:
      return {
        title: "Blocked by safety check",
        explanation: "This request failed an automatic security check.",
      };
  }
}

function formatScopeList(scopes: string[], friendly = false): string {
  if (scopes.length === 0) return "no actions selected";
  const mapped = friendly ? scopes.map(friendlyScopeLabel) : scopes;
  if (mapped.length === 1) return mapped[0];
  if (mapped.length === 2) return `${mapped[0]} and ${mapped[1]}`;
  return `${mapped.slice(0, -1).join(", ")}, and ${mapped[mapped.length - 1]}`;
}

function formatDuration(ttlMinutes?: number, issuedAt?: string, expiresAt?: string): string {
  if (typeof ttlMinutes === "number" && ttlMinutes > 0) {
    if (ttlMinutes === 60) return "for the next hour";
    if (ttlMinutes > 60 && ttlMinutes % 60 === 0) {
      const hrs = ttlMinutes / 60;
      return `for the next ${hrs} ${hrs === 1 ? "hour" : "hours"}`;
    }
    return `for the next ${ttlMinutes} ${ttlMinutes === 1 ? "minute" : "minutes"}`;
  }
  if (expiresAt) {
    const expMs = Date.parse(expiresAt);
    const baseMs = issuedAt ? Date.parse(issuedAt) : Date.now();
    if (!Number.isNaN(expMs)) {
      const remainingMin = Math.max(0, Math.round((expMs - Date.now()) / 60000));
      if (remainingMin === 0 && Date.now() >= expMs) {
        return "(this pass has expired)";
      }
      const spanMin = !Number.isNaN(baseMs)
        ? Math.max(1, Math.round((expMs - baseMs) / 60000))
        : remainingMin;
      if (remainingMin > 0) {
        return `for ${spanMin} minutes (${remainingMin}m left)`;
      }
      return `for ${spanMin} minutes`;
    }
  }
  return "until it expires";
}

function normalizeInput(input: DescribeMandateInput): MandatePlainEnglishConfig {
  if ("payload" in input) {
    const p = input.payload;
    return {
      agentName: p.agent_name,
      scopes: p.scopes,
      maxSpendCents: p.max_spend_cents,
      stepUpThresholdCents: p.step_up_threshold_cents,
      issuedAt: p.issued_at,
      expiresAt: p.expires_at,
      targetAudience: p.target_audience,
      maxCalls: p.max_calls,
      recurringBudget: p.recurring_budget,
    };
  }
  if ("mandate_id" in input) {
    return {
      agentName: input.agent_name,
      scopes: input.scopes,
      maxSpendCents: input.max_spend_cents,
      stepUpThresholdCents: input.step_up_threshold_cents,
      issuedAt: input.issued_at,
      expiresAt: input.expires_at,
      targetAudience: input.target_audience,
      maxCalls: input.max_calls,
      recurringBudget: input.recurring_budget,
    };
  }
  return input;
}

/**
 * Everyday plain-English summary with zero technical jargon (default for Simple mode).
 */
export function describeMandateFriendly(configOrMandate: DescribeMandateInput): string {
  const cfg = normalizeInput(configOrMandate);
  const agent = cfg.agentName?.trim() ? cfg.agentName.trim() : "Your AI assistant";
  const scopeText = formatScopeList(cfg.scopes, true);
  const durationPart = cfg.recurringBudget
    ? `(${cfg.recurringBudget.reset_label})`
    : formatDuration(cfg.ttlMinutes, cfg.issuedAt, cfg.expiresAt);

  if (cfg.maxSpendCents <= 0) {
    return `${agent} can help with ${scopeText} ${durationPart} — with a €0 spending limit (no purchases allowed).`;
  }

  const capText = formatMoney(Math.max(0, cfg.maxSpendCents), "EUR");
  const stepUpCents = cfg.stepUpThresholdCents ?? 0;
  const hasActiveStepUp = stepUpCents > 0 && stepUpCents < cfg.maxSpendCents;

  const stepUpClause = hasActiveStepUp
    ? ` Anything over ${formatMoney(stepUpCents, "EUR")} will pause and ask for your Face ID first.`
    : ` Anything over ${capText} or outside these rules is blocked automatically.`;

  return `${agent} can spend up to ${capText} on ${scopeText} ${durationPart}.${stepUpClause}`;
}

/**
 * Translates a Mandate configuration or signed payload into a readable summary
 * (retains technical scope names & target audience when used in Expert mode).
 */
export function describeMandatePlainEnglish(configOrMandate: DescribeMandateInput): string {
  const cfg = normalizeInput(configOrMandate);
  const agent = cfg.agentName?.trim() ? `"${cfg.agentName.trim()}"` : "This AI agent";
  const scopeText = formatScopeList(cfg.scopes, false);
  const targetPart = cfg.targetAudience ? ` for ${cfg.targetAudience}` : "";
  const callsPart =
    typeof cfg.maxCalls === "number" && cfg.maxCalls > 0
      ? ` (max ${cfg.maxCalls} ${cfg.maxCalls === 1 ? "call" : "calls"})`
      : "";
  const durationPart = cfg.recurringBudget
    ? `(${cfg.recurringBudget.reset_label})`
    : formatDuration(cfg.ttlMinutes, cfg.issuedAt, cfg.expiresAt);

  if (cfg.maxSpendCents <= 0) {
    return `${agent} has zero-spend permission on ${scopeText}${targetPart}${callsPart} ${durationPart} — it cannot spend any money or call tools outside this list.`;
  }

  const capText = formatMoney(Math.max(0, cfg.maxSpendCents), "EUR");
  const stepUpCents = cfg.stepUpThresholdCents ?? 0;
  const hasActiveStepUp = stepUpCents > 0 && stepUpCents < cfg.maxSpendCents;

  const stepUpClause = hasActiveStepUp
    ? ` — anything over ${formatMoney(stepUpCents, "EUR")} requires your live Passkey Step-Up approval.`
    : ` — any spend above ${capText} or outside these scopes is blocked automatically.`;

  return `${agent} may spend up to ${capText} on ${scopeText}${targetPart}${callsPart} ${durationPart}${stepUpClause}`;
}
