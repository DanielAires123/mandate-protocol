import type {
  MandatePayload,
  PublicMandateSnapshot,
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

function formatScopeList(scopes: string[]): string {
  if (scopes.length === 0) return "no tools (select at least one scope)";
  if (scopes.length === 1) return scopes[0];
  if (scopes.length === 2) return `${scopes[0]} and ${scopes[1]}`;
  return `${scopes.slice(0, -1).join(", ")}, and ${scopes[scopes.length - 1]}`;
}

function formatDuration(ttlMinutes?: number, issuedAt?: string, expiresAt?: string): string {
  if (typeof ttlMinutes === "number" && ttlMinutes > 0) {
    if (ttlMinutes === 60) return "for the next 60 minutes";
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
        return "(this mandate has expired)";
      }
      const spanMin = !Number.isNaN(baseMs)
        ? Math.max(1, Math.round((expMs - baseMs) / 60000))
        : remainingMin;
      if (remainingMin > 0) {
        return `for ${spanMin} minutes (${remainingMin}m remaining)`;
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
 * Translates a Mandate configuration or signed payload into a warm, zero-jargon
 * plain-English "Digital Power of Attorney" sentence for humans.
 */
export function describeMandatePlainEnglish(configOrMandate: DescribeMandateInput): string {
  const cfg = normalizeInput(configOrMandate);
  const agent = cfg.agentName?.trim() ? `"${cfg.agentName.trim()}"` : "This AI agent";
  const scopeText = formatScopeList(cfg.scopes);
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
