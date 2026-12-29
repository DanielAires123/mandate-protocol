import type {
  BudgetSchedule,
  Currency,
  MandatePayload,
  PassScope,
  PendingRequest,
  ReasonCode,
  WalletPass,
} from "./types";

const CURRENCY_SYMBOL: Record<Currency, string> = {
  EUR: "€",
  USD: "$",
  GBP: "£",
};

export function formatMoney(cents: number, currency: Currency = "EUR"): string {
  const sym = CURRENCY_SYMBOL[currency] ?? "€";
  const amount = Math.max(0, cents) / 100;
  const formatted = amount % 1 === 0 ? amount.toFixed(0) : amount.toFixed(2);
  return `${sym}${formatted}`;
}

export function formatMoneyExact(cents: number, currency: Currency = "EUR"): string {
  const sym = CURRENCY_SYMBOL[currency] ?? "€";
  return `${sym}${(Math.max(0, cents) / 100).toFixed(2)}`;
}

export function formatOrdinal(day: number): string {
  const mod100 = day % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${day}th`;
  switch (day % 10) {
    case 1:
      return `${day}st`;
    case 2:
      return `${day}nd`;
    case 3:
      return `${day}rd`;
    default:
      return `${day}th`;
  }
}

export function getCurrentBudgetPeriodKey(schedule: BudgetSchedule, now = new Date()): string {
  if (schedule.kind === "one_time") return "one_time";
  const year = now.getFullYear();
  const month = now.getMonth(); // 0-indexed
  const day = now.getDate();
  if (day >= schedule.reset_day) {
    return `${year}-${String(month + 1).padStart(2, "0")}`;
  }
  const prev = new Date(year, month - 1, 1);
  return `${prev.getFullYear()}-${String(prev.getMonth() + 1).padStart(2, "0")}`;
}

export function getEffectiveSpentCents(pass: WalletPass, now = new Date()): number {
  if (pass.payload.budget_schedule.kind === "recurring_monthly") {
    const currentKey = getCurrentBudgetPeriodKey(pass.payload.budget_schedule, now);
    if (pass.budget_period_key !== currentKey) {
      return 0;
    }
  }
  return pass.spent_cents;
}

export function describeScope(scope: PassScope): string {
  switch (scope) {
    case "purchase":
      return "make purchases";
    case "travel:book_flight":
      return "book flights & hotels";
    case "payments:create":
      return "send payments";
    case "email:draft":
      return "draft emails";
    case "crm:read":
      return "read contacts";
    case "infra:read_logs":
      return "read logs";
  }
}

export function describeScopeShort(scope: PassScope): string {
  switch (scope) {
    case "purchase":
      return "Purchases";
    case "travel:book_flight":
      return "Flights & Hotels";
    case "payments:create":
      return "Payments";
    case "email:draft":
      return "Draft Emails";
    case "crm:read":
      return "Read Contacts";
    case "infra:read_logs":
      return "Read Logs";
  }
}

export function describeBudgetSchedule(
  maxSpendCents: number,
  currency: Currency,
  schedule: BudgetSchedule
): string {
  if (maxSpendCents <= 0) return "Read-only (€0 spend)";
  const amt = formatMoney(maxSpendCents, currency);
  if (schedule.kind === "recurring_monthly") {
    return `${amt}/month, resets on the ${formatOrdinal(schedule.reset_day)}`;
  }
  return `up to ${amt}`;
}

export function describePassRule(payload: MandatePayload): string {
  const actions = payload.scopes.map(describeScope);
  const actionStr =
    actions.length === 0
      ? "take no actions"
      : actions.length === 1
        ? actions[0]
        : actions.length === 2
          ? `${actions[0]} and ${actions[1]}`
          : `${actions.slice(0, -1).join(", ")}, and ${actions[actions.length - 1]}`;

  const spendPart =
    payload.max_spend_cents <= 0
      ? "with no spending allowed"
      : payload.budget_schedule.kind === "recurring_monthly"
        ? `spending up to ${formatMoney(payload.max_spend_cents, payload.currency)}/month (resets on the ${formatOrdinal(payload.budget_schedule.reset_day)})`
        : `spending up to ${formatMoney(payload.max_spend_cents, payload.currency)}`;

  const storePart =
    payload.allowed_stores.length > 0
      ? ` at ${payload.allowed_stores.join(", ")}`
      : "";

  const stepUpPart =
    payload.step_up_threshold_cents && payload.step_up_threshold_cents > 0
      ? ` Ask for Face ID over ${formatMoney(payload.step_up_threshold_cents, payload.currency)}.`
      : "";

  return `${payload.agent_name} can ${actionStr}, ${spendPart}${storePart}.${stepUpPart}`;
}

export function formatCountdown(expiresAt: string, nowMs = Date.now()): {
  expired: boolean;
  label: string;
} {
  const diff = Date.parse(expiresAt) - nowMs;
  if (Number.isNaN(diff) || diff <= 0) {
    return { expired: true, label: "Expired" };
  }
  const totalSec = Math.floor(diff / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;

  if (days >= 2) return { expired: false, label: `${days}d ${hours}h left` };
  if (days === 1) return { expired: false, label: `1d ${hours}h left` };
  if (hours >= 1) return { expired: false, label: `${hours}h ${mins}m left` };
  if (mins >= 1) return { expired: false, label: `${mins}m ${secs}s left` };
  return { expired: false, label: `${secs}s left` };
}

export interface PolicyEvaluation {
  allowed: boolean;
  requiresStepUp: boolean;
  reasonCode: ReasonCode;
  headline: string;
  explanation: string;
  remainingBeforeCents: number;
  remainingAfterCents: number;
}

export function evaluateRequestAgainstPass(
  pass: WalletPass,
  request: PendingRequest,
  now = new Date()
): PolicyEvaluation {
  const effectiveSpent = getEffectiveSpentCents(pass, now);
  const remaining = Math.max(0, pass.payload.max_spend_cents - effectiveSpent);

  if (pass.frozen) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "PASS_FROZEN",
      headline: "Blocked — Pass is frozen",
      explanation: `${pass.payload.agent_name} is currently frozen by your kill-switch. Unfreeze it with your passkey before allowing any action.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (Date.parse(pass.payload.expires_at) <= now.getTime()) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "PASS_EXPIRED",
      headline: "Blocked — Pass has expired",
      explanation: `This permission pass expired and can no longer authorize actions. Create a new pass if you still need ${pass.payload.agent_name}.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (request.currency !== pass.payload.currency) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "CURRENCY_MISMATCH",
      headline: "Blocked — Wrong currency",
      explanation: `This pass only authorizes ${pass.payload.currency}, but ${request.merchant} requested ${request.currency}.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (!pass.payload.scopes.includes(request.scope)) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "SCOPE_DENIED",
      headline: "Blocked — Action not permitted",
      explanation: `${pass.payload.agent_name} is not allowed to ${describeScope(request.scope)} under this pass.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (pass.payload.allowed_stores.length > 0) {
    const reqDomain = request.merchant_domain.trim().toLowerCase();
    const reqName = request.merchant.trim().toLowerCase();
    const matched = pass.payload.allowed_stores.some((store) => {
      const s = store.trim().toLowerCase();
      return s === reqDomain || reqDomain.endsWith(`.${s}`) || reqName.includes(s) || s.includes(reqName);
    });
    if (!matched) {
      return {
        allowed: false,
        requiresStepUp: false,
        reasonCode: "STORE_NOT_ALLOWED",
        headline: "Blocked — Store not on your list",
        explanation: `${request.merchant} (${request.merchant_domain}) is not in your approved stores list (${pass.payload.allowed_stores.join(", ")}).`,
        remainingBeforeCents: remaining,
        remainingAfterCents: remaining,
      };
    }
  }

  if (request.amount_cents > remaining) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "BUDGET_EXCEEDED",
      headline: "Blocked — Over your spending limit",
      explanation: `${request.merchant} asked for ${formatMoneyExact(request.amount_cents, request.currency)}, which exceeds the ${formatMoneyExact(remaining, pass.payload.currency)} left on this pass.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  const threshold = pass.payload.step_up_threshold_cents ?? 0;
  const requiresStepUp = threshold > 0 && request.amount_cents > threshold;

  return {
    allowed: true,
    requiresStepUp,
    reasonCode: requiresStepUp ? "STEP_UP_REQUIRED" : "OK",
    headline: requiresStepUp ? "Extra Face ID check required" : "Within your pass rules",
    explanation: requiresStepUp
      ? `This ${formatMoneyExact(request.amount_cents, request.currency)} charge is over your ${formatMoney(threshold, pass.payload.currency)} step-up threshold. Confirm with your passkey to approve.`
      : `Matches your rules for ${pass.payload.agent_name}. ${formatMoneyExact(remaining - request.amount_cents, pass.payload.currency)} will remain.`,
    remainingBeforeCents: remaining,
    remainingAfterCents: remaining - request.amount_cents,
  };
}
