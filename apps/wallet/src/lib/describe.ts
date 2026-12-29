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

const KNOWN_STORE_NAMES: Record<string, string> = {
  "skyline-air.example": "Skyline Air",
  "eurostays.example": "EuroStays",
  "freshmarket.example": "FreshMarket",
  "nordicgear.example": "NordicGear",
  "offshore-wire.example": "Offshore Wire Express",
};

export function formatStoreName(store: string): string {
  const key = store.trim().toLowerCase();
  if (KNOWN_STORE_NAMES[key]) return KNOWN_STORE_NAMES[key];
  // Turn clean domain names like "iberia.com" into "Iberia"
  const stripped = store.trim().replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  if (/^[a-z0-9-]+\.(example|com|eu|org|net|co\.uk|pt)$/i.test(stripped)) {
    const base = stripped.split(".")[0];
    return base
      .split("-")
      .map((part) => (part ? part[0].toUpperCase() + part.slice(1) : ""))
      .join(" ");
  }
  return store.trim();
}

export function formatStoreList(stores: string[]): string {
  if (stores.length === 0) return "any store";
  const friendly = stores.map(formatStoreName);
  if (friendly.length === 1) return friendly[0];
  if (friendly.length === 2) return `${friendly[0]} or ${friendly[1]}`;
  return `${friendly.slice(0, -1).join(", ")}, or ${friendly[friendly.length - 1]}`;
}

export function formatMoney(cents: number, currency: Currency = "EUR"): string {
  const sym = CURRENCY_SYMBOL[currency] ?? "€";
  const amount = Math.max(0, cents) / 100;
  const isWhole = amount % 1 === 0;
  const formatted = new Intl.NumberFormat("en-US", {
    minimumFractionDigits: isWhole ? 0 : 2,
    maximumFractionDigits: 2,
  }).format(amount);
  return `${sym}${formatted}`;
}

export function formatMoneyExact(cents: number, currency: Currency = "EUR"): string {
  const sym = CURRENCY_SYMBOL[currency] ?? "€";
  const amount = Math.max(0, cents) / 100;
  const formatted = new Intl.NumberFormat("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(amount);
  return `${sym}${formatted}`;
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

export function formatDurationWords(minutes: number): string {
  if (minutes < 60) return `${minutes} minutes`;
  if (minutes === 60) return "1 hour";
  if (minutes < 60 * 24) return `${Math.round(minutes / 60)} hours`;
  if (minutes === 60 * 24) return "24 hours";
  const days = Math.round(minutes / (60 * 24));
  return days === 1 ? "1 day" : `${days} days`;
}

export function getCurrentBudgetPeriodKey(schedule: BudgetSchedule, now = new Date()): string {
  if (schedule.kind === "one_time") return "one_time";
  const year = now.getFullYear();
  const month = now.getMonth();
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
      return "buy items";
    case "travel:book_flight":
      return "book flights & hotels";
    case "payments:create":
      return "send money";
    case "email:draft":
      return "draft emails";
    case "crm:read":
      return "read contacts";
    case "infra:read_logs":
      return "view activity logs";
  }
}

export function describeScopeShort(scope: PassScope): string {
  switch (scope) {
    case "purchase":
      return "Buy items";
    case "travel:book_flight":
      return "Flights & hotels";
    case "payments:create":
      return "Send money";
    case "email:draft":
      return "Draft emails";
    case "crm:read":
      return "Read contacts";
    case "infra:read_logs":
      return "View activity logs";
  }
}

export function describeScopeHint(scope: PassScope): string {
  switch (scope) {
    case "travel:book_flight":
      return "Book airline tickets and hotel rooms within your limit";
    case "purchase":
      return "Buy everyday items or groceries from approved shops";
    case "payments:create":
      return "Transfer money or pay invoices directly";
    case "email:draft":
      return "Write email drafts for you to review (cannot spend money)";
    case "crm:read":
      return "Look up names and emails in your contacts (read-only)";
    case "infra:read_logs":
      return "Read status and activity notes (read-only)";
  }
}

export function describeBudgetSchedule(
  maxSpendCents: number,
  currency: Currency,
  schedule: BudgetSchedule
): string {
  if (maxSpendCents <= 0) return "Read-only (no spending)";
  const amt = formatMoney(maxSpendCents, currency);
  if (schedule.kind === "recurring_monthly") {
    return `${amt}/month · resets on the ${formatOrdinal(schedule.reset_day)}`;
  }
  return `up to ${amt}`;
}

export function describePassRule(payload: MandatePayload, durationWords?: string): string {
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
        ? `spending up to ${formatMoney(payload.max_spend_cents, payload.currency)} a month (resets on the ${formatOrdinal(payload.budget_schedule.reset_day)})`
        : `spending up to ${formatMoney(payload.max_spend_cents, payload.currency)}`;

  const storePart =
    payload.allowed_stores.length > 0
      ? ` at ${formatStoreList(payload.allowed_stores)}`
      : "";

  const timePart = durationWords ? ` for the next ${durationWords}` : "";

  const stepUpPart =
    payload.step_up_threshold_cents && payload.step_up_threshold_cents > 0
      ? ` Extra Face ID check above ${formatMoney(payload.step_up_threshold_cents, payload.currency)}.`
      : "";

  return `${payload.agent_name} can ${actionStr}, ${spendPart}${storePart}${timePart}.${stepUpPart}`;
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
  nextStep: string;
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
      headline: "Blocked — assistant is stopped",
      explanation: `You stopped ${pass.payload.agent_name}, so this request was blocked automatically.`,
      nextStep: "No money was spent. Turn this pass back on from the Passes tab if you want to allow it.",
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (Date.parse(pass.payload.expires_at) <= now.getTime()) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "PASS_EXPIRED",
      headline: "Blocked — pass has expired",
      explanation: `This pass ran out of time and can no longer approve spending.`,
      nextStep: `No money was spent. Give ${pass.payload.agent_name} a new pass if you still need it.`,
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (request.currency !== pass.payload.currency) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "CURRENCY_MISMATCH",
      headline: "Blocked — different currency",
      explanation: `This pass only allows ${pass.payload.currency}, but ${request.merchant} asked for ${request.currency}.`,
      nextStep: "No money was spent. Dismiss this request or create a pass in that currency.",
      remainingBeforeCents: remaining,
      remainingAfterCents: remaining,
    };
  }

  if (!pass.payload.scopes.includes(request.scope)) {
    return {
      allowed: false,
      requiresStepUp: false,
      reasonCode: "SCOPE_DENIED",
      headline: "Blocked — action not allowed",
      explanation: `${pass.payload.agent_name} is not allowed to ${describeScope(request.scope)} on this pass.`,
      nextStep: "No money was spent. Save this block to your history, or stop this assistant if this looks suspicious.",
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
        headline: "Blocked — store not on your list",
        explanation: `${request.merchant} is not on your approved list (${formatStoreList(pass.payload.allowed_stores)}).`,
        nextStep: "No money was spent. Save this block to your history, or stop this assistant if you didn’t expect it.",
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
      headline: "Blocked — over your spending limit",
      explanation: `${request.merchant} asked for ${formatMoneyExact(request.amount_cents, request.currency)}, which is more than the ${formatMoneyExact(remaining, pass.payload.currency)} left on this pass.`,
      nextStep: "No money was spent. Save this block to your history, or create a new pass with a higher limit.",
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
    headline: requiresStepUp ? "Needs your extra Face ID check" : "Allowed by your pass rules",
    explanation: requiresStepUp
      ? `${formatMoneyExact(request.amount_cents, request.currency)} is above your ${formatMoney(threshold, pass.payload.currency)} quick-approval limit. Confirm with Face ID to let it go through.`
      : `Everything matches your rules for ${pass.payload.agent_name}. You’ll have ${formatMoneyExact(remaining - request.amount_cents, pass.payload.currency)} left.`,
    nextStep: requiresStepUp
      ? "Approve with Face ID if you recognize this booking, or decline to stop it."
      : "Tap Approve to let it through, or Decline to cancel.",
    remainingBeforeCents: remaining,
    remainingAfterCents: remaining - request.amount_cents,
  };
}
