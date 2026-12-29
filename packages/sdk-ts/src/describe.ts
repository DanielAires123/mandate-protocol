import { parseRecurringBudgetAnchorDay } from "./policy.js";
import type {
  MandatePayload,
  MandatePolicy,
  RecurringBudget,
  SignedMandate,
  SignedSubMandate,
  SubMandatePayload,
} from "./types.js";

function formatOrdinal(n: number): string {
  const mod100 = n % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${n}th`;
  switch (n % 10) {
    case 1:
      return `${n}st`;
    case 2:
      return `${n}nd`;
    case 3:
      return `${n}rd`;
    default:
      return `${n}th`;
  }
}

function formatHumanCurrencyAmount(amountStr: string, currency: string): string {
  const trimmed = amountStr.trim().replace(/\.0+$/, "").replace(/(\.\d*?[1-9])0+$/, "$1");
  const ccy = currency.trim().toUpperCase();
  if (ccy === "EUR") return `€${trimmed}`;
  if (ccy === "USD") return "$" + trimmed;
  if (ccy === "GBP") return `£${trimmed}`;
  return `${trimmed} ${ccy}`;
}

function describeRecurringBudget(budget: RecurringBudget): string {
  const amt = formatHumanCurrencyAmount(budget.amount, budget.currency);
  if (budget.period === "month") {
    let day = 1;
    try {
      day = parseRecurringBudgetAnchorDay(budget.anchor);
    } catch {
      day = 1;
    }
    return `up to ${amt} per month, resets on the ${formatOrdinal(day)}`;
  }
  if (budget.period === "week") {
    return `up to ${amt} per week, resets on Mondays`;
  }
  return `up to ${amt} per day, resets daily at 00:00 UTC`;
}

function formatAmount(amount: number | undefined, decimal: string | undefined, currency?: string): string | null {
  let formatted: string | null = null;
  if (decimal !== undefined) {
    const trimmed = decimal.trim();
    if (trimmed.includes(".")) {
      const [intPart, fracPart = ""] = trimmed.split(".");
      formatted = `${intPart}.${fracPart.length < 2 ? fracPart.padEnd(2, "0") : fracPart}`;
    } else {
      formatted = `${trimmed}.00`;
    }
  } else if (amount !== undefined) {
    formatted = amount.toFixed(2);
  }
  if (formatted === null) return null;
  return currency ? `${formatted} ${currency.toUpperCase()}` : formatted;
}

function formatUtcIso(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace(/\.000Z$/, "Z");
}

function formatList(items: string[]): string {
  if (items.length === 0) return "nothing";
  if (items.length === 1) return items[0]!;
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
}

function extractPayload(
  mandateOrPayload: SignedMandate | SignedSubMandate | MandatePayload | SubMandatePayload,
): MandatePayload | SubMandatePayload {
  if ("payload" in mandateOrPayload && mandateOrPayload.payload && typeof mandateOrPayload.payload === "object") {
    return mandateOrPayload.payload;
  }
  return mandateOrPayload as MandatePayload | SubMandatePayload;
}

/**
 * Translates any Mandate or Sub-Mandate (signed or unsigned payload) into a clear,
 * jargon-free plain-English sentence suitable for human consent screens, CLI output, and audit logs.
 */
export function describeMandate(
  mandateOrPayload: SignedMandate | SignedSubMandate | MandatePayload | SubMandatePayload,
): string {
  const p = extractPayload(mandateOrPayload);
  const isSub = "parentJti" in p && typeof p.parentJti === "string";

  const actor = isSub
    ? `this sub-agent (delegation depth ${(p as SubMandatePayload).depth})`
    : "this AI agent";

  const scopesText = formatList(p.scopes);
  const targetsText = formatList(p.allowedTargets);

  let sentence = `Allows ${actor} to perform ${scopesText} on ${targetsText}`;

  const budget = formatAmount(p.maxAmount, p.maxAmountDecimal, p.currency);
  if (budget !== null) {
    sentence += ` up to ${budget}`;
  }

  if (p.maxCalls !== undefined) {
    sentence += ` (max ${p.maxCalls} ${p.maxCalls === 1 ? "call" : "calls"})`;
  }

  sentence += ` until ${formatUtcIso(p.exp)}`;

  const clauses: string[] = [];
  const policy = p.policy;
  if (policy) {
    if (policy.stepUpThreshold !== undefined) {
      const thresh = formatAmount(policy.stepUpThreshold, undefined, p.currency);
      clauses.push(`requires human step-up above ${thresh}`);
    }
    if (policy.intentHash) {
      clauses.push("locked to a specific approved intent");
    }
    if (policy.allowedUtcHours) {
      const s = String(policy.allowedUtcHours.startHour).padStart(2, "0");
      const e = String(policy.allowedUtcHours.endHour).padStart(2, "0");
      clauses.push(`only during ${s}:00-${e}:00 UTC`);
    }
    if (policy.allowedCountries && policy.allowedCountries.length > 0) {
      clauses.push(`only from ${policy.allowedCountries.map((c) => c.toUpperCase()).join(", ")}`);
    }
    if (policy.velocity) {
      const vParts: string[] = [];
      if (policy.velocity.maxCallsPerWindow !== undefined) {
        vParts.push(`max ${policy.velocity.maxCallsPerWindow} calls`);
      }
      if (policy.velocity.maxAmountPerWindow !== undefined) {
        const vAmt = formatAmount(policy.velocity.maxAmountPerWindow, undefined, p.currency);
        if (vAmt) vParts.push(`max ${vAmt}`);
      }
      if (vParts.length > 0) {
        clauses.push(`velocity limit: ${vParts.join(" / ")} per ${policy.velocity.windowSeconds}s`);
      }
    }
    if (policy.recurringBudget) {
      clauses.push(describeRecurringBudget(policy.recurringBudget));
    }
    if (policy.fx?.allowedCurrencies && policy.fx.allowedCurrencies.length > 0) {
      clauses.push(`FX allowed: ${policy.fx.allowedCurrencies.map((c) => c.toUpperCase()).join(", ")}`);
    }
  }

  if (clauses.length > 0) {
    sentence += ` — ${clauses.join("; ")}`;
  }

  return `${sentence}.`;
}

export interface MandatePreset {
  scopes: string[];
  maxAmount?: number;
  currency?: string;
  maxCalls: number;
  ttlSeconds: number;
  maxDelegationDepth?: number;
  policy: MandatePolicy;
}

/**
 * Curated starter policy presets so developers can issue safe, bounded mandates in 3 lines
 * by spreading a preset directly into `createMandate({ ...MANDATE_PRESETS.shoppingAssistant, ... })`.
 */
export const MANDATE_PRESETS: Record<
  "travelConcierge" | "shoppingAssistant" | "devopsReadOnly" | "treasuryHighSecurity",
  MandatePreset
> = {
  travelConcierge: {
    scopes: ["flights:search", "flights:book", "hotels:book"],
    maxAmount: 500,
    currency: "EUR",
    maxCalls: 5,
    ttlSeconds: 3600,
    maxDelegationDepth: 2,
    policy: {
      stepUpThreshold: 200,
      allowedUtcHours: { startHour: 6, endHour: 23 },
    },
  },
  shoppingAssistant: {
    scopes: ["cart:manage", "payments:create"],
    maxAmount: 150,
    currency: "EUR",
    maxCalls: 3,
    ttlSeconds: 1800,
    maxDelegationDepth: 1,
    policy: {
      stepUpThreshold: 50,
    },
  },
  devopsReadOnly: {
    scopes: ["logs:read", "metrics:read", "deployments:list"],
    maxCalls: 50,
    ttlSeconds: 3600,
    maxDelegationDepth: 1,
    policy: {
      allowedUtcHours: { startHour: 7, endHour: 21 },
    },
  },
  treasuryHighSecurity: {
    scopes: ["treasury:transfer"],
    maxAmount: 10000,
    currency: "USD",
    maxCalls: 1,
    ttlSeconds: 300,
    maxDelegationDepth: 0,
    policy: {
      stepUpThreshold: 1000,
      allowedUtcHours: { startHour: 8, endHour: 18 },
      allowedCountries: ["US", "GB", "PT", "DE"],
    },
  },
};
