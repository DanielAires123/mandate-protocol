import type { CurrencyCode, RecurringBudgetConfig, RecurringPeriod } from "../types/mandate";

/**
 * Clearly-labelled static Demo FX table (rates to 1 EUR).
 * Used for in-browser multi-currency budget enforcement.
 * All conversions round UP (Math.ceil) in the human's favour so an agent
 * can never exceed a cap via fractional rounding.
 */
export const DEMO_FX_RATES_TO_EUR: Record<CurrencyCode, number> = {
  EUR: 1.0,
  USD: 0.9249,
  GBP: 1.168,
  CHF: 1.052,
  JPY: 0.00615,
};

export const DEMO_FX_TABLE_UPDATED = "Demo FX table (static illustrative rates)";

export const CURRENCY_SYMBOLS: Record<CurrencyCode, string> = {
  EUR: "€",
  USD: "$",
  GBP: "£",
  CHF: "CHF ",
  JPY: "¥",
};

export function formatMoney(cents: number, currency: CurrencyCode = "EUR"): string {
  const sym = CURRENCY_SYMBOLS[currency] ?? "€";
  if (currency === "JPY") {
    return `${sym}${Math.round(cents / 100).toLocaleString("en-US")}`;
  }
  return `${sym}${(cents / 100).toFixed(2)}`;
}

export interface FxConversionResult {
  originalCents: number;
  originalCurrency: CurrencyCode;
  convertedCents: number;
  targetCurrency: CurrencyCode;
  /** Exchange rate: 1 originalCurrency = rate targetCurrency */
  rate: number;
  isCrossCurrency: boolean;
  formattedOriginal: string;
  formattedConverted: string;
  summaryText: string;
}

/**
 * Converts an amount from `fromCurrency` into `toCurrency` using the demo FX table,
 * always rounding UP (Math.ceil) in the human's favour.
 */
export function convertCurrencyConservative(
  amountCents: number,
  fromCurrency: CurrencyCode,
  toCurrency: CurrencyCode = "EUR"
): FxConversionResult {
  if (fromCurrency === toCurrency) {
    const formatted = formatMoney(amountCents, toCurrency);
    return {
      originalCents: amountCents,
      originalCurrency: fromCurrency,
      convertedCents: amountCents,
      targetCurrency: toCurrency,
      rate: 1,
      isCrossCurrency: false,
      formattedOriginal: formatted,
      formattedConverted: formatted,
      summaryText: formatted,
    };
  }

  const fromToEur = DEMO_FX_RATES_TO_EUR[fromCurrency] ?? 1;
  const toToEur = DEMO_FX_RATES_TO_EUR[toCurrency] ?? 1;
  const rate = fromToEur / toToEur;
  // Round UP in the human's favour (conservative spend accounting)
  const convertedCents = Math.ceil(amountCents * rate);
  const formattedOriginal = formatMoney(amountCents, fromCurrency);
  const formattedConverted = formatMoney(convertedCents, toCurrency);
  const targetSym = CURRENCY_SYMBOLS[toCurrency] ?? toCurrency;

  return {
    originalCents: amountCents,
    originalCurrency: fromCurrency,
    convertedCents,
    targetCurrency: toCurrency,
    rate,
    isCrossCurrency: true,
    formattedOriginal,
    formattedConverted,
    summaryText: `${formattedOriginal} ≈ ${formattedConverted} at demo rate (1 ${fromCurrency} = ${targetSym}${rate.toFixed(4)}, rounded up in your favour)`,
  };
}

export function buildRecurringBudget(
  period: RecurringPeriod,
  now: Date = new Date()
): RecurringBudgetConfig {
  const periodStartAt = now.toISOString();
  let nextReset: Date;
  let resetLabel: string;

  if (period === "daily") {
    nextReset = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0)
    );
    resetLabel = "per day · resets at 00:00 UTC";
  } else if (period === "weekly") {
    // Next Monday 00:00 UTC
    const dayOfWeek = now.getUTCDay(); // 0 = Sun, 1 = Mon
    const daysUntilMonday = dayOfWeek === 0 ? 1 : 8 - dayOfWeek;
    nextReset = new Date(
      Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth(),
        now.getUTCDate() + daysUntilMonday,
        0,
        0,
        0
      )
    );
    resetLabel = "per week · resets Mondays";
  } else {
    // Monthly: 1st of next month 00:00 UTC
    nextReset = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1, 0, 0, 0)
    );
    resetLabel = "per month · resets on the 1st";
  }

  return {
    period,
    reset_label: resetLabel,
    period_start_at: periodStartAt,
    next_reset_at: nextReset.toISOString(),
  };
}

export function formatRecurringResetCountdown(
  nextResetAtIso: string,
  nowMs: number
): string {
  const diffSec = Math.floor((Date.parse(nextResetAtIso) - nowMs) / 1000);
  if (diffSec <= 0) return "Resetting now";
  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  if (days > 0) return `Resets in ${days}d ${hours}h`;
  if (hours > 0) return `Resets in ${hours}h ${mins}m`;
  return `Resets in ${mins}m`;
}
