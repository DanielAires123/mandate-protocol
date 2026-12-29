import { canonicalize } from "./canonical.js";
import { signES256, signEd25519, verifyES256, verifyEd25519 } from "./crypto.js";
import { AMOUNT_DECIMAL_SCALE, formatMinorUnitsToDecimal, minorUnitsToNumber } from "./policy.js";
import type { FxPolicy, FxRateTable, FxRateTablePayload, MandateErrorCode } from "./types.js";

const POSITIVE_DECIMAL_PATTERN = /^(\d+)(?:\.(\d+))?$/;

interface ExactFraction {
  num: bigint;
  den: bigint;
}

function parseExactNonNegativeDecimal(value: string | number, label: string): ExactFraction {
  let str: string;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) {
      throw new Error(`Invalid ${label}: ${String(value)}`);
    }
    str = value.toString();
    if (/[eE]/.test(str)) {
      str = value.toFixed(12).replace(/\.?0+$/, "") || "0";
    }
  } else if (typeof value === "string") {
    str = value.trim();
  } else {
    throw new Error(`${label} must be a decimal string or non-negative number`);
  }

  const match = POSITIVE_DECIMAL_PATTERN.exec(str);
  if (!match) {
    throw new Error(`Malformed ${label}: "${str}"`);
  }
  const intPart = match[1] ?? "0";
  const fracPart = match[2] ?? "";
  const den = 10n ** BigInt(fracPart.length);
  const num = BigInt(intPart) * den + (fracPart.length > 0 ? BigInt(fracPart) : 0n);
  return { num, den };
}

function normalizeCurrency(code: string, label: string): string {
  if (typeof code !== "string" || code.trim().length === 0) {
    throw new Error(`${label} must be a non-empty currency code`);
  }
  return code.trim().toUpperCase();
}

function buildCanonicalFxPayload(payload: FxRateTablePayload): FxRateTablePayload {
  const base = normalizeCurrency(payload.base, "FX base currency");
  if (!payload.rates || typeof payload.rates !== "object" || Array.isArray(payload.rates)) {
    throw new Error("FX rate table rates must be a non-empty object");
  }
  const normalizedRates: Record<string, string> = {};
  const entries = Object.entries(payload.rates);
  if (entries.length === 0) {
    throw new Error("FX rate table must contain at least one rate");
  }
  for (const [ccy, rawRate] of entries) {
    const normCcy = normalizeCurrency(ccy, "FX rate currency");
    const frac = parseExactNonNegativeDecimal(rawRate, `FX rate for ${normCcy}`);
    if (frac.num <= 0n) {
      throw new Error(`FX rate for ${normCcy} must be strictly positive`);
    }
    normalizedRates[normCcy] = rawRate.trim();
  }
  if (typeof payload.issuedAt !== "number" || !Number.isFinite(payload.issuedAt)) {
    throw new Error("FX rate table issuedAt must be a finite Unix timestamp");
  }
  if (typeof payload.expiresAt !== "number" || !Number.isFinite(payload.expiresAt)) {
    throw new Error("FX rate table expiresAt must be a finite Unix timestamp");
  }
  if (payload.expiresAt <= payload.issuedAt) {
    throw new Error("FX rate table expiresAt must be greater than issuedAt");
  }
  if (typeof payload.issuer !== "string" || payload.issuer.trim().length === 0) {
    throw new Error("FX rate table issuer must be a non-empty string");
  }
  if (typeof payload.kid !== "string" || payload.kid.trim().length === 0) {
    throw new Error("FX rate table kid must be a non-empty string");
  }

  return {
    base,
    rates: normalizedRates,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
    issuer: payload.issuer,
    kid: payload.kid,
  };
}

/**
 * Signs an FX rate table with either Ed25519 ("EdDSA", default) or P-256 ("ES256").
 * Rates follow the standard convention: 1 `base` unit = `rates[CCY]` units of `CCY`.
 */
export async function signFxRateTable(
  payload: FxRateTablePayload,
  privateKey: CryptoKey | string,
  alg: "ES256" | "EdDSA" = "EdDSA",
): Promise<FxRateTable> {
  const canonicalPayload = buildCanonicalFxPayload(payload);
  const canonical = canonicalize(canonicalPayload);
  const signature =
    alg === "ES256"
      ? await signES256(canonical, privateKey)
      : await signEd25519(canonical, privateKey);

  return {
    ...canonicalPayload,
    alg,
    signature,
  };
}

export interface VerifyFxRateTableOptions {
  /**
   * Trusted FX issuers: maps `issuer` -> public key (base64url SPKI or PEM),
   * OR `issuer` -> `{ [kid]: publicKey }` for key rotation.
   */
  trustedFxIssuers: Record<string, string | Record<string, string>>;
  /** Override current Unix time in seconds (defaults to now) */
  now?: number;
  /** Optional maximum age in seconds since `issuedAt` */
  maxRateAgeSeconds?: number;
}

export type VerifyFxRateTableResult =
  | { valid: true; issuer: string; kid: string }
  | { valid: false; reason: string };

/**
 * Verifies a signed FX rate table against configured trusted issuer keys,
 * expiry (`expiresAt`), and optional maximum age (`maxRateAgeSeconds`).
 */
export async function verifyFxRateTable(
  table: FxRateTable | null | undefined,
  options: VerifyFxRateTableOptions,
): Promise<VerifyFxRateTableResult> {
  if (!table || typeof table !== "object") {
    return { valid: false, reason: "FX rate table is missing or malformed" };
  }
  if (typeof table.signature !== "string" || table.signature.length === 0) {
    return { valid: false, reason: "FX rate table signature is missing" };
  }

  let canonicalPayload: FxRateTablePayload;
  try {
    canonicalPayload = buildCanonicalFxPayload({
      base: table.base,
      rates: table.rates,
      issuedAt: table.issuedAt,
      expiresAt: table.expiresAt,
      issuer: table.issuer,
      kid: table.kid,
    });
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "FX rate table payload is malformed",
    };
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (now > canonicalPayload.expiresAt) {
    return {
      valid: false,
      reason: `FX rate table expired at ${canonicalPayload.expiresAt} (now: ${now})`,
    };
  }
  if (canonicalPayload.issuedAt > now + 60) {
    return {
      valid: false,
      reason: `FX rate table issuedAt (${canonicalPayload.issuedAt}) is in the future`,
    };
  }
  if (options.maxRateAgeSeconds !== undefined) {
    if (
      typeof options.maxRateAgeSeconds !== "number" ||
      !Number.isFinite(options.maxRateAgeSeconds) ||
      options.maxRateAgeSeconds < 0
    ) {
      return { valid: false, reason: "Invalid maxRateAgeSeconds policy" };
    }
    if (now - canonicalPayload.issuedAt > options.maxRateAgeSeconds) {
      return {
        valid: false,
        reason: `FX rate table age (${now - canonicalPayload.issuedAt}s) exceeds maxRateAgeSeconds (${options.maxRateAgeSeconds}s)`,
      };
    }
  }

  const issuerEntry = options.trustedFxIssuers?.[canonicalPayload.issuer];
  if (!issuerEntry) {
    return {
      valid: false,
      reason: `FX issuer "${canonicalPayload.issuer}" is not in trustedFxIssuers`,
    };
  }
  const publicKey =
    typeof issuerEntry === "string"
      ? issuerEntry
      : issuerEntry[canonicalPayload.kid];
  if (!publicKey || typeof publicKey !== "string") {
    return {
      valid: false,
      reason: `FX issuer "${canonicalPayload.issuer}" has no trusted key for kid "${canonicalPayload.kid}"`,
    };
  }

  const alg = table.alg ?? "EdDSA";
  const canonical = canonicalize(canonicalPayload);
  const sigOk =
    alg === "ES256"
      ? await verifyES256(canonical, table.signature, publicKey)
      : await verifyEd25519(canonical, table.signature, publicKey);

  if (!sigOk) {
    return { valid: false, reason: "FX rate table signature verification failed" };
  }

  return { valid: true, issuer: canonicalPayload.issuer, kid: canonicalPayload.kid };
}

export interface ConvertAmountOptions {
  /** Decimal scale for the returned minor units (default: AMOUNT_DECIMAL_SCALE = 6) */
  scale?: number;
}

export interface ConvertAmountResult {
  /** Canonical decimal string in `toCurrency`, rounded UP (ceiling) to protect the human */
  amount: string;
  /** Exact integer minor units at `scale` (default 6) */
  minorUnits: bigint;
  /** Numeric representation rounded to `scale` decimals */
  numeric: number;
  fromCurrency: string;
  toCurrency: string;
}

/**
 * Converts a non-negative monetary amount from `fromCurrency` to `toCurrency` using exact
 * `bigint` rational arithmetic (zero floating-point drift).
 *
 * Always rounds UP (ceiling) at `scale` decimal places so currency conversion never
 * under-counts spend against a human's mandate budget.
 */
export function convertAmount(
  amount: string | number,
  fromCurrency: string,
  toCurrency: string,
  table: FxRateTable,
  options?: ConvertAmountOptions,
): ConvertAmountResult {
  const scale = options?.scale ?? AMOUNT_DECIMAL_SCALE;
  if (!Number.isInteger(scale) || scale < 0 || scale > 18) {
    throw new Error(`Invalid conversion scale: ${String(scale)}`);
  }
  const from = normalizeCurrency(fromCurrency, "fromCurrency");
  const to = normalizeCurrency(toCurrency, "toCurrency");
  const amtFrac = parseExactNonNegativeDecimal(amount, "amount");
  const scaleFactor = 10n ** BigInt(scale);

  if (from === to) {
    const scaledNum = amtFrac.num * scaleFactor;
    const minorUnits = scaledNum === 0n ? 0n : (scaledNum + amtFrac.den - 1n) / amtFrac.den;
    return {
      amount: formatMinorUnitsToDecimal(minorUnits, scale),
      minorUnits,
      numeric: scale === AMOUNT_DECIMAL_SCALE ? minorUnitsToNumber(minorUnits) : Number(minorUnits) / Number(scaleFactor),
      fromCurrency: from,
      toCurrency: to,
    };
  }

  if (!table || typeof table !== "object" || !table.rates || typeof table.rates !== "object") {
    throw new Error("FX rate table is missing or malformed");
  }

  const base = normalizeCurrency(table.base, "FX base currency");
  const lookupRate = (ccy: string): ExactFraction => {
    if (ccy === base) {
      const explicit = table.rates[ccy] ?? table.rates[ccy.toLowerCase()];
      if (explicit !== undefined) {
        const parsed = parseExactNonNegativeDecimal(explicit, `FX rate for ${ccy}`);
        if (parsed.num <= 0n) throw new Error(`FX rate for ${ccy} must be positive`);
        return parsed;
      }
      return { num: 1n, den: 1n };
    }
    const raw =
      table.rates[ccy] ??
      Object.entries(table.rates).find(([k]) => k.trim().toUpperCase() === ccy)?.[1];
    if (raw === undefined) {
      throw new Error(`FX rate unavailable for currency "${ccy}"`);
    }
    const parsed = parseExactNonNegativeDecimal(raw, `FX rate for ${ccy}`);
    if (parsed.num <= 0n) {
      throw new Error(`FX rate for ${ccy} must be positive`);
    }
    return parsed;
  };

  const rateFrom = lookupRate(from);
  const rateTo = lookupRate(to);

  // 1 base = rateFrom * from = rateTo * to  =>  amount_in_to = amount * (rateTo / rateFrom)
  const numerator = amtFrac.num * rateTo.num * rateFrom.den * scaleFactor;
  const denominator = amtFrac.den * rateFrom.num * rateTo.den;

  // Ceiling division for non-negative rationals: protects the human from under-counting spend
  const minorUnits = numerator === 0n ? 0n : (numerator + denominator - 1n) / denominator;

  return {
    amount: formatMinorUnitsToDecimal(minorUnits, scale),
    minorUnits,
    numeric: scale === AMOUNT_DECIMAL_SCALE ? minorUnitsToNumber(minorUnits) : Number(minorUnits) / Number(scaleFactor),
    fromCurrency: from,
    toCurrency: to,
  };
}

export interface ResolveCurrencyAmountInput {
  reqAmtMinorUnits: bigint;
  reqCurrency?: string;
  targetCurrency?: string;
  fxPolicy?: FxPolicy;
  fxRateTable?: FxRateTable;
  trustedFxIssuers?: Record<string, string | Record<string, string>>;
  now: number;
}

export type ResolveCurrencyAmountResult =
  | { ok: true; minorUnits: bigint; numeric: number; converted: boolean }
  | { ok: false; errorCode: MandateErrorCode; reason: string };

/**
 * Resolves a request amount into the mandate's (or recurring budget's) target currency.
 * - Same currency: exact pass-through.
 * - Cross-currency without FX policy or FX verifier config: backward-compatible CURRENCY_MISMATCH.
 * - Cross-currency with FX enabled: validates allowedCurrencies, verifies signed FX table,
 *   and converts with ceiling rounding; returns FX_RATE_UNAVAILABLE if missing/expired/untrusted.
 */
export async function resolveAmountInTargetCurrency(
  input: ResolveCurrencyAmountInput,
): Promise<ResolveCurrencyAmountResult> {
  const { reqAmtMinorUnits, reqCurrency, targetCurrency, fxPolicy, fxRateTable, trustedFxIssuers, now } = input;

  if (!targetCurrency) {
    return {
      ok: true,
      minorUnits: reqAmtMinorUnits,
      numeric: minorUnitsToNumber(reqAmtMinorUnits),
      converted: false,
    };
  }

  const normTarget = targetCurrency.trim().toUpperCase();
  const normReq = reqCurrency?.trim().toUpperCase();

  if (reqAmtMinorUnits > 0n && !normReq) {
    return {
      ok: false,
      errorCode: "CURRENCY_MISMATCH",
      reason: `Request must specify currency "${normTarget}" for monetary actions`,
    };
  }

  if (!normReq || normReq === normTarget) {
    return {
      ok: true,
      minorUnits: reqAmtMinorUnits,
      numeric: minorUnitsToNumber(reqAmtMinorUnits),
      converted: false,
    };
  }

  // Cross-currency request:
  // Preserve 100% backward compatibility when neither policy.fx nor verifier FX options are configured.
  const fxEnabled = fxPolicy !== undefined || fxRateTable !== undefined || trustedFxIssuers !== undefined;
  if (!fxEnabled) {
    return {
      ok: false,
      errorCode: "CURRENCY_MISMATCH",
      reason: `Request currency "${reqCurrency}" does not match mandate currency "${targetCurrency}"`,
    };
  }

  // Check policy.fx.allowedCurrencies if specified
  if (fxPolicy?.allowedCurrencies !== undefined) {
    if (!Array.isArray(fxPolicy.allowedCurrencies) || fxPolicy.allowedCurrencies.length === 0) {
      return {
        ok: false,
        errorCode: "INVALID_MANDATE",
        reason: "Mandate policy.fx.allowedCurrencies must be a non-empty array of currency codes",
      };
    }
    const allowed = new Set(fxPolicy.allowedCurrencies.map((c) => c.trim().toUpperCase()));
    if (!allowed.has(normReq)) {
      return {
        ok: false,
        errorCode: "CURRENCY_MISMATCH",
        reason: `Request currency "${normReq}" is not permitted by policy.fx.allowedCurrencies [${[...allowed].join(", ")}]`,
      };
    }
  }

  if (!fxRateTable || !trustedFxIssuers) {
    return {
      ok: false,
      errorCode: "FX_RATE_UNAVAILABLE",
      reason: `Cross-currency request ("${normReq}" -> "${normTarget}") requires a signed FX rate table and trusted FX issuer keys`,
    };
  }

  const verified = await verifyFxRateTable(fxRateTable, {
    trustedFxIssuers,
    now,
    ...(fxPolicy?.maxRateAgeSeconds !== undefined ? { maxRateAgeSeconds: fxPolicy.maxRateAgeSeconds } : {}),
  });
  if (!verified.valid) {
    return {
      ok: false,
      errorCode: "FX_RATE_UNAVAILABLE",
      reason: verified.reason,
    };
  }

  try {
    const converted = convertAmount(
      formatMinorUnitsToDecimal(reqAmtMinorUnits),
      normReq,
      normTarget,
      fxRateTable,
    );
    return {
      ok: true,
      minorUnits: converted.minorUnits,
      numeric: converted.numeric,
      converted: true,
    };
  } catch (err) {
    return {
      ok: false,
      errorCode: "FX_RATE_UNAVAILABLE",
      reason: err instanceof Error ? err.message : `FX rate unavailable for "${normReq}" -> "${normTarget}"`,
    };
  }
}
