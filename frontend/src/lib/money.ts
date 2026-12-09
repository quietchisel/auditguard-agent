import { sanitizeDisplay } from "./sanitizeDisplay.ts";

/**
 * Fixed-point decimal money string contract from backend OpenAPI responses.
 * Always handled via pure string manipulation without floating-point coercion.
 */
export type DecimalMoneyString = string;

const DECIMAL_PATTERN = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/;

/**
 * Formats a fixed-point decimal money string with currency symbol and thousand separators.
 *
 * Rules:
 * - Pure string arithmetic only (no floating-point conversion).
 * - Pads fractional digits to at least 2 decimal places ("100" -> "¥100.00", "100.5" -> "¥100.50").
 * - Preserves >2 decimal places verbatim without rounding ("12.345" -> "¥12.345").
 * - Formats negative values as "-¥450.00".
 * - Falls back safely to plain text on malformed strings, or "—" on null/undefined/blank.
 */
export function formatCurrency(
  raw: DecimalMoneyString | null | undefined,
  symbol = "¥",
): string {
  if (raw === null || raw === undefined) {
    return "—";
  }

  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return "—";
  }

  if (!DECIMAL_PATTERN.test(trimmed)) {
    return sanitizeDisplay(trimmed);
  }

  let isNegative = false;
  let unsigned = trimmed;
  if (unsigned.startsWith("-")) {
    isNegative = true;
    unsigned = unsigned.slice(1);
  } else if (unsigned.startsWith("+")) {
    unsigned = unsigned.slice(1);
  }

  const dotIndex = unsigned.indexOf(".");
  const rawIntPart = dotIndex === -1 ? unsigned : unsigned.slice(0, dotIndex);
  const rawFracPart = dotIndex === -1 ? "" : unsigned.slice(dotIndex + 1);

  const normalizedInt = rawIntPart.replace(/^0+(?=\d)/, "") || "0";
  const groupedInt = normalizedInt.replace(/\B(?=(\d{3})+(?!\d))/g, ",");

  let formattedFrac: string;
  if (rawFracPart.length === 0) {
    formattedFrac = "00";
  } else if (rawFracPart.length === 1) {
    formattedFrac = `${rawFracPart}0`;
  } else {
    formattedFrac = rawFracPart;
  }

  const isZero = normalizedInt === "0" && /^0*$/.test(rawFracPart);
  const signPrefix = isNegative && !isZero ? "-" : "";
  return `${signPrefix}${symbol}${groupedInt}.${formattedFrac}`;
}

interface ParsedFixedDecimal {
  negative: boolean;
  intDigits: string;
  fracDigits: string;
}

function parseFixedDecimal(raw: string): ParsedFixedDecimal | null {
  const trimmed = raw.trim();
  if (!DECIMAL_PATTERN.test(trimmed)) {
    return null;
  }

  let negative = false;
  let unsigned = trimmed;
  if (unsigned.startsWith("-")) {
    negative = true;
    unsigned = unsigned.slice(1);
  } else if (unsigned.startsWith("+")) {
    unsigned = unsigned.slice(1);
  }

  const dotIndex = unsigned.indexOf(".");
  const rawInt = dotIndex === -1 ? unsigned : unsigned.slice(0, dotIndex);
  const rawFrac = dotIndex === -1 ? "" : unsigned.slice(dotIndex + 1);
  const intDigits = rawInt.replace(/^0+(?=\d)/, "") || "0";
  const fracDigits = rawFrac;
  const isZero = intDigits === "0" && /^0*$/.test(fracDigits);

  return {
    negative: negative && !isZero,
    intDigits,
    fracDigits,
  };
}

function toScaledBigInt(parsed: ParsedFixedDecimal, scale: number): bigint {
  const paddedFrac = parsed.fracDigits.padEnd(scale, "0").slice(0, scale);
  const combined = `${parsed.intDigits}${paddedFrac}`;
  const value = BigInt(combined);
  return parsed.negative ? -value : value;
}

function scaledBigIntToDecimalString(value: bigint, scale: number): string {
  const isNegative = value < 0n;
  const absStr = (isNegative ? -value : value).toString();

  if (scale <= 0) {
    return `${isNegative ? "-" : ""}${absStr}`;
  }

  const padded = absStr.padStart(scale + 1, "0");
  const intPart = padded.slice(0, padded.length - scale);
  const fracPart = padded.slice(padded.length - scale);
  return `${isNegative ? "-" : ""}${intPart}.${fracPart}`;
}

/**
 * Sums an array of fixed-point decimal money strings using exact BigInt arithmetic.
 * Preserves at least 2 decimal places and never loses precision on large amounts.
 */
export function sumDecimalMoneyStrings(
  values: readonly (DecimalMoneyString | null | undefined)[],
): DecimalMoneyString {
  const parsedItems: ParsedFixedDecimal[] = [];
  let maxScale = 2;

  for (const raw of values) {
    if (raw === null || raw === undefined) {
      continue;
    }
    const parsed = parseFixedDecimal(raw);
    if (!parsed) {
      continue;
    }
    parsedItems.push(parsed);
    if (parsed.fracDigits.length > maxScale) {
      maxScale = parsed.fracDigits.length;
    }
  }

  if (parsedItems.length === 0) {
    return "0.00";
  }

  let total = 0n;
  for (const item of parsedItems) {
    total += toScaledBigInt(item, maxScale);
  }

  return scaledBigIntToDecimalString(total, maxScale);
}

/**
 * Compares two fixed-point decimal money strings using exact BigInt arithmetic.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b, or null if either is malformed.
 */
export function compareDecimalMoneyStrings(
  a: DecimalMoneyString,
  b: DecimalMoneyString,
): -1 | 0 | 1 | null {
  const parsedA = parseFixedDecimal(a);
  const parsedB = parseFixedDecimal(b);
  if (!parsedA || !parsedB) {
    return null;
  }

  const scale = Math.max(
    2,
    parsedA.fracDigits.length,
    parsedB.fracDigits.length,
  );
  const bigA = toScaledBigInt(parsedA, scale);
  const bigB = toScaledBigInt(parsedB, scale);

  if (bigA < bigB) {
    return -1;
  }
  if (bigA > bigB) {
    return 1;
  }
  return 0;
}

/**
 * Subtracts b from a (a - b) using exact BigInt fixed-point arithmetic.
 */
export function subtractDecimalMoneyStrings(
  a: DecimalMoneyString,
  b: DecimalMoneyString,
): DecimalMoneyString | null {
  const parsedA = parseFixedDecimal(a);
  const parsedB = parseFixedDecimal(b);
  if (!parsedA || !parsedB) {
    return null;
  }

  const scale = Math.max(
    2,
    parsedA.fracDigits.length,
    parsedB.fracDigits.length,
  );
  const diff = toScaledBigInt(parsedA, scale) - toScaledBigInt(parsedB, scale);
  return scaledBigIntToDecimalString(diff, scale);
}

/**
 * Computes an integer bar width percentage (0..100) for charts using exact
 * BigInt ratio arithmetic without floating-point coercion.
 */
export function computeBarWidthPercentInt(
  amount: DecimalMoneyString,
  maxAmount: DecimalMoneyString,
): number {
  const parsedAmount = parseFixedDecimal(amount);
  const parsedMax = parseFixedDecimal(maxAmount);
  if (!parsedAmount || !parsedMax) {
    return 0;
  }

  const scale = Math.max(
    2,
    parsedAmount.fracDigits.length,
    parsedMax.fracDigits.length,
  );
  const rawAmount = toScaledBigInt(parsedAmount, scale);
  const rawMax = toScaledBigInt(parsedMax, scale);
  const absAmount = rawAmount < 0n ? -rawAmount : rawAmount;
  const absMax = rawMax < 0n ? -rawMax : rawMax;

  if (absMax <= 0n || absAmount <= 0n) {
    return 0;
  }

  const pctBig = (absAmount * 100n) / absMax;
  if (pctBig >= 100n) {
    return 100;
  }
  return parseInt(pctBig.toString(), 10);
}
