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
