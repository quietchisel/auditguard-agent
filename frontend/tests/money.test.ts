import { describe, expect, it } from "vitest";
import { formatCurrency } from "../src/lib/money.ts";

describe("formatCurrency (pure fixed-point string formatter)", () => {
  it("formats regular 2-decimal strings with thousand separators", () => {
    expect(formatCurrency("1560.00")).toBe("¥1,560.00");
    expect(formatCurrency("0.00")).toBe("¥0.00");
    expect(formatCurrency("1234567.89")).toBe("¥1,234,567.89");
  });

  it("pads integers and 1-decimal values to 2 decimal places", () => {
    expect(formatCurrency("100")).toBe("¥100.00");
    expect(formatCurrency("100.5")).toBe("¥100.50");
    expect(formatCurrency("0")).toBe("¥0.00");
    expect(formatCurrency(".5")).toBe("¥0.50");
    expect(formatCurrency("100.")).toBe("¥100.00");
    expect(formatCurrency("+2500.5")).toBe("¥2,500.50");
    expect(formatCurrency("00100.5")).toBe("¥100.50");
  });

  it("preserves >2 decimal places verbatim without rounding", () => {
    expect(formatCurrency("12.345")).toBe("¥12.345");
    expect(formatCurrency("0.001385")).toBe("¥0.001385");
    expect(formatCurrency("9.9999")).toBe("¥9.9999");
    expect(formatCurrency("1000.005")).toBe("¥1,000.005");
  });

  it("formats negative amounts with leading minus before currency symbol and normalizes negative zero", () => {
    expect(formatCurrency("-450.00")).toBe("-¥450.00");
    expect(formatCurrency("-12.345")).toBe("-¥12.345");
    expect(formatCurrency("-0.005")).toBe("-¥0.005");
    expect(formatCurrency("-1000")).toBe("-¥1,000.00");
    expect(formatCurrency("-0")).toBe("¥0.00");
    expect(formatCurrency("-0.00")).toBe("¥0.00");
    expect(formatCurrency("-0.000")).toBe("¥0.000");
    expect(formatCurrency("  100.5  ")).toBe("¥100.50");
  });

  it("handles executive large amounts and >2^53 integers without precision loss", () => {
    expect(formatCurrency("99990000.00")).toBe("¥99,990,000.00");
    expect(formatCurrency("100000000.00")).toBe("¥100,000,000.00");
    expect(formatCurrency("9999999999999999.999")).toBe(
      "¥9,999,999,999,999,999.999",
    );
    expect(formatCurrency("10000000000000001.25")).toBe(
      "¥10,000,000,000,000,001.25",
    );
  });

  it("supports custom currency symbols", () => {
    expect(formatCurrency("1200", "$")).toBe("$1,200.00");
    expect(formatCurrency("-88.5", "$")).toBe("-$88.50");
  });

  it("falls back safely to plain text on malformed strings or empty/null values", () => {
    expect(formatCurrency(null)).toBe("—");
    expect(formatCurrency(undefined)).toBe("—");
    expect(formatCurrency("")).toBe("—");
    expect(formatCurrency("   ")).toBe("—");

    const dirtyInputs = [
      "NaN",
      "Infinity",
      "1e5",
      "abc",
      "12.34.56",
      "¥1,440.00元",
    ];
    for (const dirty of dirtyInputs) {
      const result = formatCurrency(dirty);
      expect(result).toBe(dirty);
      expect(result).not.toContain("¥NaN");
    }

    const bidiDirty = formatCurrency("\u202E100元");
    expect(bidiDirty).toBe("‹U+202E›100元");
    expect(bidiDirty).not.toContain("\u202E");
  });
});
