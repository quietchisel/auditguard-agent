/**
 * Formats a numeric latency in milliseconds to a fixed 2-decimal string (e.g. "2.95 ms").
 * Returns "—" when the input is null, undefined, or non-finite.
 */
export function formatLatencyMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) {
    return "—";
  }
  return `${ms.toFixed(2)} ms`;
}
