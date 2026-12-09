import { CalendarRange, Split } from "lucide-react";
import type { RelatedClaimDetail } from "../../api/client.ts";
import { cn } from "../../lib/cn.ts";
import {
  compareDecimalMoneyStrings,
  computeBarWidthPercentInt,
  formatCurrency,
  subtractDecimalMoneyStrings,
  sumDecimalMoneyStrings,
} from "../../lib/money.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";

export const SPLIT_WINDOW_THRESHOLD = "2000.00";

export interface SplitWindowChartProps {
  relatedClaims: readonly RelatedClaimDetail[];
}

function findScaleMaxAmount(
  claims: readonly RelatedClaimDetail[],
  threshold: string,
): string {
  let maxVal = threshold;
  for (const item of claims) {
    const cmp = compareDecimalMoneyStrings(item.amount, maxVal);
    if (cmp === 1) {
      maxVal = item.amount;
    }
  }
  return maxVal;
}

/**
 * Lightweight 3-day split-invoice window timeline & comparison chart.
 *
 * - Pure React + native SVG/CSS (zero charting libraries).
 * - 100% fixed-point BigInt arithmetic (zero floating-point coercion).
 * - Gracefully hides when `relatedClaims` is empty.
 */
export function SplitWindowChart({ relatedClaims }: SplitWindowChartProps) {
  if (relatedClaims.length === 0) {
    return null;
  }

  const sortedClaims = [...relatedClaims].sort((a, b) => {
    const dateCmp = a.claim_date.localeCompare(b.claim_date);
    if (dateCmp !== 0) {
      return dateCmp;
    }
    if (a.is_target !== b.is_target) {
      return a.is_target ? 1 : -1;
    }
    return a.claim_id.localeCompare(b.claim_id);
  });

  const triggeredClaims = sortedClaims.filter((c) => c.in_triggered_window);
  const hasTriggeredWindow = triggeredClaims.length > 0;

  const windowTotal = hasTriggeredWindow
    ? sumDecimalMoneyStrings(triggeredClaims.map((c) => c.amount))
    : null;
  const thresholdCmp =
    windowTotal !== null
      ? compareDecimalMoneyStrings(windowTotal, SPLIT_WINDOW_THRESHOLD)
      : -1;
  const exceedsThreshold = hasTriggeredWindow && thresholdCmp === 1;
  const excessAmount =
    exceedsThreshold && windowTotal !== null
      ? subtractDecimalMoneyStrings(windowTotal, SPLIT_WINDOW_THRESHOLD)
      : null;

  const scaleMax = findScaleMaxAmount(sortedClaims, SPLIT_WINDOW_THRESHOLD);
  const thresholdPct = computeBarWidthPercentInt(
    SPLIT_WINDOW_THRESHOLD,
    scaleMax,
  );

  return (
    <section
      data-testid="split-window-chart"
      aria-label="3 日拆单窗口关联明细图"
      className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-3"
    >
      {/* Header & Summary */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
        <div className="flex items-center gap-1.5">
          <Split className="h-3.5 w-3.5 text-[#1E3A8A]" strokeWidth={1.75} />
          <h3 className="text-xs font-semibold text-slate-800">
            {hasTriggeredWindow
              ? `3 日拆单滑动窗口明细（${sortedClaims.length} 笔关联单据）`
              : `同期参考单据（未触发 3 日拆单规则 · ${sortedClaims.length} 笔）`}
          </h3>
        </div>

        {hasTriggeredWindow && windowTotal !== null ? (
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="text-slate-500">触发窗口合计</span>
            <strong
              data-testid="split-window-total"
              className={cn(
                "font-mono-ag tabular-nums font-semibold",
                exceedsThreshold ? "text-red-700" : "text-slate-900",
              )}
            >
              {formatCurrency(windowTotal)}
            </strong>
            <span className="text-slate-400">/</span>
            <span
              data-testid="split-window-threshold"
              className="font-mono-ag tabular-nums text-slate-600"
            >
              审批阈值 {formatCurrency(SPLIT_WINDOW_THRESHOLD)}
            </span>
            {exceedsThreshold && excessAmount ? (
              <span
                data-testid="split-window-excess-badge"
                className="rounded border border-red-300 bg-red-50 px-1.5 py-0.5 font-mono-ag text-[10px] font-semibold text-red-800 tabular-nums"
              >
                超出 {formatCurrency(excessAmount)}
              </span>
            ) : null}
          </div>
        ) : (
          <span
            data-testid="split-window-neutral-badge"
            className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600"
          >
            同期参考单据（未触发 3 日拆单规则）
          </span>
        )}
      </div>

      {/* Lightweight Native SVG Threshold Ruler */}
      <div className="space-y-1">
        <div className="flex items-center justify-between text-[10px] text-slate-500">
          <span className="inline-flex items-center gap-1">
            <CalendarRange className="h-3 w-3" strokeWidth={1.75} />
            <span>单笔金额对比（虚线 = ¥2,000.00 审批阈值基准）</span>
          </span>
          <span className="font-mono-ag tabular-nums">
            单笔刻度上限 {formatCurrency(scaleMax)}
          </span>
        </div>
        <svg
          viewBox="0 0 100 6"
          preserveAspectRatio="none"
          className="h-1.5 w-full overflow-visible"
          aria-hidden="true"
        >
          <rect x="0" y="2" width="100" height="2" rx="1" fill="#E2E8F0" />
          <line
            x1={thresholdPct}
            y1="0"
            x2={thresholdPct}
            y2="6"
            stroke="#DC2626"
            strokeWidth="1.2"
          />
        </svg>
      </div>

      {/* Claims Timeline Rows */}
      <ul data-testid="split-window-list" className="space-y-2">
        {sortedClaims.map((item) => {
          const rawPct = computeBarWidthPercentInt(item.amount, scaleMax);
          const barWidthPct = rawPct > 0 ? Math.max(4, rawPct) : 0;

          return (
            <li
              key={`${item.claim_id}-${item.claim_date}`}
              data-testid={`split-claim-${item.claim_id}`}
              data-is-target={item.is_target ? "true" : "false"}
              data-in-window={item.in_triggered_window ? "true" : "false"}
              className={cn(
                "rounded-md border p-2.5 space-y-1.5",
                item.is_target
                  ? "border-[#1E3A8A] bg-blue-50/40"
                  : item.in_triggered_window
                    ? "border-amber-300 bg-amber-50/50"
                    : "border-slate-200 bg-white opacity-80",
              )}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                  <span className="font-mono-ag text-[11px] font-semibold text-slate-700 tabular-nums">
                    {sanitizeDisplay(item.claim_date)}
                  </span>
                  <span className="font-mono-ag rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[10px] text-slate-700">
                    {sanitizeDisplay(item.claim_id)}
                  </span>
                  {item.is_target ? (
                    <span className="rounded border border-[#1E3A8A] bg-[#1E3A8A] px-1.5 py-0.5 text-[10px] font-semibold text-white">
                      当前目标单
                    </span>
                  ) : (
                    <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-700">
                      历史关联单
                    </span>
                  )}
                  {item.in_triggered_window ? (
                    <span className="rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900">
                      触发 3 日窗口
                    </span>
                  ) : (
                    <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] text-slate-500">
                      {hasTriggeredWindow ? "窗口外" : "参考单据"}
                    </span>
                  )}
                </div>

                <span className="font-mono-ag text-xs font-semibold text-slate-900 tabular-nums">
                  {formatCurrency(item.amount)}
                </span>
              </div>

              <div className="text-[11px] text-slate-600 truncate">
                {sanitizeDisplay(item.merchant)}
                {item.purpose ? ` · ${sanitizeDisplay(item.purpose)}` : ""}
              </div>

              {/* Relative Bar with Threshold Marker */}
              <div className="relative h-2 w-full rounded bg-slate-200/80 overflow-hidden">
                <div
                  data-bar-width-pct={barWidthPct}
                  style={{ width: `${barWidthPct}%` }}
                  className={cn(
                    "h-full rounded transition-all",
                    item.is_target
                      ? "bg-[#1E3A8A]"
                      : item.in_triggered_window
                        ? "bg-amber-500"
                        : "bg-slate-400",
                  )}
                />
                {thresholdPct > 0 && thresholdPct < 100 ? (
                  <div
                    aria-hidden="true"
                    style={{ left: `${thresholdPct}%` }}
                    className="absolute inset-y-0 w-px border-l border-dashed border-red-500"
                  />
                ) : null}
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
