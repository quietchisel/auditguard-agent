import { BarChart3, Coins, PieChart } from "lucide-react";
import type {
  EvalCategoryView,
  EvalEconomicsView,
  EvalLedgerView,
} from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { formatCategoryLabel } from "./evalsUtils.ts";

export interface EvalChartsSectionProps {
  e2eMetrics: EvalLedgerView;
  modelValidMetrics: EvalLedgerView;
  categories: readonly EvalCategoryView[];
  economics: EvalEconomicsView;
}

/**
 * 3 lightweight native SVG/CSS charts (zero third-party charting libraries,
 * zero floating-point arithmetic: every bar width binds directly to backend
 * `*_width_css` strings).
 */
export function EvalChartsSection({
  e2eMetrics,
  modelValidMetrics,
  categories,
  economics,
}: EvalChartsSectionProps) {
  const comparisonRows = [
    {
      key: "recall",
      label: "违规召回率 (Recall)",
      e2eDisplay: e2eMetrics.recall_display,
      e2eWidth: e2eMetrics.recall_width_css,
      mvDisplay: modelValidMetrics.recall_display,
      mvWidth: modelValidMetrics.recall_width_css,
    },
    {
      key: "fpr",
      label: "正常单误杀率 (FPR · 越低越好)",
      e2eDisplay: e2eMetrics.fpr_display,
      e2eWidth: e2eMetrics.fpr_width_css,
      mvDisplay: modelValidMetrics.fpr_display,
      mvWidth: modelValidMetrics.fpr_width_css,
    },
    {
      key: "citation",
      label: "条款引用覆盖率 (Citation)",
      e2eDisplay: e2eMetrics.citation_accuracy_display,
      e2eWidth: e2eMetrics.citation_accuracy_width_css,
      mvDisplay: modelValidMetrics.citation_accuracy_display,
      mvWidth: modelValidMetrics.citation_accuracy_width_css,
    },
    {
      key: "status",
      label: "状态总体准确率 (Status Acc)",
      e2eDisplay: e2eMetrics.status_accuracy_display,
      e2eWidth: e2eMetrics.status_accuracy_width_css,
      mvDisplay: modelValidMetrics.status_accuracy_display,
      mvWidth: modelValidMetrics.status_accuracy_width_css,
    },
  ];

  const currency = sanitizeDisplay(economics.currency_symbol);

  return (
    <section
      className="grid grid-cols-1 gap-4 lg:grid-cols-3"
      aria-label="可视化图表分析"
    >
      {/* Chart 1: Dual-Ledger Comparison Bar Chart */}
      <div
        data-testid="dual-ledger-chart"
        role="img"
        aria-label="双口径核心指标对比柱状图"
        className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
      >
        <div className="flex items-center justify-between border-b border-slate-200 pb-2">
          <div className="flex items-center gap-1.5">
            <BarChart3
              className="h-4 w-4 text-[#1E3A8A]"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <h3 className="text-xs font-semibold text-slate-900">
              双口径对比柱状图
            </h3>
          </div>
          <div className="flex items-center gap-2 text-[10px] text-slate-600">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-xs bg-[#1E3A8A]" />
              E2E
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-xs bg-teal-600" />
              Model-Valid
            </span>
          </div>
        </div>

        {/* Native SVG 0-100% scale ruler */}
        <svg
          viewBox="0 0 100 10"
          preserveAspectRatio="none"
          className="h-2.5 w-full"
          aria-hidden="true"
        >
          <line
            x1="0"
            y1="5"
            x2="100"
            y2="5"
            stroke="#CBD5E1"
            strokeWidth="1"
          />
          <line x1="0" y1="2" x2="0" y2="8" stroke="#94A3B8" strokeWidth="1" />
          <line
            x1="25"
            y1="3"
            x2="25"
            y2="7"
            stroke="#CBD5E1"
            strokeWidth="1"
          />
          <line
            x1="50"
            y1="2"
            x2="50"
            y2="8"
            stroke="#94A3B8"
            strokeWidth="1"
          />
          <line
            x1="75"
            y1="3"
            x2="75"
            y2="7"
            stroke="#CBD5E1"
            strokeWidth="1"
          />
          <line
            x1="100"
            y1="2"
            x2="100"
            y2="8"
            stroke="#94A3B8"
            strokeWidth="1"
          />
        </svg>

        <div className="space-y-3">
          {comparisonRows.map((row) => (
            <div key={row.key} className="space-y-1">
              <div className="text-[11px] font-medium text-slate-700">
                {row.label}
              </div>
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <div className="h-2 flex-1 rounded bg-slate-100 overflow-hidden">
                    <div
                      style={{ width: row.e2eWidth }}
                      className="h-full rounded bg-[#1E3A8A] transition-all"
                    />
                  </div>
                  <span className="font-mono-ag tabular-nums w-20 text-right text-[11px] text-slate-800">
                    {sanitizeDisplay(row.e2eDisplay)}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="h-2 flex-1 rounded bg-slate-100 overflow-hidden">
                    <div
                      style={{ width: row.mvWidth }}
                      className="h-full rounded bg-teal-600 transition-all"
                    />
                  </div>
                  <span className="font-mono-ag tabular-nums w-20 text-right text-[11px] text-slate-600">
                    {sanitizeDisplay(row.mvDisplay)}
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Chart 2: Six-Category Breakdown Bar Chart */}
      <div
        data-testid="category-breakdown-chart"
        role="img"
        aria-label="六大考区分类准确率条形图"
        className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
      >
        <div className="flex items-center justify-between border-b border-slate-200 pb-2">
          <div className="flex items-center gap-1.5">
            <PieChart
              className="h-4 w-4 text-[#1E3A8A]"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <h3 className="text-xs font-semibold text-slate-900">
              六大考区准确率条形图
            </h3>
          </div>
          <span className="text-[10px] text-slate-500">完全命中 / 总题数</span>
        </div>

        {categories.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">
            暂无考区分布数据
          </div>
        ) : (
          <div className="space-y-2.5">
            {categories.map((cat) => (
              <div
                key={cat.category_tag}
                data-testid={`category-row-${cat.category_tag}`}
                className="space-y-1"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="truncate font-medium text-slate-700">
                    {formatCategoryLabel(cat.category_tag)}
                  </span>
                  <span className="font-mono-ag tabular-nums shrink-0 text-slate-800">
                    {cat.full_correct}/{cat.total} ·{" "}
                    {sanitizeDisplay(cat.full_accuracy_display)}
                  </span>
                </div>
                <div className="relative h-2.5 w-full rounded bg-slate-100 overflow-hidden">
                  <div
                    style={{ width: cat.status_accuracy_width_css }}
                    className="absolute inset-y-0 left-0 rounded bg-blue-200"
                    title={`状态命中: ${sanitizeDisplay(cat.status_accuracy_display)}`}
                  />
                  <div
                    style={{ width: cat.full_accuracy_width_css }}
                    className="relative h-full rounded bg-[#1E3A8A] transition-all"
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Chart 3: Token & Prompt Caching Economics Funnel */}
      <div
        data-testid="economics-funnel-chart"
        role="img"
        aria-label="Token 与 Prompt Caching 经济账漏斗"
        className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
      >
        <div className="flex items-center justify-between border-b border-slate-200 pb-2">
          <div className="flex items-center gap-1.5">
            <Coins
              className="h-4 w-4 text-amber-600"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <h3 className="text-xs font-semibold text-slate-900">
              Token &amp; Prompt Caching 经济账
            </h3>
          </div>
          <span className="font-mono-ag tabular-nums text-[10px] text-slate-500">
            LLM 调用 {economics.llm_calls} 次
          </span>
        </div>

        {/* Micro-cost headline */}
        <div className="grid grid-cols-2 gap-2">
          <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2.5">
            <div className="text-[11px] text-slate-500">单均微成本 (6位)</div>
            <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-bold text-slate-900">
              <span>{currency}</span>
              <span data-testid="eval-avg-cost-display">
                {sanitizeDisplay(economics.avg_cost_per_claim_display)}
              </span>
            </div>
          </div>
          <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2.5">
            <div className="text-[11px] text-slate-500">预估总费用</div>
            <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-bold text-slate-900">
              <span>{currency}</span>
              <span data-testid="eval-total-cost-display">
                {sanitizeDisplay(economics.estimated_total_cost_display)}
              </span>
            </div>
          </div>
        </div>

        {/* Caching Funnel Bars */}
        <div className="space-y-2">
          <div className="space-y-1">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-600">全量缓存命中率</span>
              <span
                data-testid="eval-cache-hit-rate"
                className="font-mono-ag tabular-nums font-semibold text-emerald-700"
              >
                {sanitizeDisplay(economics.overall_cache_hit_rate_display)}
              </span>
            </div>
            <div className="h-2.5 w-full rounded bg-slate-100 overflow-hidden flex">
              <div
                style={{ width: economics.overall_cache_hit_rate_width_css }}
                className="h-full bg-emerald-600"
              />
              <div
                style={{ width: economics.cache_miss_rate_width_css }}
                className="h-full bg-amber-400"
              />
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-600">稳态缓存命中率 (去冷启动)</span>
              <span className="font-mono-ag tabular-nums font-semibold text-teal-700">
                {sanitizeDisplay(economics.steady_state_cache_hit_rate_display)}
              </span>
            </div>
            <div className="h-2 w-full rounded bg-slate-100 overflow-hidden">
              <div
                style={{
                  width: economics.steady_state_cache_hit_rate_width_css,
                }}
                className="h-full rounded bg-teal-600"
              />
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-600">缓存成本节省比例</span>
              <span className="font-mono-ag tabular-nums font-semibold text-[#1E3A8A]">
                {sanitizeDisplay(economics.cache_cost_savings_pct_display)}
              </span>
            </div>
            <div className="h-2 w-full rounded bg-slate-100 overflow-hidden">
              <div
                style={{ width: economics.cache_cost_savings_width_css }}
                className="h-full rounded bg-[#1E3A8A]"
              />
            </div>
          </div>
        </div>

        {/* Token Totals */}
        <div className="grid grid-cols-3 gap-1.5 border-t border-slate-100 pt-2 text-[11px]">
          <div>
            <div className="text-slate-400">总 Token</div>
            <div
              data-testid="eval-total-tokens"
              className="font-mono-ag tabular-nums font-medium text-slate-800"
            >
              {economics.total_tokens}
            </div>
          </div>
          <div>
            <div className="text-slate-400">缓存命中</div>
            <div className="font-mono-ag tabular-nums font-medium text-emerald-700">
              {economics.cache_hit_tokens}
            </div>
          </div>
          <div>
            <div className="text-slate-400">规则短路题</div>
            <div className="font-mono-ag tabular-nums font-medium text-slate-800">
              {economics.short_circuited_cases}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
