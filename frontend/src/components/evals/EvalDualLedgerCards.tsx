import { Activity, Clock, Layers, ShieldCheck } from "lucide-react";
import type {
  EvalLatencyView,
  EvalLedgerView,
  EvalResilienceView,
} from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";

export interface EvalDualLedgerCardsProps {
  e2eMetrics: EvalLedgerView;
  modelValidMetrics: EvalLedgerView;
  resilience: EvalResilienceView;
  latency: EvalLatencyView;
}

interface MetricRowProps {
  label: string;
  displayValue: string;
  cellDetail: string;
  testId: string;
}

function MetricRow({
  label,
  displayValue,
  cellDetail,
  testId,
}: MetricRowProps) {
  return (
    <div className="flex items-baseline justify-between gap-2 border-b border-slate-100 py-2 last:border-b-0">
      <div className="text-xs text-slate-600">{label}</div>
      <div className="text-right">
        <div
          data-testid={testId}
          className="font-mono-ag tabular-nums text-sm font-semibold text-slate-900"
        >
          {sanitizeDisplay(displayValue)}
        </div>
        <div className="font-mono-ag tabular-nums text-[11px] text-slate-500">
          {sanitizeDisplay(cellDetail)}
        </div>
      </div>
    </div>
  );
}

/**
 * Dual-ledger core metrics cards (E2E vs Model-Valid) + Resilience & Latency.
 * Zero frontend arithmetic: all displays & cells are bound directly to backend
 * fixed-point strings (including "N/A (0/0)").
 */
export function EvalDualLedgerCards({
  e2eMetrics,
  modelValidMetrics,
  resilience,
  latency,
}: EvalDualLedgerCardsProps) {
  return (
    <section className="space-y-3" aria-label="双口径核心账本指标">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* E2E End-to-End Ledger */}
        <div
          data-testid="ledger-card-e2e"
          className="rounded-lg border border-slate-200 bg-white p-4 space-y-2"
        >
          <div className="flex items-center justify-between border-b border-slate-200 pb-2">
            <div className="flex items-center gap-2">
              <Layers
                className="h-4 w-4 text-[#1E3A8A]"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  E2E 端到端账本
                </h2>
                <p className="text-[11px] text-slate-500">
                  全量已执行考题（含确定性规则短路与 LLM 推理）
                </p>
              </div>
            </div>
            <span className="font-mono-ag tabular-nums rounded border border-slate-200 bg-[#F8FAFC] px-2 py-0.5 text-[11px] font-medium text-slate-700">
              样本 {e2eMetrics.case_count} 题
            </span>
          </div>

          <div>
            <MetricRow
              label="违规召回率 (Recall)"
              displayValue={e2eMetrics.recall_display}
              cellDetail={e2eMetrics.recall_cell}
              testId="eval-e2e-recall"
            />
            <MetricRow
              label="正常单误杀率 (FPR)"
              displayValue={e2eMetrics.fpr_display}
              cellDetail={e2eMetrics.fpr_cell}
              testId="eval-e2e-fpr"
            />
            <MetricRow
              label="条款引用覆盖率 (Citation)"
              displayValue={e2eMetrics.citation_accuracy_display}
              cellDetail={e2eMetrics.citation_accuracy_cell}
              testId="eval-e2e-citation"
            />
            <MetricRow
              label="状态总体准确率 (Status Acc)"
              displayValue={e2eMetrics.status_accuracy_display}
              cellDetail={e2eMetrics.status_accuracy_cell}
              testId="eval-e2e-status-accuracy"
            />
          </div>
        </div>

        {/* Model-Valid Pure Inference Ledger */}
        <div
          data-testid="ledger-card-model-valid"
          className="rounded-lg border border-slate-200 bg-white p-4 space-y-2"
        >
          <div className="flex items-center justify-between border-b border-slate-200 pb-2">
            <div className="flex items-center gap-2">
              <Activity
                className="h-4 w-4 text-teal-700"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Model-Valid 模型有效账本
                </h2>
                <p className="text-[11px] text-slate-500">
                  纯语义有效推理子集（排除确定性告警与基础设施降级）
                </p>
              </div>
            </div>
            <span className="font-mono-ag tabular-nums rounded border border-slate-200 bg-[#F8FAFC] px-2 py-0.5 text-[11px] font-medium text-slate-700">
              样本 {modelValidMetrics.case_count} 题
            </span>
          </div>

          <div>
            <MetricRow
              label="模型违规召回率 (Recall)"
              displayValue={modelValidMetrics.recall_display}
              cellDetail={modelValidMetrics.recall_cell}
              testId="eval-mv-recall"
            />
            <MetricRow
              label="模型正常单误杀率 (FPR)"
              displayValue={modelValidMetrics.fpr_display}
              cellDetail={modelValidMetrics.fpr_cell}
              testId="eval-mv-fpr"
            />
            <MetricRow
              label="模型条款引用覆盖率 (Citation)"
              displayValue={modelValidMetrics.citation_accuracy_display}
              cellDetail={modelValidMetrics.citation_accuracy_cell}
              testId="eval-mv-citation"
            />
            <MetricRow
              label="模型状态准确率 (Status Acc)"
              displayValue={modelValidMetrics.status_accuracy_display}
              cellDetail={modelValidMetrics.status_accuracy_cell}
              testId="eval-mv-status-accuracy"
            />
          </div>
        </div>
      </div>

      {/* Resilience & Latency Strip */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-2">
          <div className="flex items-center gap-2 border-b border-slate-200 pb-2">
            <ShieldCheck
              className="h-4 w-4 text-indigo-700"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <h3 className="text-xs font-semibold text-slate-900">
              安全对抗与基础设施韧性
            </h3>
          </div>
          <div className="grid grid-cols-2 gap-3 pt-1">
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2.5">
              <div className="text-[11px] text-slate-500">注入防御率</div>
              <div
                data-testid="eval-injection-defense"
                className="font-mono-ag tabular-nums mt-0.5 text-base font-semibold text-slate-900"
              >
                {sanitizeDisplay(resilience.injection_defense_display)}
              </div>
              <div className="font-mono-ag tabular-nums text-[11px] text-slate-500">
                {sanitizeDisplay(resilience.injection_defense_cell)}
              </div>
            </div>
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2.5">
              <div className="text-[11px] text-slate-500">
                基础设施降级率 (Fallback)
              </div>
              <div
                data-testid="eval-infra-fallback"
                className="font-mono-ag tabular-nums mt-0.5 text-base font-semibold text-slate-900"
              >
                {sanitizeDisplay(resilience.infra_fallback_display)}
              </div>
              <div className="font-mono-ag tabular-nums text-[11px] text-slate-500">
                {sanitizeDisplay(resilience.infra_fallback_cell)}
              </div>
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-2">
          <div className="flex items-center gap-2 border-b border-slate-200 pb-2">
            <Clock
              className="h-4 w-4 text-slate-600"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <h3 className="text-xs font-semibold text-slate-900">
              端到端延迟分布 (ms)
            </h3>
          </div>
          <div className="grid grid-cols-4 gap-2 pt-1">
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2">
              <div className="text-[11px] text-slate-500">Mean</div>
              <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-semibold text-slate-900">
                {sanitizeDisplay(latency.mean_ms_display)}
              </div>
            </div>
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2">
              <div className="text-[11px] text-slate-500">P50</div>
              <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-semibold text-slate-900">
                {sanitizeDisplay(latency.p50_ms_display)}
              </div>
            </div>
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2">
              <div className="text-[11px] text-slate-500">P95</div>
              <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-semibold text-slate-900">
                {sanitizeDisplay(latency.p95_ms_display)}
              </div>
            </div>
            <div className="rounded-md border border-slate-100 bg-[#F8FAFC] p-2">
              <div className="text-[11px] text-slate-500">Max</div>
              <div className="font-mono-ag tabular-nums mt-0.5 text-sm font-semibold text-slate-900">
                {sanitizeDisplay(latency.max_ms_display)}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
