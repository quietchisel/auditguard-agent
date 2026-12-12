import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  FileSearch,
  ShieldAlert,
  Terminal,
  Zap,
} from "lucide-react";
import { useState } from "react";
import type {
  ClaimDetailResponse,
  ClaimSummaryItem,
} from "../../api/client.ts";
import { useViewMode } from "../../context/WorkbenchContext.tsx";
import { formatLatencyMs } from "../../lib/formatLatency.ts";
import { formatCurrency } from "../../lib/money.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import { PolicyChip } from "../PolicyChip.tsx";
import { StatusBadge } from "../StatusBadge.tsx";
import { SplitWindowChart } from "../sandbox/SplitWindowChart.tsx";
import { formatUtcTimestamp, resolveClaimEmployeeId } from "./reviewsUtils.ts";

export interface ReviewEvidencePanelProps {
  selectedClaimId: string;
  summaryItem: ClaimSummaryItem | undefined;
  detail: ClaimDetailResponse | undefined;
  isPending: boolean;
  error: unknown;
  validClauseIds: ReadonlySet<string>;
  onSelectClause: (clauseRef: string) => void;
  onRetry: () => void;
}

export function ReviewEvidencePanel({
  selectedClaimId,
  summaryItem,
  detail,
  isPending,
  error,
  validClauseIds,
  onSelectClause,
  onRetry,
}: ReviewEvidencePanelProps) {
  const { isEngineering } = useViewMode();
  const [xrayExpanded, setXrayExpanded] = useState(false);

  const employeeId = resolveClaimEmployeeId(detail, summaryItem);

  return (
    <section
      aria-label="AI 审单证据链"
      data-testid="review-evidence-panel"
      className="min-w-0 rounded-lg border border-slate-200 bg-white p-4 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
        <div className="flex items-center gap-2 min-w-0">
          <FileSearch
            className="h-4 w-4 shrink-0 text-[#1E3A8A]"
            strokeWidth={1.75}
          />
          <h2 className="truncate text-sm font-semibold text-slate-900">
            AI 审单证据链
          </h2>
        </div>
        {detail ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              data-testid="evidence-claim-id"
              className="font-mono-ag text-xs font-semibold text-slate-900"
            >
              {sanitizeDisplay(detail.claim_id)}
            </span>
            {isEngineering ? (
              <span
                data-testid="evidence-etag"
                title={`当前版本 ETag: ${sanitizeDisplay(detail.etag)}`}
                className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] text-slate-500"
              >
                ETag: {sanitizeDisplay(detail.etag)}
              </span>
            ) : null}
          </div>
        ) : null}
      </div>

      {!selectedClaimId ? (
        <div
          data-testid="evidence-empty"
          className="rounded-md border border-dashed border-slate-200 bg-[#F8FAFC] p-8 text-center space-y-1.5"
        >
          <div className="text-xs font-medium text-slate-700">
            请在左侧队列选择一笔报销单
          </div>
          <p className="text-[11px] text-slate-500">
            选中后将展示完整单据快照、四步审单轨迹、风险告警、制度条款原文与 3
            日拆单对比图。
          </p>
        </div>
      ) : error ? (
        <ErrorBanner error={error} onRetry={onRetry} />
      ) : isPending || !detail ? (
        <div
          data-testid="evidence-loading"
          className="rounded-md border border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500"
        >
          正在拉取单据 {sanitizeDisplay(selectedClaimId)} 的审单证据链…
        </div>
      ) : (
        <div className="space-y-4">
          {/* Status & Fallback Banners */}
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={detail.effective_status} />
            {detail.has_system_fallback ? (
              <StatusBadge status="SYSTEM_FALLBACK" compact />
            ) : null}
          </div>

          {detail.has_infra_llm_error ? (
            <div
              role="status"
              data-testid="evidence-infra-llm-banner"
              className="flex items-start gap-2 rounded-md border border-fuchsia-300 bg-fuchsia-50 p-3 text-xs text-fuchsia-950"
            >
              <ShieldAlert
                className="mt-0.5 h-4 w-4 shrink-0 text-fuchsia-700"
                strokeWidth={1.75}
              />
              <div>
                <div className="font-semibold">
                  AI 语义审查暂不可用，本单已按 Fail-Closed 兜底转人工复核
                </div>
                <p className="mt-0.5 text-[11px] text-fuchsia-900/90">
                  基础设施异常不代表业务违规，请结合原始凭证独立判断。
                </p>
              </div>
            </div>
          ) : null}

          {/* Claim Snapshot */}
          <div
            data-testid="evidence-claim-snapshot"
            className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
              <span className="text-xs font-semibold text-slate-800">
                报销单完整快照
              </span>
              <span
                data-testid="evidence-amount"
                className="font-mono-ag text-sm font-semibold text-slate-900 tabular-nums"
              >
                {formatCurrency(detail.amount)}
              </span>
            </div>

            <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs sm:grid-cols-3">
              <div>
                <dt className="text-[10px] text-slate-500">提报员工</dt>
                <dd
                  data-testid="evidence-employee-id"
                  className="font-mono-ag font-medium text-slate-900"
                >
                  {sanitizeDisplay(employeeId ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] text-slate-500">员工职级</dt>
                <dd className="font-mono-ag text-slate-800">
                  {sanitizeDisplay(detail.employee_level ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] text-slate-500">费用类别</dt>
                <dd className="text-slate-800">
                  {sanitizeDisplay(detail.category ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] text-slate-500">消费城市</dt>
                <dd className="text-slate-800">
                  {sanitizeDisplay(detail.city ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] text-slate-500">消费日期</dt>
                <dd className="font-mono-ag text-slate-800 tabular-nums">
                  {sanitizeDisplay(detail.claim_date ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] text-slate-500">住宿晚数</dt>
                <dd className="font-mono-ag text-slate-800 tabular-nums">
                  {detail.nights !== null && detail.nights !== undefined
                    ? `${detail.nights} 晚`
                    : "—"}
                </dd>
              </div>
              <div className="col-span-2 sm:col-span-3">
                <dt className="text-[10px] text-slate-500">商户名称</dt>
                <dd className="font-medium text-slate-900 break-words [overflow-wrap:anywhere]">
                  {sanitizeDisplay(detail.merchant ?? "—")}
                </dd>
              </div>
              <div className="col-span-2 sm:col-span-3">
                <dt className="text-[10px] text-slate-500">报销事由</dt>
                <dd className="mt-0.5 rounded border border-slate-200 bg-white p-2 text-xs leading-relaxed text-slate-800 break-words [overflow-wrap:anywhere]">
                  {sanitizeDisplay(detail.reason ?? "—")}
                </dd>
              </div>
            </dl>
          </div>

          {/* 4-Step Execution Trace Summary (Engineering view only) */}
          {isEngineering && detail.trace ? (
            <div
              data-testid="evidence-trace-summary"
              className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-3 text-xs text-slate-700">
                  <span className="inline-flex items-center gap-1">
                    <span className="text-slate-500">执行步数</span>
                    <strong className="font-mono-ag tabular-nums text-slate-900">
                      {detail.trace.steps_executed} / 4
                    </strong>
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <Clock
                      className="h-3.5 w-3.5 text-slate-400"
                      strokeWidth={1.75}
                    />
                    <strong className="font-mono-ag tabular-nums text-slate-900">
                      {formatLatencyMs(detail.trace.latency_ms)}
                    </strong>
                  </span>
                  <span className="text-[11px] text-slate-500">
                    初审时间{" "}
                    <span className="font-mono-ag text-slate-700">
                      {formatUtcTimestamp(detail.trace.result.processed_at)}
                    </span>
                  </span>
                </div>

                {!detail.trace.llm_called ? (
                  <span className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono-ag text-[11px] font-semibold text-emerald-800">
                    <Zap className="h-3 w-3 text-emerald-700" strokeWidth={2} />
                    <span>LLM Skipped · 0 Token</span>
                  </span>
                ) : null}
              </div>

              {detail.trace.llm_usage ? (
                <div className="grid grid-cols-2 gap-2 border-t border-slate-200 pt-2 text-[11px] sm:grid-cols-4">
                  <div>
                    <div className="text-slate-500">Prompt</div>
                    <div className="font-mono-ag font-semibold text-slate-900 tabular-nums">
                      {detail.trace.llm_usage.prompt_tokens}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Completion</div>
                    <div className="font-mono-ag font-semibold text-slate-900 tabular-nums">
                      {detail.trace.llm_usage.completion_tokens}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Cache Hit</div>
                    <div className="font-mono-ag font-semibold text-emerald-700 tabular-nums">
                      {detail.trace.llm_usage.prompt_cache_hit_tokens}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Cache Miss</div>
                    <div className="font-mono-ag font-semibold text-slate-700 tabular-nums">
                      {detail.trace.llm_usage.prompt_cache_miss_tokens}
                    </div>
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {/* Alerts Risk Cards */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-800">
                结构化风险告警 (Alerts)
              </h3>
              <span className="font-mono-ag text-[11px] text-slate-500 tabular-nums">
                {detail.trace?.result.alerts.length ?? 0} 条告警
              </span>
            </div>

            {!detail.trace || detail.trace.result.alerts.length === 0 ? (
              <div className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2.5 text-xs text-emerald-900">
                <CheckCircle2
                  className="h-4 w-4 shrink-0 text-emerald-700"
                  strokeWidth={1.75}
                />
                <span>未检出违规风险告警。</span>
              </div>
            ) : (
              <ul data-testid="review-alerts-list" className="space-y-2">
                {detail.trace.result.alerts.map((alert) => {
                  const clauseRef =
                    alert.canonical_clause_id ?? alert.policy_ref;
                  const alertKey = `${alert.rule_id}|${clauseRef}|${alert.amount_diff}|${alert.message}`;
                  return (
                    <li
                      key={alertKey}
                      className="rounded-md border border-slate-200 bg-white p-3 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {isEngineering ? (
                            <span
                              data-testid="evidence-alert-rule-id"
                              className="font-mono-ag rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-800"
                            >
                              {alert.rule_id}
                            </span>
                          ) : null}
                          <PolicyChip
                            clauseRef={clauseRef}
                            validClauseIds={validClauseIds}
                            onSelect={onSelectClause}
                          />
                        </div>
                        <span className="font-mono-ag text-xs font-semibold text-slate-900 tabular-nums">
                          差额 {formatCurrency(alert.amount_diff)}
                        </span>
                      </div>
                      <p className="text-xs leading-relaxed text-slate-700 break-words [overflow-wrap:anywhere]">
                        {sanitizeDisplay(alert.message)}
                      </p>
                      {alert.related_claim_ids.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                          <span>关联单据:</span>
                          {alert.related_claim_ids.map((relId) => (
                            <span
                              key={relId}
                              className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-slate-700"
                            >
                              {sanitizeDisplay(relId)}
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {/* 3-Day Split-Invoice Sliding Window Chart (reused from PR #7, hidden when empty) */}
          <SplitWindowChart
            relatedClaims={detail.related_claims_detail ?? []}
          />

          {/* Prompt Injection / Raw Claim Snapshot X-Ray Drawer */}
          {detail.raw_claim_snapshot ? (
            <div className="rounded-md border border-slate-200 bg-[#F8FAFC]">
              <button
                type="button"
                data-testid="review-xray-toggle"
                aria-expanded={xrayExpanded}
                onClick={() => setXrayExpanded((prev) => !prev)}
                className="flex w-full cursor-pointer items-center justify-between px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Terminal
                    className="h-3.5 w-3.5 text-[#1E3A8A]"
                    strokeWidth={1.75}
                  />
                  <span>原始单据与攻防透视抽屉（纯文本快照）</span>
                </span>
                {xrayExpanded ? (
                  <ChevronDown
                    className="h-4 w-4 text-slate-500"
                    strokeWidth={1.75}
                  />
                ) : (
                  <ChevronRight
                    className="h-4 w-4 text-slate-500"
                    strokeWidth={1.75}
                  />
                )}
              </button>

              {xrayExpanded ? (
                <div className="border-t border-slate-200 bg-slate-900 p-3">
                  <div className="mb-1.5 text-[11px] text-slate-400">
                    报销单入库原始快照（纯文本只读，零 HTML 解析）：
                  </div>
                  <pre
                    data-testid="review-xray-preview"
                    className="font-mono-ag max-h-60 overflow-auto whitespace-pre-wrap break-all text-[11px] leading-relaxed text-emerald-200"
                  >
                    {sanitizeDisplay(
                      JSON.stringify(detail.raw_claim_snapshot, null, 2),
                    )}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}
