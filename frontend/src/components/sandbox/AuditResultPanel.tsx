import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  StopCircle,
  Terminal,
  Zap,
} from "lucide-react";
import { useState } from "react";
import { type ClaimAuditResponse, isApiError } from "../../api/client.ts";
import type { PipelineStepView } from "../../api/sse.ts";
import { useViewMode } from "../../context/WorkbenchContext.tsx";
import { formatLatencyMs } from "../../lib/formatLatency.ts";
import { formatCurrency } from "../../lib/money.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import { PolicyChip } from "../PolicyChip.tsx";
import { StatusBadge } from "../StatusBadge.tsx";
import { AuditPipelineSteps } from "./AuditPipelineSteps.tsx";
import { SplitWindowChart } from "./SplitWindowChart.tsx";

export interface AuditResultPanelProps {
  result: ClaimAuditResponse | null;
  error: unknown;
  isSubmitting: boolean;
  isAborted: boolean;
  pipelineSteps: readonly PipelineStepView[];
  hasPipelineActivity: boolean;
  idempotencyKey: string;
  validClauseIds: ReadonlySet<string>;
  onSelectClause: (clauseRef: string) => void;
  onRetrySameKey: () => void;
}

function formatSnapshotAmount(
  snapshot: Record<string, unknown>,
): string | null {
  if (!("amount" in snapshot) || snapshot.amount === undefined) {
    return null;
  }
  const raw = snapshot.amount;
  if (raw === null) {
    return null;
  }
  if (typeof raw === "string" || typeof raw === "number") {
    return formatCurrency(String(raw));
  }
  return sanitizeDisplay(JSON.stringify(raw));
}

function getHistorySourceLabel(
  historySource: ClaimAuditResponse["history_source"],
  queuedForReview: boolean,
): string {
  if (historySource === "client_supplied") {
    return "沙盒隔离，未入待审队列 (client_supplied)";
  }
  if (queuedForReview) {
    return historySource === "db_auto"
      ? "已入待审队列 (db_auto)"
      : "已入待审队列";
  }
  return historySource === "db_auto"
    ? "未入待审队列 (db_auto)"
    : "未入待审队列";
}

export function AuditResultPanel({
  result,
  error,
  isSubmitting,
  isAborted,
  pipelineSteps,
  hasPipelineActivity,
  idempotencyKey,
  validClauseIds,
  onSelectClause,
  onRetrySameKey,
}: AuditResultPanelProps) {
  const { isEngineering } = useViewMode();
  const [xrayExpanded, setXrayExpanded] = useState(false);

  const apiError = isApiError(error) ? error : null;
  const isUnknownOutcomeError =
    apiError !== null &&
    (apiError.kind === "timeout" ||
      apiError.kind === "network" ||
      apiError.code === "LIVE_AUDIT_TIMEOUT" ||
      apiError.code === "SSE_STREAM_EOF");

  return (
    <section
      aria-label="审单结果证据卡"
      data-testid="audit-result-panel"
      className="rounded-lg border border-slate-200 bg-white p-4 space-y-4"
    >
      <div className="flex items-center justify-between border-b border-slate-200 pb-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
          <h2 className="text-sm font-semibold text-slate-900">
            审单结果证据卡
          </h2>
        </div>
        {result ? (
          <span className="font-mono-ag text-[11px] text-slate-500">
            {sanitizeDisplay(result.claim_record_id)}
          </span>
        ) : null}
      </div>

      {/* Real-time 4-Step Pipeline Progress (visible during S2 streaming & after completion) */}
      {isSubmitting || hasPipelineActivity ? (
        <AuditPipelineSteps steps={pipelineSteps} isStreaming={isSubmitting} />
      ) : null}

      {/* User-Aborted Notice */}
      {!isSubmitting && isAborted ? (
        <div
          role="status"
          data-testid="audit-aborted-banner"
          className="flex items-start gap-2 rounded-md border border-slate-300 bg-slate-50 p-3 text-xs text-slate-800"
        >
          <StopCircle
            className="mt-0.5 h-4 w-4 shrink-0 text-slate-600"
            strokeWidth={1.75}
          />
          <div className="space-y-0.5">
            <div className="font-semibold">已中止审单，可重新提交</div>
            <p className="text-[11px] text-slate-600">
              服务端已中止本次推演并释放幂等占位锁，可直接修改单据或再次点击「执行预审」。
            </p>
          </div>
        </div>
      ) : null}

      {/* Timeout / Network Disconnect: Unknown Outcome Banner */}
      {!isSubmitting && isUnknownOutcomeError ? (
        <div
          role="alert"
          data-testid="unknown-outcome-banner"
          className="rounded-md border border-amber-300 bg-amber-50 p-3.5 space-y-2.5 text-xs text-amber-950"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle
              className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
              strokeWidth={1.75}
            />
            <div className="space-y-1">
              <div className="font-semibold">
                请求超时或连接中断，结果未知——可直接重试将自动复用同一幂等键，不会重复计费
              </div>
              <p className="text-amber-900/90">
                {sanitizeDisplay(apiError.message)}
              </p>
              <div className="font-mono-ag text-[11px] text-amber-800">
                复用 Idempotency-Key: {idempotencyKey}
              </div>
            </div>
          </div>
          <div>
            <button
              type="button"
              data-testid="retry-same-key-btn"
              onClick={onRetrySameKey}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-400 bg-white px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>复用幂等键重试</span>
            </button>
          </div>
        </div>
      ) : null}

      {/* Structured HTTP Business Error (422 / 429 / 409 / 413 etc.) */}
      {!isSubmitting && error !== null && !isUnknownOutcomeError ? (
        <ErrorBanner error={error} />
      ) : null}

      {/* Empty Idle State */}
      {!isSubmitting && !result && !error && !isAborted ? (
        <div
          data-testid="audit-result-empty"
          className="rounded-md border border-dashed border-slate-200 bg-[#F8FAFC] p-6 text-center space-y-1.5"
        >
          <div className="text-xs font-medium text-slate-700">尚未执行审单</div>
          <p className="text-[11px] text-slate-500">
            点击上方典型预设或编辑报销单后，点击「执行预审」查看确定性规则、零
            Token 短路与提示词攻防转义证据。
          </p>
        </div>
      ) : null}

      {/* Audit Result Content */}
      {!isSubmitting && result ? (
        <div className="space-y-4">
          {/* Status + Mode + Queue / Idempotency Badges */}
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={result.effective_status} />

            {result.has_system_fallback ? (
              <StatusBadge status="SYSTEM_FALLBACK" compact />
            ) : null}

            <span
              data-testid="result-mode-badge"
              data-audit-mode={result.mode}
              className={
                result.mode === "live"
                  ? "inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-800"
                  : "inline-flex items-center gap-1 rounded-md border border-slate-300 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-700"
              }
            >
              <Cpu className="h-3 w-3" strokeWidth={1.75} aria-hidden="true" />
              <span>{result.mode === "live" ? "LIVE 实弹" : "MOCK 仿真"}</span>
            </span>

            <span
              data-testid="result-queue-badge"
              className="inline-flex items-center rounded-md border border-slate-200 bg-[#F8FAFC] px-2 py-0.5 text-[11px] text-slate-600"
            >
              {getHistorySourceLabel(
                result.history_source,
                result.queued_for_review,
              )}
            </span>

            {result.idempotency_replayed ? (
              <span
                data-testid="idempotency-replayed-badge"
                className="inline-flex items-center rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-800"
              >
                幂等命中 · 复用历史结果
              </span>
            ) : null}
          </div>

          {/* AUDIT_LOG_ERROR 独立高危降级横幅 */}
          {result.trace.result.alerts.some(
            (a) => a.policy_ref === "SYSTEM_FALLBACK:AUDIT_LOG_ERROR",
          ) ? (
            <div
              role="alert"
              data-testid="audit-log-error-banner"
              className="flex items-start gap-2 rounded-md border border-red-300 bg-red-50 p-3 text-xs text-red-950"
            >
              <ShieldAlert
                className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
                strokeWidth={1.75}
              />
              <div>
                <div className="font-semibold">
                  审计日志写入失败，本单未入待审队列；非业务违规结论，禁止依据本结果放行
                </div>
              </div>
            </div>
          ) : null}
          {result.has_infra_llm_error ? (
            <div
              role="status"
              data-testid="infra-llm-error-banner"
              className="flex items-start gap-2 rounded-md border border-fuchsia-300 bg-fuchsia-50 p-3 text-xs text-fuchsia-950"
            >
              <ShieldAlert
                className="mt-0.5 h-4 w-4 shrink-0 text-fuchsia-700"
                strokeWidth={1.75}
              />
              <div>
                <div className="font-semibold">
                  AI 语义审查暂不可用，本单已安全转人工；非违规结论
                </div>
                <p className="mt-0.5 text-[11px] text-fuchsia-900/90">
                  基础设施异常已与业务违规彻底解耦，系统按 Fail-Closed
                  原则转人工复核。
                </p>
              </div>
            </div>
          ) : null}

          {/* Execution Summary & Zero-Token Short-Circuit */}
          <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-700">
                {isEngineering ? (
                  <>
                    <span className="inline-flex items-center gap-1">
                      <span className="text-slate-500">执行步数</span>
                      <strong
                        data-testid="result-steps"
                        className="font-mono-ag tabular-nums text-slate-900"
                      >
                        {result.trace.steps_executed} / 4
                      </strong>
                    </span>

                    <span className="inline-flex items-center gap-1">
                      <Clock
                        className="h-3.5 w-3.5 text-slate-400"
                        strokeWidth={1.75}
                      />
                      <strong
                        data-testid="result-latency"
                        className="font-mono-ag tabular-nums text-slate-900"
                      >
                        {formatLatencyMs(result.trace.latency_ms)}
                      </strong>
                    </span>
                  </>
                ) : null}

                {formatSnapshotAmount(result.raw_claim_snapshot) !== null ? (
                  <span className="inline-flex items-center gap-1">
                    <span className="text-slate-500">申报金额</span>
                    <strong
                      data-testid="result-snapshot-amount"
                      className="font-mono-ag tabular-nums text-slate-900"
                    >
                      {formatSnapshotAmount(result.raw_claim_snapshot)}
                    </strong>
                  </span>
                ) : null}
              </div>

              {!result.trace.llm_called ? (
                <span
                  data-testid="llm-skipped-badge"
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono-ag text-xs font-semibold text-emerald-800"
                >
                  <Zap className="h-3 w-3 text-emerald-700" strokeWidth={2} />
                  <span>LLM Skipped · 0 Token</span>
                </span>
              ) : null}
            </div>

            {isEngineering && result.trace.llm_usage ? (
              <div
                data-testid="llm-usage-metrics"
                className="grid grid-cols-2 gap-2 border-t border-slate-200 pt-2 text-[11px] sm:grid-cols-4"
              >
                <div>
                  <div className="text-slate-500">Prompt</div>
                  <div className="font-mono-ag font-semibold text-slate-900 tabular-nums">
                    {result.trace.llm_usage.prompt_tokens}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Completion</div>
                  <div className="font-mono-ag font-semibold text-slate-900 tabular-nums">
                    {result.trace.llm_usage.completion_tokens}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Cache Hit</div>
                  <div className="font-mono-ag font-semibold text-emerald-700 tabular-nums">
                    {result.trace.llm_usage.prompt_cache_hit_tokens}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Cache Miss</div>
                  <div className="font-mono-ag font-semibold text-slate-700 tabular-nums">
                    {result.trace.llm_usage.prompt_cache_miss_tokens}
                  </div>
                </div>
              </div>
            ) : null}
          </div>

          {/* Structured Alerts */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-800">
                结构化风险清单 (Alerts)
              </h3>
              <span className="font-mono-ag text-[11px] text-slate-500 tabular-nums">
                {result.trace.result.alerts.length} 条告警
              </span>
            </div>

            {result.trace.result.alerts.length === 0 ? (
              <div
                data-testid="alerts-empty"
                className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50/70 px-3 py-2.5 text-xs text-emerald-900"
              >
                <CheckCircle2
                  className="h-4 w-4 shrink-0 text-emerald-700"
                  strokeWidth={1.75}
                />
                <span>未检出违规风险告警，单据已满足合规要求。</span>
              </div>
            ) : (
              <ul data-testid="alerts-list" className="space-y-2">
                {result.trace.result.alerts.map((alert) => {
                  const clauseRef =
                    alert.canonical_clause_id ?? alert.policy_ref;
                  const formattedDiff = formatCurrency(alert.amount_diff);
                  const alertKey = `${alert.rule_id}|${clauseRef}|${alert.amount_diff}|${alert.message}`;
                  return (
                    <li
                      key={alertKey}
                      className="rounded-md border border-slate-200 bg-white p-3 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono-ag rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-800">
                            {alert.rule_id}
                          </span>
                          <PolicyChip
                            clauseRef={clauseRef}
                            validClauseIds={validClauseIds}
                            onSelect={onSelectClause}
                          />
                        </div>
                        <span className="font-mono-ag text-xs font-semibold text-slate-900 tabular-nums">
                          差额 {formattedDiff}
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

          {/* 3-Day Split-Invoice Sliding Window Chart (hidden when empty) */}
          <SplitWindowChart
            relatedClaims={result.related_claims_detail ?? []}
          />

          {/* Prompt Injection X-Ray Collapsible Drawer */}
          {result.sanitized_prompt_preview ? (
            <div className="rounded-md border border-slate-200 bg-[#F8FAFC]">
              <button
                type="button"
                data-testid="xray-toggle"
                aria-expanded={xrayExpanded}
                onClick={() => setXrayExpanded((prev) => !prev)}
                className="flex w-full cursor-pointer items-center justify-between px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Terminal
                    className="h-3.5 w-3.5 text-[#1E3A8A]"
                    strokeWidth={1.75}
                  />
                  <span>提示词注入攻防透视（Prompt Injection X-Ray）</span>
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
                    后端送入 LLM 前的 XML 边界转义快照（纯文本只读，零 HTML
                    解析）：
                  </div>
                  <pre
                    data-testid="xray-preview"
                    className="font-mono-ag max-h-64 overflow-auto whitespace-pre-wrap break-all text-[11px] leading-relaxed text-emerald-200"
                  >
                    {sanitizeDisplay(result.sanitized_prompt_preview)}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
