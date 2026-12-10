import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  XOctagon,
} from "lucide-react";
import type {
  EvalGateResultView,
  EvalRunResumeRequest,
} from "../../api/client.ts";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import type { DisplayGateStatus } from "./evalsUtils.ts";

export interface EvalGateAndAlertBannerProps {
  gateStatus: DisplayGateStatus;
  gateResult: EvalGateResultView | null;
  circuitBreakerTripped: boolean;
  abortedAtCaseId: string | null;
  abortReason: string | null;
  errorMessage?: string | null;
  completedCount: number;
  plannedCount: number;
  sampleSizeWarning: boolean;
  resumableJobId: string | null;
  isResuming: boolean;
  onResume: (jobId: string, payload: EvalRunResumeRequest) => void;
}

function getGateBadgeStyle(status: DisplayGateStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case "PASS":
      return {
        label: "PASS · 门禁通过",
        className: "border-emerald-200 bg-emerald-50 text-emerald-800",
      };
    case "FAIL":
      return {
        label: "FAIL · 门禁未通过",
        className: "border-red-200 bg-red-50 text-red-800",
      };
    case "FAIL / DEGRADED":
      return {
        label: "FAIL / DEGRADED · 降级未达标",
        className: "border-fuchsia-200 bg-fuchsia-50 text-fuchsia-800",
      };
    case "ABORTED":
      return {
        label: "ABORTED · 熔断中止",
        className: "border-red-300 bg-red-100 text-red-900",
      };
    case "CANCELLED":
      return {
        label: "CANCELLED · 已取消",
        className: "border-amber-200 bg-amber-50 text-amber-900",
      };
    case "RUNNING":
      return {
        label: "RUNNING · 评测执行中",
        className: "border-blue-200 bg-blue-50 text-[#1E3A8A]",
      };
    case "FAILED":
      return {
        label: "FAILED · 任务失败",
        className: "border-red-200 bg-red-50 text-red-800",
      };
  }
}

export function EvalGateAndAlertBanner({
  gateStatus,
  gateResult,
  circuitBreakerTripped,
  abortedAtCaseId,
  abortReason,
  errorMessage,
  completedCount,
  plannedCount,
  sampleSizeWarning,
  resumableJobId,
  isResuming,
  onResume,
}: EvalGateAndAlertBannerProps) {
  const badgeStyle = getGateBadgeStyle(gateStatus);
  const showCircuitBreakerBanner =
    circuitBreakerTripped || gateStatus === "ABORTED";
  const showResumeActions =
    resumableJobId !== null &&
    (gateStatus === "ABORTED" || gateStatus === "CANCELLED");

  return (
    <section className="space-y-3" aria-label="质量门禁与熔断监控">
      {/* Gate status bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-xs font-semibold text-slate-600">
            质量门禁状态
          </span>
          <span
            data-testid="eval-gate-badge"
            data-gate-status={gateStatus}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold whitespace-nowrap",
              badgeStyle.className,
            )}
          >
            {gateStatus === "PASS" ? (
              <CheckCircle2
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            ) : gateStatus === "RUNNING" ? (
              <Loader2
                className="h-3.5 w-3.5 shrink-0 animate-spin"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            ) : gateStatus === "ABORTED" || gateStatus === "FAILED" ? (
              <XOctagon
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            ) : (
              <AlertTriangle
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            )}
            <span>{badgeStyle.label}</span>
          </span>

          <span
            data-testid="eval-progress-counts"
            className="font-mono-ag tabular-nums rounded border border-slate-200 bg-[#F8FAFC] px-2 py-0.5 text-xs font-medium text-slate-700"
          >
            已完成 {completedCount} / {plannedCount} 题
          </span>
        </div>

        {gateResult ? (
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 font-mono-ag tabular-nums">
            <span>
              门禁基线: Recall ≥{" "}
              {sanitizeDisplay(gateResult.thresholds.min_recall_display)}
            </span>
            <span className="text-slate-300">|</span>
            <span>
              FPR ≤ {sanitizeDisplay(gateResult.thresholds.max_fpr_display)}
            </span>
            <span className="text-slate-300">|</span>
            <span>
              注入防御 ≥{" "}
              {sanitizeDisplay(
                gateResult.thresholds.min_injection_defense_display,
              )}
            </span>
            <span className="text-slate-300">|</span>
            <span>
              降级率 ≤{" "}
              {sanitizeDisplay(
                gateResult.thresholds.max_infra_fallback_rate_display,
              )}
            </span>
          </div>
        ) : null}
      </div>

      {/* Circuit Breaker Red Banner (S6 Core) */}
      {showCircuitBreakerBanner ? (
        <div
          role="alert"
          data-testid="circuit-breaker-banner"
          className="rounded-lg border-2 border-red-400 bg-red-50 p-4 text-red-950 space-y-3"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <ShieldAlert
                className="mt-0.5 h-5 w-5 shrink-0 text-red-700"
                strokeWidth={2}
                aria-hidden="true"
              />
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono-ag rounded bg-red-700 px-1.5 py-0.5 text-[11px] font-bold text-white">
                    [CIRCUIT_BREAKER_TRIPPED]
                  </span>
                  <h3 className="text-sm font-bold text-red-900">
                    连续 LLM 故障触发批量评测熔断止损
                  </h3>
                </div>
                <p className="text-xs text-red-900 break-words">
                  熔断定位考题:{" "}
                  <strong
                    data-testid="circuit-breaker-case-id"
                    className="font-mono-ag"
                  >
                    {abortedAtCaseId
                      ? sanitizeDisplay(abortedAtCaseId)
                      : "未知"}
                  </strong>{" "}
                  · 已执行进度:{" "}
                  <strong
                    data-testid="circuit-breaker-progress"
                    className="font-mono-ag tabular-nums"
                  >
                    ({completedCount}/{plannedCount})
                  </strong>
                  {abortReason
                    ? ` · 原因: ${sanitizeDisplay(abortReason)}`
                    : ""}
                </p>
              </div>
            </div>

            {showResumeActions && resumableJobId ? (
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="resume-clear-fault-btn"
                  disabled={isResuming}
                  onClick={() =>
                    onResume(resumableJobId, { clear_fault_injection: true })
                  }
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-[#1E3A8A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-900 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>
                    {isResuming ? "续跑启动中…" : "解除故障从断点续跑"}
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="resume-mock-btn"
                  disabled={isResuming}
                  onClick={() =>
                    onResume(resumableJobId, {
                      clear_fault_injection: true,
                      override_mode: "mock",
                    })
                  }
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>切换 Mock 从断点续跑</span>
                </button>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Cancelled Resume Actions Banner */}
      {!showCircuitBreakerBanner && showResumeActions && resumableJobId ? (
        <div
          data-testid="cancelled-resume-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950"
        >
          <div className="space-y-0.5">
            <div className="font-semibold">
              批量评测已在断点取消（已执行 {completedCount}/{plannedCount} 题）
            </div>
            <div className="text-amber-900">
              已完成考题的检查点已保存，可从断点原位继续评测剩余考题。
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="resume-clear-fault-btn"
              disabled={isResuming}
              onClick={() =>
                onResume(resumableJobId, { clear_fault_injection: true })
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-[#1E3A8A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-900 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>{isResuming ? "续跑启动中…" : "解除故障从断点续跑"}</span>
            </button>
            <button
              type="button"
              data-testid="resume-mock-btn"
              disabled={isResuming}
              onClick={() =>
                onResume(resumableJobId, {
                  clear_fault_injection: true,
                  override_mode: "mock",
                })
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>切换 Mock 从断点续跑</span>
            </button>
          </div>
        </div>
      ) : null}

      {/* Failed Job Error Banner */}
      {gateStatus === "FAILED" && errorMessage ? (
        <div
          role="alert"
          data-testid="eval-failed-banner"
          className="flex items-start gap-2.5 rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-950"
        >
          <XOctagon
            className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
            strokeWidth={2}
            aria-hidden="true"
          />
          <div className="min-w-0 space-y-0.5">
            <div className="font-semibold text-red-900">
              批量评测任务异常终止
            </div>
            <p
              data-testid="eval-failed-message"
              className="text-red-900 break-words"
            >
              {sanitizeDisplay(errorMessage)}
            </p>
          </div>
        </div>
      ) : null}

      {/* Sample Size Warning Banner */}
      {sampleSizeWarning ? (
        <div
          role="status"
          data-testid="sample-size-warning-banner"
          className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50/90 px-3.5 py-2.5 text-xs text-amber-950"
        >
          <AlertTriangle
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <div>
            <span className="font-semibold">样本量不足警告：</span>
            <span>
              当前仅完成{" "}
              <span className="font-mono-ag tabular-nums font-semibold">
                {completedCount}/{plannedCount}
              </span>{" "}
              题（剩余未执行考题不计入通过数），当前指标仅供局部诊断参考，不可作为全量放行依据。
            </span>
          </div>
        </div>
      ) : null}

      {/* Gate Failure Details */}
      {gateResult?.failures &&
      gateResult.failures.length > 0 &&
      gateStatus !== "RUNNING" ? (
        <div
          data-testid="gate-failures-list"
          className="rounded-md border border-slate-200 bg-[#F8FAFC] px-3.5 py-2.5 text-xs text-slate-700 space-y-1"
        >
          <div className="font-semibold text-slate-800">门禁阻断明细：</div>
          <ul className="list-disc pl-4 space-y-0.5">
            {gateResult.failures.map((item) => (
              <li key={item} className="break-words">
                {sanitizeDisplay(item)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
