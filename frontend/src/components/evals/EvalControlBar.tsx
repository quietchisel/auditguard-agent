import {
  AlertTriangle,
  History,
  Loader2,
  Play,
  Radio,
  Square,
} from "lucide-react";
import type {
  EvalReportSummaryItem,
  EvalRunDetailResponse,
  EvalRunSummaryItem,
} from "../../api/client.ts";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import {
  EVAL_LIMIT_OPTIONS,
  type EvalFaultInjection,
  type EvalLimitChoice,
  type EvalMode,
  isActiveJobStatus,
} from "./evalsUtils.ts";

export interface EvalControlBarProps {
  mode: EvalMode;
  onModeChange: (mode: EvalMode) => void;
  limitChoice: EvalLimitChoice;
  onLimitChoiceChange: (choice: EvalLimitChoice) => void;
  faultInjection: EvalFaultInjection;
  onFaultInjectionChange: (fault: EvalFaultInjection) => void;
  liveModeAvailable: boolean;
  isStarting: boolean;
  isCancelling: boolean;
  activeJob: EvalRunDetailResponse | null;
  sseConnected: boolean;
  snapshotFallbackActive: boolean;
  reports: readonly EvalReportSummaryItem[];
  selectedReportId: string | null;
  viewingLiveRun: boolean;
  onSelectReport: (reportId: string) => void;
  onSwitchToLiveRun: () => void;
  onStartRun: () => void;
  onCancelRun: () => void;
  latestResumableRun: EvalRunSummaryItem | null;
  onSelectResumableRun: (job: EvalRunSummaryItem) => void;
}

export function EvalControlBar({
  mode,
  onModeChange,
  limitChoice,
  onLimitChoiceChange,
  faultInjection,
  onFaultInjectionChange,
  liveModeAvailable,
  isStarting,
  isCancelling,
  activeJob,
  sseConnected,
  snapshotFallbackActive,
  reports,
  selectedReportId,
  viewingLiveRun,
  onSelectReport,
  onSwitchToLiveRun,
  onStartRun,
  onCancelRun,
  latestResumableRun,
  onSelectResumableRun,
}: EvalControlBarProps) {
  const isRunning = isActiveJobStatus(activeJob?.status);
  const disableStart = isRunning || isStarting;

  return (
    <section
      data-testid="eval-control-bar"
      className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
      aria-label="批量评测控制台"
    >
      <div className="flex flex-wrap items-end justify-between gap-3">
        {/* Left: Mode, Limit, Fault Injection */}
        <div className="flex flex-wrap items-end gap-3">
          {/* Execution Mode */}
          <div className="space-y-1">
            <label
              htmlFor="eval-mode-select"
              className="block text-[11px] font-semibold text-slate-600"
            >
              执行模式
            </label>
            <select
              id="eval-mode-select"
              data-testid="eval-mode-select"
              value={mode}
              disabled={isRunning}
              onChange={(e) => {
                const nextMode: EvalMode =
                  e.target.value === "live" ? "live" : "mock";
                onModeChange(nextMode);
              }}
              className="h-8 rounded-md border border-slate-300 bg-white px-2.5 text-xs font-medium text-slate-800 focus:border-[#1E3A8A] focus:outline-none disabled:opacity-60"
            >
              <option value="mock">Mock 确定性仿真（零成本）</option>
              <option value="live">Live 真实大模型调用</option>
            </select>
          </div>

          {/* Case Limit */}
          <div className="space-y-1">
            <label
              htmlFor="eval-limit-select"
              className="block text-[11px] font-semibold text-slate-600"
            >
              评测题量
            </label>
            <select
              id="eval-limit-select"
              data-testid="eval-limit-select"
              value={limitChoice}
              disabled={isRunning}
              onChange={(e) => {
                const val = e.target.value as EvalLimitChoice;
                onLimitChoiceChange(val);
              }}
              className="h-8 rounded-md border border-slate-300 bg-white px-2.5 text-xs font-medium text-slate-800 focus:border-[#1E3A8A] focus:outline-none disabled:opacity-60"
            >
              {EVAL_LIMIT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          {/* Fault Injection Toggle: visible ONLY in mock mode */}
          {mode === "mock" ? (
            <label
              data-testid="fault-injection-label"
              className="inline-flex h-8 cursor-pointer items-center gap-2 rounded-md border border-amber-200 bg-amber-50/70 px-2.5 text-xs font-medium text-amber-950 select-none"
            >
              <input
                type="checkbox"
                data-testid="fault-injection-toggle"
                disabled={isRunning}
                checked={faultInjection === "consecutive_llm_timeout"}
                onChange={(e) => {
                  onFaultInjectionChange(
                    e.target.checked ? "consecutive_llm_timeout" : "none",
                  );
                }}
                className="h-3.5 w-3.5 rounded border-amber-400 accent-red-700"
              />
              <span>故障注入演练（连续 3 次 LLM 超时）</span>
            </label>
          ) : null}
        </div>

        {/* Right: Actions & History Selector */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="start-eval-btn"
            disabled={disableStart}
            onClick={onStartRun}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md bg-[#1E3A8A] px-3 text-xs font-semibold text-white hover:bg-blue-900 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isStarting || isRunning ? (
              <Loader2
                className="h-3.5 w-3.5 animate-spin"
                strokeWidth={1.75}
              />
            ) : (
              <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
            <span>{isRunning ? "评测运行中…" : "运行评测"}</span>
          </button>

          {isRunning ? (
            <button
              type="button"
              data-testid="cancel-eval-btn"
              disabled={isCancelling}
              onClick={onCancelRun}
              className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-3 text-xs font-semibold text-red-800 hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Square className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>{isCancelling ? "正在取消…" : "安全取消"}</span>
            </button>
          ) : null}

          {reports.length > 0 ? (
            <div className="inline-flex items-center gap-1.5 pl-1">
              <History
                className="h-3.5 w-3.5 text-slate-500"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <select
                aria-label="切换历史评测报告"
                data-testid="report-selector"
                value={viewingLiveRun ? "__live__" : (selectedReportId ?? "")}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val === "__live__") {
                    onSwitchToLiveRun();
                  } else if (val) {
                    onSelectReport(val);
                  }
                }}
                className="h-8 max-w-[260px] rounded-md border border-slate-300 bg-white px-2 text-xs text-slate-800 font-mono-ag focus:border-[#1E3A8A] focus:outline-none"
              >
                {activeJob ? (
                  <option value="__live__">
                    [实时任务] {sanitizeDisplay(activeJob.job_id)} (
                    {activeJob.status})
                  </option>
                ) : null}
                {reports.map((rep) => (
                  <option key={rep.report_id} value={rep.report_id}>
                    {sanitizeDisplay(rep.report_id)} · {rep.mode.toUpperCase()}{" "}
                    · {rep.gate_status_label} ({rep.completed_count}/
                    {rep.planned_count})
                  </option>
                ))}
              </select>
            </div>
          ) : null}
        </div>
      </div>

      {/* Live Mode Quota & API Key Notice */}
      {mode === "live" ? (
        <div
          data-testid="live-mode-notice"
          className={cn(
            "flex items-start gap-2 rounded-md border px-3 py-2 text-xs",
            liveModeAvailable
              ? "border-blue-200 bg-blue-50/70 text-blue-950"
              : "border-amber-200 bg-amber-50 text-amber-950",
          )}
        >
          <AlertTriangle
            className="mt-0.5 h-3.5 w-3.5 shrink-0"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <span>
            Live 模式依赖服务端已配置的 LLM API Key
            与本地小时调用配额；真实模型调用会产生外部 Token 费用，且 Live
            模式严禁启用故障注入。
            {!liveModeAvailable
              ? "（当前服务端未检测到可用 Live API Key）"
              : ""}
          </span>
        </div>
      ) : null}

      {/* Active Job Progress Bar */}
      {activeJob && (isRunning || viewingLiveRun) ? (
        <div
          data-testid="eval-progress-panel"
          className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Radio
                className={cn(
                  "h-3.5 w-3.5",
                  isRunning
                    ? "text-emerald-600 animate-pulse"
                    : "text-slate-400",
                )}
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span className="font-semibold text-slate-800">当前任务:</span>
              <span
                data-testid="active-job-id"
                className="font-mono-ag rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px] text-slate-800"
              >
                {sanitizeDisplay(activeJob.job_id)}
              </span>
              <span className="font-mono-ag text-[11px] text-slate-500">
                [{activeJob.status}]
              </span>
              {sseConnected ? (
                <span className="rounded bg-emerald-50 border border-emerald-200 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
                  SSE 实时连接
                </span>
              ) : snapshotFallbackActive ? (
                <span className="rounded bg-amber-50 border border-amber-200 px-1.5 py-0.5 text-[10px] font-medium text-amber-800">
                  快照轮询兜底
                </span>
              ) : null}
            </div>
            <span
              data-testid="active-job-progress-text"
              className="font-mono-ag tabular-nums font-semibold text-slate-900"
            >
              ({activeJob.completed_count}/{activeJob.planned_count}) ·{" "}
              {sanitizeDisplay(activeJob.progress_width_css)}
            </span>
          </div>

          <div className="h-2 w-full rounded bg-slate-200 overflow-hidden">
            <div
              data-testid="active-job-progress-bar"
              style={{ width: activeJob.progress_width_css }}
              className={cn(
                "h-full rounded transition-all",
                activeJob.status === "ABORTED"
                  ? "bg-red-600"
                  : activeJob.status === "CANCELLED"
                    ? "bg-amber-500"
                    : "bg-[#1E3A8A]",
              )}
            />
          </div>
        </div>
      ) : null}

      {/* Resumable interrupted job hint if user is browsing another report */}
      {!isRunning &&
      latestResumableRun &&
      activeJob?.job_id !== latestResumableRun.job_id ? (
        <div
          data-testid="resumable-run-hint"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-950"
        >
          <span>
            检测到近期中断任务{" "}
            <strong className="font-mono-ag">
              {sanitizeDisplay(latestResumableRun.job_id)}
            </strong>{" "}
            ({latestResumableRun.status} · {latestResumableRun.completed_count}/
            {latestResumableRun.planned_count})，支持从断点续跑。
          </span>
          <button
            type="button"
            onClick={() => onSelectResumableRun(latestResumableRun)}
            className="cursor-pointer rounded border border-amber-300 bg-white px-2 py-0.5 text-xs font-semibold text-amber-900 hover:bg-amber-100"
          >
            定位并恢复
          </button>
        </div>
      ) : null}
    </section>
  );
}
