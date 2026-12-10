import { useQueryClient } from "@tanstack/react-query";
import { BarChart3, FileJson, Play } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  EvalRunDetailResponse,
  EvalRunResumeRequest,
  EvalRunSummaryItem,
  EvalSseCircuitBreakerData,
} from "../api/client.ts";
import {
  useCancelEvalRun,
  useEvalReport,
  useEvalReports,
  useEvalRun,
  useEvalRuns,
  useResumeEvalRun,
  useStartEvalRun,
} from "../api/queries.ts";
import { isStreamAbortError } from "../api/sse.ts";
import { ErrorBanner } from "../components/ErrorBanner.tsx";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { EvalChartsSection } from "../components/evals/EvalChartsSection.tsx";
import { EvalControlBar } from "../components/evals/EvalControlBar.tsx";
import { EvalDualLedgerCards } from "../components/evals/EvalDualLedgerCards.tsx";
import { EvalErrorDrilldownTable } from "../components/evals/EvalErrorDrilldownTable.tsx";
import { EvalGateAndAlertBanner } from "../components/evals/EvalGateAndAlertBanner.tsx";
import {
  type EvalFaultInjection,
  type EvalLimitChoice,
  type EvalMode,
  findLatestActiveRun,
  findLatestResumableRun,
  isActiveJobStatus,
  isResumableJobStatus,
  resolveDisplayGateStatus,
  resolveLimitValue,
} from "../components/evals/evalsUtils.ts";
import { useWorkbench } from "../context/WorkbenchContext.tsx";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

function EvalsDashboardWorkspace() {
  const { client, systemStatus } = useWorkbench();
  const queryClient = useQueryClient();

  // Control bar form state
  const [mode, setMode] = useState<EvalMode>("mock");
  const [limitChoice, setLimitChoice] = useState<EvalLimitChoice>("40");
  const [faultInjection, setFaultInjection] =
    useState<EvalFaultInjection>("none");

  // Selection & live run state
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [liveJob, setLiveJob] = useState<EvalRunDetailResponse | null>(null);
  const [viewingLiveRun, setViewingLiveRun] = useState(false);
  const [circuitBreakerEvent, setCircuitBreakerEvent] =
    useState<EvalSseCircuitBreakerData | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [snapshotFallbackActive, setSnapshotFallbackActive] = useState(false);
  const [actionError, setActionError] = useState<unknown>(null);

  // Red Line 9: monotonic run ID & AbortController for Fetch-SSE lifecycle
  const streamRunIdRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const initializedRef = useRef(false);
  const liveJobRef = useRef<EvalRunDetailResponse | null>(null);
  liveJobRef.current = liveJob;

  const reportsQuery = useEvalReports(client);
  const runsQuery = useEvalRuns({ limit: 20 }, client);
  const reportQuery = useEvalReport(
    !viewingLiveRun && selectedReportId ? selectedReportId : undefined,
    client,
  );
  const runSnapshotQuery = useEvalRun(activeJobId ?? undefined, client, {
    enabled:
      Boolean(activeJobId) &&
      (snapshotFallbackActive || (viewingLiveRun && !sseConnected)),
    refetchInterval: snapshotFallbackActive ? 1500 : false,
  });

  const startMutation = useStartEvalRun(client);
  const cancelMutation = useCancelEvalRun(client);
  const resumeMutation = useResumeEvalRun(client);

  const reports = reportsQuery.data?.items ?? [];
  const runs = runsQuery.data?.items ?? [];

  const latestActiveRun = useMemo(() => findLatestActiveRun(runs), [runs]);
  const latestResumableRun = useMemo(
    () => findLatestResumableRun(runs),
    [runs],
  );

  const stopActiveStream = useCallback(() => {
    streamRunIdRef.current += 1;
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
    setSseConnected(false);
  }, []);

  const connectToJobStream = useCallback(
    (jobId: string) => {
      stopActiveStream();
      const myRunId = streamRunIdRef.current;
      const controller = new AbortController();
      abortControllerRef.current = controller;
      setSnapshotFallbackActive(false);
      setSseConnected(true);

      void client
        .streamEvalRunEvents(
          jobId,
          {
            onSnapshot: (data) => {
              if (streamRunIdRef.current !== myRunId) {
                return;
              }
              setLiveJob(data.job);
              if (data.job.status === "COMPLETED") {
                setCircuitBreakerEvent(null);
              }
            },
            onProgress: (data) => {
              if (streamRunIdRef.current !== myRunId) {
                return;
              }
              setLiveJob((prev) => {
                if (!prev || prev.job_id !== data.job_id) {
                  return prev;
                }
                return {
                  ...prev,
                  status: "RUNNING",
                  completed_count: data.completed_count,
                  planned_count: data.planned_count,
                  progress_bps: data.progress_bps,
                  progress_width_css: data.progress_width_css,
                  consecutive_llm_errors: data.consecutive_llm_errors,
                  sample_size_warning:
                    data.completed_count < data.planned_count,
                  latest_metrics: data.latest_metrics,
                };
              });
            },
            onCircuitBreaker: (data) => {
              if (streamRunIdRef.current !== myRunId) {
                return;
              }
              setCircuitBreakerEvent(data);
              setLiveJob((prev) => {
                if (!prev || prev.job_id !== data.job_id) {
                  return prev;
                }
                return {
                  ...prev,
                  status: "ABORTED",
                  aborted_at_case_id: data.aborted_at_case_id ?? null,
                  abort_reason: data.abort_reason,
                  completed_count: data.completed_count,
                  planned_count: data.planned_count,
                  report_id: data.report_id ?? prev.report_id,
                  sample_size_warning:
                    data.completed_count < data.planned_count,
                };
              });
            },
            onDone: (data) => {
              if (streamRunIdRef.current !== myRunId) {
                return;
              }
              setLiveJob(data.job);
              setSseConnected(false);
              setSnapshotFallbackActive(false);
              if (data.job.status === "COMPLETED") {
                setCircuitBreakerEvent(null);
              }
              void queryClient.invalidateQueries({
                queryKey: ["evals", "reports"],
              });
              void queryClient.invalidateQueries({
                queryKey: ["evals", "runs"],
              });
              if (data.job.report_id) {
                setSelectedReportId(data.job.report_id);
                setViewingLiveRun(false);
              }
            },
            onError: (err) => {
              if (streamRunIdRef.current !== myRunId) {
                return;
              }
              setActionError(err);
              setSseConnected(false);
              setSnapshotFallbackActive(true);
            },
          },
          { signal: controller.signal },
        )
        .catch((err: unknown) => {
          if (streamRunIdRef.current !== myRunId) {
            return;
          }
          setSseConnected(false);
          if (isStreamAbortError(err)) {
            return;
          }
          // Fall back to GET /api/v1/evals/runs/{job_id} snapshot polling
          setSnapshotFallbackActive(true);
        });
    },
    [client, queryClient, stopActiveStream],
  );

  // Unmount cleanup (Red Line 9)
  useEffect(() => {
    return () => {
      stopActiveStream();
    };
  }, [stopActiveStream]);

  // Initial recovery on page load / refresh
  useEffect(() => {
    if (initializedRef.current) {
      return;
    }
    if (reportsQuery.isPending || runsQuery.isPending) {
      return;
    }
    initializedRef.current = true;

    if (latestActiveRun) {
      setActiveJobId(latestActiveRun.job_id);
      setViewingLiveRun(true);
      connectToJobStream(latestActiveRun.job_id);
      return;
    }

    if (reports.length > 0 && reports[0]) {
      setSelectedReportId(reports[0].report_id);
      setViewingLiveRun(false);
      return;
    }

    if (latestResumableRun) {
      setActiveJobId(latestResumableRun.job_id);
      setViewingLiveRun(true);
    }
  }, [
    reportsQuery.isPending,
    runsQuery.isPending,
    latestActiveRun,
    latestResumableRun,
    reports,
    connectToJobStream,
  ]);

  // Sync snapshot fallback query into liveJob
  useEffect(() => {
    const snap = runSnapshotQuery.data;
    if (!snap || snap.job_id !== activeJobId) {
      return;
    }
    const currentLive = liveJobRef.current;
    if (
      currentLive &&
      currentLive.job_id === snap.job_id &&
      snap.resume_count < currentLive.resume_count
    ) {
      return;
    }

    setLiveJob((prev) => {
      if (prev && prev.job_id === snap.job_id) {
        if (snap.resume_count < prev.resume_count) {
          return prev;
        }
        if (snap.resume_count === prev.resume_count) {
          if (
            !isActiveJobStatus(prev.status) &&
            isActiveJobStatus(snap.status)
          ) {
            return prev;
          }
          if (
            isActiveJobStatus(prev.status) &&
            isActiveJobStatus(snap.status) &&
            prev.completed_count > snap.completed_count
          ) {
            return prev;
          }
        }
      }
      return snap;
    });

    if (!isActiveJobStatus(snap.status) && snapshotFallbackActive) {
      setSnapshotFallbackActive(false);
      if (snap.status === "COMPLETED") {
        setCircuitBreakerEvent(null);
      }
      void queryClient.invalidateQueries({ queryKey: ["evals", "reports"] });
      void queryClient.invalidateQueries({ queryKey: ["evals", "runs"] });
      if (snap.report_id) {
        setSelectedReportId(snap.report_id);
        setViewingLiveRun(false);
      }
    }
  }, [runSnapshotQuery.data, activeJobId, snapshotFallbackActive, queryClient]);

  const handleModeChange = (nextMode: EvalMode): void => {
    setMode(nextMode);
    if (nextMode === "live") {
      setFaultInjection("none");
    }
  };

  const handleStartRun = (overridePayload?: {
    mode: EvalMode;
    limit: number | null;
    fault_injection: EvalFaultInjection;
  }): void => {
    setActionError(null);
    setCircuitBreakerEvent(null);
    const payload = overridePayload ?? {
      mode,
      limit: resolveLimitValue(limitChoice),
      fault_injection: mode === "mock" ? faultInjection : "none",
    };

    startMutation.mutate(payload, {
      onSuccess: (job) => {
        setActiveJobId(job.job_id);
        setLiveJob(job);
        setViewingLiveRun(true);
        connectToJobStream(job.job_id);
      },
      onError: (err) => {
        setActionError(err);
      },
    });
  };

  const handleCancelRun = (): void => {
    if (!activeJobId) {
      return;
    }
    setActionError(null);
    cancelMutation.mutate(activeJobId, {
      onSuccess: (job) => {
        setLiveJob(job);
      },
      onError: (err) => {
        setActionError(err);
      },
    });
  };

  const handleResumeRun = (
    jobId: string,
    payload: EvalRunResumeRequest,
  ): void => {
    setActionError(null);
    setCircuitBreakerEvent(null);
    resumeMutation.mutate(
      { jobId, payload },
      {
        onSuccess: (job) => {
          setActiveJobId(job.job_id);
          setLiveJob(job);
          setViewingLiveRun(true);
          connectToJobStream(job.job_id);
        },
        onError: (err) => {
          setActionError(err);
        },
      },
    );
  };

  const handleSelectReport = (reportId: string): void => {
    stopActiveStream();
    setSnapshotFallbackActive(false);
    setSelectedReportId(reportId);
    setViewingLiveRun(false);
    setCircuitBreakerEvent(null);
  };

  const handleSwitchToLiveRun = (): void => {
    setViewingLiveRun(true);
    if (activeJobId && isActiveJobStatus(liveJob?.status)) {
      connectToJobStream(activeJobId);
    }
  };

  const handleSelectResumableRun = (job: EvalRunSummaryItem): void => {
    stopActiveStream();
    setActiveJobId(job.job_id);
    if (job.report_id) {
      setSelectedReportId(job.report_id);
      setViewingLiveRun(false);
    } else {
      setViewingLiveRun(true);
    }
  };

  // Determine the currently displayed view (live rolling metrics OR persisted report document)
  const activeReport = !viewingLiveRun ? (reportQuery.data ?? null) : null;
  const activeMetrics = viewingLiveRun
    ? (liveJob?.latest_metrics ?? null)
    : activeReport
      ? {
          gate_result: activeReport.gate_result,
          e2e_metrics: activeReport.e2e_metrics,
          model_valid_metrics: activeReport.model_valid_metrics,
          resilience: activeReport.resilience,
          categories: activeReport.categories ?? [],
          latency: activeReport.latency,
          economics: activeReport.economics,
        }
      : null;

  const displayedStatus = viewingLiveRun
    ? (liveJob?.status ?? null)
    : (activeReport?.status ?? null);

  const displayedCompletedCount = viewingLiveRun
    ? (liveJob?.completed_count ?? 0)
    : (activeReport?.completed_count ?? 0);

  const displayedPlannedCount = viewingLiveRun
    ? (liveJob?.planned_count ?? 0)
    : (activeReport?.planned_count ?? 0);

  const displayedSampleSizeWarning = viewingLiveRun
    ? Boolean(liveJob?.sample_size_warning)
    : Boolean(activeReport?.sample_size_warning);

  const displayedAbortedAtCaseId = viewingLiveRun
    ? (circuitBreakerEvent?.aborted_at_case_id ??
      liveJob?.aborted_at_case_id ??
      null)
    : (activeReport?.aborted_at_case_id ??
      circuitBreakerEvent?.aborted_at_case_id ??
      null);

  const displayedAbortReason = viewingLiveRun
    ? (circuitBreakerEvent?.abort_reason ?? liveJob?.abort_reason ?? null)
    : (circuitBreakerEvent?.abort_reason ??
      (activeReport?.status === "ABORTED"
        ? "连续 LLM 超时触发熔断止损"
        : null));

  const displayedCircuitBreakerTripped =
    Boolean(circuitBreakerEvent) ||
    displayedStatus === "ABORTED" ||
    activeReport?.gate_result.status_label === "ABORTED";

  // Resolve resumable job_id for the currently displayed view
  const resumableJobId = useMemo(() => {
    if (viewingLiveRun && liveJob && isResumableJobStatus(liveJob.status)) {
      return liveJob.job_id;
    }
    if (
      activeReport &&
      (activeReport.status === "ABORTED" ||
        activeReport.status === "CANCELLED") &&
      activeReport.job_id
    ) {
      const matched = runs.find((r) => r.job_id === activeReport.job_id);
      if (!matched || isResumableJobStatus(matched.status)) {
        return activeReport.job_id;
      }
    }
    if (
      activeReport &&
      (activeReport.status === "ABORTED" ||
        activeReport.status === "CANCELLED") &&
      liveJob &&
      liveJob.report_id === activeReport.report_id &&
      isResumableJobStatus(liveJob.status)
    ) {
      return liveJob.job_id;
    }
    return null;
  }, [viewingLiveRun, liveJob, activeReport, runs]);

  const gateStatus = resolveDisplayGateStatus({
    runStatus: viewingLiveRun ? liveJob?.status : null,
    reportStatus: !viewingLiveRun ? activeReport?.status : null,
    gateResult: activeMetrics?.gate_result ?? null,
    circuitBreakerTripped: displayedCircuitBreakerTripped,
  });

  const isInitialLoading = reportsQuery.isPending || runsQuery.isPending;
  const isReportFetching =
    !viewingLiveRun &&
    Boolean(selectedReportId) &&
    reportQuery.isPending &&
    reportQuery.fetchStatus === "fetching";

  const isEmptyState =
    !isInitialLoading &&
    reports.length === 0 &&
    !liveJob &&
    runs.length === 0 &&
    !reportsQuery.isError &&
    !runsQuery.isError;

  return (
    <div className="space-y-4">
      {/* Top Control Console */}
      <EvalControlBar
        mode={mode}
        onModeChange={handleModeChange}
        limitChoice={limitChoice}
        onLimitChoiceChange={setLimitChoice}
        faultInjection={faultInjection}
        onFaultInjectionChange={setFaultInjection}
        liveModeAvailable={Boolean(systemStatus?.live_mode_available)}
        isStarting={startMutation.isPending}
        isCancelling={cancelMutation.isPending}
        activeJob={liveJob}
        sseConnected={sseConnected}
        snapshotFallbackActive={snapshotFallbackActive}
        reports={reports}
        selectedReportId={selectedReportId}
        viewingLiveRun={viewingLiveRun}
        onSelectReport={handleSelectReport}
        onSwitchToLiveRun={handleSwitchToLiveRun}
        onStartRun={() => handleStartRun()}
        onCancelRun={handleCancelRun}
        latestResumableRun={latestResumableRun}
        onSelectResumableRun={handleSelectResumableRun}
      />

      {/* Errors */}
      {actionError ? <ErrorBanner error={actionError} /> : null}
      {reportsQuery.isError ? (
        <ErrorBanner
          error={reportsQuery.error}
          onRetry={() => {
            void reportsQuery.refetch();
          }}
        />
      ) : null}
      {runsQuery.isError ? (
        <ErrorBanner
          error={runsQuery.error}
          onRetry={() => {
            void runsQuery.refetch();
          }}
        />
      ) : null}
      {reportQuery.isError && !viewingLiveRun ? (
        <ErrorBanner
          error={reportQuery.error}
          onRetry={() => {
            void reportQuery.refetch();
          }}
        />
      ) : null}

      {/* S1 Empty State */}
      {isEmptyState ? (
        <section
          data-testid="evals-empty-state"
          className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center space-y-3"
        >
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full bg-blue-50 text-[#1E3A8A]">
            <BarChart3 className="h-5 w-5" strokeWidth={1.75} />
          </div>
          <h2 className="text-sm font-semibold text-slate-900">
            尚无评测报告 · 立即运行 Mock 评测
          </h2>
          <p className="mx-auto max-w-md text-xs text-slate-500">
            运行 40 题标准 Mock
            确定性评测（零外部费用），生成同源双口径账本、六大考区条形图与
            Prompt Caching 经济账报告。
          </p>
          <div className="pt-1">
            <button
              type="button"
              data-testid="empty-start-mock-btn"
              disabled={startMutation.isPending}
              onClick={() =>
                handleStartRun({
                  mode: "mock",
                  limit: 40,
                  fault_injection: "none",
                })
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-[#1E3A8A] px-4 py-2 text-xs font-semibold text-white hover:bg-blue-900 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>立即运行 Mock 评测</span>
            </button>
          </div>
        </section>
      ) : null}

      {/* Loading skeleton */}
      {isInitialLoading || isReportFetching ? (
        <div
          data-testid="evals-loading-state"
          className="rounded-lg border border-slate-200 bg-white p-6 text-center text-xs text-slate-500"
        >
          正在加载同源评测报告与任务快照…
        </div>
      ) : null}

      {/* Report Metadata Strip */}
      {activeReport && !viewingLiveRun ? (
        <div
          data-testid="active-report-meta"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-[#F8FAFC] px-3.5 py-2 text-[11px] text-slate-600"
        >
          <div className="flex flex-wrap items-center gap-2">
            <FileJson
              className="h-3.5 w-3.5 text-[#1E3A8A]"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span>报告 ID:</span>
            <strong
              data-testid="active-report-id"
              className="font-mono-ag text-slate-900"
            >
              {sanitizeDisplay(activeReport.report_id)}
            </strong>
            <span className="text-slate-300">|</span>
            <span>
              模式:{" "}
              <strong className="font-mono-ag uppercase text-slate-800">
                {activeReport.mode}
              </strong>
            </span>
            <span className="text-slate-300">|</span>
            <span>
              模型:{" "}
              <strong className="font-mono-ag text-slate-800">
                {sanitizeDisplay(activeReport.model_name)}
              </strong>
            </span>
            <span className="text-slate-300">|</span>
            <span>
              制度版本:{" "}
              <strong className="font-mono-ag text-slate-800">
                {sanitizeDisplay(activeReport.policy_version)}
              </strong>
            </span>
            {activeReport.resume_count > 0 ? (
              <>
                <span className="text-slate-300">|</span>
                <span className="rounded bg-blue-50 border border-blue-200 px-1.5 py-0.5 font-mono-ag text-[10px] font-semibold text-[#1E3A8A]">
                  断点续跑 ×{activeReport.resume_count}
                </span>
              </>
            ) : null}
          </div>
          <span className="font-mono-ag tabular-nums text-slate-500">
            完成于 {sanitizeDisplay(activeReport.finished_at_utc)}
          </span>
        </div>
      ) : null}

      {/* Main Dashboard Sections (shown whenever we have liveJob or activeReport) */}
      {!isEmptyState && (activeReport || liveJob) ? (
        <div className="space-y-4">
          {/* Section 2: Gate & Circuit Breaker Banner */}
          <EvalGateAndAlertBanner
            gateStatus={gateStatus}
            gateResult={activeMetrics?.gate_result ?? null}
            circuitBreakerTripped={displayedCircuitBreakerTripped}
            abortedAtCaseId={displayedAbortedAtCaseId}
            abortReason={displayedAbortReason}
            errorMessage={liveJob?.error_message ?? null}
            completedCount={displayedCompletedCount}
            plannedCount={displayedPlannedCount}
            sampleSizeWarning={displayedSampleSizeWarning}
            resumableJobId={resumableJobId}
            isResuming={resumeMutation.isPending}
            onResume={handleResumeRun}
          />

          {/* Section 3 & 4: Dual Ledger Cards & 3 Native SVG/CSS Charts */}
          {activeMetrics ? (
            <>
              <EvalDualLedgerCards
                e2eMetrics={activeMetrics.e2e_metrics}
                modelValidMetrics={activeMetrics.model_valid_metrics}
                resilience={activeMetrics.resilience}
                latency={activeMetrics.latency}
              />

              <EvalChartsSection
                e2eMetrics={activeMetrics.e2e_metrics}
                modelValidMetrics={activeMetrics.model_valid_metrics}
                categories={activeMetrics.categories ?? []}
                economics={activeMetrics.economics}
              />
            </>
          ) : null}

          {/* Section 5: Error & Unexecuted Cases Drilldown Table */}
          <EvalErrorDrilldownTable
            errorCases={activeReport?.error_cases ?? []}
            completedCount={displayedCompletedCount}
            plannedCount={displayedPlannedCount}
            status={displayedStatus}
          />
        </div>
      ) : null}
    </div>
  );
}

export function EvalsPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          批量与回测大盘 (Batch &amp; Evals Dashboard)
        </h1>
        <p className="text-xs text-slate-500">
          E2E vs. Model-Valid 双口径风控账本、连续故障熔断与断点续跑、Prompt
          Caching 经济账及错题明细钻取。
        </p>
      </div>

      <ErrorBoundary panelTitle="批量与回测大盘">
        <EvalsDashboardWorkspace />
      </ErrorBoundary>
    </div>
  );
}
