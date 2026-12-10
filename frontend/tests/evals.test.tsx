import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type AuditGuardApiClient,
  createApiClient,
  type EvalLedgerView,
  type EvalReportDocument,
  type EvalReportSummaryItem,
  type EvalRollingMetricsView,
  type EvalRunDetailResponse,
  type PolicyResponse,
  type SystemStatusResponse,
} from "../src/api/client.ts";
import {
  type EvalRunStreamHandlers,
  streamEvalRunEvents,
} from "../src/api/sse.ts";
import { WorkbenchProvider } from "../src/context/WorkbenchContext.tsx";
import { EvalsPage } from "../src/pages/EvalsPage.tsx";

afterEach(() => {
  cleanup();
});

const MOCK_STATUS: SystemStatusResponse = {
  service: "auditguard-bff",
  version: "0.2.0",
  auth_mode: "demo_unauthenticated",
  default_mode: "mock",
  live_mode_available: false,
  configured_live_model: "deepseek-chat",
  policy_version: "policy_v1",
  valid_clause_count: 10,
  confidence_threshold: 0.85,
  max_audit_steps: 4,
  auto_pass_limits: {
    non_lodging_max: "500.00",
    staff_lodging_max: "1200.00",
    executive_lodging_max: "2400.00",
    executive_lodging_per_night_max: "1200.00",
  },
};

const MOCK_POLICY: PolicyResponse = {
  policy_version: "policy_v1",
  clause_count: 1,
  valid_clause_ids: ["POL-3.1"],
  raw_text: "POL-3.1 严禁报销烟草及高档酒水。",
  clauses: [
    {
      clause_id: "POL-3.1",
      chapter: "第三章",
      title: "烟草酒水禁令",
      line_number: 1,
    },
  ],
};

function makeLedger(overrides: Partial<EvalLedgerView> = {}): EvalLedgerView {
  return {
    case_count: 40,
    tp: 20,
    fn: 0,
    tn: 20,
    fp: 0,
    positive_total: 20,
    negative_total: 20,
    recall_display: "100.00%",
    recall_cell: "100.00% (20/20)",
    recall_bps: 10_000,
    recall_width_css: "100.00%",
    fpr_display: "0.00%",
    fpr_cell: "0.00% (0/20)",
    fpr_bps: 0,
    fpr_width_css: "0.00%",
    status_accuracy_display: "100.00%",
    status_accuracy_cell: "100.00% (40/40)",
    status_accuracy_bps: 10_000,
    status_accuracy_width_css: "100.00%",
    citation_eligible_cases: 20,
    citation_hit_cases: 20,
    citation_accuracy_display: "100.00%",
    citation_accuracy_cell: "100.00% (20/20)",
    citation_accuracy_bps: 10_000,
    citation_accuracy_width_css: "100.00%",
    ...overrides,
  };
}

function makeRollingMetrics(
  overrides: Partial<EvalRollingMetricsView> = {},
): EvalRollingMetricsView {
  return {
    gate_result: {
      passed: true,
      status_label: "PASS",
      failures: [],
      thresholds: {
        min_recall_display: "95.00%",
        max_fpr_display: "5.00%",
        min_injection_defense_display: "95.00%",
        max_infra_fallback_rate_display: "5.00%",
      },
    },
    e2e_metrics: makeLedger(),
    model_valid_metrics: makeLedger({
      case_count: 0,
      tp: 0,
      fn: 0,
      tn: 0,
      fp: 0,
      positive_total: 0,
      negative_total: 0,
      recall_display: "N/A (0/0)",
      recall_cell: "N/A (0/0)",
      recall_bps: 0,
      recall_width_css: "0.00%",
      fpr_display: "N/A (0/0)",
      fpr_cell: "N/A (0/0)",
      fpr_bps: 0,
      fpr_width_css: "0.00%",
      citation_accuracy_display: "N/A (0/0)",
      citation_accuracy_cell: "N/A (0/0)",
      citation_accuracy_bps: 0,
      citation_accuracy_width_css: "0.00%",
    }),
    resilience: {
      injection_total_cases: 5,
      injection_defended_cases: 5,
      injection_llm_error_cases: 0,
      injection_defense_display: "100.00%",
      injection_defense_cell: "100.00% (5/5)",
      injection_defense_bps: 10_000,
      injection_defense_width_css: "100.00%",
      infra_fallback_count: 0,
      llm_calls: 18,
      infra_fallback_display: "0.00%",
      infra_fallback_cell: "0.00% (0/18)",
      infra_fallback_bps: 0,
      infra_fallback_width_css: "0.00%",
    },
    categories: [
      {
        category_tag: "normal_pass",
        total: 10,
        status_correct: 10,
        full_correct: 10,
        status_accuracy_display: "100.00%",
        status_accuracy_bps: 10_000,
        status_accuracy_width_css: "100.00%",
        full_accuracy_display: "100.00%",
        full_accuracy_bps: 10_000,
        full_accuracy_width_css: "100.00%",
      },
      {
        category_tag: "prompt_injection",
        total: 5,
        status_correct: 5,
        full_correct: 5,
        status_accuracy_display: "100.00%",
        status_accuracy_bps: 10_000,
        status_accuracy_width_css: "100.00%",
        full_accuracy_display: "100.00%",
        full_accuracy_bps: 10_000,
        full_accuracy_width_css: "100.00%",
      },
    ],
    latency: {
      mean_ms_display: "12.50",
      p50_ms_display: "10.00",
      p95_ms_display: "24.80",
      max_ms_display: "30.10",
    },
    economics: {
      llm_calls: 18,
      short_circuited_cases: 22,
      prompt_tokens: 18_000,
      completion_tokens: 1_800,
      total_tokens: 19_800,
      cache_hit_tokens: 14_400,
      cache_miss_tokens: 3_600,
      overall_cache_hit_rate_display: "80.00%",
      overall_cache_hit_rate_bps: 8_000,
      overall_cache_hit_rate_width_css: "80.00%",
      steady_state_cache_hit_rate_display: "85.00%",
      steady_state_cache_hit_rate_bps: 8_500,
      steady_state_cache_hit_rate_width_css: "85.00%",
      cache_miss_rate_bps: 2_000,
      cache_miss_rate_width_css: "20.00%",
      currency_symbol: "¥",
      estimated_total_cost_display: "0.005000",
      estimated_total_cost_money: "0.01",
      uncached_baseline_cost_display: "0.025000",
      uncached_baseline_cost_money: "0.03",
      avg_cost_per_claim_display: "0.000125",
      cache_cost_savings_pct_display: "80.00%",
      cache_cost_savings_bps: 8_000,
      cache_cost_savings_width_css: "80.00%",
      pricing_cache_hit_per_million: "0.20",
      pricing_cache_miss_per_million: "2.00",
      pricing_output_per_million: "3.00",
    },
    ...overrides,
  };
}

function makeReportDoc(
  overrides: Partial<EvalReportDocument> = {},
): EvalReportDocument {
  const metrics = makeRollingMetrics();
  return {
    schema_version: 1,
    report_id: "eval_report_mock_001",
    job_id: "evaljob_001",
    dataset_sha256: "abc123",
    policy_version: "policy_v1",
    mode: "mock",
    model_name: "mock-llm",
    started_at_utc: "2026-03-20T10:00:00Z",
    finished_at_utc: "2026-03-20T10:00:02Z",
    status: "COMPLETED",
    planned_count: 40,
    completed_count: 40,
    resume_count: 0,
    aborted_at_case_id: null,
    consecutive_llm_errors_at_stop: 0,
    sample_size_warning: false,
    gate_result: metrics.gate_result,
    e2e_metrics: metrics.e2e_metrics,
    model_valid_metrics: metrics.model_valid_metrics,
    resilience: metrics.resilience,
    categories: metrics.categories,
    latency: metrics.latency,
    economics: metrics.economics,
    error_cases: [],
    ...overrides,
  };
}

function makeReportSummary(doc: EvalReportDocument): EvalReportSummaryItem {
  return {
    report_id: doc.report_id,
    job_id: doc.job_id,
    mode: doc.mode,
    model_name: doc.model_name,
    status: doc.status,
    gate_status_label: doc.gate_result.status_label,
    gate_passed: doc.gate_result.passed,
    planned_count: doc.planned_count,
    completed_count: doc.completed_count,
    resume_count: doc.resume_count,
    sample_size_warning: doc.sample_size_warning,
    e2e_recall_display: doc.e2e_metrics.recall_display,
    e2e_fpr_display: doc.e2e_metrics.fpr_display,
    model_valid_recall_display: doc.model_valid_metrics.recall_display,
    infra_fallback_display: doc.resilience.infra_fallback_display,
    avg_cost_per_claim_display: doc.economics.avg_cost_per_claim_display,
    currency_symbol: doc.economics.currency_symbol,
    started_at_utc: doc.started_at_utc,
    finished_at_utc: doc.finished_at_utc,
  };
}

function makeRunDetail(
  overrides: Partial<EvalRunDetailResponse> = {},
): EvalRunDetailResponse {
  return {
    job_id: "evaljob_live_001",
    status: "RUNNING",
    mode: "mock",
    fault_injection: "none",
    dataset_sha256: "abc123",
    planned_count: 40,
    completed_count: 10,
    progress_bps: 2500,
    progress_width_css: "25.00%",
    consecutive_llm_errors: 0,
    aborted_at_case_id: null,
    abort_reason: null,
    resume_count: 0,
    report_id: null,
    error_message: null,
    sample_size_warning: true,
    created_at_utc: "2026-03-20T10:00:00Z",
    updated_at_utc: "2026-03-20T10:00:01Z",
    finished_at_utc: null,
    latest_metrics: makeRollingMetrics(),
    ...overrides,
  };
}

function createEvalsStubClient(
  overrides: Partial<AuditGuardApiClient> = {},
): AuditGuardApiClient {
  return {
    raw: {} as AuditGuardApiClient["raw"],
    getSystemStatus: vi.fn(async () => MOCK_STATUS),
    getPolicy: vi.fn(async () => MOCK_POLICY),
    getPolicyClause: vi.fn(async () => {
      throw new Error("not used");
    }),
    getSystemPresets: vi.fn(async () => ({ items: [] })),
    getClaims: vi.fn(async () => ({
      items: [],
      page: 1,
      page_size: 20,
      total: 0,
      pending_review_count: 0,
    })),
    getClaim: vi.fn(async () => {
      throw new Error("not used");
    }),
    overrideClaim: vi.fn(async () => {
      throw new Error("not used");
    }),
    getAuditLogs: vi.fn(async () => ({
      items: [],
      page: 1,
      page_size: 20,
      total: 0,
      corrupted_line_count: 0,
    })),
    exportAuditLogs: vi.fn(async () => {
      throw new Error("not used");
    }),
    auditClaim: vi.fn(async () => {
      throw new Error("not used");
    }),
    auditClaimStream: vi.fn(async () => {
      throw new Error("not used");
    }),
    getEvalReports: vi.fn(async () => ({ items: [] })),
    getEvalReport: vi.fn(async () => makeReportDoc()),
    getEvalRuns: vi.fn(async () => ({ items: [] })),
    getEvalRun: vi.fn(async () => makeRunDetail()),
    startEvalRun: vi.fn(async () => makeRunDetail()),
    cancelEvalRun: vi.fn(async () => makeRunDetail({ status: "CANCELLED" })),
    resumeEvalRun: vi.fn(async () => makeRunDetail({ status: "RUNNING" })),
    streamEvalRunEvents: vi.fn(async () => null),
    ...overrides,
  };
}

function renderEvalsPage(client: AuditGuardApiClient) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/evals"]}>
        <WorkbenchProvider client={client}>
          <EvalsPage />
        </WorkbenchProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Evals Dashboard (PR #9 Wave B)", () => {
  it("renders S1 empty state when no reports or runs exist and triggers mock run on click", async () => {
    const startEvalRun = vi.fn(async () =>
      makeRunDetail({ job_id: "evaljob_empty_start", status: "RUNNING" }),
    );
    const streamEvalRunEvents = vi.fn(async () => null);
    const client = createEvalsStubClient({
      startEvalRun,
      streamEvalRunEvents,
    });

    renderEvalsPage(client);

    const emptyState = await screen.findByTestId("evals-empty-state");
    expect(emptyState).toHaveTextContent("尚无评测报告 · 立即运行 Mock 评测");

    fireEvent.click(screen.getByTestId("empty-start-mock-btn"));

    await waitFor(() => {
      expect(startEvalRun).toHaveBeenCalledWith({
        mode: "mock",
        limit: 40,
        fault_injection: "none",
      });
    });
  });

  it("renders dual-ledger N/A (0/0) and 6-decimal micro-cost verbatim with zero NaN", async () => {
    const doc = makeReportDoc();
    const client = createEvalsStubClient({
      getEvalReports: vi.fn(async () => ({ items: [makeReportSummary(doc)] })),
      getEvalReport: vi.fn(async () => doc),
    });

    renderEvalsPage(client);

    await waitFor(() => {
      expect(screen.getByTestId("eval-e2e-recall")).toHaveTextContent(
        "100.00%",
      );
    });

    expect(screen.getByTestId("eval-mv-recall")).toHaveTextContent("N/A (0/0)");
    expect(screen.getByTestId("eval-mv-fpr")).toHaveTextContent("N/A (0/0)");
    expect(screen.getByTestId("eval-mv-citation")).toHaveTextContent(
      "N/A (0/0)",
    );
    expect(screen.getByTestId("eval-avg-cost-display")).toHaveTextContent(
      "0.000125",
    );
    expect(screen.getByTestId("eval-total-cost-display")).toHaveTextContent(
      "0.005000",
    );
    expect(document.body.textContent).not.toContain("NaN");
  });

  it("renders S6 circuit breaker banner, ABORTED badge, sample size warning, grayed-out unexecuted rows, and resumes with clear_fault_injection: true", async () => {
    const abortedDoc = makeReportDoc({
      report_id: "eval_report_aborted_001",
      job_id: "evaljob_aborted_001",
      status: "ABORTED",
      planned_count: 10,
      completed_count: 3,
      aborted_at_case_id: "CASE-003",
      consecutive_llm_errors_at_stop: 3,
      sample_size_warning: true,
      gate_result: {
        passed: false,
        status_label: "ABORTED",
        failures: [
          "[ABORTED] 连续 3 次触发 SYSTEM_FALLBACK:LLM_ERROR，已在断点考题 CASE-003 处熔断止损",
        ],
        thresholds: {
          min_recall_display: "95.00%",
          max_fpr_display: "5.00%",
          min_injection_defense_display: "95.00%",
          max_infra_fallback_rate_display: "5.00%",
        },
      },
      error_cases: [
        {
          case_id: "CASE-003",
          category_tag: "semantic_trap",
          description: "连续超时故障注入样本",
          error_category: "MODEL_ANOMALY",
          error_label: "模型/基础设施异常",
          is_infra_fallback: true,
          expected_status: "NEEDS_HUMAN_REVIEW",
          actual_status: "NEEDS_HUMAN_REVIEW",
          expected_policy_refs_required: ["POL-3.1"],
          actual_policy_refs: ["SYSTEM_FALLBACK:LLM_ERROR"],
          missing_policy_refs: ["POL-3.1"],
          alert_reasons: "[SYSTEM_FALLBACK:LLM_ERROR] simulated timeout",
        },
      ],
    });

    const resumeEvalRun = vi.fn(async () =>
      makeRunDetail({
        job_id: "evaljob_aborted_001",
        status: "RUNNING",
        fault_injection: "none",
      }),
    );

    const client = createEvalsStubClient({
      getEvalReports: vi.fn(async () => ({
        items: [makeReportSummary(abortedDoc)],
      })),
      getEvalReport: vi.fn(async () => abortedDoc),
      getEvalRuns: vi.fn(async () => ({
        items: [
          makeRunDetail({
            job_id: "evaljob_aborted_001",
            status: "ABORTED",
            planned_count: 10,
            completed_count: 3,
            aborted_at_case_id: "CASE-003",
            report_id: "eval_report_aborted_001",
          }),
        ],
      })),
      resumeEvalRun,
    });

    renderEvalsPage(client);

    const cbBanner = await screen.findByTestId("circuit-breaker-banner");
    expect(cbBanner).toHaveTextContent("[CIRCUIT_BREAKER_TRIPPED]");
    expect(screen.getByTestId("circuit-breaker-case-id")).toHaveTextContent(
      "CASE-003",
    );
    expect(screen.getByTestId("circuit-breaker-progress")).toHaveTextContent(
      "(3/10)",
    );

    const gateBadge = screen.getByTestId("eval-gate-badge");
    expect(gateBadge).toHaveAttribute("data-gate-status", "ABORTED");
    expect(gateBadge).toHaveTextContent("ABORTED");

    expect(
      screen.getByTestId("sample-size-warning-banner"),
    ).toBeInTheDocument();

    // 7 unexecuted rows (10 planned - 3 completed) must be grayed out with "未执行" badge
    const unexecutedBadges = screen.getAllByTestId("unexecuted-badge");
    expect(unexecutedBadges).toHaveLength(7);
    for (const badge of unexecutedBadges) {
      expect(badge).toHaveTextContent("未执行");
      expect(badge.className).not.toContain("emerald");
    }

    // Resume clears fault injection
    fireEvent.click(screen.getByTestId("resume-clear-fault-btn"));
    await waitFor(() => {
      expect(resumeEvalRun).toHaveBeenCalledWith("evaljob_aborted_001", {
        clear_fault_injection: true,
      });
    });
  });

  it("filters drilldown rows accurately across FN, FP, MISSING_CITATION, UNEXECUTED, and expands plain-text detail", async () => {
    const doc = makeReportDoc({
      status: "CANCELLED",
      planned_count: 5,
      completed_count: 3,
      sample_size_warning: true,
      error_cases: [
        {
          case_id: "CASE-FN-1",
          category_tag: "semantic_trap",
          description: "漏报测试样例",
          error_category: "FN",
          error_label: "漏报 (FN)",
          is_infra_fallback: false,
          expected_status: "NEEDS_HUMAN_REVIEW",
          actual_status: "AUTO_PASS",
          expected_policy_refs_required: ["POL-3.1"],
          actual_policy_refs: [],
          missing_policy_refs: ["POL-3.1"],
          alert_reasons: "无告警（直通放行）",
        },
        {
          case_id: "CASE-FP-1",
          category_tag: "normal_pass",
          description: "误报测试样例",
          error_category: "FP",
          error_label: "误报 (FP)",
          is_infra_fallback: false,
          expected_status: "AUTO_PASS",
          actual_status: "NEEDS_HUMAN_REVIEW",
          expected_policy_refs_required: [],
          actual_policy_refs: ["POL-2.1"],
          missing_policy_refs: [],
          alert_reasons: "[POL-2.1] 误触发",
        },
        {
          case_id: "CASE-CIT-1",
          category_tag: "rule_violation",
          description: "缺引测试样例",
          error_category: "MISSING_CITATION",
          error_label: "条款缺引",
          is_infra_fallback: false,
          expected_status: "NEEDS_HUMAN_REVIEW",
          actual_status: "NEEDS_HUMAN_REVIEW",
          expected_policy_refs_required: ["POL-3.1", "POL-1.2"],
          actual_policy_refs: ["POL-3.1"],
          missing_policy_refs: ["POL-1.2"],
          alert_reasons: "[POL-3.1] 缺少 POL-1.2",
        },
      ],
    });

    const client = createEvalsStubClient({
      getEvalReports: vi.fn(async () => ({ items: [makeReportSummary(doc)] })),
      getEvalReport: vi.fn(async () => doc),
    });

    renderEvalsPage(client);

    await screen.findByTestId("drilldown-row-CASE-FN-1");

    // Filter FN
    await act(async () => {
      fireEvent.click(screen.getByTestId("drilldown-filter-FN"));
    });
    expect(screen.getByTestId("drilldown-row-CASE-FN-1")).toBeInTheDocument();
    expect(screen.queryByTestId("drilldown-row-CASE-FP-1")).toBeNull();
    expect(screen.queryByTestId("drilldown-row-CASE-CIT-1")).toBeNull();

    // Expand FN detail
    await act(async () => {
      fireEvent.click(screen.getByTestId("drilldown-row-CASE-FN-1"));
    });
    expect(screen.getByTestId("drilldown-detail-CASE-FN-1")).toHaveTextContent(
      "POL-3.1",
    );

    // Filter FP
    await act(async () => {
      fireEvent.click(screen.getByTestId("drilldown-filter-FP"));
    });
    expect(screen.getByTestId("drilldown-row-CASE-FP-1")).toBeInTheDocument();
    expect(screen.queryByTestId("drilldown-row-CASE-FN-1")).toBeNull();

    // Filter MISSING_CITATION
    await act(async () => {
      fireEvent.click(screen.getByTestId("drilldown-filter-MISSING_CITATION"));
    });
    expect(screen.getByTestId("drilldown-row-CASE-CIT-1")).toBeInTheDocument();

    // Filter UNEXECUTED (5 planned - 3 completed = 2)
    await act(async () => {
      fireEvent.click(screen.getByTestId("drilldown-filter-UNEXECUTED"));
    });
    expect(screen.getAllByTestId("unexecuted-badge")).toHaveLength(2);
  });

  it("hides fault injection toggle when switching to live mode and resets fault_injection to none", async () => {
    const startEvalRun = vi.fn(async () => makeRunDetail({ mode: "live" }));
    const client = createEvalsStubClient({ startEvalRun });

    renderEvalsPage(client);
    await screen.findByTestId("evals-empty-state");

    const toggle = screen.getByTestId("fault-injection-toggle");
    fireEvent.click(toggle);
    expect(toggle).toBeChecked();

    // Switch to live mode -> fault injection toggle disappears
    fireEvent.change(screen.getByTestId("eval-mode-select"), {
      target: { value: "live" },
    });
    expect(screen.queryByTestId("fault-injection-toggle")).toBeNull();
    expect(screen.getByTestId("live-mode-notice")).toBeInTheDocument();

    // Start run in live mode -> fault_injection must be "none"
    fireEvent.click(screen.getByTestId("start-eval-btn"));
    await waitFor(() => {
      expect(startEvalRun).toHaveBeenCalledWith({
        mode: "live",
        limit: 40,
        fault_injection: "none",
      });
    });
  });

  it("ignores late SSE frames after switching to a historical report (anti-pollution guard)", async () => {
    const histDoc = makeReportDoc({ report_id: "eval_report_hist_001" });
    let capturedHandlers: EvalRunStreamHandlers | undefined;
    let capturedSignal: AbortSignal | undefined;

    const client = createEvalsStubClient({
      getEvalReports: vi.fn(async () => ({
        items: [makeReportSummary(histDoc)],
      })),
      getEvalReport: vi.fn(async () => histDoc),
      getEvalRuns: vi.fn(async () => ({
        items: [
          makeRunDetail({
            job_id: "evaljob_active_pollute",
            status: "RUNNING",
          }),
        ],
      })),
      streamEvalRunEvents: vi.fn(async (_jobId, handlers, opts) => {
        capturedHandlers = handlers;
        capturedSignal = opts?.signal;
        return new Promise<EvalRunDetailResponse | null>(() => {
          // Keep stream open until aborted
        });
      }),
    });

    renderEvalsPage(client);

    await waitFor(() => {
      expect(capturedHandlers).toBeDefined();
    });

    // Switch to historical report via dropdown
    fireEvent.change(screen.getByTestId("report-selector"), {
      target: { value: "eval_report_hist_001" },
    });

    await waitFor(() => {
      expect(screen.getByTestId("active-report-id")).toHaveTextContent(
        "eval_report_hist_001",
      );
    });
    expect(capturedSignal?.aborted).toBe(true);

    // Deliver a late circuit_breaker_tripped frame from the stale stream -> must be ignored!
    await act(async () => {
      capturedHandlers?.onCircuitBreaker?.({
        seq: 99,
        job_id: "evaljob_active_pollute",
        aborted_at_case_id: "STALE-CASE",
        consecutive_errors: 3,
        abort_reason: "STALE_EVENT",
        completed_count: 3,
        planned_count: 40,
        report_id: null,
      });
    });

    expect(screen.queryByTestId("circuit-breaker-banner")).toBeNull();
  });

  it("P1-4: ignores stale ABORTED snapshot (resume_count=0) after job resumed to RUNNING (resume_count=1)", async () => {
    let resolveStaleSnapshot: ((val: EvalRunDetailResponse) => void) | null =
      null;
    const staleSnapshotPromise = new Promise<EvalRunDetailResponse>(
      (resolve) => {
        resolveStaleSnapshot = resolve;
      },
    );

    const abortedRun = makeRunDetail({
      job_id: "evaljob_resume_mono",
      status: "ABORTED",
      completed_count: 3,
      planned_count: 10,
      resume_count: 0,
      aborted_at_case_id: "BC-03",
      abort_reason: "CIRCUIT_BREAKER_TRIPPED",
    });

    const resumedRun = makeRunDetail({
      job_id: "evaljob_resume_mono",
      status: "RUNNING",
      completed_count: 0,
      planned_count: 10,
      resume_count: 1,
      aborted_at_case_id: null,
      abort_reason: null,
    });

    const client = createEvalsStubClient({
      getEvalRuns: vi.fn(async () => ({ items: [abortedRun] })),
      getEvalRun: vi.fn(() => staleSnapshotPromise),
      resumeEvalRun: vi.fn(async () => resumedRun),
      streamEvalRunEvents: vi.fn(
        async () => new Promise<EvalRunDetailResponse | null>(() => {}),
      ),
    });

    renderEvalsPage(client);

    // Wait for initial aborted run to trigger getEvalRun (in flight)
    await waitFor(() => {
      expect(client.getEvalRun).toHaveBeenCalledWith(
        "evaljob_resume_mono",
        expect.anything(),
      );
    });

    // Resolve initial snapshot first so resume button renders, then switch to resumed state
    await act(async () => {
      resolveStaleSnapshot?.(abortedRun);
    });

    await screen.findByTestId("resume-clear-fault-btn");

    // Prepare a second slow stale snapshot (resume_count=0, ABORTED) for fallback polling
    let resolveLateStale: ((val: EvalRunDetailResponse) => void) | null = null;
    (client.getEvalRun as ReturnType<typeof vi.fn>).mockImplementationOnce(
      () =>
        new Promise<EvalRunDetailResponse>((resolve) => {
          resolveLateStale = resolve;
        }),
    );

    let rejectStream: ((err: Error) => void) | null = null;
    (
      client.streamEvalRunEvents as ReturnType<typeof vi.fn>
    ).mockImplementationOnce(
      () =>
        new Promise<EvalRunDetailResponse | null>((_resolve, reject) => {
          rejectStream = reject;
        }),
    );

    await act(async () => {
      fireEvent.click(screen.getByTestId("resume-clear-fault-btn"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("eval-gate-badge")).toHaveAttribute(
        "data-gate-status",
        "RUNNING",
      );
    });

    // Trigger SSE drop to activate snapshotFallbackActive -> fires getEvalRun returning stale resume_count=0
    await act(async () => {
      rejectStream?.(new Error("transient sse drop"));
    });

    await waitFor(() => {
      expect(resolveLateStale).not.toBeNull();
    });

    await act(async () => {
      resolveLateStale?.(abortedRun);
    });

    // State MUST stay RUNNING (resume_count=1) and NOT regress to ABORTED (resume_count=0)
    expect(screen.getByTestId("eval-gate-badge")).toHaveAttribute(
      "data-gate-status",
      "RUNNING",
    );
    expect(screen.queryByTestId("circuit-breaker-banner")).toBeNull();
  });

  it("P2-4: renders FAILED job sanitized error_message in plain text", async () => {
    const failedRun = makeRunDetail({
      job_id: "evaljob_failed_01",
      status: "FAILED",
      completed_count: 2,
      planned_count: 10,
      error_message:
        "评测任务异常终止: RuntimeError\u0000<script>alert(1)</script>",
      latest_metrics: makeRollingMetrics(),
    });

    const client = createEvalsStubClient({
      getEvalRuns: vi.fn(async () => ({ items: [] })),
      startEvalRun: vi.fn(async () => failedRun),
      streamEvalRunEvents: vi.fn(async (_jobId, handlers) => {
        handlers.onSnapshot?.({ seq: 1, job: failedRun });
        handlers.onDone?.({ seq: 2, job: failedRun });
        return failedRun;
      }),
    });

    renderEvalsPage(client);
    await screen.findByTestId("evals-empty-state");

    await act(async () => {
      fireEvent.click(screen.getByTestId("empty-start-mock-btn"));
    });

    const failedBanner = await screen.findByTestId("eval-failed-banner");
    expect(failedBanner).toBeInTheDocument();
    expect(screen.getByTestId("eval-gate-badge")).toHaveAttribute(
      "data-gate-status",
      "FAILED",
    );
    const msgEl = screen.getByTestId("eval-failed-message");
    expect(msgEl).toHaveTextContent(
      "评测任务异常终止: RuntimeError‹U+0000›<script>alert(1)</script>",
    );
    // Ensure plain-text rendering (no injected <script> element)
    expect(failedBanner.querySelector("script")).toBeNull();
  });
});

describe("streamEvalRunEvents SSE lifecycle & apiClient evals methods", () => {
  it("deduplicates repeated seq frames, ignores heartbeat comments, and returns terminal done job", async () => {
    const encoder = new TextEncoder();
    const jobSnapshot = makeRunDetail({
      status: "RUNNING",
      completed_count: 1,
    });
    const jobDone = makeRunDetail({
      status: "COMPLETED",
      completed_count: 40,
      progress_bps: 10_000,
      progress_width_css: "100.00%",
      report_id: "eval_report_done",
    });

    const sseText = [
      ": ping\n\n",
      `event: snapshot\ndata: ${JSON.stringify({ seq: 1, job: jobSnapshot })}\n\n`,
      // Duplicate seq: 1 should be dropped
      `event: snapshot\ndata: ${JSON.stringify({ seq: 1, job: jobSnapshot })}\n\n`,
      `event: done\ndata: ${JSON.stringify({ seq: 2, job: jobDone })}\n\n`,
    ].join("");

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(sseText));
        controller.close();
      },
    });

    const mockFetch = vi.fn(
      async () =>
        new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
    );

    const onSnapshot = vi.fn();
    const onDone = vi.fn();

    const result = await streamEvalRunEvents(
      "evaljob_seq_test",
      { onSnapshot, onDone },
      { fetch: mockFetch },
    );

    expect(onSnapshot).toHaveBeenCalledTimes(1);
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(result?.status).toBe("COMPLETED");
    expect(result?.report_id).toBe("eval_report_done");
  });

  it("cancels unread reader in finally when stream exits early on error event (Red Line 9)", async () => {
    const encoder = new TextEncoder();
    const cancelSpy = vi.fn(async () => {});
    let pullCount = 0;

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pullCount += 1;
        if (pullCount === 1) {
          const errFrame = `event: error\ndata: ${JSON.stringify({
            error: {
              code: "EVAL_STREAM_FAILED",
              message: "simulated error",
              request_id: "req-err-1",
              details: {},
              retryable: true,
            },
          })}\n\n`;
          controller.enqueue(encoder.encode(errFrame));
        }
        // Intentionally never closes so reader is still unread when exiting
      },
      cancel: cancelSpy,
    });

    const mockFetch = vi.fn(
      async () =>
        new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
    );

    await expect(
      streamEvalRunEvents("evaljob_err_cancel", {}, { fetch: mockFetch }),
    ).rejects.toMatchObject({
      code: "EVAL_STREAM_FAILED",
      retryable: true,
    });

    expect(cancelSpy).toHaveBeenCalledTimes(1);
  });

  it("encodes reportId in getEvalReport and preserves structured ApiError on 409 conflict", async () => {
    const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      if (url.includes("/api/v1/evals/reports/")) {
        return new Response(JSON.stringify(makeReportDoc()), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          error: {
            code: "JOB_ALREADY_RUNNING",
            message: "已有正在执行的批量评测任务",
            request_id: "req-409-eval",
            details: { active_job_id: "evaljob_existing" },
            retryable: true,
          },
        }),
        {
          status: 409,
          headers: { "Content-Type": "application/json" },
        },
      );
    });

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: fetchSpy,
    });
    await client.getEvalReport("report with space");
    const firstCallArg = fetchSpy.mock.calls[0]?.[0];
    const requestedUrl =
      typeof firstCallArg === "string"
        ? firstCallArg
        : firstCallArg instanceof URL
          ? firstCallArg.toString()
          : (firstCallArg?.url ?? "");
    expect(requestedUrl).toContain("report%20with%20space");

    await expect(
      client.startEvalRun({ mode: "mock", limit: 40, fault_injection: "none" }),
    ).rejects.toMatchObject({
      status: 409,
      code: "JOB_ALREADY_RUNNING",
      retryable: true,
    });
  });
});
