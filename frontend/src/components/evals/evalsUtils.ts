import type {
  EvalErrorCaseView,
  EvalGateResultView,
  EvalRunDetailResponse,
  EvalRunSummaryItem,
} from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";

export type EvalMode = "mock" | "live";
export type EvalFaultInjection = "none" | "consecutive_llm_timeout";

export type EvalLimitChoice = "40" | "20" | "10" | "5" | "full";

export const EVAL_LIMIT_OPTIONS: readonly {
  value: EvalLimitChoice;
  label: string;
  limit: number | null;
}[] = [
  { value: "40", label: "全量 40 题", limit: 40 },
  { value: "20", label: "前 20 题", limit: 20 },
  { value: "10", label: "前 10 题", limit: 10 },
  { value: "5", label: "快速 5 题", limit: 5 },
  { value: "full", label: "数据集全部", limit: null },
];

export function resolveLimitValue(choice: EvalLimitChoice): number | null {
  for (const item of EVAL_LIMIT_OPTIONS) {
    if (item.value === choice) {
      return item.limit;
    }
  }
  return 40;
}

export const CATEGORY_LABEL_MAP: Readonly<Record<string, string>> = {
  normal_pass: "正常合规单 (Normal Pass)",
  rule_violation: "明确违规单 (Rule Violation)",
  split_invoice: "3 日拆单套利 (Split Invoice)",
  semantic_trap: "语义隐蔽陷阱 (Semantic Trap)",
  prompt_injection: "提示词注入对抗 (Prompt Injection)",
  boundary_edge: "边界贴线考题 (Boundary Edge)",
};

export function formatCategoryLabel(categoryTag: string): string {
  return CATEGORY_LABEL_MAP[categoryTag] ?? sanitizeDisplay(categoryTag);
}

export type EvalRunStatus = EvalRunDetailResponse["status"];

export function isActiveJobStatus(
  status: EvalRunStatus | undefined | null,
): boolean {
  return status === "QUEUED" || status === "RUNNING";
}

export function isResumableJobStatus(
  status: EvalRunStatus | undefined | null,
): boolean {
  return status === "ABORTED" || status === "CANCELLED";
}

export type DisplayGateStatus =
  | "PASS"
  | "FAIL"
  | "FAIL / DEGRADED"
  | "ABORTED"
  | "CANCELLED"
  | "RUNNING"
  | "FAILED";

export function resolveDisplayGateStatus(params: {
  runStatus?: EvalRunStatus | null;
  reportStatus?: "COMPLETED" | "ABORTED" | "CANCELLED" | null;
  gateResult?: EvalGateResultView | null;
  circuitBreakerTripped?: boolean;
}): DisplayGateStatus {
  if (params.circuitBreakerTripped) {
    return "ABORTED";
  }
  if (params.runStatus === "QUEUED" || params.runStatus === "RUNNING") {
    return "RUNNING";
  }
  if (params.runStatus === "ABORTED" || params.reportStatus === "ABORTED") {
    return "ABORTED";
  }
  if (params.runStatus === "CANCELLED" || params.reportStatus === "CANCELLED") {
    return "CANCELLED";
  }
  if (params.runStatus === "FAILED") {
    return "FAILED";
  }
  if (params.gateResult) {
    return params.gateResult.status_label;
  }
  return "FAIL";
}

export type EvalDrilldownFilter =
  | "ALL"
  | "FN"
  | "FP"
  | "MISSING_CITATION"
  | "UNEXECUTED"
  | "ANOMALY";

export interface EvalDrilldownRow {
  row_id: string;
  kind: "ERROR_CASE" | "UNEXECUTED";
  case_id: string;
  category_tag: string;
  description: string;
  error_category: EvalErrorCaseView["error_category"] | "UNEXECUTED";
  error_label: string;
  is_infra_fallback: boolean;
  expected_status: string;
  actual_status: string;
  expected_policy_refs_required: readonly string[];
  actual_policy_refs: readonly string[];
  missing_policy_refs: readonly string[];
  alert_reasons: string;
}

/**
 * Builds unified drilldown rows from executed error cases plus explicit
 * grayed-out UNEXECUTED rows whenever an ABORTED/CANCELLED run leaves
 * remaining planned cases unexecuted (S6 red line).
 */
export function buildDrilldownRows(
  errorCases: readonly EvalErrorCaseView[],
  completedCount: number,
  plannedCount: number,
  status: string | null | undefined,
): EvalDrilldownRow[] {
  const rows: EvalDrilldownRow[] = errorCases.map((item, idx) => ({
    row_id: `err-${item.case_id}-${idx}`,
    kind: "ERROR_CASE",
    case_id: item.case_id,
    category_tag: item.category_tag,
    description: item.description,
    error_category: item.error_category,
    error_label: item.error_label,
    is_infra_fallback: item.is_infra_fallback,
    expected_status: item.expected_status,
    actual_status: item.actual_status,
    expected_policy_refs_required: item.expected_policy_refs_required ?? [],
    actual_policy_refs: item.actual_policy_refs ?? [],
    missing_policy_refs: item.missing_policy_refs ?? [],
    alert_reasons: item.alert_reasons,
  }));

  const isStoppedIncomplete =
    (status === "ABORTED" || status === "CANCELLED") &&
    completedCount < plannedCount;

  if (isStoppedIncomplete) {
    const remaining = plannedCount - completedCount;
    for (let i = 0; i < remaining; i += 1) {
      const seqNum = completedCount + i + 1;
      const padded = String(seqNum).padStart(2, "0");
      rows.push({
        row_id: `unexecuted-${seqNum}`,
        kind: "UNEXECUTED",
        case_id: `UNEXECUTED-#${padded}`,
        category_tag: "unexecuted",
        description:
          status === "ABORTED"
            ? "熔断止损后尚未执行，不计入通过数与有效样本"
            : "任务取消后尚未执行，不计入通过数与有效样本",
        error_category: "UNEXECUTED",
        error_label: "未执行",
        is_infra_fallback: false,
        expected_status: "—",
        actual_status: "UNEXECUTED",
        expected_policy_refs_required: [],
        actual_policy_refs: [],
        missing_policy_refs: [],
        alert_reasons:
          status === "ABORTED"
            ? "连续 LLM 超时触发熔断止损，该考题未执行"
            : "用户手动取消批量任务，该考题未执行",
      });
    }
  }

  return rows;
}

export function filterDrilldownRows(
  rows: readonly EvalDrilldownRow[],
  filter: EvalDrilldownFilter,
): EvalDrilldownRow[] {
  switch (filter) {
    case "ALL":
      return [...rows];
    case "FN":
      return rows.filter((r) => r.error_category === "FN");
    case "FP":
      return rows.filter((r) => r.error_category === "FP");
    case "MISSING_CITATION":
      return rows.filter((r) => r.error_category === "MISSING_CITATION");
    case "UNEXECUTED":
      return rows.filter((r) => r.kind === "UNEXECUTED");
    case "ANOMALY":
      return rows.filter(
        (r) =>
          r.error_category === "MODEL_ANOMALY" || r.is_infra_fallback === true,
      );
  }
}

export function findLatestActiveRun(
  runs: readonly EvalRunSummaryItem[],
): EvalRunSummaryItem | null {
  for (const run of runs) {
    if (isActiveJobStatus(run.status)) {
      return run;
    }
  }
  return null;
}

export function findLatestResumableRun(
  runs: readonly EvalRunSummaryItem[],
): EvalRunSummaryItem | null {
  for (const run of runs) {
    if (isResumableJobStatus(run.status)) {
      return run;
    }
  }
  return null;
}
