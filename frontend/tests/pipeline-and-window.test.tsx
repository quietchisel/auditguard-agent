import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { RelatedClaimDetail } from "../src/api/client.ts";
import {
  applyStepUpdate,
  createInitialPipelineSteps,
  type PipelineStepView,
} from "../src/api/sse.ts";
import {
  AuditPipelineSteps,
  formatStepLatency,
} from "../src/components/sandbox/AuditPipelineSteps.tsx";
import { SplitWindowChart } from "../src/components/sandbox/SplitWindowChart.tsx";

describe("AuditPipelineSteps", () => {
  it("renders normal 4-step progression with latency formatting and sandbox summary", () => {
    let steps: PipelineStepView[] = createInitialPipelineSteps();
    steps = applyStepUpdate(steps, {
      step_index: 1,
      step_code: "RULE_0",
      status: "PASSED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "契约清洗通过",
    });
    steps = applyStepUpdate(steps, {
      step_index: 2,
      step_code: "DETERMINISTIC_RULES",
      status: "PASSED",
      latency_ms: 2,
      alerts_count: 0,
      llm_called: false,
      summary: "确定性硬规则全部通过",
    });
    steps = applyStepUpdate(steps, {
      step_index: 3,
      step_code: "RULE_C_LLM",
      status: "ALERT",
      latency_ms: 1250,
      alerts_count: 1,
      llm_called: true,
      summary: "命中负面清单酒水告警",
    });
    steps = applyStepUpdate(steps, {
      step_index: 4,
      step_code: "AUDIT_LOG_FSYNC",
      status: "PASSED",
      latency_ms: 1,
      alerts_count: 0,
      llm_called: false,
      summary: "沙盒内存记录（未落盘主账本）",
    });

    render(<AuditPipelineSteps steps={steps} isStreaming={false} />);

    expect(screen.getByTestId("pipeline-step-RULE_0")).toHaveAttribute(
      "data-step-status",
      "PASSED",
    );
    expect(screen.getByTestId("pipeline-latency-RULE_0")).toHaveTextContent(
      "<1 ms",
    );
    expect(screen.getByTestId("pipeline-step-RULE_C_LLM")).toHaveAttribute(
      "data-step-status",
      "ALERT",
    );
    expect(screen.getByTestId("pipeline-latency-RULE_C_LLM")).toHaveTextContent(
      "1250 ms (1.25s)",
    );
    expect(
      screen.getByTestId("pipeline-summary-AUDIT_LOG_FSYNC"),
    ).toHaveTextContent("沙盒内存记录（未落盘主账本）");
    expect(screen.queryByTestId("zero-token-bypass-badge")).toBeNull();
  });

  it("renders zero-token short-circuit bypass track when Rule 0 alerts and Steps 2 & 3 are SHORT_CIRCUITED", () => {
    let steps = createInitialPipelineSteps();
    steps = applyStepUpdate(steps, {
      step_index: 1,
      step_code: "RULE_0",
      status: "ALERT",
      latency_ms: 0,
      alerts_count: 1,
      llm_called: false,
      summary: "金额为负数且缺少必填字段，触发零 Token 短路",
    });
    steps = applyStepUpdate(steps, {
      step_index: 2,
      step_code: "DETERMINISTIC_RULES",
      status: "SHORT_CIRCUITED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "因 Rule 0 短路跳过",
    });
    steps = applyStepUpdate(steps, {
      step_index: 3,
      step_code: "RULE_C_LLM",
      status: "SHORT_CIRCUITED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "因 Rule 0 短路跳过（0 Token）",
    });
    steps = applyStepUpdate(steps, {
      step_index: 4,
      step_code: "AUDIT_LOG_FSYNC",
      status: "PASSED",
      latency_ms: 1,
      alerts_count: 0,
      llm_called: false,
      summary: "已写入审计日志",
    });

    render(<AuditPipelineSteps steps={steps} isStreaming={false} />);

    expect(screen.getByTestId("zero-token-bypass-badge")).toHaveTextContent(
      "零 Token 拦截",
    );
    expect(screen.getByTestId("zero-token-bypass-track")).toBeInTheDocument();
    expect(
      screen.getByTestId("pipeline-step-DETERMINISTIC_RULES"),
    ).toHaveAttribute("data-step-status", "SHORT_CIRCUITED");
    expect(screen.getByTestId("pipeline-step-RULE_C_LLM")).toHaveAttribute(
      "data-step-status",
      "SHORT_CIRCUITED",
    );
  });

  it("renders deterministic-only LLM bypass badge when only Step 3 is SHORT_CIRCUITED", () => {
    let steps = createInitialPipelineSteps();
    steps = applyStepUpdate(steps, {
      step_index: 1,
      step_code: "RULE_0",
      status: "PASSED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "契约清洗通过",
    });
    steps = applyStepUpdate(steps, {
      step_index: 2,
      step_code: "DETERMINISTIC_RULES",
      status: "ALERT",
      latency_ms: 1,
      alerts_count: 1,
      llm_called: false,
      summary: "命中 Rule A 住宿超标",
    });
    steps = applyStepUpdate(steps, {
      step_index: 3,
      step_code: "RULE_C_LLM",
      status: "SHORT_CIRCUITED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "确定性规则已命中，跳过 LLM",
    });

    render(<AuditPipelineSteps steps={steps} isStreaming={false} />);

    expect(screen.getByTestId("deterministic-bypass-badge")).toHaveTextContent(
      "跳过 LLM (0 Token)",
    );
    expect(screen.queryByTestId("zero-token-bypass-track")).toBeNull();
  });

  it("P2-1: formats millisecond latencies to accurate centiseconds without 10x shift or overflow", () => {
    expect(formatStepLatency(null)).toBeNull();
    expect(formatStepLatency(0)).toBe("<1 ms");
    expect(formatStepLatency(994)).toBe("994 ms");
    expect(formatStepLatency(999.9)).toBe("999.9 ms (1.00s)");
    expect(formatStepLatency(1005.67)).toBe("1005.67 ms (1.01s)");
    expect(formatStepLatency(1050.5)).toBe("1050.5 ms (1.05s)");
    expect(formatStepLatency(1250)).toBe("1250 ms (1.25s)");
  });
});

describe("SplitWindowChart", () => {
  it("renders nothing when relatedClaims is empty", () => {
    const { container } = render(<SplitWindowChart relatedClaims={[]} />);
    expect(container.firstChild).toBeNull();
  });

  it("highlights target claim, triggered 3-day window claims, and exact fixed-point total vs ¥2,000.00 threshold", () => {
    const relatedClaims: RelatedClaimDetail[] = [
      {
        claim_id: "CLM-H1",
        employee_id: "EMP-201",
        claim_date: "2026-03-10",
        merchant: "老北京涮肉馆",
        amount: "850.50",
        category: "业务招待",
        purpose: "客户午餐",
        is_target: false,
        in_triggered_window: true,
      },
      {
        claim_id: "CLM-H2",
        employee_id: "EMP-201",
        claim_date: "2026-03-11",
        merchant: "老北京涮肉馆",
        amount: "760.25",
        category: "业务招待",
        purpose: "客户晚餐",
        is_target: false,
        in_triggered_window: true,
      },
      {
        claim_id: "CLM-TARGET",
        employee_id: "EMP-201",
        claim_date: "2026-03-12",
        merchant: "老北京涮肉馆",
        amount: "690.25",
        category: "业务招待",
        purpose: "客户答谢宴",
        is_target: true,
        in_triggered_window: true,
      },
      {
        claim_id: "CLM-OUTSIDE",
        employee_id: "EMP-201",
        claim_date: "2026-03-01",
        merchant: "老北京涮肉馆",
        amount: "500.00",
        category: "业务招待",
        purpose: "月初接待",
        is_target: false,
        in_triggered_window: false,
      },
    ];

    render(<SplitWindowChart relatedClaims={relatedClaims} />);

    // 850.50 + 760.25 + 690.25 = 2301.00 (excludes 500.00 outside window)
    expect(screen.getByTestId("split-window-total")).toHaveTextContent(
      "¥2,301.00",
    );
    expect(screen.getByTestId("split-window-threshold")).toHaveTextContent(
      "¥2,000.00",
    );
    expect(screen.getByTestId("split-window-excess-badge")).toHaveTextContent(
      "超出 ¥301.00",
    );

    const targetRow = screen.getByTestId("split-claim-CLM-TARGET");
    expect(targetRow).toHaveAttribute("data-is-target", "true");
    expect(targetRow).toHaveAttribute("data-in-window", "true");
    expect(targetRow).toHaveTextContent("当前目标单");
    expect(targetRow).toHaveTextContent("¥690.25");

    const histRow = screen.getByTestId("split-claim-CLM-H1");
    expect(histRow).toHaveAttribute("data-is-target", "false");
    expect(histRow).toHaveAttribute("data-in-window", "true");
    expect(histRow).toHaveTextContent("历史关联单");

    const outsideRow = screen.getByTestId("split-claim-CLM-OUTSIDE");
    expect(outsideRow).toHaveAttribute("data-in-window", "false");
    expect(outsideRow).toHaveTextContent("窗口外");
  });

  it("P2-3: renders neutral reference panel without red excess badge when no claim is in_triggered_window even if sum > 2000", () => {
    const relatedClaims: RelatedClaimDetail[] = [
      {
        claim_id: "CLM-REF-1",
        employee_id: "EMP-301",
        claim_date: "2026-03-10",
        merchant: "商户A",
        amount: "1500.00",
        category: "业务招待",
        purpose: "客户沟通A",
        is_target: false,
        in_triggered_window: false,
      },
      {
        claim_id: "CLM-REF-TARGET",
        employee_id: "EMP-301",
        claim_date: "2026-03-11",
        merchant: "商户B",
        amount: "1500.00",
        category: "业务招待",
        purpose: "客户沟通B",
        is_target: true,
        in_triggered_window: false,
      },
    ];

    render(<SplitWindowChart relatedClaims={relatedClaims} />);

    expect(screen.getByTestId("split-window-chart")).toBeInTheDocument();
    expect(screen.getByTestId("split-window-neutral-badge")).toHaveTextContent(
      "同期参考单据（未触发 3 日拆单规则）",
    );
    expect(screen.queryByTestId("split-window-excess-badge")).toBeNull();
    expect(screen.queryByTestId("split-window-total")).toBeNull();
    expect(screen.getByTestId("split-window-chart")).not.toHaveTextContent(
      "超出",
    );
  });
});
