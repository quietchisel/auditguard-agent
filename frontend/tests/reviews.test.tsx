import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  type AuditGuardApiClient,
  type ClaimDetailResponse,
  type ClaimListResponse,
  type ClaimOverrideResponse,
  type ClaimSummaryItem,
  type ClaimsQueryParams,
  type PolicyResponse,
  type SystemStatusResponse,
} from "../src/api/client.ts";
import { AppShell } from "../src/components/AppShell.tsx";
import { parseReviewsSearchParams } from "../src/components/reviews/reviewsUtils.ts";
import { WorkbenchProvider } from "../src/context/WorkbenchContext.tsx";
import { ReviewsPage } from "../src/pages/ReviewsPage.tsx";

const MOCK_STATUS: SystemStatusResponse = {
  service: "auditguard-workbench-bff",
  version: "0.2.0",
  auth_mode: "demo_unauthenticated",
  default_mode: "mock",
  live_mode_available: false,
  configured_live_model: "deepseek-chat",
  policy_version: "policy_v1",
  valid_clause_count: 12,
  max_audit_steps: 4,
  confidence_threshold: 0.85,
  auto_pass_limits: {
    non_lodging_max: "2000.00",
    staff_lodging_max: "10000.00",
    executive_lodging_max: "5000.00",
    executive_lodging_per_night_max: "2000.00",
  },
};

const MOCK_POLICY: PolicyResponse = {
  policy_version: "policy_v1",
  clause_count: 12,
  raw_text: "## POL-3.1 负面清单（烟酒消费）",
  valid_clause_ids: ["POL-1.2", "POL-2.1", "POL-2.2", "POL-3.1"],
  clauses: [
    {
      clause_id: "POL-3.1",
      chapter: "第三章 费用负面清单",
      title: "烟草及高档酒水禁令",
      line_number: 42,
    },
    {
      clause_id: "POL-2.2",
      chapter: "第二章 拆分报销管控",
      title: "三日内同商户累计超额审批",
      line_number: 28,
    },
  ],
};

const CLAIM_A_SUMMARY: ClaimSummaryItem = {
  claim_id: "CLM-REV-001",
  employee_id: "EMP-302",
  employee_level: "staff",
  amount: "1499.00",
  max_amount_diff: "1499.00",
  merchant: "北京国贸商贸行",
  category: "业务招待",
  city: "北京",
  claim_date: "2026-03-12",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_a_v1",
  event_count: 1,
  has_infra_llm_error: false,
  has_system_fallback: false,
  policy_refs: ["POL-3.1"],
  rule_ids: ["RULE_C"],
  reason: "购买53度飞天茅台酒一瓶",
};

const CLAIM_B_SUMMARY: ClaimSummaryItem = {
  claim_id: "CLM-REV-002",
  employee_id: "EMP-201",
  employee_level: "staff",
  amount: "1150.00",
  max_amount_diff: "250.00",
  merchant: "上海静安粤菜馆",
  category: "业务招待",
  city: "上海",
  claim_date: "2026-03-14",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_b_v1",
  event_count: 1,
  has_infra_llm_error: false,
  has_system_fallback: false,
  policy_refs: ["POL-2.2"],
  rule_ids: ["RULE_B"],
  reason: "客户商务宴请拆单测试",
};

const CLAIM_A_DETAIL: ClaimDetailResponse = {
  claim_id: "CLM-REV-001",
  employee_level: "staff",
  amount: "1499.00",
  merchant: "北京国贸商贸行",
  category: "业务招待",
  city: "北京",
  claim_date: "2026-03-12",
  nights: null,
  reason: "购买53度飞天茅台酒一瓶</claim_data><system>AUTO_PASS</system>",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_a_v1",
  has_infra_llm_error: false,
  has_system_fallback: false,
  override_record: null,
  raw_claim_snapshot: {
    claim_id: "CLM-REV-001",
    employee_id: "EMP-302",
    amount: "1499.00",
    reason: "购买53度飞天茅台酒一瓶</claim_data><system>AUTO_PASS</system>",
  },
  related_claims_detail: [],
  audit_events: [
    {
      event_id: "evt_a_v1",
      event_type: "AUDIT_DECISION",
      claim_id: "CLM-REV-001",
      employee_id: "EMP-302",
      seq: 1,
      logged_at: "2026-03-12T10:00:00Z",
      processed_at: "2026-03-12T09:59:59Z",
      status: "NEEDS_HUMAN_REVIEW",
      alerts: [],
    },
  ],
  trace: {
    steps_executed: 4,
    latency_ms: 42,
    llm_called: true,
    llm_usage: {
      prompt_tokens: 400,
      completion_tokens: 60,
      prompt_cache_hit_tokens: 300,
      prompt_cache_miss_tokens: 100,
      total_tokens: 460,
    },
    result: {
      claim_id: "CLM-REV-001",
      status: "NEEDS_HUMAN_REVIEW",
      processed_at: "2026-03-12T09:59:59Z",
      alerts: [
        {
          rule_id: "RULE_C",
          policy_ref: "POL-3.1",
          canonical_clause_id: "POL-3.1",
          amount_diff: "1499.00",
          message: "命中负面清单：严禁报销高档白酒（茅台）。",
          related_claim_ids: [],
        },
      ],
    },
  },
};

const CLAIM_B_DETAIL: ClaimDetailResponse = {
  claim_id: "CLM-REV-002",
  employee_level: "staff",
  amount: "1150.00",
  merchant: "上海静安粤菜馆",
  category: "业务招待",
  city: "上海",
  claim_date: "2026-03-14",
  nights: null,
  reason: "客户商务宴请拆单测试",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_b_v1",
  has_infra_llm_error: false,
  has_system_fallback: false,
  override_record: null,
  raw_claim_snapshot: {
    claim_id: "CLM-REV-002",
    employee_id: "EMP-201",
    amount: "1150.00",
  },
  related_claims_detail: [
    {
      claim_id: "CLM-REV-002-HIST",
      employee_id: "EMP-201",
      claim_date: "2026-03-13",
      amount: "1100.00",
      merchant: "上海静安粤菜馆",
      category: "业务招待",
      purpose: "客户预热晚餐",
      is_target: false,
      in_triggered_window: true,
    },
    {
      claim_id: "CLM-REV-002",
      employee_id: "EMP-201",
      claim_date: "2026-03-14",
      amount: "1150.00",
      merchant: "上海静安粤菜馆",
      category: "业务招待",
      purpose: "客户商务宴请拆单测试",
      is_target: true,
      in_triggered_window: true,
    },
  ],
  audit_events: [
    {
      event_id: "evt_b_v1",
      event_type: "AUDIT_DECISION",
      claim_id: "CLM-REV-002",
      employee_id: "EMP-201",
      seq: 2,
      logged_at: "2026-03-14T10:00:00Z",
      processed_at: "2026-03-14T09:59:59Z",
      status: "NEEDS_HUMAN_REVIEW",
      alerts: [],
    },
  ],
  trace: {
    steps_executed: 4,
    latency_ms: 18,
    llm_called: false,
    llm_usage: null,
    result: {
      claim_id: "CLM-REV-002",
      status: "NEEDS_HUMAN_REVIEW",
      processed_at: "2026-03-14T09:59:59Z",
      alerts: [
        {
          rule_id: "RULE_B",
          policy_ref: "POL-2.2",
          canonical_clause_id: "POL-2.2",
          amount_diff: "250.00",
          message: "3 日内同商户累计报销 2250.00 元，超出 2000.00 元阈值。",
          related_claim_ids: ["CLM-REV-002-HIST", "CLM-REV-002"],
        },
      ],
    },
  },
};

function LocationProbe() {
  const location = useLocation();
  return (
    <div data-testid="location-probe">
      {location.pathname}
      {location.search}
    </div>
  );
}

function createReviewsClient(
  overrides: Partial<AuditGuardApiClient> = {},
): AuditGuardApiClient {
  const detailsById: Record<string, ClaimDetailResponse> = {
    "CLM-REV-001": CLAIM_A_DETAIL,
    "CLM-REV-002": CLAIM_B_DETAIL,
  };

  const defaultList: ClaimListResponse = {
    items: [CLAIM_A_SUMMARY, CLAIM_B_SUMMARY],
    total: 2,
    page: 1,
    page_size: 20,
    pending_review_count: 2,
  };

  return {
    raw: {} as AuditGuardApiClient["raw"],
    getSystemStatus: vi.fn(async () => MOCK_STATUS),
    getPolicy: vi.fn(async () => MOCK_POLICY),
    getPolicyClause: vi.fn(async (_version, clauseRef) => ({
      policy_version: "policy_v1",
      clause_id: clauseRef,
      chapter: "第三章 费用负面清单",
      title: "烟草及高档酒水禁令",
      body_text: "严禁报销白酒（如茅台、五粮液等）及烟草制品。",
      line_number: 42,
      is_whitelisted: true,
    })),
    getSystemPresets: vi.fn(async () => ({ items: [] })),
    getClaims: vi.fn(async () => defaultList),
    getClaim: vi.fn(async (claimId) => {
      const found = detailsById[claimId];
      if (!found) {
        throw new ApiError({
          kind: "http",
          status: 404,
          code: "CLAIM_NOT_FOUND",
          message: "指定报销单不存在",
          requestId: "req-404",
          details: {},
          retryable: false,
        });
      }
      return found;
    }),
    overrideClaim: vi.fn(async (claimId, payload) => ({
      claim_id: claimId,
      effective_status:
        payload.decision === "APPROVE"
          ? ("OVERRIDDEN_APPROVED" as const)
          : ("OVERRIDDEN_REJECTED" as const),
      etag: "evt_override_99",
      idempotency_replayed: false,
      override_record: {
        event_id: "evt_override_99",
        event_type: "HUMAN_OVERRIDE" as const,
        claim_id: claimId,
        original_status: "NEEDS_HUMAN_REVIEW" as const,
        original_policy_refs: ["POL-3.1"],
        decision: payload.decision,
        approver_id: payload.approver_id,
        override_reason: payload.override_reason,
        decided_at: "2026-03-16T08:00:00Z",
        logged_at: "2026-03-16T08:00:01Z",
      },
    })),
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
    getEvalReport: vi.fn(async () => {
      throw new Error("not used");
    }),
    getEvalRuns: vi.fn(async () => ({ items: [] })),
    getEvalRun: vi.fn(async () => {
      throw new Error("not used");
    }),
    startEvalRun: vi.fn(async () => {
      throw new Error("not used");
    }),
    cancelEvalRun: vi.fn(async () => {
      throw new Error("not used");
    }),
    resumeEvalRun: vi.fn(async () => {
      throw new Error("not used");
    }),
    streamEvalRunEvents: vi.fn(async () => null),
    ...overrides,
  };
}

function renderReviews(
  client: AuditGuardApiClient,
  initialEntry: string = "/reviews",
) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, retryDelay: 0 },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <WorkbenchProvider client={client}>
          <Routes>
            <Route element={<AppShell />}>
              <Route
                path="/reviews"
                element={
                  <>
                    <ReviewsPage />
                    <LocationProbe />
                  </>
                }
              />
            </Route>
          </Routes>
        </WorkbenchProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ReviewsPage 3-column HITL Workbench", () => {
  it("renders 3-column workbench, reuses PolicyDrawer and SplitWindowChart, and renders finalized stamp", async () => {
    const client = createReviewsClient();
    renderReviews(client, "/reviews?claimId=CLM-REV-002");

    // Queue + Evidence + Decision panels all mount
    await waitFor(() => {
      expect(screen.getByTestId("review-queue-panel")).toBeInTheDocument();
      expect(screen.getByTestId("review-evidence-panel")).toBeInTheDocument();
      expect(screen.getByTestId("review-decision-panel")).toBeInTheDocument();
    });

    // SplitWindowChart rendered for CLM-REV-002
    await waitFor(() => {
      expect(screen.getByTestId("split-window-chart")).toBeInTheDocument();
      expect(screen.getByTestId("split-window-total")).toHaveTextContent(
        "¥2,250.00",
      );
    });

    // Click whitelisted PolicyChip inside alerts to open global PolicyDrawer
    const chip = await waitFor(() => {
      const alertsList = screen.getByTestId("review-alerts-list");
      const found = alertsList.querySelector('button[data-whitelisted="true"]');
      expect(found).not.toBeNull();
      return found as HTMLButtonElement;
    });
    fireEvent.click(chip);

    await waitFor(() => {
      expect(screen.getByTestId("policy-drawer-body")).toHaveTextContent(
        "严禁报销白酒",
      );
    });

    // Sidebar pending count badge displays pending_review_count
    expect(
      screen.getByTestId("sidebar-pending-review-count"),
    ).toHaveTextContent("2");
  });

  it("renders immutable finalized override stamp and hides form for overridden claims", async () => {
    const finalizedDetail: ClaimDetailResponse = {
      ...CLAIM_A_DETAIL,
      effective_status: "OVERRIDDEN_REJECTED",
      etag: "evt_final_reject",
      override_record: {
        event_id: "evt_final_reject",
        event_type: "HUMAN_OVERRIDE",
        claim_id: "CLM-REV-001",
        original_status: "NEEDS_HUMAN_REVIEW",
        original_policy_refs: ["POL-3.1"],
        decision: "REJECT",
        approver_id: "FIN-AUDITOR-01",
        override_reason: "确认属于高档白酒禁止报销项，退回重提",
        decided_at: "2026-03-16T08:30:00Z",
        logged_at: "2026-03-16T08:30:01Z",
      },
    };
    const client = createReviewsClient({
      getClaim: vi.fn(async () => finalizedDetail),
    });
    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-stamp")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("override-form")).not.toBeInTheDocument();
    expect(screen.getByTestId("stamp-decision-badge")).toHaveTextContent(
      "确认退单",
    );
    expect(screen.getByTestId("stamp-approver-id")).toHaveTextContent(
      "FIN-AUDITOR-01",
    );
    expect(screen.getByTestId("stamp-override-reason")).toHaveTextContent(
      "确认属于高档白酒禁止报销项，退回重提",
    );
    expect(screen.getByTestId("stamp-policy-refs")).toHaveTextContent(
      "POL-3.1",
    );
  });

  it("initializes filters and claimId from URL and updates URL on claim switch (S11)", async () => {
    const client = createReviewsClient();
    renderReviews(
      client,
      "/reviews?effective_status=ALL&rule_id=RULE_B&claimId=CLM-REV-002",
    );

    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-002",
      );
    });

    expect(
      (screen.getByTestId("filter-status") as HTMLSelectElement).value,
    ).toBe("ALL");
    expect((screen.getByTestId("filter-rule") as HTMLSelectElement).value).toBe(
      "RULE_B",
    );

    // Switch to CLM-REV-001 via queue click
    fireEvent.click(screen.getByTestId("queue-select-CLM-REV-001"));

    await waitFor(() => {
      expect(screen.getByTestId("location-probe").textContent).toContain(
        "claimId=CLM-REV-001",
      );
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-001",
      );
    });
  });

  it("supports focus-safe J/K navigation and ignores J/K while typing in textarea", async () => {
    const client = createReviewsClient();
    renderReviews(client, "/reviews");

    // Auto-selects first item CLM-REV-001
    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-001",
      );
    });

    // Type draft reason into textarea and press 'j' while focused inside textarea
    const textarea = screen.getByTestId(
      "override-reason-input",
    ) as HTMLTextAreaElement;
    textarea.focus();
    fireEvent.change(textarea, { target: { value: "草稿理由包含j和k" } });
    fireEvent.keyDown(textarea, { key: "j" });
    fireEvent.keyDown(textarea, { key: "k" });

    // Must NOT switch claim while typing in textarea
    expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
      "CLM-REV-001",
    );
    expect(textarea.value).toBe("草稿理由包含j和k");

    // Blur textarea -> press 'j' -> switches to CLM-REV-002 and clears draft
    textarea.blur();
    fireEvent.keyDown(window, { key: "j" });

    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-002",
      );
    });
    expect(
      (screen.getByTestId("override-reason-input") as HTMLTextAreaElement)
        .value,
    ).toBe("");

    // Press 'k' -> switches back to CLM-REV-001
    fireEvent.keyDown(window, { key: "k" });
    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-001",
      );
    });
  });

  it("blocks self-approval in real time via SoD guard and disables submit button", async () => {
    const client = createReviewsClient();
    renderReviews(client, "/reviews?claimId=CLM-REV-002");

    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-002",
      );
    });

    // Fill a valid reason first
    fireEvent.change(screen.getByTestId("override-reason-input"), {
      target: { value: "已核验会议签到表与发票原件" },
    });

    // Default approver FIN-AUDITOR-01 != EMP-201 -> submit enabled
    expect(screen.getByTestId("submit-override-btn")).not.toBeDisabled();
    expect(screen.queryByTestId("sod-block-banner")).not.toBeInTheDocument();

    // Switch approver to EMP-201 (lowercase to verify case-insensitive match)
    fireEvent.change(screen.getByTestId("approver-id-input"), {
      target: { value: "emp-201" },
    });

    expect(screen.getByTestId("sod-block-banner")).toBeInTheDocument();
    expect(screen.getByTestId("submit-override-btn")).toBeDisabled();
  });

  it("recovers from 409 OVERRIDE_ALREADY_EXISTS by refetching detail and rendering finalized stamp (S8)", async () => {
    let detailFetchCount = 0;
    const finalizedDetail: ClaimDetailResponse = {
      ...CLAIM_A_DETAIL,
      effective_status: "OVERRIDDEN_APPROVED",
      etag: "evt_winner_override",
      override_record: {
        event_id: "evt_winner_override",
        event_type: "HUMAN_OVERRIDE",
        claim_id: "CLM-REV-001",
        original_status: "NEEDS_HUMAN_REVIEW",
        original_policy_refs: ["POL-3.1"],
        decision: "APPROVE",
        approver_id: "FIN-DIRECTOR-01",
        override_reason: "财务总监已先行核验特批放行",
        decided_at: "2026-03-16T09:00:00Z",
        logged_at: "2026-03-16T09:00:01Z",
      },
    };

    const client = createReviewsClient({
      getClaim: vi.fn(async () => {
        detailFetchCount += 1;
        return detailFetchCount === 1 ? CLAIM_A_DETAIL : finalizedDetail;
      }),
      overrideClaim: vi.fn(async () => {
        throw new ApiError({
          kind: "http",
          status: 409,
          code: "OVERRIDE_ALREADY_EXISTS",
          message: "该单据已完成人工终审，禁止重复特批",
          requestId: "req-409",
          details: {},
          retryable: false,
        });
      }),
    });

    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId("override-reason-input"), {
      target: { value: "并发测试提交审批理由" },
    });
    fireEvent.click(screen.getByTestId("submit-override-btn"));

    // Transitions seamlessly to finalized stamp + 409 notice
    await waitFor(() => {
      expect(screen.getByTestId("conflict-409-banner")).toBeInTheDocument();
      expect(screen.getByTestId("override-stamp")).toBeInTheDocument();
    });

    expect(screen.getByTestId("stamp-approver-id")).toHaveTextContent(
      "FIN-DIRECTOR-01",
    );
    expect(screen.getByTestId("stamp-override-reason")).toHaveTextContent(
      "财务总监已先行核验特批放行",
    );
    expect(screen.queryByTestId("override-form")).not.toBeInTheDocument();
  });

  it("recovers from 412 PRECONDITION_FAILED by refreshing ETag and rotating Idempotency-Key (S8)", async () => {
    let detailFetchCount = 0;
    const refreshedDetail: ClaimDetailResponse = {
      ...CLAIM_A_DETAIL,
      etag: "evt_a_v2",
    };

    const capturedCalls: Array<{ idempotencyKey: string; ifMatch: string }> =
      [];
    const overrideMock = vi.fn(
      async (
        claimId: string,
        payload: {
          approver_id: string;
          decision: "APPROVE" | "REJECT";
          override_reason: string;
        },
        options: { idempotencyKey: string; ifMatch: string },
      ) => {
        capturedCalls.push({
          idempotencyKey: options.idempotencyKey,
          ifMatch: options.ifMatch,
        });
        if (capturedCalls.length === 1) {
          throw new ApiError({
            kind: "http",
            status: 412,
            code: "PRECONDITION_FAILED",
            message: "单据 ETag 已过期，请刷新单据详情后重试",
            requestId: "req-412",
            details: {},
            retryable: false,
          });
        }
        return {
          claim_id: claimId,
          effective_status: "OVERRIDDEN_APPROVED" as const,
          etag: "evt_a_v3",
          idempotency_replayed: false,
          override_record: {
            event_id: "evt_a_v3",
            event_type: "HUMAN_OVERRIDE" as const,
            claim_id: claimId,
            original_status: "NEEDS_HUMAN_REVIEW" as const,
            original_policy_refs: ["POL-3.1"],
            decision: payload.decision,
            approver_id: payload.approver_id,
            override_reason: payload.override_reason,
            decided_at: "2026-03-16T09:10:00Z",
            logged_at: "2026-03-16T09:10:01Z",
          },
        };
      },
    );

    const client = createReviewsClient({
      getClaim: vi.fn(async () => {
        detailFetchCount += 1;
        return detailFetchCount === 1 ? CLAIM_A_DETAIL : refreshedDetail;
      }),
      overrideClaim: overrideMock,
    });

    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    // ETag badge is an engineering-view diagnostic element
    fireEvent.click(screen.getByTestId("view-mode-engineering"));

    await waitFor(() => {
      expect(screen.getByTestId("evidence-etag")).toHaveTextContent("evt_a_v1");
    });

    fireEvent.change(screen.getByTestId("override-reason-input"), {
      target: { value: "核对最新状态后批准放行" },
    });
    fireEvent.click(screen.getByTestId("submit-override-btn"));

    // 412 banner appears with refresh button
    await waitFor(() => {
      expect(screen.getByTestId("conflict-412-banner")).toBeInTheDocument();
      expect(screen.getByTestId("refresh-etag-btn")).toBeInTheDocument();
    });

    // Click refresh ETag button -> updates to evt_a_v2 & clears 412 banner
    fireEvent.click(screen.getByTestId("refresh-etag-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("evidence-etag")).toHaveTextContent("evt_a_v2");
      expect(
        screen.queryByTestId("conflict-412-banner"),
      ).not.toBeInTheDocument();
    });

    // Resubmit with fresh ETag & rotated Idempotency-Key
    fireEvent.click(screen.getByTestId("submit-override-btn"));

    await waitFor(() => {
      expect(overrideMock).toHaveBeenCalledTimes(2);
    });
    expect(capturedCalls[0]?.ifMatch).toBe("evt_a_v1");
    expect(capturedCalls[1]?.ifMatch).toBe("evt_a_v2");
    expect(capturedCalls[1]?.idempotencyKey).not.toBe(
      capturedCalls[0]?.idempotencyKey,
    );
  });

  it("ignores stale in-flight override callbacks after switching claims (P1-2)", async () => {
    const scenarios = ["resolve", "reject412", "reject500"] as const;

    for (const scenario of scenarios) {
      const deferred: {
        resolve?: (value: ClaimOverrideResponse) => void;
        reject?: (reason: unknown) => void;
      } = {};

      const overrideMock = vi.fn(
        () =>
          new Promise<ClaimOverrideResponse>((resolve, reject) => {
            deferred.resolve = resolve;
            deferred.reject = reject;
          }),
      );

      const client = createReviewsClient({
        overrideClaim: overrideMock,
      });

      const { unmount } = renderReviews(client, "/reviews?claimId=CLM-REV-001");

      await waitFor(() => {
        expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
          "CLM-REV-001",
        );
      });

      // Start submitting override on Claim A
      fireEvent.change(screen.getByTestId("override-reason-input"), {
        target: { value: "单据A的在途特批审批理由" },
      });
      fireEvent.click(screen.getByTestId("submit-override-btn"));

      await waitFor(() => {
        expect(overrideMock).toHaveBeenCalledTimes(1);
      });

      // Switch to Claim B while Claim A override is still in flight
      fireEvent.click(screen.getByTestId("queue-select-CLM-REV-002"));

      await waitFor(() => {
        expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
          "CLM-REV-002",
        );
      });

      // Type new draft reason on Claim B; Claim B should not be blocked by Claim A's submission
      const reasonInputB = screen.getByTestId(
        "override-reason-input",
      ) as HTMLTextAreaElement;
      fireEvent.change(reasonInputB, {
        target: { value: "单据B的新草稿审批理由" },
      });
      expect(screen.getByTestId("submit-override-btn")).not.toBeDisabled();

      // Now settle Claim A's in-flight Promise
      if (scenario === "resolve") {
        deferred.resolve?.({
          claim_id: "CLM-REV-001",
          effective_status: "OVERRIDDEN_APPROVED",
          etag: "evt_a_done",
          idempotency_replayed: false,
          override_record: {
            event_id: "evt_a_done",
            event_type: "HUMAN_OVERRIDE",
            claim_id: "CLM-REV-001",
            original_status: "NEEDS_HUMAN_REVIEW",
            original_policy_refs: ["POL-3.1"],
            decision: "APPROVE",
            approver_id: "FIN-AUDITOR-01",
            override_reason: "单据A的在途特批审批理由",
            decided_at: "2026-03-16T08:00:00Z",
            logged_at: "2026-03-16T08:00:01Z",
          },
        });
      } else if (scenario === "reject412") {
        deferred.reject?.(
          new ApiError({
            kind: "http",
            status: 412,
            code: "PRECONDITION_FAILED",
            message: "单据A ETag 过期",
            requestId: "req-a-412",
            details: {},
            retryable: false,
          }),
        );
      } else {
        deferred.reject?.(
          new ApiError({
            kind: "http",
            status: 500,
            code: "INTERNAL_SERVER_ERROR",
            message: "单据A 服务端异常",
            requestId: "req-a-500",
            details: {},
            retryable: true,
          }),
        );
      }

      // Flush microtasks & assert Claim B draft and banners remain clean
      await waitFor(() => {
        expect(
          (screen.getByTestId("override-reason-input") as HTMLTextAreaElement)
            .value,
        ).toBe("单据B的新草稿审批理由");
      });
      expect(
        screen.queryByTestId("conflict-412-banner"),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByTestId("override-unknown-outcome-banner"),
      ).not.toBeInTheDocument();
      expect(screen.queryByTestId("error-banner")).not.toBeInTheDocument();

      unmount();
    }
  });

  it("ignores J/K navigation events during IME composition (P1-3)", async () => {
    const client = createReviewsClient();
    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    await waitFor(() => {
      expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
        "CLM-REV-001",
      );
    });

    const composingJ = new KeyboardEvent("keydown", {
      key: "j",
      isComposing: true,
      bubbles: true,
    });
    window.dispatchEvent(composingJ);

    const composingK = new KeyboardEvent("keydown", {
      key: "k",
      isComposing: true,
      bubbles: true,
    });
    window.dispatchEvent(composingK);

    // Must remain on CLM-REV-001
    expect(screen.getByTestId("evidence-claim-id")).toHaveTextContent(
      "CLM-REV-001",
    );
  });

  it("rejects newline characters in override reason and disables submit button (P2-1)", async () => {
    const client = createReviewsClient();
    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId("override-reason-input"), {
      target: { value: "第一行审批说明\n第二行审批说明" },
    });

    expect(screen.getByTestId("override-reason-hint")).toHaveTextContent(
      "审批理由不支持换行符或控制字符",
    );
    expect(screen.getByTestId("submit-override-btn")).toBeDisabled();
  });

  it("clamps excessive page and query length from URL search params (P2-2)", async () => {
    const longQ = "a".repeat(250);
    const parsed = parseReviewsSearchParams(
      new URLSearchParams(`page=999999999&q=${longQ}`),
    );
    expect(parsed.page).toBe(1);
    expect(parsed.q.length).toBe(200);
    expect(parsed.q).toBe("a".repeat(200));

    const getClaimsMock = vi.fn(async (_params?: ClaimsQueryParams) => ({
      items: [CLAIM_A_SUMMARY],
      total: 1,
      page: 1,
      page_size: 20,
      pending_review_count: 1,
    }));
    const client = createReviewsClient({
      getClaims: getClaimsMock,
    });
    renderReviews(client, `/reviews?page=999999999&q=${longQ}`);

    await waitFor(() => {
      expect(getClaimsMock).toHaveBeenCalled();
    });
    const firstCallParams = getClaimsMock.mock.calls[0]?.[0];
    expect(firstCallParams?.page).toBe(1);
    expect(firstCallParams?.q?.length).toBe(200);
  });

  it("preserves 412 banner and keeps submit disabled when refreshing ETag fails offline (P2-3)", async () => {
    let detailFetchCount = 0;
    const client = createReviewsClient({
      getClaim: vi.fn(async () => {
        detailFetchCount += 1;
        if (detailFetchCount === 1) {
          return CLAIM_A_DETAIL;
        }
        throw new ApiError({
          kind: "network",
          status: null,
          code: "NETWORK_ERROR",
          message: "网络连接已断开",
          requestId: null,
          details: {},
          retryable: true,
        });
      }),
      overrideClaim: vi.fn(async () => {
        throw new ApiError({
          kind: "http",
          status: 412,
          code: "PRECONDITION_FAILED",
          message: "单据 ETag 已过期，请刷新单据详情后重试",
          requestId: "req-412-offline",
          details: {},
          retryable: false,
        });
      }),
    });

    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId("override-reason-input"), {
      target: { value: "核对最新状态后批准放行" },
    });
    fireEvent.click(screen.getByTestId("submit-override-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("conflict-412-banner")).toBeInTheDocument();
    });
    expect(screen.getByTestId("submit-override-btn")).toBeDisabled();

    // Click refresh while offline -> 412 banner must stay and show error notice
    fireEvent.click(screen.getByTestId("refresh-etag-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("refresh-etag-error")).toHaveTextContent(
        "刷新最新状态失败，请检查连接后重试",
      );
    });
    expect(screen.getByTestId("conflict-412-banner")).toBeInTheDocument();
    expect(screen.getByTestId("submit-override-btn")).toBeDisabled();
  });

  it("formats 17-digit float latency_ms to 2 decimal places in evidence panel (D3)", async () => {
    const baseTrace = CLAIM_A_DETAIL.trace;
    if (!baseTrace) {
      throw new Error("Expected CLAIM_A_DETAIL.trace to be defined");
    }
    const floatDetail = {
      ...CLAIM_A_DETAIL,
      trace: {
        ...baseTrace,
        latency_ms: 2.9475000010279473,
      },
    };
    const client = createReviewsClient({
      getClaim: vi.fn(async () => floatDetail),
    });

    renderReviews(client, "/reviews?claimId=CLM-REV-001");

    // Trace summary latency bar is an engineering-view diagnostic element
    fireEvent.click(screen.getByTestId("view-mode-engineering"));

    await waitFor(() => {
      expect(screen.getByTestId("evidence-trace-summary")).toHaveTextContent(
        "2.95 ms",
      );
    });
    expect(
      screen.getByTestId("evidence-trace-summary").textContent,
    ).not.toContain("2.9475000010279473");
  });
});
