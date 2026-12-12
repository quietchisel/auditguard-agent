import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import type {
  AuditGuardApiClient,
  ClaimAuditResponse,
  ClaimDetailResponse,
  ClaimSummaryItem,
  PolicyResponse,
  SystemStatusResponse,
} from "../src/api/client.ts";
import { AppShell } from "../src/components/AppShell.tsx";
import {
  OVERRIDE_REASON_PRESETS,
  validateOverrideReason,
} from "../src/components/reviews/reviewsUtils.ts";
import {
  useViewMode,
  VIEW_MODE_STORAGE_KEY,
  WorkbenchProvider,
} from "../src/context/WorkbenchContext.tsx";
import { AuditTrailPage } from "../src/pages/AuditTrailPage.tsx";
import { PlaygroundPage } from "../src/pages/PlaygroundPage.tsx";
import { ReviewsPage } from "../src/pages/ReviewsPage.tsx";

const STATUS_FIXTURE: SystemStatusResponse = {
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

const POLICY_FIXTURE: PolicyResponse = {
  policy_version: "policy_v1",
  clause_count: 12,
  raw_text: "## POL-3.1 负面清单",
  valid_clause_ids: ["POL-3.1"],
  clauses: [
    {
      clause_id: "POL-3.1",
      chapter: "第三章 费用负面清单",
      title: "烟草及高档酒水禁令",
      line_number: 42,
    },
  ],
};

const SUMMARY_FIXTURE: ClaimSummaryItem = {
  claim_id: "CLM-UX-001",
  employee_id: "EMP-302",
  employee_level: "staff",
  amount: "1499.00",
  max_amount_diff: "1499.00",
  merchant: "北京国贸商贸行",
  category: "业务招待",
  city: "北京",
  claim_date: "2026-03-12",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_ux_v1",
  event_count: 1,
  has_infra_llm_error: false,
  has_system_fallback: false,
  policy_refs: ["POL-3.1"],
  rule_ids: ["RULE_C"],
  reason: "购买53度飞天茅台酒一瓶",
};

const DETAIL_FIXTURE: ClaimDetailResponse = {
  claim_id: "CLM-UX-001",
  employee_level: "staff",
  amount: "1499.00",
  merchant: "北京国贸商贸行",
  category: "业务招待",
  city: "北京",
  claim_date: "2026-03-12",
  nights: null,
  reason: "购买53度飞天茅台酒一瓶",
  effective_status: "NEEDS_HUMAN_REVIEW",
  etag: "evt_ux_v1",
  has_infra_llm_error: false,
  has_system_fallback: false,
  override_record: null,
  raw_claim_snapshot: {
    claim_id: "CLM-UX-001",
    employee_id: "EMP-302",
    amount: "1499.00",
  },
  related_claims_detail: [],
  audit_events: [],
  trace: {
    steps_executed: 4,
    latency_ms: 23.45,
    llm_called: true,
    llm_usage: {
      prompt_tokens: 400,
      completion_tokens: 50,
      prompt_cache_hit_tokens: 300,
      prompt_cache_miss_tokens: 100,
      total_tokens: 450,
    },
    result: {
      claim_id: "CLM-UX-001",
      status: "NEEDS_HUMAN_REVIEW",
      processed_at: "2026-03-12T09:59:59Z",
      alerts: [
        {
          rule_id: "RULE_C",
          policy_ref: "POL-3.1",
          canonical_clause_id: "POL-3.1",
          amount_diff: "1499.00",
          message: "命中负面清单：严禁报销高档白酒。",
          related_claim_ids: [],
        },
      ],
    },
  },
};

const AUDIT_RESPONSE_FIXTURE: ClaimAuditResponse = {
  claim_record_id: "CLM-UX-001",
  effective_status: "NEEDS_HUMAN_REVIEW",
  has_infra_llm_error: false,
  has_system_fallback: false,
  history_source: "none",
  idempotency_replayed: false,
  mode: "mock",
  queued_for_review: true,
  raw_claim_snapshot: { claim_id: "CLM-UX-001", amount: "1499.00" },
  sanitized_prompt_preview: "<claim_data>test<\\/claim_data>",
  step_timings: [
    {
      step_index: 1,
      step_code: "RULE_0",
      status: "PASSED",
      latency_ms: 1,
      alerts_count: 0,
      llm_called: false,
      summary: "入口契约通过",
    },
  ],
  trace: {
    steps_executed: 1,
    latency_ms: 12.34,
    llm_called: false,
    llm_usage: {
      prompt_tokens: 100,
      completion_tokens: 20,
      prompt_cache_hit_tokens: 80,
      prompt_cache_miss_tokens: 20,
      total_tokens: 120,
    },
    result: {
      claim_id: "CLM-UX-001",
      status: "NEEDS_HUMAN_REVIEW",
      processed_at: "2026-03-12T09:59:59Z",
      alerts: [],
    },
  },
};

function createClient(
  overrides: Partial<AuditGuardApiClient> = {},
): AuditGuardApiClient {
  const defaultAuditClaim =
    overrides.auditClaim ?? vi.fn(async () => AUDIT_RESPONSE_FIXTURE);
  const defaultAuditClaimStream =
    overrides.auditClaimStream ??
    vi.fn(async (body, streamOptions) => {
      const response = await defaultAuditClaim(body, {
        idempotencyKey: streamOptions?.idempotencyKey,
        signal: streamOptions?.signal,
      });
      for (const step of response.step_timings ?? []) {
        streamOptions?.callbacks?.onStepUpdate?.(step);
      }
      streamOptions?.callbacks?.onComplete?.(response);
      return response;
    });

  return {
    raw: {} as AuditGuardApiClient["raw"],
    getSystemStatus: vi.fn(async () => STATUS_FIXTURE),
    getPolicy: vi.fn(async () => POLICY_FIXTURE),
    getPolicyClause: vi.fn(async () => ({
      policy_version: "policy_v1",
      clause_id: "POL-3.1",
      chapter: "第三章",
      title: "烟酒禁令",
      body_text: "严禁报销烟酒。",
      line_number: 42,
      is_whitelisted: true,
    })),
    getSystemPresets: vi.fn(async () => ({ items: [] })),
    getClaims: vi.fn(async () => ({
      items: [SUMMARY_FIXTURE],
      total: 1,
      page: 1,
      page_size: 20,
      pending_review_count: 1,
    })),
    getClaim: vi.fn(async () => DETAIL_FIXTURE),
    overrideClaim: vi.fn(async (claimId, payload) => ({
      claim_id: claimId,
      effective_status:
        payload.decision === "APPROVE"
          ? ("OVERRIDDEN_APPROVED" as const)
          : ("OVERRIDDEN_REJECTED" as const),
      etag: "evt_ux_v2",
      idempotency_replayed: false,
      override_record: {
        event_id: "evt_ux_v2",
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
      items: [
        {
          event_id: "evt_ux_v1",
          event_type: "AUDIT_DECISION" as const,
          claim_id: "CLM-UX-001",
          employee_id: "EMP-302",
          seq: 1,
          status: "NEEDS_HUMAN_REVIEW" as const,
          logged_at: "2026-03-12T10:00:00Z",
          processed_at: "2026-03-12T09:59:59Z",
          alerts: [],
        },
      ],
      page: 1,
      page_size: 20,
      total: 1,
      corrupted_line_count: 2,
    })),
    exportAuditLogs: vi.fn(async () => {
      throw new Error("not used");
    }),
    auditClaim: defaultAuditClaim,
    auditClaimStream: defaultAuditClaimStream,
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

function renderApp(client: AuditGuardApiClient, initialEntry: string) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <WorkbenchProvider client={client}>
          <Routes>
            <Route element={<AppShell />}>
              <Route path="/reviews" element={<ReviewsPage />} />
              <Route path="/playground" element={<PlaygroundPage />} />
              <Route path="/audit-trail" element={<AuditTrailPage />} />
            </Route>
          </Routes>
        </WorkbenchProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function IsolatedViewModeProbe() {
  const { viewMode, setViewMode, isEngineering } = useViewMode();
  return (
    <div>
      <span data-testid="isolated-mode">{viewMode}</span>
      <span data-testid="isolated-is-eng">{String(isEngineering)}</span>
      <button
        type="button"
        data-testid="isolated-trigger"
        onClick={() => setViewMode("engineering")}
      >
        switch
      </button>
    </div>
  );
}

describe("Progressive Disclosure (ViewMode) & Storage Safety", () => {
  it("provides safe fallback in useViewMode when rendered outside WorkbenchProvider", () => {
    render(<IsolatedViewModeProbe />);
    expect(screen.getByTestId("isolated-mode")).toHaveTextContent("business");
    expect(screen.getByTestId("isolated-is-eng")).toHaveTextContent("false");
    expect(() =>
      fireEvent.click(screen.getByTestId("isolated-trigger")),
    ).not.toThrow();
    expect(screen.getByTestId("isolated-mode")).toHaveTextContent("business");
  });

  it("unmounts engineering diagnostic nodes in default business view on /reviews and mounts them in engineering view", async () => {
    const client = createClient();
    renderApp(client, "/reviews?claimId=CLM-UX-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    // Default business view: engineering-only nodes truly absent from DOM
    expect(screen.getByTestId("view-mode-business")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.queryByTestId("evidence-etag")).toBeNull();
    expect(screen.queryByTestId("evidence-trace-summary")).toBeNull();
    expect(screen.queryByTestId("evidence-alert-rule-id")).toBeNull();
    expect(screen.queryByTestId("decision-tech-meta")).toBeNull();
    expect(screen.queryByTestId("queue-item-rule-id")).toBeNull();

    // Always-visible topbar / sidebar items remain present
    expect(screen.getByTestId("topbar-policy-version")).toBeInTheDocument();
    expect(screen.getByTestId("topbar-clause-count")).toBeInTheDocument();
    expect(screen.getByTestId("topbar-mode-indicator")).toBeInTheDocument();
    expect(screen.getByTestId("sidebar-live-key-status")).toBeInTheDocument();

    // Switch to engineering view -> nodes immediately mount & persist to localStorage
    fireEvent.click(screen.getByTestId("view-mode-engineering"));

    expect(screen.getByTestId("view-mode-engineering")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByTestId("evidence-etag")).toHaveTextContent("evt_ux_v1");
    expect(screen.getByTestId("evidence-trace-summary")).toBeInTheDocument();
    expect(screen.getByTestId("evidence-alert-rule-id")).toHaveTextContent(
      "RULE_C",
    );
    expect(screen.getByTestId("decision-tech-meta")).toHaveTextContent(
      "If-Match: evt_ux_v1",
    );
    expect(screen.getByTestId("queue-item-rule-id")).toHaveTextContent(
      "RULE_C",
    );
    expect(window.localStorage.getItem(VIEW_MODE_STORAGE_KEY)).toBe(
      "engineering",
    );
  });

  it("unmounts engineering nodes on /playground while keeping pipeline, LLM Skipped, and X-Ray visible", async () => {
    const client = createClient();
    renderApp(client, "/playground");

    await waitFor(() => {
      expect(screen.getByTestId("submit-audit-btn")).toBeInTheDocument();
    });

    // Business view: idempotency key & engineering config unmounted
    expect(screen.queryByTestId("current-idempotency-key")).toBeNull();
    expect(screen.queryByTestId("playground-engineering-config")).toBeNull();
    expect(screen.queryByTestId("threshold-key-non_lodging_max")).toBeNull();

    // Submit audit in business view
    fireEvent.click(screen.getByTestId("submit-audit-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("llm-skipped-badge")).toBeInTheDocument();
    });

    // Whitelisted items remain visible in business view
    expect(screen.getByTestId("pipeline-step-RULE_0")).toHaveAttribute(
      "data-step-status",
      "PASSED",
    );
    expect(screen.getByTestId("xray-toggle")).toBeInTheDocument();
    expect(screen.getByTestId("mode-live-btn")).toBeInTheDocument();

    // Engineering-only result metrics unmounted in business view
    expect(screen.queryByTestId("result-steps")).toBeNull();
    expect(screen.queryByTestId("result-latency")).toBeNull();
    expect(screen.queryByTestId("llm-usage-metrics")).toBeNull();

    // Switch to engineering view -> all diagnostic nodes mount
    fireEvent.click(screen.getByTestId("view-mode-engineering"));
    expect(screen.getByTestId("current-idempotency-key")).toBeInTheDocument();
    expect(
      screen.getByTestId("playground-engineering-config"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("threshold-key-non_lodging_max"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("result-steps")).toBeInTheDocument();
    expect(screen.getByTestId("result-latency")).toBeInTheDocument();
    expect(screen.getByTestId("llm-usage-metrics")).toBeInTheDocument();
  });

  it("keeps corrupted-lines-banner always visible in business view on /audit-trail", async () => {
    const client = createClient();
    renderApp(client, "/audit-trail");

    await waitFor(() => {
      expect(screen.getByTestId("corrupted-lines-banner")).toBeInTheDocument();
    });
    expect(screen.getByTestId("view-mode-business")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });

  it("restores persisted engineering view on remount and falls back to business on dirty or throwing localStorage", async () => {
    window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, "engineering");
    const client = createClient();
    const { unmount } = renderApp(client, "/reviews?claimId=CLM-UX-001");

    await waitFor(() => {
      expect(screen.getByTestId("evidence-etag")).toBeInTheDocument();
    });
    expect(screen.getByTestId("view-mode-engineering")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    unmount();

    // Dirty value in localStorage -> falls back cleanly to business
    window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, "invalid_mode_xyz");
    const dirtyView = renderApp(client, "/reviews?claimId=CLM-UX-001");
    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });
    expect(screen.getByTestId("view-mode-business")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.queryByTestId("evidence-etag")).toBeNull();
    dirtyView.unmount();

    // Throwing localStorage -> falls back cleanly to business without crashing
    const getItemSpy = vi
      .spyOn(Storage.prototype, "getItem")
      .mockImplementation(() => {
        throw new Error("SecurityError: storage denied");
      });
    const setItemSpy = vi
      .spyOn(Storage.prototype, "setItem")
      .mockImplementation(() => {
        throw new Error("QuotaExceededError");
      });
    try {
      renderApp(client, "/reviews?claimId=CLM-UX-001");
      await waitFor(() => {
        expect(screen.getByTestId("override-form")).toBeInTheDocument();
      });
      expect(screen.getByTestId("view-mode-business")).toHaveAttribute(
        "aria-pressed",
        "true",
      );
      expect(() =>
        fireEvent.click(screen.getByTestId("view-mode-engineering")),
      ).not.toThrow();
      expect(screen.getByTestId("view-mode-engineering")).toHaveAttribute(
        "aria-pressed",
        "true",
      );
    } finally {
      getItemSpy.mockRestore();
      setItemSpy.mockRestore();
    }
  });
});

describe("ReviewDecisionPanel Quick Reason Presets & Neutral Validation Copy", () => {
  it("uses neutral '终审理由' validation messages instead of '特批理由'", () => {
    const digitsRes = validateOverrideReason("123456");
    expect(digitsRes.valid).toBe(false);
    expect(digitsRes.message).toContain("终审理由");
    expect(digitsRes.message).not.toContain("特批理由");

    const punctRes = validateOverrideReason("!!!!");
    expect(punctRes.valid).toBe(false);
    expect(punctRes.message).toContain("终审理由");
    expect(punctRes.message).not.toContain("特批理由");
  });

  it("switches presets by action, appends with '；' without duplicates or newlines, rotates Idempotency-Key, and never submits form", async () => {
    const overrideMock = vi.fn(async () => ({
      claim_id: "CLM-UX-001",
      effective_status: "OVERRIDDEN_APPROVED" as const,
      etag: "evt_ux_v2",
      idempotency_replayed: false,
      override_record: {
        event_id: "evt_ux_v2",
        event_type: "HUMAN_OVERRIDE" as const,
        claim_id: "CLM-UX-001",
        original_status: "NEEDS_HUMAN_REVIEW" as const,
        original_policy_refs: ["POL-3.1"],
        decision: "APPROVE" as const,
        approver_id: "FIN-AUDITOR-01",
        override_reason: "test",
        decided_at: "2026-03-16T08:00:00Z",
        logged_at: "2026-03-16T08:00:01Z",
      },
    }));

    const client = createClient({ overrideClaim: overrideMock });
    renderApp(client, "/reviews?claimId=CLM-UX-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    // Turn on engineering view to observe Idem key rotation directly
    fireEvent.click(screen.getByTestId("view-mode-engineering"));

    const preset0 = screen.getByTestId("reason-preset-0");
    const preset1 = screen.getByTestId("reason-preset-1");
    expect(preset0).toHaveAttribute("type", "button");
    expect(preset0).toHaveTextContent(OVERRIDE_REASON_PRESETS.APPROVE[0] ?? "");
    expect(preset1).toHaveTextContent(OVERRIDE_REASON_PRESETS.APPROVE[1] ?? "");

    const initialMeta = screen.getByTestId("decision-tech-meta").textContent;

    // Click first preset -> populates textarea, updates length, rotates key, does NOT submit
    fireEvent.click(preset0);
    const textarea = screen.getByTestId(
      "override-reason-input",
    ) as HTMLTextAreaElement;
    expect(textarea.value).toBe("已核验CFO书面特批邮件");
    expect(textarea.value).not.toContain("\n");
    expect(screen.getByTestId("override-reason-length")).toHaveTextContent(
      "有效字符 12",
    );
    expect(overrideMock).not.toHaveBeenCalled();

    const metaAfterFirst = screen.getByTestId("decision-tech-meta").textContent;
    expect(metaAfterFirst).not.toBe(initialMeta);

    // Click same preset again -> deduplicated, unchanged
    fireEvent.click(preset0);
    expect(textarea.value).toBe("已核验CFO书面特批邮件");

    // Click second preset -> appended with Chinese semicolon `；`, no newline, rotates key
    fireEvent.click(preset1);
    expect(textarea.value).toBe(
      "已核验CFO书面特批邮件；已核验业务合同及实物台账",
    );
    expect(textarea.value).not.toContain("\n");
    expect(validateOverrideReason(textarea.value).valid).toBe(true);
    expect(screen.getByTestId("decision-tech-meta").textContent).not.toBe(
      metaAfterFirst,
    );
    expect(overrideMock).not.toHaveBeenCalled();
  });

  it("auto-clears pure opposite-side presets on APPROVE <-> REJECT switch but preserves custom user text", async () => {
    const client = createClient();
    renderApp(client, "/reviews?claimId=CLM-UX-001");

    await waitFor(() => {
      expect(screen.getByTestId("override-form")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId("view-mode-engineering"));

    const textarea = screen.getByTestId(
      "override-reason-input",
    ) as HTMLTextAreaElement;

    // 1) Pure APPROVE preset composition -> switch to REJECT -> auto-clears & rotates key
    fireEvent.click(screen.getByTestId("reason-preset-0"));
    fireEvent.click(screen.getByTestId("reason-preset-1"));
    expect(textarea.value).toBe(
      "已核验CFO书面特批邮件；已核验业务合同及实物台账",
    );
    const metaBeforeSwitch =
      screen.getByTestId("decision-tech-meta").textContent;

    fireEvent.click(screen.getByTestId("decision-reject-btn"));
    expect(textarea.value).toBe("");
    expect(screen.getByTestId("decision-tech-meta").textContent).not.toBe(
      metaBeforeSwitch,
    );

    // Presets now show REJECT phrases
    expect(screen.getByTestId("reason-preset-0")).toHaveTextContent(
      OVERRIDE_REASON_PRESETS.REJECT[0] ?? "",
    );

    // 2) Preset + custom manual note -> switch back to APPROVE -> MUST preserve full text
    fireEvent.click(screen.getByTestId("reason-preset-0"));
    fireEvent.change(textarea, {
      target: { value: `${textarea.value}；已电话核实申请人` },
    });
    const customText = textarea.value;

    fireEvent.click(screen.getByTestId("decision-approve-btn"));
    expect(textarea.value).toBe(customText);
  });
});
