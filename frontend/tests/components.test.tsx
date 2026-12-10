import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  type AuditGuardApiClient,
  type PolicyResponse,
  type SystemStatusResponse,
} from "../src/api/client.ts";
import { AppShell } from "../src/components/AppShell.tsx";
import { ErrorBanner } from "../src/components/ErrorBanner.tsx";
import { ErrorBoundary } from "../src/components/ErrorBoundary.tsx";
import { PolicyChip } from "../src/components/PolicyChip.tsx";
import { PolicyDrawer } from "../src/components/PolicyDrawer.tsx";
import {
  type AuditStatusKind,
  StatusBadge,
  statusTheme,
} from "../src/components/StatusBadge.tsx";
import { WorkbenchProvider } from "../src/context/WorkbenchContext.tsx";
import { PlaygroundPage } from "../src/pages/PlaygroundPage.tsx";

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
  raw_text: "## POL-2.1 住宿标准",
  valid_clause_ids: ["POL-1.2", "POL-2.1", "POL-3.1"],
  clauses: [
    {
      clause_id: "POL-2.1",
      chapter: "第二章 差旅住宿",
      title: "住宿标准与高管上限",
      line_number: 15,
    },
  ],
};

function createStubClient(
  overrides: Partial<AuditGuardApiClient> = {},
): AuditGuardApiClient {
  return {
    raw: {} as AuditGuardApiClient["raw"],
    getSystemStatus: vi.fn(async () => MOCK_STATUS),
    getPolicy: vi.fn(async () => MOCK_POLICY),
    getPolicyClause: vi.fn(async (_version, clauseRef) => ({
      policy_version: "policy_v1",
      clause_id: clauseRef,
      chapter: "第二章 差旅住宿",
      title: "住宿标准与高管上限",
      body_text: "一线城市 600 元/晚。\n<img src=x onerror=window.__pwned=1>",
      line_number: 15,
      is_whitelisted: true,
    })),
    getSystemPresets: vi.fn(async () => ({ items: [] })),
    getClaims: vi.fn(async () => ({
      items: [],
      page: 1,
      page_size: 20,
      total: 0,
      pending_review_count: 0,
    })),
    getClaim: vi.fn(async (claimId) => ({
      claim_id: claimId,
      effective_status: "NEEDS_HUMAN_REVIEW" as const,
      etag: "evt-stub-1",
      has_infra_llm_error: false,
      has_system_fallback: false,
      audit_events: [],
      related_claims_detail: [],
    })),
    overrideClaim: vi.fn(async (claimId, payload) => ({
      claim_id: claimId,
      effective_status:
        payload.decision === "APPROVE"
          ? ("OVERRIDDEN_APPROVED" as const)
          : ("OVERRIDDEN_REJECTED" as const),
      etag: "evt-stub-override",
      idempotency_replayed: false,
      override_record: {
        event_type: "HUMAN_OVERRIDE" as const,
        claim_id: claimId,
        original_status: "NEEDS_HUMAN_REVIEW" as const,
        original_policy_refs: [],
        decision: payload.decision,
        approver_id: payload.approver_id,
        override_reason: payload.override_reason,
      },
    })),
    getAuditLogs: vi.fn(async () => ({
      items: [],
      page: 1,
      page_size: 20,
      total: 0,
      corrupted_line_count: 0,
    })),
    exportAuditLogs: vi.fn(async (params) => ({
      blob: new Blob([], { type: "text/csv; charset=utf-8" }),
      filename: `auditguard_audit_logs.${params.format}`,
      format: params.format,
      exportedRows: 0,
      corruptedLines: 0,
      contentType: "text/csv; charset=utf-8",
    })),
    auditClaim: vi.fn(async () => ({
      claim_record_id: "CLM-STUB-001",
      effective_status: "AUTO_PASS" as const,
      has_infra_llm_error: false,
      has_system_fallback: false,
      history_source: "none" as const,
      idempotency_replayed: false,
      mode: "mock" as const,
      queued_for_review: false,
      raw_claim_snapshot: { amount: "100.00" },
      sanitized_prompt_preview: null,
      trace: {
        latency_ms: 12,
        llm_called: false,
        llm_usage: null,
        steps_executed: 2,
        result: {
          claim_id: "CLM-STUB-001",
          status: "AUTO_PASS" as const,
          processed_at: "2026-03-15T10:00:00Z",
          alerts: [],
        },
      },
    })),
    auditClaimStream: vi.fn(async () => ({
      claim_record_id: "CLM-STUB-001",
      effective_status: "AUTO_PASS" as const,
      has_infra_llm_error: false,
      has_system_fallback: false,
      history_source: "none" as const,
      idempotency_replayed: false,
      mode: "mock" as const,
      queued_for_review: false,
      raw_claim_snapshot: { amount: "100.00" },
      sanitized_prompt_preview: null,
      trace: {
        latency_ms: 12,
        llm_called: false,
        llm_usage: null,
        steps_executed: 2,
        result: {
          claim_id: "CLM-STUB-001",
          status: "AUTO_PASS" as const,
          processed_at: "2026-03-15T10:00:00Z",
          alerts: [],
        },
      },
    })),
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

describe("StatusBadge", () => {
  it("renders all 5 semantic states from centralized statusTheme", () => {
    const statuses: readonly AuditStatusKind[] = [
      "AUTO_PASS",
      "NEEDS_HUMAN_REVIEW",
      "SYSTEM_FALLBACK",
      "OVERRIDDEN_APPROVED",
      "OVERRIDDEN_REJECTED",
    ];

    const { container } = render(
      <div>
        {statuses.map((status) => (
          <StatusBadge key={status} status={status} />
        ))}
      </div>,
    );

    for (const status of statuses) {
      const badge = container.querySelector(`[data-status="${status}"]`);
      expect(badge).not.toBeNull();
      expect(badge?.textContent).toContain(statusTheme[status].label);
    }
  });
});

describe("PolicyChip & PolicyDrawer", () => {
  it("renders whitelisted clause as clickable button and non-whitelisted as inert gray badge", () => {
    const onSelect = vi.fn();
    const validIds = new Set(["POL-2.1", "POL-3.1"]);

    render(
      <div>
        <PolicyChip
          clauseRef="POL-2.1"
          validClauseIds={validIds}
          onSelect={onSelect}
        />
        <PolicyChip
          clauseRef="POL-9.9"
          validClauseIds={validIds}
          onSelect={onSelect}
        />
        <PolicyChip
          clauseRef="SYSTEM_FALLBACK:LLM_ERROR"
          validClauseIds={validIds}
          onSelect={onSelect}
        />
      </div>,
    );

    const validBtn = screen.getByRole("button", { name: "POL-2.1" });
    expect(validBtn).toHaveAttribute("data-whitelisted", "true");
    fireEvent.click(validBtn);
    expect(onSelect).toHaveBeenCalledWith("POL-2.1");

    const invalidChip = screen
      .getByText("POL-9.9")
      .closest("span[data-whitelisted]");
    expect(invalidChip).toHaveAttribute("data-whitelisted", "false");
    expect(screen.queryByRole("button", { name: "POL-9.9" })).toBeNull();

    const fallbackChip = screen
      .getByText("SYSTEM_FALLBACK:LLM_ERROR")
      .closest("span[data-whitelisted]");
    expect(fallbackChip).toHaveAttribute("data-whitelisted", "false");
    expect(
      screen.queryByRole("button", { name: "SYSTEM_FALLBACK:LLM_ERROR" }),
    ).toBeNull();
  });

  it("renders PolicyDrawer body as plain text with pre-wrap and zero HTML execution", async () => {
    const client = createStubClient();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { container } = render(
      <QueryClientProvider client={queryClient}>
        <PolicyDrawer
          policyVersion="policy_v1"
          clauseRef="POL-2.1"
          onClose={() => {}}
          client={client}
        />
      </QueryClientProvider>,
    );

    const body = await screen.findByTestId("policy-drawer-body");
    expect(body).toHaveStyle({ whiteSpace: "pre-wrap" });
    expect(body.textContent).toContain("一线城市 600 元/晚。");
    expect(body.textContent).toContain("<img src=x onerror=window.__pwned=1>");
    expect(container.querySelector("img")).toBeNull();
    expect(
      (window as unknown as { __pwned?: unknown }).__pwned,
    ).toBeUndefined();
  });

  it("renders loading skeleton while fetching and closes via Escape key or backdrop click", async () => {
    const onClose = vi.fn();
    const client = createStubClient({
      getPolicyClause: vi.fn(() => new Promise<never>(() => {})),
    });
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { container } = render(
      <QueryClientProvider client={queryClient}>
        <PolicyDrawer
          policyVersion="policy_v1"
          clauseRef="POL-2.1"
          onClose={onClose}
          client={client}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByTestId("policy-drawer-loading")).toHaveAttribute(
      "aria-busy",
      "true",
    );

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);

    const backdrop = container.querySelector('[aria-hidden="true"]');
    expect(backdrop).not.toBeNull();
    if (backdrop) {
      fireEvent.click(backdrop);
    }
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("renders ErrorBanner on 404 failure and supports retry", async () => {
    const getPolicyClause = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError({
          kind: "http",
          status: 404,
          code: "POLICY_CLAUSE_NOT_FOUND",
          message: "未找到制度条款 POL-2.1",
          requestId: "req-drawer-404",
          details: {},
          retryable: false,
        }),
      )
      .mockResolvedValueOnce({
        policy_version: "policy_v1",
        clause_id: "POL-2.1",
        chapter: "第二章 差旅住宿",
        title: "住宿标准与高管上限",
        body_text: "重试后加载成功",
        line_number: 15,
        is_whitelisted: true,
      });

    const client = createStubClient({ getPolicyClause });
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <PolicyDrawer
          policyVersion="policy_v1"
          clauseRef="POL-2.1"
          onClose={() => {}}
          client={client}
        />
      </QueryClientProvider>,
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveAttribute("data-error-kind", "business");
    expect(alert).toHaveTextContent("未找到制度条款 POL-2.1");

    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    const body = await screen.findByTestId("policy-drawer-body");
    expect(body).toHaveTextContent("重试后加载成功");
    expect(getPolicyClause).toHaveBeenCalledTimes(2);
  });

  it("shows explicit notice instead of infinite skeleton when policyVersion is undefined", () => {
    const client = createStubClient();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <PolicyDrawer
          policyVersion={undefined}
          clauseRef="POL-2.1"
          onClose={() => {}}
          client={client}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByTestId("policy-drawer-no-version")).toHaveTextContent(
      "尚未同步制度版本",
    );
    expect(screen.queryByTestId("policy-drawer-loading")).toBeNull();
  });
});

describe("ErrorBanner", () => {
  it("distinguishes offline vs business error states and copies request_id", async () => {
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const offlineErr = new ApiError({
      kind: "network",
      status: 502,
      code: "BFF_PROXY_UNREACHABLE",
      message: "无法连接到 BFF 服务",
      requestId: null,
      details: {},
      retryable: true,
    });

    const businessErr = new ApiError({
      kind: "http",
      status: 422,
      code: "VALIDATION_ERROR",
      message: "报销金额格式不合法",
      requestId: "req-copy-422",
      details: {},
      retryable: false,
    });

    const { rerender } = render(<ErrorBanner error={offlineErr} />);
    expect(screen.getByRole("alert")).toHaveAttribute(
      "data-error-kind",
      "offline",
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "BFF 服务离线或连接超时",
    );

    rerender(<ErrorBanner error={businessErr} />);
    expect(screen.getByRole("alert")).toHaveAttribute(
      "data-error-kind",
      "business",
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "后端业务错误 (HTTP 422)",
    );

    const copyBtn = screen.getByTitle("点击复制 request_id");
    fireEvent.click(copyBtn);
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith("req-copy-422");
    });
  });
});

describe("AppShell", () => {
  it("shows permanent unauthenticated demo badge and disables Live mode when unavailable", async () => {
    const client = createStubClient();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/playground"]}>
          <WorkbenchProvider client={client}>
            <Routes>
              <Route element={<AppShell />}>
                <Route
                  path="/playground"
                  element={<div>Playground Body</div>}
                />
              </Route>
            </Routes>
          </WorkbenchProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(screen.getByTestId("auth-mode-badge")).toHaveTextContent(
      "演示身份 · 未接入认证",
    );

    await waitFor(() => {
      expect(screen.getByTestId("topbar-policy-version")).toHaveTextContent(
        "policy_v1",
      );
    });
    expect(screen.getByTestId("topbar-clause-count")).toHaveTextContent(
      "12 条款",
    );

    const liveIndicator = screen.getByTestId("topbar-mode-live");
    expect(liveIndicator.tagName).toBe("SPAN");
    expect(liveIndicator).toHaveAttribute("aria-disabled", "true");
    expect(liveIndicator).toHaveAttribute("data-available", "false");
    expect(liveIndicator).toHaveAttribute(
      "title",
      expect.stringContaining("未检测到服务端 API Key"),
    );

    const personaSelect = screen.getByLabelText("当前演示审批人身份");
    fireEvent.change(personaSelect, { target: { value: "EMP-201" } });
    expect((personaSelect as HTMLSelectElement).value).toBe("EMP-201");
  });

  it("shows pending sync hint in policy catalog and sidebar Live Key when BFF is offline", async () => {
    const offlineError = new ApiError({
      kind: "network",
      status: null,
      code: "BFF_UNREACHABLE",
      message: "无法连接到 BFF 服务（127.0.0.1:8000），请确认后端已启动",
      requestId: null,
      details: {},
      retryable: false,
    });
    const client = createStubClient({
      getSystemStatus: vi.fn(async () => {
        throw offlineError;
      }),
      getSystemPresets: vi.fn(async () => {
        throw offlineError;
      }),
      getClaims: vi.fn(async () => {
        throw offlineError;
      }),
    });
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/playground"]}>
          <WorkbenchProvider client={client}>
            <Routes>
              <Route element={<AppShell />}>
                <Route path="/playground" element={<PlaygroundPage />} />
              </Route>
            </Routes>
          </WorkbenchProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const noVersionNotice = await screen.findByTestId(
      "policy-catalog-no-version",
    );
    expect(noVersionNotice).toHaveTextContent(
      "待同步制度版本（BFF 离线或尚未就绪），连接恢复后自动加载条款目录",
    );
    expect(screen.queryByTestId("policy-catalog-loading")).toBeNull();
    expect(screen.queryByText("正在从 BFF 加载制度条款目录…")).toBeNull();

    expect(screen.getByTestId("sidebar-live-key-status")).toHaveTextContent(
      "待同步",
    );
    expect(screen.getByTestId("sidebar-live-key-status")).not.toHaveTextContent(
      "未配置",
    );
  });
});

function BrokenPanel(): never {
  throw new Error("模拟子面板渲染崩溃");
}

describe("ErrorBoundary", () => {
  it("isolates a throwing panel without crashing sibling panels", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    render(
      <div>
        <ErrorBoundary panelTitle="故障面板">
          <BrokenPanel />
        </ErrorBoundary>
        <ErrorBoundary panelTitle="健康面板">
          <div>健康面板正常内容</div>
        </ErrorBoundary>
      </div>,
    );

    expect(screen.getByText("「故障面板」面板加载失败")).toBeInTheDocument();
    expect(screen.getByText("模拟子面板渲染崩溃")).toBeInTheDocument();
    expect(screen.getByText("健康面板正常内容")).toBeInTheDocument();

    consoleSpy.mockRestore();
  });
});
