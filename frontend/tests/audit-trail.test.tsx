import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  type AuditEventItem,
  type AuditGuardApiClient,
  type AuditLogListResponse,
  type AuditLogsQueryParams,
  createApiClient,
  parseExportFilename,
} from "../src/api/client.ts";
import {
  buildAuditLogsExportParams,
  buildAuditLogsQueryParams,
  normalizeUtcIsoInput,
  parseAuditTrailSearchParams,
  serializeAuditTrailSearchParams,
  sortTimelineEvents,
  triggerBlobDownload,
} from "../src/components/audit-trail/auditTrailUtils.ts";
import { WorkbenchProvider } from "../src/context/WorkbenchContext.tsx";
import { AuditTrailPage } from "../src/pages/AuditTrailPage.tsx";

const SAMPLE_T0_EVENT: AuditEventItem = {
  event_id: "evt_t0_001",
  event_type: "AUDIT_DECISION",
  seq: 1,
  logged_at: "2026-03-15T08:00:01Z",
  processed_at: "2026-03-15T08:00:00Z",
  claim_id: "CLM-AUD-100",
  employee_id: "EMP-101",
  approver_id: null,
  status: "NEEDS_HUMAN_REVIEW",
  decision: null,
  policy_version: "policy_v1",
  steps_executed: 3,
  llm_called: true,
  latency_ms: 420,
  claim_reason: "北京出差购买客户招待礼品（高档酒水）",
  override_reason: null,
  original_policy_refs: [],
  alerts: [
    {
      rule_id: "RULE_A",
      policy_ref: "POL-3.1",
      canonical_clause_id: "POL-3.1",
      amount_diff: "1499.00",
      message: "业务招待包含禁报酒水类商品",
      related_claim_ids: [],
    },
  ],
};

const SAMPLE_T1_EVENT: AuditEventItem = {
  event_id: "evt_t1_002",
  event_type: "HUMAN_OVERRIDE",
  seq: 2,
  logged_at: "2026-03-15T09:15:02Z",
  decided_at: "2026-03-15T09:15:00Z",
  claim_id: "CLM-AUD-100",
  employee_id: "EMP-101",
  approver_id: "FIN-AUDITOR-01",
  status: "NEEDS_HUMAN_REVIEW",
  decision: "APPROVE",
  policy_version: "policy_v1",
  claim_reason: null,
  override_reason: "已核验财务总监签字特批函，准予例外放行（完整留痕）",
  original_policy_refs: ["POL-3.1", "POL-4.2"],
  alerts: [],
};

function createMockClient(
  overrides: Partial<AuditGuardApiClient> = {},
): AuditGuardApiClient {
  const defaultListResponse: AuditLogListResponse = {
    items: [SAMPLE_T1_EVENT, SAMPLE_T0_EVENT],
    page: 1,
    page_size: 20,
    total: 2,
    corrupted_line_count: 0,
  };

  return {
    raw: {} as AuditGuardApiClient["raw"],
    getSystemStatus: vi.fn(async () => ({
      service: "auditguard-workbench-bff",
      version: "0.2.0",
      auth_mode: "demo_unauthenticated" as const,
      default_mode: "mock" as const,
      live_mode_available: false,
      configured_live_model: "deepseek-chat",
      policy_version: "policy_v1",
      valid_clause_count: 2,
      max_audit_steps: 4,
      confidence_threshold: 0.85,
      auto_pass_limits: {
        non_lodging_max: "500.00",
        staff_lodging_max: "1000.00",
        executive_lodging_max: "2000.00",
        executive_lodging_per_night_max: "1200.00",
      },
    })),
    getPolicy: vi.fn(async () => ({
      policy_version: "policy_v1",
      clause_count: 2,
      raw_text: "# Policy",
      valid_clause_ids: ["POL-3.1", "POL-4.2"],
      clauses: [
        {
          clause_id: "POL-3.1",
          chapter: "第三章",
          title: "业务招待禁报规定",
          line_number: 10,
        },
        {
          clause_id: "POL-4.2",
          chapter: "第四章",
          title: "特批审批权限",
          line_number: 42,
        },
      ],
    })),
    getPolicyClause: vi.fn(async (_version, clauseRef) => ({
      policy_version: "policy_v1",
      clause_id: clauseRef,
      chapter: "第三章",
      title: "制度条款",
      body_text: "制度正文",
      line_number: 10,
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
    getClaim: vi.fn(async () => {
      throw new Error("not used");
    }),
    overrideClaim: vi.fn(async () => {
      throw new Error("not used");
    }),
    getAuditLogs: vi.fn(async () => defaultListResponse),
    exportAuditLogs: vi.fn(async (params) => ({
      blob: new Blob(["\uFEFFevent_id\r\nevt_t0_001\r\n"], {
        type:
          params.format === "csv"
            ? "text/csv; charset=utf-8"
            : "application/x-ndjson; charset=utf-8",
      }),
      filename: `auditguard_audit_logs_20260315.${params.format}`,
      format: params.format,
      exportedRows: 2,
      corruptedLines: 0,
      contentType:
        params.format === "csv"
          ? "text/csv; charset=utf-8"
          : "application/x-ndjson; charset=utf-8",
    })),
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

function LocationProbe() {
  const location = useLocation();
  return <output data-testid="location-search">{location.search}</output>;
}

function renderAuditTrailPage(
  client: AuditGuardApiClient,
  initialEntry: string = "/audit-trail",
) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <WorkbenchProvider client={client}>
          <AuditTrailPage />
          <LocationProbe />
        </WorkbenchProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("auditTrailUtils & export client separation", () => {
  it("normalizes UTC timestamps, clamps page/control chars, and omits event_type when ALL", () => {
    expect(normalizeUtcIsoInput("2026-03-15T08:30")).toBe(
      "2026-03-15T08:30:00Z",
    );
    expect(normalizeUtcIsoInput("2026-03-15")).toBe("2026-03-15T00:00:00Z");
    expect(normalizeUtcIsoInput("not-a-date")).toBe("");

    const parsed = parseAuditTrailSearchParams(
      new URLSearchParams(
        "event_type=ALL&claim_id=CLM-1\u0007&policy_ref=POL-3.1&from=2026-03-15T08:00&page=99999999",
      ),
    );
    expect(parsed.eventType).toBe("ALL");
    expect(parsed.claimId).toBe("CLM-1");
    expect(parsed.policyRef).toBe("POL-3.1");
    expect(parsed.from).toBe("2026-03-15T08:00:00Z");
    expect(parsed.page).toBe(1);

    const query = buildAuditLogsQueryParams(parsed);
    expect(query.event_type).toBeUndefined();
    expect(query.policy_ref).toBe("POL-3.1");
    expect(query.from).toBe("2026-03-15T08:00:00Z");

    const exportParams = buildAuditLogsExportParams(parsed, "csv");
    expect(exportParams.event_type).toBeUndefined();
    expect("page" in exportParams).toBe(false);

    const serialized = serializeAuditTrailSearchParams(parsed);
    expect(serialized.get("event_type")).toBeNull();
    expect(serialized.get("policy_ref")).toBe("POL-3.1");
  });

  it("sorts timeline events chronologically T0 -> T1", () => {
    const sorted = sortTimelineEvents([SAMPLE_T1_EVENT, SAMPLE_T0_EVENT]);
    expect(sorted[0]?.event_type).toBe("AUDIT_DECISION");
    expect(sorted[1]?.event_type).toBe("HUMAN_OVERRIDE");
  });

  it("parses safe ASCII filenames from Content-Disposition with fallback", () => {
    expect(
      parseExportFilename(
        'attachment; filename="auditguard_audit_logs_20260315.csv"',
        "csv",
      ),
    ).toBe("auditguard_audit_logs_20260315.csv");
    expect(
      parseExportFilename('attachment; filename="../../etc/passwd"', "csv"),
    ).toBe("auditguard_audit_logs.csv");
    expect(parseExportFilename(null, "jsonl")).toBe(
      "auditguard_audit_logs.jsonl",
    );
  });

  it("separates 422/503 ErrorResponse JSON from binary Blob in exportAuditLogs", async () => {
    const mockFetch = vi.fn<typeof globalThis.fetch>(async () => {
      return new Response(
        JSON.stringify({
          error: {
            code: "EXPORT_LIMIT_EXCEEDED",
            message: "导出结果集行数超过上限，请收窄筛选条件",
            request_id: "req-exp-422",
            details: { matched_rows: 50001, max_rows: 50000 },
            retryable: false,
          },
        }),
        {
          status: 422,
          headers: { "content-type": "application/json" },
        },
      );
    });

    const api = createApiClient({ fetch: mockFetch });
    await expect(
      api.exportAuditLogs({ format: "csv", event_type: "ALL" }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 422,
      code: "EXPORT_LIMIT_EXCEEDED",
    });

    const calledUrl = String(mockFetch.mock.calls[0]?.[0] ?? "");
    expect(calledUrl).toContain("format=csv");
    expect(calledUrl).not.toContain("event_type=ALL");
  });

  it("defers URL.revokeObjectURL by 1000ms after anchor.click() in triggerBlobDownload", () => {
    vi.useFakeTimers();
    try {
      const createObjectURLSpy = vi
        .spyOn(URL, "createObjectURL")
        .mockReturnValue("blob:http://localhost/deferred-csv");
      const revokeObjectURLSpy = vi
        .spyOn(URL, "revokeObjectURL")
        .mockImplementation(() => {});
      const anchorClickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, "click")
        .mockImplementation(() => {});

      triggerBlobDownload(new Blob(["a,b\r\n1,2\r\n"]), "report.csv");

      expect(createObjectURLSpy).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(999);
      expect(revokeObjectURLSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(revokeObjectURLSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).toHaveBeenCalledWith(
        "blob:http://localhost/deferred-csv",
      );
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("AuditTrailPage integration", () => {
  it("syncs multi-dimensional filters with URL, omits event_type=ALL, and enforces strict read-only UI", async () => {
    const getAuditLogsMock = vi.fn<
      (
        query?: AuditLogsQueryParams,
        signal?: AbortSignal,
      ) => Promise<AuditLogListResponse>
    >(async () => ({
      items: [SAMPLE_T1_EVENT, SAMPLE_T0_EVENT],
      page: 1,
      page_size: 20,
      total: 2,
      corrupted_line_count: 3,
    }));
    const client = createMockClient({ getAuditLogs: getAuditLogsMock });

    renderAuditTrailPage(client);

    await waitFor(() => {
      expect(screen.getByTestId("audit-readonly-badge")).toBeInTheDocument();
      expect(screen.getByTestId("corrupted-lines-banner")).toBeInTheDocument();
    });

    // Corrupted line isolation banner is displayed
    expect(screen.getByTestId("corrupted-lines-banner")).toHaveTextContent("3");

    // Strictly read-only: zero edit / override / delete buttons
    const allButtons = screen.getAllByRole("button");
    for (const btn of allButtons) {
      expect(btn.textContent ?? "").not.toMatch(/特批|修改|删除|退单/);
    }

    // Initial request must omit event_type when ALL
    expect(getAuditLogsMock).toHaveBeenCalledWith(
      expect.objectContaining({ page: 1, page_size: 20 }),
      expect.anything(),
    );
    const initialQueryArg = getAuditLogsMock.mock.calls[0]?.[0];
    expect(initialQueryArg?.event_type).toBeUndefined();

    // Apply policy_ref + UTC from filter
    fireEvent.change(screen.getByTestId("filter-policy-ref"), {
      target: { value: "POL-3.1" },
    });
    fireEvent.change(screen.getByTestId("filter-from-utc"), {
      target: { value: "2026-03-15T08:00" },
    });
    fireEvent.click(screen.getByTestId("apply-filters-btn"));

    await waitFor(() => {
      const search = screen.getByTestId("location-search").textContent ?? "";
      expect(search).toContain("policy_ref=POL-3.1");
      expect(search).toContain("from=2026-03-15T08%3A00%3A00Z");
      expect(search).not.toContain("event_type=");
    });

    await waitFor(() => {
      expect(getAuditLogsMock).toHaveBeenCalledWith(
        expect.objectContaining({
          policy_ref: "POL-3.1",
          from: "2026-03-15T08:00:00Z",
          page: 1,
        }),
        expect.anything(),
      );
    });
  });

  it("opens read-only T0 -> T1 lifecycle timeline drawer with full override_reason and original_policy_refs, and closes on Esc", async () => {
    const client = createMockClient();
    renderAuditTrailPage(client, "/audit-trail?event_type=HUMAN_OVERRIDE");

    await waitFor(() => {
      expect(
        screen.getByTestId("inspect-timeline-btn-evt_t1_002"),
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId("inspect-timeline-btn-evt_t1_002"));

    await waitFor(() => {
      expect(screen.getByTestId("audit-timeline-drawer")).toBeInTheDocument();
      expect(
        screen.getByTestId("timeline-event-AUDIT_DECISION"),
      ).toBeInTheDocument();
      expect(
        screen.getByTestId("timeline-event-HUMAN_OVERRIDE"),
      ).toBeInTheDocument();
    });

    // Verify chronological ordering T0 -> T1
    const listText =
      screen.getByTestId("timeline-events-list").textContent ?? "";
    expect(listText.indexOf("T0 · AUDIT_DECISION")).toBeGreaterThanOrEqual(0);
    expect(listText.indexOf("T1 · HUMAN_OVERRIDE")).toBeGreaterThan(
      listText.indexOf("T0 · AUDIT_DECISION"),
    );

    expect(screen.getByTestId("timeline-override-reason")).toHaveTextContent(
      "已核验财务总监签字特批函，准予例外放行（完整留痕）",
    );
    expect(
      screen.getByTestId("timeline-original-policy-refs"),
    ).toHaveTextContent("POL-3.1");
    expect(
      screen.getByTestId("timeline-original-policy-refs"),
    ).toHaveTextContent("POL-4.2");

    // IME composing Esc must NOT close drawer
    fireEvent.keyDown(window, { key: "Escape", isComposing: true });
    expect(screen.getByTestId("audit-timeline-drawer")).toBeInTheDocument();

    // Regular Esc closes drawer
    fireEvent.keyDown(window, { key: "Escape", isComposing: false });
    await waitFor(() => {
      expect(
        screen.queryByTestId("audit-timeline-drawer"),
      ).not.toBeInTheDocument();
    });
  });

  it("downloads Blob and schedules deferred object URL revocation on export success", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const createObjectURLSpy = vi
        .spyOn(URL, "createObjectURL")
        .mockReturnValue("blob:http://localhost/mock-csv");
      const revokeObjectURLSpy = vi
        .spyOn(URL, "revokeObjectURL")
        .mockImplementation(() => {});
      const anchorClickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, "click")
        .mockImplementation(() => {});

      const client = createMockClient();
      renderAuditTrailPage(client);

      await waitFor(() => {
        expect(screen.getByTestId("export-csv-btn")).toBeEnabled();
      });

      fireEvent.click(screen.getByTestId("export-csv-btn"));

      await waitFor(() => {
        expect(screen.getByTestId("export-success-banner")).toBeInTheDocument();
      });

      expect(createObjectURLSpy).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1000);
      expect(revokeObjectURLSpy).toHaveBeenCalledWith(
        "blob:http://localhost/mock-csv",
      );
      expect(screen.getByTestId("export-success-banner")).toHaveTextContent(
        "共 2 条事件",
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("aborts in-flight export and never triggers download when unmounted", async () => {
    const createObjectURLSpy = vi
      .spyOn(URL, "createObjectURL")
      .mockReturnValue("blob:should-not-download");

    let capturedSignal: AbortSignal | undefined;
    let resolvePendingExport:
      | ((
          value: Awaited<ReturnType<AuditGuardApiClient["exportAuditLogs"]>>,
        ) => void)
      | undefined;

    const exportMock = vi.fn<AuditGuardApiClient["exportAuditLogs"]>(
      (_params, exportOptions) => {
        capturedSignal = exportOptions?.signal;
        return new Promise((resolve) => {
          resolvePendingExport = resolve;
        });
      },
    );

    const client = createMockClient({ exportAuditLogs: exportMock });
    const { unmount } = renderAuditTrailPage(client);

    await waitFor(() => {
      expect(screen.getByTestId("export-csv-btn")).toBeEnabled();
    });

    fireEvent.click(screen.getByTestId("export-csv-btn"));

    await waitFor(() => {
      expect(exportMock).toHaveBeenCalledTimes(1);
    });
    expect(capturedSignal).toBeDefined();
    expect(capturedSignal?.aborted).toBe(false);

    unmount();
    expect(capturedSignal?.aborted).toBe(true);

    resolvePendingExport?.({
      blob: new Blob(["late"]),
      filename: "late.csv",
      format: "csv",
      exportedRows: 1,
      corruptedLines: 0,
      contentType: "text/csv; charset=utf-8",
    });
    await Promise.resolve();

    expect(createObjectURLSpy).not.toHaveBeenCalled();
  });

  it("shows sanitized error banner and NEVER triggers download on 422 EXPORT_LIMIT_EXCEEDED or 503 AUDIT_LOG_READ_ERROR", async () => {
    const createObjectURLSpy = vi
      .spyOn(URL, "createObjectURL")
      .mockReturnValue("blob:should-never-happen");

    const exportMock = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError({
          kind: "http",
          status: 422,
          code: "EXPORT_LIMIT_EXCEEDED",
          message: "导出结果集行数 (50001) 超过上限 (50000)，请收窄筛选条件",
          requestId: "req-422",
          details: {},
          retryable: false,
        }),
      )
      .mockRejectedValueOnce(
        new ApiError({
          kind: "http",
          status: 503,
          code: "AUDIT_LOG_READ_ERROR",
          message: "审计账本当前不可读，请稍后重试",
          requestId: "req-503",
          details: {},
          retryable: true,
        }),
      );

    const client = createMockClient({ exportAuditLogs: exportMock });
    renderAuditTrailPage(client);

    await waitFor(() => {
      expect(screen.getByTestId("export-csv-btn")).toBeEnabled();
    });

    // 422 EXPORT_LIMIT_EXCEEDED
    fireEvent.click(screen.getByTestId("export-csv-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("export-error-banner")).toHaveTextContent(
        "EXPORT_LIMIT_EXCEEDED",
      );
    });
    expect(createObjectURLSpy).not.toHaveBeenCalled();

    // 503 AUDIT_LOG_READ_ERROR
    fireEvent.click(screen.getByTestId("export-jsonl-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("export-error-banner")).toHaveTextContent(
        "AUDIT_LOG_READ_ERROR",
      );
    });
    expect(createObjectURLSpy).not.toHaveBeenCalled();
  });

  it("formats float latency_ms to 2 decimals and formats negative alert amount_diff via formatCurrency in timeline drawer (D3, D11)", async () => {
    const decisionEvent = {
      seq: 1,
      event_id: "evt-float-neg-1",
      event_type: "AUDIT_DECISION" as const,
      claim_id: "CLM-TIMELINE-FMT",
      employee_id: "EMP-1001",
      approver_id: null,
      status: "NEEDS_HUMAN_REVIEW" as const,
      decision: null,
      policy_version: "policy_v1",
      alerts: [
        {
          rule_id: "RULE_0" as const,
          message: "报销金额为负数，触发格式短路",
          amount_diff: "-450.00",
          related_claim_ids: [],
          policy_ref: "RULE_0",
          canonical_clause_id: null,
        },
      ],
      override_reason: null,
      original_policy_refs: [],
      claim_reason: "测试负数差额与浮点耗时格式化",
      llm_called: false,
      steps_executed: 1,
      latency_ms: 2.9475000010279473,
      processed_at: "2026-06-01T10:00:00Z",
      decided_at: null,
      logged_at: "2026-06-01T10:00:01Z",
    };

    const client = createMockClient({
      getAuditLogs: vi.fn(async () => ({
        items: [decisionEvent],
        page: 1,
        page_size: 20,
        total: 1,
        corrupted_line_count: 0,
      })),
    });

    renderAuditTrailPage(client);

    await waitFor(() => {
      expect(
        screen.getByTestId("inspect-timeline-btn-evt-float-neg-1"),
      ).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId("inspect-timeline-btn-evt-float-neg-1"));

    await waitFor(() => {
      expect(screen.getByTestId("audit-timeline-drawer")).toBeInTheDocument();
      expect(screen.getByTestId("timeline-latency")).toHaveTextContent(
        "2.95 ms",
      );
    });
    expect(screen.getByTestId("timeline-latency").textContent).not.toContain(
      "2.9475000010279473",
    );
    expect(screen.getByTestId("timeline-alert-amount-diff")).toHaveTextContent(
      "超标差额: -¥450.00",
    );
  });
});
