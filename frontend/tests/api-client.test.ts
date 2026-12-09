import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  AUDIT_SUBMIT_TIMEOUT_MS,
  type ClaimAuditResponse,
  type ClaimOverrideResponse,
  createApiClient,
  formatStrongIfMatch,
  parseBackendErrorResponse,
  shouldRetryApiError,
} from "../src/api/client.ts";
import {
  computeHealthRetryDelay,
  defaultQueryRetry,
  deriveBffConnectionState,
} from "../src/api/queries.ts";

describe("ApiError & ErrorResponse parsing", () => {
  it("parses structured backend ErrorResponse while preserving code, request_id, and retryable", () => {
    const err = parseBackendErrorResponse(404, {
      error: {
        code: "POLICY_CLAUSE_NOT_FOUND",
        message: "未找到制度条款 POL-9.9",
        request_id: "req-abc-123",
        details: { clause_ref: "POL-9.9" },
        retryable: false,
      },
    });

    expect(err).toBeInstanceOf(ApiError);
    expect(err.kind).toBe("http");
    expect(err.status).toBe(404);
    expect(err.code).toBe("POLICY_CLAUSE_NOT_FOUND");
    expect(err.message).toBe("未找到制度条款 POL-9.9");
    expect(err.requestId).toBe("req-abc-123");
    expect(err.details).toEqual({ clause_ref: "POL-9.9" });
    expect(err.retryable).toBe(false);
    expect(err.isConnectionFailure).toBe(false);
    expect(err.isClientError).toBe(true);
  });

  it("never retries 4xx or retryable===false errors", () => {
    const nonRetryable422 = parseBackendErrorResponse(422, {
      error: {
        code: "VALIDATION_ERROR",
        message: "参数不合法",
        request_id: "req-422",
        retryable: false,
      },
    });

    const retryableFlagged400 = parseBackendErrorResponse(400, {
      error: {
        code: "BAD_REQUEST",
        message: "非法请求",
        request_id: "req-400",
        retryable: true,
      },
    });

    const nonRetryable500 = parseBackendErrorResponse(500, {
      error: {
        code: "INTERNAL_FATAL",
        message: "不可重试内部错误",
        request_id: "req-500",
        retryable: false,
      },
    });

    const retryable503 = parseBackendErrorResponse(503, {
      error: {
        code: "SERVICE_UNAVAILABLE",
        message: "服务暂不可用",
        request_id: "req-503",
        retryable: true,
      },
    });

    expect(shouldRetryApiError(nonRetryable422)).toBe(false);
    expect(defaultQueryRetry(0, nonRetryable422)).toBe(false);

    expect(shouldRetryApiError(retryableFlagged400)).toBe(false);
    expect(defaultQueryRetry(0, retryableFlagged400)).toBe(false);

    expect(shouldRetryApiError(nonRetryable500)).toBe(false);
    expect(defaultQueryRetry(0, nonRetryable500)).toBe(false);

    expect(shouldRetryApiError(retryable503)).toBe(true);
    expect(defaultQueryRetry(0, retryable503)).toBe(true);
    expect(defaultQueryRetry(2, retryable503)).toBe(false);
  });

  it("distinguishes network disconnect errors from backend HTTP business errors", async () => {
    const failingNetworkFetch = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    }) as unknown as typeof globalThis.fetch;

    const networkClient = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: failingNetworkFetch,
    });

    await expect(networkClient.getSystemStatus()).rejects.toMatchObject({
      name: "ApiError",
      kind: "network",
      status: null,
      code: "BFF_UNREACHABLE",
      isConnectionFailure: true,
      retryable: true,
    });

    const businessErrorFetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          error: {
            code: "POLICY_NOT_FOUND",
            message: "制度版本不存在",
            request_id: "req-biz-404",
            details: {},
            retryable: false,
          },
        }),
        {
          status: 404,
          headers: { "Content-Type": "application/json" },
        },
      );
    }) as unknown as typeof globalThis.fetch;

    const businessClient = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: businessErrorFetch,
    });

    await expect(businessClient.getPolicy("policy_v99")).rejects.toMatchObject({
      name: "ApiError",
      kind: "http",
      status: 404,
      code: "POLICY_NOT_FOUND",
      requestId: "req-biz-404",
      isConnectionFailure: false,
      retryable: false,
    });
  });

  it("classifies proxy 502/504/500 plain-text or HTML responses as network disconnects", async () => {
    for (const status of [502, 504, 500] as const) {
      const proxyErrorFetch = vi.fn(async () => {
        return new Response(
          `<html><body>${status} Gateway Error</body></html>`,
          {
            status,
            headers: { "Content-Type": "text/html" },
          },
        );
      }) as unknown as typeof globalThis.fetch;

      const client = createApiClient({
        baseUrl: "http://127.0.0.1:8000",
        fetch: proxyErrorFetch,
      });

      await expect(client.getSystemStatus()).rejects.toMatchObject({
        name: "ApiError",
        kind: "network",
        status,
        code: "BFF_PROXY_UNREACHABLE",
        isConnectionFailure: true,
        retryable: true,
      });
    }
  });

  it("classifies 200 non-JSON HTML responses as non-retryable INVALID_JSON_RESPONSE", async () => {
    const html200Fetch = vi.fn(async () => {
      return new Response("<!doctype html><html><body>SPA</body></html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      });
    }) as unknown as typeof globalThis.fetch;

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: html200Fetch,
    });

    await expect(client.getSystemStatus()).rejects.toMatchObject({
      name: "ApiError",
      kind: "http",
      status: null,
      code: "INVALID_JSON_RESPONSE",
      isConnectionFailure: false,
      retryable: false,
    });
  });

  it("propagates caller AbortSignal cancellation without misclassifying as timeout or network error", async () => {
    const callerController = new AbortController();
    const slowFetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const signal = input instanceof Request ? input.signal : init?.signal;
      return new Promise<Response>((_resolve, reject) => {
        const onAbort = (): void => {
          reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
        };
        if (signal?.aborted) {
          onAbort();
          return;
        }
        signal?.addEventListener("abort", onAbort, { once: true });
      });
    }) as unknown as typeof globalThis.fetch;

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: slowFetch,
      defaultTimeoutMs: 5_000,
    });

    const promise = client.getSystemStatus(callerController.signal);
    const abortReason = new DOMException("Query cancelled", "AbortError");
    callerController.abort(abortReason);

    await expect(promise).rejects.toBe(abortReason);
  });

  it("classifies request timeout as ApiError with kind=timeout", async () => {
    const slowFetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const signal = input instanceof Request ? input.signal : init?.signal;
      return new Promise<Response>((_resolve, reject) => {
        const onAbort = (): void => {
          reject(
            signal?.reason ?? new DOMException("Timed out", "TimeoutError"),
          );
        };
        if (signal?.aborted) {
          onAbort();
          return;
        }
        signal?.addEventListener("abort", onAbort, { once: true });
      });
    }) as unknown as typeof globalThis.fetch;

    const timeoutClient = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: slowFetch,
      defaultTimeoutMs: 25,
    });

    await expect(timeoutClient.getSystemStatus()).rejects.toMatchObject({
      name: "ApiError",
      kind: "timeout",
      status: null,
      code: "REQUEST_TIMEOUT",
      isConnectionFailure: true,
      retryable: true,
    });
  });
});

describe("Health probe backoff & 3-state connection mapping", () => {
  it("computes exponential backoff 1s, 2s, 4s, 8s capped at 30s", () => {
    expect(computeHealthRetryDelay(0)).toBe(1000);
    expect(computeHealthRetryDelay(1)).toBe(2000);
    expect(computeHealthRetryDelay(2)).toBe(4000);
    expect(computeHealthRetryDelay(3)).toBe(8000);
    expect(computeHealthRetryDelay(4)).toBe(16000);
    expect(computeHealthRetryDelay(5)).toBe(30000);
    expect(computeHealthRetryDelay(10)).toBe(30000);
  });

  it("maps TanStack Query state to connected / reconnecting / offline", () => {
    expect(
      deriveBffConnectionState({
        status: "success",
        fetchStatus: "idle",
        failureCount: 0,
      }),
    ).toBe("connected");

    expect(
      deriveBffConnectionState({
        status: "pending",
        fetchStatus: "fetching",
        failureCount: 0,
      }),
    ).toBe("reconnecting");

    expect(
      deriveBffConnectionState({
        status: "error",
        fetchStatus: "fetching",
        failureCount: 2,
      }),
    ).toBe("reconnecting");

    expect(
      deriveBffConnectionState({
        status: "error",
        fetchStatus: "idle",
        failureCount: 4,
      }),
    ).toBe("offline");

    // First attempt of a new 15s reconnect probe after offline (failureCount reset to 0)
    expect(
      deriveBffConnectionState({
        status: "error",
        fetchStatus: "fetching",
        failureCount: 0,
      }),
    ).toBe("reconnecting");

    // Routine background refresh while healthy remains connected
    expect(
      deriveBffConnectionState({
        status: "success",
        fetchStatus: "fetching",
        failureCount: 0,
      }),
    ).toBe("connected");
  });
});

describe("auditClaim client contract", () => {
  it("uses 36_000ms default submit timeout and forwards Idempotency-Key header", async () => {
    expect(AUDIT_SUBMIT_TIMEOUT_MS).toBe(36_000);

    let capturedHeader: string | null = null;
    let capturedMethod = "";
    let capturedUrl = "";

    const mockResponse: ClaimAuditResponse = {
      claim_record_id: "CLM-TEST-1",
      effective_status: "AUTO_PASS",
      has_infra_llm_error: false,
      has_system_fallback: false,
      history_source: "none",
      idempotency_replayed: false,
      mode: "mock",
      queued_for_review: false,
      raw_claim_snapshot: { claim_id: "CLM-TEST-1", amount: "1200.00" },
      sanitized_prompt_preview: null,
      trace: {
        latency_ms: 15,
        llm_called: false,
        llm_usage: null,
        steps_executed: 2,
        result: {
          claim_id: "CLM-TEST-1",
          status: "AUTO_PASS",
          processed_at: "2026-03-15T10:00:00Z",
          alerts: [],
        },
      },
    };

    const customFetch = vi.fn(async (input: RequestInfo | URL) => {
      if (input instanceof Request) {
        capturedHeader = input.headers.get("Idempotency-Key");
        capturedMethod = input.method;
        capturedUrl = input.url;
      }
      return new Response(JSON.stringify(mockResponse), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof globalThis.fetch;

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: customFetch,
    });

    const data = await client.auditClaim(
      {
        raw_claim: { claim_id: "CLM-TEST-1", amount: "1200.00" },
        mode: "mock",
        auto_attach_db_history: true,
      },
      { idempotencyKey: "idem-key-uuid-001" },
    );

    expect(data.claim_record_id).toBe("CLM-TEST-1");
    expect(capturedMethod).toBe("POST");
    expect(capturedUrl).toBe("http://127.0.0.1:8000/api/v1/claims/audit");
    expect(capturedHeader).toBe("idem-key-uuid-001");
  });

  it("unpacks 422/429/409/413 structured audit error envelopes accurately", async () => {
    const cases = [
      {
        status: 422,
        code: "LIVE_API_KEY_NOT_CONFIGURED",
        message: "后端未配置实弹模型 API Key",
        retryable: false,
      },
      {
        status: 429,
        code: "RATE_LIMIT_LOCAL",
        message: "请求过于频繁，请稍后重试",
        retryable: true,
      },
      {
        status: 409,
        code: "IDEMPOTENCY_CONFLICT_IN_PROGRESS",
        message: "相同幂等键请求正在处理中",
        retryable: true,
      },
      {
        status: 422,
        code: "IDEMPOTENCY_PAYLOAD_MISMATCH",
        message: "相同幂等键对应的请求体摘要不一致",
        retryable: false,
      },
      {
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        message: "请求体超过 256 KB 上限",
        retryable: false,
      },
    ];

    for (const c of cases) {
      const customFetch = vi.fn(async () => {
        return new Response(
          JSON.stringify({
            error: {
              code: c.code,
              message: c.message,
              request_id: `req-${c.code}`,
              details: {},
              retryable: c.retryable,
            },
          }),
          {
            status: c.status,
            headers: { "Content-Type": "application/json" },
          },
        );
      }) as unknown as typeof globalThis.fetch;

      const client = createApiClient({
        baseUrl: "http://127.0.0.1:8000",
        fetch: customFetch,
      });

      await expect(
        client.auditClaim({
          raw_claim: { claim_id: "CLM-ERR" },
          mode: "mock",
          auto_attach_db_history: true,
        }),
      ).rejects.toMatchObject({
        name: "ApiError",
        kind: "http",
        status: c.status,
        code: c.code,
        message: c.message,
        requestId: `req-${c.code}`,
      });
    }
  });

  it("preserves kind=timeout on auditClaim timeout for unknown-outcome retry", async () => {
    const slowFetch = vi.fn(
      (_input: RequestInfo | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          const signal =
            _input instanceof Request ? _input.signal : init?.signal;
          if (signal) {
            signal.addEventListener("abort", () => {
              const abortErr = new Error("Aborted due to timeout");
              abortErr.name = "TimeoutError";
              reject(abortErr);
            });
          }
        }),
    ) as unknown as typeof globalThis.fetch;

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: slowFetch,
    });

    await expect(
      client.auditClaim(
        {
          raw_claim: { claim_id: "CLM-SLOW" },
          mode: "mock",
          auto_attach_db_history: true,
        },
        { idempotencyKey: "idem-slow-1", timeoutMs: 25 },
      ),
    ).rejects.toMatchObject({
      name: "ApiError",
      kind: "timeout",
      code: "REQUEST_TIMEOUT",
      isConnectionFailure: true,
    });
  });
});

describe("overrideClaim client contract", () => {
  it("normalizes strong If-Match ETag for both quoted and unquoted values", () => {
    expect(formatStrongIfMatch("evt_123")).toBe('"evt_123"');
    expect(formatStrongIfMatch('"evt_123"')).toBe('"evt_123"');
    expect(formatStrongIfMatch("  evt_abc  ")).toBe('"evt_abc"');
  });

  it("sends POST /api/v1/claims/{claim_id}/override with Idempotency-Key and strong If-Match", async () => {
    let capturedUrl = "";
    let capturedMethod = "";
    let capturedIdem: string | null = null;
    let capturedIfMatch: string | null = null;

    const mockOverrideResponse: ClaimOverrideResponse = {
      claim_id: "CLM/2026#01",
      effective_status: "OVERRIDDEN_APPROVED",
      etag: "evt_override_01",
      idempotency_replayed: false,
      override_record: {
        event_id: "evt_override_01",
        event_type: "HUMAN_OVERRIDE",
        claim_id: "CLM/2026#01",
        original_status: "NEEDS_HUMAN_REVIEW",
        original_policy_refs: ["POL-3.1"],
        decision: "APPROVE",
        approver_id: "FIN-AUDITOR-01",
        override_reason: "已核验发票与总监审批单，特批放行",
        decided_at: "2026-03-16T08:00:00Z",
        logged_at: "2026-03-16T08:00:01Z",
      },
    };

    const customFetch = vi.fn(async (input: RequestInfo | URL) => {
      if (input instanceof Request) {
        capturedUrl = input.url;
        capturedMethod = input.method;
        capturedIdem = input.headers.get("Idempotency-Key");
        capturedIfMatch = input.headers.get("If-Match");
      }
      return new Response(JSON.stringify(mockOverrideResponse), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof globalThis.fetch;

    const client = createApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetch: customFetch,
    });

    const res = await client.overrideClaim(
      "CLM/2026#01",
      {
        approver_id: "FIN-AUDITOR-01",
        decision: "APPROVE",
        override_reason: "已核验发票与总监审批单，特批放行",
      },
      {
        idempotencyKey: "idem-ovr-001",
        ifMatch: "evt_audit_001",
      },
    );

    expect(res.effective_status).toBe("OVERRIDDEN_APPROVED");
    expect(capturedMethod).toBe("POST");
    expect(capturedUrl).toBe(
      "http://127.0.0.1:8000/api/v1/claims/CLM%2F2026%2301/override",
    );
    expect(capturedIdem).toBe("idem-ovr-001");
    expect(capturedIfMatch).toBe('"evt_audit_001"');
  });

  it("preserves status, code, and retryable on 403/404/409/412/422 override errors", async () => {
    const errorCases = [
      { status: 403, code: "SELF_APPROVAL_FORBIDDEN", retryable: false },
      { status: 404, code: "CLAIM_NOT_FOUND", retryable: false },
      { status: 409, code: "OVERRIDE_ALREADY_EXISTS", retryable: false },
      { status: 412, code: "PRECONDITION_FAILED", retryable: false },
      { status: 422, code: "INVALID_OVERRIDE_REASON", retryable: false },
    ];

    for (const c of errorCases) {
      const customFetch = vi.fn(async () => {
        return new Response(
          JSON.stringify({
            error: {
              code: c.code,
              message: `Error ${c.code}`,
              request_id: `req-${c.status}`,
              details: {},
              retryable: c.retryable,
            },
          }),
          {
            status: c.status,
            headers: { "Content-Type": "application/json" },
          },
        );
      }) as unknown as typeof globalThis.fetch;

      const client = createApiClient({
        baseUrl: "http://127.0.0.1:8000",
        fetch: customFetch,
      });

      await expect(
        client.overrideClaim(
          "CLM-1",
          {
            approver_id: "FIN-AUDITOR-01",
            decision: "APPROVE",
            override_reason: "有效审批理由说明",
          },
          { idempotencyKey: "idem-1", ifMatch: '"evt-1"' },
        ),
      ).rejects.toMatchObject({
        name: "ApiError",
        status: c.status,
        code: c.code,
        retryable: c.retryable,
      });
    }
  });
});
