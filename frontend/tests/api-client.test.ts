import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  createApiClient,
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
