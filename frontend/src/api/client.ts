import createClient, { type Client } from "openapi-fetch";
import type { components, paths } from "./generated/schema.d.ts";
import {
  type EvalRunStreamHandlers,
  streamClaimAudit,
  streamEvalRunEvents,
} from "./sse.ts";

export type SystemStatusResponse =
  components["schemas"]["SystemStatusResponse"];
export type AutoPassLimitsView = components["schemas"]["AutoPassLimitsView"];
export type PolicyResponse = components["schemas"]["PolicyResponse"];
export type PolicyClauseSummary = components["schemas"]["PolicyClauseSummary"];
export type PolicyClauseResponse =
  components["schemas"]["PolicyClauseResponse"];
export type SystemPresetsResponse =
  components["schemas"]["SystemPresetsResponse"];
export type SystemPresetItem = components["schemas"]["SystemPresetItem"];
export type ClaimListResponse = components["schemas"]["ClaimListResponse"];
export type ClaimSummaryItem = components["schemas"]["ClaimSummaryItem"];
export type ClaimDetailResponse = components["schemas"]["ClaimDetailResponse"];
export type ClaimOverrideRequest =
  components["schemas"]["ClaimOverrideRequest"];
export type ClaimOverrideResponse =
  components["schemas"]["ClaimOverrideResponse"];
export type HumanOverrideRecord = components["schemas"]["HumanOverrideRecord"];
export type AuditEventItem = components["schemas"]["AuditEventItem"];
export type AuditLogListResponse =
  components["schemas"]["AuditLogListResponse"];
export type ClaimAuditRequest = components["schemas"]["ClaimAuditRequest"];
export type ClaimAuditResponse = components["schemas"]["ClaimAuditResponse"];
export type AuditTraceView = components["schemas"]["AuditTraceView"];
export type AuditResultView = components["schemas"]["AuditResultView"];
export type AlertView = components["schemas"]["AlertView"];
export type LLMUsage = components["schemas"]["LLMUsage"];
export type StepTimingItem = components["schemas"]["StepTimingItem"];
export type RelatedClaimDetail = components["schemas"]["RelatedClaimDetail"];
export type SseStepUpdateEvent = components["schemas"]["SseStepUpdateEvent"];
export type SseCompleteEvent = components["schemas"]["SseCompleteEvent"];
export type SseErrorEvent = components["schemas"]["SseErrorEvent"];
export type EvalCategoryView = components["schemas"]["EvalCategoryView"];
export type EvalEconomicsView = components["schemas"]["EvalEconomicsView"];
export type EvalErrorCaseView = components["schemas"]["EvalErrorCaseView"];
export type EvalGateResultView = components["schemas"]["EvalGateResultView"];
export type EvalGateThresholdsView =
  components["schemas"]["EvalGateThresholdsView"];
export type EvalLatencyView = components["schemas"]["EvalLatencyView"];
export type EvalLedgerView = components["schemas"]["EvalLedgerView"];
export type EvalReportDocument = components["schemas"]["EvalReportDocument"];
export type EvalReportListResponse =
  components["schemas"]["EvalReportListResponse"];
export type EvalReportSummaryItem =
  components["schemas"]["EvalReportSummaryItem"];
export type EvalResilienceView = components["schemas"]["EvalResilienceView"];
export type EvalRollingMetricsView =
  components["schemas"]["EvalRollingMetricsView"];
export type EvalRunCreateRequest =
  components["schemas"]["EvalRunCreateRequest"];
export type EvalRunDetailResponse =
  components["schemas"]["EvalRunDetailResponse"];
export type EvalRunListResponse = components["schemas"]["EvalRunListResponse"];
export type EvalRunResumeRequest =
  components["schemas"]["EvalRunResumeRequest"];
export type EvalRunSummaryItem = components["schemas"]["EvalRunSummaryItem"];
export type EvalSseCircuitBreakerData =
  components["schemas"]["EvalSseCircuitBreakerData"];
export type EvalSseDoneData = components["schemas"]["EvalSseDoneData"];
export type EvalSseProgressData = components["schemas"]["EvalSseProgressData"];
export type EvalSseSnapshotData = components["schemas"]["EvalSseSnapshotData"];
export type SseEvalCircuitBreakerEvent =
  components["schemas"]["SseEvalCircuitBreakerEvent"];
export type SseEvalDoneEvent = components["schemas"]["SseEvalDoneEvent"];
export type SseEvalProgressEvent =
  components["schemas"]["SseEvalProgressEvent"];
export type SseEvalSnapshotEvent =
  components["schemas"]["SseEvalSnapshotEvent"];
export type ErrorEnvelope = components["schemas"]["ErrorEnvelope"];
export type ErrorResponse = components["schemas"]["ErrorResponse"];

export type ClaimsQueryParams =
  paths["/api/v1/claims"]["get"]["parameters"]["query"];
export type AuditLogsQueryParams =
  paths["/api/v1/audit-logs"]["get"]["parameters"]["query"];
export type AuditLogsExportQueryParams =
  paths["/api/v1/audit-logs/export"]["get"]["parameters"]["query"];
export type EvalRunsQueryParams =
  paths["/api/v1/evals/runs"]["get"]["parameters"]["query"];

export type AuditExportFormat = "csv" | "jsonl";

export interface AuditLogsExportParams {
  format: AuditExportFormat;
  event_type?: "AUDIT_DECISION" | "HUMAN_OVERRIDE" | "ALL" | null;
  claim_id?: string | null;
  employee_id?: string | null;
  approver_id?: string | null;
  policy_ref?: string | null;
  from?: string | null;
  to?: string | null;
}

export interface AuditLogsExportResult {
  blob: Blob;
  filename: string;
  format: AuditExportFormat;
  exportedRows: number | null;
  corruptedLines: number | null;
  contentType: string;
}

export interface AuditLogsExportOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export type ApiErrorKind = "network" | "timeout" | "http";

export const DEFAULT_READ_TIMEOUT_MS = 10_000;
export const AUDIT_SUBMIT_TIMEOUT_MS = 36_000;
export const AUDIT_EXPORT_TIMEOUT_MS = 60_000;

export interface AuditClaimOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface AuditClaimStreamCallbacks {
  onStepUpdate?: (step: StepTimingItem) => void;
  onComplete?: (result: ClaimAuditResponse) => void;
  onError?: (error: ApiError) => void;
}

export interface AuditClaimStreamOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
  callbacks?: AuditClaimStreamCallbacks;
}

export interface EvalRunStreamClientOptions {
  signal?: AbortSignal;
}

export interface OverrideClaimOptions {
  idempotencyKey: string;
  ifMatch: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

/**
 * Formats a strong ETag header value compatible with both quoted (`"evt_1"`)
 * and unquoted (`evt_1`) inputs.
 */
export function formatStrongIfMatch(etag: string): string {
  const trimmed = etag.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed;
  }
  return `"${trimmed}"`;
}

export interface ApiErrorInit {
  kind: ApiErrorKind;
  status: number | null;
  code: string;
  message: string;
  requestId: string | null;
  details: Record<string, unknown>;
  retryable: boolean;
  cause?: unknown;
}

/**
 * Strongly typed API error distinguishing network/timeout disconnects from
 * structured backend business errors (4xx/5xx ErrorResponse).
 */
export class ApiError extends Error {
  public readonly kind: ApiErrorKind;
  public readonly status: number | null;
  public readonly code: string;
  public readonly requestId: string | null;
  public readonly details: Record<string, unknown>;
  public readonly retryable: boolean;

  public constructor(init: ApiErrorInit) {
    super(
      init.message,
      init.cause !== undefined ? { cause: init.cause } : undefined,
    );
    this.name = "ApiError";
    this.kind = init.kind;
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    this.details = init.details;
    this.retryable = init.retryable;
  }

  public get isConnectionFailure(): boolean {
    return this.kind === "network" || this.kind === "timeout";
  }

  public get isClientError(): boolean {
    return (
      this.kind === "http" &&
      this.status !== null &&
      this.status >= 400 &&
      this.status < 500
    );
  }
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}

export function shouldRetryApiError(error: unknown): boolean {
  if (!isApiError(error)) {
    return false;
  }
  if (error.isConnectionFailure) {
    return true;
  }
  if (error.retryable === false) {
    return false;
  }
  if (error.isClientError) {
    return false;
  }
  return error.retryable;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Parses backend ErrorResponse `{ error: { code, message, request_id, details, retryable } }`
 * into an ApiError instance without leaking raw stack traces.
 *
 * Non-JSON / empty gateway responses (502/503/504 or proxy-synthesized 500) are
 * classified as `kind: "network"` so the UI distinguishes BFF/proxy disconnects
 * from structured backend business errors.
 */
export function parseBackendErrorResponse(
  status: number,
  body: unknown,
): ApiError {
  const defaultRetryable = status >= 500;

  if (isRecord(body) && isRecord(body.error)) {
    const envelope = body.error;
    const code =
      typeof envelope.code === "string" && envelope.code.trim().length > 0
        ? envelope.code.trim()
        : `HTTP_${status}`;
    const message =
      typeof envelope.message === "string" && envelope.message.trim().length > 0
        ? envelope.message.trim()
        : `请求失败 (HTTP ${status})`;
    const requestId =
      typeof envelope.request_id === "string" &&
      envelope.request_id.trim().length > 0
        ? envelope.request_id.trim()
        : null;
    const details = isRecord(envelope.details) ? envelope.details : {};
    const retryable =
      typeof envelope.retryable === "boolean"
        ? envelope.retryable
        : defaultRetryable;

    return new ApiError({
      kind: "http",
      status,
      code,
      message,
      requestId,
      details,
      retryable,
    });
  }

  const isProxyDisconnectStatus =
    status === 502 || status === 503 || status === 504 || status === 500;

  if (isProxyDisconnectStatus) {
    return new ApiError({
      kind: "network",
      status,
      code: "BFF_PROXY_UNREACHABLE",
      message: `无法连接到 BFF 服务（网关返回 HTTP ${status}），请确认本地后端已启动`,
      requestId: null,
      details: {},
      retryable: true,
    });
  }

  if (status === 413) {
    return new ApiError({
      kind: "http",
      status,
      code: "PAYLOAD_TOO_LARGE",
      message: "请求体超过 256 KB 上限，请精简报销单内容后重试",
      requestId: null,
      details: {},
      retryable: false,
    });
  }

  return new ApiError({
    kind: "http",
    status,
    code: `HTTP_${status}`,
    message:
      status >= 500
        ? `BFF 服务异常 (HTTP ${status})，请稍后重试`
        : `请求被拒绝 (HTTP ${status})`,
    requestId: null,
    details: {},
    retryable: defaultRetryable,
  });
}

function normalizeFetchException(
  err: unknown,
  timeoutTriggered: boolean,
): ApiError {
  if (isApiError(err)) {
    return err;
  }

  if (err instanceof SyntaxError) {
    return new ApiError({
      kind: "http",
      status: null,
      code: "INVALID_JSON_RESPONSE",
      message: "服务端返回了非 JSON 响应体，请检查代理配置或 BFF 状态",
      requestId: null,
      details: {},
      retryable: false,
      cause: err,
    });
  }

  const isTimeoutDomException =
    err instanceof Error &&
    (err.name === "TimeoutError" ||
      (timeoutTriggered && err.name === "AbortError"));

  if (isTimeoutDomException) {
    return new ApiError({
      kind: "timeout",
      status: null,
      code: "REQUEST_TIMEOUT",
      message: "请求 BFF 超时，请检查本地后端服务状态或网络连接",
      requestId: null,
      details: {},
      retryable: true,
      cause: err,
    });
  }

  return new ApiError({
    kind: "network",
    status: null,
    code: "BFF_UNREACHABLE",
    message: "无法连接到 BFF 服务（127.0.0.1:8000），请确认后端已启动",
    requestId: null,
    details: {},
    retryable: true,
    cause: err,
  });
}

/**
 * Combines a caller AbortSignal with a read timeout AbortSignal.timeout(ms).
 */
export function buildReadSignal(
  callerSignal?: AbortSignal,
  timeoutMs: number = DEFAULT_READ_TIMEOUT_MS,
): { signal: AbortSignal; didTimeout: () => boolean } {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);

  if (!callerSignal) {
    return {
      signal: timeoutSignal,
      didTimeout: () => timeoutSignal.aborted,
    };
  }

  if (typeof AbortSignal.any === "function") {
    return {
      signal: AbortSignal.any([callerSignal, timeoutSignal]),
      didTimeout: () => timeoutSignal.aborted && !callerSignal.aborted,
    };
  }

  const controller = new AbortController();
  const onAbort = (): void => {
    controller.abort(
      callerSignal.aborted ? callerSignal.reason : timeoutSignal.reason,
    );
  };
  if (callerSignal.aborted || timeoutSignal.aborted) {
    onAbort();
  } else {
    callerSignal.addEventListener("abort", onAbort, { once: true });
    timeoutSignal.addEventListener("abort", onAbort, { once: true });
  }
  return {
    signal: controller.signal,
    didTimeout: () => timeoutSignal.aborted && !callerSignal.aborted,
  };
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetch?: typeof globalThis.fetch;
  defaultTimeoutMs?: number;
  auditTimeoutMs?: number;
}

export interface AuditGuardApiClient {
  raw: Client<paths>;
  getSystemStatus: (signal?: AbortSignal) => Promise<SystemStatusResponse>;
  getPolicy: (version: string, signal?: AbortSignal) => Promise<PolicyResponse>;
  getPolicyClause: (
    version: string,
    clauseRef: string,
    signal?: AbortSignal,
  ) => Promise<PolicyClauseResponse>;
  getSystemPresets: (signal?: AbortSignal) => Promise<SystemPresetsResponse>;
  getClaims: (
    query?: ClaimsQueryParams,
    signal?: AbortSignal,
  ) => Promise<ClaimListResponse>;
  getClaim: (
    claimId: string,
    signal?: AbortSignal,
  ) => Promise<ClaimDetailResponse>;
  overrideClaim: (
    claimId: string,
    payload: ClaimOverrideRequest,
    options: OverrideClaimOptions,
  ) => Promise<ClaimOverrideResponse>;
  getAuditLogs: (
    query?: AuditLogsQueryParams,
    signal?: AbortSignal,
  ) => Promise<AuditLogListResponse>;
  exportAuditLogs: (
    params: AuditLogsExportParams,
    options?: AuditLogsExportOptions,
  ) => Promise<AuditLogsExportResult>;
  auditClaim: (
    body: ClaimAuditRequest,
    options?: AuditClaimOptions,
  ) => Promise<ClaimAuditResponse>;
  auditClaimStream: (
    body: ClaimAuditRequest,
    options?: AuditClaimStreamOptions,
  ) => Promise<ClaimAuditResponse>;
  getEvalReports: (signal?: AbortSignal) => Promise<EvalReportListResponse>;
  getEvalReport: (
    reportId: string,
    signal?: AbortSignal,
  ) => Promise<EvalReportDocument>;
  getEvalRuns: (
    query?: EvalRunsQueryParams,
    signal?: AbortSignal,
  ) => Promise<EvalRunListResponse>;
  getEvalRun: (
    jobId: string,
    signal?: AbortSignal,
  ) => Promise<EvalRunDetailResponse>;
  startEvalRun: (
    payload: EvalRunCreateRequest,
    signal?: AbortSignal,
  ) => Promise<EvalRunDetailResponse>;
  cancelEvalRun: (
    jobId: string,
    signal?: AbortSignal,
  ) => Promise<EvalRunDetailResponse>;
  resumeEvalRun: (
    jobId: string,
    payload?: EvalRunResumeRequest,
    signal?: AbortSignal,
  ) => Promise<EvalRunDetailResponse>;
  streamEvalRunEvents: (
    jobId: string,
    handlers?: EvalRunStreamHandlers,
    options?: EvalRunStreamClientOptions,
  ) => Promise<EvalRunDetailResponse | null>;
}

function parseNonNegativeHeaderInt(value: string | null): number | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

/**
 * Extracts a safe ASCII filename from Content-Disposition header,
 * falling back to `auditguard_audit_logs.{format}`.
 */
export function parseExportFilename(
  contentDisposition: string | null,
  format: AuditExportFormat,
): string {
  const fallback = `auditguard_audit_logs.${format}`;
  if (!contentDisposition) {
    return fallback;
  }
  const quotedMatch = /filename="([^"]+)"/i.exec(contentDisposition);
  const unquotedMatch = /filename=([^;\s]+)/i.exec(contentDisposition);
  const rawName = (quotedMatch?.[1] ?? unquotedMatch?.[1] ?? "").trim();
  if (!rawName) {
    return fallback;
  }
  // Keep strictly safe ASCII filename characters (no path separators or control chars)
  const safeName = rawName.replace(/[^A-Za-z0-9._-]/g, "");
  if (!safeName || safeName.startsWith(".")) {
    return fallback;
  }
  return safeName;
}

function buildAuditExportQueryString(params: AuditLogsExportParams): string {
  const search = new URLSearchParams();
  search.set("format", params.format);
  if (
    params.event_type === "AUDIT_DECISION" ||
    params.event_type === "HUMAN_OVERRIDE"
  ) {
    search.set("event_type", params.event_type);
  }
  const optionalPairs: ReadonlyArray<[string, string | null | undefined]> = [
    ["claim_id", params.claim_id],
    ["employee_id", params.employee_id],
    ["approver_id", params.approver_id],
    ["policy_ref", params.policy_ref],
    ["from", params.from],
    ["to", params.to],
  ];
  for (const [key, val] of optionalPairs) {
    if (typeof val === "string" && val.trim().length > 0) {
      search.set(key, val.trim());
    }
  }
  return search.toString();
}

export function createApiClient(
  options: ApiClientOptions = {},
): AuditGuardApiClient {
  const defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_READ_TIMEOUT_MS;
  const auditTimeoutMs = options.auditTimeoutMs ?? AUDIT_SUBMIT_TIMEOUT_MS;
  const raw = createClient<paths>({
    baseUrl: options.baseUrl ?? "",
    fetch: options.fetch,
  });

  async function executeRequest<T>(
    run: (signal: AbortSignal) => Promise<{
      data?: T;
      error?: unknown;
      response: Response;
    }>,
    callerSignal?: AbortSignal,
    timeoutMs: number = defaultTimeoutMs,
  ): Promise<T> {
    const { signal, didTimeout } = buildReadSignal(callerSignal, timeoutMs);

    try {
      const { data, error, response } = await run(signal);
      if (error !== undefined || !response.ok) {
        throw parseBackendErrorResponse(response.status, error);
      }
      if (data === undefined) {
        throw new ApiError({
          kind: "http",
          status: response.status,
          code: "EMPTY_RESPONSE",
          message: "服务端返回空响应体",
          requestId: null,
          details: {},
          retryable: false,
        });
      }
      return data;
    } catch (err) {
      if (callerSignal?.aborted && !didTimeout()) {
        throw err;
      }
      throw normalizeFetchException(err, didTimeout());
    }
  }

  return {
    raw,
    getSystemStatus: (signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/system/status", { signal: readSignal }),
        signal,
      ),
    getPolicy: (version: string, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/policies/{version}", {
            params: { path: { version } },
            signal: readSignal,
          }),
        signal,
      ),
    getPolicyClause: (
      version: string,
      clauseRef: string,
      signal?: AbortSignal,
    ) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/policies/{version}/clauses/{clause_ref}", {
            params: { path: { version, clause_ref: clauseRef } },
            signal: readSignal,
          }),
        signal,
      ),
    getSystemPresets: (signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/system/presets", { signal: readSignal }),
        signal,
      ),
    getClaims: (query?: ClaimsQueryParams, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/claims", {
            params: { query },
            signal: readSignal,
          }),
        signal,
      ),
    getClaim: (claimId: string, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/claims/{claim_id}", {
            params: { path: { claim_id: claimId } },
            signal: readSignal,
          }),
        signal,
      ),
    overrideClaim: (
      claimId: string,
      payload: ClaimOverrideRequest,
      overrideOptions: OverrideClaimOptions,
    ) =>
      executeRequest(
        (reqSignal) =>
          raw.POST("/api/v1/claims/{claim_id}/override", {
            params: {
              path: { claim_id: claimId },
              header: {
                "Idempotency-Key": overrideOptions.idempotencyKey,
                "If-Match": formatStrongIfMatch(overrideOptions.ifMatch),
              },
            },
            body: payload,
            signal: reqSignal,
          }),
        overrideOptions.signal,
        overrideOptions.timeoutMs ?? defaultTimeoutMs,
      ),
    getAuditLogs: (query?: AuditLogsQueryParams, signal?: AbortSignal) => {
      const normalizedQuery: AuditLogsQueryParams = query
        ? {
            ...query,
            event_type:
              query.event_type === "AUDIT_DECISION" ||
              query.event_type === "HUMAN_OVERRIDE"
                ? query.event_type
                : undefined,
          }
        : undefined;
      return executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/audit-logs", {
            params: { query: normalizedQuery },
            signal: readSignal,
          }),
        signal,
      );
    },
    exportAuditLogs: async (
      params: AuditLogsExportParams,
      exportOptions?: AuditLogsExportOptions,
    ): Promise<AuditLogsExportResult> => {
      const fetchImpl = options.fetch ?? globalThis.fetch;
      const baseUrl = (options.baseUrl ?? "").replace(/\/+$/, "");
      const qs = buildAuditExportQueryString(params);
      const url = `${baseUrl}/api/v1/audit-logs/export?${qs}`;
      const { signal, didTimeout } = buildReadSignal(
        exportOptions?.signal,
        exportOptions?.timeoutMs ?? AUDIT_EXPORT_TIMEOUT_MS,
      );

      try {
        const response = await fetchImpl(url, {
          method: "GET",
          headers: {
            Accept:
              params.format === "csv"
                ? "text/csv, application/json"
                : "application/x-ndjson, application/json",
          },
          signal,
        });

        // [Redline 6] Strictly separate non-2xx ErrorResponse JSON from binary Blob download
        if (!response.ok) {
          let errorBody: unknown = null;
          try {
            const text = await response.text();
            if (text.trim().length > 0) {
              errorBody = JSON.parse(text) as unknown;
            }
          } catch {
            errorBody = null;
          }
          throw parseBackendErrorResponse(response.status, errorBody);
        }

        const blob = await response.blob();
        const filename = parseExportFilename(
          response.headers.get("content-disposition"),
          params.format,
        );
        const exportedRows = parseNonNegativeHeaderInt(
          response.headers.get("x-auditguard-export-rows"),
        );
        const corruptedLines = parseNonNegativeHeaderInt(
          response.headers.get("x-auditguard-corrupted-lines"),
        );
        const contentType =
          response.headers.get("content-type") ??
          (params.format === "csv"
            ? "text/csv; charset=utf-8"
            : "application/x-ndjson; charset=utf-8");

        return {
          blob,
          filename,
          format: params.format,
          exportedRows,
          corruptedLines,
          contentType,
        };
      } catch (err) {
        if (exportOptions?.signal?.aborted && !didTimeout()) {
          throw err;
        }
        throw normalizeFetchException(err, didTimeout());
      }
    },
    auditClaim: (body: ClaimAuditRequest, auditOptions?: AuditClaimOptions) =>
      executeRequest(
        (reqSignal) =>
          raw.POST("/api/v1/claims/audit", {
            body,
            params: auditOptions?.idempotencyKey
              ? { header: { "Idempotency-Key": auditOptions.idempotencyKey } }
              : undefined,
            signal: reqSignal,
          }),
        auditOptions?.signal,
        auditOptions?.timeoutMs ?? auditTimeoutMs,
      ),
    auditClaimStream: (
      body: ClaimAuditRequest,
      streamOptions?: AuditClaimStreamOptions,
    ) =>
      streamClaimAudit(body, {
        baseUrl: options.baseUrl ?? "",
        fetch: options.fetch,
        idempotencyKey: streamOptions?.idempotencyKey,
        signal: streamOptions?.signal,
        callbacks: streamOptions?.callbacks,
      }),
    getEvalReports: (signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/evals/reports", { signal: readSignal }),
        signal,
      ),
    getEvalReport: (reportId: string, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/evals/reports/{report_id}", {
            params: { path: { report_id: reportId } },
            signal: readSignal,
          }),
        signal,
      ),
    getEvalRuns: (query?: EvalRunsQueryParams, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/evals/runs", {
            params: { query },
            signal: readSignal,
          }),
        signal,
      ),
    getEvalRun: (jobId: string, signal?: AbortSignal) =>
      executeRequest(
        (readSignal) =>
          raw.GET("/api/v1/evals/runs/{job_id}", {
            params: { path: { job_id: jobId } },
            signal: readSignal,
          }),
        signal,
      ),
    startEvalRun: (payload: EvalRunCreateRequest, signal?: AbortSignal) =>
      executeRequest(
        (reqSignal) =>
          raw.POST("/api/v1/evals/runs", {
            body: payload,
            signal: reqSignal,
          }),
        signal,
      ),
    cancelEvalRun: (jobId: string, signal?: AbortSignal) =>
      executeRequest(
        (reqSignal) =>
          raw.POST("/api/v1/evals/runs/{job_id}/cancel", {
            params: { path: { job_id: jobId } },
            signal: reqSignal,
          }),
        signal,
      ),
    resumeEvalRun: (
      jobId: string,
      payload?: EvalRunResumeRequest,
      signal?: AbortSignal,
    ) =>
      executeRequest(
        (reqSignal) =>
          raw.POST("/api/v1/evals/runs/{job_id}/resume", {
            params: { path: { job_id: jobId } },
            body: payload,
            signal: reqSignal,
          }),
        signal,
      ),
    streamEvalRunEvents: (
      jobId: string,
      handlers?: EvalRunStreamHandlers,
      streamOptions?: EvalRunStreamClientOptions,
    ) =>
      streamEvalRunEvents(jobId, handlers ?? {}, {
        baseUrl: options.baseUrl ?? "",
        fetch: options.fetch,
        signal: streamOptions?.signal,
      }),
  };
}

export const apiClient = createApiClient();
