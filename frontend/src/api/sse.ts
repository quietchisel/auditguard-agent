import {
  ApiError,
  type ClaimAuditRequest,
  type ClaimAuditResponse,
  type ErrorResponse,
  type EvalRunDetailResponse,
  type EvalSseCircuitBreakerData,
  type EvalSseDoneData,
  type EvalSseProgressData,
  type EvalSseSnapshotData,
  isApiError,
  parseBackendErrorResponse,
  type StepTimingItem,
} from "./client.ts";

export type PipelineStepCode = StepTimingItem["step_code"];
export type PipelineStepStatus = "PENDING" | StepTimingItem["status"];

export interface PipelineStepView {
  step_index: number;
  step_code: PipelineStepCode;
  title: string;
  status: PipelineStepStatus;
  latency_ms: number | null;
  alerts_count: number | null;
  llm_called: boolean | null;
  summary: string;
}

export interface AuditStreamCallbacks {
  onStepUpdate?: (step: StepTimingItem) => void;
  onComplete?: (result: ClaimAuditResponse) => void;
  onError?: (error: ApiError) => void;
}

export interface AuditStreamOptions {
  baseUrl?: string;
  fetch?: typeof globalThis.fetch;
  idempotencyKey?: string;
  signal?: AbortSignal;
  callbacks?: AuditStreamCallbacks;
}

export const PIPELINE_STEP_TEMPLATES: readonly {
  step_index: number;
  step_code: PipelineStepCode;
  title: string;
}[] = [
  { step_index: 1, step_code: "RULE_0", title: "入口契约清洗" },
  { step_index: 2, step_code: "DETERMINISTIC_RULES", title: "确定性硬规则" },
  { step_index: 3, step_code: "RULE_C_LLM", title: "LLM 语义审查" },
  { step_index: 4, step_code: "AUDIT_LOG_FSYNC", title: "审计账本 / 沙盒记录" },
];

export function createInitialPipelineSteps(): PipelineStepView[] {
  return PIPELINE_STEP_TEMPLATES.map((tpl) => ({
    step_index: tpl.step_index,
    step_code: tpl.step_code,
    title: tpl.title,
    status: "PENDING",
    latency_ms: null,
    alerts_count: null,
    llm_called: null,
    summary: "",
  }));
}

function getStepStatusRank(status: PipelineStepStatus | undefined): number {
  switch (status) {
    case undefined:
    case "PENDING":
      return 0;
    case "RUNNING":
      return 1;
    case "PASSED":
    case "ALERT":
    case "SHORT_CIRCUITED":
      return 2;
  }
}

/**
 * Monotonic SSE frame deduplicator for a single step_index.
 *
 * Allows strictly increasing state transitions only:
 *   PENDING (0) -> RUNNING (1) -> Terminal {PASSED | ALERT | SHORT_CIRCUITED} (2)
 *
 * Duplicate (step_index, status) frames and any regressions after a terminal
 * state are idempotently ignored.
 */
export function shouldAcceptStepUpdate(
  prevStatus: PipelineStepStatus | undefined,
  nextStatus: StepTimingItem["status"],
): boolean {
  const prevRank = getStepStatusRank(prevStatus);
  const nextRank = getStepStatusRank(nextStatus);
  return nextRank > prevRank;
}

/**
 * Pure reducer that applies an incoming StepTimingItem onto the 4-step pipeline
 * array using monotonic status deduplication.
 */
export function applyStepUpdate(
  steps: readonly PipelineStepView[],
  incoming: StepTimingItem,
): PipelineStepView[] {
  let changed = false;
  const next = steps.map((step) => {
    if (
      step.step_index !== incoming.step_index &&
      step.step_code !== incoming.step_code
    ) {
      return step;
    }
    if (!shouldAcceptStepUpdate(step.status, incoming.status)) {
      return step;
    }
    changed = true;
    return {
      ...step,
      status: incoming.status,
      latency_ms:
        incoming.latency_ms !== undefined
          ? incoming.latency_ms
          : step.latency_ms,
      alerts_count:
        incoming.alerts_count !== undefined
          ? incoming.alerts_count
          : step.alerts_count,
      llm_called:
        incoming.llm_called !== undefined
          ? incoming.llm_called
          : step.llm_called,
      summary: incoming.summary || step.summary,
    };
  });

  return changed ? next : [...steps];
}

/**
 * Checks whether an error was caused by an explicit user/caller AbortController cancellation.
 */
export function isStreamAbortError(error: unknown): boolean {
  if (error instanceof DOMException && error.name === "AbortError") {
    return true;
  }
  if (error instanceof Error && error.name === "AbortError") {
    return true;
  }
  return false;
}

interface ParsedSseFrame {
  event: string;
  data: string;
}

/**
 * Parses a single SSE frame block (lines between double newlines).
 * Ignores comment/heartbeat lines starting with ":" and concatenates multiline "data:" fields.
 */
export function parseSseFrame(rawFrame: string): ParsedSseFrame | null {
  const lines = rawFrame.split(/\r?\n/);
  let eventName = "message";
  const dataLines: string[] = [];

  for (const line of lines) {
    if (line.length === 0 || line.startsWith(":")) {
      continue;
    }

    const colonIndex = line.indexOf(":");
    const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
    let value = colonIndex === -1 ? "" : line.slice(colonIndex + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }

    if (field === "event") {
      if (value.trim().length > 0) {
        eventName = value.trim();
      }
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0) {
    return null;
  }

  return {
    event: eventName,
    data: dataLines.join("\n"),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidStepTimingItem(value: unknown): value is StepTimingItem {
  if (!isRecord(value)) {
    return false;
  }
  const validStepCodes = new Set([
    "RULE_0",
    "DETERMINISTIC_RULES",
    "RULE_C_LLM",
    "AUDIT_LOG_FSYNC",
  ]);
  const validStatuses = new Set([
    "RUNNING",
    "PASSED",
    "ALERT",
    "SHORT_CIRCUITED",
  ]);
  return (
    typeof value.step_index === "number" &&
    typeof value.step_code === "string" &&
    validStepCodes.has(value.step_code) &&
    typeof value.status === "string" &&
    validStatuses.has(value.status) &&
    typeof value.summary === "string"
  );
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  const err = new Error("审单流已中止");
  err.name = "AbortError";
  return err;
}

const FRAME_SEPARATOR_RE = /\r?\n\r?\n/;

/**
 * Native Fetch-SSE client for `POST /api/v1/claims/audit/stream`.
 *
 * - Zero auto-reconnect (never uses EventSource or fetch-event-source).
 * - Persistent UTF-8 TextDecoder with `{ stream: true }` to preserve multibyte
 *   characters split across network chunks.
 * - Pre-stream non-2xx responses are parsed as structured ErrorResponse without
 *   entering the SSE frame loop.
 * - Monotonic per-step status deduplication before invoking `onStepUpdate`.
 * - Unexpected EOF (without `complete` or `error` and without caller abort)
 *   throws a retryable `SSE_STREAM_EOF` ApiError.
 */
export async function streamClaimAudit(
  body: ClaimAuditRequest,
  options: AuditStreamOptions = {},
): Promise<ClaimAuditResponse> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const baseUrl = options.baseUrl ?? "";
  const url = `${baseUrl}/api/v1/claims/audit/stream`;
  const signal = options.signal;

  if (signal?.aborted) {
    throw createAbortError(signal.reason);
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "text/event-stream",
  };
  if (options.idempotencyKey) {
    headers["Idempotency-Key"] = options.idempotencyKey;
  }

  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal,
    });
  } catch (err) {
    if (signal?.aborted || isStreamAbortError(err)) {
      throw createAbortError(signal?.reason ?? err);
    }
    throw new ApiError({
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

  // Pre-stream HTTP error (409 / 422 / 429 / 413 / 5xx etc.)
  if (!response.ok) {
    let errorBody: unknown = null;
    try {
      errorBody = await response.json();
    } catch {
      errorBody = null;
    }
    throw parseBackendErrorResponse(response.status, errorBody);
  }

  if (!response.body) {
    throw new ApiError({
      kind: "network",
      status: response.status,
      code: "SSE_STREAM_UNAVAILABLE",
      message: "浏览器响应流不可用，请重试",
      requestId: null,
      details: {},
      retryable: true,
    });
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  const seenStepStatus = new Map<number, PipelineStepStatus>();

  let buffer = "";
  let completedResult: ClaimAuditResponse | null = null;
  let streamError: ApiError | null = null;

  const dispatchFrame = (rawFrame: string): void => {
    const parsed = parseSseFrame(rawFrame);
    if (!parsed) {
      return;
    }

    let jsonPayload: unknown;
    try {
      jsonPayload = JSON.parse(parsed.data);
    } catch (err) {
      throw new ApiError({
        kind: "http",
        status: response.status,
        code: "SSE_INVALID_JSON",
        message: "服务端推送的 SSE 帧格式损坏，请稍后重试",
        requestId: null,
        details: { event: parsed.event },
        retryable: true,
        cause: err,
      });
    }

    if (parsed.event === "step_update") {
      if (!isValidStepTimingItem(jsonPayload)) {
        return;
      }
      const prevStatus = seenStepStatus.get(jsonPayload.step_index);
      if (!shouldAcceptStepUpdate(prevStatus, jsonPayload.status)) {
        return;
      }
      seenStepStatus.set(jsonPayload.step_index, jsonPayload.status);
      options.callbacks?.onStepUpdate?.(jsonPayload);
      return;
    }

    if (parsed.event === "complete") {
      completedResult = jsonPayload as ClaimAuditResponse;
      options.callbacks?.onComplete?.(completedResult);
      return;
    }

    if (parsed.event === "error") {
      const errorResp = jsonPayload as ErrorResponse;
      const apiErr = parseBackendErrorResponse(503, errorResp);
      streamError = apiErr;
      options.callbacks?.onError?.(apiErr);
    }
  };

  const drainBuffer = (flushRemainder: boolean): void => {
    let match = FRAME_SEPARATOR_RE.exec(buffer);
    while (match !== null) {
      const rawFrame = buffer.slice(0, match.index);
      buffer = buffer.slice(match.index + match[0].length);
      dispatchFrame(rawFrame);
      if (streamError !== null) {
        return;
      }
      match = FRAME_SEPARATOR_RE.exec(buffer);
    }

    if (flushRemainder && buffer.trim().length > 0) {
      const remaining = buffer;
      buffer = "";
      dispatchFrame(remaining);
    }
  };

  let streamDone = false;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        streamDone = true;
        buffer += decoder.decode();
        drainBuffer(true);
        break;
      }
      if (value) {
        buffer += decoder.decode(value, { stream: true });
        drainBuffer(false);
        if (streamError !== null) {
          break;
        }
      }
    }
  } catch (err) {
    if (signal?.aborted || isStreamAbortError(err)) {
      throw createAbortError(signal?.reason ?? err);
    }
    if (isApiError(err)) {
      throw err;
    }
    throw new ApiError({
      kind: "network",
      status: null,
      code: "SSE_STREAM_READ_ERROR",
      message: "流式审单连接读取中断，可复用当前幂等键安全重试",
      requestId: null,
      details: {},
      retryable: true,
      cause: err,
    });
  } finally {
    if (!streamDone) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore release errors on already-closed readers
    }
  }

  if (streamError !== null) {
    throw streamError;
  }

  if (completedResult === null) {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }
    throw new ApiError({
      kind: "network",
      status: null,
      code: "SSE_STREAM_EOF",
      message:
        "流式审单意外提前中断（未收到终态结果），可复用当前幂等键安全重试",
      requestId: null,
      details: {},
      retryable: true,
    });
  }

  return completedResult;
}

export interface EvalRunStreamHandlers {
  onSnapshot?: (data: EvalSseSnapshotData) => void;
  onProgress?: (data: EvalSseProgressData) => void;
  onCircuitBreaker?: (data: EvalSseCircuitBreakerData) => void;
  onDone?: (data: EvalSseDoneData) => void;
  onError?: (error: ApiError) => void;
}

export interface EvalRunStreamOptions {
  baseUrl?: string;
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
}

const EVAL_TERMINAL_STATUSES = new Set<EvalRunDetailResponse["status"]>([
  "COMPLETED",
  "CANCELLED",
  "ABORTED",
  "FAILED",
]);

function extractMonotonicSeq(payload: unknown): number | null {
  if (!isRecord(payload)) {
    return null;
  }
  return typeof payload.seq === "number" ? payload.seq : null;
}

/**
 * Native Fetch-SSE client for `GET /api/v1/evals/runs/{job_id}/events`.
 *
 * - Reuses UTF-8 streaming TextDecoder & CRLF/LF SSE frame parser.
 * - Handles `snapshot`, `progress`, `circuit_breaker_tripped`, `done`, `error`,
 *   and comment heartbeat frames (`: ping`).
 * - Strictly enforces monotonic `lastSeq` deduplication to drop duplicate or
 *   out-of-order frames.
 * - Red Line 9: always cancels unread reader before releasing lock in `finally`.
 */
export async function streamEvalRunEvents(
  jobId: string,
  handlers: EvalRunStreamHandlers = {},
  options: EvalRunStreamOptions = {},
): Promise<EvalRunDetailResponse | null> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const baseUrl = options.baseUrl ?? "";
  const url = `${baseUrl}/api/v1/evals/runs/${encodeURIComponent(jobId)}/events`;
  const signal = options.signal;

  if (signal?.aborted) {
    throw createAbortError(signal.reason);
  }

  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "GET",
      headers: {
        Accept: "text/event-stream",
      },
      signal,
    });
  } catch (err) {
    if (signal?.aborted || isStreamAbortError(err)) {
      throw createAbortError(signal?.reason ?? err);
    }
    throw new ApiError({
      kind: "network",
      status: null,
      code: "BFF_UNREACHABLE",
      message: "无法连接到 BFF 评测事件流，请确认本地后端已启动",
      requestId: null,
      details: {},
      retryable: true,
      cause: err,
    });
  }

  if (!response.ok) {
    let errorBody: unknown = null;
    try {
      errorBody = await response.json();
    } catch {
      errorBody = null;
    }
    throw parseBackendErrorResponse(response.status, errorBody);
  }

  if (!response.body) {
    throw new ApiError({
      kind: "network",
      status: response.status,
      code: "SSE_STREAM_UNAVAILABLE",
      message: "浏览器响应流不可用，已切换快照兜底",
      requestId: null,
      details: {},
      retryable: true,
    });
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");

  let buffer = "";
  let lastSeq = 0;
  let terminalJob: EvalRunDetailResponse | null = null;
  let receivedDone = false;
  let streamError: ApiError | null = null;

  const dispatchFrame = (rawFrame: string): void => {
    const parsed = parseSseFrame(rawFrame);
    if (!parsed) {
      return;
    }

    let jsonPayload: unknown;
    try {
      jsonPayload = JSON.parse(parsed.data);
    } catch (err) {
      throw new ApiError({
        kind: "http",
        status: response.status,
        code: "SSE_INVALID_JSON",
        message: "服务端推送的评测 SSE 帧格式损坏",
        requestId: null,
        details: { event: parsed.event },
        retryable: true,
        cause: err,
      });
    }

    if (parsed.event === "error") {
      const errorResp = jsonPayload as ErrorResponse;
      const apiErr = parseBackendErrorResponse(503, errorResp);
      streamError = apiErr;
      handlers.onError?.(apiErr);
      return;
    }

    const seq = extractMonotonicSeq(jsonPayload);
    if (seq !== null) {
      if (seq <= lastSeq) {
        return;
      }
      lastSeq = seq;
    }

    if (parsed.event === "snapshot") {
      const payload = jsonPayload as EvalSseSnapshotData;
      if (EVAL_TERMINAL_STATUSES.has(payload.job.status)) {
        terminalJob = payload.job;
      }
      handlers.onSnapshot?.(payload);
      return;
    }

    if (parsed.event === "progress") {
      const payload = jsonPayload as EvalSseProgressData;
      handlers.onProgress?.(payload);
      return;
    }

    if (parsed.event === "circuit_breaker_tripped") {
      const payload = jsonPayload as EvalSseCircuitBreakerData;
      handlers.onCircuitBreaker?.(payload);
      return;
    }

    if (parsed.event === "done") {
      const payload = jsonPayload as EvalSseDoneData;
      receivedDone = true;
      terminalJob = payload.job;
      handlers.onDone?.(payload);
    }
  };

  const drainBuffer = (flushRemainder: boolean): void => {
    let match = FRAME_SEPARATOR_RE.exec(buffer);
    while (match !== null) {
      const rawFrame = buffer.slice(0, match.index);
      buffer = buffer.slice(match.index + match[0].length);
      dispatchFrame(rawFrame);
      if (streamError !== null || receivedDone) {
        return;
      }
      match = FRAME_SEPARATOR_RE.exec(buffer);
    }

    if (flushRemainder && buffer.trim().length > 0) {
      const remaining = buffer;
      buffer = "";
      dispatchFrame(remaining);
    }
  };

  let streamDone = false;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        streamDone = true;
        buffer += decoder.decode();
        drainBuffer(true);
        break;
      }
      if (value) {
        buffer += decoder.decode(value, { stream: true });
        drainBuffer(false);
        if (streamError !== null || receivedDone) {
          break;
        }
      }
    }
  } catch (err) {
    if (signal?.aborted || isStreamAbortError(err)) {
      throw createAbortError(signal?.reason ?? err);
    }
    if (isApiError(err)) {
      throw err;
    }
    throw new ApiError({
      kind: "network",
      status: null,
      code: "SSE_STREAM_READ_ERROR",
      message: "评测实时事件流连接中断，请使用快照兜底同步最新状态",
      requestId: null,
      details: {},
      retryable: true,
      cause: err,
    });
  } finally {
    if (!streamDone) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore release errors on already-closed readers
    }
  }

  if (streamError !== null) {
    throw streamError;
  }

  if (!receivedDone && terminalJob === null) {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }
    throw new ApiError({
      kind: "network",
      status: null,
      code: "SSE_STREAM_EOF",
      message: "评测实时事件流提前结束，将回退至任务快照接口同步",
      requestId: null,
      details: {},
      retryable: true,
    });
  }

  return terminalJob;
}
