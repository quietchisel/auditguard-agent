import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  type ClaimAuditRequest,
  type ClaimAuditResponse,
  type StepTimingItem,
} from "../src/api/client.ts";
import {
  applyStepUpdate,
  createInitialPipelineSteps,
  isStreamAbortError,
  parseSseFrame,
  shouldAcceptStepUpdate,
  streamClaimAudit,
} from "../src/api/sse.ts";

const SAMPLE_REQUEST: ClaimAuditRequest = {
  raw_claim: {
    claim_id: "CLM-SSE-001",
    employee_id: "EMP-1001",
    amount: "1200.00",
  },
  mode: "mock",
  auto_attach_db_history: true,
};

const SAMPLE_COMPLETE: ClaimAuditResponse = {
  claim_record_id: "CLM-SSE-001",
  effective_status: "AUTO_PASS",
  has_infra_llm_error: false,
  has_system_fallback: false,
  history_source: "none",
  idempotency_replayed: false,
  mode: "mock",
  queued_for_review: false,
  raw_claim_snapshot: {
    claim_id: "CLM-SSE-001",
    amount: "1200.00",
    merchant: "上海静安商务酒店",
  },
  related_claims_detail: [],
  sanitized_prompt_preview: null,
  step_timings: [
    {
      step_index: 1,
      step_code: "RULE_0",
      status: "PASSED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "入口契约校验通过",
    },
  ],
  trace: {
    latency_ms: 14,
    llm_called: true,
    llm_usage: null,
    steps_executed: 4,
    result: {
      claim_id: "CLM-SSE-001",
      status: "AUTO_PASS",
      processed_at: "2026-03-15T10:00:00Z",
      alerts: [],
    },
  },
};

function createChunkedStreamResponse(
  chunks: readonly Uint8Array[],
  status = 200,
): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { "Content-Type": "text/event-stream; charset=utf-8" },
  });
}

describe("SSE monotonic deduplicator (shouldAcceptStepUpdate & applyStepUpdate)", () => {
  it("allows PENDING -> RUNNING -> ALERT and drops duplicate RUNNING, duplicate ALERT, and ALERT -> RUNNING regression", () => {
    expect(shouldAcceptStepUpdate("PENDING", "RUNNING")).toBe(true);
    expect(shouldAcceptStepUpdate("RUNNING", "ALERT")).toBe(true);
    expect(shouldAcceptStepUpdate("RUNNING", "PASSED")).toBe(true);
    expect(shouldAcceptStepUpdate("RUNNING", "SHORT_CIRCUITED")).toBe(true);

    // Duplicates & regressions rejected
    expect(shouldAcceptStepUpdate("RUNNING", "RUNNING")).toBe(false);
    expect(shouldAcceptStepUpdate("ALERT", "ALERT")).toBe(false);
    expect(shouldAcceptStepUpdate("ALERT", "RUNNING")).toBe(false);
    expect(shouldAcceptStepUpdate("ALERT", "PASSED")).toBe(false);
    expect(shouldAcceptStepUpdate("PASSED", "RUNNING")).toBe(false);
    expect(shouldAcceptStepUpdate("SHORT_CIRCUITED", "RUNNING")).toBe(false);

    // Reducer end-to-end check on step 3
    let steps = createInitialPipelineSteps();
    const step3Running: StepTimingItem = {
      step_index: 3,
      step_code: "RULE_C_LLM",
      status: "RUNNING",
      latency_ms: null,
      alerts_count: null,
      llm_called: null,
      summary: "正在调用语义审查模型",
    };
    const step3Alert: StepTimingItem = {
      step_index: 3,
      step_code: "RULE_C_LLM",
      status: "ALERT",
      latency_ms: 820,
      alerts_count: 1,
      llm_called: true,
      summary: "检出负面清单酒水消费",
    };

    steps = applyStepUpdate(steps, step3Running);
    expect(steps[2]?.status).toBe("RUNNING");
    expect(steps[2]?.summary).toBe("正在调用语义审查模型");

    // Duplicate RUNNING ignored
    const afterDupRunning = applyStepUpdate(steps, {
      ...step3Running,
      summary: "重复运行帧",
    });
    expect(afterDupRunning[2]?.summary).toBe("正在调用语义审查模型");

    // RUNNING -> ALERT accepted
    steps = applyStepUpdate(steps, step3Alert);
    expect(steps[2]?.status).toBe("ALERT");
    expect(steps[2]?.latency_ms).toBe(820);

    // Duplicate ALERT ignored
    const afterDupAlert = applyStepUpdate(steps, {
      ...step3Alert,
      latency_ms: 9999,
    });
    expect(afterDupAlert[2]?.latency_ms).toBe(820);

    // Regressive ALERT -> RUNNING ignored
    const afterRegression = applyStepUpdate(steps, step3Running);
    expect(afterRegression[2]?.status).toBe("ALERT");
    expect(afterRegression[2]?.latency_ms).toBe(820);
  });
});

describe("parseSseFrame", () => {
  it("ignores comment/heartbeat lines and joins multiline data fields", () => {
    expect(parseSseFrame(": ping")).toBeNull();
    expect(parseSseFrame(": keep-alive\n: another comment")).toBeNull();

    const frame = parseSseFrame(
      ': comment\nevent: step_update\ndata: {"a": 1,\ndata: "b": "中文"}',
    );
    expect(frame).toEqual({
      event: "step_update",
      data: '{"a": 1,\n"b": "中文"}',
    });
  });
});

describe("streamClaimAudit (native Fetch-SSE parser)", () => {
  it("reassembles multibyte UTF-8 Chinese characters and event/data lines split across arbitrary byte chunks", async () => {
    const encoder = new TextEncoder();
    const stepFrame: StepTimingItem = {
      step_index: 1,
      step_code: "RULE_0",
      status: "PASSED",
      latency_ms: 0,
      alerts_count: 0,
      llm_called: false,
      summary: "入口契约清洗通过：报销单金额与日期格式合规",
    };

    const rawSse =
      ": ping\r\n\r\n" +
      `event: step_update\r\ndata: ${JSON.stringify(stepFrame)}\r\n\r\n` +
      ": heartbeat comment\n\n" +
      `event: complete\ndata: ${JSON.stringify(SAMPLE_COMPLETE)}\n\n`;

    const fullBytes = encoder.encode(rawSse);

    // Slice into 5-byte chunks so multibyte Chinese UTF-8 sequences and event:/data: headers are split mid-sequence
    const chunks: Uint8Array[] = [];
    for (let offset = 0; offset < fullBytes.length; offset += 5) {
      chunks.push(fullBytes.slice(offset, offset + 5));
    }

    const fetchMock = vi.fn(async () => createChunkedStreamResponse(chunks));
    const receivedSteps: StepTimingItem[] = [];

    const result = await streamClaimAudit(SAMPLE_REQUEST, {
      fetch: fetchMock,
      idempotencyKey: "idem-utf8-split",
      callbacks: {
        onStepUpdate: (step) => {
          receivedSteps.push(step);
        },
      },
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(receivedSteps).toHaveLength(1);
    expect(receivedSteps[0]?.summary).toBe(
      "入口契约清洗通过：报销单金额与日期格式合规",
    );
    expect(result.claim_record_id).toBe("CLM-SSE-001");
    expect(result.raw_claim_snapshot.merchant).toBe("上海静安商务酒店");
  });

  it("deduplicates repeated and regressive step_update frames during stream dispatch", async () => {
    const encoder = new TextEncoder();
    const frames = [
      {
        step_index: 3,
        step_code: "RULE_C_LLM",
        status: "RUNNING",
        latency_ms: null,
        alerts_count: null,
        llm_called: null,
        summary: "语义审查中",
      },
      {
        step_index: 3,
        step_code: "RULE_C_LLM",
        status: "RUNNING",
        latency_ms: null,
        alerts_count: null,
        llm_called: null,
        summary: "重复 RUNNING 帧",
      },
      {
        step_index: 3,
        step_code: "RULE_C_LLM",
        status: "ALERT",
        latency_ms: 412,
        alerts_count: 1,
        llm_called: true,
        summary: "命中语义告警",
      },
      {
        step_index: 3,
        step_code: "RULE_C_LLM",
        status: "ALERT",
        latency_ms: 999,
        alerts_count: 1,
        llm_called: true,
        summary: "重复 ALERT 帧",
      },
      {
        step_index: 3,
        step_code: "RULE_C_LLM",
        status: "RUNNING",
        latency_ms: null,
        alerts_count: null,
        llm_called: null,
        summary: "倒退 RUNNING 帧",
      },
    ];

    const sseBody = `${frames
      .map((f) => `event: step_update\ndata: ${JSON.stringify(f)}\n\n`)
      .join("")}event: complete\ndata: ${JSON.stringify(SAMPLE_COMPLETE)}\n\n`;

    const fetchMock = vi.fn(async () =>
      createChunkedStreamResponse([encoder.encode(sseBody)]),
    );
    const receivedSteps: StepTimingItem[] = [];

    await streamClaimAudit(SAMPLE_REQUEST, {
      fetch: fetchMock,
      callbacks: {
        onStepUpdate: (step) => receivedSteps.push(step),
      },
    });

    expect(receivedSteps).toHaveLength(2);
    expect(receivedSteps[0]?.status).toBe("RUNNING");
    expect(receivedSteps[0]?.summary).toBe("语义审查中");
    expect(receivedSteps[1]?.status).toBe("ALERT");
    expect(receivedSteps[1]?.latency_ms).toBe(412);
  });

  it("throws structured ApiError on pre-stream non-2xx JSON response without entering SSE loop", async () => {
    const errorPayload = {
      error: {
        code: "IDEMPOTENCY_CONFLICT_IN_PROGRESS",
        message: "相同 Idempotency-Key 正在处理中，请稍后重试",
        request_id: "req-409-stream",
        details: {},
        retryable: true,
      },
    };
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify(errorPayload), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
    );

    const onStepUpdate = vi.fn();
    await expect(
      streamClaimAudit(SAMPLE_REQUEST, {
        fetch: fetchMock,
        idempotencyKey: "idem-409",
        callbacks: { onStepUpdate },
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      code: "IDEMPOTENCY_CONFLICT_IN_PROGRESS",
      requestId: "req-409-stream",
      retryable: true,
    });
    expect(onStepUpdate).not.toHaveBeenCalled();
  });

  it("throws retryable ApiError when receiving in-stream event: error (e.g., LIVE_AUDIT_TIMEOUT)", async () => {
    const encoder = new TextEncoder();
    const sseErrorPayload = {
      error: {
        code: "LIVE_AUDIT_TIMEOUT",
        message: "Live 语义审查超过墙钟超时上限，请稍后重试",
        request_id: "req-timeout-sse",
        details: {},
        retryable: true,
      },
    };
    const body = `event: error\ndata: ${JSON.stringify(sseErrorPayload)}\n\n`;
    const fetchMock = vi.fn(async () =>
      createChunkedStreamResponse([encoder.encode(body)]),
    );
    const onError = vi.fn();

    await expect(
      streamClaimAudit(SAMPLE_REQUEST, {
        fetch: fetchMock,
        callbacks: { onError },
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      code: "LIVE_AUDIT_TIMEOUT",
      requestId: "req-timeout-sse",
      retryable: true,
    });
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0]?.[0]).toBeInstanceOf(ApiError);
  });

  it("throws recognizable AbortError when cancelled via AbortController", async () => {
    const controller = new AbortController();

    const fetchMock = vi.fn(
      async (_url: string | URL | Request, init?: RequestInit) => {
        const stream = new ReadableStream<Uint8Array>({
          start(streamCtrl) {
            init?.signal?.addEventListener("abort", () => {
              const abortErr = new Error("Aborted");
              abortErr.name = "AbortError";
              streamCtrl.error(abortErr);
            });
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    );

    const promise = streamClaimAudit(SAMPLE_REQUEST, {
      fetch: fetchMock,
      signal: controller.signal,
    });
    controller.abort();

    try {
      await promise;
      expect.unreachable("Expected AbortError");
    } catch (err) {
      expect(isStreamAbortError(err)).toBe(true);
    }
  });

  it("throws retryable SSE_STREAM_EOF ApiError on unexpected premature EOF", async () => {
    const encoder = new TextEncoder();
    const partialSse =
      ": ping\n\n" +
      'event: step_update\ndata: {"step_index":1,"step_code":"RULE_0","status":"PASSED","latency_ms":0,"alerts_count":0,"llm_called":false,"summary":"ok"}\n\n';
    const fetchMock = vi.fn(async () =>
      createChunkedStreamResponse([encoder.encode(partialSse)]),
    );

    await expect(
      streamClaimAudit(SAMPLE_REQUEST, { fetch: fetchMock }),
    ).rejects.toMatchObject({
      name: "ApiError",
      kind: "network",
      code: "SSE_STREAM_EOF",
      retryable: true,
    });
  });

  it("P1-3: calls reader.cancel() when exiting early on in-stream event: error", async () => {
    const encoder = new TextEncoder();
    const onCancel = vi.fn();
    const sseErrorPayload = {
      error: {
        code: "LIVE_AUDIT_TIMEOUT",
        message: "Live 语义审查超过墙钟超时上限，请稍后重试",
        request_id: "req-cancel-on-error",
        details: {},
        retryable: true,
      },
    };
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          encoder.encode(
            `event: error\ndata: ${JSON.stringify(sseErrorPayload)}\n\n`,
          ),
        );
        // Keep stream open without calling controller.close() to simulate early exit before EOF
      },
      cancel: onCancel,
    });
    const fetchMock = vi.fn(
      async () =>
        new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        }),
    );

    await expect(
      streamClaimAudit(SAMPLE_REQUEST, { fetch: fetchMock }),
    ).rejects.toMatchObject({
      name: "ApiError",
      code: "LIVE_AUDIT_TIMEOUT",
    });
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("P1-3: calls reader.cancel() when throwing SSE_INVALID_JSON mid-stream", async () => {
    const encoder = new TextEncoder();
    const onCancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          encoder.encode("event: step_update\ndata: {broken-json\n\n"),
        );
        // Keep stream open to verify reader.cancel() cleans up the underlying connection
      },
      cancel: onCancel,
    });
    const fetchMock = vi.fn(
      async () =>
        new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        }),
    );

    await expect(
      streamClaimAudit(SAMPLE_REQUEST, { fetch: fetchMock }),
    ).rejects.toMatchObject({
      name: "ApiError",
      code: "SSE_INVALID_JSON",
    });
    expect(onCancel).toHaveBeenCalledTimes(1);
  });
});
