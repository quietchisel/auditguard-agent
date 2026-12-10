"""
AuditGuard M2 自动化评测与回测大盘 FastAPI 路由（/api/v1/evals/*）

独立路由模块，通过 ``app.include_router(...)`` 挂载到主应用，覆盖：
- ``GET  /api/v1/evals/reports``：扫描历史同源 JSON 报告摘要（容错遗留 .md 与损坏 .json）；
- ``GET  /api/v1/evals/reports/{report_id}``：路径穿越防线 + 完整同源 JSON 报告；
- ``GET  /api/v1/evals/runs``：近期批量评测任务摘要列表；
- ``POST /api/v1/evals/runs``：发起批量评测任务（202 Accepted，单活 + Live 配额前置守卫）；
- ``GET  /api/v1/evals/runs/{job_id}``：D4 快照兜底查询；
- ``GET  /api/v1/evals/runs/{job_id}/events``：SSE 实时事件流（连接即推快照，消除快跑竞态）；
- ``POST /api/v1/evals/runs/{job_id}/cancel``：题间安全取消并落盘部分报告；
- ``POST /api/v1/evals/runs/{job_id}/resume``：防数据漂移校验 + 解除故障原位断点续跑（202 Accepted）。
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from typing import Annotated, Any, Protocol

from fastapi import APIRouter, Body, Query, Request
from fastapi.responses import StreamingResponse

from auditguard.web.audit_service import LiveApiKeyNotConfiguredError
from auditguard.web.eval_schemas import (
    EvalReportDocument,
    EvalReportListResponse,
    EvalRunCreateRequest,
    EvalRunDetailResponse,
    EvalRunListResponse,
    EvalRunResumeRequest,
    SseEvalStreamEvent,
)
from auditguard.web.eval_service import (
    DatasetDriftError,
    EvalJobManager,
    EvalJobNotFoundError,
    EvalServiceValidationError,
    InvalidReportIdError,
    LiveQuotaExceededError,
    ReportNotFoundError,
)
from auditguard.web.store import (
    BatchJobStateConflictError,
    JobAlreadyRunningError,
)

__all__ = ["create_eval_router"]

_SSE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache, no-transform",
    "X-Accel-Buffering": "no",
    "Connection": "keep-alive",
}
_DEFAULT_SSE_HEARTBEAT_SECONDS = 5.0
_DEFAULT_SSE_POLL_INTERVAL_SECONDS = 0.05


def _format_sse_event(event_name: str, data_json: str) -> str:
    return f"event: {event_name}\ndata: {data_json}\n\n"


def _get_manager(request: Request) -> EvalJobManager:
    manager: EvalJobManager = request.app.state.eval_job_manager
    return manager


class _ApiErrorFactory(Protocol):
    def __call__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        retryable: bool = False,
    ) -> Exception: ...


def create_eval_router(
    *,
    api_error_cls: _ApiErrorFactory,
    error_responses_fn: Callable[..., dict[int | str, dict[str, Any]]],
) -> APIRouter:
    """构建 ``/api/v1/evals/*`` 路由器（复用主应用统一脱敏 ApiError 与 OpenAPI 错误声明）。"""
    router = APIRouter(prefix="/api/v1/evals", tags=["evals"])

    def _raise_api_error(
        status_code: int,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        retryable: bool = False,
    ) -> Exception:
        return api_error_cls(
            status_code,
            code,
            message,
            details=details,
            retryable=retryable,
        )

    @router.get(
        "/reports",
        response_model=EvalReportListResponse,
        responses=error_responses_fn(),
    )
    def _list_reports(request: Request) -> EvalReportListResponse:
        manager = _get_manager(request)
        return EvalReportListResponse(items=manager.list_reports())

    @router.get(
        "/reports/{report_id:path}",
        response_model=EvalReportDocument,
        responses=error_responses_fn(404),
    )
    def _get_report(report_id: str, request: Request) -> EvalReportDocument:
        manager = _get_manager(request)
        try:
            return manager.get_report(report_id)
        except InvalidReportIdError:
            raise _raise_api_error(
                400,
                "INVALID_REPORT_ID",
                "report_id 格式不合法，拒绝路径穿越或非法字符",
            ) from None
        except ReportNotFoundError:
            raise _raise_api_error(
                404,
                "REPORT_NOT_FOUND",
                "请求的评测报告不存在",
            ) from None

    @router.get(
        "/runs",
        response_model=EvalRunListResponse,
        responses=error_responses_fn(),
    )
    def _list_runs(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> EvalRunListResponse:
        manager = _get_manager(request)
        return EvalRunListResponse(items=manager.list_runs(limit=limit))

    @router.post(
        "/runs",
        status_code=202,
        response_model=EvalRunDetailResponse,
        responses=error_responses_fn(409, 429),
    )
    def _create_run(
        payload: EvalRunCreateRequest,
        request: Request,
    ) -> EvalRunDetailResponse:
        manager = _get_manager(request)
        try:
            return manager.start_run(
                mode=payload.mode,
                limit=payload.limit,
                fault_injection=payload.fault_injection,
            )
        except EvalServiceValidationError as exc:
            raise _raise_api_error(
                422,
                "VALIDATION_ERROR",
                str(exc),
            ) from None
        except LiveApiKeyNotConfiguredError:
            raise _raise_api_error(
                422,
                "LIVE_API_KEY_NOT_CONFIGURED",
                "服务端未配置有效的 Live LLM API Key",
            ) from None
        except LiveQuotaExceededError:
            raise _raise_api_error(
                429,
                "RATE_LIMIT_LOCAL",
                "Live 模式每小时剩余调用配额不足以发起本次批量评测，请稍后重试",
                retryable=True,
            ) from None
        except JobAlreadyRunningError as exc:
            raise _raise_api_error(
                409,
                "JOB_ALREADY_RUNNING",
                "已有正在执行的批量评测任务，请等待其完成或取消后再发起新任务",
                details={"active_job_id": exc.active_job_id},
                retryable=True,
            ) from None
        except BatchJobStateConflictError:
            raise _raise_api_error(
                409,
                "INVALID_JOB_STATE",
                "当前批量评测任务状态冲突，无法启动新任务",
                retryable=True,
            ) from None

    @router.get(
        "/runs/{job_id}",
        response_model=EvalRunDetailResponse,
        responses=error_responses_fn(404),
    )
    def _get_run(job_id: str, request: Request) -> EvalRunDetailResponse:
        manager = _get_manager(request)
        try:
            return manager.get_run(job_id)
        except EvalJobNotFoundError:
            raise _raise_api_error(
                404,
                "EVAL_JOB_NOT_FOUND",
                "指定的批量评测任务不存在",
            ) from None

    @router.get(
        "/runs/{job_id}/events",
        response_class=StreamingResponse,
        responses={
            200: {
                "description": "批量评测实时 SSE 事件流（text/event-stream，连接即推 snapshot）",
                "model": SseEvalStreamEvent,
                "content": {
                    "text/event-stream": {
                        "schema": {
                            "oneOf": [
                                {
                                    "$ref": "#/components/schemas/SseEvalSnapshotEvent"
                                },
                                {
                                    "$ref": "#/components/schemas/SseEvalProgressEvent"
                                },
                                {
                                    "$ref": "#/components/schemas/SseEvalCircuitBreakerEvent"
                                },
                                {
                                    "$ref": "#/components/schemas/SseEvalDoneEvent"
                                },
                            ],
                            "discriminator": {
                                "propertyName": "event",
                                "mapping": {
                                    "snapshot": "#/components/schemas/SseEvalSnapshotEvent",
                                    "progress": "#/components/schemas/SseEvalProgressEvent",
                                    "circuit_breaker_tripped": "#/components/schemas/SseEvalCircuitBreakerEvent",
                                    "done": "#/components/schemas/SseEvalDoneEvent",
                                },
                            },
                        }
                    }
                },
            },
            **error_responses_fn(404),
        },
    )
    async def _stream_run_events(
        job_id: str, request: Request
    ) -> StreamingResponse:
        manager = _get_manager(request)
        loop = asyncio.get_running_loop()
        try:
            subscription = manager.subscribe(job_id, loop)
        except EvalJobNotFoundError:
            raise _raise_api_error(
                404,
                "EVAL_JOB_NOT_FOUND",
                "指定的批量评测任务不存在",
            ) from None

        heartbeat_interval = float(
            getattr(
                request.app.state,
                "sse_heartbeat_interval_seconds",
                _DEFAULT_SSE_HEARTBEAT_SECONDS,
            )
        )
        poll_interval = float(
            getattr(
                request.app.state,
                "sse_poll_interval_seconds",
                _DEFAULT_SSE_POLL_INTERVAL_SECONDS,
            )
        )

        async def _event_stream() -> AsyncIterator[str]:
            try:
                snap_event, snap_json = manager.build_snapshot_frame(
                    subscription.snapshot_seq, subscription.initial_job
                )
                yield _format_sse_event(snap_event, snap_json)

                if manager.is_terminal_status(subscription.initial_job.status):
                    for term_event, term_json in manager.build_terminal_frames(
                        subscription.initial_job, subscription.snapshot_seq
                    ):
                        yield _format_sse_event(term_event, term_json)
                    return

                last_activity = time.monotonic()
                while True:
                    if await request.is_disconnected():
                        return
                    try:
                        seq, event_name, data_json = await asyncio.wait_for(
                            subscription.subscriber.queue.get(),
                            timeout=poll_interval,
                        )
                    except TimeoutError:
                        if await request.is_disconnected():
                            return
                        now = time.monotonic()
                        if now - last_activity >= heartbeat_interval:
                            last_activity = now
                            yield ": ping\n\n"
                        continue

                    if seq <= subscription.snapshot_seq:
                        continue
                    last_activity = time.monotonic()
                    yield _format_sse_event(event_name, data_json)
                    if event_name == "done":
                        return
            finally:
                manager.unsubscribe(job_id, subscription.subscriber)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers=_SSE_HEADERS,
        )

    @router.post(
        "/runs/{job_id}/cancel",
        response_model=EvalRunDetailResponse,
        responses=error_responses_fn(404, 409),
    )
    def _cancel_run(job_id: str, request: Request) -> EvalRunDetailResponse:
        manager = _get_manager(request)
        try:
            return manager.cancel_run(job_id)
        except EvalJobNotFoundError:
            raise _raise_api_error(
                404,
                "EVAL_JOB_NOT_FOUND",
                "指定的批量评测任务不存在",
            ) from None
        except BatchJobStateConflictError:
            raise _raise_api_error(
                409,
                "INVALID_JOB_STATE",
                "当前任务状态不允许执行取消操作",
            ) from None

    @router.post(
        "/runs/{job_id}/resume",
        status_code=202,
        response_model=EvalRunDetailResponse,
        responses=error_responses_fn(404, 409, 429),
    )
    def _resume_run(
        job_id: str,
        request: Request,
        payload: Annotated[EvalRunResumeRequest | None, Body()] = None,
    ) -> EvalRunDetailResponse:
        manager = _get_manager(request)
        effective_payload = payload or EvalRunResumeRequest()
        try:
            return manager.resume_run(
                job_id,
                clear_fault_injection=effective_payload.clear_fault_injection,
                override_mode=effective_payload.override_mode,
            )
        except EvalJobNotFoundError:
            raise _raise_api_error(
                404,
                "EVAL_JOB_NOT_FOUND",
                "指定的批量评测任务不存在",
            ) from None
        except DatasetDriftError:
            raise _raise_api_error(
                409,
                "DATASET_DRIFT_DETECTED",
                "当前考题集 SHA-256 指纹已变更，禁止在漂移数据集上继续断点续跑",
            ) from None
        except JobAlreadyRunningError as exc:
            raise _raise_api_error(
                409,
                "JOB_ALREADY_RUNNING",
                "已有正在执行的批量评测任务，请等待其完成或取消后再续跑",
                details={"active_job_id": exc.active_job_id},
                retryable=True,
            ) from None
        except BatchJobStateConflictError:
            raise _raise_api_error(
                409,
                "INVALID_JOB_STATE",
                "仅处于 ABORTED 或 CANCELLED 状态的任务允许断点续跑",
            ) from None
        except EvalServiceValidationError as exc:
            raise _raise_api_error(
                422,
                "VALIDATION_ERROR",
                str(exc),
            ) from None
        except LiveApiKeyNotConfiguredError:
            raise _raise_api_error(
                422,
                "LIVE_API_KEY_NOT_CONFIGURED",
                "服务端未配置有效的 Live LLM API Key",
            ) from None
        except LiveQuotaExceededError:
            raise _raise_api_error(
                429,
                "RATE_LIMIT_LOCAL",
                "Live 模式每小时剩余调用配额不足以续跑剩余考题，请稍后重试",
                retryable=True,
            ) from None

    return router
