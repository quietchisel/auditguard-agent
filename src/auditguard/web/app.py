"""
AuditGuard M2 只读 BFF 应用工厂与安全护栏

安全红线：
- 全局接管 ``Exception`` / ``StarletteHTTPException`` / ``RequestValidationError``，
  统一输出脱敏 ``ErrorEnvelope``，绝不泄露 Traceback、绝对路径、SQL 或凭据；
- 全站附加 ``X-Request-ID``、CSP、``X-Content-Type-Options: nosniff``、
  ``Referrer-Policy: no-referrer``；默认同源，不启用任何 CORS；
- 仅接受回环 ``Host`` 头（127.0.0.1 / localhost / ::1，可带端口），
  阻断 DNS rebinding 借浏览器同源策略读取只读数据；
- 请求体硬上限 256 KB：``Content-Length`` 预检 + 流式分块计数双检，
  超限立即 413，绝不把请求体整体缓冲进内存；
- 单实例文件锁（可测试关闭），配合 ``uvicorn --workers 1`` 保证单写者。

路径解析优先级：显式入参 > 环境变量 > 默认路径，显式入参绝不被默认值覆盖。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal, cast

import anyio
import httpx
from fastapi import FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    Response,
    StreamingResponse,
)
from pydantic import ValidationError
from starlette.background import BackgroundTask
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auditguard.agent import (
    DEFAULT_AUDIT_LOG_PATH,
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_POLICY_PATH,
    MAX_AUDIT_STEPS,
    AuditAgent,
    AuditCancelledError,
    AuditStepEvent,
    LLMClient,
    OnlineCircuitBreaker,
    OpenAICompatibleClient,
    PolicyDocument,
    build_user_prompt,
)
from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    BackdatedOverrideTimestampError,
    ClaimNotFoundForOverrideError,
    HumanOverrideRecord,
    InvalidClaimStateForOverrideError,
    InvalidOverrideReasonError,
    OverrideAlreadyExistsError,
    SelfApprovalForbiddenError,
    StaleEtagError,
)
from auditguard.mock_llm import DeterministicMockEvalLLMClient
from auditguard.rules import DEFAULT_AUTO_PASS_LIMITS
from auditguard.schemas import (
    Alert,
    AuditExecutionTrace,
    AuditResult,
    ExpenseClaim,
    LLMUsage,
)
from auditguard.web.api_schemas import (
    AlertView,
    AuditEventItem,
    AuditLogListResponse,
    AuditResultView,
    AuditTraceView,
    AutoPassLimitsView,
    ClaimAuditRequest,
    ClaimAuditResponse,
    ClaimDetailResponse,
    ClaimListResponse,
    ClaimOverrideRequest,
    ClaimOverrideResponse,
    ClaimSummaryItem,
    EffectiveStatus,
    ErrorEnvelope,
    ErrorResponse,
    HistorySource,
    OverrideEffectiveStatus,
    PolicyClauseResponse,
    PolicyClauseSummary,
    PolicyResponse,
    RelatedClaimDetail,
    SseAuditStreamEvent,
    StepTimingItem,
    SystemPresetItem,
    SystemPresetsResponse,
    SystemStatusResponse,
)
from auditguard.web.audit_export_service import (
    DEFAULT_MAX_EXPORT_ROWS,
    AuditLogFilter,
    AuditLogReadError,
    ExportFormat,
    ExportLimitExceededError,
    prepare_audit_export,
    stream_audit_export,
)
from auditguard.web.audit_service import (
    WEB_LIVE_WALL_CLOCK_DEADLINE_SECONDS,
    LiveApiKeyNotConfiguredError,
    LiveQuotaGate,
    SandboxInMemoryAuditLogger,
    build_related_claims_detail,
    build_web_live_openai_config,
    compute_override_request_sha256,
    compute_request_sha256,
    validate_idempotency_key,
)
from auditguard.web.eval_router import create_eval_router
from auditguard.web.eval_service import EvalJobManager
from auditguard.web.file_lock import LockAlreadyHeldError, SingleInstanceLock
from auditguard.web.outbox_relay import (
    DEFAULT_OUTBOX_POLL_INTERVAL_SECONDS,
    OutboxRelay,
)
from auditguard.web.pg_store import (
    ExportConcurrencyLimitError,
    PostgresWorkbenchStore,
    redact_database_url,
)
from auditguard.web.policy_index import (
    LEGACY_RULE_REF_TO_CLAUSE,
    PolicyIndex,
    PolicyIndexError,
)
from auditguard.web.store import (
    AuditEventRecord,
    ClaimDetailData,
    ClaimProjection,
    WorkbenchStore,
)

WorkbenchStoreBackend = WorkbenchStore | PostgresWorkbenchStore

__all__ = [
    "LOOPBACK_HOSTS",
    "MAX_REQUEST_BODY_BYTES",
    "ApiError",
    "create_app",
]

logger = logging.getLogger(__name__)

SERVICE_NAME = "auditguard-workbench-bff"
SERVICE_VERSION = "0.2.0"
MAX_REQUEST_BODY_BYTES = 256 * 1024
# 与 CLI 的 --host 白名单同源：仅回环地址可访问，阻断 DNS rebinding。
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_PRESETS = 200
_MAX_VALIDATION_ERRORS = 20

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATASET_PATH = _REPO_ROOT / "evals" / "dataset_v1.jsonl"
DEFAULT_REPORTS_DIR = _REPO_ROOT / "evals" / "reports"
DEFAULT_FRONTEND_DIST_DIR = _REPO_ROOT / "frontend" / "dist"

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
    "object-src 'none'"
)

_HTTP_ERROR_CODES: dict[int, str] = {
    400: "MALFORMED_REQUEST_JSON",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    412: "PRECONDITION_FAILED",
    413: "REQUEST_BODY_TOO_LARGE",
    422: "VALIDATION_ERROR",
    429: "RATE_LIMITED",
    500: "INTERNAL_SERVER_ERROR",
    503: "SERVICE_UNAVAILABLE",
}

_HTTP_ERROR_MESSAGES: dict[int, str] = {
    400: "请求格式不合法",
    401: "未授权访问",
    403: "禁止访问",
    404: "请求的资源不存在",
    405: "请求方法不被允许",
    409: "资源状态冲突",
    412: "前置条件未满足（ETag 缺失或不匹配）",
    413: "请求体超过 256 KB 上限",
    422: "请求参数校验失败",
    429: "请求过于频繁",
    500: "服务内部错误，请稍后重试",
    503: "服务暂不可用",
}

def _error_responses(*extra_codes: int) -> dict[int | str, dict[str, Any]]:
    """
    OpenAPI 错误响应声明：所有路由统一 ``ErrorResponse`` 包裹，
    显式覆盖 FastAPI 默认的 ``HTTPValidationError``（422），
    并补齐 400/404/413/500/503，保证磁盘契约与运行时零漂移。
    """
    codes = (400, 413, 422, 500, *extra_codes)
    return {
        code: {"model": ErrorResponse, "description": _HTTP_ERROR_MESSAGES[code]}
        for code in codes
    }


EffectiveStatusFilter = Literal[
    "AUTO_PASS",
    "NEEDS_HUMAN_REVIEW",
    "OVERRIDDEN_APPROVED",
    "OVERRIDDEN_REJECTED",
    "ALL",
]
RuleIdFilter = Literal["RULE_0", "RULE_A", "RULE_B", "RULE_C"]
EventTypeFilter = Literal["AUDIT_DECISION", "HUMAN_OVERRIDE"]


class ApiError(Exception):
    """携带机器可读错误码的业务异常（由全局处理器转为脱敏 ErrorEnvelope）。"""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}
        self.retryable = retryable


# ──────────────────────────────────────────────
# 请求 ID / 安全头 / 统一错误响应
# ──────────────────────────────────────────────


def _generate_request_id() -> str:
    return f"req_{uuid.uuid4().hex}"


def _resolve_request_id_from_headers(headers: Headers) -> str:
    raw = headers.get("x-request-id")
    if raw is not None:
        candidate = raw.strip()
        if _REQUEST_ID_PATTERN.fullmatch(candidate):
            return candidate
    return _generate_request_id()


def _request_id_from_state(request: Request) -> str:
    request_id = getattr(request.state, "request_id", None)
    if isinstance(request_id, str) and request_id:
        return request_id
    return _generate_request_id()


def _extract_host(raw: str | None) -> str | None:
    """
    从 ``Host`` 头提取主机名（去端口、去 IPv6 方括号、统一小写）。

    非法形态（空值、非数字端口、残缺 IPv6 括号）一律返回 ``None``，
    由中间件映射为 400 ``HOST_NOT_ALLOWED``。
    """
    if raw is None:
        return None
    value = raw.strip().lower()
    if not value:
        return None
    if value.startswith("["):
        closing = value.find("]")
        if closing == -1:
            return None
        host = value[1:closing]
        remainder = value[closing + 1:]
        if remainder and (
            not remainder.startswith(":") or not remainder[1:].isdigit()
        ):
            return None
        return host or None
    host, separator, port = value.partition(":")
    if separator:
        if not port.isdigit():
            return None
        return host or None
    return value


def _apply_security_headers(response: Response, request_id: str) -> None:
    response.headers["X-Request-ID"] = request_id
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"


def _error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    retryable: bool = False,
) -> JSONResponse:
    request_id = _request_id_from_state(request)
    envelope = ErrorEnvelope(
        code=code,
        message=message,
        request_id=request_id,
        details=details or {},
        retryable=retryable,
    )
    response = JSONResponse(
        status_code=status_code,
        content=ErrorResponse(error=envelope).model_dump(mode="json"),
    )
    _apply_security_headers(response, request_id)
    return response


# ──────────────────────────────────────────────
# 中间件与全局异常处理器
# ──────────────────────────────────────────────


async def _send_asgi_error(
    scope: Scope,
    receive: Receive,
    send: Send,
    *,
    request_id: str,
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
    retryable: bool = False,
) -> None:
    envelope = ErrorEnvelope(
        code=code,
        message=message,
        request_id=request_id,
        details=details or {},
        retryable=retryable,
    )
    response = JSONResponse(
        status_code=status_code,
        content=ErrorResponse(error=envelope).model_dump(mode="json"),
    )
    _apply_security_headers(response, request_id)
    await response(scope, receive, send)


class _SecurityAndBodyLimitMiddleware:
    """
    纯 ASGI 安全头 + 回环 Host + 256 KB 流式请求体上限中间件。

    不依赖 Starlette ``BaseHTTPMiddleware``，避免 POST JSON 消费挂起与 SSE 流式缓冲问题：
    - 预检 ``Content-Length``；
    - 流式累加 ``http.request`` body chunk 字节数，超限时立即返回脱敏 413；
    - 正常请求将每个 body chunk 无损转发给下游路由，并在 ``http.response.start`` 注入安全响应头。
    """

    def __init__(
        self, app: ASGIApp, *, max_body_bytes: int = MAX_REQUEST_BODY_BYTES
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        request_id = _resolve_request_id_from_headers(headers)
        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["request_id"] = request_id

        if _extract_host(headers.get("host")) not in LOOPBACK_HOSTS:
            await _send_asgi_error(
                scope,
                receive,
                send,
                request_id=request_id,
                status_code=400,
                code="HOST_NOT_ALLOWED",
                message="请求 Host 不在允许的回环地址范围内",
            )
            return

        declared = headers.get("content-length")
        if declared is not None:
            try:
                declared_length = int(declared)
            except ValueError:
                await _send_asgi_error(
                    scope,
                    receive,
                    send,
                    request_id=request_id,
                    status_code=400,
                    code="MALFORMED_REQUEST_JSON",
                    message="Content-Length 请求头非法",
                )
                return
            if declared_length < 0:
                await _send_asgi_error(
                    scope,
                    receive,
                    send,
                    request_id=request_id,
                    status_code=400,
                    code="MALFORMED_REQUEST_JSON",
                    message="Content-Length 请求头非法",
                )
                return
            if declared_length > self.max_body_bytes:
                await _send_asgi_error(
                    scope,
                    receive,
                    send,
                    request_id=request_id,
                    status_code=413,
                    code="REQUEST_BODY_TOO_LARGE",
                    message="请求体超过 256 KB 上限",
                )
                return

        chunks: list[bytes] = []
        received = 0
        try:
            while True:
                message = await receive()
                msg_type = message.get("type")
                if msg_type == "http.disconnect":
                    return
                if msg_type != "http.request":
                    continue
                body = message.get("body", b"")
                if body:
                    received += len(body)
                    if received > self.max_body_bytes:
                        await _send_asgi_error(
                            scope,
                            receive,
                            send,
                            request_id=request_id,
                            status_code=413,
                            code="REQUEST_BODY_TOO_LARGE",
                            message="请求体超过 256 KB 上限",
                        )
                        return
                    chunks.append(body)
                if not message.get("more_body", False):
                    break
        except Exception:  # noqa: BLE001 (读取失败统一转为协议级 400，不泄露底层异常)
            try:
                await _send_asgi_error(
                    scope,
                    receive,
                    send,
                    request_id=request_id,
                    status_code=400,
                    code="MALFORMED_REQUEST_JSON",
                    message="请求体读取失败",
                )
            except Exception:  # noqa: BLE001 (客户端已断连，优雅收敛)
                return
            return


        chunk_index = 0
        total_chunks = len(chunks)
        empty_sent = False

        async def replay_receive() -> Message:
            nonlocal chunk_index, empty_sent
            if chunk_index < total_chunks:
                chunk = chunks[chunk_index]
                chunk_index += 1
                return {
                    "type": "http.request",
                    "body": chunk,
                    "more_body": chunk_index < total_chunks,
                }
            if total_chunks == 0 and not empty_sent:
                empty_sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return await receive()

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers["X-Request-ID"] = request_id
                response_headers["Content-Security-Policy"] = _CSP
                response_headers["X-Content-Type-Options"] = "nosniff"
                response_headers["Referrer-Policy"] = "no-referrer"
                response_headers["X-Frame-Options"] = "DENY"
            await send(message)

        await self.app(scope, replay_receive, send_with_security_headers)


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return _error_response(
            request,
            exc.status_code,
            exc.code,
            exc.message,
            details=exc.details,
            retryable=exc.retryable,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = _HTTP_ERROR_CODES.get(exc.status_code, "HTTP_ERROR")
        message = _HTTP_ERROR_MESSAGES.get(exc.status_code, "请求处理失败")
        return _error_response(
            request,
            exc.status_code,
            code,
            message,
            retryable=exc.status_code >= 500,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        raw_errors = exc.errors()
        errors: list[dict[str, str | list[str]]] = []
        for error in raw_errors[:_MAX_VALIDATION_ERRORS]:
            location = error.get("loc", ())
            errors.append(
                {
                    "loc": [str(part) for part in location],
                    "msg": str(error.get("msg", "参数校验失败"))[:200],
                    "type": str(error.get("type", "value_error")),
                }
            )
        is_override_reason_error = bool(raw_errors) and all(
            len(err.get("loc", ())) >= 2
            and err["loc"][0] == "body"
            and err["loc"][1] == "override_reason"
            for err in raw_errors
        )
        if is_override_reason_error:
            return _error_response(
                request,
                422,
                "INVALID_OVERRIDE_REASON",
                "特批理由不合法：至少需要 4 个非空白有效字符且不能为纯数字或纯标点",
                details={"errors": errors},
            )
        return _error_response(
            request,
            422,
            "VALIDATION_ERROR",
            "请求参数校验失败",
            details={"errors": errors},
        )

    @app.exception_handler(Exception)
    async def _handle_unhandled_exception(
        request: Request, exc: Exception
    ) -> JSONResponse:
        # 服务端仅记录异常类型名，绝不把消息/堆栈/路径写入响应或日志正文。
        logger.error("unhandled exception: %s", type(exc).__name__)
        return _error_response(
            request,
            500,
            "INTERNAL_SERVER_ERROR",
            "服务内部错误，请稍后重试",
        )


# ──────────────────────────────────────────────
# 路由处理函数
# ──────────────────────────────────────────────


def _probe_live_mode() -> tuple[bool, str]:
    """逐项 strip 后 or 短路探测 Live Key，绝不回传任何 Key 片段。"""

    def _env(name: str) -> str:
        return (os.getenv(name) or "").strip()

    api_key = (
        _env("AUDITGUARD_LLM_API_KEY")
        or _env("OPENAI_API_KEY")
        or _env("DEEPSEEK_API_KEY")
    )
    model = (
        _env("AUDITGUARD_LLM_MODEL")
        or _env("OPENAI_MODEL")
        or _env("DEEPSEEK_MODEL")
        or "gpt-4o-mini"
    )
    return bool(api_key), model


def _system_status(request: Request) -> SystemStatusResponse:
    live_available, model = _probe_live_mode()
    policy: PolicyIndex | None = request.app.state.policy_index
    return SystemStatusResponse(
        service=SERVICE_NAME,
        version=SERVICE_VERSION,
        auth_mode=request.app.state.auth_mode,
        default_mode="mock",
        live_mode_available=live_available,
        configured_live_model=model,
        policy_version=policy.version if policy is not None else "policy_v1",
        valid_clause_count=(
            len(policy.valid_clause_ids) if policy is not None else 0
        ),
        max_audit_steps=MAX_AUDIT_STEPS,
        confidence_threshold=DEFAULT_CONFIDENCE_THRESHOLD,
        auto_pass_limits=AutoPassLimitsView(
            non_lodging_max=DEFAULT_AUTO_PASS_LIMITS.non_lodging_max,
            staff_lodging_max=DEFAULT_AUTO_PASS_LIMITS.staff_lodging_max,
            executive_lodging_max=DEFAULT_AUTO_PASS_LIMITS.executive_lodging_max,
            executive_lodging_per_night_max=(
                DEFAULT_AUTO_PASS_LIMITS.executive_lodging_per_night_max
            ),
        ),
    )


def _sanitize_json_value(value: Any) -> Any:
    """
    递归清洗孤立 UTF-16 代理字符（如 ``\\ud800``）。

    评测集 FS-02 等对抗载荷含非法代理字符，直接交给 JSON 响应编码器会抛
    ``UnicodeEncodeError``；此处与 ``agent._sanitize_text`` 同策略替换为
    U+FFFD 等价安全字符，确保只读接口不因脏数据 500。
    """
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {
            _sanitize_json_value(str(key)): _sanitize_json_value(item)
            for key, item in value.items()
        }
    return value


def _optional_text(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _load_presets(path: Path) -> tuple[SystemPresetItem, ...]:
    """加载评测集同源预设；文件不可读或坏行时安全降级。"""
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except (OSError, UnicodeError):
        return ()

    items: list[SystemPresetItem] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = _sanitize_json_value(json.loads(stripped))
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        case_id = _optional_text(payload.get("case_id"))
        if case_id is None:
            continue

        raw_claim = payload.get("raw_claim")
        historical = payload.get("historical_claims")
        expected_refs = payload.get("expected_policy_refs_required")

        items.append(
            SystemPresetItem(
                case_id=case_id,
                category_tag=_optional_text(payload.get("category_tag")),
                description=_optional_text(payload.get("description")),
                raw_claim=raw_claim if isinstance(raw_claim, dict) else None,
                historical_claims=(
                    tuple(item for item in historical if isinstance(item, dict))
                    if isinstance(historical, list)
                    else ()
                ),
                expected_status=_optional_text(payload.get("expected_status")),
                expected_policy_refs_required=(
                    tuple(item for item in expected_refs if isinstance(item, str))
                    if isinstance(expected_refs, list)
                    else ()
                ),
            )
        )
        if len(items) >= _MAX_PRESETS:
            break
    return tuple(items)


def _system_presets(request: Request) -> SystemPresetsResponse:
    dataset_path: Path = request.app.state.dataset_path
    return SystemPresetsResponse(items=_load_presets(dataset_path))


def _require_policy(request: Request) -> PolicyIndex:
    policy: PolicyIndex | None = request.app.state.policy_index
    if policy is None:
        raise ApiError(503, "POLICY_UNAVAILABLE", "制度文件暂不可用")
    return policy


def _get_policy(version: str, request: Request) -> PolicyResponse:
    policy = _require_policy(request)
    if version != policy.version:
        raise ApiError(404, "POLICY_NOT_FOUND", "请求的制度版本不存在")
    ordered = policy.ordered_clauses()
    return PolicyResponse(
        policy_version=policy.version,
        clause_count=len(ordered),
        valid_clause_ids=tuple(sorted(policy.valid_clause_ids)),
        clauses=tuple(
            PolicyClauseSummary(
                clause_id=clause.clause_id,
                chapter=clause.chapter,
                title=clause.title,
                line_number=clause.line_number,
            )
            for clause in ordered
        ),
        raw_text=policy.raw_text,
    )


def _get_policy_clause(
    version: str, clause_ref: str, request: Request
) -> PolicyClauseResponse:
    policy = _require_policy(request)
    if version != policy.version:
        raise ApiError(404, "POLICY_NOT_FOUND", "请求的制度版本不存在")
    clause = policy.get_clause(clause_ref)
    if clause is None:
        raise ApiError(404, "POLICY_CLAUSE_NOT_FOUND", "请求的制度条款不存在")
    return PolicyClauseResponse(
        policy_version=policy.version,
        clause_id=clause.clause_id,
        chapter=clause.chapter,
        title=clause.title,
        body_text=clause.body_text,
        line_number=clause.line_number,
        is_whitelisted=True,
    )


def _list_claims(
    request: Request,
    effective_status: Annotated[
        EffectiveStatusFilter, Query()
    ] = "NEEDS_HUMAN_REVIEW",
    rule_id: Annotated[RuleIdFilter | None, Query()] = None,
    has_fallback: Annotated[bool | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> ClaimListResponse:
    store: WorkbenchStoreBackend = request.app.state.store
    items, total, pending = store.list_claims(
        page=page,
        page_size=page_size,
        effective_status=effective_status,
        rule_id=rule_id,
        has_fallback=has_fallback,
        q=q,
    )
    return ClaimListResponse(
        items=tuple(_build_claim_summary(item) for item in items),
        total=total,
        page=page,
        page_size=page_size,
        pending_review_count=pending,
    )


def _format_strong_etag(etag: str) -> str:
    return f'"{etag}"'


def _parse_strong_if_match(raw: str | None) -> str:
    """
    校验并标准化 ``If-Match`` 强 ETag：
    - 拒绝缺失、空白、通配符 ``*``、弱标签 ``W/...``、多值列表及控制字符；
    - 同时兼容带双引号（``"evt_xxx"``）与不带双引号（``evt_xxx``）的强标签。
    """
    if raw is None:
        raise ApiError(
            412,
            "PRECONDITION_FAILED",
            "特批操作必须提供强 ETag 的 If-Match 请求头",
        )
    candidate = raw.strip()
    if (
        not candidate
        or candidate == "*"
        or candidate.startswith(("W/", "w/"))
        or "," in candidate
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate)
    ):
        raise ApiError(
            412,
            "PRECONDITION_FAILED",
            "If-Match 必须为有效的强 ETag，拒绝缺失、通配符或弱标签",
        )
    if candidate.startswith('"') or candidate.endswith('"'):
        if (
            len(candidate) < 2
            or not candidate.startswith('"')
            or not candidate.endswith('"')
        ):
            raise ApiError(
                412,
                "PRECONDITION_FAILED",
                "If-Match 强 ETag 引号格式不合法",
            )
        normalized = candidate[1:-1].strip()
    else:
        normalized = candidate
    if not normalized or normalized == "*" or '"' in normalized:
        raise ApiError(
            412,
            "PRECONDITION_FAILED",
            "If-Match 必须为有效的强 ETag",
        )
    return normalized


def _reconstruct_claim_from_projection(
    projection: ClaimProjection,
) -> ExpenseClaim | None:
    """从投影结构化列或原始快照还原 ExpenseClaim（历史无快照时返回 None）。"""
    if (
        projection.employee_id is not None
        and projection.employee_level is not None
        and projection.amount is not None
        and projection.claim_date is not None
        and projection.reason is not None
        and projection.merchant is not None
        and projection.category is not None
        and projection.city is not None
    ):
        try:
            return ExpenseClaim.model_validate(
                {
                    "claim_id": projection.claim_id,
                    "employee_id": projection.employee_id,
                    "employee_level": projection.employee_level,
                    "amount": projection.amount,
                    "claim_date": projection.claim_date,
                    "reason": projection.reason,
                    "merchant": projection.merchant,
                    "category": projection.category,
                    "city": projection.city,
                    "nights": projection.nights,
                }
            )
        except (ValidationError, ValueError, TypeError, ArithmeticError):
            pass

    if isinstance(projection.raw_claim_snapshot, dict):
        try:
            return ExpenseClaim.model_validate(projection.raw_claim_snapshot)
        except (ValidationError, ValueError, TypeError, ArithmeticError):
            return None
    return None


def _build_detail_related_claims(
    detail: ClaimDetailData,
    store: WorkbenchStoreBackend,
) -> list[RelatedClaimDetail]:
    """
    为 ``GET /api/v1/claims/{claim_id}`` 组装 3 日拆单关联明细：
    严格遵守 [红线 9]：仅在存在真实 3 日拆单 ``RULE_B`` 告警
    （``rule_id == "RULE_B" and policy_ref != "POL-1.2" and len(related_claim_ids) >= 2``）
    时才返回明细，``POL-1.2`` 单笔大额单固定返回 ``[]``。
    """
    latest_decision: AuditDecisionLogEntry | None = None
    for record in detail.events:
        if isinstance(record.entry, AuditDecisionLogEntry):
            latest_decision = record.entry
    if latest_decision is None:
        return []

    split_rule_b_alerts = [
        alert
        for alert in latest_decision.alerts
        if alert.rule_id == "RULE_B"
        and alert.policy_ref != "POL-1.2"
        and len(alert.related_claim_ids) >= 2
    ]
    if not split_rule_b_alerts:
        return []

    cleaned_claim = _reconstruct_claim_from_projection(detail.projection)
    if cleaned_claim is None:
        return []

    historical_claims = store.find_historical_claims(
        employee_id=cleaned_claim.employee_id,
        claim_date=cleaned_claim.claim_date,
        exclude_claim_id=cleaned_claim.claim_id,
    )
    return build_related_claims_detail(
        cleaned_claim,
        historical_claims,
        latest_decision.alerts,
    )


def _get_claim(
    claim_id: str, request: Request, response: Response
) -> ClaimDetailResponse:
    store: WorkbenchStoreBackend = request.app.state.store
    policy: PolicyIndex | None = request.app.state.policy_index
    detail = store.get_claim(claim_id)
    if detail is None:
        raise ApiError(404, "CLAIM_NOT_FOUND", "指定报销单不存在")
    related_claims_detail = _build_detail_related_claims(detail, store)
    response.headers["ETag"] = _format_strong_etag(detail.projection.etag)
    return _build_claim_detail(
        detail,
        policy,
        related_claims_detail=related_claims_detail,
    )


_OVERRIDE_ENDPOINT = "POST /api/v1/claims/{claim_id}/override"


def _map_override_domain_error(exc: ValueError) -> ApiError:
    """将领域层细分特批异常映射为标准脱敏 ApiError。"""
    if isinstance(exc, ClaimNotFoundForOverrideError):
        return ApiError(404, "CLAIM_NOT_FOUND", "指定报销单不存在")
    if isinstance(exc, OverrideAlreadyExistsError):
        return ApiError(
            409,
            "OVERRIDE_ALREADY_EXISTS",
            "该单据已完成人工终审，禁止重复特批",
        )
    if isinstance(exc, InvalidClaimStateForOverrideError):
        return ApiError(
            409,
            "INVALID_CLAIM_STATE_FOR_OVERRIDE",
            "当前单据状态不允许执行人工特批",
        )
    if isinstance(exc, SelfApprovalForbiddenError):
        return ApiError(
            403,
            "SELF_APPROVAL_FORBIDDEN",
            "严禁提报员工自审自批",
        )
    if isinstance(exc, InvalidOverrideReasonError):
        return ApiError(
            422,
            "INVALID_OVERRIDE_REASON",
            "特批理由不合法：至少需要 4 个非空白有效字符且不能为纯数字或纯标点",
        )
    if isinstance(exc, BackdatedOverrideTimestampError):
        return ApiError(
            422,
            "BACKDATED_OVERRIDE_TIMESTAMP",
            "审批时间不得早于系统初审时间",
        )
    if isinstance(exc, StaleEtagError):
        return ApiError(
            412,
            "PRECONDITION_FAILED",
            "单据 ETag 已过期，请刷新单据详情后重试",
        )
    return ApiError(422, "VALIDATION_ERROR", "人工特批参数校验失败")


async def _override_claim(
    claim_id: str,
    payload: ClaimOverrideRequest,
    request: Request,
    response: Response,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key")
    ] = None,
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
) -> ClaimOverrideResponse:
    # 1. 前置校验（进入幂等表之前）
    if idempotency_key is None:
        raise ApiError(
            422,
            "INVALID_IDEMPOTENCY_KEY",
            "特批操作必须提供有效的 Idempotency-Key 请求头",
        )
    try:
        validated_key = validate_idempotency_key(idempotency_key)
    except ValueError as exc:
        raise ApiError(422, "INVALID_IDEMPOTENCY_KEY", str(exc)) from None
    assert validated_key is not None

    normalized_if_match = _parse_strong_if_match(if_match)

    store: WorkbenchStoreBackend = request.app.state.store
    override_write_lock: threading.Lock = request.app.state.override_write_lock
    override_clock: Callable[[], datetime] = request.app.state.override_clock

    # 2. 持久化幂等优先裁决（必须在 If-Match 比对之前；卸载至工作线程池防阻塞事件循环）
    request_sha256 = compute_override_request_sha256(claim_id, payload)
    idem = await anyio.to_thread.run_sync(
        lambda: store.begin_idempotency(
            key=validated_key,
            endpoint=_OVERRIDE_ENDPOINT,
            request_sha256=request_sha256,
        )
    )
    if idem.state == "PAYLOAD_MISMATCH":
        raise ApiError(
            422,
            "IDEMPOTENCY_PAYLOAD_MISMATCH",
            "复用的 Idempotency-Key 与首次请求体或目标单号不一致",
        )
    if idem.state == "IN_PROGRESS":
        raise ApiError(
            409,
            "IDEMPOTENCY_CONFLICT_IN_PROGRESS",
            "相同 Idempotency-Key 正在处理中，请稍后重试",
            retryable=True,
        )
    if idem.state == "REPLAY" and idem.response_json is not None:
        cached = ClaimOverrideResponse.model_validate_json(idem.response_json)
        replayed = cached.model_copy(update={"idempotency_replayed": True})
        response.headers["ETag"] = _format_strong_etag(replayed.etag)
        return replayed

    # 3. 写路径分流：PG 模式单库 ACID 行锁事务（无需进程内写锁）；SQLite 模式单进程独占写锁
    ledger_committed = False

    def _execute_override_sync() -> ClaimOverrideResponse:
        nonlocal ledger_committed
        if isinstance(store, PostgresWorkbenchStore):
            override_response = store.commit_human_override(
                claim_id=claim_id,
                approver_id=payload.approver_id,
                decision=payload.decision,
                override_reason=payload.override_reason,
                expected_etag=normalized_if_match,
                decided_at=override_clock(),
                idempotency_key=validated_key,
                endpoint=_OVERRIDE_ENDPOINT,
            )
            ledger_committed = True
            return override_response

        with override_write_lock:
            store.sync()
            detail = store.get_claim(claim_id)
            if detail is None:
                raise ClaimNotFoundForOverrideError(f"单据 {claim_id} 不存在")

            # 终态冲突优先于陈旧 ETag
            if detail.projection.effective_status in {
                "OVERRIDDEN_APPROVED",
                "OVERRIDDEN_REJECTED",
            } or any(
                isinstance(record.entry, HumanOverrideRecord)
                for record in detail.events
            ):
                raise OverrideAlreadyExistsError(
                    f"单据 {claim_id} 已存在人工终审记录，禁止重复特批"
                )

            latest_decision: AuditDecisionLogEntry | None = None
            for record in detail.events:
                if isinstance(record.entry, AuditDecisionLogEntry):
                    latest_decision = record.entry

            if (
                detail.projection.effective_status != "NEEDS_HUMAN_REVIEW"
                or latest_decision is None
                or latest_decision.status != "NEEDS_HUMAN_REVIEW"
                or not latest_decision.alerts
            ):
                raise InvalidClaimStateForOverrideError(
                    f"单据 {claim_id} 当前状态 {detail.projection.effective_status} 不允许特批"
                )

            if normalized_if_match != detail.projection.etag:
                raise ApiError(
                    412,
                    "PRECONDITION_FAILED",
                    "单据 ETag 已过期，请刷新单据详情后重试",
                )

            audit_result = AuditResult(
                status=latest_decision.status,
                alerts=latest_decision.alerts,
                claim_id=latest_decision.claim_id,
                processed_at=latest_decision.processed_at,
            )
            audit_logger = AuditLogger(request.app.state.log_path)
            decided_at = override_clock()
            override_record = audit_logger.log_human_override(
                audit_result,
                approver_id=payload.approver_id,
                decision=payload.decision,
                override_reason=payload.override_reason,
                decided_at=decided_at,
                expected_etag=normalized_if_match,
            )
            # 账本已 fsync 落盘，此后严禁回滚幂等锁
            ledger_committed = True

            store.sync()
            effective_status: OverrideEffectiveStatus = (
                "OVERRIDDEN_APPROVED"
                if override_record.decision == "APPROVE"
                else "OVERRIDDEN_REJECTED"
            )
            override_response = ClaimOverrideResponse(
                claim_id=claim_id,
                effective_status=effective_status,
                etag=override_record.event_id,
                idempotency_replayed=False,
                override_record=override_record,
            )
            store.complete_idempotency(
                key=validated_key,
                endpoint=_OVERRIDE_ENDPOINT,
                status_code=200,
                response_json=override_response.model_dump_json(),
            )
            return override_response

    def _abort_override_idempotency_sync() -> None:
        store.abort_idempotency(
            key=validated_key, endpoint=_OVERRIDE_ENDPOINT
        )

    try:
        result = await anyio.to_thread.run_sync(_execute_override_sync)
    except ApiError:
        if not ledger_committed:
            with anyio.move_on_after(5.0, shield=True):
                await anyio.to_thread.run_sync(
                    _abort_override_idempotency_sync,
                    abandon_on_cancel=True,
                )
        raise
    except ValueError as exc:
        if not ledger_committed:
            with anyio.move_on_after(5.0, shield=True):
                await anyio.to_thread.run_sync(
                    _abort_override_idempotency_sync,
                    abandon_on_cancel=True,
                )
        raise _map_override_domain_error(exc) from None
    except BaseException:
        if not ledger_committed:
            with anyio.move_on_after(5.0, shield=True):
                await anyio.to_thread.run_sync(
                    _abort_override_idempotency_sync,
                    abandon_on_cancel=True,
                )
        raise

    response.headers["ETag"] = _format_strong_etag(result.etag)
    return result


_AUDIT_ENDPOINT = "POST /api/v1/claims/audit"
_AUDIT_STREAM_ENDPOINT = "POST /api/v1/claims/audit/stream"
_DEFAULT_SSE_HEARTBEAT_SECONDS = 5.0
_DEFAULT_SSE_POLL_INTERVAL_SECONDS = 0.05
_SSE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache, no-transform",
    "X-Accel-Buffering": "no",
    "Connection": "keep-alive",
}


def _build_trace_from_execution(
    trace: AuditExecutionTrace, policy: PolicyIndex | None
) -> AuditTraceView:
    return AuditTraceView(
        result=AuditResultView(
            status=trace.result.status,
            alerts=tuple(
                _build_alert(alert, policy) for alert in trace.result.alerts
            ),
            claim_id=trace.result.claim_id,
            processed_at=trace.result.processed_at,
        ),
        steps_executed=trace.steps_executed,
        llm_called=trace.llm_called,
        latency_ms=trace.latency_ms,
        llm_usage=trace.llm_usage,
    )


def _step_event_to_timing(event: AuditStepEvent) -> StepTimingItem:
    return StepTimingItem(
        step_index=event.step_index,
        step_code=event.step_code,
        status=event.status,
        latency_ms=event.latency_ms,
        alerts_count=event.alerts_count,
        llm_called=event.llm_called,
        summary=event.summary,
    )


def _format_sse_event(event_name: str, data_json: str) -> str:
    return f"event: {event_name}\ndata: {data_json}\n\n"


def _resolve_live_deadline(request: Request) -> float:
    override = getattr(request.app.state, "live_wall_clock_deadline_seconds", None)
    if override is not None:
        return float(override)
    return WEB_LIVE_WALL_CLOCK_DEADLINE_SECONDS


class _PostgresAtomicAuditLogger(AuditLogger):
    """
    PostgreSQL 模式 Step 4 单一原子提交适配器：
    在 ``AuditAgent._finalize_and_log`` 的 ``commit_lock`` 临界区内执行单次
    PostgreSQL ACID 事务，原子写入 ``audit_events`` + ``claims_projection`` +
    ``claim_snapshots`` + ``audit_event_policy_refs`` + ``audit_outbox`` +
    ``idempotency_keys``。
    """

    def __init__(
        self,
        *,
        store: PostgresWorkbenchStore,
        payload: ClaimAuditRequest,
        cleaned_claim: ExpenseClaim | None,
        resolved_history: list[ExpenseClaim],
        history_source: HistorySource,
        policy_index: PolicyIndex | None,
        validated_key: str | None,
        acquired_idempotency: bool,
        endpoint: str,
    ) -> None:
        super().__init__(store.log_path)
        self._store = store
        self._payload = payload
        self._cleaned_claim = cleaned_claim
        self._resolved_history = resolved_history
        self._history_source: HistorySource = history_source
        self._policy_index = policy_index
        self._validated_key = validated_key
        self._acquired_idempotency = acquired_idempotency
        self._endpoint = endpoint
        self._collected_timings: dict[int, StepTimingItem] = {}
        self.committed_response: ClaimAuditResponse | None = None

    def set_collected_timings(
        self, timings: dict[int, StepTimingItem]
    ) -> None:
        self._collected_timings = timings

    def log_decision(
        self,
        result: AuditResult,
        *,
        steps_executed: int,
        llm_called: bool,
        policy_version: str = "policy_v1",
        employee_id: str | None = None,
        latency_ms: float | None = None,
        llm_usage: LLMUsage | None = None,
    ) -> AuditDecisionLogEntry:
        t_step4 = time.perf_counter()
        entry = AuditDecisionLogEntry(
            claim_id=result.claim_id,
            employee_id=employee_id,
            status=result.status,
            alerts=result.alerts,
            policy_version=policy_version,
            llm_called=llm_called,
            steps_executed=steps_executed,
            latency_ms=latency_ms,
            llm_usage=llm_usage,
            processed_at=result.processed_at,
        )
        raw_claim_snapshot = _sanitize_json_value(self._payload.raw_claim)
        sanitized_prompt_preview = (
            build_user_prompt(self._cleaned_claim)
            if self._cleaned_claim is not None
            else None
        )
        has_system_fallback = any(
            alert.policy_ref.startswith("SYSTEM_FALLBACK:")
            for alert in result.alerts
        )
        has_infra_llm_error = any(
            alert.policy_ref == "SYSTEM_FALLBACK:LLM_ERROR"
            for alert in result.alerts
        )
        related_claims_detail = build_related_claims_detail(
            self._cleaned_claim,
            self._resolved_history,
            result.alerts,
        )
        trace = AuditExecutionTrace(
            result=result,
            steps_executed=steps_executed,
            llm_called=llm_called,
            latency_ms=latency_ms if latency_ms is not None else 0.0,
            llm_usage=llm_usage,
        )
        base_timings = [
            self._collected_timings[idx]
            for idx in sorted(self._collected_timings)
            if idx != 4
        ]

        built_box: list[ClaimAuditResponse] = []

        def _build_response_json(effective_status_str: str) -> str:
            step4_ms = round(
                max(0.0, (time.perf_counter() - t_step4) * 1000.0), 2
            )
            ordered_timings = [
                *base_timings,
                StepTimingItem(
                    step_index=4,
                    step_code="AUDIT_LOG_FSYNC",
                    status="PASSED",
                    latency_ms=step4_ms,
                    alerts_count=len(result.alerts),
                    llm_called=llm_called,
                    summary="审计结论已落盘主账本",
                ),
            ]
            resp = ClaimAuditResponse(
                claim_record_id=result.claim_id,
                mode=self._payload.mode,
                effective_status=cast(EffectiveStatus, effective_status_str),
                has_system_fallback=has_system_fallback,
                has_infra_llm_error=has_infra_llm_error,
                history_source=self._history_source,
                queued_for_review=True,
                raw_claim_snapshot=raw_claim_snapshot,
                sanitized_prompt_preview=sanitized_prompt_preview,
                trace=_build_trace_from_execution(trace, self._policy_index),
                step_timings=ordered_timings,
                related_claims_detail=related_claims_detail,
                idempotency_replayed=False,
            )
            built_box.clear()
            built_box.append(resp)
            return resp.model_dump_json()

        self._store.commit_audit_decision(
            entry=entry,
            queued_for_review=True,
            raw_claim_snapshot=raw_claim_snapshot,
            claim=self._cleaned_claim,
            idempotency_key=(
                self._validated_key if self._acquired_idempotency else None
            ),
            endpoint=self._endpoint if self._acquired_idempotency else None,
            response_builder=_build_response_json,
        )
        if built_box:
            self.committed_response = built_box[0]
        return entry


@dataclass
class _PreparedAuditContext:
    """同步与流式审单共享的前置上下文（SSOT）。"""

    validated_key: str | None
    acquired_idempotency: bool
    endpoint: str
    cleaned_claim: ExpenseClaim | None
    resolved_history: list[ExpenseClaim]
    history_source: HistorySource
    queued_for_review: bool
    agent: AuditAgent
    policy_index: PolicyIndex | None
    live_gate: LiveQuotaGate
    store: WorkbenchStoreBackend
    pg_atomic_logger: _PostgresAtomicAuditLogger | None = None


def _prepare_audit_execution(
    payload: ClaimAuditRequest,
    request: Request,
    idempotency_key: str | None,
    *,
    endpoint: str,
) -> tuple[ClaimAuditResponse | None, _PreparedAuditContext | None]:
    """
    同步与流式审单共用前置校验与资源准备（流式端点必须在返回 StreamingResponse 前执行）：
    1. 校验 Idempotency-Key 与幂等三态（422 / 409 / REPLAY）；
    2. 校验 historical_claims（422）与解析 cleaned_claim（Rule 0 脏单不 422）；
    3. 装载 DB 历史单或启用沙盒内存记录器；
    4. Live 模式校验 API Key（422）与每小时配额（429，仅在非 Rule 0 短路单据时扣减）。
    """
    try:
        validated_key = validate_idempotency_key(idempotency_key)
    except ValueError as exc:
        raise ApiError(422, "INVALID_IDEMPOTENCY_KEY", str(exc)) from None

    store: WorkbenchStoreBackend = request.app.state.store
    policy_index: PolicyIndex | None = request.app.state.policy_index
    live_gate: LiveQuotaGate = request.app.state.live_quota_gate

    acquired_idempotency = False
    if validated_key is not None:
        request_sha256 = compute_request_sha256(payload)
        idem = store.begin_idempotency(
            key=validated_key,
            endpoint=endpoint,
            request_sha256=request_sha256,
        )
        if idem.state == "PAYLOAD_MISMATCH":
            raise ApiError(
                422,
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
                "复用的 Idempotency-Key 与首次请求体不一致",
            )
        if idem.state == "IN_PROGRESS":
            raise ApiError(
                409,
                "IDEMPOTENCY_CONFLICT_IN_PROGRESS",
                "相同 Idempotency-Key 正在处理中，请稍后重试",
                retryable=True,
            )
        if idem.state == "REPLAY" and idem.response_json is not None:
            cached = ClaimAuditResponse.model_validate_json(idem.response_json)
            return cached.model_copy(update={"idempotency_replayed": True}), None
        acquired_idempotency = True

    try:
        validated_client_history: list[ExpenseClaim] = []
        for idx, hist_raw in enumerate(payload.historical_claims):
            try:
                validated_client_history.append(
                    ExpenseClaim.model_validate(hist_raw)
                )
            except (ValidationError, ValueError, TypeError, ArithmeticError):
                raise ApiError(
                    422,
                    "INVALID_HISTORICAL_CLAIM",
                    f"historical_claims[{idx}] 未通过报销单契约校验",
                ) from None

        cleaned_claim: ExpenseClaim | None
        try:
            cleaned_claim = ExpenseClaim.model_validate(payload.raw_claim)
        except (ValidationError, ValueError, TypeError, ArithmeticError):
            cleaned_claim = None

        history_source: HistorySource
        resolved_history: list[ExpenseClaim]
        queued_for_review: bool
        audit_logger: AuditLogger
        pg_atomic_logger: _PostgresAtomicAuditLogger | None = None

        if validated_client_history:
            history_source = "client_supplied"
            resolved_history = validated_client_history
            queued_for_review = False
            audit_logger = SandboxInMemoryAuditLogger()
        else:
            queued_for_review = True
            if payload.auto_attach_db_history and cleaned_claim is not None:
                resolved_history = store.find_historical_claims(
                    employee_id=cleaned_claim.employee_id,
                    claim_date=cleaned_claim.claim_date,
                    exclude_claim_id=cleaned_claim.claim_id,
                )
                history_source = "db_auto" if resolved_history else "none"
            else:
                resolved_history = []
                history_source = "none"
            if isinstance(store, PostgresWorkbenchStore):
                pg_atomic_logger = _PostgresAtomicAuditLogger(
                    store=store,
                    payload=payload,
                    cleaned_claim=cleaned_claim,
                    resolved_history=resolved_history,
                    history_source=history_source,
                    policy_index=policy_index,
                    validated_key=validated_key,
                    acquired_idempotency=acquired_idempotency,
                    endpoint=endpoint,
                )
                audit_logger = pg_atomic_logger
            else:
                audit_logger = AuditLogger(request.app.state.log_path)

        llm_client: LLMClient
        if payload.mode == "live":
            try:
                llm_client = request.app.state.live_llm_factory()
            except LiveApiKeyNotConfiguredError:
                raise ApiError(
                    422,
                    "LIVE_API_KEY_NOT_CONFIGURED",
                    "服务端未配置有效的 Live LLM API Key",
                    retryable=False,
                ) from None
            if cleaned_claim is not None and not live_gate.try_consume_quota():
                raise ApiError(
                    429,
                    "RATE_LIMIT_LOCAL",
                    "Live 模式每小时调用配额已耗尽，请稍后重试",
                    retryable=True,
                )
        else:
            llm_client = request.app.state.mock_llm_factory()

        policy_doc = (
            PolicyDocument(
                version=policy_index.version,
                raw_text=policy_index.raw_text,
                valid_clause_ids=policy_index.valid_clause_ids,
            )
            if policy_index is not None
            else None
        )
        agent = AuditAgent(
            llm_client=llm_client,
            policy=policy_doc,
            audit_logger=audit_logger,
        )
    except BaseException:
        if acquired_idempotency and validated_key is not None:
            store.abort_idempotency(key=validated_key, endpoint=endpoint)
        raise

    return None, _PreparedAuditContext(
        validated_key=validated_key,
        acquired_idempotency=acquired_idempotency,
        endpoint=endpoint,
        cleaned_claim=cleaned_claim,
        resolved_history=resolved_history,
        history_source=history_source,
        queued_for_review=queued_for_review,
        agent=agent,
        policy_index=policy_index,
        live_gate=live_gate,
        store=store,
        pg_atomic_logger=pg_atomic_logger,
    )


def _finalize_audit_response(
    payload: ClaimAuditRequest,
    ctx: _PreparedAuditContext,
    trace: AuditExecutionTrace,
    step_timings: list[StepTimingItem],
) -> ClaimAuditResponse:
    """
    同步与流式审单共用后置落库与响应组装（SSOT）：
    严格遵守 [红线 8]：若命中 SYSTEM_FALLBACK:AUDIT_LOG_ERROR，强制 queued_for_review=False
    且禁止写入 claim_snapshots。
    PG 模式下若 Step 4 已在单次 ACID 事务内完成全部持久化（含幂等表），直接返回已提交响应。
    """
    if (
        ctx.pg_atomic_logger is not None
        and ctx.pg_atomic_logger.committed_response is not None
    ):
        return ctx.pg_atomic_logger.committed_response
    queued_for_review = ctx.queued_for_review
    has_audit_log_error = any(
        alert.policy_ref == "SYSTEM_FALLBACK:AUDIT_LOG_ERROR"
        for alert in trace.result.alerts
    )
    if has_audit_log_error:
        queued_for_review = False

    raw_claim_snapshot = _sanitize_json_value(payload.raw_claim)
    sanitized_prompt_preview = (
        build_user_prompt(ctx.cleaned_claim)
        if ctx.cleaned_claim is not None
        else None
    )

    effective_status: EffectiveStatus = trace.result.status
    if queued_for_review:
        ctx.store.record_claim_snapshot(
            claim_id=trace.result.claim_id,
            raw_claim_snapshot=raw_claim_snapshot,
            claim=ctx.cleaned_claim,
        )
        detail = ctx.store.get_claim(trace.result.claim_id)
        if detail is not None:
            effective_status = cast(
                EffectiveStatus, detail.projection.effective_status
            )

    has_system_fallback = any(
        alert.policy_ref.startswith("SYSTEM_FALLBACK:")
        for alert in trace.result.alerts
    )
    has_infra_llm_error = any(
        alert.policy_ref == "SYSTEM_FALLBACK:LLM_ERROR"
        for alert in trace.result.alerts
    )
    related_claims_detail = build_related_claims_detail(
        ctx.cleaned_claim,
        ctx.resolved_history,
        trace.result.alerts,
    )

    response = ClaimAuditResponse(
        claim_record_id=trace.result.claim_id,
        mode=payload.mode,
        effective_status=effective_status,
        has_system_fallback=has_system_fallback,
        has_infra_llm_error=has_infra_llm_error,
        history_source=ctx.history_source,
        queued_for_review=queued_for_review,
        raw_claim_snapshot=raw_claim_snapshot,
        sanitized_prompt_preview=sanitized_prompt_preview,
        trace=_build_trace_from_execution(trace, ctx.policy_index),
        step_timings=step_timings,
        related_claims_detail=related_claims_detail,
        idempotency_replayed=False,
    )

    if ctx.acquired_idempotency and ctx.validated_key is not None:
        ctx.store.complete_idempotency(
            key=ctx.validated_key,
            endpoint=ctx.endpoint,
            status_code=200,
            response_json=response.model_dump_json(),
        )
    return response


async def _audit_claim(
    payload: ClaimAuditRequest,
    request: Request,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key")
    ] = None,
) -> ClaimAuditResponse:
    replayed, ctx = await anyio.to_thread.run_sync(
        lambda: _prepare_audit_execution(
            payload,
            request,
            idempotency_key,
            endpoint=_AUDIT_ENDPOINT,
        )
    )
    if replayed is not None:
        return replayed
    assert ctx is not None

    collected_timings: dict[int, StepTimingItem] = {}
    if ctx.pg_atomic_logger is not None:
        ctx.pg_atomic_logger.set_collected_timings(collected_timings)

    def _collect_step(event: AuditStepEvent) -> None:
        collected_timings[event.step_index] = _step_event_to_timing(event)

    cancel_event = threading.Event()
    commit_lock = threading.Lock()
    ledger_committed = False
    step4_dispatched = False
    worker_done_event = threading.Event()
    worker_result_box: list[AuditExecutionTrace] = []
    idempotency_finalized = False

    def _mark_ledger_committed() -> None:
        nonlocal ledger_committed
        ledger_committed = True

    def _mark_step4_dispatched() -> None:
        nonlocal step4_dispatched
        step4_dispatched = True

    def _record_ready_trace(trace_val: AuditExecutionTrace) -> None:
        if not worker_result_box:
            worker_result_box.append(trace_val)

    async def _execute_audit_async() -> AuditExecutionTrace:
        finished = False
        try:
            result_trace = await ctx.agent.aaudit_with_trace(
                payload.raw_claim,
                ctx.resolved_history,
                step_callback=_collect_step,
                cancel_event=cancel_event,
                commit_lock=commit_lock,
                on_ledger_committed=_mark_ledger_committed,
                on_trace_ready=_record_ready_trace,
                on_step4_dispatched=_mark_step4_dispatched,
                on_step4_done=worker_done_event.set,
            )
            if not worker_result_box:
                worker_result_box.append(result_trace)
            finished = True
            return result_trace
        except Exception:
            finished = True
            raise
        finally:
            if finished or not step4_dispatched:
                worker_done_event.set()

    def _request_cancel_and_check_committed() -> bool:
        with commit_lock:
            cancel_event.set()
            return ledger_committed

    def _finalize_committed_trace(
        trace_val: AuditExecutionTrace,
    ) -> ClaimAuditResponse:
        nonlocal idempotency_finalized
        ordered_timings = [
            collected_timings[idx] for idx in sorted(collected_timings)
        ]
        response = _finalize_audit_response(
            payload, ctx, trace_val, ordered_timings
        )
        idempotency_finalized = True
        return response

    def _abort_idempotency_if_needed() -> None:
        nonlocal idempotency_finalized
        if (
            not idempotency_finalized
            and ctx.acquired_idempotency
            and ctx.validated_key is not None
        ):
            ctx.store.abort_idempotency(
                key=ctx.validated_key,
                endpoint=ctx.endpoint,
            )
            idempotency_finalized = True

    waited_for_committed_worker = False
    try:
        if payload.mode == "live":
            trace: AuditExecutionTrace | None = None
            deadline = _resolve_live_deadline(request)
            with anyio.move_on_after(deadline) as cancel_scope:
                async with ctx.live_gate.get_semaphore():
                    trace = await _execute_audit_async()
            if cancel_scope.cancelled_caught or trace is None:
                already_committed = await anyio.to_thread.run_sync(
                    _request_cancel_and_check_committed
                )
                if already_committed:
                    waited_for_committed_worker = True
                    await anyio.to_thread.run_sync(
                        lambda: worker_done_event.wait(timeout=5.0)
                    )
                    if worker_result_box:
                        return await anyio.to_thread.run_sync(
                            _finalize_committed_trace, worker_result_box[0]
                        )
                raise ApiError(
                    503,
                    "LIVE_AUDIT_TIMEOUT",
                    "Live 语义审查超过墙钟超时上限，请稍后重试",
                    retryable=True,
                )
        else:
            trace = await _execute_audit_async()

        return await anyio.to_thread.run_sync(_finalize_committed_trace, trace)
    except BaseException:
        with anyio.move_on_after(6.0, shield=True):
            already_committed = await anyio.to_thread.run_sync(
                _request_cancel_and_check_committed,
                abandon_on_cancel=True,
            )
            if already_committed and not idempotency_finalized:
                if not waited_for_committed_worker:
                    waited_for_committed_worker = True
                    await anyio.to_thread.run_sync(
                        lambda: worker_done_event.wait(timeout=5.0),
                        abandon_on_cancel=True,
                    )
                if worker_result_box:
                    await anyio.to_thread.run_sync(
                        _finalize_committed_trace,
                        worker_result_box[0],
                        abandon_on_cancel=True,
                    )
            if not already_committed:
                await anyio.to_thread.run_sync(
                    _abort_idempotency_if_needed,
                    abandon_on_cancel=True,
                )
        raise


async def _audit_claim_stream(
    payload: ClaimAuditRequest,
    request: Request,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key")
    ] = None,
) -> StreamingResponse:
    replayed, ctx = await anyio.to_thread.run_sync(
        lambda: _prepare_audit_execution(
            payload,
            request,
            idempotency_key,
            endpoint=_AUDIT_STREAM_ENDPOINT,
        )
    )
    if replayed is not None:

        async def _replay_stream() -> AsyncIterator[str]:
            for step in replayed.step_timings:
                replayed_step = step.model_copy(update={"summary": "幂等缓存重放"})
                yield _format_sse_event(
                    "step_update", replayed_step.model_dump_json()
                )
            yield _format_sse_event("complete", replayed.model_dump_json())

        return StreamingResponse(
            _replay_stream(),
            media_type="text/event-stream",
            headers=_SSE_HEADERS,
        )

    assert ctx is not None
    request_id = _request_id_from_state(request)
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
    step_observer: Callable[[AuditStepEvent], None] | None = getattr(
        request.app.state, "stream_step_observer", None
    )

    async def _event_stream() -> AsyncIterator[str]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
        cancel_event = threading.Event()
        commit_lock = threading.Lock()
        ledger_committed = False
        step4_dispatched = False
        worker_done_event = threading.Event()
        worker_result_box: list[AuditExecutionTrace] = []
        collected_timings: dict[int, StepTimingItem] = {}
        if ctx.pg_atomic_logger is not None:
            ctx.pg_atomic_logger.set_collected_timings(collected_timings)
        stream_closed = False
        idempotency_finalized = False
        waited_for_committed_worker = False

        def _mark_ledger_committed() -> None:
            nonlocal ledger_committed
            ledger_committed = True

        def _mark_step4_dispatched() -> None:
            nonlocal step4_dispatched
            step4_dispatched = True

        def _safe_put(item: tuple[str, Any]) -> None:
            if stream_closed:
                return
            try:
                loop.call_soon_threadsafe(queue.put_nowait, item)
            except RuntimeError:
                pass

        def _on_step(event: AuditStepEvent) -> None:
            timing = _step_event_to_timing(event)
            collected_timings[event.step_index] = timing
            _safe_put(("step", timing))
            if step_observer is not None:
                step_observer(event)

        def _record_ready_trace(trace_val: AuditExecutionTrace) -> None:
            if not worker_result_box:
                worker_result_box.append(trace_val)

        async def _execute_audit_async() -> AuditExecutionTrace:
            finished = False
            try:
                result_trace = await ctx.agent.aaudit_with_trace(
                    payload.raw_claim,
                    ctx.resolved_history,
                    step_callback=_on_step,
                    cancel_event=cancel_event,
                    commit_lock=commit_lock,
                    on_ledger_committed=_mark_ledger_committed,
                    on_trace_ready=_record_ready_trace,
                    on_step4_dispatched=_mark_step4_dispatched,
                    on_step4_done=worker_done_event.set,
                )
                if not worker_result_box:
                    worker_result_box.append(result_trace)
                finished = True
                return result_trace
            except Exception:
                finished = True
                raise
            finally:
                if finished or not step4_dispatched:
                    worker_done_event.set()

        def _request_cancel_and_check_committed() -> bool:
            with commit_lock:
                cancel_event.set()
                return ledger_committed

        def _finalize_committed_trace(
            trace_val: AuditExecutionTrace,
        ) -> ClaimAuditResponse:
            nonlocal idempotency_finalized
            ordered_timings = [
                collected_timings[idx] for idx in sorted(collected_timings)
            ]
            response = _finalize_audit_response(
                payload, ctx, trace_val, ordered_timings
            )
            idempotency_finalized = True
            return response

        async def _run_worker() -> None:
            nonlocal waited_for_committed_worker
            try:
                if payload.mode == "live":
                    trace: AuditExecutionTrace | None = None
                    deadline = _resolve_live_deadline(request)
                    with anyio.move_on_after(deadline) as cancel_scope:
                        async with ctx.live_gate.get_semaphore():
                            trace = await _execute_audit_async()
                    if cancel_scope.cancelled_caught or trace is None:
                        already_committed = await anyio.to_thread.run_sync(
                            _request_cancel_and_check_committed
                        )
                        if already_committed:
                            if not waited_for_committed_worker:
                                waited_for_committed_worker = True
                                await anyio.to_thread.run_sync(
                                    lambda: worker_done_event.wait(timeout=5.0)
                                )
                            if worker_result_box:
                                _safe_put(("done", worker_result_box[0]))
                                return
                        _safe_put(("timeout", None))
                        return
                else:
                    trace = await _execute_audit_async()
                _safe_put(("done", trace))
            except AuditCancelledError:
                _safe_put(("cancelled", None))
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "sse stream worker error: %s", type(exc).__name__
                )
                _safe_put(("error", None))

        def _abort_idempotency_if_needed() -> None:
            nonlocal idempotency_finalized
            if (
                not idempotency_finalized
                and ctx.acquired_idempotency
                and ctx.validated_key is not None
            ):
                ctx.store.abort_idempotency(
                    key=ctx.validated_key,
                    endpoint=ctx.endpoint,
                )
                idempotency_finalized = True

        worker_task = asyncio.create_task(_run_worker())
        last_activity = time.monotonic()

        try:
            while True:
                if await request.is_disconnected():
                    await anyio.to_thread.run_sync(
                        _request_cancel_and_check_committed
                    )
                    return

                try:
                    kind, value = await asyncio.wait_for(
                        queue.get(), timeout=poll_interval
                    )
                except TimeoutError:
                    if await request.is_disconnected():
                        await anyio.to_thread.run_sync(
                            _request_cancel_and_check_committed
                        )
                        return
                    now = time.monotonic()
                    if now - last_activity >= heartbeat_interval:
                        last_activity = now
                        yield ": ping\n\n"
                    continue

                last_activity = time.monotonic()
                if kind == "step":
                    step_item = cast(StepTimingItem, value)
                    yield _format_sse_event(
                        "step_update", step_item.model_dump_json()
                    )
                elif kind == "done":
                    trace_val = cast(AuditExecutionTrace, value)
                    response = await anyio.to_thread.run_sync(
                        _finalize_committed_trace, trace_val
                    )
                    if await request.is_disconnected():
                        return
                    yield _format_sse_event(
                        "complete", response.model_dump_json()
                    )
                    return
                elif kind == "timeout":
                    already_committed = await anyio.to_thread.run_sync(
                        _request_cancel_and_check_committed
                    )
                    if already_committed:
                        if not waited_for_committed_worker:
                            waited_for_committed_worker = True
                            await anyio.to_thread.run_sync(
                                lambda: worker_done_event.wait(timeout=5.0)
                            )
                        if worker_result_box and not idempotency_finalized:
                            response = await anyio.to_thread.run_sync(
                                _finalize_committed_trace,
                                worker_result_box[0],
                            )
                            if not await request.is_disconnected():
                                yield _format_sse_event(
                                    "complete", response.model_dump_json()
                                )
                            return
                    if not already_committed:
                        await anyio.to_thread.run_sync(
                            _abort_idempotency_if_needed
                        )
                    envelope = ErrorEnvelope(
                        code="LIVE_AUDIT_TIMEOUT",
                        message="Live 语义审查超过墙钟超时上限，请稍后重试",
                        request_id=request_id,
                        details={},
                        retryable=True,
                    )
                    yield _format_sse_event(
                        "error", ErrorResponse(error=envelope).model_dump_json()
                    )
                    return
                elif kind == "cancelled":
                    await anyio.to_thread.run_sync(
                        _abort_idempotency_if_needed
                    )
                    return
                else:
                    already_committed = await anyio.to_thread.run_sync(
                        _request_cancel_and_check_committed
                    )
                    if not already_committed:
                        await anyio.to_thread.run_sync(
                            _abort_idempotency_if_needed
                        )
                    envelope = ErrorEnvelope(
                        code="INTERNAL_SERVER_ERROR",
                        message="服务内部错误，请稍后重试",
                        request_id=request_id,
                        details={},
                        retryable=True,
                    )
                    yield _format_sse_event(
                        "error", ErrorResponse(error=envelope).model_dump_json()
                    )
                    return
        finally:
            stream_closed = True
            with anyio.move_on_after(6.0, shield=True):
                already_committed = await anyio.to_thread.run_sync(
                    _request_cancel_and_check_committed,
                    abandon_on_cancel=True,
                )
                if already_committed and not idempotency_finalized:
                    if not waited_for_committed_worker:
                        waited_for_committed_worker = True
                        await anyio.to_thread.run_sync(
                            lambda: worker_done_event.wait(timeout=5.0),
                            abandon_on_cancel=True,
                        )
                    if worker_result_box:
                        await anyio.to_thread.run_sync(
                            _finalize_committed_trace,
                            worker_result_box[0],
                            abandon_on_cancel=True,
                        )
                if not worker_task.done():
                    worker_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await worker_task
                if not already_committed:
                    await anyio.to_thread.run_sync(
                        _abort_idempotency_if_needed,
                        abandon_on_cancel=True,
                    )

    return StreamingResponse(
        _event_stream(),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


def _validate_aware_time_bounds(
    from_time: datetime | None, to_time: datetime | None
) -> None:
    for label, value in (("from", from_time), ("to", to_time)):
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise ApiError(
                422,
                "VALIDATION_ERROR",
                f"查询参数 {label} 必须携带显式时区",
            )


def _list_audit_logs(
    request: Request,
    event_type: Annotated[EventTypeFilter | None, Query()] = None,
    claim_id: Annotated[str | None, Query(max_length=200)] = None,
    employee_id: Annotated[str | None, Query(max_length=200)] = None,
    approver_id: Annotated[str | None, Query(max_length=200)] = None,
    policy_ref: Annotated[str | None, Query(max_length=200)] = None,
    from_time: Annotated[datetime | None, Query(alias="from")] = None,
    to_time: Annotated[datetime | None, Query(alias="to")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> AuditLogListResponse:
    claim_id = claim_id or None
    employee_id = employee_id or None
    approver_id = approver_id or None
    policy_ref = policy_ref or None
    _validate_aware_time_bounds(from_time, to_time)

    store: WorkbenchStoreBackend = request.app.state.store
    policy: PolicyIndex | None = request.app.state.policy_index
    records, total = store.list_events(
        page=page,
        page_size=page_size,
        event_type=event_type,
        claim_id=claim_id,
        employee_id=employee_id,
        approver_id=approver_id,
        policy_ref=policy_ref,
        from_time=from_time,
        to_time=to_time,
    )
    return AuditLogListResponse(
        items=tuple(_build_audit_event(record, policy) for record in records),
        total=total,
        page=page,
        page_size=page_size,
        corrupted_line_count=store.get_corrupted_line_count(),
    )


def _export_audit_logs(
    request: Request,
    export_format: Annotated[ExportFormat, Query(alias="format")] = "csv",
    event_type: Annotated[EventTypeFilter | None, Query()] = None,
    claim_id: Annotated[str | None, Query(max_length=200)] = None,
    employee_id: Annotated[str | None, Query(max_length=200)] = None,
    approver_id: Annotated[str | None, Query(max_length=200)] = None,
    policy_ref: Annotated[str | None, Query(max_length=200)] = None,
    from_time: Annotated[datetime | None, Query(alias="from")] = None,
    to_time: Annotated[datetime | None, Query(alias="to")] = None,
) -> StreamingResponse:
    """
    零写锁流式安全导出审计日志（CSV / JSONL）：
    - 发响应头前完成参数/格式校验（422 VALIDATION_ERROR）、账本可读性探测
      （503 AUDIT_LOG_READ_ERROR）与行数上限预检（422 EXPORT_LIMIT_EXCEEDED）；
    - 流式输出期间绝不持有 AuditLogger._lock。
    """
    claim_id = claim_id or None
    employee_id = employee_id or None
    approver_id = approver_id or None
    policy_ref = policy_ref or None
    _validate_aware_time_bounds(from_time, to_time)

    flt = AuditLogFilter(
        event_type=event_type,
        claim_id=claim_id,
        employee_id=employee_id,
        approver_id=approver_id,
        policy_ref=policy_ref,
        from_time=from_time,
        to_time=to_time,
    )
    store: WorkbenchStoreBackend = request.app.state.store
    log_path: Path = request.app.state.log_path
    max_export_rows: int = int(request.app.state.max_export_rows)
    if isinstance(store, PostgresWorkbenchStore):
        try:
            prepared, byte_stream = store.open_audit_export_stream(
                export_format=export_format,
                flt=flt,
                max_export_rows=max_export_rows,
            )
        except ExportConcurrencyLimitError:
            raise ApiError(
                503,
                "EXPORT_CONCURRENCY_LIMIT",
                "当前并发导出请求数已达上限，请稍后重试",
                retryable=True,
            ) from None
        except AuditLogReadError:
            raise ApiError(
                503,
                "AUDIT_LOG_READ_ERROR",
                "审计日志账本不可读，无法执行导出",
                retryable=True,
            ) from None
        except ExportLimitExceededError as exc:
            raise ApiError(
                422,
                "EXPORT_LIMIT_EXCEEDED",
                str(exc),
                details={
                    "matched_rows": exc.matched_rows,
                    "max_export_rows": exc.max_rows,
                },
            ) from None
        try:
            return StreamingResponse(
                byte_stream,
                media_type=prepared.media_type,
                headers=prepared.headers,
                background=BackgroundTask(byte_stream.close),
            )
        except BaseException:
            byte_stream.close()
            raise

    try:
        prepared = prepare_audit_export(
            log_path=log_path,
            export_format=export_format,
            flt=flt,
            max_export_rows=max_export_rows,
        )
    except AuditLogReadError:
        raise ApiError(
            503,
            "AUDIT_LOG_READ_ERROR",
            "审计日志账本不可读，无法执行导出",
            retryable=True,
        ) from None
    except ExportLimitExceededError as exc:
        raise ApiError(
            422,
            "EXPORT_LIMIT_EXCEEDED",
            str(exc),
            details={
                "matched_rows": exc.matched_rows,
                "max_export_rows": exc.max_rows,
            },
        ) from None

    claim_export_meta = (
        store.get_claim_export_meta() if export_format == "csv" else {}
    )
    return StreamingResponse(
        stream_audit_export(
            log_path=log_path,
            prepared=prepared,
            flt=flt,
            claim_export_meta=claim_export_meta,
        ),
        media_type=prepared.media_type,
        headers=prepared.headers,
    )


# ──────────────────────────────────────────────
# 视图构建
# ──────────────────────────────────────────────


def _canonical_clause_id(
    policy_ref: str, policy: PolicyIndex | None
) -> str | None:
    mapped = LEGACY_RULE_REF_TO_CLAUSE.get(policy_ref)
    if mapped is not None:
        return mapped
    if policy is not None and policy_ref in policy.valid_clause_ids:
        return policy_ref
    return None


def _build_alert(alert: Alert, policy: PolicyIndex | None) -> AlertView:
    return AlertView(
        rule_id=alert.rule_id,
        message=alert.message,
        amount_diff=alert.amount_diff,
        related_claim_ids=alert.related_claim_ids,
        policy_ref=alert.policy_ref,
        canonical_clause_id=_canonical_clause_id(alert.policy_ref, policy),
    )


def _build_claim_summary(projection: ClaimProjection) -> ClaimSummaryItem:
    return ClaimSummaryItem(
        claim_id=projection.claim_id,
        employee_id=projection.employee_id,
        effective_status=cast(Any, projection.effective_status),
        has_system_fallback=projection.has_system_fallback,
        has_infra_llm_error=projection.has_infra_llm_error,
        rule_ids=projection.rule_ids,
        policy_refs=projection.policy_refs,
        max_amount_diff=projection.max_amount_diff,
        event_count=projection.event_count,
        first_event_at=projection.first_event_at,
        last_event_at=projection.last_event_at,
        etag=projection.etag,
        raw_claim_snapshot=projection.raw_claim_snapshot,
        amount=projection.amount,
        merchant=projection.merchant,
        reason=projection.reason,
        category=projection.category,
        city=projection.city,
        claim_date=projection.claim_date,
        nights=projection.nights,
        employee_level=projection.employee_level,
    )


def _build_trace(
    entry: AuditDecisionLogEntry, policy: PolicyIndex | None
) -> AuditTraceView:
    return AuditTraceView(
        result=AuditResultView(
            status=entry.status,
            alerts=tuple(_build_alert(alert, policy) for alert in entry.alerts),
            claim_id=entry.claim_id,
            processed_at=entry.processed_at,
        ),
        steps_executed=entry.steps_executed,
        llm_called=entry.llm_called,
        latency_ms=entry.latency_ms if entry.latency_ms is not None else 0.0,
        llm_usage=entry.llm_usage,
    )


def _build_audit_event(
    record: AuditEventRecord, policy: PolicyIndex | None
) -> AuditEventItem:
    entry = record.entry
    if isinstance(entry, AuditDecisionLogEntry):
        return AuditEventItem(
            seq=record.seq,
            event_id=entry.event_id,
            event_type=entry.event_type,
            claim_id=entry.claim_id,
            employee_id=entry.employee_id,
            status=entry.status,
            policy_version=entry.policy_version,
            alerts=tuple(_build_alert(alert, policy) for alert in entry.alerts),
            override_reason=None,
            original_policy_refs=[],
            claim_reason=record.claim_reason,
            llm_called=entry.llm_called,
            steps_executed=entry.steps_executed,
            latency_ms=entry.latency_ms,
            processed_at=entry.processed_at,
            logged_at=entry.logged_at,
        )
    return AuditEventItem(
        seq=record.seq,
        event_id=entry.event_id,
        event_type=entry.event_type,
        claim_id=entry.claim_id,
        approver_id=entry.approver_id,
        decision=entry.decision,
        override_reason=entry.override_reason,
        original_policy_refs=list(entry.original_policy_refs),
        claim_reason=record.claim_reason,
        decided_at=entry.decided_at,
        logged_at=entry.logged_at,
    )


def _build_claim_detail(
    detail: ClaimDetailData,
    policy: PolicyIndex | None,
    *,
    related_claims_detail: list[RelatedClaimDetail] | None = None,
) -> ClaimDetailResponse:
    projection = detail.projection
    latest_decision: AuditDecisionLogEntry | None = None
    override: HumanOverrideRecord | None = None
    for record in detail.events:
        if isinstance(record.entry, AuditDecisionLogEntry):
            latest_decision = record.entry
        else:
            override = record.entry

    return ClaimDetailResponse(
        claim_id=projection.claim_id,
        effective_status=cast(EffectiveStatus, projection.effective_status),
        has_system_fallback=projection.has_system_fallback,
        has_infra_llm_error=projection.has_infra_llm_error,
        etag=projection.etag,
        raw_claim_snapshot=projection.raw_claim_snapshot,
        amount=projection.amount,
        merchant=projection.merchant,
        reason=projection.reason,
        category=projection.category,
        city=projection.city,
        claim_date=projection.claim_date,
        nights=projection.nights,
        employee_level=projection.employee_level,
        trace=(
            _build_trace(latest_decision, policy)
            if latest_decision is not None
            else None
        ),
        override_record=override,
        related_claims_detail=(
            related_claims_detail if related_claims_detail is not None else []
        ),
        audit_events=tuple(
            _build_audit_event(record, policy) for record in detail.events
        ),
    )


# ──────────────────────────────────────────────
# 应用工厂
# ──────────────────────────────────────────────


def _resolve_path(
    explicit: str | Path | None, env_name: str, default: Path
) -> Path:
    """路径优先级：显式入参 > 环境变量 > 默认路径（显式值绝不被覆盖）。"""
    if explicit is not None:
        return Path(explicit).expanduser()
    env_value = (os.getenv(env_name) or "").strip()
    if env_value:
        return Path(env_value).expanduser()
    return default


async def _healthz(request: Request) -> JSONResponse:
    """
    容器/运维探活端点（不纳入 OpenAPI Schema，保持契约零漂移）。

    - PostgreSQL 模式：在工作线程中执行 ``store.ping()`` 与 ``get_outbox_stats()``；
      不可达或查询失败时返回 503，绝不泄露数据库密码或原始 DSN。
    - SQLite 模式：直接返回 200。
    """
    store: WorkbenchStoreBackend = request.app.state.store
    if isinstance(store, PostgresWorkbenchStore):
        reachable = await anyio.to_thread.run_sync(store.ping)
        if not reachable:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unhealthy",
                    "storage_backend": "postgres",
                    "database_reachable": False,
                },
            )
        try:
            outbox_stats = await anyio.to_thread.run_sync(store.get_outbox_stats)
        except Exception as exc:  # noqa: BLE001 (脱敏处理，绝不泄露连接串/底层异常文本)
            logger.warning("healthz outbox stats failed: %s", type(exc).__name__)
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unhealthy",
                    "storage_backend": "postgres",
                    "database_reachable": False,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "storage_backend": "postgres",
                "database_reachable": True,
                "outbox": {
                    "pending_count": int(outbox_stats.get("pending_count", 0)),
                    "delivered_count": int(outbox_stats.get("delivered_count", 0)),
                    "dead_letter_count": int(outbox_stats.get("dead_letter_count", 0)),
                },
            },
        )
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "storage_backend": "sqlite",
        },
    )


def _register_routes(app: FastAPI) -> None:
    app.add_api_route(
        "/healthz",
        _healthz,
        methods=["GET"],
        include_in_schema=False,
    )
    app.add_api_route(
        "/api/v1/system/status",
        _system_status,
        methods=["GET"],
        response_model=SystemStatusResponse,
        responses=_error_responses(),
        tags=["system"],
    )
    app.add_api_route(
        "/api/v1/system/presets",
        _system_presets,
        methods=["GET"],
        response_model=SystemPresetsResponse,
        responses=_error_responses(),
        tags=["system"],
    )
    app.add_api_route(
        "/api/v1/policies/{version}",
        _get_policy,
        methods=["GET"],
        response_model=PolicyResponse,
        responses=_error_responses(404, 503),
        tags=["policies"],
    )
    app.add_api_route(
        "/api/v1/policies/{version}/clauses/{clause_ref:path}",
        _get_policy_clause,
        methods=["GET"],
        response_model=PolicyClauseResponse,
        responses=_error_responses(404, 503),
        tags=["policies"],
    )
    app.add_api_route(
        "/api/v1/claims",
        _list_claims,
        methods=["GET"],
        response_model=ClaimListResponse,
        responses=_error_responses(),
        tags=["claims"],
    )
    app.add_api_route(
        "/api/v1/claims/audit",
        _audit_claim,
        methods=["POST"],
        response_model=ClaimAuditResponse,
        responses=_error_responses(409, 429, 503),
        tags=["claims"],
    )
    app.add_api_route(
        "/api/v1/claims/audit/stream",
        _audit_claim_stream,
        methods=["POST"],
        response_class=StreamingResponse,
        responses={
            200: {
                "description": "SSE 四步实时审单事件流（text/event-stream）",
                "model": SseAuditStreamEvent,
                "content": {
                    "text/event-stream": {
                        "schema": {
                            "oneOf": [
                                {
                                    "$ref": "#/components/schemas/SseStepUpdateEvent"
                                },
                                {
                                    "$ref": "#/components/schemas/SseCompleteEvent"
                                },
                                {
                                    "$ref": "#/components/schemas/SseErrorEvent"
                                },
                            ],
                            "discriminator": {
                                "propertyName": "event",
                                "mapping": {
                                    "step_update": "#/components/schemas/SseStepUpdateEvent",
                                    "complete": "#/components/schemas/SseCompleteEvent",
                                    "error": "#/components/schemas/SseErrorEvent",
                                },
                            },
                        }
                    }
                },
            },
            **_error_responses(409, 429, 503),
        },
        tags=["claims"],
    )
    app.add_api_route(
        "/api/v1/claims/{claim_id}",
        _get_claim,
        methods=["GET"],
        response_model=ClaimDetailResponse,
        responses=_error_responses(404),
        tags=["claims"],
    )
    app.add_api_route(
        "/api/v1/claims/{claim_id}/override",
        _override_claim,
        methods=["POST"],
        response_model=ClaimOverrideResponse,
        responses=_error_responses(403, 404, 409, 412),
        tags=["claims"],
    )
    app.add_api_route(
        "/api/v1/audit-logs",
        _list_audit_logs,
        methods=["GET"],
        response_model=AuditLogListResponse,
        responses=_error_responses(),
        tags=["audit-logs"],
    )
    app.add_api_route(
        "/api/v1/audit-logs/export",
        _export_audit_logs,
        methods=["GET"],
        response_class=StreamingResponse,
        responses={
            200: {
                "description": (
                    "零写锁流式审计日志导出（text/csv; charset=utf-8 或 "
                    "application/x-ndjson; charset=utf-8），响应头携带 "
                    "X-AuditGuard-Export-Rows 与 X-AuditGuard-Corrupted-Lines"
                ),
                "content": {
                    "text/csv; charset=utf-8": {"schema": {"type": "string"}},
                    "application/x-ndjson; charset=utf-8": {
                        "schema": {"type": "string"}
                    },
                },
            },
            **_error_responses(503),
            422: {
                "model": ErrorResponse,
                "description": (
                    "参数/导出格式校验失败（VALIDATION_ERROR）"
                    "或导出结果超过上限（EXPORT_LIMIT_EXCEEDED）"
                ),
            },
            503: {
                "model": ErrorResponse,
                "description": "审计账本不可读（AUDIT_LOG_READ_ERROR）",
            },
        },
        tags=["audit-logs"],
    )
    app.include_router(
        create_eval_router(
            api_error_cls=ApiError,
            error_responses_fn=_error_responses,
        )
    )


_SPA_RESERVED_PREFIXES: frozenset[str] = frozenset(
    {"api", "docs", "redoc", "openapi.json"}
)
_SPA_NO_FALLBACK_PREFIXES: frozenset[str] = _SPA_RESERVED_PREFIXES | frozenset(
    {"assets"}
)


def _register_spa_dist_routes(app: FastAPI, dist_dir: Path) -> None:
    """
    仅在 ``dist_dir/index.html`` 存在时挂载生产单端口 SPA 与静态资源托管路由：
    - ``/api``、``/api/*``、``/docs``、``/redoc``、``/openapi.json``（大小写不敏感）永不回落 ``index.html``；
    - ``/assets/*`` 仅命中真实静态文件时返回，缺失时（含无扩展名路径如 ``/assets/chunk``）一律返回真实 404；
    - 所有静态路径经 ``resolve().is_relative_to(dist_root)`` 防目录穿越；
    - 带扩展名的未知路径（如 ``/assets/missing.js``、``/unknown.png``）必须返回真实 404；
    - ``/assets/*`` 使用 ``public, max-age=31536000, immutable``，``index.html`` 使用 ``no-cache``。
    """
    dist_root = dist_dir.resolve()
    index_file = dist_root / "index.html"
    if not index_file.is_file():
        return

    def _serve_spa_or_asset(full_path: str) -> Response:
        rel = full_path.lstrip("/")
        if rel:
            head_lower = rel.split("/", 1)[0].lower()
            if head_lower in _SPA_RESERVED_PREFIXES:
                raise StarletteHTTPException(status_code=404)
            if "\\" in rel or "\x00" in rel:
                raise StarletteHTTPException(status_code=404)

            candidate = (dist_root / rel).resolve()
            if not candidate.is_relative_to(dist_root):
                raise StarletteHTTPException(status_code=404)

            if candidate.is_file():
                cache_control = (
                    "public, max-age=31536000, immutable"
                    if candidate.relative_to(dist_root).parts[:1] == ("assets",)
                    else "no-cache"
                )
                return FileResponse(
                    candidate, headers={"Cache-Control": cache_control}
                )

            if (
                head_lower in _SPA_NO_FALLBACK_PREFIXES
                or "." in PurePosixPath(rel).name
            ):
                raise StarletteHTTPException(status_code=404)

        return FileResponse(
            index_file, headers={"Cache-Control": "no-cache"}
        )

    app.add_api_route(
        "/{full_path:path}",
        _serve_spa_or_asset,
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )


def _resolve_database_url(explicit: str | None) -> str | None:
    """数据库 URL 优先级：显式入参 > 环境变量 AUDITGUARD_DATABASE_URL > None。"""
    if explicit is not None:
        cleaned = explicit.strip()
        return cleaned if cleaned else None
    env_value = (os.getenv("AUDITGUARD_DATABASE_URL") or "").strip()
    return env_value if env_value else None


def create_app(
    *,
    log_path: str | Path | None = None,
    db_path: str | Path | None = None,
    database_url: str | None = None,
    policy_path: str | Path | None = None,
    dataset_path: str | Path | None = None,
    reports_dir: str | Path | None = None,
    dist_dir: str | Path | None = None,
    max_export_rows: int = DEFAULT_MAX_EXPORT_ROWS,
    auth_mode: str = "demo_unauthenticated",
    enable_file_lock: bool = True,
    enable_outbox_relay: bool = True,
    outbox_poll_interval_seconds: float = DEFAULT_OUTBOX_POLL_INTERVAL_SECONDS,
) -> FastAPI:
    """
    构建只读 BFF 应用。

    Args:
        log_path: ``audit.jsonl`` 真值源/WORM 归档路径；``None`` 时读环境变量/默认值。
        db_path: SQLite 读索引路径；``None`` 时默认与日志同目录的 ``workbench.db``。
        database_url: PostgreSQL 连接串；显式参数 > ``AUDITGUARD_DATABASE_URL`` > ``None``。
            配置时切换为 PostgreSQL SSOT + Transactional Outbox，并跳过单实例文件锁。
        policy_path: 制度文件路径；``None`` 时读环境变量/默认值。
        dataset_path: 评测预设数据集路径；``None`` 时读环境变量/默认值。
        auth_mode: M2 仅允许 ``demo_unauthenticated``。
        enable_file_lock: SQLite 模式下是否启用单实例文件锁（PG 模式下自动跳过）。
        enable_outbox_relay: PG 模式下是否在 lifespan 启动后台 Outbox Relay。
        outbox_poll_interval_seconds: PG 模式下 Outbox Relay 后台轮询间隔（秒）。
    """
    if auth_mode != "demo_unauthenticated":
        raise ValueError("M2 仅支持 demo_unauthenticated 认证模式")

    resolved_database_url = _resolve_database_url(database_url)
    resolved_log = _resolve_path(
        log_path, "AUDITGUARD_AUDIT_LOG_PATH", DEFAULT_AUDIT_LOG_PATH
    )
    resolved_db = (
        Path(db_path).expanduser()
        if db_path is not None
        else _resolve_path(
            None,
            "AUDITGUARD_WORKBENCH_DB_PATH",
            resolved_log.parent / "workbench.db",
        )
    )
    if resolved_database_url is None and os.path.normcase(
        str(resolved_db.resolve())
    ) == os.path.normcase(str(resolved_log.resolve())):
        # 红线：SQLite 打开同路径会直接覆盖并销毁 append-only 真值源。
        raise ValueError(
            "db_path 与 log_path 不能指向同一文件："
            "SQLite 索引会覆盖并销毁 audit.jsonl 真值源"
        )
    resolved_policy = _resolve_path(
        policy_path, "AUDITGUARD_POLICY_PATH", DEFAULT_POLICY_PATH
    )
    resolved_dataset = _resolve_path(
        dataset_path, "AUDITGUARD_DATASET_PATH", DEFAULT_DATASET_PATH
    )
    resolved_reports = _resolve_path(
        reports_dir, "AUDITGUARD_REPORTS_DIR", DEFAULT_REPORTS_DIR
    )
    resolved_dist = _resolve_path(
        dist_dir, "AUDITGUARD_FRONTEND_DIST_DIR", DEFAULT_FRONTEND_DIST_DIR
    )

    policy_index: PolicyIndex | None
    try:
        policy_index = PolicyIndex.from_file(resolved_policy)
    except (PolicyIndexError, OSError, UnicodeError):
        policy_index = None

    store: WorkbenchStoreBackend
    outbox_relay: OutboxRelay | None = None
    if resolved_database_url is not None:
        pg_store = PostgresWorkbenchStore(
            database_url=resolved_database_url,
            log_path=resolved_log,
        )
        store = pg_store
        outbox_relay = OutboxRelay(
            store=pg_store,
            log_path=resolved_log,
            poll_interval_seconds=outbox_poll_interval_seconds,
        )
    else:
        store = WorkbenchStore(
            db_path=resolved_db,
            log_path=resolved_log,
            recover_zombies=False,
        )

    lock_path = resolved_log.parent / ".workbench.lock"
    live_quota_gate = LiveQuotaGate()

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        is_pg = isinstance(store, PostgresWorkbenchStore)
        lock = (
            SingleInstanceLock(lock_path)
            if (enable_file_lock and not is_pg)
            else None
        )
        if lock is not None:
            try:
                lock.acquire()
            except LockAlreadyHeldError as exc:
                raise RuntimeError(
                    f"工作台单实例锁已被占用: {lock_path}"
                ) from exc
        llm_http_client = httpx.AsyncClient(
            follow_redirects=False,
            limits=httpx.Limits(
                max_connections=20,
                max_keepalive_connections=10,
            ),
        )
        fastapi_app.state.llm_http_client = llm_http_client
        try:
            if isinstance(store, PostgresWorkbenchStore):
                store.open(run_migrations=True)
                store.cleanup_orphaned_in_progress_keys(stale_ttl_seconds=60.0)
                store.recover_zombie_batch_jobs(stale_after_seconds=300.0)
            else:
                store.cleanup_orphaned_in_progress_keys()
                store.recover_zombie_batch_jobs()
            if enable_outbox_relay and outbox_relay is not None:
                await outbox_relay.start()
            yield
        finally:
            if outbox_relay is not None:
                await outbox_relay.stop()
            await llm_http_client.aclose()
            fastapi_app.state.llm_http_client = None
            manager: EvalJobManager = fastapi_app.state.eval_job_manager
            manager.shutdown(timeout_seconds=2.0)
            store.close()
            if lock is not None:
                lock.release()

    app = FastAPI(
        title="AuditGuard Workbench BFF",
        version=SERVICE_VERSION,
        description=(
            "AuditGuard M2 只读工作台后端：JSONL 真值源 + SQLite WAL 读索引。"
        ),
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.outbox_relay = outbox_relay
    app.state.storage_backend = (
        "postgres" if isinstance(store, PostgresWorkbenchStore) else "sqlite"
    )
    app.state.redacted_database_url = (
        redact_database_url(resolved_database_url)
        if resolved_database_url is not None
        else None
    )
    app.state.policy_index = policy_index
    app.state.dataset_path = resolved_dataset
    app.state.reports_dir = resolved_reports
    app.state.dist_dir = resolved_dist
    app.state.max_export_rows = max_export_rows
    app.state.auth_mode = auth_mode
    app.state.log_path = resolved_log
    app.state.db_path = resolved_db
    app.state.lock_path = lock_path
    app.state.live_quota_gate = live_quota_gate
    app.state.llm_circuit_breaker = OnlineCircuitBreaker()
    app.state.llm_http_client = None
    app.state.mock_llm_factory = DeterministicMockEvalLLMClient

    def _app_default_live_llm_client() -> LLMClient:
        return OpenAICompatibleClient(
            build_web_live_openai_config(),
            async_client=app.state.llm_http_client,
            circuit_breaker=app.state.llm_circuit_breaker,
        )

    app.state.live_llm_factory = _app_default_live_llm_client
    app.state.live_wall_clock_deadline_seconds = None
    app.state.sse_heartbeat_interval_seconds = _DEFAULT_SSE_HEARTBEAT_SECONDS
    app.state.sse_poll_interval_seconds = _DEFAULT_SSE_POLL_INTERVAL_SECONDS
    app.state.stream_step_observer = None
    app.state.override_write_lock = threading.Lock()
    app.state.override_clock = lambda: datetime.now(UTC)
    app.state.eval_job_manager = EvalJobManager(
        store=store,
        dataset_path=resolved_dataset,
        policy_path=resolved_policy,
        reports_dir=resolved_reports,
        live_quota_gate=live_quota_gate,
        mock_llm_factory=lambda: app.state.mock_llm_factory(),
        live_llm_factory=lambda: app.state.live_llm_factory(),
    )

    app.add_middleware(_SecurityAndBodyLimitMiddleware)
    _register_exception_handlers(app)
    _register_routes(app)
    _register_spa_dist_routes(app, resolved_dist)
    return app
