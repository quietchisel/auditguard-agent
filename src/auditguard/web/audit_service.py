"""
AuditGuard M2 Web 同步审单服务与 SRE 护栏

职责：
- 校验可选 ``Idempotency-Key`` 请求头并计算确定性请求体 SHA-256 指纹；
- 构造 Web 路径钳制版 Live ``OpenAIConfig``（``timeout_seconds=10.0``、
  ``max_retries=1``，不修改 ``agent.py`` 默认配置）；
- 提供进程内 Live 并发闸（``asyncio.Semaphore(2)``）与滑动 1 小时调用配额
  （默认 ``200``，支持 ``AUDITGUARD_WEB_LIVE_HOURLY_QUOTA`` 环境变量覆盖）；
- 提供沙盒隔离内存审计记录器（客户端伪造历史单不污染生产 ``audit.jsonl``）。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
from collections import deque
from collections.abc import Sequence
from pathlib import Path

from auditguard.agent import (
    LLMConfigError,
    OpenAIConfig,
    _parse_bool_env,
)
from auditguard.audit_log import AuditDecisionLogEntry, AuditLogger
from auditguard.schemas import Alert, AuditResult, ExpenseClaim, LLMUsage
from auditguard.web.api_schemas import (
    ClaimAuditRequest,
    ClaimOverrideRequest,
    RelatedClaimDetail,
    _serialize_money,
)

__all__ = [
    "DEFAULT_WEB_LIVE_HOURLY_QUOTA",
    "WEB_LIVE_MAX_CONCURRENCY",
    "WEB_LIVE_MAX_RETRIES",
    "WEB_LIVE_QUOTA_WINDOW_SECONDS",
    "WEB_LIVE_TIMEOUT_SECONDS",
    "WEB_LIVE_WALL_CLOCK_DEADLINE_SECONDS",
    "LiveApiKeyNotConfiguredError",
    "LiveQuotaGate",
    "SandboxInMemoryAuditLogger",
    "build_related_claims_detail",
    "build_web_live_openai_config",
    "compute_override_request_sha256",
    "compute_request_sha256",
    "resolve_web_live_hourly_quota",
    "validate_idempotency_key",
]

WEB_LIVE_TIMEOUT_SECONDS = 10.0
WEB_LIVE_MAX_RETRIES = 1
WEB_LIVE_WALL_CLOCK_DEADLINE_SECONDS = 26.0
WEB_LIVE_MAX_CONCURRENCY = 2
DEFAULT_WEB_LIVE_HOURLY_QUOTA = 200
WEB_LIVE_QUOTA_WINDOW_SECONDS = 3600.0

_MAX_IDEMPOTENCY_KEY_LENGTH = 128


class LiveApiKeyNotConfiguredError(LLMConfigError):
    """服务端未配置任何有效的 Live LLM API Key。"""


def _env_stripped(name: str) -> str:
    return (os.getenv(name) or "").strip()


def validate_idempotency_key(raw_key: str | None) -> str | None:
    """
    校验可选 ``Idempotency-Key`` 请求头：
    - ``None`` 表示未提供；
    - 提供时长度须在 ``1..128`` 之间、非纯空白且不得包含任何 ASCII 控制字符。
    """
    if raw_key is None:
        return None
    if not (1 <= len(raw_key) <= _MAX_IDEMPOTENCY_KEY_LENGTH):
        raise ValueError("Idempotency-Key 长度必须在 1~128 字符之间")
    if not raw_key.strip():
        raise ValueError("Idempotency-Key 不能为空白字符串")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_key):
        raise ValueError("Idempotency-Key 不得包含控制字符")
    return raw_key


def compute_request_sha256(payload: ClaimAuditRequest) -> str:
    """对审单请求体做确定性排序 JSON 序列化并计算 SHA-256 指纹。"""
    canonical = json.dumps(
        payload.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8", errors="replace")
    return hashlib.sha256(canonical).hexdigest()


def compute_override_request_sha256(
    claim_id: str, payload: ClaimOverrideRequest
) -> str:
    """
    对人工特批请求做确定性 SHA-256 指纹计算：
    - 绑定 ``claim_id`` + 规范化请求体，防止同一 ``Idempotency-Key`` 跨单号复用撞车；
    - 严禁将 ``If-Match`` 混入指纹，确保断网后携带旧 ``If-Match`` 同 Key 重试稳定命中幂等重放。
    """
    canonical = json.dumps(
        {
            "claim_id": claim_id,
            "payload": payload.model_dump(mode="json"),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8", errors="replace")
    return hashlib.sha256(canonical).hexdigest()


def resolve_web_live_hourly_quota() -> int:
    """
    解析 Web Live 模式每小时调用配额（默认 200）。

    支持环境变量 ``AUDITGUARD_WEB_LIVE_HOURLY_QUOTA`` 覆盖（遵循 ``strip()`` 校验）。
    """
    raw = _env_stripped("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA")
    if not raw:
        return DEFAULT_WEB_LIVE_HOURLY_QUOTA
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA 必须为非负整数") from None
    if value < 0:
        raise ValueError("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA 必须为非负整数")
    return value


def build_web_live_openai_config() -> OpenAIConfig:
    """
    构建 Web 单笔 Live 模式 ``OpenAIConfig``：
    - API Key 优先级：``AUDITGUARD_LLM_API_KEY`` -> ``OPENAI_API_KEY`` -> ``DEEPSEEK_API_KEY``；
    - 强制钳制 ``timeout_seconds=10.0`` 与 ``max_retries=1``（不改 ``agent.py`` 默认值）。
    """
    ag_key = _env_stripped("AUDITGUARD_LLM_API_KEY")
    oai_key = _env_stripped("OPENAI_API_KEY")
    ds_key = _env_stripped("DEEPSEEK_API_KEY")

    api_key = ag_key or oai_key or ds_key
    if not api_key:
        raise LiveApiKeyNotConfiguredError("missing_live_api_key")

    using_deepseek_fallback = (not ag_key) and (not oai_key) and bool(ds_key)
    default_base_url = (
        "https://api.deepseek.com/v1"
        if using_deepseek_fallback
        else "https://api.openai.com/v1"
    )
    resolved_base_url = (
        _env_stripped("AUDITGUARD_LLM_BASE_URL")
        or _env_stripped("OPENAI_BASE_URL")
        or _env_stripped("DEEPSEEK_BASE_URL")
        or default_base_url
    )

    is_deepseek_endpoint = "deepseek.com" in resolved_base_url.lower()
    default_model = (
        "deepseek-chat"
        if (using_deepseek_fallback or is_deepseek_endpoint)
        else "gpt-4o-mini"
    )
    resolved_model = (
        _env_stripped("AUDITGUARD_LLM_MODEL")
        or _env_stripped("OPENAI_MODEL")
        or _env_stripped("DEEPSEEK_MODEL")
        or default_model
    )

    delay_raw = _env_stripped("AUDITGUARD_LLM_RETRY_BASE_DELAY") or "0.5"
    try:
        delay_val = float(delay_raw)
    except ValueError:
        raise LLMConfigError("invalid_retry_base_delay_env") from None

    use_json_mode = _parse_bool_env(
        os.getenv("AUDITGUARD_LLM_USE_JSON_MODE"),
        default=True,
        env_name="AUDITGUARD_LLM_USE_JSON_MODE",
    )
    allow_insecure_http = _parse_bool_env(
        os.getenv("AUDITGUARD_LLM_ALLOW_INSECURE_HTTP"),
        default=False,
        env_name="AUDITGUARD_LLM_ALLOW_INSECURE_HTTP",
    )

    return OpenAIConfig(
        api_key=api_key,
        base_url=resolved_base_url,
        model=resolved_model,
        timeout_seconds=WEB_LIVE_TIMEOUT_SECONDS,
        use_json_mode=use_json_mode,
        allow_insecure_http=allow_insecure_http,
        max_retries=WEB_LIVE_MAX_RETRIES,
        retry_base_delay_seconds=delay_val,
    )


class LiveQuotaGate:
    """进程内 Live 并发闸（``Semaphore(2)``）与滑动 1 小时配额桶。"""

    def __init__(
        self,
        *,
        max_concurrency: int = WEB_LIVE_MAX_CONCURRENCY,
        window_seconds: float = WEB_LIVE_QUOTA_WINDOW_SECONDS,
    ) -> None:
        self._max_concurrency = max_concurrency
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._timestamps: deque[float] = deque()
        self._semaphore: asyncio.Semaphore | None = None
        self._semaphore_loop: asyncio.AbstractEventLoop | None = None

    def try_consume_quota(self, *, limit: int | None = None) -> bool:
        """检查并在未超限时记录一次 Live 调用；超限返回 ``False``。"""
        effective_limit = (
            resolve_web_live_hourly_quota() if limit is None else limit
        )
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= effective_limit:
                return False
            self._timestamps.append(now)
            return True

    def remaining_quota(self, *, limit: int | None = None) -> int:
        """返回当前 1 小时滑动窗口内剩余可用 Live 调用配额。"""
        effective_limit = (
            resolve_web_live_hourly_quota() if limit is None else limit
        )
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            return max(0, effective_limit - len(self._timestamps))

    def try_consume_batch(
        self, count: int, *, limit: int | None = None
    ) -> list[float] | None:
        """
        原子预检并扣减批量 Live 调用配额：
        - 剩余不足时零扣减并返回 ``None``；
        - 成功时返回本次追加的精确时间戳列表（``count <= 0`` 返回空列表 ``[]``），
          供下游启动失败时调用 ``refund_batch`` 精确退回。
        """
        if count <= 0:
            return []
        effective_limit = (
            resolve_web_live_hourly_quota() if limit is None else limit
        )
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) + count > effective_limit:
                return None
            reserved = [now] * count
            self._timestamps.extend(reserved)
            return reserved

    def refund_batch(self, reserved_timestamps: Sequence[float]) -> int:
        """在锁内精确退回此前 ``try_consume_batch`` 预扣的时间戳记录，不误伤其他请求。"""
        if not reserved_timestamps:
            return 0
        refunded = 0
        with self._lock:
            for ts in reserved_timestamps:
                try:
                    self._timestamps.remove(ts)
                    refunded += 1
                except ValueError:
                    continue
        return refunded

    def get_semaphore(self) -> asyncio.Semaphore:
        """返回绑定到当前事件循环的并发闸（支持测试多事件循环隔离）。"""
        loop = asyncio.get_running_loop()
        if self._semaphore is None or self._semaphore_loop is not loop:
            self._semaphore = asyncio.Semaphore(self._max_concurrency)
            self._semaphore_loop = loop
        return self._semaphore


class SandboxInMemoryAuditLogger(AuditLogger):
    """
    沙盒隔离内存审计记录器：
    用于客户端手工传入 ``historical_claims`` 的沙盒推演，完整校验
    ``AuditDecisionLogEntry`` 契约但不写入生产 ``audit.jsonl``，避免伪造历史污染账本。
    """

    is_in_memory_sandbox: bool = True

    def __init__(self) -> None:
        super().__init__(Path("_sandbox_in_memory.jsonl"))
        self.entries: list[AuditDecisionLogEntry] = []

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
        self.entries.append(entry)
        return entry


def build_related_claims_detail(
    cleaned_claim: ExpenseClaim | None,
    historical_claims: Sequence[ExpenseClaim],
    alerts: Sequence[Alert],
) -> list[RelatedClaimDetail]:
    """
    组装 3 日拆单窗口结构化明细（同步与流式响应共用）：
    - 仅当 ``cleaned_claim`` 有效且存在真实 3 日拆单告警（排除 ``POL-1.2`` 单笔大额告警）
      或其他关联历史单据时返回；
    - 目标单 ``is_target=True``；``claim_id`` 落在真实 3 日拆单 ``RULE_B`` 告警
      ``related_claim_ids`` 内时 ``in_triggered_window=True``；
    - 金额严格使用 ``Decimal`` 定点字符串，按 ``(claim_date, claim_id)`` 升序排列。
    """
    if cleaned_claim is None:
        return []

    split_rule_b_alerts = [
        alert
        for alert in alerts
        if alert.rule_id == "RULE_B"
        and alert.policy_ref != "POL-1.2"
        and len(alert.related_claim_ids) >= 2
    ]

    triggered_ids: set[str] = set()
    for alert in split_rule_b_alerts:
        triggered_ids.update(alert.related_claim_ids)

    by_claim_id: dict[str, ExpenseClaim] = {}
    for hist in historical_claims:
        by_claim_id[hist.claim_id] = hist
    # 目标单优先，确保同 claim_id 时保留目标单快照并标为 is_target=True
    by_claim_id[cleaned_claim.claim_id] = cleaned_claim

    if not split_rule_b_alerts and len(by_claim_id) <= 1:
        return []

    details = [
        RelatedClaimDetail(
            claim_id=claim.claim_id,
            employee_id=claim.employee_id,
            claim_date=claim.claim_date.isoformat(),
            amount=_serialize_money(claim.amount),
            merchant=claim.merchant,
            purpose=claim.reason,
            category=claim.category,
            is_target=(claim.claim_id == cleaned_claim.claim_id),
            in_triggered_window=(claim.claim_id in triggered_ids),
        )
        for claim in by_claim_id.values()
    ]
    details.sort(key=lambda item: (item.claim_date, item.claim_id))
    return details
