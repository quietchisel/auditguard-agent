"""
AuditGuard Transactional Outbox Relay（PR #16 Wave A）

职责边界：
- 从 PostgreSQL ``audit_outbox`` 拉取到期 ``PENDING`` 事件（``FOR UPDATE SKIP LOCKED``），
  逐条追加写入 WORM ``AuditLogger(log_path)``（``audit.jsonl`` + ``fsync``）；
- 保持 At-Least-Once 投递语义：若写盘后、标记 ``DELIVERED`` 前崩溃重投，
  WORM 读取与导出端按 ``event_id`` 幂等去重；
- 失败按指数退避更新 ``next_retry_at``；达到 ``max_attempts`` 自动隔离为
  ``DEAD_LETTER`` 并记录 ``last_error``，绝不阻塞同批及后续正常事件；
- 提供零 ``sleep`` 确定性单步方法 ``drain_once()``（供测试与手动触发），
  以及由 FastAPI ``lifespan`` 托管的后台异步轮询循环。
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

import anyio
import psycopg

from auditguard.audit_log import AuditLogger
from auditguard.web.pg_store import PostgresWorkbenchStore
from auditguard.web.store import _LOG_ADAPTER

__all__ = [
    "DEFAULT_OUTBOX_BASE_BACKOFF_SECONDS",
    "DEFAULT_OUTBOX_BATCH_SIZE",
    "DEFAULT_OUTBOX_MAX_BACKOFF_SECONDS",
    "DEFAULT_OUTBOX_POLL_INTERVAL_SECONDS",
    "OutboxDrainResult",
    "OutboxRelay",
]

logger = logging.getLogger(__name__)

DEFAULT_OUTBOX_BATCH_SIZE = 50
DEFAULT_OUTBOX_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_OUTBOX_BASE_BACKOFF_SECONDS = 1.0
DEFAULT_OUTBOX_MAX_BACKOFF_SECONDS = 60.0
_MAX_LAST_ERROR_LENGTH = 500


@dataclass(frozen=True)
class OutboxDrainResult:
    """单次 ``drain_once`` 批处理结果统计。"""

    fetched: int
    delivered: int
    retried: int
    dead_lettered: int


class OutboxRelay:
    """PostgreSQL ``audit_outbox`` → WORM ``audit.jsonl`` 异步中继器。"""

    def __init__(
        self,
        *,
        store: PostgresWorkbenchStore,
        log_path: Path | str,
        batch_size: int = DEFAULT_OUTBOX_BATCH_SIZE,
        poll_interval_seconds: float = DEFAULT_OUTBOX_POLL_INTERVAL_SECONDS,
        base_backoff_seconds: float = DEFAULT_OUTBOX_BASE_BACKOFF_SECONDS,
        max_backoff_seconds: float = DEFAULT_OUTBOX_MAX_BACKOFF_SECONDS,
        writer: Callable[[str], None] | None = None,
    ) -> None:
        self._store = store
        self._log_path = Path(log_path)
        self._batch_size = max(1, int(batch_size))
        self._poll_interval_seconds = max(0.01, float(poll_interval_seconds))
        self._base_backoff_seconds = max(0.0, float(base_backoff_seconds))
        self._max_backoff_seconds = max(
            self._base_backoff_seconds, float(max_backoff_seconds)
        )
        self._writer = writer
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def log_path(self) -> Path:
        return self._log_path

    def _deliver_payload(self, payload_json: str) -> None:
        if self._writer is not None:
            self._writer(payload_json)
            return
        entry = _LOG_ADAPTER.validate_json(payload_json)
        AuditLogger(self._log_path).append_record(entry)

    def _compute_backoff_seconds(self, attempt_number: int) -> float:
        exponent = max(0, attempt_number - 1)
        raw_delay = self._base_backoff_seconds * (2**exponent)
        return min(self._max_backoff_seconds, float(raw_delay))

    def drain_once(self, batch_size: int | None = None) -> OutboxDrainResult:
        """
        确定性执行单批 Outbox 拉取与投递（零 ``sleep``）：
        使用 ``FOR UPDATE SKIP LOCKED`` 拉取到期 ``PENDING`` 行，
        逐条写入 WORM 账本；单条失败独立退避或转 ``DEAD_LETTER``，
        不阻塞同批及后续正常记录。
        """
        limit = self._batch_size if batch_size is None else max(1, int(batch_size))
        delivered = 0
        retried = 0
        dead_lettered = 0

        with (
            self._store.connection() as conn,
            conn.transaction(),
            conn.cursor() as cur,
        ):
            cur.execute(
                "SELECT outbox_id, event_id, event_type, payload_json, "
                "attempts, max_attempts "
                "FROM audit_outbox "
                "WHERE status = 'PENDING' AND next_retry_at <= NOW() "
                "ORDER BY outbox_id ASC "
                "FOR UPDATE SKIP LOCKED "
                "LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
            fetched = len(rows)

            for row in rows:
                outbox_id = int(row["outbox_id"])
                payload_json = str(row["payload_json"])
                attempts = int(row["attempts"])
                max_attempts = max(1, int(row["max_attempts"]))

                try:
                    self._deliver_payload(payload_json)
                except Exception as exc:  # noqa: BLE001 (单条毒丸/磁盘故障隔离)
                    next_attempts = attempts + 1
                    err_text = f"{type(exc).__name__}: {exc}"[
                        :_MAX_LAST_ERROR_LENGTH
                    ]
                    if next_attempts >= max_attempts:
                        cur.execute(
                            "UPDATE audit_outbox "
                            "SET status = 'DEAD_LETTER', attempts = %s, "
                            "last_error = %s "
                            "WHERE outbox_id = %s",
                            (next_attempts, err_text, outbox_id),
                        )
                        dead_lettered += 1
                    else:
                        backoff_seconds = self._compute_backoff_seconds(
                            next_attempts
                        )
                        cur.execute(
                            "UPDATE audit_outbox "
                            "SET status = 'PENDING', attempts = %s, "
                            "next_retry_at = NOW() + make_interval(secs => %s), "
                            "last_error = %s "
                            "WHERE outbox_id = %s",
                            (next_attempts, backoff_seconds, err_text, outbox_id),
                        )
                        retried += 1
                else:
                    cur.execute(
                        "UPDATE audit_outbox "
                        "SET status = 'DELIVERED', delivered_at = NOW(), "
                        "last_error = NULL "
                        "WHERE outbox_id = %s",
                        (outbox_id,),
                    )
                    delivered += 1

        return OutboxDrainResult(
            fetched=fetched,
            delivered=delivered,
            retried=retried,
            dead_lettered=dead_lettered,
        )

    async def _poll_loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await anyio.to_thread.run_sync(self.drain_once)
            except (psycopg.Error, RuntimeError, OSError) as exc:
                logger.warning(
                    "outbox relay drain failed: %s", type(exc).__name__
                )
            except Exception as exc:  # noqa: BLE001 (后台任务防崩溃)
                logger.warning(
                    "outbox relay unexpected error: %s", type(exc).__name__
                )
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._poll_interval_seconds,
                )
            except TimeoutError:
                continue

    async def start(self) -> None:
        """启动后台轮询任务（由 FastAPI lifespan 调用）。"""
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._poll_loop())

    async def stop(self, *, timeout_seconds: float = 2.0) -> None:
        """优雅停止后台轮询任务。"""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            if not self._task.done():
                try:
                    await asyncio.wait_for(self._task, timeout=timeout_seconds)
                except TimeoutError:
                    self._task.cancel()
                    with suppress(asyncio.CancelledError):
                        await self._task
            self._task = None
        self._stop_event = None
