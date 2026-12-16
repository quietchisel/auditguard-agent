"""
AuditGuard PostgreSQL 单库 ACID 存储层（PR #16 Wave A）

架构契约：
- 配置 ``AUDITGUARD_DATABASE_URL``（或显式 ``database_url``）时，PostgreSQL 作为
  唯一权威真理源（SSOT），跳过单实例文件锁，且严禁从 ``audit.jsonl`` 反向同步/重建
  （``sync()`` 为空操作）；
- 版本化 SQL 迁移位于 ``migrations/``，通过 ``pg_advisory_xact_lock`` 防止多实例并发
  启动迁移竞态，全部 DDL 幂等；
- 所有金额列保持 ``TEXT`` 零浮点；全线参数化 SQL（``psycopg.sql`` 组合子句），零字符串拼接；
- 审单落账（``commit_audit_decision``）与人工特批（``commit_human_override``）均在单次
  PostgreSQL ACID 事务内原子写入 ``audit_events`` + ``claims_projection`` +
  ``claim_snapshots``（如适用）+ ``audit_event_policy_refs`` + ``audit_outbox`` +
  ``idempotency_keys``，任何一步失败整笔回滚零残留；
- 任何日志、异常消息或状态输出均经 ``redact_database_url`` 脱敏，绝不暴露明文密码。
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
import weakref
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit, urlunsplit

import psycopg
from psycopg import sql
from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool
from pydantic import ValidationError

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    BackdatedOverrideTimestampError,
    ClaimNotFoundForOverrideError,
    HumanOverrideRecord,
    InvalidClaimStateForOverrideError,
    OverrideAlreadyExistsError,
    SelfApprovalForbiddenError,
    StaleEtagError,
)
from auditguard.schemas import ExpenseClaim, _ensure_utc_datetime
from auditguard.web.api_schemas import (
    ClaimOverrideResponse,
    OverrideEffectiveStatus,
)
from auditguard.web.audit_export_service import (
    DEFAULT_MAX_EXPORT_ROWS,
    AuditLogFilter,
    AuditLogReadError,
    ExportFormat,
    ExportLimitExceededError,
    PreparedAuditExport,
    build_csv_header_bytes,
    build_csv_row_bytes,
    build_jsonl_line_bytes,
)
from auditguard.web.eval_schemas import BatchJobStatus, FaultInjectionMode
from auditguard.web.store import (
    _LOG_ADAPTER,
    RULE_BITS,
    RULE_ORDER,
    AuditEventRecord,
    BatchJobRecord,
    BatchJobStateConflictError,
    ClaimDetailData,
    ClaimProjection,
    IdempotencyBeginResult,
    JobAlreadyRunningError,
    _escape_like,
    _extract_entry_policy_refs,
    _parse_utc,
    _resolve_snapshot_amount,
    _resolve_snapshot_reason,
    _utc_iso,
)

__all__ = [
    "DEFAULT_EXPORT_MAX_CONCURRENCY",
    "DEFAULT_OUTBOX_MAX_ATTEMPTS",
    "ExportConcurrencyLimitError",
    "PostgresAuditExportStream",
    "PostgresWorkbenchStore",
    "redact_database_url",
]

logger = logging.getLogger(__name__)

_MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_MIGRATION_LOCK_KEY = 4_707_746_367_532_520_769
_BATCH_JOB_LOCK_KEY = 4_707_746_367_532_520_770
_CLAIM_LOCK_NS = 1_096_041_799  # 稳定 int4 命名空间常量，用于同单审单/特批串行化咨询锁
DEFAULT_OUTBOX_MAX_ATTEMPTS = 5
DEFAULT_EXPORT_MAX_CONCURRENCY = 3
_EXPORT_CURSOR_ITERSIZE = 500
_EXPORT_STATEMENT_TIMEOUT_MS = "30000"
_EXPORT_IDLE_IN_TX_TIMEOUT_MS = "15000"
_REDACTED_URL_FALLBACK = "<redacted-database-url>"

_KV_PASSWORD_RE = re.compile(
    r"(?i)(\bpassword\s*=\s*)(?:'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\"|\S+)"
)
_QUERY_PASSWORD_RE = re.compile(r"(?i)([?&]password=)([^&]*)")
_STANDALONE_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_FALLBACK_URI_PASSWORD_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://[^:/?#@\s]*:).+(@)", re.DOTALL
)
_EMBEDDED_URI_PASSWORD_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://[^:/?#@\s]*:)[^\s]+(@)"
)


class ExportConcurrencyLimitError(RuntimeError):
    """PostgreSQL 审计导出并发信号量已满（快速拒绝保护连接池）。"""


def _release_export_resources(
    pool: ConnectionPool[psycopg.Connection[DictRow]],
    conn: psycopg.Connection[DictRow],
    semaphore: threading.BoundedSemaphore,
    release_state: dict[str, Any],
    release_lock: threading.Lock,
) -> None:
    """幂等释放导出事务游标、连接池连接与并发信号量（内层 finally 绝不跳过归还）。"""
    with release_lock:
        if release_state["released"]:
            return
        release_state["released"] = True
        cur = release_state.get("cursor")
        release_state["cursor"] = None

    try:
        if cur is not None:
            with suppress(BaseException):
                cur.close()
        with suppress(BaseException):
            conn.rollback()
    finally:
        try:
            pool.putconn(conn)
        finally:
            semaphore.release()


class PostgresAuditExportStream(Iterator[bytes]):
    """
    显式可关闭的 PostgreSQL 服务端命名游标导出流：
    - 持有单条只读 ``REPEATABLE READ`` 事务连接，通过服务端命名游标（``itersize=500``）
      低内存流式拉取；
    - 无论正常耗尽、客户端中途取消（``GeneratorExit``）、``close()`` 显式关闭，
      还是未启动即丢弃（``weakref.finalize`` 兜底），均保证幂等归还连接并释放信号量。
    """

    def __init__(
        self,
        *,
        pool: ConnectionPool[psycopg.Connection[DictRow]],
        conn: psycopg.Connection[DictRow],
        semaphore: threading.BoundedSemaphore,
        export_format: ExportFormat,
        where_sql: sql.Composable,
        params: list[Any],
    ) -> None:
        self._pool = pool
        self._conn = conn
        self._semaphore = semaphore
        self._export_format = export_format
        self._where_sql = where_sql
        self._params = params
        self._release_lock = threading.Lock()
        self._release_state: dict[str, Any] = {
            "released": False,
            "cursor": None,
        }
        self._gen: Iterator[bytes] | None = None
        self._finalizer = weakref.finalize(
            self,
            _release_export_resources,
            pool,
            conn,
            semaphore,
            self._release_state,
            self._release_lock,
        )

    @property
    def closed(self) -> bool:
        with self._release_lock:
            return bool(self._release_state["released"])

    def _build_generator(self) -> Iterator[bytes]:
        if self._export_format == "csv":
            yield build_csv_header_bytes()
            query = (
                sql.SQL(
                    "SELECT e.entry_json, "
                    "cs.amount AS snapshot_amount, "
                    "cs.reason AS snapshot_reason, "
                    "cs.raw_claim_json AS snapshot_raw_json "
                    "FROM audit_events e "
                    "LEFT JOIN claim_snapshots cs ON cs.claim_id = e.claim_id"
                )
                + self._where_sql
                + sql.SQL(" ORDER BY e.seq ASC")
            )
        else:
            query = (
                sql.SQL("SELECT e.entry_json FROM audit_events e")
                + self._where_sql
                + sql.SQL(" ORDER BY e.seq ASC")
            )

        cursor_name = f"audit_export_{uuid.uuid4().hex}"
        cur = self._conn.cursor(name=cursor_name)
        cur.itersize = _EXPORT_CURSOR_ITERSIZE
        with self._release_lock:
            if self._release_state["released"]:
                with suppress(BaseException):
                    cur.close()
                return
            self._release_state["cursor"] = cur

        cur.execute(query, self._params)
        for row in cur:
            entry = _LOG_ADAPTER.validate_json(str(row["entry_json"]))
            if self._export_format == "csv":
                amount = _resolve_snapshot_amount(
                    row["snapshot_amount"],
                    row["snapshot_raw_json"],
                )
                reason = _resolve_snapshot_reason(
                    row["snapshot_reason"],
                    row["snapshot_raw_json"],
                )
                yield build_csv_row_bytes(
                    entry,
                    {entry.claim_id: (amount, reason)},
                )
            else:
                yield build_jsonl_line_bytes(entry)

    def __iter__(self) -> PostgresAuditExportStream:
        return self

    def __next__(self) -> bytes:
        if self.closed:
            raise StopIteration
        if self._gen is None:
            self._gen = self._build_generator()
        try:
            return next(self._gen)
        except StopIteration:
            self.close()
            raise
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """幂等关闭导出流并无条件归还 PG 连接与并发信号量。"""
        self._finalizer.detach()
        gen = self._gen
        self._gen = None
        if gen is not None:
            close_fn = getattr(gen, "close", None)
            if callable(close_fn):
                with suppress(BaseException):
                    close_fn()
        _release_export_resources(
            self._pool,
            self._conn,
            self._semaphore,
            self._release_state,
            self._release_lock,
        )


def redact_database_url(url: str) -> str:
    """
    脱敏 PostgreSQL 连接串中的明文密码（兼容 URI、含特殊字符密码与 libpq key=value 格式）。
    绝不抛出异常，遇到无法安全解析且含凭据特征的 URI 时 Fail-Closed 返回占位符。
    """
    if not url:
        return url

    redacted = url
    has_uri_at = "://" in url and "@" in url
    parsed_safely = False

    try:
        parsed = urlsplit(url)
        tail_has_at = "@" in (parsed.path + parsed.query + parsed.fragment)
        if (
            parsed.scheme
            and parsed.netloc
            and "@" in parsed.netloc
            and not tail_has_at
        ):
            userinfo, hostinfo = parsed.netloc.rsplit("@", 1)
            if ":" in userinfo:
                username, _ = userinfo.split(":", 1)
                safe_netloc = f"{username}:***@{hostinfo}"
                redacted = urlunsplit(
                    (
                        parsed.scheme,
                        safe_netloc,
                        parsed.path,
                        parsed.query,
                        parsed.fragment,
                    )
                )
                parsed_safely = True
            else:
                # 合法的无密码 URI（例如 postgresql://user@host/db）
                parsed_safely = True
    except ValueError:
        parsed_safely = False

    if has_uri_at and not parsed_safely:
        pattern = (
            _FALLBACK_URI_PASSWORD_RE
            if _STANDALONE_SCHEME_RE.match(url)
            else _EMBEDDED_URI_PASSWORD_RE
        )
        replaced, count = pattern.subn(r"\1***\2", url)
        if count > 0:
            redacted = replaced
        else:
            return _REDACTED_URL_FALLBACK

    redacted = _QUERY_PASSWORD_RE.sub(r"\1***", redacted)
    redacted = _KV_PASSWORD_RE.sub(r"\1***", redacted)
    return redacted


def _safe_utf8(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _serialize_entry_json(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
) -> str:
    raw = json.dumps(
        entry.model_dump(mode="json"),
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return _safe_utf8(raw)


def _row_to_projection(row: Mapping[str, Any]) -> ClaimProjection:
    return ClaimProjection(
        claim_id=str(row["claim_id"]),
        employee_id=(
            str(row["employee_id"]) if row["employee_id"] is not None else None
        ),
        effective_status=str(row["effective_status"]),
        has_system_fallback=bool(row["has_system_fallback"]),
        has_infra_llm_error=bool(row["has_infra_llm_error"]),
        rule_ids=tuple(json.loads(str(row["rule_ids_json"]))),
        policy_refs=tuple(json.loads(str(row["policy_refs_json"]))),
        max_amount_diff=(
            Decimal(str(row["max_amount_diff"]))
            if row["max_amount_diff"] is not None
            else None
        ),
        event_count=int(row["event_count"]),
        first_event_at=_parse_utc(row["first_event_at"]),
        last_event_at=_parse_utc(row["last_event_at"]),
        etag=str(row["etag"]),
        raw_claim_snapshot=(
            json.loads(str(row["raw_claim_json"]))
            if row["raw_claim_json"]
            else None
        ),
        amount=(
            Decimal(str(row["amount"])) if row["amount"] is not None else None
        ),
        merchant=str(row["merchant"]) if row["merchant"] is not None else None,
        reason=str(row["reason"]) if row["reason"] is not None else None,
        category=str(row["category"]) if row["category"] is not None else None,
        city=str(row["city"]) if row["city"] is not None else None,
        claim_date=(
            date.fromisoformat(str(row["claim_date"]))
            if row["claim_date"]
            else None
        ),
        nights=int(row["nights"]) if row["nights"] is not None else None,
        employee_level=(
            str(row["employee_level"])
            if row["employee_level"] is not None
            else None
        ),
    )


def _row_to_batch_job(row: Mapping[str, Any]) -> BatchJobRecord:
    return BatchJobRecord(
        job_id=str(row["job_id"]),
        status=cast(BatchJobStatus, row["status"]),
        mode=cast(Literal["mock", "live"], row["mode"]),
        fault_injection=cast(FaultInjectionMode, row["fault_injection"]),
        dataset_sha256=str(row["dataset_sha256"]),
        checkpoint_schema_version=int(row["checkpoint_schema_version"]),
        planned_count=int(row["planned_count"]),
        completed_count=int(row["completed_count"]),
        consecutive_llm_errors=int(row["consecutive_llm_errors"]),
        aborted_at_case_id=row["aborted_at_case_id"],
        abort_reason=row["abort_reason"],
        resume_count=int(row["resume_count"]),
        checkpoint_json=str(row["checkpoint_json"]),
        latest_metrics_json=row["latest_metrics_json"],
        report_id=row["report_id"],
        error_message=row["error_message"],
        created_at_utc=str(row["created_at_utc"]),
        updated_at_utc=str(row["updated_at_utc"]),
        finished_at_utc=row["finished_at_utc"],
    )


def _build_event_filter_where(
    *,
    event_type: str | None = None,
    claim_id: str | None = None,
    employee_id: str | None = None,
    approver_id: str | None = None,
    policy_ref: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
) -> tuple[sql.Composable, list[Any]]:
    where_parts: list[sql.Composable] = []
    params: list[Any] = []
    if event_type:
        where_parts.append(sql.SQL("e.event_type = %s"))
        params.append(event_type)
    if claim_id:
        where_parts.append(sql.SQL("e.claim_id = %s"))
        params.append(claim_id)
    if employee_id:
        where_parts.append(sql.SQL("e.employee_id = %s"))
        params.append(employee_id)
    if approver_id:
        where_parts.append(sql.SQL("e.approver_id = %s"))
        params.append(approver_id)
    if policy_ref:
        where_parts.append(
            sql.SQL(
                "EXISTS (SELECT 1 FROM audit_event_policy_refs pr "
                "WHERE pr.event_id = e.event_id AND pr.policy_ref = %s)"
            )
        )
        params.append(policy_ref)
    if from_time is not None:
        where_parts.append(sql.SQL("e.logged_at >= %s"))
        params.append(_utc_iso(from_time))
    if to_time is not None:
        where_parts.append(sql.SQL("e.logged_at <= %s"))
        params.append(_utc_iso(to_time))

    if where_parts:
        return sql.SQL(" WHERE ") + sql.SQL(" AND ").join(where_parts), params
    return sql.SQL(""), params


class PostgresWorkbenchStore:
    """
    PostgreSQL 单库 ACID 存储实现（SSOT + Transactional Outbox）。

    生命周期由 FastAPI ``lifespan`` 托管：启动时 ``open()`` 并执行幂等迁移，
    停服时在 ``finally`` 中 ``close()`` 安全关闭连接池。
    """

    is_postgres: Literal[True] = True

    def __init__(
        self,
        *,
        database_url: str,
        log_path: Path | str,
        min_size: int = 1,
        max_size: int = 10,
        outbox_max_attempts: int = DEFAULT_OUTBOX_MAX_ATTEMPTS,
        max_export_concurrency: int = DEFAULT_EXPORT_MAX_CONCURRENCY,
    ) -> None:
        self._database_url = database_url
        self._redacted_url = redact_database_url(database_url)
        self._log_path = Path(log_path)
        self._min_size = min_size
        self._max_size = max(1, int(max_size))
        self._outbox_max_attempts = max(1, int(outbox_max_attempts))
        # 导出并发上限严格小于连接池 max_size（max_size > 1 时），防慢客户端打满池
        export_cap = (
            min(max(1, int(max_export_concurrency)), self._max_size - 1)
            if self._max_size > 1
            else 1
        )
        self._max_export_concurrency = export_cap
        self._export_semaphore = threading.BoundedSemaphore(export_cap)
        self._pool_lock = threading.Lock()
        self._pool: ConnectionPool[psycopg.Connection[DictRow]] | None = None
        self._opened = False
        self._closed = False

    @property
    def log_path(self) -> Path:
        return self._log_path

    @property
    def redacted_database_url(self) -> str:
        return self._redacted_url

    @property
    def max_export_concurrency(self) -> int:
        return self._max_export_concurrency

    def _ensure_pool(self) -> ConnectionPool[psycopg.Connection[DictRow]]:
        with self._pool_lock:
            if self._closed:
                raise RuntimeError(
                    "PostgresWorkbenchStore 已关闭，拒绝隐式重建连接池；请显式调用 open()"
                )
            if self._pool is None:
                self._pool = ConnectionPool(
                    conninfo=self._database_url,
                    min_size=self._min_size,
                    max_size=self._max_size,
                    open=False,
                    connection_class=psycopg.Connection[DictRow],
                    kwargs={"row_factory": dict_row},
                )
            if not self._opened:
                self._pool.open(wait=True)
                self._opened = True
            return self._pool

    def open(self, *, run_migrations: bool = True) -> None:
        """打开连接池并可选执行版本化幂等迁移（关闭后仅显式 open() 可重新打开）。"""
        with self._pool_lock:
            self._closed = False
        self._ensure_pool()
        if run_migrations:
            self.run_migrations()

    def close(self) -> None:
        """安全关闭连接池并阻止残留线程隐式重建（可重复调用）。"""
        with self._pool_lock:
            self._closed = True
            pool = self._pool
            self._pool = None
            self._opened = False
        if pool is not None:
            pool.close()

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection[DictRow]]:
        """从连接池借出一条连接并在退出时归还。"""
        pool = self._ensure_pool()
        with pool.connection() as conn:
            yield conn

    def run_migrations(self) -> list[str]:
        """
        在 PostgreSQL 咨询锁 ``pg_advisory_xact_lock`` 保护下按序执行
        ``migrations/*.sql`` 中尚未应用的版本，返回本次新应用的版本列表。
        """
        migration_files = sorted(_MIGRATIONS_DIR.glob("*.sql"))
        applied_now: list[str] = []
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK_KEY,)
            )
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version TEXT PRIMARY KEY, "
                "applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"
            )
            cur.execute("SELECT version FROM schema_migrations")
            applied = {str(row["version"]) for row in cur.fetchall()}

            for path in migration_files:
                version = path.stem
                if version in applied:
                    continue
                sql_bytes = path.read_text(encoding="utf-8").encode("utf-8")
                cur.execute(sql_bytes)
                cur.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s) "
                    "ON CONFLICT (version) DO NOTHING",
                    (version,),
                )
                applied_now.append(version)
        return applied_now

    def ping(self) -> bool:
        """探活数据库连通性；失败时返回 False 且绝不泄露凭据。"""
        try:
            with self.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                row = cur.fetchone()
                return row is not None and row["ok"] == 1
        except (psycopg.Error, RuntimeError, OSError) as exc:
            logger.warning(
                "postgres ping failed (%s) for %s",
                type(exc).__name__,
                self._redacted_url,
            )
            return False

    def get_outbox_stats(self) -> dict[str, int]:
        """返回 ``audit_outbox`` 各状态计数，供健康检查与测试断言。"""
        counts: dict[str, int] = {
            "pending_count": 0,
            "delivered_count": 0,
            "dead_letter_count": 0,
        }
        status_map = {
            "PENDING": "pending_count",
            "DELIVERED": "delivered_count",
            "DEAD_LETTER": "dead_letter_count",
        }
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status, COUNT(*) AS cnt FROM audit_outbox GROUP BY status"
            )
            for row in cur.fetchall():
                key = status_map.get(str(row["status"]))
                if key is not None:
                    counts[key] = int(row["cnt"])
        return counts

    # ──────────────────────────────────────────
    # SSOT 契约：严禁从 audit.jsonl 反向同步
    # ──────────────────────────────────────────

    def sync(self) -> None:
        """PostgreSQL 为唯一权威真理源，严禁从 audit.jsonl 反向同步/重建。"""
        return

    def get_corrupted_line_count(self) -> int:
        """PostgreSQL 模式下无 JSONL 解析坏行。"""
        return 0

    def get_claim_export_meta(self) -> dict[str, tuple[str | None, str | None]]:
        """读取 ``claim_snapshots`` 中的 ``(amount, reason)`` 映射。"""
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT claim_id, amount, reason, raw_claim_json "
                "FROM claim_snapshots"
            )
            rows = cur.fetchall()
        result: dict[str, tuple[str | None, str | None]] = {}
        for row in rows:
            claim_id = str(row["claim_id"])
            amount = _resolve_snapshot_amount(row["amount"], row["raw_claim_json"])
            reason = _resolve_snapshot_reason(row["reason"], row["raw_claim_json"])
            result[claim_id] = (amount, reason)
        return result

    # ──────────────────────────────────────────
    # Outbox 写入内部钩子（便于 ACID 回滚故障注入测试）
    # ──────────────────────────────────────────

    def _insert_outbox_event(
        self,
        cur: psycopg.Cursor[DictRow],
        *,
        event_id: str,
        event_type: str,
        payload_json: str,
    ) -> None:
        cur.execute(
            "INSERT INTO audit_outbox("
            "event_id, event_type, payload_json, status, attempts, "
            "max_attempts, next_retry_at"
            ") VALUES (%s, %s, %s, 'PENDING', 0, %s, NOW())",
            (event_id, event_type, payload_json, self._outbox_max_attempts),
        )

    # ──────────────────────────────────────────
    # 单库 ACID 审单提交（Step 4）
    # ──────────────────────────────────────────

    def commit_audit_decision(
        self,
        *,
        entry: AuditDecisionLogEntry,
        queued_for_review: bool,
        raw_claim_snapshot: dict[str, Any] | None = None,
        claim: ExpenseClaim | None = None,
        idempotency_key: str | None = None,
        endpoint: str | None = None,
        response_builder: Callable[[str], str] | None = None,
    ) -> tuple[str, str | None]:
        """
        在单次 PostgreSQL ACID 事务内原子提交审单落账：
        1. ``INSERT INTO audit_events``
        2. ``INSERT ... ON CONFLICT DO UPDATE`` ``claim_snapshots``（当 ``queued_for_review=True``）
        3. 行锁合并 upsert ``claims_projection``（保持终态锁定不倒退）
        4. ``INSERT INTO audit_event_policy_refs``
        5. ``INSERT INTO audit_outbox (status='PENDING')``
        6. 若提供幂等键与响应构造器，原子更新 ``idempotency_keys`` 为 ``COMPLETED``。

        返回 ``(effective_status, response_json)``。任何一步失败整笔回滚零残留。
        """
        entry_json = _serialize_entry_json(entry)
        logged_iso = _utc_iso(entry.logged_at)
        now_iso = _utc_iso(datetime.now(UTC))

        raw_json: str | None = None
        amount_str: str | None = None
        merchant: str | None = None
        reason: str | None = None
        category: str | None = None
        city: str | None = None
        claim_date_str: str | None = None
        nights: int | None = None
        employee_level: str | None = None

        if queued_for_review and raw_claim_snapshot is not None:
            raw_json = _safe_utf8(
                json.dumps(
                    raw_claim_snapshot,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            )
            if claim is not None:
                amount_str = str(claim.amount)
                merchant = claim.merchant
                reason = claim.reason
                category = claim.category
                city = claim.city
                claim_date_str = claim.claim_date.isoformat()
                nights = claim.nights
                employee_level = claim.employee_level

        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            # 同一 claim_id 统一命名空间事务咨询锁：串行化审单与特批，不同 claim_id 全并行。
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                (_CLAIM_LOCK_NS, entry.claim_id),
            )

            cur.execute(
                "INSERT INTO audit_events("
                "event_id, event_type, claim_id, employee_id, approver_id, "
                "logged_at, entry_json) VALUES (%s, %s, %s, %s, NULL, %s, %s)",
                (
                    entry.event_id,
                    entry.event_type,
                    entry.claim_id,
                    entry.employee_id,
                    logged_iso,
                    entry_json,
                ),
            )

            if queued_for_review and raw_json is not None:
                cur.execute(
                    "INSERT INTO claim_snapshots("
                    "claim_id, raw_claim_json, amount, merchant, reason, "
                    "category, city, claim_date, nights, employee_level, updated_at"
                    ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (claim_id) DO UPDATE SET "
                    "raw_claim_json = EXCLUDED.raw_claim_json, "
                    "amount = EXCLUDED.amount, "
                    "merchant = EXCLUDED.merchant, "
                    "reason = EXCLUDED.reason, "
                    "category = EXCLUDED.category, "
                    "city = EXCLUDED.city, "
                    "claim_date = EXCLUDED.claim_date, "
                    "nights = EXCLUDED.nights, "
                    "employee_level = EXCLUDED.employee_level, "
                    "updated_at = EXCLUDED.updated_at",
                    (
                        entry.claim_id,
                        raw_json,
                        amount_str,
                        merchant,
                        reason,
                        category,
                        city,
                        claim_date_str,
                        nights,
                        employee_level,
                        now_iso,
                    ),
                )

            cur.execute(
                "SELECT * FROM claims_projection WHERE claim_id = %s FOR UPDATE",
                (entry.claim_id,),
            )
            existing = cur.fetchone()

            if existing is None:
                rule_ids_set: set[str] = set()
                policy_refs_list: list[str] = []
                has_fallback = False
                has_llm_error = False
                max_diff: Decimal | None = None
                for alert in entry.alerts:
                    rule_ids_set.add(alert.rule_id)
                    if alert.policy_ref not in policy_refs_list:
                        policy_refs_list.append(alert.policy_ref)
                    if alert.policy_ref.startswith("SYSTEM_FALLBACK:"):
                        has_fallback = True
                    if alert.policy_ref == "SYSTEM_FALLBACK:LLM_ERROR":
                        has_llm_error = True
                    if max_diff is None or alert.amount_diff > max_diff:
                        max_diff = alert.amount_diff

                ordered_rules = [r for r in RULE_ORDER if r in rule_ids_set]
                rule_mask = sum(RULE_BITS[r] for r in ordered_rules)
                effective_status: str = entry.status

                cur.execute(
                    "INSERT INTO claims_projection("
                    "claim_id, employee_id, effective_status, has_system_fallback, "
                    "has_infra_llm_error, rule_mask, rule_ids_json, policy_refs_json, "
                    "max_amount_diff, event_count, first_event_at, last_event_at, etag, "
                    "raw_claim_json, amount, merchant, reason, category, city, claim_date, "
                    "nights, employee_level, updated_at"
                    ") VALUES ("
                    "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
                    "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        entry.claim_id,
                        entry.employee_id,
                        effective_status,
                        int(has_fallback),
                        int(has_llm_error),
                        rule_mask,
                        json.dumps(ordered_rules, ensure_ascii=False),
                        json.dumps(policy_refs_list, ensure_ascii=False),
                        str(max_diff) if max_diff is not None else None,
                        1,
                        logged_iso,
                        logged_iso,
                        entry.event_id,
                        raw_json,
                        amount_str,
                        merchant,
                        reason,
                        category,
                        city,
                        claim_date_str,
                        nights,
                        employee_level,
                        now_iso,
                    ),
                )
            else:
                override_locked = str(existing["effective_status"]) in {
                    "OVERRIDDEN_APPROVED",
                    "OVERRIDDEN_REJECTED",
                }
                effective_status = (
                    str(existing["effective_status"])
                    if override_locked
                    else entry.status
                )
                merged_employee = existing["employee_id"] or entry.employee_id
                rule_ids_set = set(json.loads(str(existing["rule_ids_json"])))
                policy_refs_list = list(
                    json.loads(str(existing["policy_refs_json"]))
                )
                has_fallback = bool(existing["has_system_fallback"])
                has_llm_error = bool(existing["has_infra_llm_error"])
                max_diff = (
                    Decimal(str(existing["max_amount_diff"]))
                    if existing["max_amount_diff"] is not None
                    else None
                )
                for alert in entry.alerts:
                    rule_ids_set.add(alert.rule_id)
                    if alert.policy_ref not in policy_refs_list:
                        policy_refs_list.append(alert.policy_ref)
                    if alert.policy_ref.startswith("SYSTEM_FALLBACK:"):
                        has_fallback = True
                    if alert.policy_ref == "SYSTEM_FALLBACK:LLM_ERROR":
                        has_llm_error = True
                    if max_diff is None or alert.amount_diff > max_diff:
                        max_diff = alert.amount_diff

                ordered_rules = [r for r in RULE_ORDER if r in rule_ids_set]
                rule_mask = sum(RULE_BITS[r] for r in ordered_rules)
                first_event_at = existing["first_event_at"] or logged_iso

                cur.execute(
                    "UPDATE claims_projection SET "
                    "employee_id = %s, effective_status = %s, "
                    "has_system_fallback = %s, has_infra_llm_error = %s, "
                    "rule_mask = %s, rule_ids_json = %s, policy_refs_json = %s, "
                    "max_amount_diff = %s, event_count = event_count + 1, "
                    "first_event_at = %s, last_event_at = %s, etag = %s, "
                    "raw_claim_json = %s, amount = %s, merchant = %s, reason = %s, "
                    "category = %s, city = %s, claim_date = %s, nights = %s, "
                    "employee_level = %s, updated_at = %s "
                    "WHERE claim_id = %s",
                    (
                        merged_employee,
                        effective_status,
                        int(has_fallback),
                        int(has_llm_error),
                        rule_mask,
                        json.dumps(ordered_rules, ensure_ascii=False),
                        json.dumps(policy_refs_list, ensure_ascii=False),
                        str(max_diff) if max_diff is not None else None,
                        first_event_at,
                        logged_iso,
                        entry.event_id,
                        raw_json if raw_json is not None else existing["raw_claim_json"],
                        amount_str if raw_json is not None else existing["amount"],
                        merchant if raw_json is not None else existing["merchant"],
                        reason if raw_json is not None else existing["reason"],
                        category if raw_json is not None else existing["category"],
                        city if raw_json is not None else existing["city"],
                        claim_date_str if raw_json is not None else existing["claim_date"],
                        nights if raw_json is not None else existing["nights"],
                        employee_level if raw_json is not None else existing["employee_level"],
                        now_iso,
                        entry.claim_id,
                    ),
                )

            for policy_ref in _extract_entry_policy_refs(entry):
                cur.execute(
                    "INSERT INTO audit_event_policy_refs(event_id, policy_ref) "
                    "VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (entry.event_id, policy_ref),
                )

            self._insert_outbox_event(
                cur,
                event_id=entry.event_id,
                event_type=entry.event_type,
                payload_json=entry_json,
            )

            built_response_json: str | None = None
            if response_builder is not None:
                built_response_json = _safe_utf8(response_builder(effective_status))
                if idempotency_key is not None and endpoint is not None:
                    cur.execute(
                        "UPDATE idempotency_keys "
                        "SET status = 'COMPLETED', status_code = 200, response_json = %s "
                        "WHERE idempotency_key = %s AND endpoint = %s",
                        (built_response_json, idempotency_key, endpoint),
                    )

        return effective_status, built_response_json

    # ──────────────────────────────────────────
    # 单库 ACID 人工特批（行锁 FOR UPDATE + 强 ETag）
    # ──────────────────────────────────────────

    def commit_human_override(
        self,
        *,
        claim_id: str,
        approver_id: str,
        decision: Literal["APPROVE", "REJECT"],
        override_reason: str,
        expected_etag: str,
        decided_at: datetime,
        idempotency_key: str | None = None,
        endpoint: str | None = None,
    ) -> ClaimOverrideResponse:
        """
        在单次 PostgreSQL ACID 事务内执行行锁特批（无需进程内 ``override_write_lock``）：
        1. ``SELECT ... FROM claims_projection WHERE claim_id = %s FOR UPDATE``；
        2. 事务内依次校验 404 → 409 终态冲突 → 409 非待审/空告警 → 412 强 ETag 失配 →
           403 同人自批（casefold）→ 422 倒签（decided_at < processed_at）；
        3. 原子执行 ``audit_events`` + ``claims_projection`` +
           ``audit_event_policy_refs`` + ``audit_outbox`` + ``idempotency_keys``。
        """
        now_utc = datetime.now(UTC)
        now_iso = _utc_iso(now_utc)

        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                (_CLAIM_LOCK_NS, claim_id),
            )
            cur.execute(
                "SELECT * FROM claims_projection WHERE claim_id = %s FOR UPDATE",
                (claim_id,),
            )
            proj_row = cur.fetchone()
            if proj_row is None:
                raise ClaimNotFoundForOverrideError(f"单据 {claim_id} 不存在")

            cur.execute(
                "SELECT seq, entry_json FROM audit_events "
                "WHERE claim_id = %s ORDER BY seq ASC",
                (claim_id,),
            )
            event_rows = cur.fetchall()
            parsed_entries = [
                _LOG_ADAPTER.validate_json(str(row["entry_json"]))
                for row in event_rows
            ]

            current_status = str(proj_row["effective_status"])
            if current_status in {
                "OVERRIDDEN_APPROVED",
                "OVERRIDDEN_REJECTED",
            } or any(
                isinstance(entry, HumanOverrideRecord)
                for entry in parsed_entries
            ):
                raise OverrideAlreadyExistsError(
                    f"单据 {claim_id} 已存在人工终审记录，禁止重复特批"
                )

            prior_decisions = [
                entry
                for entry in parsed_entries
                if isinstance(entry, AuditDecisionLogEntry)
            ]
            latest_decision = prior_decisions[-1] if prior_decisions else None

            if (
                current_status != "NEEDS_HUMAN_REVIEW"
                or latest_decision is None
                or latest_decision.status != "NEEDS_HUMAN_REVIEW"
                or not latest_decision.alerts
            ):
                raise InvalidClaimStateForOverrideError(
                    f"单据 {claim_id} 当前状态 {current_status} 不允许特批"
                )

            current_etag = str(proj_row["etag"])
            if expected_etag != current_etag:
                raise StaleEtagError(
                    f"单据 {claim_id} 最新事件 ETag 已变更"
                    f"（expected={expected_etag}, actual={current_etag}）"
                )

            clean_approver = approver_id.strip()
            approver_folded = clean_approver.casefold()
            for dec_entry in prior_decisions:
                if (
                    dec_entry.employee_id is not None
                    and approver_folded
                    and dec_entry.employee_id.strip().casefold() == approver_folded
                ):
                    raise SelfApprovalForbiddenError(
                        f"严禁自审自批：审批人 {clean_approver} 与单据 {claim_id} 提报员工一致"
                    )

            merged_refs: list[str] = []
            for dec_entry in prior_decisions:
                for alert in dec_entry.alerts:
                    if alert.policy_ref not in merged_refs:
                        merged_refs.append(alert.policy_ref)

            override_record = HumanOverrideRecord(
                claim_id=claim_id,
                approver_id=approver_id,
                decision=decision,
                override_reason=override_reason,
                original_status="NEEDS_HUMAN_REVIEW",
                original_policy_refs=tuple(merged_refs),
                decided_at=decided_at,
                logged_at=now_utc,
            )

            processed_utc = _ensure_utc_datetime(latest_decision.processed_at)
            if override_record.decided_at < processed_utc:
                raise BackdatedOverrideTimestampError(
                    f"严禁审批时间倒签：decided_at ({override_record.decided_at.isoformat()}) "
                    f"早于系统初审时间 processed_at ({processed_utc.isoformat()})"
                )

            effective_status: OverrideEffectiveStatus = (
                "OVERRIDDEN_APPROVED"
                if override_record.decision == "APPROVE"
                else "OVERRIDDEN_REJECTED"
            )
            entry_json = _serialize_entry_json(override_record)
            logged_iso = _utc_iso(override_record.logged_at)

            cur.execute(
                "INSERT INTO audit_events("
                "event_id, event_type, claim_id, employee_id, approver_id, "
                "logged_at, entry_json) VALUES (%s, %s, %s, NULL, %s, %s, %s)",
                (
                    override_record.event_id,
                    override_record.event_type,
                    override_record.claim_id,
                    override_record.approver_id,
                    logged_iso,
                    entry_json,
                ),
            )
            cur.execute(
                "UPDATE claims_projection SET "
                "effective_status = %s, etag = %s, event_count = event_count + 1, "
                "last_event_at = %s, updated_at = %s "
                "WHERE claim_id = %s",
                (
                    effective_status,
                    override_record.event_id,
                    logged_iso,
                    now_iso,
                    claim_id,
                ),
            )
            for policy_ref in _extract_entry_policy_refs(override_record):
                cur.execute(
                    "INSERT INTO audit_event_policy_refs(event_id, policy_ref) "
                    "VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (override_record.event_id, policy_ref),
                )

            self._insert_outbox_event(
                cur,
                event_id=override_record.event_id,
                event_type=override_record.event_type,
                payload_json=entry_json,
            )

            override_response = ClaimOverrideResponse(
                claim_id=claim_id,
                effective_status=effective_status,
                etag=override_record.event_id,
                idempotency_replayed=False,
                override_record=override_record,
            )
            if idempotency_key is not None and endpoint is not None:
                safe_response_json = _safe_utf8(
                    override_response.model_dump_json()
                )
                cur.execute(
                    "UPDATE idempotency_keys "
                    "SET status = 'COMPLETED', status_code = 200, response_json = %s "
                    "WHERE idempotency_key = %s AND endpoint = %s",
                    (safe_response_json, idempotency_key, endpoint),
                )

        return override_response

    # ──────────────────────────────────────────
    # 查询（与 WorkbenchStore 接口 100% 同构）
    # ──────────────────────────────────────────

    def list_claims(
        self,
        *,
        page: int,
        page_size: int,
        effective_status: str | None = None,
        rule_id: str | None = None,
        has_fallback: bool | None = None,
        q: str | None = None,
    ) -> tuple[tuple[ClaimProjection, ...], int, int]:
        where_parts: list[sql.Composable] = []
        params: list[Any] = []

        if effective_status and effective_status != "ALL":
            where_parts.append(sql.SQL("effective_status = %s"))
            params.append(effective_status)
        if rule_id:
            where_parts.append(sql.SQL("(rule_mask & %s) != 0"))
            params.append(RULE_BITS[rule_id])
        if has_fallback is not None:
            where_parts.append(sql.SQL("has_system_fallback = %s"))
            params.append(1 if has_fallback else 0)
        if q:
            pattern = f"%{_escape_like(q)}%"
            where_parts.append(
                sql.SQL(
                    "(claim_id ILIKE %s ESCAPE '\\' "
                    "OR COALESCE(employee_id, '') ILIKE %s ESCAPE '\\' "
                    "OR COALESCE(merchant, '') ILIKE %s ESCAPE '\\')"
                )
            )
            params.extend((pattern, pattern, pattern))

        where_sql = (
            sql.SQL(" WHERE ") + sql.SQL(" AND ").join(where_parts)
            if where_parts
            else sql.SQL("")
        )
        offset = (page - 1) * page_size

        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                sql.SQL("SELECT COUNT(*) AS count FROM claims_projection")
                + where_sql,
                params,
            )
            total_row = cur.fetchone()
            total = int(total_row["count"]) if total_row is not None else 0

            cur.execute(
                sql.SQL("SELECT * FROM claims_projection")
                + where_sql
                + sql.SQL(
                    " ORDER BY last_event_at DESC NULLS LAST, claim_id DESC "
                    "LIMIT %s OFFSET %s"
                ),
                (*params, page_size, offset),
            )
            rows = cur.fetchall()

            cur.execute(
                "SELECT COUNT(*) AS count FROM claims_projection "
                "WHERE effective_status = 'NEEDS_HUMAN_REVIEW'"
            )
            pending_row = cur.fetchone()
            pending = int(pending_row["count"]) if pending_row is not None else 0

        items = tuple(_row_to_projection(row) for row in rows)
        return items, total, pending

    def get_claim(self, claim_id: str) -> ClaimDetailData | None:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM claims_projection WHERE claim_id = %s",
                (claim_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            cur.execute(
                "SELECT seq, entry_json FROM audit_events "
                "WHERE claim_id = %s ORDER BY seq ASC",
                (claim_id,),
            )
            event_rows = cur.fetchall()

        claim_reason = _resolve_snapshot_reason(
            row["reason"], row["raw_claim_json"]
        )
        events = tuple(
            AuditEventRecord(
                seq=int(event_row["seq"]),
                entry=_LOG_ADAPTER.validate_json(str(event_row["entry_json"])),
                claim_reason=claim_reason,
            )
            for event_row in event_rows
        )
        return ClaimDetailData(
            projection=_row_to_projection(row),
            events=events,
        )

    def list_events(
        self,
        *,
        page: int,
        page_size: int,
        event_type: str | None = None,
        claim_id: str | None = None,
        employee_id: str | None = None,
        approver_id: str | None = None,
        policy_ref: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
    ) -> tuple[tuple[AuditEventRecord, ...], int]:
        where_sql, params = _build_event_filter_where(
            event_type=event_type,
            claim_id=claim_id,
            employee_id=employee_id,
            approver_id=approver_id,
            policy_ref=policy_ref,
            from_time=from_time,
            to_time=to_time,
        )
        offset = (page - 1) * page_size

        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                sql.SQL("SELECT COUNT(*) AS count FROM audit_events e")
                + where_sql,
                params,
            )
            total_row = cur.fetchone()
            total = int(total_row["count"]) if total_row is not None else 0

            cur.execute(
                sql.SQL(
                    "SELECT e.seq, e.entry_json, "
                    "cs.reason AS snapshot_reason, "
                    "cs.raw_claim_json AS snapshot_raw_json "
                    "FROM audit_events e "
                    "LEFT JOIN claim_snapshots cs ON cs.claim_id = e.claim_id"
                )
                + where_sql
                + sql.SQL(" ORDER BY e.seq DESC LIMIT %s OFFSET %s"),
                (*params, page_size, offset),
            )
            rows = cur.fetchall()

        records = tuple(
            AuditEventRecord(
                seq=int(row["seq"]),
                entry=_LOG_ADAPTER.validate_json(str(row["entry_json"])),
                claim_reason=_resolve_snapshot_reason(
                    row["snapshot_reason"], row["snapshot_raw_json"]
                ),
            )
            for row in rows
        )
        return records, total

    # ──────────────────────────────────────────
    # 只读 REPEATABLE READ 流式审计导出
    # ──────────────────────────────────────────

    def open_audit_export_stream(
        self,
        *,
        export_format: ExportFormat,
        flt: AuditLogFilter,
        max_export_rows: int = DEFAULT_MAX_EXPORT_ROWS,
        now_utc: datetime | None = None,
    ) -> tuple[PreparedAuditExport, PostgresAuditExportStream]:
        """
        在单条只读 ``REPEATABLE READ`` 事务内完成：
        1. 通过独立并发信号量快速限流，防慢客户端打满数据库连接池；
        2. 发响应头前统计匹配行数并校验上限（超限抛 ``ExportLimitExceededError``，
           数据库故障抛 ``AuditLogReadError``）；
        3. 保持同一 ``REPEATABLE READ, READ ONLY`` 快照通过服务端命名游标
           （``itersize=500``）流式输出 CSV 或 JSONL，并由 ``PostgresAuditExportStream``
           保证零连接泄露。
        """
        if not self._export_semaphore.acquire(blocking=False):
            raise ExportConcurrencyLimitError(
                "当前并发导出请求数已达上限，请稍后重试"
            )

        where_sql, params = _build_event_filter_where(
            event_type=flt.event_type,
            claim_id=flt.claim_id,
            employee_id=flt.employee_id,
            approver_id=flt.approver_id,
            policy_ref=flt.policy_ref,
            from_time=flt.from_time,
            to_time=flt.to_time,
        )

        try:
            pool = self._ensure_pool()
            conn = pool.getconn()
        except (psycopg.Error, RuntimeError, OSError) as exc:
            self._export_semaphore.release()
            raise AuditLogReadError("PostgreSQL 连接获取失败") from exc
        except BaseException:
            self._export_semaphore.release()
            raise

        def _release_before_stream() -> None:
            try:
                with suppress(BaseException):
                    conn.rollback()
            finally:
                try:
                    pool.putconn(conn)
                finally:
                    self._export_semaphore.release()

        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
                )
                cur.execute(
                    sql.SQL("SET LOCAL statement_timeout = {}").format(
                        sql.Literal(_EXPORT_STATEMENT_TIMEOUT_MS)
                    )
                )
                cur.execute(
                    sql.SQL(
                        "SET LOCAL idle_in_transaction_session_timeout = {}"
                    ).format(sql.Literal(_EXPORT_IDLE_IN_TX_TIMEOUT_MS))
                )
                cur.execute(
                    sql.SQL("SELECT COUNT(*) AS count FROM audit_events e")
                    + where_sql,
                    params,
                )
                count_row = cur.fetchone()
                matched_rows = (
                    int(count_row["count"]) if count_row is not None else 0
                )
        except psycopg.Error as exc:
            _release_before_stream()
            raise AuditLogReadError("PostgreSQL 审计导出查询失败") from exc
        except BaseException:
            _release_before_stream()
            raise

        if matched_rows > max_export_rows:
            _release_before_stream()
            raise ExportLimitExceededError(
                matched_rows=matched_rows,
                max_rows=max_export_rows,
            )

        try:
            ts = (now_utc or datetime.now(UTC)).astimezone(UTC).strftime(
                "%Y%m%dT%H%M%SZ"
            )
            filename = f"auditguard_audit_logs_{ts}.{export_format}"
            media_type = (
                "text/csv; charset=utf-8"
                if export_format == "csv"
                else "application/x-ndjson; charset=utf-8"
            )
            headers = {
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-AuditGuard-Export-Rows": str(matched_rows),
                "X-AuditGuard-Corrupted-Lines": "0",
            }
            prepared = PreparedAuditExport(
                export_format=export_format,
                snapshot_size=0,
                matched_rows=matched_rows,
                corrupted_lines=0,
                media_type=media_type,
                filename=filename,
                headers=headers,
            )
            stream = PostgresAuditExportStream(
                pool=pool,
                conn=conn,
                semaphore=self._export_semaphore,
                export_format=export_format,
                where_sql=where_sql,
                params=params,
            )
        except BaseException:
            _release_before_stream()
            raise

        return prepared, stream

    # ──────────────────────────────────────────
    # 快照、Rule B 历史与幂等表
    # ──────────────────────────────────────────

    def record_claim_snapshot(
        self,
        *,
        claim_id: str,
        raw_claim_snapshot: dict[str, Any],
        claim: ExpenseClaim | None,
    ) -> None:
        raw_json = _safe_utf8(
            json.dumps(
                raw_claim_snapshot, ensure_ascii=False, separators=(",", ":")
            )
        )
        now_iso = _utc_iso(datetime.now(UTC))
        amount_str = str(claim.amount) if claim is not None else None
        merchant = claim.merchant if claim is not None else None
        reason = claim.reason if claim is not None else None
        category = claim.category if claim is not None else None
        city = claim.city if claim is not None else None
        claim_date_str = claim.claim_date.isoformat() if claim is not None else None
        nights = claim.nights if claim is not None else None
        employee_level = claim.employee_level if claim is not None else None

        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "INSERT INTO claim_snapshots("
                "claim_id, raw_claim_json, amount, merchant, reason, "
                "category, city, claim_date, nights, employee_level, updated_at"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (claim_id) DO UPDATE SET "
                "raw_claim_json = EXCLUDED.raw_claim_json, "
                "amount = EXCLUDED.amount, "
                "merchant = EXCLUDED.merchant, "
                "reason = EXCLUDED.reason, "
                "category = EXCLUDED.category, "
                "city = EXCLUDED.city, "
                "claim_date = EXCLUDED.claim_date, "
                "nights = EXCLUDED.nights, "
                "employee_level = EXCLUDED.employee_level, "
                "updated_at = EXCLUDED.updated_at",
                (
                    claim_id,
                    raw_json,
                    amount_str,
                    merchant,
                    reason,
                    category,
                    city,
                    claim_date_str,
                    nights,
                    employee_level,
                    now_iso,
                ),
            )
            cur.execute(
                "UPDATE claims_projection SET "
                "raw_claim_json = %s, amount = %s, merchant = %s, reason = %s, "
                "category = %s, city = %s, claim_date = %s, nights = %s, "
                "employee_level = %s, updated_at = %s "
                "WHERE claim_id = %s",
                (
                    raw_json,
                    amount_str,
                    merchant,
                    reason,
                    category,
                    city,
                    claim_date_str,
                    nights,
                    employee_level,
                    now_iso,
                    claim_id,
                ),
            )

    def find_historical_claims(
        self,
        *,
        employee_id: str,
        claim_date: date,
        exclude_claim_id: str | None = None,
        window_days: int = 2,
    ) -> list[ExpenseClaim]:
        start_iso = (claim_date - timedelta(days=window_days)).isoformat()
        end_iso = (claim_date + timedelta(days=window_days)).isoformat()

        params: list[Any] = [employee_id, start_iso, end_iso]
        exclude_sql = sql.SQL("")
        if exclude_claim_id is not None:
            exclude_sql = sql.SQL(" AND claim_id != %s")
            params.append(exclude_claim_id)

        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                sql.SQL(
                    "SELECT claim_id, employee_id, employee_level, amount, "
                    "claim_date, reason, merchant, category, city, nights "
                    "FROM claims_projection "
                    "WHERE employee_id = %s "
                    "AND claim_date IS NOT NULL "
                    "AND amount IS NOT NULL "
                    "AND merchant IS NOT NULL "
                    "AND reason IS NOT NULL "
                    "AND category IS NOT NULL "
                    "AND city IS NOT NULL "
                    "AND employee_level IS NOT NULL "
                    "AND claim_date BETWEEN %s AND %s"
                )
                + exclude_sql
                + sql.SQL(" ORDER BY claim_date ASC, claim_id ASC"),
                params,
            )
            rows = cur.fetchall()

        historical: list[ExpenseClaim] = []
        for row in rows:
            try:
                historical.append(
                    ExpenseClaim.model_validate(
                        {
                            "claim_id": row["claim_id"],
                            "employee_id": row["employee_id"],
                            "employee_level": row["employee_level"],
                            "amount": row["amount"],
                            "claim_date": row["claim_date"],
                            "reason": row["reason"],
                            "merchant": row["merchant"],
                            "category": row["category"],
                            "city": row["city"],
                            "nights": row["nights"],
                        }
                    )
                )
            except (ValidationError, ValueError, TypeError, ArithmeticError):
                continue
        return historical

    def cleanup_orphaned_in_progress_keys(
        self, stale_ttl_seconds: float = 60.0
    ) -> int:
        """
        多实例安全清理：仅删除创建时间超过 ``stale_ttl_seconds`` 的过期
        ``IN_PROGRESS`` 孤儿幂等键，绝不误删其他活实例正在执行的活跃键。
        """
        cutoff = datetime.now(UTC) - timedelta(
            seconds=max(0.0, float(stale_ttl_seconds))
        )
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "DELETE FROM idempotency_keys "
                "WHERE status = 'IN_PROGRESS' "
                "AND created_at_utc::timestamptz < %s",
                (cutoff,),
            )
            return int(cur.rowcount)

    def begin_idempotency(
        self,
        *,
        key: str,
        endpoint: str,
        request_sha256: str,
        stale_ttl_seconds: float = 60.0,
    ) -> IdempotencyBeginResult:
        now = datetime.now(UTC)
        now_iso = _utc_iso(now)

        with self.connection() as conn:
            for _ in range(2):
                with conn.transaction(), conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO idempotency_keys("
                        "idempotency_key, endpoint, request_sha256, status, "
                        "status_code, response_json, created_at_utc"
                        ") VALUES (%s, %s, %s, 'IN_PROGRESS', NULL, NULL, %s) "
                        "ON CONFLICT (idempotency_key, endpoint) DO NOTHING "
                        "RETURNING idempotency_key",
                        (key, endpoint, request_sha256, now_iso),
                    )
                    if cur.fetchone() is not None:
                        return IdempotencyBeginResult(state="ACQUIRED")

                    cur.execute(
                        "SELECT request_sha256, status, status_code, "
                        "response_json, created_at_utc "
                        "FROM idempotency_keys "
                        "WHERE idempotency_key = %s AND endpoint = %s FOR UPDATE",
                        (key, endpoint),
                    )
                    row = cur.fetchone()
                    if row is None:
                        # 并发事务刚执行了 abort_idempotency，重试抢占。
                        continue

                    if row["status"] == "IN_PROGRESS":
                        created = datetime.fromisoformat(
                            str(row["created_at_utc"])
                        )
                        if (now - created).total_seconds() > stale_ttl_seconds:
                            cur.execute(
                                "UPDATE idempotency_keys "
                                "SET request_sha256 = %s, status = 'IN_PROGRESS', "
                                "status_code = NULL, response_json = NULL, "
                                "created_at_utc = %s "
                                "WHERE idempotency_key = %s AND endpoint = %s",
                                (request_sha256, now_iso, key, endpoint),
                            )
                            return IdempotencyBeginResult(state="ACQUIRED")

                    if str(row["request_sha256"]) != request_sha256:
                        return IdempotencyBeginResult(state="PAYLOAD_MISMATCH")
                    if row["status"] == "COMPLETED":
                        return IdempotencyBeginResult(
                            state="REPLAY",
                            status_code=(
                                int(row["status_code"])
                                if row["status_code"] is not None
                                else 200
                            ),
                            response_json=row["response_json"],
                        )
                    return IdempotencyBeginResult(state="IN_PROGRESS")

        return IdempotencyBeginResult(state="IN_PROGRESS")

    def complete_idempotency(
        self,
        *,
        key: str,
        endpoint: str,
        status_code: int,
        response_json: str,
    ) -> None:
        safe_json = _safe_utf8(response_json)
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "UPDATE idempotency_keys "
                "SET status = 'COMPLETED', status_code = %s, response_json = %s "
                "WHERE idempotency_key = %s AND endpoint = %s",
                (status_code, safe_json, key, endpoint),
            )

    def abort_idempotency(self, *, key: str, endpoint: str) -> None:
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "DELETE FROM idempotency_keys "
                "WHERE idempotency_key = %s AND endpoint = %s "
                "AND status = 'IN_PROGRESS'",
                (key, endpoint),
            )

    # ──────────────────────────────────────────
    # 批量评测任务持久化（batch_jobs）
    # ──────────────────────────────────────────

    def recover_zombie_batch_jobs(
        self, stale_after_seconds: float = 300.0
    ) -> int:
        """
        多实例安全僵尸任务回收：仅将 ``updated_at_utc`` 超过租约超时阈值
        ``stale_after_seconds`` 的 ``QUEUED`` / ``RUNNING`` 任务置为 ``ABORTED``，
        不误杀其他活实例正在推进的评测任务。
        """
        now = datetime.now(UTC)
        now_iso = _utc_iso(now)
        cutoff = now - timedelta(seconds=max(0.0, float(stale_after_seconds)))
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "UPDATE batch_jobs "
                "SET status = 'ABORTED', abort_reason = 'SERVER_RESTARTED', "
                "updated_at_utc = %s, finished_at_utc = COALESCE(finished_at_utc, %s) "
                "WHERE status IN ('QUEUED', 'RUNNING') "
                "AND updated_at_utc::timestamptz < %s",
                (now_iso, now_iso, cutoff),
            )
            return int(cur.rowcount)

    def create_batch_job(
        self,
        *,
        job_id: str,
        mode: Literal["mock", "live"],
        fault_injection: FaultInjectionMode,
        dataset_sha256: str,
        planned_count: int,
        checkpoint_schema_version: int = 1,
    ) -> BatchJobRecord:
        now_iso = _utc_iso(datetime.now(UTC))
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s)", (_BATCH_JOB_LOCK_KEY,)
            )
            cur.execute(
                "SELECT job_id FROM batch_jobs "
                "WHERE status IN ('QUEUED', 'RUNNING') LIMIT 1"
            )
            active = cur.fetchone()
            if active is not None:
                raise JobAlreadyRunningError(str(active["job_id"]))

            cur.execute(
                "INSERT INTO batch_jobs("
                "job_id, status, mode, fault_injection, dataset_sha256, "
                "checkpoint_schema_version, planned_count, completed_count, "
                "consecutive_llm_errors, aborted_at_case_id, abort_reason, "
                "resume_count, checkpoint_json, latest_metrics_json, report_id, "
                "error_message, created_at_utc, updated_at_utc, finished_at_utc"
                ") VALUES ("
                "%s, 'QUEUED', %s, %s, %s, %s, %s, 0, 0, NULL, NULL, 0, "
                "%s, NULL, NULL, NULL, %s, %s, NULL) "
                "RETURNING *",
                (
                    job_id,
                    mode,
                    fault_injection,
                    dataset_sha256,
                    checkpoint_schema_version,
                    planned_count,
                    '{"cases":[]}',
                    now_iso,
                    now_iso,
                ),
            )
            row = cur.fetchone()
        assert row is not None
        return _row_to_batch_job(row)

    def get_batch_job(self, job_id: str) -> BatchJobRecord | None:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM batch_jobs WHERE job_id = %s", (job_id,))
            row = cur.fetchone()
        return _row_to_batch_job(row) if row is not None else None

    def list_batch_jobs(self, *, limit: int = 50) -> tuple[BatchJobRecord, ...]:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM batch_jobs "
                "ORDER BY created_at_utc DESC, job_id DESC LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
        return tuple(_row_to_batch_job(row) for row in rows)

    def transition_batch_job_status(
        self,
        *,
        job_id: str,
        expected_statuses: tuple[BatchJobStatus, ...],
        new_status: BatchJobStatus,
        aborted_at_case_id: str | None = None,
        abort_reason: str | None = None,
        report_id: str | None = None,
        error_message: str | None = None,
        latest_metrics_json: str | None = None,
        completed_count: int | None = None,
        consecutive_llm_errors: int | None = None,
        finished: bool = False,
    ) -> BatchJobRecord:
        if not expected_statuses:
            raise ValueError("expected_statuses 不能为空")
        now_iso = _utc_iso(datetime.now(UTC))

        set_parts: list[sql.Composable] = [
            sql.SQL("status = %s"),
            sql.SQL("updated_at_utc = %s"),
        ]
        params: list[Any] = [new_status, now_iso]

        if aborted_at_case_id is not None:
            set_parts.append(sql.SQL("aborted_at_case_id = %s"))
            params.append(aborted_at_case_id)
        if abort_reason is not None:
            set_parts.append(sql.SQL("abort_reason = %s"))
            params.append(abort_reason)
        if report_id is not None:
            set_parts.append(sql.SQL("report_id = %s"))
            params.append(report_id)
        if error_message is not None:
            set_parts.append(sql.SQL("error_message = %s"))
            params.append(error_message)
        if latest_metrics_json is not None:
            set_parts.append(sql.SQL("latest_metrics_json = %s"))
            params.append(latest_metrics_json)
        if completed_count is not None:
            set_parts.append(sql.SQL("completed_count = %s"))
            params.append(completed_count)
        if consecutive_llm_errors is not None:
            set_parts.append(sql.SQL("consecutive_llm_errors = %s"))
            params.append(consecutive_llm_errors)
        if finished:
            set_parts.append(sql.SQL("finished_at_utc = %s"))
            params.append(now_iso)

        status_placeholders = sql.SQL(", ").join(
            sql.SQL("%s") for _ in expected_statuses
        )
        params.append(job_id)
        params.extend(expected_statuses)

        query = (
            sql.SQL("UPDATE batch_jobs SET ")
            + sql.SQL(", ").join(set_parts)
            + sql.SQL(" WHERE job_id = %s AND status IN (")
            + status_placeholders
            + sql.SQL(") RETURNING *")
        )

        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(query, params)
            row = cur.fetchone()
            if row is None:
                raise BatchJobStateConflictError(
                    f"任务 {job_id} 当前状态不允许迁移至 {new_status}"
                )
        return _row_to_batch_job(row)

    def update_batch_job_checkpoint(
        self,
        *,
        job_id: str,
        completed_count: int,
        consecutive_llm_errors: int,
        checkpoint_json: str,
        latest_metrics_json: str,
    ) -> BatchJobRecord:
        now_iso = _utc_iso(datetime.now(UTC))
        safe_checkpoint = _safe_utf8(checkpoint_json)
        safe_metrics = _safe_utf8(latest_metrics_json)

        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "UPDATE batch_jobs SET "
                "completed_count = %s, consecutive_llm_errors = %s, "
                "checkpoint_json = %s, latest_metrics_json = %s, "
                "updated_at_utc = %s "
                "WHERE job_id = %s AND status = 'RUNNING' "
                "RETURNING *",
                (
                    completed_count,
                    consecutive_llm_errors,
                    safe_checkpoint,
                    safe_metrics,
                    now_iso,
                    job_id,
                ),
            )
            row = cur.fetchone()
            if row is None:
                raise BatchJobStateConflictError(
                    f"任务 {job_id} 不处于 RUNNING 状态，无法更新 Checkpoint"
                )
        return _row_to_batch_job(row)

    def resume_batch_job_atomic(
        self,
        *,
        job_id: str,
        new_mode: Literal["mock", "live"],
        new_fault_injection: FaultInjectionMode,
        completed_count: int | None = None,
    ) -> BatchJobRecord:
        now_iso = _utc_iso(datetime.now(UTC))
        with self.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s)", (_BATCH_JOB_LOCK_KEY,)
            )
            cur.execute(
                "SELECT job_id FROM batch_jobs "
                "WHERE status IN ('QUEUED', 'RUNNING') LIMIT 1"
            )
            active = cur.fetchone()
            if active is not None:
                raise JobAlreadyRunningError(str(active["job_id"]))

            set_parts: list[sql.Composable] = [
                sql.SQL("status = 'RUNNING'"),
                sql.SQL("mode = %s"),
                sql.SQL("fault_injection = %s"),
                sql.SQL("consecutive_llm_errors = 0"),
                sql.SQL("aborted_at_case_id = NULL"),
                sql.SQL("abort_reason = NULL"),
                sql.SQL("error_message = NULL"),
                sql.SQL("finished_at_utc = NULL"),
                sql.SQL("resume_count = resume_count + 1"),
                sql.SQL("updated_at_utc = %s"),
            ]
            params: list[Any] = [new_mode, new_fault_injection, now_iso]
            if completed_count is not None:
                set_parts.append(sql.SQL("completed_count = %s"))
                params.append(completed_count)
            params.append(job_id)

            query = (
                sql.SQL("UPDATE batch_jobs SET ")
                + sql.SQL(", ").join(set_parts)
                + sql.SQL(
                    " WHERE job_id = %s AND status IN ('ABORTED', 'CANCELLED') "
                    "RETURNING *"
                )
            )
            cur.execute(query, params)
            row = cur.fetchone()
            if row is None:
                raise BatchJobStateConflictError(
                    f"任务 {job_id} 当前状态不允许断点续跑"
                )
        return _row_to_batch_job(row)
