"""
AuditGuard SQLite WAL 只读索引层

双轨协同模型：
- ``logs/audit.jsonl`` 是唯一真值源（Append-only 法律账本）；
- ``logs/workbench.db`` 是可由 JSONL 确定性全量重建的只读投影。

同步策略：以 ``(size, mtime_ns)`` 文件指纹判断是否需要重建；重建过程在
``BEGIN IMMEDIATE`` 事务内完成，配合进程内 ``threading.RLock`` 与
``PRAGMA busy_timeout=5000``，避免并发读写锁冲突。所有金额列以 ``TEXT``
存储，杜绝 SQLite REAL 浮点误差。

聚合规则：
- 按 JSONL 顺序归并同一 ``claim_id``；
- 一旦出现 ``HUMAN_OVERRIDE`` 即锁定终态（``OVERRIDDEN_APPROVED/REJECTED``），
  后续事件不再改变终态，但 ``etag`` 始终取最后事件的 ``event_id``；
- ``has_system_fallback`` 匹配任意 ``SYSTEM_FALLBACK:*``；
- ``has_infra_llm_error`` 严格匹配 ``SYSTEM_FALLBACK:LLM_ERROR``。
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, TypeAdapter, ValidationError

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
)
from auditguard.schemas import ExpenseClaim
from auditguard.web.eval_schemas import BatchJobStatus, FaultInjectionMode

__all__ = [
    "AuditEventRecord",
    "BatchJobRecord",
    "BatchJobStateConflictError",
    "ClaimDetailData",
    "ClaimProjection",
    "IdempotencyBeginResult",
    "JobAlreadyRunningError",
    "RebuildIndexStats",
    "WorkbenchStore",
]

SCHEMA_VERSION = "4"
_V2_BASE_TABLES = frozenset(
    {
        "meta",
        "claims_projection",
        "audit_events",
        "claim_snapshots",
        "idempotency_keys",
    }
)
_V3_BASE_TABLES = _V2_BASE_TABLES | frozenset({"batch_jobs"})
_REQUIRED_TABLES = _V3_BASE_TABLES | frozenset({"audit_event_policy_refs"})
_WAL_RETRY_BUDGET_SECONDS = 5.0

RULE_ORDER: tuple[str, ...] = ("RULE_0", "RULE_A", "RULE_B", "RULE_C")
RULE_BITS: dict[str, int] = {
    "RULE_0": 1,
    "RULE_A": 2,
    "RULE_B": 4,
    "RULE_C": 8,
}

_LOG_ADAPTER: TypeAdapter[AuditDecisionLogEntry | HumanOverrideRecord] = TypeAdapter(
    Annotated[
        AuditDecisionLogEntry | HumanOverrideRecord,
        Field(discriminator="event_type"),
    ]
)

_CREATE_META = """
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

_CREATE_CLAIMS = """
CREATE TABLE claims_projection (
    claim_id TEXT PRIMARY KEY,
    employee_id TEXT,
    effective_status TEXT NOT NULL,
    has_system_fallback INTEGER NOT NULL,
    has_infra_llm_error INTEGER NOT NULL,
    rule_mask INTEGER NOT NULL,
    rule_ids_json TEXT NOT NULL,
    policy_refs_json TEXT NOT NULL,
    max_amount_diff TEXT,
    event_count INTEGER NOT NULL,
    first_event_at TEXT,
    last_event_at TEXT,
    etag TEXT NOT NULL,
    raw_claim_json TEXT,
    amount TEXT,
    merchant TEXT,
    reason TEXT,
    category TEXT,
    city TEXT,
    claim_date TEXT,
    nights INTEGER,
    employee_level TEXT,
    updated_at TEXT NOT NULL
)
"""

_CREATE_EVENTS = """
CREATE TABLE audit_events (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    employee_id TEXT,
    approver_id TEXT,
    logged_at TEXT NOT NULL,
    entry_json TEXT NOT NULL
)
"""

_CREATE_CLAIM_SNAPSHOTS = """
CREATE TABLE claim_snapshots (
    claim_id TEXT PRIMARY KEY,
    raw_claim_json TEXT NOT NULL,
    amount TEXT,
    merchant TEXT,
    reason TEXT,
    category TEXT,
    city TEXT,
    claim_date TEXT,
    nights INTEGER,
    employee_level TEXT,
    updated_at TEXT NOT NULL
)
"""

_CREATE_IDEMPOTENCY = """
CREATE TABLE idempotency_keys (
    idempotency_key TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    status_code INTEGER,
    response_json TEXT,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY (idempotency_key, endpoint)
)
"""

_CREATE_BATCH_JOBS = """
CREATE TABLE IF NOT EXISTS batch_jobs (
    job_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    fault_injection TEXT NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    checkpoint_schema_version INTEGER NOT NULL,
    planned_count INTEGER NOT NULL,
    completed_count INTEGER NOT NULL,
    consecutive_llm_errors INTEGER NOT NULL,
    aborted_at_case_id TEXT,
    abort_reason TEXT,
    resume_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_json TEXT NOT NULL,
    latest_metrics_json TEXT,
    report_id TEXT,
    error_message TEXT,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    finished_at_utc TEXT
)
"""

_CREATE_EVENT_POLICY_REFS = """
CREATE TABLE IF NOT EXISTS audit_event_policy_refs (
    event_id TEXT NOT NULL,
    policy_ref TEXT NOT NULL,
    PRIMARY KEY (event_id, policy_ref)
)
"""

_CREATE_EVENT_POLICY_REFS_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_audit_event_policy_refs_ref "
    "ON audit_event_policy_refs(policy_ref)"
)

_CREATE_EVENTS_EMPLOYEE_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_audit_events_employee_id "
    "ON audit_events(employee_id)"
)

_CREATE_EVENTS_APPROVER_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_audit_events_approver_id "
    "ON audit_events(approver_id)"
)

_CREATE_BATCH_JOBS_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_batch_jobs_status_created "
    "ON batch_jobs(status, created_at_utc DESC)"
)

_CREATE_INDEXES: tuple[str, ...] = (
    "CREATE INDEX idx_claims_status ON claims_projection(effective_status)",
    "CREATE INDEX idx_claims_employee ON claims_projection(employee_id)",
    "CREATE INDEX idx_claims_emp_date ON claims_projection(employee_id, claim_date)",
    "CREATE INDEX idx_claims_last_event ON claims_projection(last_event_at)",
    "CREATE INDEX idx_events_claim ON audit_events(claim_id, seq)",
    "CREATE INDEX idx_events_type ON audit_events(event_type)",
    "CREATE INDEX idx_events_logged ON audit_events(logged_at)",
    _CREATE_EVENTS_EMPLOYEE_INDEX,
    _CREATE_EVENTS_APPROVER_INDEX,
    _CREATE_EVENT_POLICY_REFS_INDEX,
    _CREATE_BATCH_JOBS_INDEX,
)


@dataclass(frozen=True)
class ClaimProjection:
    """单个 claim_id 的聚合读模型（金额保持 Decimal）。"""

    claim_id: str
    employee_id: str | None
    effective_status: str
    has_system_fallback: bool
    has_infra_llm_error: bool
    rule_ids: tuple[str, ...]
    policy_refs: tuple[str, ...]
    max_amount_diff: Decimal | None
    event_count: int
    first_event_at: datetime | None
    last_event_at: datetime | None
    etag: str
    raw_claim_snapshot: dict[str, Any] | None
    amount: Decimal | None
    merchant: str | None
    reason: str | None
    category: str | None
    city: str | None
    claim_date: date | None
    nights: int | None
    employee_level: str | None


@dataclass(frozen=True)
class AuditEventRecord:
    """审计事件（JSONL 原始条目 + 其在账本中的顺序号 + 可选快照事由）。"""

    seq: int
    entry: AuditDecisionLogEntry | HumanOverrideRecord
    claim_reason: str | None = None


@dataclass(frozen=True)
class RebuildIndexStats:
    """SQLite 投影索引重建统计摘要。"""

    valid_events: int
    deduped_events: int
    corrupted_lines: int
    projected_claims: int
    log_path: str
    db_path: str


@dataclass(frozen=True)
class ClaimDetailData:
    """单据全貌：聚合投影 + 按账本顺序的全部事件。"""

    projection: ClaimProjection
    events: tuple[AuditEventRecord, ...]


class JobAlreadyRunningError(RuntimeError):
    """已有处于 QUEUED 或 RUNNING 状态的活跃批量评测任务（单活冲突）。"""

    def __init__(self, active_job_id: str) -> None:
        super().__init__(f"已有活跃批量评测任务运行中: {active_job_id}")
        self.active_job_id = active_job_id


class BatchJobStateConflictError(RuntimeError):
    """批量评测任务原子 CAS 状态翻转失败（状态不满足前置条件或任务不存在）。"""


@dataclass(frozen=True)
class BatchJobRecord:
    """SQLite ``batch_jobs`` 持久化记录快照。"""

    job_id: str
    status: BatchJobStatus
    mode: Literal["mock", "live"]
    fault_injection: FaultInjectionMode
    dataset_sha256: str
    checkpoint_schema_version: int
    planned_count: int
    completed_count: int
    consecutive_llm_errors: int
    aborted_at_case_id: str | None
    abort_reason: str | None
    resume_count: int
    checkpoint_json: str
    latest_metrics_json: str | None
    report_id: str | None
    error_message: str | None
    created_at_utc: str
    updated_at_utc: str
    finished_at_utc: str | None


@dataclass(frozen=True)
class IdempotencyBeginResult:
    """幂等键原子占位结果。"""

    state: Literal["ACQUIRED", "REPLAY", "IN_PROGRESS", "PAYLOAD_MISMATCH"]
    status_code: int | None = None
    response_json: str | None = None


@dataclass
class _ClaimAggregate:
    """重建期间的单 claim 聚合累加器（内部可变）。"""

    employee_id: str | None = None
    effective_status: str | None = None
    override_locked: bool = False
    has_system_fallback: bool = False
    has_infra_llm_error: bool = False
    rule_ids: set[str] = field(default_factory=set)
    policy_refs: list[str] = field(default_factory=list)
    max_amount_diff: Decimal | None = None
    event_count: int = 0
    first_event_at: datetime | None = None
    last_event_at: datetime | None = None
    etag: str = ""


class WorkbenchStore:
    """JSONL → SQLite WAL 只读投影，线程安全、可确定性重建。"""

    def __init__(
        self,
        *,
        db_path: Path | str,
        log_path: Path | str,
        recover_zombies: bool = True,
    ) -> None:
        self._db_path = Path(db_path)
        self._log_path = Path(log_path)
        self._lock = threading.RLock()
        if recover_zombies and self._db_path.exists():
            try:
                self.recover_zombie_batch_jobs()
            except sqlite3.DatabaseError:
                # 若数据库损坏，留待后续 sync() 走标准自愈重建路径。
                pass

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def log_path(self) -> Path:
        return self._log_path

    # ──────────────────────────────────────────
    # 同步与重建
    # ──────────────────────────────────────────

    def sync(self) -> None:
        """按 JSONL 指纹同步投影（幂等、可重复调用）。"""
        with self._lock:
            self._sync_unlocked()

    def rebuild_index_only(self) -> RebuildIndexStats:
        """
        独立原位重建可重建投影表（``claims_projection`` / ``audit_events`` /
        ``audit_event_policy_refs``），原封不动保留 ``claim_snapshots``、
        ``idempotency_keys`` 与 ``batch_jobs``。
        """
        with self._lock:
            # 探测账本可读性：不存在返回 0，目录或权限拒绝立即抛出 OSError。
            AuditLogger(self._log_path).get_snapshot_size()
            fingerprint = self._compute_fingerprint()
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                return self._rebuild(conn, fingerprint)
            finally:
                conn.close()

    def get_corrupted_line_count(self) -> int:
        """返回最近一次同步/重建隔离的 JSONL 坏行数。"""
        with self._lock:
            self._sync_unlocked()
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'corrupted_line_count'"
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return 0
        try:
            return max(0, int(row["value"]))
        except (TypeError, ValueError):
            return 0

    def get_claim_export_meta(self) -> dict[str, tuple[str | None, str | None]]:
        """
        安全读取 ``claim_snapshots`` 中的 ``(amount, reason)`` 映射，
        供流式导出按 ``claim_id`` 补全金额与报销事由；无快照或库未初始化时返回空映射。
        """
        with self._lock:
            if not self._db_path.exists():
                return {}
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                rows = conn.execute(
                    "SELECT claim_id, amount, reason, raw_claim_json "
                    "FROM claim_snapshots"
                ).fetchall()
            except sqlite3.DatabaseError:
                return {}
            finally:
                conn.close()

        result: dict[str, tuple[str | None, str | None]] = {}
        for row in rows:
            claim_id = str(row["claim_id"])
            amount = _resolve_snapshot_amount(row["amount"], row["raw_claim_json"])
            reason = _resolve_snapshot_reason(row["reason"], row["raw_claim_json"])
            result[claim_id] = (amount, reason)
        return result

    def _sync_unlocked(self) -> None:
        fingerprint = self._compute_fingerprint()
        try:
            self._sync_once(fingerprint)
        except sqlite3.OperationalError:
            # 锁竞争等运行期错误：投影可能正被其他连接使用，绝不销毁。
            raise
        except sqlite3.DatabaseError:
            # 投影库损坏/半截（读模型可全量重建）：丢弃后重建一次。
            self._discard_projection()
            self._sync_once(fingerprint)

    def _sync_once(self, fingerprint: str) -> None:
        conn = self._connect()
        try:
            self._ensure_schema(conn)
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'source_fingerprint'"
            ).fetchone()
            if row is not None and row["value"] == fingerprint:
                return
            self._rebuild(conn, fingerprint)
        finally:
            conn.close()

    def _discard_projection(self) -> None:
        """删除损坏的投影库（含 WAL/SHM 边车文件），由下一次同步重建。"""
        for suffix in ("-wal", "-shm", ""):
            try:
                Path(f"{self._db_path}{suffix}").unlink(missing_ok=True)
            except OSError:
                continue

    def _compute_fingerprint(self) -> str:
        try:
            stat = self._log_path.stat()
            size = stat.st_size
            mtime_ns = stat.st_mtime_ns
        except FileNotFoundError:
            size = 0
            mtime_ns = 0
        return f"{self._log_path.resolve()}|{size}|{mtime_ns}"

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            # busy_timeout 必须先于 WAL 切换设置，否则建库竞态时该语句
            # 会绕过 busy handler 立即抛 "database is locked"。
            conn.execute("PRAGMA busy_timeout=5000")
            _enable_wal(conn)
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _schema_is_current(conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
            if row is None or row["value"] != SCHEMA_VERSION:
                return False
            tables = {
                item["name"]
                for item in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        except sqlite3.DatabaseError:
            return False
        return _REQUIRED_TABLES <= tables

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        if self._schema_is_current(conn):
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            if not self._schema_is_current(conn):
                existing_tables = {
                    item["name"]
                    for item in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
                version_row = (
                    conn.execute(
                        "SELECT value FROM meta WHERE key = 'schema_version'"
                    ).fetchone()
                    if "meta" in existing_tables
                    else None
                )
                version_value = (
                    str(version_row["value"]) if version_row is not None else None
                )
                can_migrate_v2 = (
                    version_value == "2" and _V2_BASE_TABLES <= existing_tables
                )
                can_migrate_v3 = (
                    version_value == "3" and _V3_BASE_TABLES <= existing_tables
                )
                if can_migrate_v2 or can_migrate_v3:
                    # 严守 [红线 11]：v2 -> v3 -> v4 / v3 -> v4 原位增量迁移，
                    # 严禁 DROP 既有不可重建表（claim_snapshots / idempotency_keys / batch_jobs）。
                    if can_migrate_v2:
                        conn.execute(_CREATE_BATCH_JOBS)
                        conn.execute(_CREATE_BATCH_JOBS_INDEX)
                    conn.execute(_CREATE_EVENT_POLICY_REFS)
                    conn.execute(_CREATE_EVENT_POLICY_REFS_INDEX)
                    conn.execute(_CREATE_EVENTS_EMPLOYEE_INDEX)
                    conn.execute(_CREATE_EVENTS_APPROVER_INDEX)
                    self._backfill_event_policy_refs(conn)
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) "
                        "VALUES ('corrupted_line_count', '0')"
                    )
                    has_nonempty_log = False
                    try:
                        has_nonempty_log = (
                            self._log_path.is_file()
                            and self._log_path.stat().st_size > 0
                        )
                    except OSError:
                        has_nonempty_log = False
                    if has_nonempty_log:
                        conn.execute(
                            "DELETE FROM meta WHERE key = 'source_fingerprint'"
                        )
                    conn.execute(
                        "UPDATE meta SET value = ? WHERE key = 'schema_version'",
                        (SCHEMA_VERSION,),
                    )
                else:
                    conn.execute("DROP TABLE IF EXISTS audit_event_policy_refs")
                    conn.execute("DROP TABLE IF EXISTS claims_projection")
                    conn.execute("DROP TABLE IF EXISTS audit_events")
                    conn.execute("DROP TABLE IF EXISTS claim_snapshots")
                    conn.execute("DROP TABLE IF EXISTS idempotency_keys")
                    conn.execute("DROP TABLE IF EXISTS batch_jobs")
                    conn.execute("DROP TABLE IF EXISTS meta")
                    conn.execute(_CREATE_META)
                    conn.execute(_CREATE_CLAIMS)
                    conn.execute(_CREATE_EVENTS)
                    conn.execute(_CREATE_EVENT_POLICY_REFS)
                    conn.execute(_CREATE_CLAIM_SNAPSHOTS)
                    conn.execute(_CREATE_IDEMPOTENCY)
                    conn.execute(_CREATE_BATCH_JOBS)
                    for statement in _CREATE_INDEXES:
                        conn.execute(statement)
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?)",
                        (SCHEMA_VERSION,),
                    )
                    conn.execute(
                        "INSERT INTO meta(key, value) "
                        "VALUES ('corrupted_line_count', '0')"
                    )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    @staticmethod
    def _backfill_event_policy_refs(conn: sqlite3.Connection) -> None:
        """从既有 ``audit_events.entry_json`` 原位回填 ``audit_event_policy_refs``。"""
        rows = conn.execute(
            "SELECT event_id, entry_json FROM audit_events"
        ).fetchall()
        for row in rows:
            try:
                entry = _LOG_ADAPTER.validate_json(row["entry_json"])
            except (ValidationError, ValueError):
                continue
            for policy_ref in _extract_entry_policy_refs(entry):
                conn.execute(
                    "INSERT OR IGNORE INTO audit_event_policy_refs("
                    "event_id, policy_ref) VALUES (?, ?)",
                    (row["event_id"], policy_ref),
                )

    def _rebuild(
        self, conn: sqlite3.Connection, fingerprint: str
    ) -> RebuildIndexStats:
        entries, corrupted_lines = AuditLogger(
            self._log_path
        ).read_entries_with_stats(ignore_corrupted=True)
        conn.execute("BEGIN IMMEDIATE")
        try:
            snapshot_rows = conn.execute("SELECT * FROM claim_snapshots").fetchall()
            snapshots: dict[str, sqlite3.Row] = {
                row["claim_id"]: row for row in snapshot_rows
            }

            conn.execute("DELETE FROM claims_projection")
            conn.execute("DELETE FROM audit_event_policy_refs")
            conn.execute("DELETE FROM audit_events")

            aggregates: dict[str, _ClaimAggregate] = {}
            seen_event_ids: set[str] = set()
            for seq, entry in enumerate(entries):
                # 语义重复行（如日志被整体复制追加）：只保留首次出现。
                # 否则 audit_events.event_id 的 UNIQUE 约束会让全量重建
                # 永久失败，所有读接口持续 500。
                if entry.event_id in seen_event_ids:
                    continue
                seen_event_ids.add(entry.event_id)
                self._insert_event(conn, seq, entry)
                self._aggregate(aggregates, entry)

            now_iso = _utc_iso(datetime.now(UTC))
            for claim_id in sorted(aggregates):
                self._insert_projection(
                    conn,
                    claim_id,
                    aggregates[claim_id],
                    now_iso,
                    snapshot=snapshots.get(claim_id),
                )

            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) "
                "VALUES ('source_fingerprint', ?)",
                (fingerprint,),
            )
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) "
                "VALUES ('corrupted_line_count', ?)",
                (str(corrupted_lines),),
            )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return RebuildIndexStats(
            valid_events=len(entries),
            deduped_events=len(seen_event_ids),
            corrupted_lines=corrupted_lines,
            projected_claims=len(aggregates),
            log_path=str(self._log_path),
            db_path=str(self._db_path),
        )

    @staticmethod
    def _insert_event(
        conn: sqlite3.Connection,
        seq: int,
        entry: AuditDecisionLogEntry | HumanOverrideRecord,
    ) -> None:
        entry_json = json.dumps(
            entry.model_dump(mode="json"),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        # 清洗孤立代理字符：历史日志可能含非法 UTF-16（如 FS-02 的 \ud800），
        # 直接写入 SQLite TEXT 或 JSON 响应会在 UTF-8 编码时崩溃。
        entry_json = entry_json.encode("utf-8", errors="replace").decode("utf-8")
        if isinstance(entry, AuditDecisionLogEntry):
            employee_id: str | None = entry.employee_id
            approver_id: str | None = None
        else:
            employee_id = None
            approver_id = entry.approver_id

        conn.execute(
            "INSERT INTO audit_events("
            "seq, event_id, event_type, claim_id, employee_id, approver_id, "
            "logged_at, entry_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                seq,
                entry.event_id,
                entry.event_type,
                entry.claim_id,
                employee_id,
                approver_id,
                _utc_iso(entry.logged_at),
                entry_json,
            ),
        )
        for policy_ref in _extract_entry_policy_refs(entry):
            conn.execute(
                "INSERT OR IGNORE INTO audit_event_policy_refs("
                "event_id, policy_ref) VALUES (?, ?)",
                (entry.event_id, policy_ref),
            )

    @staticmethod
    def _aggregate(
        aggregates: dict[str, _ClaimAggregate],
        entry: AuditDecisionLogEntry | HumanOverrideRecord,
    ) -> None:
        aggregate = aggregates.get(entry.claim_id)
        if aggregate is None:
            aggregate = _ClaimAggregate()
            aggregates[entry.claim_id] = aggregate

        aggregate.event_count += 1
        if aggregate.first_event_at is None:
            aggregate.first_event_at = entry.logged_at
        aggregate.last_event_at = entry.logged_at
        aggregate.etag = entry.event_id

        if isinstance(entry, AuditDecisionLogEntry):
            if entry.employee_id and not aggregate.employee_id:
                aggregate.employee_id = entry.employee_id
            if not aggregate.override_locked:
                aggregate.effective_status = entry.status
            for alert in entry.alerts:
                aggregate.rule_ids.add(alert.rule_id)
                if alert.policy_ref not in aggregate.policy_refs:
                    aggregate.policy_refs.append(alert.policy_ref)
                if alert.policy_ref.startswith("SYSTEM_FALLBACK:"):
                    aggregate.has_system_fallback = True
                if alert.policy_ref == "SYSTEM_FALLBACK:LLM_ERROR":
                    aggregate.has_infra_llm_error = True
                if (
                    aggregate.max_amount_diff is None
                    or alert.amount_diff > aggregate.max_amount_diff
                ):
                    aggregate.max_amount_diff = alert.amount_diff
        else:
            aggregate.override_locked = True
            aggregate.effective_status = (
                "OVERRIDDEN_APPROVED"
                if entry.decision == "APPROVE"
                else "OVERRIDDEN_REJECTED"
            )

    @staticmethod
    def _insert_projection(
        conn: sqlite3.Connection,
        claim_id: str,
        aggregate: _ClaimAggregate,
        now_iso: str,
        *,
        snapshot: sqlite3.Row | None = None,
    ) -> None:
        ordered_rules = tuple(
            rule for rule in RULE_ORDER if rule in aggregate.rule_ids
        )
        rule_mask = sum(RULE_BITS[rule] for rule in ordered_rules)
        effective_status = aggregate.effective_status or "NEEDS_HUMAN_REVIEW"

        conn.execute(
            "INSERT INTO claims_projection("
            "claim_id, employee_id, effective_status, has_system_fallback, "
            "has_infra_llm_error, rule_mask, rule_ids_json, policy_refs_json, "
            "max_amount_diff, event_count, first_event_at, last_event_at, etag, "
            "raw_claim_json, amount, merchant, reason, category, city, claim_date, "
            "nights, employee_level, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                claim_id,
                aggregate.employee_id,
                effective_status,
                int(aggregate.has_system_fallback),
                int(aggregate.has_infra_llm_error),
                rule_mask,
                json.dumps(list(ordered_rules), ensure_ascii=False),
                json.dumps(aggregate.policy_refs, ensure_ascii=False),
                (
                    str(aggregate.max_amount_diff)
                    if aggregate.max_amount_diff is not None
                    else None
                ),
                aggregate.event_count,
                (
                    _utc_iso(aggregate.first_event_at)
                    if aggregate.first_event_at is not None
                    else None
                ),
                (
                    _utc_iso(aggregate.last_event_at)
                    if aggregate.last_event_at is not None
                    else None
                ),
                aggregate.etag,
                snapshot["raw_claim_json"] if snapshot is not None else None,
                snapshot["amount"] if snapshot is not None else None,
                snapshot["merchant"] if snapshot is not None else None,
                snapshot["reason"] if snapshot is not None else None,
                snapshot["category"] if snapshot is not None else None,
                snapshot["city"] if snapshot is not None else None,
                snapshot["claim_date"] if snapshot is not None else None,
                snapshot["nights"] if snapshot is not None else None,
                snapshot["employee_level"] if snapshot is not None else None,
                now_iso,
            ),
        )

    # ──────────────────────────────────────────
    # 查询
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
        """分页查询单据投影，返回 (items, total, pending_review_count)。"""
        with self._lock:
            self._sync_unlocked()

            where: list[str] = []
            params: list[Any] = []

            if effective_status and effective_status != "ALL":
                where.append("effective_status = ?")
                params.append(effective_status)
            if rule_id:
                where.append("(rule_mask & ?) != 0")
                params.append(RULE_BITS[rule_id])
            if has_fallback is not None:
                where.append("has_system_fallback = ?")
                params.append(1 if has_fallback else 0)
            if q:
                pattern = f"%{_escape_like(q)}%"
                where.append(
                    "(claim_id LIKE ? ESCAPE '\\' "
                    "OR IFNULL(employee_id, '') LIKE ? ESCAPE '\\' "
                    "OR IFNULL(merchant, '') LIKE ? ESCAPE '\\')"
                )
                params.extend((pattern, pattern, pattern))

            where_sql = f" WHERE {' AND '.join(where)}" if where else ""
            conn = self._connect()
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) AS count FROM claims_projection{where_sql}",
                    params,
                ).fetchone()["count"]
                rows = conn.execute(
                    f"SELECT * FROM claims_projection{where_sql} "
                    "ORDER BY last_event_at DESC, claim_id DESC LIMIT ? OFFSET ?",
                    (*params, page_size, (page - 1) * page_size),
                ).fetchall()
                pending = conn.execute(
                    "SELECT COUNT(*) AS count FROM claims_projection "
                    "WHERE effective_status = 'NEEDS_HUMAN_REVIEW'"
                ).fetchone()["count"]
            finally:
                conn.close()

        items = tuple(_row_to_projection(row) for row in rows)
        return items, int(total), int(pending)

    def get_claim(self, claim_id: str) -> ClaimDetailData | None:
        """按 claim_id 返回聚合投影与全部事件；不存在返回 None。"""
        with self._lock:
            self._sync_unlocked()
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM claims_projection WHERE claim_id = ?",
                    (claim_id,),
                ).fetchone()
                if row is None:
                    return None
                event_rows = conn.execute(
                    "SELECT seq, entry_json FROM audit_events "
                    "WHERE claim_id = ? ORDER BY seq ASC",
                    (claim_id,),
                ).fetchall()
            finally:
                conn.close()

        claim_reason = _resolve_snapshot_reason(
            row["reason"], row["raw_claim_json"]
        )
        events = tuple(
            AuditEventRecord(
                seq=int(event_row["seq"]),
                entry=_LOG_ADAPTER.validate_json(event_row["entry_json"]),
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
        """按条件分页查询审计黑匣子事件（按账本顺序倒序）。"""
        with self._lock:
            self._sync_unlocked()

            where: list[str] = []
            params: list[Any] = []
            if event_type:
                where.append("e.event_type = ?")
                params.append(event_type)
            if claim_id:
                where.append("e.claim_id = ?")
                params.append(claim_id)
            if employee_id:
                where.append("e.employee_id = ?")
                params.append(employee_id)
            if approver_id:
                where.append("e.approver_id = ?")
                params.append(approver_id)
            if policy_ref:
                where.append(
                    "EXISTS (SELECT 1 FROM audit_event_policy_refs pr "
                    "WHERE pr.event_id = e.event_id AND pr.policy_ref = ?)"
                )
                params.append(policy_ref)
            if from_time is not None:
                where.append("e.logged_at >= ?")
                params.append(_utc_iso(from_time))
            if to_time is not None:
                where.append("e.logged_at <= ?")
                params.append(_utc_iso(to_time))

            where_sql = f" WHERE {' AND '.join(where)}" if where else ""
            conn = self._connect()
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) AS count FROM audit_events e{where_sql}",
                    params,
                ).fetchone()["count"]
                rows = conn.execute(
                    "SELECT e.seq, e.entry_json, "
                    "cs.reason AS snapshot_reason, "
                    "cs.raw_claim_json AS snapshot_raw_json "
                    "FROM audit_events e "
                    "LEFT JOIN claim_snapshots cs ON cs.claim_id = e.claim_id"
                    f"{where_sql} "
                    "ORDER BY e.seq DESC LIMIT ? OFFSET ?",
                    (*params, page_size, (page - 1) * page_size),
                ).fetchall()
            finally:
                conn.close()

        records = tuple(
            AuditEventRecord(
                seq=int(row["seq"]),
                entry=_LOG_ADAPTER.validate_json(row["entry_json"]),
                claim_reason=_resolve_snapshot_reason(
                    row["snapshot_reason"], row["snapshot_raw_json"]
                ),
            )
            for row in rows
        )
        return records, int(total)

    # ──────────────────────────────────────────
    # Web 审单快照投影、Rule B 历史查询与幂等表
    # ──────────────────────────────────────────

    def record_claim_snapshot(
        self,
        *,
        claim_id: str,
        raw_claim_snapshot: dict[str, Any],
        claim: ExpenseClaim | None,
    ) -> None:
        """
        将 Web 提交的原始报销单快照与清洗后结构化字段写入 ``claim_snapshots``，
        并立即同步最新 ``audit.jsonl`` 投影，使 ``GET /api/v1/claims`` 立即可查。
        """
        raw_json = json.dumps(
            raw_claim_snapshot, ensure_ascii=False, separators=(",", ":")
        )
        raw_json = raw_json.encode("utf-8", errors="replace").decode("utf-8")
        now_iso = _utc_iso(datetime.now(UTC))

        amount_str = str(claim.amount) if claim is not None else None
        merchant = claim.merchant if claim is not None else None
        reason = claim.reason if claim is not None else None
        category = claim.category if claim is not None else None
        city = claim.city if claim is not None else None
        claim_date_str = claim.claim_date.isoformat() if claim is not None else None
        nights = claim.nights if claim is not None else None
        employee_level = claim.employee_level if claim is not None else None

        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "INSERT OR REPLACE INTO claim_snapshots("
                        "claim_id, raw_claim_json, amount, merchant, reason, "
                        "category, city, claim_date, nights, employee_level, updated_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    conn.execute(
                        "UPDATE claims_projection SET "
                        "raw_claim_json = ?, amount = ?, merchant = ?, reason = ?, "
                        "category = ?, city = ?, claim_date = ?, nights = ?, "
                        "employee_level = ?, updated_at = ? "
                        "WHERE claim_id = ?",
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
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
            self._sync_unlocked()

    def find_historical_claims(
        self,
        *,
        employee_id: str,
        claim_date: date,
        exclude_claim_id: str | None = None,
        window_days: int = 2,
    ) -> list[ExpenseClaim]:
        """
        查询同一员工在 ``claim_date ± window_days`` 内的已落盘合法报销单，
        用于 Rule B 跨单拆单自动关联。
        """
        start_iso = (claim_date - timedelta(days=window_days)).isoformat()
        end_iso = (claim_date + timedelta(days=window_days)).isoformat()

        with self._lock:
            self._sync_unlocked()
            conn = self._connect()
            try:
                params: list[Any] = [employee_id, start_iso, end_iso]
                exclude_sql = ""
                if exclude_claim_id is not None:
                    exclude_sql = " AND claim_id != ?"
                    params.append(exclude_claim_id)
                rows = conn.execute(
                    "SELECT claim_id, employee_id, employee_level, amount, "
                    "claim_date, reason, merchant, category, city, nights "
                    "FROM claims_projection "
                    "WHERE employee_id = ? "
                    "AND claim_date IS NOT NULL "
                    "AND amount IS NOT NULL "
                    "AND merchant IS NOT NULL "
                    "AND reason IS NOT NULL "
                    "AND category IS NOT NULL "
                    "AND city IS NOT NULL "
                    "AND employee_level IS NOT NULL "
                    "AND claim_date BETWEEN ? AND ?"
                    f"{exclude_sql} "
                    "ORDER BY claim_date ASC, claim_id ASC",
                    params,
                ).fetchall()
            finally:
                conn.close()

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

    def cleanup_orphaned_in_progress_keys(self) -> None:
        """清理进程崩溃遗留的 IN_PROGRESS 幂等键行。"""
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "DELETE FROM idempotency_keys WHERE status = 'IN_PROGRESS'"
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    def begin_idempotency(
        self,
        *,
        key: str,
        endpoint: str,
        request_sha256: str,
        stale_ttl_seconds: float = 60.0,
    ) -> IdempotencyBeginResult:
        """
        原子占位幂等键：
        - 首次请求插入 ``IN_PROGRESS`` 并返回 ``ACQUIRED``；
        - 同键 + 同载荷 + ``COMPLETED`` 返回 ``REPLAY`` 与缓存响应；
        - 同键 + 异载荷返回 ``PAYLOAD_MISMATCH``；
        - 同键 + ``IN_PROGRESS`` 返回 ``IN_PROGRESS``。
        """
        now_iso = _utc_iso(datetime.now(UTC))
        now = datetime.now(UTC)
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT request_sha256, status, status_code, response_json, created_at_utc "
                        "FROM idempotency_keys "
                        "WHERE idempotency_key = ? AND endpoint = ?",
                        (key, endpoint),
                    ).fetchone()
                    if row is None:
                        conn.execute(
                            "INSERT INTO idempotency_keys("
                            "idempotency_key, endpoint, request_sha256, status, "
                            "status_code, response_json, created_at_utc"
                            ") VALUES (?, ?, ?, 'IN_PROGRESS', NULL, NULL, ?)",
                            (key, endpoint, request_sha256, now_iso),
                        )
                        conn.execute("COMMIT")
                        return IdempotencyBeginResult(state="ACQUIRED")

                    if row["status"] == "IN_PROGRESS":
                        created = datetime.fromisoformat(row["created_at_utc"])
                        if (now - created).total_seconds() > stale_ttl_seconds:
                            conn.execute(
                                "UPDATE idempotency_keys SET request_sha256 = ?, "
                                "status = 'IN_PROGRESS', status_code = NULL, "
                                "response_json = NULL, created_at_utc = ? "
                                "WHERE idempotency_key = ? AND endpoint = ?",
                                (request_sha256, now_iso, key, endpoint),
                            )
                            conn.execute("COMMIT")
                            return IdempotencyBeginResult(state="ACQUIRED")

                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

        if row["request_sha256"] != request_sha256:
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

    def complete_idempotency(
        self,
        *,
        key: str,
        endpoint: str,
        status_code: int,
        response_json: str,
    ) -> None:
        """将进行中的幂等键标记为 ``COMPLETED`` 并保存响应快照。"""
        safe_json = response_json.encode("utf-8", errors="replace").decode("utf-8")
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "UPDATE idempotency_keys "
                        "SET status = 'COMPLETED', status_code = ?, response_json = ? "
                        "WHERE idempotency_key = ? AND endpoint = ?",
                        (status_code, safe_json, key, endpoint),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    def abort_idempotency(self, *, key: str, endpoint: str) -> None:
        """执行未完成即异常退出时清理 ``IN_PROGRESS`` 占位，避免锁死后续重试。"""
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "DELETE FROM idempotency_keys "
                        "WHERE idempotency_key = ? AND endpoint = ? "
                        "AND status = 'IN_PROGRESS'",
                        (key, endpoint),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    # ──────────────────────────────────────────
    # 批量评测任务持久化（batch_jobs：原子 CAS 状态机 + 启动僵尸自愈）
    # ──────────────────────────────────────────

    def recover_zombie_batch_jobs(self) -> int:
        """
        启动自愈：扫描所有遗留 ``QUEUED``/``RUNNING`` 状态的批量评测任务，
        原子翻转为 ``ABORTED`` 并标记 ``abort_reason='SERVER_RESTARTED'``，
        防止进程意外强杀后永久锁死 409，并允许用户断点续跑。
        """
        now_iso = _utc_iso(datetime.now(UTC))
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    cursor = conn.execute(
                        "UPDATE batch_jobs "
                        "SET status = 'ABORTED', abort_reason = 'SERVER_RESTARTED', "
                        "updated_at_utc = ?, finished_at_utc = COALESCE(finished_at_utc, ?) "
                        "WHERE status IN ('QUEUED', 'RUNNING')",
                        (now_iso, now_iso),
                    )
                    recovered = int(cursor.rowcount)
                    conn.execute("COMMIT")
                    return recovered
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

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
        """
        单活校验 + 原子创建 ``QUEUED`` 批量评测任务：
        同一事务内若已存在 ``QUEUED``/``RUNNING`` 任务，立即抛出 ``JobAlreadyRunningError``。
        """
        now_iso = _utc_iso(datetime.now(UTC))
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    active = conn.execute(
                        "SELECT job_id FROM batch_jobs "
                        "WHERE status IN ('QUEUED', 'RUNNING') LIMIT 1"
                    ).fetchone()
                    if active is not None:
                        raise JobAlreadyRunningError(str(active["job_id"]))

                    conn.execute(
                        "INSERT INTO batch_jobs("
                        "job_id, status, mode, fault_injection, dataset_sha256, "
                        "checkpoint_schema_version, planned_count, completed_count, "
                        "consecutive_llm_errors, aborted_at_case_id, abort_reason, "
                        "resume_count, checkpoint_json, latest_metrics_json, report_id, "
                        "error_message, created_at_utc, updated_at_utc, finished_at_utc"
                        ") VALUES (?, 'QUEUED', ?, ?, ?, ?, ?, 0, 0, NULL, NULL, 0, ?, NULL, NULL, NULL, ?, ?, NULL)",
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
                    row = conn.execute(
                        "SELECT * FROM batch_jobs WHERE job_id = ?", (job_id,)
                    ).fetchone()
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
        assert row is not None
        return _row_to_batch_job(row)

    def get_batch_job(self, job_id: str) -> BatchJobRecord | None:
        """按 ``job_id`` 查询批量评测任务快照，不存在返回 ``None``。"""
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                row = conn.execute(
                    "SELECT * FROM batch_jobs WHERE job_id = ?", (job_id,)
                ).fetchone()
            finally:
                conn.close()
        return _row_to_batch_job(row) if row is not None else None

    def list_batch_jobs(self, *, limit: int = 50) -> tuple[BatchJobRecord, ...]:
        """按创建时间倒序返回近期批量评测任务。"""
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                rows = conn.execute(
                    "SELECT * FROM batch_jobs "
                    "ORDER BY created_at_utc DESC, job_id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            finally:
                conn.close()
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
        """
        原子 CAS 状态迁移：仅当当前状态命中 ``expected_statuses`` 且 ``rowcount == 1``
        时提交，杜绝并发双击 ``cancel``/``resume`` 造成状态倒退或双写。
        """
        if not expected_statuses:
            raise ValueError("expected_statuses 不能为空")
        now_iso = _utc_iso(datetime.now(UTC))
        placeholders = ", ".join("?" for _ in expected_statuses)

        set_clauses: list[str] = ["status = ?", "updated_at_utc = ?"]
        params: list[Any] = [new_status, now_iso]

        if aborted_at_case_id is not None:
            set_clauses.append("aborted_at_case_id = ?")
            params.append(aborted_at_case_id)
        if abort_reason is not None:
            set_clauses.append("abort_reason = ?")
            params.append(abort_reason)
        if report_id is not None:
            set_clauses.append("report_id = ?")
            params.append(report_id)
        if error_message is not None:
            set_clauses.append("error_message = ?")
            params.append(error_message)
        if latest_metrics_json is not None:
            set_clauses.append("latest_metrics_json = ?")
            params.append(latest_metrics_json)
        if completed_count is not None:
            set_clauses.append("completed_count = ?")
            params.append(completed_count)
        if consecutive_llm_errors is not None:
            set_clauses.append("consecutive_llm_errors = ?")
            params.append(consecutive_llm_errors)
        if finished:
            set_clauses.append("finished_at_utc = ?")
            params.append(now_iso)

        params.append(job_id)
        params.extend(expected_statuses)

        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    cursor = conn.execute(
                        f"UPDATE batch_jobs SET {', '.join(set_clauses)} "
                        f"WHERE job_id = ? AND status IN ({placeholders})",
                        params,
                    )
                    if cursor.rowcount != 1:
                        raise BatchJobStateConflictError(
                            f"任务 {job_id} 当前状态不允许迁移至 {new_status}"
                        )
                    row = conn.execute(
                        "SELECT * FROM batch_jobs WHERE job_id = ?", (job_id,)
                    ).fetchone()
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
        assert row is not None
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
        """逐题完成时原子落盘 Checkpoint 与滚动指标（仅允许处于 RUNNING 状态）。"""
        now_iso = _utc_iso(datetime.now(UTC))
        safe_checkpoint = checkpoint_json.encode("utf-8", errors="replace").decode(
            "utf-8"
        )
        safe_metrics = latest_metrics_json.encode("utf-8", errors="replace").decode(
            "utf-8"
        )
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    cursor = conn.execute(
                        "UPDATE batch_jobs SET "
                        "completed_count = ?, consecutive_llm_errors = ?, "
                        "checkpoint_json = ?, latest_metrics_json = ?, updated_at_utc = ? "
                        "WHERE job_id = ? AND status = 'RUNNING'",
                        (
                            completed_count,
                            consecutive_llm_errors,
                            safe_checkpoint,
                            safe_metrics,
                            now_iso,
                            job_id,
                        ),
                    )
                    if cursor.rowcount != 1:
                        raise BatchJobStateConflictError(
                            f"任务 {job_id} 不处于 RUNNING 状态，无法更新 Checkpoint"
                        )
                    row = conn.execute(
                        "SELECT * FROM batch_jobs WHERE job_id = ?", (job_id,)
                    ).fetchone()
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
        assert row is not None
        return _row_to_batch_job(row)

    def resume_batch_job_atomic(
        self,
        *,
        job_id: str,
        new_mode: Literal["mock", "live"],
        new_fault_injection: FaultInjectionMode,
        completed_count: int | None = None,
    ) -> BatchJobRecord:
        """
        原子断点续跑：同一事务内校验无其他活跃任务（单活约束）且目标任务处于
        ``ABORTED``/``CANCELLED``，原位翻转为 ``RUNNING``、重置连错计数、
        同步有效已完成题数并 ``resume_count += 1``。
        """
        now_iso = _utc_iso(datetime.now(UTC))
        with self._lock:
            conn = self._connect()
            try:
                self._ensure_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    active = conn.execute(
                        "SELECT job_id FROM batch_jobs "
                        "WHERE status IN ('QUEUED', 'RUNNING') LIMIT 1"
                    ).fetchone()
                    if active is not None:
                        raise JobAlreadyRunningError(str(active["job_id"]))

                    set_clauses = [
                        "status = 'RUNNING'",
                        "mode = ?",
                        "fault_injection = ?",
                        "consecutive_llm_errors = 0",
                        "aborted_at_case_id = NULL",
                        "abort_reason = NULL",
                        "error_message = NULL",
                        "finished_at_utc = NULL",
                        "resume_count = resume_count + 1",
                        "updated_at_utc = ?",
                    ]
                    params: list[Any] = [new_mode, new_fault_injection, now_iso]
                    if completed_count is not None:
                        set_clauses.append("completed_count = ?")
                        params.append(completed_count)
                    params.append(job_id)

                    cursor = conn.execute(
                        f"UPDATE batch_jobs SET {', '.join(set_clauses)} "
                        "WHERE job_id = ? AND status IN ('ABORTED', 'CANCELLED')",
                        params,
                    )
                    if cursor.rowcount != 1:
                        raise BatchJobStateConflictError(
                            f"任务 {job_id} 当前状态不允许断点续跑"
                        )
                    row = conn.execute(
                        "SELECT * FROM batch_jobs WHERE job_id = ?", (job_id,)
                    ).fetchone()
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
        assert row is not None
        return _row_to_batch_job(row)

    def close(self) -> None:
        """兼容显式关闭语义；当前实现每次操作独立连接，无需常驻句柄。"""
        return


# ──────────────────────────────────────────────
# 内部辅助
# ──────────────────────────────────────────────


def _enable_wal(conn: sqlite3.Connection) -> None:
    """
    启用 WAL，并对并发首次建库的 ``database is locked`` 做退避重试。

    SQLite 在死锁风险下不会调用 busy handler，``busy_timeout`` 救不了
    两个连接同时切换 journal_mode 的竞态；重试直到另一连接完成切换。
    预算耗尽后退回默认 journal（不影响正确性，后续连接会再次尝试 WAL）。
    """
    deadline = time.monotonic() + _WAL_RETRY_BUDGET_SECONDS
    delay = 0.01
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError:
            if time.monotonic() >= deadline:
                return
            time.sleep(delay)
            delay = min(delay * 2, 0.2)


def _utc_iso(value: datetime) -> str:
    """统一 UTC ISO 字符串（固定微秒位数，保证字典序等于时间序）。"""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("时间戳必须携带显式时区")
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _parse_utc(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value)


def _extract_entry_policy_refs(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
) -> tuple[str, ...]:
    """提取单条审计事件的全部去重制度条款引用（覆盖 AUDIT_DECISION 与 HUMAN_OVERRIDE）。"""
    seen: list[str] = []
    if isinstance(entry, AuditDecisionLogEntry):
        for alert in entry.alerts:
            if alert.policy_ref and alert.policy_ref not in seen:
                seen.append(alert.policy_ref)
    else:
        for ref in entry.original_policy_refs:
            if ref and ref not in seen:
                seen.append(ref)
    return tuple(seen)


def _resolve_snapshot_reason(
    reason_col: Any, raw_claim_json: Any
) -> str | None:
    """从 claim_snapshots.reason 提取报销事由，缺失时安全回退至 raw_claim_json.reason。"""
    if isinstance(reason_col, str) and reason_col:
        return reason_col
    if isinstance(raw_claim_json, str) and raw_claim_json:
        try:
            raw = json.loads(raw_claim_json)
        except json.JSONDecodeError:
            return None
        if isinstance(raw, dict):
            raw_reason = raw.get("reason")
            if isinstance(raw_reason, str) and raw_reason:
                return raw_reason
    return None


def _resolve_snapshot_amount(
    amount_col: Any, raw_claim_json: Any
) -> str | None:
    """从 claim_snapshots.amount 提取金额字符串，缺失时安全回退至 raw_claim_json.amount。"""
    if isinstance(amount_col, str) and amount_col:
        return amount_col
    if isinstance(raw_claim_json, str) and raw_claim_json:
        try:
            raw = json.loads(raw_claim_json)
        except json.JSONDecodeError:
            return None
        if isinstance(raw, dict):
            raw_amount = raw.get("amount")
            if isinstance(raw_amount, bool):
                return None
            if isinstance(raw_amount, (int, float)):
                return str(raw_amount)
            if isinstance(raw_amount, str) and raw_amount.strip():
                return raw_amount.strip()
    return None


def _escape_like(value: str) -> str:
    """转义 LIKE 通配符，防止 ``%`` / ``_`` 被当作检索元字符。"""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_to_projection(row: sqlite3.Row) -> ClaimProjection:
    return ClaimProjection(
        claim_id=row["claim_id"],
        employee_id=row["employee_id"],
        effective_status=row["effective_status"],
        has_system_fallback=bool(row["has_system_fallback"]),
        has_infra_llm_error=bool(row["has_infra_llm_error"]),
        rule_ids=tuple(json.loads(row["rule_ids_json"])),
        policy_refs=tuple(json.loads(row["policy_refs_json"])),
        max_amount_diff=(
            Decimal(row["max_amount_diff"])
            if row["max_amount_diff"] is not None
            else None
        ),
        event_count=int(row["event_count"]),
        first_event_at=_parse_utc(row["first_event_at"]),
        last_event_at=_parse_utc(row["last_event_at"]),
        etag=row["etag"],
        raw_claim_snapshot=(
            json.loads(row["raw_claim_json"]) if row["raw_claim_json"] else None
        ),
        amount=Decimal(row["amount"]) if row["amount"] is not None else None,
        merchant=row["merchant"],
        reason=row["reason"],
        category=row["category"],
        city=row["city"],
        claim_date=(
            date.fromisoformat(row["claim_date"]) if row["claim_date"] else None
        ),
        nights=int(row["nights"]) if row["nights"] is not None else None,
        employee_level=row["employee_level"],
    )


def _row_to_batch_job(row: sqlite3.Row) -> BatchJobRecord:
    return BatchJobRecord(
        job_id=str(row["job_id"]),
        status=row["status"],
        mode=row["mode"],
        fault_injection=row["fault_injection"],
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
