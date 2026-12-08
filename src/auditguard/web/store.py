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
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, TypeAdapter

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
)

__all__ = [
    "AuditEventRecord",
    "ClaimDetailData",
    "ClaimProjection",
    "WorkbenchStore",
]

SCHEMA_VERSION = "1"
_REQUIRED_TABLES = frozenset({"meta", "claims_projection", "audit_events"})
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

_CREATE_INDEXES: tuple[str, ...] = (
    "CREATE INDEX idx_claims_status ON claims_projection(effective_status)",
    "CREATE INDEX idx_claims_employee ON claims_projection(employee_id)",
    "CREATE INDEX idx_claims_last_event ON claims_projection(last_event_at)",
    "CREATE INDEX idx_events_claim ON audit_events(claim_id, seq)",
    "CREATE INDEX idx_events_type ON audit_events(event_type)",
    "CREATE INDEX idx_events_logged ON audit_events(logged_at)",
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
    """审计事件（JSONL 原始条目 + 其在账本中的顺序号）。"""

    seq: int
    entry: AuditDecisionLogEntry | HumanOverrideRecord


@dataclass(frozen=True)
class ClaimDetailData:
    """单据全貌：聚合投影 + 按账本顺序的全部事件。"""

    projection: ClaimProjection
    events: tuple[AuditEventRecord, ...]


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

    def __init__(self, *, db_path: Path | str, log_path: Path | str) -> None:
        self._db_path = Path(db_path)
        self._log_path = Path(log_path)
        self._lock = threading.RLock()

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
                conn.execute("DROP TABLE IF EXISTS claims_projection")
                conn.execute("DROP TABLE IF EXISTS audit_events")
                conn.execute("DROP TABLE IF EXISTS meta")
                conn.execute(_CREATE_META)
                conn.execute(_CREATE_CLAIMS)
                conn.execute(_CREATE_EVENTS)
                for statement in _CREATE_INDEXES:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def _rebuild(self, conn: sqlite3.Connection, fingerprint: str) -> None:
        entries = AuditLogger(self._log_path).read_entries(ignore_corrupted=True)
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM claims_projection")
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
                    conn, claim_id, aggregates[claim_id], now_iso
                )

            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) "
                "VALUES ('source_fingerprint', ?)",
                (fingerprint,),
            )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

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
                # D3：JSONL 不含 raw_claim，以下快照列在重建时一律为 NULL。
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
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

        events = tuple(
            AuditEventRecord(
                seq=int(event_row["seq"]),
                entry=_LOG_ADAPTER.validate_json(event_row["entry_json"]),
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
        from_time: datetime | None = None,
        to_time: datetime | None = None,
    ) -> tuple[tuple[AuditEventRecord, ...], int]:
        """按条件分页查询审计黑匣子事件（按账本顺序倒序）。"""
        with self._lock:
            self._sync_unlocked()

            where: list[str] = []
            params: list[Any] = []
            if event_type:
                where.append("event_type = ?")
                params.append(event_type)
            if claim_id:
                where.append("claim_id = ?")
                params.append(claim_id)
            if employee_id:
                where.append("employee_id = ?")
                params.append(employee_id)
            if approver_id:
                where.append("approver_id = ?")
                params.append(approver_id)
            if from_time is not None:
                where.append("logged_at >= ?")
                params.append(_utc_iso(from_time))
            if to_time is not None:
                where.append("logged_at <= ?")
                params.append(_utc_iso(to_time))

            where_sql = f" WHERE {' AND '.join(where)}" if where else ""
            conn = self._connect()
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) AS count FROM audit_events{where_sql}",
                    params,
                ).fetchone()["count"]
                rows = conn.execute(
                    f"SELECT seq, entry_json FROM audit_events{where_sql} "
                    "ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (*params, page_size, (page - 1) * page_size),
                ).fetchall()
            finally:
                conn.close()

        records = tuple(
            AuditEventRecord(
                seq=int(row["seq"]),
                entry=_LOG_ADAPTER.validate_json(row["entry_json"]),
            )
            for row in rows
        )
        return records, int(total)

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
