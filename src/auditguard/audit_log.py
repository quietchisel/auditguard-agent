"""
AuditGuard 结构化 JSONL 审计留痕与人工特批记录器

单向依赖 auditguard.schemas，提供：
- AuditLogger: 线程安全（threading.RLock）、支持半截坏行自愈与 fsync 刷盘的 Append-only JSONL 日志器
- 系统初审落盘（含 employee_id、policy_version、llm_called、steps_executed）
- 人工特批防抵赖留痕（禁空告警伪造、禁倒签、禁重复覆盖终态、禁自审自批并强制合并历史违规条款）
- 兼容 Windows UTF-8 BOM (utf-8-sig) 与单行损坏隔离的回放查询
"""

from __future__ import annotations

import json
import os
import threading
import weakref
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from auditguard.schemas import (
    AuditDecisionLogEntry,
    AuditResult,
    HumanOverrideRecord,
    LLMUsage,
    _ensure_utc_datetime,
)

__all__ = [
    "AuditDecisionLogEntry",
    "AuditLogRecord",
    "AuditLogger",
    "BackdatedOverrideTimestampError",
    "ClaimNotFoundForOverrideError",
    "HumanOverrideRecord",
    "InvalidClaimStateForOverrideError",
    "InvalidOverrideReasonError",
    "OverrideAlreadyExistsError",
    "SelfApprovalForbiddenError",
    "SnapshotReadStats",
    "StaleEtagError",
]


class ClaimNotFoundForOverrideError(ValueError):
    """目标报销单不存在，无法执行人工特批（映射 404 CLAIM_NOT_FOUND）。"""


class InvalidClaimStateForOverrideError(ValueError):
    """单据状态不允许人工特批（如 AUTO_PASS 或无告警，映射 409 INVALID_CLAIM_STATE_FOR_OVERRIDE）。"""


class OverrideAlreadyExistsError(ValueError):
    """守卫 ③：单据已存在人工终审记录，禁止重复覆盖（映射 409 OVERRIDE_ALREADY_EXISTS）。"""


class SelfApprovalForbiddenError(ValueError):
    """守卫 ④：提报员工与审批人一致，禁止自审自批（映射 403 SELF_APPROVAL_FORBIDDEN）。"""


class InvalidOverrideReasonError(ValueError):
    """特批理由不合法（< 4 非空白有效字符、含控制字符或纯数字/纯标点，映射 422 INVALID_OVERRIDE_REASON）。"""


class BackdatedOverrideTimestampError(ValueError):
    """守卫 ②：审批时间早于系统初审时间，禁止倒签（映射 422 BACKDATED_OVERRIDE_TIMESTAMP）。"""


class StaleEtagError(ValueError):
    """守卫 ⑤：单据最新事件 ETag 与请求期望值不一致，阻止并发新告警下不知情特批（映射 412 PRECONDITION_FAILED）。"""

@dataclass
class SnapshotReadStats:
    """快照流式扫描统计（由调用方传入并在迭代完成后读取）。"""

    corrupted_line_count: int = 0


AuditLogRecord = Annotated[
    AuditDecisionLogEntry | HumanOverrideRecord,
    Field(discriminator="event_type"),
]
_AUDIT_LOG_ADAPTER: TypeAdapter[AuditLogRecord] = TypeAdapter(AuditLogRecord)

class _PathLockBox:
    """带 __weakref__ 槽的 RLock 轻量包装，使临时日志路径锁随 AuditLogger GC 自动回收。"""

    __slots__ = ("__weakref__", "lock")

    def __init__(self) -> None:
        self.lock = threading.RLock()


_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, _PathLockBox] = (
    weakref.WeakValueDictionary()
)


def _get_path_lock_box(path: Path) -> _PathLockBox:
    """按规范化绝对路径获取进程内共享的 RLock 包装对象，防止跨实例并发写同一 JSONL 文件。"""
    key = os.path.normcase(str(path.resolve()))
    with _PATH_LOCKS_GUARD:
        box = _PATH_LOCKS.get(key)
        if box is None:
            box = _PathLockBox()
            _PATH_LOCKS[key] = box
        return box


class AuditLogger:
    """线程安全、追加写入（Append-only）JSONL 审计日志记录器"""

    def __init__(self, log_path: Path | str) -> None:
        self._log_path = Path(log_path)
        self._lock_box = _get_path_lock_box(self._log_path)
        self._lock = self._lock_box.lock

    @property
    def log_path(self) -> Path:
        """返回当前审计日志文件路径"""
        return self._log_path

    def _append_model_unlocked(self, record: BaseModel) -> None:
        """
        调用方须已持有 self._lock：
        1. 若既有非空文件末尾缺失换行符（前序崩溃残留半截坏行），先补写 \\n 隔离坏行
        2. 追加写入单行紧凑 UTF-8 JSON，执行 flush() + os.fsync() 强制落盘
        """
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        payload = record.model_dump(mode="json")
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        encoded_line = f"{line}\n".encode()

        with self._log_path.open(mode="a+b") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size > 0:
                fh.seek(size - 1, os.SEEK_SET)
                last_byte = fh.read(1)
                fh.seek(0, os.SEEK_END)
                if last_byte != b"\n":
                    fh.write(b"\n")
            fh.write(encoded_line)
            fh.flush()
            os.fsync(fh.fileno())

    def _append_model(self, record: BaseModel) -> None:
        with self._lock:
            self._append_model_unlocked(record)

    def append_record(
        self, record: AuditDecisionLogEntry | HumanOverrideRecord
    ) -> None:
        """
        将已构造的审计事件追加写入 WORM JSONL 账本并执行 ``flush() + os.fsync()``。
        供 Transactional Outbox Relay 异步归档使用（保持 At-Least-Once 投递语义）。
        """
        self._append_model(record)

    def _read_entries_with_stats_unlocked(
        self,
        *,
        claim_id: str | None = None,
        ignore_corrupted: bool = True,
    ) -> tuple[list[AuditDecisionLogEntry | HumanOverrideRecord], int]:
        if not self._log_path.exists():
            return [], 0

        entries: list[AuditDecisionLogEntry | HumanOverrideRecord] = []
        corrupted_line_count = 0
        with self._log_path.open(mode="rb") as fh:
            for idx, raw_bytes in enumerate(fh):
                try:
                    encoding = "utf-8-sig" if idx == 0 else "utf-8"
                    stripped = raw_bytes.decode(encoding).strip()
                    if not stripped:
                        continue
                    entry = _AUDIT_LOG_ADAPTER.validate_json(stripped)
                except (UnicodeDecodeError, ValidationError, ValueError):
                    if not ignore_corrupted:
                        raise
                    corrupted_line_count += 1
                    continue

                if claim_id is None or entry.claim_id == claim_id:
                    entries.append(entry)
        return entries, corrupted_line_count

    def _read_entries_unlocked(
        self,
        *,
        claim_id: str | None = None,
        ignore_corrupted: bool = True,
    ) -> list[AuditDecisionLogEntry | HumanOverrideRecord]:
        entries, _ = self._read_entries_with_stats_unlocked(
            claim_id=claim_id,
            ignore_corrupted=ignore_corrupted,
        )
        return entries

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
        """追加记录系统自动初审结论（AUTO_PASS 或 NEEDS_HUMAN_REVIEW）"""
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
        self._append_model(entry)
        return entry

    def log_human_override(
        self,
        audit_result: AuditResult,
        *,
        approver_id: str,
        decision: Literal["APPROVE", "REJECT"],
        override_reason: str,
        decided_at: datetime | None = None,
        expected_etag: str | None = None,
    ) -> HumanOverrideRecord:
        """
        对 NEEDS_HUMAN_REVIEW 单据追加人工复核/特批放行记录，执行五道防抵赖硬守卫：
        1. 拒绝 audit_result.alerts 为空（防伪造空告警洗白 original_policy_refs）
        2. 拒绝 decided_at < audit_result.processed_at（禁审批时间倒签）
        3. 拒绝同一 claim_id 重复写入 HUMAN_OVERRIDE（禁覆盖已生效终态）
        4. 若存在已落盘 AUDIT_DECISION，校验 approver_id != employee_id（禁自审自批）
           并将历史已记录违规条款合并固化至 original_policy_refs
        5. 若传入 expected_etag，在账本锁临界区内校验该单最新事件 event_id 一致，
           彻底消除并发审单与特批之间的锁域分裂 TOCTOU 窗口
        """
        if audit_result.status != "NEEDS_HUMAN_REVIEW":
            raise InvalidClaimStateForOverrideError(
                "仅允许对 NEEDS_HUMAN_REVIEW 状态的单据执行人工特批留痕，"
                f"当前单据 {audit_result.claim_id} 状态为: {audit_result.status}"
            )

        # 守卫 ①：严禁伪造空告警列表洗白条款快照
        if not audit_result.alerts:
            raise InvalidClaimStateForOverrideError(
                f"拒绝空告警伪造特批：单据 {audit_result.claim_id} 处于 NEEDS_HUMAN_REVIEW 状态但 alerts 为空"
            )

        processed_utc = _ensure_utc_datetime(audit_result.processed_at)

        with self._lock:
            prior_entries = self._read_entries_unlocked(
                claim_id=audit_result.claim_id,
                ignore_corrupted=True,
            )

            # 守卫 ③：严禁对已有人工终审结论的单据重复覆盖
            for prior in prior_entries:
                if prior.event_type == "HUMAN_OVERRIDE":
                    raise OverrideAlreadyExistsError(
                        f"单据 {audit_result.claim_id} 已存在人工终审记录"
                        f"（decision={prior.decision}），严禁重复特批覆盖终态"
                    )

            # 守卫 ⑤：账本锁内强校验最新事件 ETag，阻止并发新审单写入后的不知情特批
            if expected_etag is not None:
                latest_event_id = (
                    prior_entries[-1].event_id if prior_entries else None
                )
                if latest_event_id != expected_etag:
                    raise StaleEtagError(
                        f"单据 {audit_result.claim_id} 最新事件 ETag 已变更"
                        f"（expected={expected_etag}, actual={latest_event_id}），"
                        "禁止基于陈旧快照执行人工特批"
                    )

            prior_decisions = [
                e for e in prior_entries if isinstance(e, AuditDecisionLogEntry)
            ]

            # 守卫 ④：严禁提报员工自审自批（去首尾空白 + 大小写不敏感），并合并历史已落盘真实告警条款防篡改洗白
            clean_approver = (
                approver_id.strip() if isinstance(approver_id, str) else ""
            )
            approver_folded = clean_approver.casefold()
            for dec_entry in prior_decisions:
                if (
                    dec_entry.employee_id is not None
                    and approver_folded
                    and dec_entry.employee_id.strip().casefold() == approver_folded
                ):
                    raise SelfApprovalForbiddenError(
                        f"严禁自审自批：审批人 {clean_approver} 与单据 {audit_result.claim_id} 提报员工一致"
                    )

            merged_refs: list[str] = []
            for dec_entry in prior_decisions:
                for alert in dec_entry.alerts:
                    if alert.policy_ref not in merged_refs:
                        merged_refs.append(alert.policy_ref)
            for alert in audit_result.alerts:
                if alert.policy_ref not in merged_refs:
                    merged_refs.append(alert.policy_ref)

            now_utc = datetime.now(UTC)
            effective_decided_at = now_utc if decided_at is None else decided_at

            record = HumanOverrideRecord(
                claim_id=audit_result.claim_id,
                approver_id=approver_id,
                decision=decision,
                override_reason=override_reason,
                original_status="NEEDS_HUMAN_REVIEW",
                original_policy_refs=tuple(merged_refs),
                decided_at=effective_decided_at,
                logged_at=now_utc,
            )

            # 守卫 ②：严禁审批时间早于系统初审时间（禁倒签）
            if record.decided_at < processed_utc:
                raise BackdatedOverrideTimestampError(
                    f"严禁审批时间倒签：decided_at ({record.decided_at.isoformat()}) "
                    f"早于系统初审时间 processed_at ({processed_utc.isoformat()})"
                )

            self._append_model_unlocked(record)
            return record

    def read_entries(
        self,
        *,
        claim_id: str | None = None,
        ignore_corrupted: bool = True,
    ) -> list[AuditDecisionLogEntry | HumanOverrideRecord]:
        """
        按时间顺序读取并校验 JSONL 审计日志条目：
        - 首行使用 utf-8-sig 兼容 Windows UTF-8 BOM
        - ignore_corrupted=True（默认）跳过单行截断/坏行；False 时严格抛出异常供排错
        """
        with self._lock:
            return self._read_entries_unlocked(
                claim_id=claim_id,
                ignore_corrupted=ignore_corrupted,
            )

    def read_entries_with_stats(
        self,
        *,
        claim_id: str | None = None,
        ignore_corrupted: bool = True,
    ) -> tuple[list[AuditDecisionLogEntry | HumanOverrideRecord], int]:
        """
        按时间顺序读取并校验 JSONL 审计日志条目，同时返回隔离的坏行计数 ``corrupted_line_count``。
        """
        with self._lock:
            return self._read_entries_with_stats_unlocked(
                claim_id=claim_id,
                ignore_corrupted=ignore_corrupted,
            )

    def get_snapshot_size(self) -> int:
        """
        在写锁内微秒级探测账本状态并返回当前字节大小（供零写锁流式读取确定边界）：
        - 文件不存在返回 ``0``；
        - 目录、权限拒绝或不可读 I/O 错误直接抛出异常，绝不静默吞错。
        """
        with self._lock:
            if not self._log_path.exists():
                return 0
            if self._log_path.is_dir():
                raise IsADirectoryError(
                    f"审计日志路径是目录而非文件: {self._log_path}"
                )
            with self._log_path.open(mode="rb") as fh:
                fh.seek(0, os.SEEK_END)
                return fh.tell()

    def iter_snapshot_lines(self, snapshot_size: int) -> Iterator[bytes]:
        """
        不持有 ``self._lock``，以独立只读二进制句柄严格扫描 ``[0..snapshot_size]`` 区间，
        保持 O(1) 行内存且避免读取并发追加的尾部半截行。
        """
        if snapshot_size <= 0:
            return
        remaining = snapshot_size
        with self._log_path.open(mode="rb") as fh:
            while remaining > 0:
                raw_line = fh.readline(remaining)
                if not raw_line:
                    break
                remaining -= len(raw_line)
                yield raw_line

    def iter_snapshot_entries(
        self,
        snapshot_size: int,
        *,
        stats: SnapshotReadStats | None = None,
    ) -> Iterator[AuditDecisionLogEntry | HumanOverrideRecord]:
        """
        不持有 ``self._lock``，流式解析 ``[0..snapshot_size]`` 区间内的有效审计事件；
        按与 ``read_entries_with_stats`` 完全一致的口径逐行隔离坏行并累计 ``corrupted_line_count``。
        """
        for idx, raw_bytes in enumerate(self.iter_snapshot_lines(snapshot_size)):
            try:
                encoding = "utf-8-sig" if idx == 0 else "utf-8"
                stripped = raw_bytes.decode(encoding).strip()
                if not stripped:
                    continue
                entry = _AUDIT_LOG_ADAPTER.validate_json(stripped)
            except (UnicodeDecodeError, ValidationError, ValueError):
                if stats is not None:
                    stats.corrupted_line_count += 1
                continue
            yield entry
