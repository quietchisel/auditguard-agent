"""
AuditGuard 结构化 JSONL 审计留痕与人工特批记录器

单向依赖 auditguard.schemas，提供：
- AuditLogger: 严格追加写入（append-only）的结构化 JSONL 日志器
- 系统初审落盘（含 policy_version、llm_called、steps_executed）
- 人工特批防抵赖留痕（强校验 NEEDS_HUMAN_REVIEW 前置状态、approver_id、override_reason 与 UTC 时间戳）
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field, TypeAdapter

from auditguard.schemas import (
    AuditDecisionLogEntry,
    AuditResult,
    HumanOverrideRecord,
)

__all__ = [
    "AuditDecisionLogEntry",
    "AuditLogRecord",
    "AuditLogger",
    "HumanOverrideRecord",
]

AuditLogRecord = Annotated[
    AuditDecisionLogEntry | HumanOverrideRecord,
    Field(discriminator="event_type"),
]
_AUDIT_LOG_ADAPTER: TypeAdapter[AuditLogRecord] = TypeAdapter(AuditLogRecord)


class AuditLogger:
    """追加写入（Append-only）JSONL 审计日志记录器"""

    def __init__(self, log_path: Path | str) -> None:
        self._log_path = Path(log_path)

    @property
    def log_path(self) -> Path:
        """返回当前审计日志文件路径"""
        return self._log_path

    def _append_model(self, record: BaseModel) -> None:
        """以 UTF-8 追加模式写入单行紧凑 JSON 并立即刷盘"""
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        payload = record.model_dump(mode="json")
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._log_path.open(mode="a", encoding="utf-8") as fh:
            fh.write(f"{line}\n")
            fh.flush()

    def log_decision(
        self,
        result: AuditResult,
        *,
        steps_executed: int,
        llm_called: bool,
        policy_version: str = "policy_v1",
    ) -> AuditDecisionLogEntry:
        """追加记录系统自动初审结论（AUTO_PASS 或 NEEDS_HUMAN_REVIEW）"""
        entry = AuditDecisionLogEntry(
            claim_id=result.claim_id,
            status=result.status,
            alerts=result.alerts,
            policy_version=policy_version,
            llm_called=llm_called,
            steps_executed=steps_executed,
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
    ) -> HumanOverrideRecord:
        """
        对 NEEDS_HUMAN_REVIEW 单据追加人工复核/特批放行记录。
        严禁对 AUTO_PASS 单据调用，且自动快照原违规条款引用以防抵赖。
        """
        if audit_result.status != "NEEDS_HUMAN_REVIEW":
            raise ValueError(
                "仅允许对 NEEDS_HUMAN_REVIEW 状态的单据执行人工特批留痕，"
                f"当前单据 {audit_result.claim_id} 状态为: {audit_result.status}"
            )

        policy_refs = tuple(alert.policy_ref for alert in audit_result.alerts)
        effective_decided_at = (
            datetime.now(UTC) if decided_at is None else decided_at
        )

        record = HumanOverrideRecord(
            claim_id=audit_result.claim_id,
            approver_id=approver_id,
            decision=decision,
            override_reason=override_reason,
            original_status="NEEDS_HUMAN_REVIEW",
            original_policy_refs=policy_refs,
            decided_at=effective_decided_at,
        )
        self._append_model(record)
        return record

    def read_entries(
        self,
        *,
        claim_id: str | None = None,
    ) -> list[AuditDecisionLogEntry | HumanOverrideRecord]:
        """按时间顺序读取并校验 JSONL 审计日志条目，可选按 claim_id 过滤完整决策链"""
        if not self._log_path.exists():
            return []

        entries: list[AuditDecisionLogEntry | HumanOverrideRecord] = []
        with self._log_path.open(mode="r", encoding="utf-8") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                entry = _AUDIT_LOG_ADAPTER.validate_json(stripped)
                if claim_id is None or entry.claim_id == claim_id:
                    entries.append(entry)
        return entries
