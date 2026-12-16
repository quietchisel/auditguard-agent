"""
AuditGuard 零写锁流式审计日志安全导出引擎

职责边界：
- 严格基于 ``AuditLogger.get_snapshot_size()`` + ``iter_snapshot_entries(snapshot_size)``
  执行零写锁 O(1) 行内存快照扫描，``StreamingResponse`` 生成器 ``yield`` 期间
  绝不持有 ``AuditLogger._lock``，避免慢客户端阻塞 ``/audit`` 与 ``/override``；
- 发响应头前完成全部前置防线校验（参数、账本可读性 503、行数上限 422）；
- 实现 OWASP 加强型 CSV 公式注入消毒（防前导空白/制表符绕过，仅数值列合法负数豁免）
  与 RFC 4180 ``csv.writer`` 序列化（UTF-8 BOM + ``\\r\\n``）；
- 输出严格安全响应头（``no-store``、``nosniff``、纯 ASCII ``Content-Disposition``、
  ``X-AuditGuard-Export-Rows``、``X-AuditGuard-Corrupted-Lines``）。
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
    SnapshotReadStats,
)

__all__ = [
    "CSV_COLUMNS",
    "DEFAULT_MAX_EXPORT_ROWS",
    "AuditLogFilter",
    "AuditLogReadError",
    "ExportFormat",
    "ExportLimitExceededError",
    "PreparedAuditExport",
    "build_csv_header_bytes",
    "build_csv_row_bytes",
    "build_jsonl_line_bytes",
    "matches_audit_filter",
    "prepare_audit_export",
    "sanitize_csv_cell",
    "stream_audit_export",
]

DEFAULT_MAX_EXPORT_ROWS = 50_000
ExportFormat = Literal["csv", "jsonl"]

CSV_COLUMNS: tuple[str, ...] = (
    "event_id",
    "event_type",
    "logged_at",
    "claim_id",
    "employee_id",
    "approver_id",
    "final_status",
    "override_action",
    "amount_cny",
    "policy_version",
    "policy_refs",
    "claim_reason",
    "override_reason",
    "alerts_summary",
    "llm_called",
    "latency_ms",
)
_NUMERIC_CSV_COLUMNS = frozenset({"amount_cny", "latency_ms"})
_NEGATIVE_NUMERIC_RE = re.compile(r"^-\d+(?:\.\d+)?$")
_FORMULA_TRIGGERS = ("=", "+", "-", "@")
_LEADING_CTRL_TRIGGERS = ("\t", "\r", "\n")


class AuditLogReadError(OSError):
    """审计账本不可读或 I/O 故障（映射 503 AUDIT_LOG_READ_ERROR）。"""


class ExportLimitExceededError(ValueError):
    """筛选结果超过单次导出最大行数上限（映射 422 EXPORT_LIMIT_EXCEEDED）。"""

    def __init__(self, *, matched_rows: int, max_rows: int) -> None:
        super().__init__(
            f"导出结果集行数 ({matched_rows}) 超过上限 ({max_rows})，请收窄筛选条件"
        )
        self.matched_rows = matched_rows
        self.max_rows = max_rows


@dataclass(frozen=True)
class AuditLogFilter:
    """审计日志查询与导出共用的 7 维筛选条件（SSOT）。"""

    event_type: Literal["AUDIT_DECISION", "HUMAN_OVERRIDE"] | None = None
    claim_id: str | None = None
    employee_id: str | None = None
    approver_id: str | None = None
    policy_ref: str | None = None
    from_time: datetime | None = None
    to_time: datetime | None = None


@dataclass(frozen=True)
class PreparedAuditExport:
    """发响应头前完成快照定界、去重计数与安全头组装的导出上下文。"""

    export_format: ExportFormat
    snapshot_size: int
    matched_rows: int
    corrupted_lines: int
    media_type: str
    filename: str
    headers: dict[str, str]


def _safe_utf8(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


def sanitize_csv_cell(value: str, *, is_numeric_column: bool = False) -> str:
    """
    OWASP 加强型 CSV 公式注入消毒：
    - 仅当 ``is_numeric_column=True`` 且值严格匹配 ``^-\\d+(?:\\.\\d+)?$`` 时，
      豁免不加单引号前缀，保留财务负数值原貌；
    - 其余所有情况：只要以 ``\\t``/``\\r``/``\\n`` 开头，或 ``lstrip(" \\t\\r\\n")``
      后以 ``=``/``+``/``-``/``@`` 开头，强制在最前面加单引号 ``'``；
    - 文本列严禁豁免 ``-``。
    """
    cleaned = _safe_utf8(value)
    if not cleaned:
        return ""
    if is_numeric_column and _NEGATIVE_NUMERIC_RE.fullmatch(cleaned):
        return cleaned
    if cleaned[0] in _LEADING_CTRL_TRIGGERS:
        return f"'{cleaned}"
    stripped_leading = cleaned.lstrip(" \t\r\n")
    if stripped_leading and stripped_leading[0] in _FORMULA_TRIGGERS:
        return f"'{cleaned}"
    return cleaned


def matches_audit_filter(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
    flt: AuditLogFilter,
) -> bool:
    """与 ``WorkbenchStore.list_events`` 语义 100% 一致的事件匹配器。"""
    if flt.event_type is not None and entry.event_type != flt.event_type:
        return False
    if flt.claim_id is not None and entry.claim_id != flt.claim_id:
        return False
    if flt.employee_id is not None and (
        not isinstance(entry, AuditDecisionLogEntry)
        or entry.employee_id != flt.employee_id
    ):
        return False
    if flt.approver_id is not None and (
        not isinstance(entry, HumanOverrideRecord)
        or entry.approver_id != flt.approver_id
    ):
        return False
    if flt.policy_ref is not None:
        if isinstance(entry, AuditDecisionLogEntry):
            if not any(
                alert.policy_ref == flt.policy_ref for alert in entry.alerts
            ):
                return False
        else:
            if flt.policy_ref not in entry.original_policy_refs:
                return False
    logged_utc = entry.logged_at.astimezone(UTC)
    if flt.from_time is not None and logged_utc < flt.from_time.astimezone(UTC):
        return False
    return not (
        flt.to_time is not None and logged_utc > flt.to_time.astimezone(UTC)
    )


def _build_csv_row(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
    claim_export_meta: dict[str, tuple[str | None, str | None]],
) -> list[str]:
    amount_cny, claim_reason = claim_export_meta.get(
        entry.claim_id, (None, None)
    )
    logged_iso = entry.logged_at.astimezone(UTC).isoformat(
        timespec="microseconds"
    )
    if isinstance(entry, AuditDecisionLogEntry):
        refs: list[str] = []
        for alert in entry.alerts:
            if alert.policy_ref and alert.policy_ref not in refs:
                refs.append(alert.policy_ref)
        alerts_summary = "; ".join(
            f"[{alert.rule_id}|{alert.policy_ref}] {alert.message}"
            for alert in entry.alerts
        )
        raw_cells: dict[str, str] = {
            "event_id": entry.event_id,
            "event_type": entry.event_type,
            "logged_at": logged_iso,
            "claim_id": entry.claim_id,
            "employee_id": entry.employee_id or "",
            "approver_id": "",
            "final_status": entry.status,
            "override_action": "",
            "amount_cny": amount_cny or "",
            "policy_version": entry.policy_version,
            "policy_refs": "; ".join(refs),
            "claim_reason": claim_reason or "",
            "override_reason": "",
            "alerts_summary": alerts_summary,
            "llm_called": "true" if entry.llm_called else "false",
            "latency_ms": (
                f"{entry.latency_ms:.2f}"
                if entry.latency_ms is not None
                else ""
            ),
        }
    else:
        final_status = (
            "OVERRIDDEN_APPROVED"
            if entry.decision == "APPROVE"
            else "OVERRIDDEN_REJECTED"
        )
        raw_cells = {
            "event_id": entry.event_id,
            "event_type": entry.event_type,
            "logged_at": logged_iso,
            "claim_id": entry.claim_id,
            "employee_id": "",
            "approver_id": entry.approver_id,
            "final_status": final_status,
            "override_action": entry.decision,
            "amount_cny": amount_cny or "",
            "policy_version": "",
            "policy_refs": "; ".join(entry.original_policy_refs),
            "claim_reason": claim_reason or "",
            "override_reason": entry.override_reason,
            "alerts_summary": "",
            "llm_called": "",
            "latency_ms": "",
        }

    return [
        sanitize_csv_cell(
            raw_cells[col],
            is_numeric_column=(col in _NUMERIC_CSV_COLUMNS),
        )
        for col in CSV_COLUMNS
    ]


def _encode_csv_line(cells: list[str] | tuple[str, ...]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(cells)
    return buf.getvalue().encode("utf-8")


def build_csv_header_bytes() -> bytes:
    """生成带 UTF-8 BOM 的 16 列 CSV 表头字节流。"""
    return b"\xef\xbb\xbf" + _encode_csv_line(CSV_COLUMNS)


def build_csv_row_bytes(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
    claim_export_meta: dict[str, tuple[str | None, str | None]],
) -> bytes:
    """将单条审计事件编码为经过 OWASP 公式消毒的 RFC 4180 CSV 行字节。"""
    return _encode_csv_line(_build_csv_row(entry, claim_export_meta))


def build_jsonl_line_bytes(
    entry: AuditDecisionLogEntry | HumanOverrideRecord,
) -> bytes:
    """将单条审计事件编码为紧凑 UTF-8 JSONL 行字节。"""
    line = json.dumps(
        entry.model_dump(mode="json"),
        ensure_ascii=False,
        separators=(",", ":"),
    )
    safe_line = _safe_utf8(line)
    return f"{safe_line}\n".encode()


def prepare_audit_export(
    *,
    log_path: Path,
    export_format: ExportFormat,
    flt: AuditLogFilter,
    max_export_rows: int = DEFAULT_MAX_EXPORT_ROWS,
    now_utc: datetime | None = None,
) -> PreparedAuditExport:
    """
    发响应头前的前置扫描与防线校验：
    1. 通过 ``AuditLogger.get_snapshot_size()`` 微秒级定界并校验可读性（故障抛 ``AuditLogReadError``）；
    2. 在 ``[0..snapshot_size]`` 上零写锁 O(1) 行内存流式前置计数与去重；
    3. 超过 ``max_export_rows`` 抛出 ``ExportLimitExceededError``。
    """
    audit_logger = AuditLogger(log_path)
    try:
        snapshot_size = audit_logger.get_snapshot_size()
    except OSError as exc:
        raise AuditLogReadError("审计日志账本不可读") from exc

    stats = SnapshotReadStats()
    seen_event_ids: set[str] = set()
    matched_rows = 0
    try:
        for entry in audit_logger.iter_snapshot_entries(
            snapshot_size, stats=stats
        ):
            if entry.event_id in seen_event_ids:
                continue
            seen_event_ids.add(entry.event_id)
            if matches_audit_filter(entry, flt):
                matched_rows += 1
                if matched_rows > max_export_rows:
                    raise ExportLimitExceededError(
                        matched_rows=matched_rows,
                        max_rows=max_export_rows,
                    )
    except OSError as exc:
        raise AuditLogReadError("审计日志账本读取失败") from exc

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
        "X-AuditGuard-Corrupted-Lines": str(stats.corrupted_line_count),
    }
    return PreparedAuditExport(
        export_format=export_format,
        snapshot_size=snapshot_size,
        matched_rows=matched_rows,
        corrupted_lines=stats.corrupted_line_count,
        media_type=media_type,
        filename=filename,
        headers=headers,
    )


def stream_audit_export(
    *,
    log_path: Path,
    prepared: PreparedAuditExport,
    flt: AuditLogFilter,
    claim_export_meta: dict[str, tuple[str | None, str | None]],
) -> Iterator[bytes]:
    """
    零写锁流式生成导出字节块：
    - 全程不持有 ``AuditLogger._lock``；
    - 严格扫描 ``[0..prepared.snapshot_size]``，不读入并发追加的尾部新行或半截行；
    - CSV 模式首字节输出 UTF-8 BOM + 表头行；0 匹配时仍输出 BOM + 表头；
    - JSONL 模式逐行输出紧凑 UTF-8 JSON + ``\\n``；0 匹配时输出 0 字节。
    """
    audit_logger = AuditLogger(log_path)
    seen_event_ids: set[str] = set()

    if prepared.export_format == "csv":
        yield b"\xef\xbb\xbf" + _encode_csv_line(CSV_COLUMNS)
        for entry in audit_logger.iter_snapshot_entries(prepared.snapshot_size):
            if entry.event_id in seen_event_ids:
                continue
            seen_event_ids.add(entry.event_id)
            if not matches_audit_filter(entry, flt):
                continue
            row = _build_csv_row(entry, claim_export_meta)
            yield _encode_csv_line(row)
        return

    for entry in audit_logger.iter_snapshot_entries(prepared.snapshot_size):
        if entry.event_id in seen_event_ids:
            continue
        seen_event_ids.add(entry.event_id)
        if not matches_audit_filter(entry, flt):
            continue
        line = json.dumps(
            entry.model_dump(mode="json"),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        safe_line = _safe_utf8(line)
        yield f"{safe_line}\n".encode()
