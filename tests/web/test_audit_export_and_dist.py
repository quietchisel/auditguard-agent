"""PR #10 波次 A 综合确定性测试：v3/v2→v4 原位迁移、rebuild-index CLI、精确 policy_ref、OWASP 流式导出与单端口 dist 托管。"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Literal

import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import AuditLogger
from auditguard.schemas import (
    Alert,
    AuditDecisionLogEntry,
    AuditResult,
    HumanOverrideRecord,
)
from auditguard.web.__main__ import main as cli_main
from auditguard.web.app import create_app
from auditguard.web.audit_export_service import (
    AuditLogFilter,
    prepare_audit_export,
    sanitize_csv_cell,
    stream_audit_export,
)
from auditguard.web.file_lock import SingleInstanceLock
from auditguard.web.store import (
    _CREATE_BATCH_JOBS,
    _CREATE_CLAIM_SNAPSHOTS,
    _CREATE_CLAIMS,
    _CREATE_EVENTS,
    _CREATE_IDEMPOTENCY,
    _CREATE_META,
    WorkbenchStore,
)


def _decision_entry(
    claim_id: str,
    *,
    event_id: str,
    employee_id: str = "EMP-001",
    policy_refs: tuple[str, ...] = ("POL-1.1",),
    logged_at: datetime | None = None,
    status: Literal["AUTO_PASS", "NEEDS_HUMAN_REVIEW"] = "NEEDS_HUMAN_REVIEW",
    latency_ms: float | None = 42.5,
) -> AuditDecisionLogEntry:
    ts = logged_at or datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    alerts = tuple(
        Alert(
            rule_id="RULE_C",
            message=f"命中条款 {ref}",
            amount_diff=Decimal("100.00"),
            policy_ref=ref,
        )
        for ref in policy_refs
    )
    return AuditDecisionLogEntry(
        event_id=event_id,
        claim_id=claim_id,
        employee_id=employee_id,
        status=status,
        alerts=alerts,
        policy_version="policy_v1",
        llm_called=True,
        steps_executed=4,
        latency_ms=latency_ms,
        processed_at=ts,
        logged_at=ts,
    )


def _override_entry(
    claim_id: str,
    *,
    event_id: str,
    approver_id: str = "FIN-001",
    decision: Literal["APPROVE", "REJECT"] = "APPROVE",
    override_reason: str = "经财务总监复核同意特批放行",
    original_policy_refs: tuple[str, ...] = ("POL-1.1",),
    logged_at: datetime | None = None,
) -> HumanOverrideRecord:
    ts = logged_at or datetime(2026, 6, 1, 11, 0, 0, tzinfo=UTC)
    return HumanOverrideRecord(
        event_id=event_id,
        claim_id=claim_id,
        approver_id=approver_id,
        decision=decision,
        override_reason=override_reason,
        original_status="NEEDS_HUMAN_REVIEW",
        original_policy_refs=original_policy_refs,
        decided_at=ts,
        logged_at=ts,
    )


def _append_entries(
    log_path: Path, entries: list[AuditDecisionLogEntry | HumanOverrideRecord]
) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("ab") as fh:
        for entry in entries:
            line = json.dumps(
                entry.model_dump(mode="json"),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            fh.write(f"{line}\n".encode())


def _seed_legacy_db(db_path: Path, *, schema_version: str) -> None:
    """构造真实旧版（v2 或 v3）SQLite 数据库，含不可重建业务表与历史审计事件。"""
    dec = _decision_entry(
        "EXP-MIG-01",
        event_id="evt-mig-dec-1",
        policy_refs=("POL-1.1", "POL-3.1"),
    )
    ovr = _override_entry(
        "EXP-MIG-01",
        event_id="evt-mig-ovr-1",
        original_policy_refs=("POL-1.1",),
    )

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(_CREATE_META)
        conn.execute(_CREATE_CLAIMS)
        conn.execute(_CREATE_EVENTS)
        conn.execute(_CREATE_CLAIM_SNAPSHOTS)
        conn.execute(_CREATE_IDEMPOTENCY)
        if schema_version == "3":
            conn.execute(_CREATE_BATCH_JOBS)
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('schema_version', ?)",
            (schema_version,),
        )
        conn.execute(
            "INSERT INTO claim_snapshots("
            "claim_id, raw_claim_json, amount, merchant, reason, category, city, "
            "claim_date, nights, employee_level, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "EXP-MIG-01",
                '{"claim_id":"EXP-MIG-01","amount":"512.00","reason":"客户接待餐费"}',
                "512.00",
                "历史饭店",
                "客户接待餐费",
                "meal",
                "上海",
                "2026-05-01",
                None,
                "staff",
                "2026-05-01T10:00:00.000000+00:00",
            ),
        )
        conn.execute(
            "INSERT INTO idempotency_keys("
            "idempotency_key, endpoint, request_sha256, status, status_code, "
            "response_json, created_at_utc"
            ") VALUES (?, ?, ?, 'COMPLETED', 200, ?, ?)",
            (
                "idem-legacy-key",
                "POST /api/v1/claims/audit",
                "a" * 64,
                '{"ok":true}',
                "2026-05-01T10:00:00.000000+00:00",
            ),
        )
        if schema_version == "3":
            conn.execute(
                "INSERT INTO batch_jobs("
                "job_id, status, mode, fault_injection, dataset_sha256, "
                "checkpoint_schema_version, planned_count, completed_count, "
                "consecutive_llm_errors, aborted_at_case_id, abort_reason, "
                "resume_count, checkpoint_json, latest_metrics_json, report_id, "
                "error_message, created_at_utc, updated_at_utc, finished_at_utc"
                ") VALUES (?, 'COMPLETED', 'mock', 'none', ?, 1, 10, 10, 0, "
                "NULL, NULL, 0, '{\"cases\":[]}', NULL, 'rep-01', NULL, ?, ?, ?)",
                (
                    "job-v3-keep",
                    "c" * 64,
                    "2026-05-01T10:00:00.000000+00:00",
                    "2026-05-01T10:05:00.000000+00:00",
                    "2026-05-01T10:05:00.000000+00:00",
                ),
            )

        for seq, entry in enumerate((dec, ovr)):
            conn.execute(
                "INSERT INTO audit_events("
                "seq, event_id, event_type, claim_id, employee_id, approver_id, "
                "logged_at, entry_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    entry.event_id,
                    entry.event_type,
                    entry.claim_id,
                    entry.employee_id if isinstance(entry, AuditDecisionLogEntry) else None,
                    entry.approver_id if isinstance(entry, HumanOverrideRecord) else None,
                    entry.logged_at.isoformat(timespec="microseconds"),
                    entry.model_dump_json(),
                ),
            )
        conn.commit()
    finally:
        conn.close()


# ──────────────────────────────────────────────
# 1. SQLite v3→v4 与 v2→v4 原位无损迁移
# ──────────────────────────────────────────────


@pytest.mark.parametrize("legacy_version", ["2", "3"])
def test_sqlite_in_place_migration_to_v4_preserves_non_rebuildable_tables(
    tmp_path: Path, legacy_version: str
) -> None:
    db_path = tmp_path / f"legacy_v{legacy_version}.db"
    log_path = tmp_path / "audit.jsonl"
    _seed_legacy_db(db_path, schema_version=legacy_version)

    # 触发原位增量迁移（不触发 _rebuild 覆盖，仅升级 schema 与回填）
    store = WorkbenchStore(db_path=db_path, log_path=log_path)
    assert store.list_batch_jobs() is not None

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ver = conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()
        assert ver is not None
        assert ver["value"] == "4"

        # 确认新增关联表与回填数据完整覆盖 AUDIT_DECISION + HUMAN_OVERRIDE
        refs = {
            (row["event_id"], row["policy_ref"])
            for row in conn.execute(
                "SELECT event_id, policy_ref FROM audit_event_policy_refs"
            ).fetchall()
        }
        assert ("evt-mig-dec-1", "POL-1.1") in refs
        assert ("evt-mig-dec-1", "POL-3.1") in refs
        assert ("evt-mig-ovr-1", "POL-1.1") in refs

        # 确认新增索引已建立
        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert "idx_audit_event_policy_refs_ref" in indexes
        assert "idx_audit_events_employee_id" in indexes
        assert "idx_audit_events_approver_id" in indexes

        # 确认不可重建表数据 100% 完好
        snap = conn.execute(
            "SELECT * FROM claim_snapshots WHERE claim_id = 'EXP-MIG-01'"
        ).fetchone()
        assert snap is not None
        assert snap["amount"] == "512.00"
        assert snap["reason"] == "客户接待餐费"

        idem = conn.execute(
            "SELECT * FROM idempotency_keys WHERE idempotency_key = 'idem-legacy-key'"
        ).fetchone()
        assert idem is not None
        assert idem["status"] == "COMPLETED"

        if legacy_version == "3":
            job = conn.execute(
                "SELECT * FROM batch_jobs WHERE job_id = 'job-v3-keep'"
            ).fetchone()
            assert job is not None
            assert job["report_id"] == "rep-01"
    finally:
        conn.close()


# ──────────────────────────────────────────────
# 2. rebuild-index CLI（原位 + 删库重放 + 坏行 + 失败退出码）
# ──────────────────────────────────────────────


def test_rebuild_index_cli_preserves_tables_matches_fresh_replay_and_counts_corrupted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"

    dec1 = _decision_entry("EXP-RB-01", event_id="evt-rb-1", policy_refs=("POL-1.1",))
    ovr1 = _override_entry(
        "EXP-RB-01", event_id="evt-rb-2", original_policy_refs=("POL-1.1",)
    )
    dec2 = _decision_entry(
        "EXP-RB-02",
        event_id="evt-rb-3",
        employee_id="EMP-002",
        policy_refs=("POL-1.10",),
    )
    _append_entries(log_path, [dec1, ovr1, dec2])
    # 混入 2 条损坏行（非法 JSON + 非法 UTF-8）以及 1 条重复 event_id
    with log_path.open("ab") as fh:
        fh.write(b'{"broken": \n')
        fh.write(b"\xff\xfe bad bytes\n")
    _append_entries(log_path, [dec1])

    # 预置不可重建表数据
    store = WorkbenchStore(db_path=db_path, log_path=log_path)
    store.record_claim_snapshot(
        claim_id="EXP-RB-01",
        raw_claim_snapshot={"claim_id": "EXP-RB-01", "reason": "原位保留事由"},
        claim=None,
    )
    store.begin_idempotency(
        key="idem-keep", endpoint="POST /api/v1/claims/audit", request_sha256="x" * 64
    )
    store.create_batch_job(
        job_id="job-keep",
        mode="mock",
        fault_injection="none",
        dataset_sha256="y" * 64,
        planned_count=5,
    )

    # (a) 原位 rebuild-index
    exit_code = cli_main(
        ["rebuild-index", "--log-path", str(log_path), "--db-path", str(db_path)]
    )
    assert exit_code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["valid_events"] == 4
    assert summary["deduped_events"] == 3
    assert summary["corrupted_lines"] == 2
    assert summary["projected_claims"] == 2

    # 校验不可重建表原封不动
    assert store.get_batch_job("job-keep") is not None
    assert store.get_claim_export_meta()["EXP-RB-01"][1] == "原位保留事由"
    assert store.get_corrupted_line_count() == 2

    in_place_claims, in_place_total, _ = store.list_claims(
        page=1, page_size=50, effective_status="ALL"
    )
    in_place_events, in_place_ev_total = store.list_events(page=1, page_size=50)

    # (b) 物理删除 workbench.db 后再次 rebuild-index，投影核心字段逐条一致
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    assert not db_path.exists()

    exit_code_fresh = cli_main(
        ["rebuild-index", "--log-path", str(log_path), "--db-path", str(db_path)]
    )
    assert exit_code_fresh == 0
    fresh_summary = json.loads(capsys.readouterr().out)
    assert fresh_summary["deduped_events"] == 3
    assert fresh_summary["corrupted_lines"] == 2

    fresh_claims, fresh_total, _ = store.list_claims(
        page=1, page_size=50, effective_status="ALL"
    )
    fresh_events, fresh_ev_total = store.list_events(page=1, page_size=50)
    assert fresh_total == in_place_total == 2
    assert fresh_ev_total == in_place_ev_total == 3
    assert [
        (c.claim_id, c.effective_status, c.etag, c.policy_refs, c.event_count)
        for c in fresh_claims
    ] == [
        (c.claim_id, c.effective_status, c.etag, c.policy_refs, c.event_count)
        for c in in_place_claims
    ]
    assert [e.entry.event_id for e in fresh_events] == [
        e.entry.event_id for e in in_place_events
    ]


def test_rebuild_index_cli_nonzero_on_unreadable_log_or_same_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dir_as_log = tmp_path / "dir_log"
    dir_as_log.mkdir()
    db_path = tmp_path / "workbench.db"

    assert (
        cli_main(
            ["rebuild-index", "--log-path", str(dir_as_log), "--db-path", str(db_path)]
        )
        != 0
    )
    assert capsys.readouterr().err

    shared = tmp_path / "same.jsonl"
    assert (
        cli_main(
            ["rebuild-index", "--log-path", str(shared), "--db-path", str(shared)]
        )
        != 0
    )
    assert capsys.readouterr().err


# ──────────────────────────────────────────────
# 3. policy_ref 精确匹配与 T1 扩展字段
# ──────────────────────────────────────────────


def test_audit_logs_policy_ref_exact_match_and_t1_fields(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"

    _append_entries(
        log_path,
        [
            _decision_entry(
                "EXP-P11",
                event_id="evt-p11-dec",
                policy_refs=("POL-1.1",),
            ),
            _override_entry(
                "EXP-P11",
                event_id="evt-p11-ovr",
                override_reason="财务审批确认属于专项预算特批放行",
                original_policy_refs=("POL-1.1",),
            ),
            _decision_entry(
                "EXP-P110",
                event_id="evt-p110-dec",
                policy_refs=("POL-1.10",),
            ),
        ],
    )
    with log_path.open("ab") as fh:
        fh.write(b"{corrupted_line\n")

    app = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=tmp_path / "no_dist",
        enable_file_lock=False,
    )
    app.state.store.record_claim_snapshot(
        claim_id="EXP-P11",
        raw_claim_snapshot={"claim_id": "EXP-P11", "reason": "出差项目攻坚住宿"},
        claim=None,
    )

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.get("/api/v1/audit-logs", params={"policy_ref": "POL-1.1"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 2
        assert body["corrupted_line_count"] == 1
        assert {item["event_id"] for item in body["items"]} == {
            "evt-p11-dec",
            "evt-p11-ovr",
        }

        by_id = {item["event_id"]: item for item in body["items"]}
        assert by_id["evt-p11-dec"]["claim_reason"] == "出差项目攻坚住宿"
        assert by_id["evt-p11-dec"]["override_reason"] is None
        assert by_id["evt-p11-dec"]["original_policy_refs"] == []

        assert by_id["evt-p11-ovr"]["claim_reason"] == "出差项目攻坚住宿"
        assert (
            by_id["evt-p11-ovr"]["override_reason"]
            == "财务审批确认属于专项预算特批放行"
        )
        assert by_id["evt-p11-ovr"]["original_policy_refs"] == ["POL-1.1"]

        # POL-1.10 独立精确命中，绝不串味
        resp_110 = client.get("/api/v1/audit-logs", params={"policy_ref": "POL-1.10"})
        assert resp_110.status_code == 200
        assert [item["event_id"] for item in resp_110.json()["items"]] == [
            "evt-p110-dec"
        ]


# ──────────────────────────────────────────────
# 4. OWASP CSV 公式注入全矩阵 + RFC 4180 + JSONL + 上限 + 503
# ──────────────────────────────────────────────


def test_sanitize_csv_cell_owasp_matrix() -> None:
    text_cases = [
        ('=HYPERLINK("http://x","y")', '\'=HYPERLINK("http://x","y")'),
        ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"),
        ("@SUM(1)", "'@SUM(1)"),
        ("-1+1", "'-1+1"),
        ("  =1+1", "'  =1+1"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "'\r=1+1"),
        ("\n=1+1", "'\n=1+1"),
        ("-remark", "'-remark"),
        ("-450.00", "'-450.00"),  # 文本列绝不豁免负号
        ("普通文本", "普通文本"),
        ("", ""),
    ]
    for raw, expected in text_cases:
        assert sanitize_csv_cell(raw, is_numeric_column=False) == expected

    # 纯数值列合法负数豁免，表达式与前导空白仍强制加引号
    assert sanitize_csv_cell("-450.00", is_numeric_column=True) == "-450.00"
    assert sanitize_csv_cell("-12", is_numeric_column=True) == "-12"
    assert sanitize_csv_cell("-1+1", is_numeric_column=True) == "'-1+1"
    assert sanitize_csv_cell("  -450.00", is_numeric_column=True) == "'  -450.00"


def test_export_csv_owasp_bom_rfc4180_and_numeric_negative_exemption(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"

    _append_entries(
        log_path,
        [
            _decision_entry(
                "EXP-CSV-1",
                event_id="evt-csv-1",
                employee_id="-remark",
                policy_refs=("POL-1.1",),
            ),
            _override_entry(
                "EXP-CSV-1",
                event_id="evt-csv-2",
                approver_id="FIN-01",
                override_reason='=1+1\n"第二行说明"',
                original_policy_refs=("POL-1.1",),
            ),
            _decision_entry(
                "EXP-CSV-2",
                event_id="evt-csv-3",
                employee_id="EMP-002",
                policy_refs=("POL-1.1",),
            ),
            _decision_entry(
                "EXP-CSV-3",
                event_id="evt-csv-4",
                employee_id="EMP-003",
                policy_refs=("POL-1.1",),
            ),
        ],
    )
    with log_path.open("ab") as fh:
        fh.write(b"{broken-json\n")

    app = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=tmp_path / "no_dist",
        enable_file_lock=False,
    )
    app.state.store.record_claim_snapshot(
        claim_id="EXP-CSV-1",
        raw_claim_snapshot={
            "claim_id": "EXP-CSV-1",
            "amount": "-450.00",
            "reason": '=HYPERLINK("http://x","y")',
        },
        claim=None,
    )
    app.state.store.record_claim_snapshot(
        claim_id="EXP-CSV-2",
        raw_claim_snapshot={
            "claim_id": "EXP-CSV-2",
            "amount": "120.00",
            "reason": "  =1+1",
        },
        claim=None,
    )
    app.state.store.record_claim_snapshot(
        claim_id="EXP-CSV-3",
        raw_claim_snapshot={
            "claim_id": "EXP-CSV-3",
            "amount": "80.00",
            "reason": "\t=1+1",
        },
        claim=None,
    )

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.get("/api/v1/audit-logs/export", params={"format": "csv"})
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/csv")
        assert resp.headers["cache-control"] == "no-store"
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-auditguard-export-rows"] == "4"
        assert resp.headers["x-auditguard-corrupted-lines"] == "1"
        cd = resp.headers["content-disposition"]
        assert cd.startswith('attachment; filename="auditguard_audit_logs_')
        assert cd.endswith('.csv"')
        assert cd.isascii()

        raw_bytes = resp.content
        assert raw_bytes.startswith(b"\xef\xbb\xbf")
        assert b"\r\n" in raw_bytes

        text = raw_bytes.decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == 4

        dec_row = rows[0]
        assert dec_row["event_id"] == "evt-csv-1"
        assert dec_row["employee_id"] == "'-remark"
        assert dec_row["claim_reason"] == '\'=HYPERLINK("http://x","y")'
        # 数值列合法负数金额绝不加单引号前缀
        assert dec_row["amount_cny"] == "-450.00"

        ovr_row = rows[1]
        assert ovr_row["event_id"] == "evt-csv-2"
        assert ovr_row["override_reason"] == '\'=1+1\n"第二行说明"'
        assert ovr_row["amount_cny"] == "-450.00"

        # 端到端验证前导空格与制表符绕过消毒
        assert rows[2]["claim_reason"] == "'  =1+1"
        assert rows[3]["claim_reason"] == "'\t=1+1"


def test_export_jsonl_empty_limit_and_read_error(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    _append_entries(
        log_path,
        [
            _decision_entry(
                "EXP-J1",
                event_id="evt-j1",
                policy_refs=("POL-1.1",),
                logged_at=t0,
            ),
            _decision_entry(
                "EXP-J2",
                event_id="evt-j2",
                policy_refs=("POL-1.10",),
                logged_at=t0 + timedelta(minutes=1),
            ),
        ],
    )

    app = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=tmp_path / "no_dist",
        max_export_rows=1,
        enable_file_lock=False,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 1. 超过 max_export_rows -> 422 EXPORT_LIMIT_EXCEEDED
        over = client.get("/api/v1/audit-logs/export", params={"format": "jsonl"})
        assert over.status_code == 422
        assert over.json()["error"]["code"] == "EXPORT_LIMIT_EXCEEDED"

        # 2. 收窄筛选命中 1 条 -> JSONL 正常流式返回
        ok = client.get(
            "/api/v1/audit-logs/export",
            params={"format": "jsonl", "policy_ref": "POL-1.1"},
        )
        assert ok.status_code == 200
        assert ok.headers["content-type"].startswith("application/x-ndjson")
        assert ok.headers["x-auditguard-export-rows"] == "1"
        lines = [line for line in ok.text.splitlines() if line.strip()]
        assert len(lines) == 1
        assert json.loads(lines[0])["event_id"] == "evt-j1"

        # 3. 0 条匹配：JSONL 返回 0 字节，CSV 返回 BOM + 表头行
        empty_jsonl = client.get(
            "/api/v1/audit-logs/export",
            params={"format": "jsonl", "claim_id": "NO-SUCH-CLAIM"},
        )
        assert empty_jsonl.status_code == 200
        assert empty_jsonl.content == b""
        assert empty_jsonl.headers["x-auditguard-export-rows"] == "0"

        empty_csv = client.get(
            "/api/v1/audit-logs/export",
            params={"format": "csv", "claim_id": "NO-SUCH-CLAIM"},
        )
        assert empty_csv.status_code == 200
        assert empty_csv.content.startswith(b"\xef\xbb\xbf")
        assert len(empty_csv.content.decode("utf-8-sig").splitlines()) == 1

        # 4. 非法导出格式 / naive 时间戳 -> 422 VALIDATION_ERROR
        bad_fmt = client.get("/api/v1/audit-logs/export", params={"format": "xlsx"})
        assert bad_fmt.status_code == 422
        assert bad_fmt.json()["error"]["code"] == "VALIDATION_ERROR"

        naive_from = client.get(
            "/api/v1/audit-logs/export",
            params={"format": "csv", "from": "2026-06-01T10:00:00"},
        )
        assert naive_from.status_code == 422
        assert naive_from.json()["error"]["code"] == "VALIDATION_ERROR"

    # 5. 账本不可读（指向目录）-> 503 AUDIT_LOG_READ_ERROR，绝不返回空 CSV
    unreadable_dir = tmp_path / "unreadable_ledger_dir"
    unreadable_dir.mkdir()
    broken_app = create_app(
        log_path=unreadable_dir,
        db_path=tmp_path / "broken_wb.db",
        dist_dir=tmp_path / "no_dist",
        enable_file_lock=False,
    )
    with TestClient(broken_app, base_url="http://127.0.0.1:8000") as broken_client:
        err = broken_client.get("/api/v1/audit-logs/export", params={"format": "csv"})
        assert err.status_code == 503
        assert err.json()["error"]["code"] == "AUDIT_LOG_READ_ERROR"


# ──────────────────────────────────────────────
# 5. 快照偏移零阻塞并发导出（零 time.sleep）
# ──────────────────────────────────────────────


def test_streaming_export_does_not_block_concurrent_audit_log_appends(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    for idx in range(5):
        logger.log_decision(
            AuditResult(status="AUTO_PASS", claim_id=f"EXP-INIT-{idx}"),
            steps_executed=4,
            llm_called=False,
        )

    flt = AuditLogFilter()
    prepared = prepare_audit_export(
        log_path=log_path, export_format="csv", flt=flt
    )
    assert prepared.matched_rows == 5

    gen = stream_audit_export(
        log_path=log_path,
        prepared=prepared,
        flt=flt,
        claim_export_meta={},
    )
    # 消费首块（BOM + 表头）后暂停生成器，此时模拟慢客户端挂起
    first_chunk = next(gen)
    assert first_chunk.startswith(b"\xef\xbb\xbf")

    # 并发向同一 audit.jsonl 追加 10 条新记录：不得被导出流阻塞或死锁
    writer_done = threading.Event()
    writer_errors: list[BaseException] = []

    def _concurrent_writer() -> None:
        try:
            writer_logger = AuditLogger(log_path)
            for idx in range(10):
                writer_logger.log_decision(
                    AuditResult(
                        status="AUTO_PASS", claim_id=f"EXP-LATE-{idx}"
                    ),
                    steps_executed=4,
                    llm_called=False,
                )
        except BaseException as exc:  # noqa: BLE001
            writer_errors.append(exc)
        finally:
            writer_done.set()

    writer = threading.Thread(target=_concurrent_writer, daemon=True)
    writer.start()
    assert writer_done.wait(timeout=5.0), "并发追加被导出流阻塞"
    writer.join(timeout=5.0)
    assert writer_errors == []

    # 继续排空导出流：应精准停在快照边界（5 条初始记录，绝不混入后期追加或半截行）
    rest_chunks = list(gen)
    csv_text = (first_chunk + b"".join(rest_chunks)).decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert [row["claim_id"] for row in rows] == [f"EXP-INIT-{i}" for i in range(5)]
    assert len(logger.read_entries(ignore_corrupted=False)) == 15


# ──────────────────────────────────────────────
# 6. 单端口 frontend/dist 静态与 SPA 托管边界
# ──────────────────────────────────────────────


def test_single_port_dist_hosting_boundaries_and_api_only_fallback(
    tmp_path: Path,
) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(
        "<!doctype html><html><body>SPA_INDEX_OK</body></html>",
        encoding="utf-8",
    )
    (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")

    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "wb.db",
        dist_dir=dist_dir,
        enable_file_lock=False,
    )

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 1. SPA 首页与前端路由回落 index.html（no-cache + 安全响应头）
        for spa_path in ("/", "/audit-trail", "/reviews", "/evals"):
            resp = client.get(spa_path)
            assert resp.status_code == 200
            assert "SPA_INDEX_OK" in resp.text
            assert resp.headers["cache-control"] == "no-cache"
            assert resp.headers["x-content-type-options"] == "nosniff"
            assert "content-security-policy" in resp.headers

        # 2. /assets/* 使用 immutable 强缓存
        asset = client.get("/assets/app.js")
        assert asset.status_code == 200
        assert "console.log('ok');" in asset.text
        assert asset.headers["cache-control"] == "public, max-age=31536000, immutable"

        # 3. 未知 API 与文档路径绝不回落 index.html，必须返回真实 JSON 404
        for reserved_path in (
            "/api/v1/does-not-exist",
            "/api",
            "/docs",
            "/redoc",
            "/openapi.json",
        ):
            r = client.get(reserved_path)
            assert r.status_code == 404
            assert r.json()["error"]["code"] == "NOT_FOUND"

        # 4. 带文件扩展名的未知路径绝不返回 200 index.html
        for missing_asset in ("/assets/missing.js", "/unknown.png"):
            r = client.get(missing_asset)
            assert r.status_code == 404
            assert r.json()["error"]["code"] == "NOT_FOUND"

        # 5. 目录穿越被拒绝
        traversal = client.get("/%2e%2e/secret.txt")
        assert traversal.status_code == 404
        assert "TOP_SECRET" not in traversal.text

    # 6. 无 dist 目录时纯 API 模式正常启动，零报错
    api_only_app = create_app(
        log_path=tmp_path / "audit2.jsonl",
        db_path=tmp_path / "wb2.db",
        dist_dir=tmp_path / "dist_not_built",
        enable_file_lock=False,
    )
    with TestClient(api_only_app, base_url="http://127.0.0.1:8000") as api_client:
        assert api_client.get("/api/v1/system/status").status_code == 200
        assert api_client.get("/").status_code == 404


# ──────────────────────────────────────────────
# 7. PR #10 红队审查 P1/P2 回归测试
# ──────────────────────────────────────────────


def test_rebuild_index_cli_rejects_when_lock_held_and_preserves_running_batch_jobs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """P1-1 回归：持锁冲突返回退出码 1 且不触库；离线重建绝不改写 RUNNING 的 batch_jobs。"""
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"
    _append_entries(
        log_path,
        [_decision_entry("EXP-LOCK-01", event_id="evt-lock-1", policy_refs=("POL-1.1",))],
    )

    store = WorkbenchStore(db_path=db_path, log_path=log_path)
    store.create_batch_job(
        job_id="job-running-keep",
        mode="mock",
        fault_injection="none",
        dataset_sha256="d" * 64,
        planned_count=10,
    )
    setup_conn = sqlite3.connect(str(db_path))
    try:
        setup_conn.execute(
            "UPDATE batch_jobs SET status = 'RUNNING' WHERE job_id = 'job-running-keep'"
        )
        setup_conn.commit()
    finally:
        setup_conn.close()
    # 确认初始状态为 RUNNING
    job_before = store.get_batch_job("job-running-keep")
    assert job_before is not None
    assert job_before.status == "RUNNING"

    # (a) 预先持锁：rebuild-index 必须返回 1 并向 stderr 输出冲突提示，且不触碰 DB
    lock_path = log_path.parent / ".workbench.lock"
    with SingleInstanceLock(lock_path):
        exit_locked = cli_main(
            ["rebuild-index", "--log-path", str(log_path), "--db-path", str(db_path)]
        )
        assert exit_locked == 1
        err_output = capsys.readouterr().err
        assert "单实例锁" in err_output or "正在运行" in err_output

    # (b) 释放锁后执行离线 rebuild-index：重建成功且 RUNNING 状态未被 recover_zombie_batch_jobs 改写
    exit_ok = cli_main(
        ["rebuild-index", "--log-path", str(log_path), "--db-path", str(db_path)]
    )
    assert exit_ok == 0
    _ = capsys.readouterr()

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT status FROM batch_jobs WHERE job_id = 'job-running-keep'"
        ).fetchone()
        assert row is not None
        assert row["status"] == "RUNNING"
    finally:
        conn.close()


def test_audit_logs_and_export_normalize_empty_string_filters_consistently(
    tmp_path: Path,
) -> None:
    """P1-2 回归：?claim_id=&policy_ref= 在 /audit-logs 与 /audit-logs/export 语义 100% 一致。"""
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"
    _append_entries(
        log_path,
        [
            _decision_entry("EXP-EMPTY-1", event_id="evt-emp-1", policy_refs=("POL-1.1",)),
            _override_entry(
                "EXP-EMPTY-1",
                event_id="evt-emp-2",
                original_policy_refs=("POL-1.1",),
            ),
        ],
    )

    app = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=tmp_path / "no_dist",
        enable_file_lock=False,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        list_resp = client.get("/api/v1/audit-logs?claim_id=&policy_ref=")
        assert list_resp.status_code == 200
        list_total = list_resp.json()["total"]
        assert list_total == 2

        export_resp = client.get(
            "/api/v1/audit-logs/export?format=jsonl&claim_id=&policy_ref="
        )
        assert export_resp.status_code == 200
        export_rows = int(export_resp.headers["x-auditguard-export-rows"])
        lines = [line for line in export_resp.text.splitlines() if line.strip()]
        assert export_rows == list_total == len(lines) == 2


def test_v3_to_v4_migration_refreshes_corrupted_line_count_from_nonempty_log(
    tmp_path: Path,
) -> None:
    """P1-3 回归：含 2 条损坏行的 audit.jsonl + 已同步指纹的 v3 DB 升级 v4 后，坏行计数与导出一致且不可重建表无损。"""
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"

    dec = _decision_entry(
        "EXP-MIG-01", event_id="evt-mig-dec-1", policy_refs=("POL-1.1", "POL-3.1")
    )
    ovr = _override_entry(
        "EXP-MIG-01", event_id="evt-mig-ovr-1", original_policy_refs=("POL-1.1",)
    )
    _append_entries(log_path, [dec, ovr])
    with log_path.open("ab") as fh:
        fh.write(b"{corrupted-json-1\n")
        fh.write(b"\xff\xfe bad-utf8-2\n")

    _seed_legacy_db(db_path, schema_version="3")
    # 写入与当前 audit.jsonl 完全一致的旧版 source_fingerprint（模拟已同步过的 v3 库）
    stat = log_path.stat()
    fingerprint = f"{log_path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('source_fingerprint', ?)",
            (fingerprint,),
        )
        conn.commit()
    finally:
        conn.close()

    app = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=tmp_path / "no_dist",
        enable_file_lock=False,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        list_resp = client.get("/api/v1/audit-logs")
        assert list_resp.status_code == 200
        assert list_resp.json()["corrupted_line_count"] == 2
        assert list_resp.json()["total"] == 2

        export_resp = client.get("/api/v1/audit-logs/export", params={"format": "jsonl"})
        assert export_resp.status_code == 200
        assert export_resp.headers["x-auditguard-corrupted-lines"] == "2"

    # 验证不可重建表 100% 无损
    verify_conn = sqlite3.connect(str(db_path))
    verify_conn.row_factory = sqlite3.Row
    try:
        snap = verify_conn.execute(
            "SELECT amount, reason FROM claim_snapshots WHERE claim_id = 'EXP-MIG-01'"
        ).fetchone()
        assert snap is not None
        assert snap["amount"] == "512.00"
        assert snap["reason"] == "客户接待餐费"

        idem = verify_conn.execute(
            "SELECT status FROM idempotency_keys WHERE idempotency_key = 'idem-legacy-key'"
        ).fetchone()
        assert idem is not None
        assert idem["status"] == "COMPLETED"

        job = verify_conn.execute(
            "SELECT report_id FROM batch_jobs WHERE job_id = 'job-v3-keep'"
        ).fetchone()
        assert job is not None
        assert job["report_id"] == "rep-01"
    finally:
        verify_conn.close()


def test_assets_traversal_never_immutable_and_jsonl_export_skips_snapshot_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-1 & P2-2 回归：/assets/%2e%2e/index.html 绝不返回 immutable；format=jsonl 不调用 get_claim_export_meta。"""
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(
        "<!doctype html><html><body>SPA_INDEX_OK</body></html>",
        encoding="utf-8",
    )
    (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

    log_path = tmp_path / "audit.jsonl"
    _append_entries(
        log_path,
        [_decision_entry("EXP-P2-1", event_id="evt-p2-1", policy_refs=("POL-1.1",))],
    )

    app = create_app(
        log_path=log_path,
        db_path=tmp_path / "wb_p2.db",
        dist_dir=dist_dir,
        enable_file_lock=False,
    )

    def _forbid_snapshot_load() -> dict[str, tuple[str | None, str | None]]:
        raise AssertionError("JSONL export must not call get_claim_export_meta")

    monkeypatch.setattr(app.state.store, "get_claim_export_meta", _forbid_snapshot_load)

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # P2-1: /assets/%2e%2e/index.html 绝不贴 immutable 缓存头
        resp = client.get("/assets/%2e%2e/index.html")
        assert resp.status_code in (200, 404)
        cache_control = resp.headers.get("cache-control", "")
        assert "immutable" not in cache_control.lower()
        if resp.status_code == 200:
            assert cache_control == "no-cache"

        # P2-2: format=jsonl 导出绝不触发 get_claim_export_meta
        jsonl_resp = client.get("/api/v1/audit-logs/export", params={"format": "jsonl"})
        assert jsonl_resp.status_code == 200
        assert jsonl_resp.headers["x-auditguard-export-rows"] == "1"


def test_spa_fallback_rejects_uppercase_reserved_prefix_and_extensionless_assets(
    tmp_path: Path,
) -> None:
    """D13 & D14 回归：/API/v1/does-not-exist 与 /assets/chunk 必须返回真实 JSON 404，绝不回落 index.html。"""
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(
        "<!doctype html><html><body>SPA_INDEX_OK</body></html>",
        encoding="utf-8",
    )
    (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "wb_spa_404.db",
        dist_dir=dist_dir,
        enable_file_lock=False,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 真实静态资源仍正常返回 200 + immutable
        asset_ok = client.get("/assets/app.js")
        assert asset_ok.status_code == 200
        assert asset_ok.headers.get("cache-control") == "public, max-age=31536000, immutable"

        # D13: 大小写变体保留前缀绝不回落 index.html
        for reserved_path in (
            "/API/v1/does-not-exist",
            "/Api/v1/claims",
            "/DOCS",
            "/Redoc",
            "/OPENAPI.JSON",
        ):
            resp = client.get(reserved_path)
            assert resp.status_code == 404, f"expected 404 for {reserved_path}"
            assert resp.headers.get("content-type", "").startswith("application/json")
            assert resp.json()["error"]["code"] == "NOT_FOUND"
            assert "SPA_INDEX_OK" not in resp.text

        # D14: 无扩展名的 /assets/* 缺失路径绝不回落 index.html
        for missing_asset_path in ("/assets/chunk", "/ASSETS/chunk", "/assets/nested/chunk"):
            resp = client.get(missing_asset_path)
            assert resp.status_code == 404, f"expected 404 for {missing_asset_path}"
            assert resp.headers.get("content-type", "").startswith("application/json")
            assert resp.json()["error"]["code"] == "NOT_FOUND"
            assert "SPA_INDEX_OK" not in resp.text

        # 普通 SPA 前端路由仍正常回落 index.html
        spa_resp = client.get("/reviews")
        assert spa_resp.status_code == 200
        assert "SPA_INDEX_OK" in spa_resp.text
