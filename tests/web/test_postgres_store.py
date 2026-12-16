"""
PR #16 Wave A — PostgreSQL 单库 ACID 事务 + Transactional Outbox Relay 集成测试

运行约定：
- `redact_database_url` 单元测试无需 Docker，默认 `pytest` 始终执行；
- 真实 PostgreSQL 16 集成测试由环境变量 ``AUDITGUARD_TEST_DATABASE_URL`` 驱动，
  未设置时通过 ``pytest.mark.skipif`` 跳过，确保无 Docker 环境默认回归全绿。
"""

from __future__ import annotations

import csv
import io
import json
import os
import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg
import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import AuditLogger
from auditguard.schemas import (
    Alert,
    AuditDecisionLogEntry,
    AuditResult,
    ExpenseClaim,
)
from auditguard.web.__main__ import main as web_cli_main
from auditguard.web.app import create_app
from auditguard.web.audit_export_service import AuditLogFilter
from auditguard.web.outbox_relay import OutboxRelay
from auditguard.web.pg_store import (
    ExportConcurrencyLimitError,
    PostgresWorkbenchStore,
    redact_database_url,
)
from auditguard.web.store import _LOG_ADAPTER, WorkbenchStore, _utc_iso

_TEST_PG_URL = (os.getenv("AUDITGUARD_TEST_DATABASE_URL") or "").strip()

pytestmark_pg = pytest.mark.skipif(
    not _TEST_PG_URL,
    reason="未设置 AUDITGUARD_TEST_DATABASE_URL，跳过真实 PostgreSQL 集成测试",
)

_TRUNCATE_TABLES = (
    "audit_outbox, audit_event_policy_refs, audit_events, "
    "claims_projection, claim_snapshots, idempotency_keys, batch_jobs"
)


# ──────────────────────────────────────────────
# 1. 密码脱敏单元测试（无外部依赖，始终运行）
# ──────────────────────────────────────────────


def test_redact_database_url_masks_uri_and_kv_passwords() -> None:
    uri = "postgresql://auditguard:s3cr3t_pass@127.0.0.1:55432/auditguard_test?sslmode=require"
    redacted_uri = redact_database_url(uri)
    assert "s3cr3t_pass" not in redacted_uri
    assert redacted_uri == (
        "postgresql://auditguard:***@127.0.0.1:55432/auditguard_test?sslmode=require"
    )

    kv = "host=127.0.0.1 port=55432 user=auditguard password=top_secret dbname=test"
    redacted_kv = redact_database_url(kv)
    assert "top_secret" not in redacted_kv
    assert "password=***" in redacted_kv

    kv_quoted = (
        "host=127.0.0.1 user=auditguard password='my #secret?/[pass' dbname=test"
    )
    redacted_kv_q = redact_database_url(kv_quoted)
    assert "my #secret?/[pass" not in redacted_kv_q
    assert "password=***" in redacted_kv_q

    kv_dquoted = (
        'host=127.0.0.1 user=auditguard password="dquote#pass?[1]" dbname=test'
    )
    redacted_kv_dq = redact_database_url(kv_dquoted)
    assert "dquote#pass?[1]" not in redacted_kv_dq
    assert "password=***" in redacted_kv_dq

    # 含 #、?、/、[、@ 等未编码特殊字符的 URI 密码必须完全脱敏
    for raw_pw in (
        "p#ssword1",
        "p?ssword2",
        "p/ssword3",
        "p[ssword4",
        "p@ss#word?/[5]",
    ):
        special_uri = (
            f"postgresql://auditguard:{raw_pw}@127.0.0.1:55432/auditguard_db"
        )
        masked = redact_database_url(special_uri)
        assert raw_pw not in masked, f"明文密码 {raw_pw!r} 泄露: {masked}"
        assert masked == "postgresql://auditguard:***@127.0.0.1:55432/auditguard_db"

    # 畸形 URI 且含 :// 与 @ 时必须 Fail-Closed，严禁原样返回明文
    malformed = "postgresql://[broken_secret_no_colon@127.0.0.1:55432/db"
    redacted_malformed = redact_database_url(malformed)
    assert "broken_secret_no_colon" not in redacted_malformed
    assert redacted_malformed == "<redacted-database-url>"

    query_pw = "postgresql://auditguard@127.0.0.1:55432/db?password=abc123&sslmode=disable"
    redacted_q = redact_database_url(query_pw)
    assert "abc123" not in redacted_q
    assert "password=***" in redacted_q

    no_pw = "postgresql://auditguard@127.0.0.1:55432/auditguard_test"
    assert redact_database_url(no_pw) == no_pw
    assert redact_database_url("") == ""


# ──────────────────────────────────────────────
# 2. 真实 PostgreSQL 16 集成测试夹具
# ──────────────────────────────────────────────


def _make_violation_claim(claim_id: str, employee_id: str = "EMP_PG_01") -> dict[str, Any]:
    """构造必然触发 Rule A/B 并进入 NEEDS_HUMAN_REVIEW 的报销单。"""
    return {
        "claim_id": claim_id,
        "employee_id": employee_id,
        "employee_level": "staff",
        "amount": "2800.00",
        "claim_date": "2026-03-10",
        "reason": "上海出差住宿三晚超标",
        "merchant": "上海某五星酒店",
        "category": "lodging",
        "city": "上海",
        "nights": 3,
    }


def _make_auto_pass_claim(claim_id: str, employee_id: str = "EMP_PG_02") -> dict[str, Any]:
    """构造必然 AUTO_PASS 的低风险差旅报销单。"""
    return {
        "claim_id": claim_id,
        "employee_id": employee_id,
        "employee_level": "staff",
        "amount": "85.50",
        "claim_date": "2026-03-11",
        "reason": "往返高铁站打车",
        "merchant": "滴滴出行",
        "category": "transport",
        "city": "北京",
        "nights": None,
    }


@pytest.fixture()
def pg_store(tmp_path: Path) -> Iterator[PostgresWorkbenchStore]:
    store = PostgresWorkbenchStore(
        database_url=_TEST_PG_URL,
        log_path=tmp_path / "audit.jsonl",
    )
    store.open(run_migrations=True)
    with store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(f"TRUNCATE TABLE {_TRUNCATE_TABLES} RESTART IDENTITY CASCADE")
    try:
        yield store
    finally:
        store.close()


def _create_pg_client(
    tmp_path: Path,
    *,
    enable_outbox_relay: bool = False,
    enable_file_lock: bool = True,
    raise_server_exceptions: bool = True,
) -> TestClient:
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        database_url=_TEST_PG_URL,
        enable_file_lock=enable_file_lock,
        enable_outbox_relay=enable_outbox_relay,
    )
    return TestClient(
        app,
        base_url="http://127.0.0.1",
        raise_server_exceptions=raise_server_exceptions,
    )


# ──────────────────────────────────────────────
# 3. 迁移幂等、咨询锁、SSOT 契约与多实例无文件锁阻塞
# ──────────────────────────────────────────────


@pytestmark_pg
def test_migrations_idempotent_ping_sync_noop_and_cli_migrate(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert pg_store.ping() is True
    assert pg_store.get_outbox_stats() == {
        "pending_count": 0,
        "delivered_count": 0,
        "dead_letter_count": 0,
    }

    # 并发重复执行迁移应受 pg_advisory_xact_lock 保护且幂等成功
    def _run_once() -> list[str]:
        return pg_store.run_migrations()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: _run_once(), range(4)))
    assert all(r == [] for r in results)

    # SSOT 契约：即使 audit.jsonl 已有历史条目，sync() 也严禁反向导入 PG
    legacy_log = AuditLogger(pg_store.log_path)
    legacy_log.log_decision(
        AuditResult(
            status="AUTO_PASS",
            alerts=(),
            claim_id="CLM_LEGACY_ONLY",
            processed_at=datetime.now(UTC),
        ),
        steps_executed=3,
        llm_called=False,
        employee_id="EMP_LEGACY",
    )
    pg_store.sync()
    items, total, _ = pg_store.list_claims(page=1, page_size=20, effective_status="ALL")
    assert total == 0
    assert items == ()

    # CLI `migrate` 子命令可执行且输出脱敏 URL（动态提取库名与密码，严禁硬编码）
    exit_code = web_cli_main(["migrate", "--database-url", _TEST_PG_URL])
    assert exit_code == 0
    captured = capsys.readouterr()
    parsed_test_url = urlsplit(_TEST_PG_URL)
    db_name = parsed_test_url.path.lstrip("/")
    assert db_name
    assert db_name in captured.out
    if parsed_test_url.password:
        assert parsed_test_url.password not in captured.out
    payload = json.loads(captured.out)
    assert payload["applied_migrations"] == []
    if parsed_test_url.password:
        assert "***" in payload["database_url"]

    # PG 模式跳过 SingleInstanceLock：两个启用 enable_file_lock=True 的实例指向同 log_path 不阻塞
    with (
        _create_pg_client(tmp_path, enable_file_lock=True) as c1,
        _create_pg_client(tmp_path, enable_file_lock=True) as c2,
    ):
        assert c1.get("/api/v1/system/status").status_code == 200
        assert c2.get("/api/v1/system/status").status_code == 200
        assert not (tmp_path / ".workbench.lock").exists()


# ──────────────────────────────────────────────
# 4. ACID 原子回滚测试（audit_outbox 故障注入）
# ──────────────────────────────────────────────


@pytestmark_pg
def test_acid_rollback_on_outbox_write_failure_audit_and_override(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _create_pg_client(
        tmp_path, enable_outbox_relay=False, raise_server_exceptions=False
    ) as client:
        store: PostgresWorkbenchStore = client.app.state.store

        # 1) 在审单路径的 audit_outbox 写入处注入故障 -> 全表回滚零残留
        def _boom(*args: Any, **kwargs: Any) -> None:
            raise psycopg.OperationalError("injected outbox write failure")

        monkeypatch.setattr(store, "_insert_outbox_event", _boom)

        audit_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_ROLLBACK_01"),
                "mode": "mock",
            },
            headers={"Idempotency-Key": "idem-rollback-audit-01"},
        )
        assert audit_resp.status_code == 500

        with store.connection() as conn, conn.cursor() as cur:
            for table in (
                "audit_events",
                "claims_projection",
                "claim_snapshots",
                "audit_event_policy_refs",
                "audit_outbox",
                "idempotency_keys",
            ):
                cur.execute(f"SELECT COUNT(*) AS cnt FROM {table}")
                row = cur.fetchone()
                assert row is not None
                assert int(row["cnt"]) == 0, f"表 {table} 存在未回滚残留"

        # 2) 恢复正常提交一笔 NEEDS_HUMAN_REVIEW 单据，再在 override 的 outbox 写入处注入故障
        monkeypatch.undo()
        ok_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_ROLLBACK_02"),
                "mode": "mock",
            },
            headers={"Idempotency-Key": "idem-rollback-audit-02"},
        )
        assert ok_resp.status_code == 200
        detail_resp = client.get("/api/v1/claims/CLM_ROLLBACK_02")
        assert detail_resp.status_code == 200
        original_etag = detail_resp.json()["etag"]

        monkeypatch.setattr(store, "_insert_outbox_event", _boom)
        override_resp = client.post(
            "/api/v1/claims/CLM_ROLLBACK_02/override",
            json={
                "approver_id": "MGR_PG_01",
                "decision": "APPROVE",
                "override_reason": "财务总监特批放行该超标住宿单",
            },
            headers={
                "Idempotency-Key": "idem-rollback-override-02",
                "If-Match": f'"{original_etag}"',
            },
        )
        assert override_resp.status_code == 500

        # 断言特批事务整体回滚且 IN_PROGRESS 幂等键被清理
        detail_after = client.get("/api/v1/claims/CLM_ROLLBACK_02").json()
        assert detail_after["effective_status"] == "NEEDS_HUMAN_REVIEW"
        assert detail_after["etag"] == original_etag
        assert len(detail_after["audit_events"]) == 1

        with store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM idempotency_keys "
                "WHERE idempotency_key = %s",
                ("idem-rollback-override-02",),
            )
            row = cur.fetchone()
            assert row is not None and int(row["cnt"]) == 0


# ──────────────────────────────────────────────
# 5. 跨连接并发行锁 & 强 ETag 竞态测试
# ──────────────────────────────────────────────


@pytestmark_pg
def test_concurrent_override_row_lock_and_strong_etag_race(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    with _create_pg_client(tmp_path, enable_outbox_relay=False) as client:
        audit_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_RACE_01"),
                "mode": "mock",
            },
        )
        assert audit_resp.status_code == 200
        initial_etag = client.get("/api/v1/claims/CLM_RACE_01").json()["etag"]

        # 场景 A：6 个线程/独立 PG 连接使用相同 If-Match 并发特批同一单据
        # 严格 1 个 200，其余 5 个 409 OVERRIDE_ALREADY_EXISTS（红线 10：终态冲突优先于陈旧 ETag），
        # 数据库中严格仅存 1 条 HUMAN_OVERRIDE。
        workers = 6
        barrier = threading.Barrier(workers)

        def _worker(idx: int) -> tuple[int, str | None]:
            barrier.wait()
            resp = client.post(
                "/api/v1/claims/CLM_RACE_01/override",
                json={
                    "approver_id": f"MGR_RACE_{idx}",
                    "decision": "APPROVE",
                    "override_reason": f"并发特批核准理由编号_{idx}",
                },
                headers={
                    "Idempotency-Key": f"idem-race-override-{idx}",
                    "If-Match": f'"{initial_etag}"',
                },
            )
            code = (
                resp.json().get("error", {}).get("code")
                if resp.status_code != 200
                else None
            )
            return resp.status_code, code

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_worker, range(workers)))

        statuses = [s for s, _ in results]
        assert statuses.count(200) == 1, results
        assert statuses.count(409) == workers - 1, results
        assert all(
            code == "OVERRIDE_ALREADY_EXISTS"
            for s, code in results
            if s == 409
        )

        with pg_store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM audit_events "
                "WHERE claim_id = %s AND event_type = 'HUMAN_OVERRIDE'",
                ("CLM_RACE_01",),
            )
            row = cur.fetchone()
            assert row is not None and int(row["cnt"]) == 1

        # 场景 B：同一单据在未终态时发生新审单导致 ETag 推进，携带旧 If-Match 特批严格返回 412
        r1 = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_ETAG_412"),
                "mode": "mock",
            },
        )
        assert r1.status_code == 200
        stale_etag = client.get("/api/v1/claims/CLM_ETAG_412").json()["etag"]

        r2 = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_ETAG_412"),
                "mode": "mock",
            },
        )
        assert r2.status_code == 200
        fresh_etag = client.get("/api/v1/claims/CLM_ETAG_412").json()["etag"]
        assert fresh_etag != stale_etag

        stale_resp = client.post(
            "/api/v1/claims/CLM_ETAG_412/override",
            json={
                "approver_id": "MGR_ETAG_01",
                "decision": "REJECT",
                "override_reason": "使用陈旧 ETag 尝试驳回",
            },
            headers={
                "Idempotency-Key": "idem-etag-412-stale",
                "If-Match": f'"{stale_etag}"',
            },
        )
        assert stale_resp.status_code == 412
        assert stale_resp.json()["error"]["code"] == "PRECONDITION_FAILED"

        # 校验自审禁止（casefold）
        self_resp = client.post(
            "/api/v1/claims/CLM_ETAG_412/override",
            json={
                "approver_id": "  emp_pg_01 ",
                "decision": "APPROVE",
                "override_reason": "尝试大小写变体自审自批",
            },
            headers={
                "Idempotency-Key": "idem-self-approval-01",
                "If-Match": f'"{fresh_etag}"',
            },
        )
        assert self_resp.status_code == 403
        assert self_resp.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"


# ──────────────────────────────────────────────
# 6. 跨连接 Idempotency-Key 并发与重放测试
# ──────────────────────────────────────────────


@pytestmark_pg
def test_cross_connection_idempotency_concurrency_and_replay(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    with _create_pg_client(tmp_path, enable_outbox_relay=False) as client:
        idem_key = f"idem-concurrent-{uuid.uuid4().hex[:8]}"
        body = {
            "raw_claim": _make_violation_claim("CLM_IDEM_01"),
            "mode": "mock",
        }
        workers = 5
        barrier = threading.Barrier(workers)

        def _submit(_: int) -> tuple[int, bool]:
            barrier.wait()
            resp = client.post(
                "/api/v1/claims/audit",
                json=body,
                headers={"Idempotency-Key": idem_key},
            )
            replayed = (
                bool(resp.json().get("idempotency_replayed"))
                if resp.status_code == 200
                else False
            )
            return resp.status_code, replayed

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_submit, range(workers)))

        # 严格只有 1 个首次执行（200 且 idempotency_replayed=False），其余为 409 或 200 replay
        first_exec = [r for r in results if r == (200, False)]
        assert len(first_exec) == 1, results
        for status, replayed in results:
            assert status in (200, 409)
            if status == 409:
                assert not replayed

        # 数据库仅落盘 1 条 AUDIT_DECISION
        with pg_store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM audit_events WHERE claim_id = %s",
                ("CLM_IDEM_01",),
            )
            row = cur.fetchone()
            assert row is not None and int(row["cnt"]) == 1

        # 完成后再次同 key 重放 -> 200 且 idempotency_replayed=True
        replay_resp = client.post(
            "/api/v1/claims/audit",
            json=body,
            headers={"Idempotency-Key": idem_key},
        )
        assert replay_resp.status_code == 200
        assert replay_resp.json()["idempotency_replayed"] is True

        # 同 key 异载荷 -> 422 IDEMPOTENCY_PAYLOAD_MISMATCH
        mismatch_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_IDEM_DIFF"),
                "mode": "mock",
            },
            headers={"Idempotency-Key": idem_key},
        )
        assert mismatch_resp.status_code == 422
        assert mismatch_resp.json()["error"]["code"] == "IDEMPOTENCY_PAYLOAD_MISMATCH"


# ──────────────────────────────────────────────
# 7. Transactional Outbox 投递、退避重试与毒丸 DEAD_LETTER 隔离测试
# ──────────────────────────────────────────────


@pytestmark_pg
def test_outbox_delivery_retry_and_dead_letter_isolation(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "worm_audit.jsonl"

    # 写入 2 条正常审单事件到 PG（产生 2 条 PENDING outbox）
    for cid in ("CLM_OB_01", "CLM_OB_02"):
        entry = AuditDecisionLogEntry(
            claim_id=cid,
            employee_id="EMP_OB_01",
            status="NEEDS_HUMAN_REVIEW",
            alerts=(
                Alert(
                    rule_id="RULE_A",
                    message="超标测试",
                    amount_diff=Decimal("500.00"),
                    policy_ref="POL-1.1",
                ),
            ),
            policy_version="policy_v1",
            llm_called=False,
            steps_executed=3,
            processed_at=datetime.now(UTC),
        )
        pg_store.commit_audit_decision(
            entry=entry,
            queued_for_review=True,
            raw_claim_snapshot=_make_violation_claim(cid),
        )

    assert pg_store.get_outbox_stats() == {
        "pending_count": 2,
        "delivered_count": 0,
        "dead_letter_count": 0,
    }

    # 1) 模拟首次写盘临时故障 -> 退避重试，随后恢复成功投递到 WORM audit.jsonl
    fail_once = {"remaining": 1}

    def _flaky_writer(payload_json: str) -> None:
        if fail_once["remaining"] > 0:
            fail_once["remaining"] -= 1
            raise OSError("simulated transient disk full")
        from auditguard.web.store import _LOG_ADAPTER

        AuditLogger(log_path).append_record(
            _LOG_ADAPTER.validate_json(payload_json)
        )

    relay = OutboxRelay(
        store=pg_store,
        log_path=log_path,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
        writer=_flaky_writer,
    )
    first_drain = relay.drain_once(batch_size=10)
    assert first_drain.fetched == 2
    assert first_drain.retried == 1
    assert first_drain.delivered == 1
    assert first_drain.dead_lettered == 0

    # 第二次 drain 立即重试之前失败的那条 -> 全部 DELIVERED
    second_drain = relay.drain_once(batch_size=10)
    assert second_drain.fetched == 1
    assert second_drain.delivered == 1
    assert pg_store.get_outbox_stats() == {
        "pending_count": 0,
        "delivered_count": 2,
        "dead_letter_count": 0,
    }

    worm_entries = AuditLogger(log_path).read_entries(ignore_corrupted=False)
    # 第一轮 CLM_OB_01 临时失败退避、CLM_OB_02 正常落盘，第二轮 CLM_OB_01 重试落盘
    assert [e.claim_id for e in worm_entries] == ["CLM_OB_02", "CLM_OB_01"]

    # 2) 注入毒丸记录（非法 JSON，max_attempts=2）+ 1 条后续正常事件 -> 毒丸隔离进 DEAD_LETTER，正常事件照常投递
    with pg_store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "INSERT INTO audit_outbox("
            "event_id, event_type, payload_json, status, attempts, max_attempts, next_retry_at"
            ") VALUES (%s, 'AUDIT_DECISION', %s, 'PENDING', 0, 2, NOW())",
            ("evt_poison_01", "{not-valid-json"),
        )

    good_entry = AuditDecisionLogEntry(
        claim_id="CLM_OB_03_GOOD",
        employee_id="EMP_OB_02",
        status="AUTO_PASS",
        alerts=(),
        policy_version="policy_v1",
        llm_called=False,
        steps_executed=3,
        processed_at=datetime.now(UTC),
    )
    pg_store.commit_audit_decision(
        entry=good_entry,
        queued_for_review=True,
        raw_claim_snapshot=_make_auto_pass_claim("CLM_OB_03_GOOD"),
    )

    real_relay = OutboxRelay(
        store=pg_store,
        log_path=log_path,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    )
    d1 = real_relay.drain_once(batch_size=10)
    assert d1.fetched == 2
    assert d1.retried == 1  # 毒丸第 1 次失败
    assert d1.delivered == 1  # 正常事件未被毒丸阻塞，同批投递成功
    assert d1.dead_lettered == 0

    d2 = real_relay.drain_once(batch_size=10)
    assert d2.fetched == 1
    assert d2.dead_lettered == 1  # 毒丸第 2 次达上限转 DEAD_LETTER
    assert pg_store.get_outbox_stats() == {
        "pending_count": 0,
        "delivered_count": 3,
        "dead_letter_count": 1,
    }
    worm_entries_after = AuditLogger(log_path).read_entries(ignore_corrupted=False)
    assert [e.claim_id for e in worm_entries_after] == [
        "CLM_OB_02",
        "CLM_OB_01",
        "CLM_OB_03_GOOD",
    ]


# ──────────────────────────────────────────────
# 8. 导出一致性、分页筛选、SSE 审单、沙箱隔离与 batch_jobs 全生命周期
# ──────────────────────────────────────────────


@pytestmark_pg
def test_pg_queries_export_consistency_and_batch_jobs_lifecycle(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    with _create_pg_client(tmp_path, enable_outbox_relay=False) as client:
        # 1) 审单 1 笔待审 + 1 笔自动放行（含公式注入风险事由验证 OWASP 消毒）
        formula_claim = _make_violation_claim("CLM_EXP_01", employee_id="EMP_EXP_1")
        formula_claim["reason"] = "=SUM(A1:A10) 恶意公式事由"
        r1 = client.post(
            "/api/v1/claims/audit",
            json={"raw_claim": formula_claim, "mode": "mock"},
        )
        assert r1.status_code == 200

        r2 = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_auto_pass_claim("CLM_EXP_02", employee_id="EMP_EXP_2"),
                "mode": "mock",
            },
        )
        assert r2.status_code == 200

        # 沙箱模式（携带 historical_claims）严禁污染 PG 持久化表
        sandbox_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_auto_pass_claim("CLM_SANDBOX_ONLY"),
                "historical_claims": [_make_auto_pass_claim("CLM_HIST_FAKE")],
                "mode": "mock",
            },
        )
        assert sandbox_resp.status_code == 200
        assert sandbox_resp.json()["queued_for_review"] is False
        assert client.get("/api/v1/claims/CLM_SANDBOX_ONLY").status_code == 404

        # 2) GET /api/v1/claims 与 GET /api/v1/audit-logs 分页筛选
        claims_all = client.get("/api/v1/claims", params={"effective_status": "ALL"})
        assert claims_all.status_code == 200
        assert claims_all.json()["total"] == 2
        assert claims_all.json()["pending_review_count"] == 1

        claims_q = client.get(
            "/api/v1/claims",
            params={"effective_status": "ALL", "q": "clm_exp_01"},
        )
        assert claims_q.status_code == 200
        assert claims_q.json()["total"] == 1

        logs_resp = client.get(
            "/api/v1/audit-logs",
            params={"employee_id": "EMP_EXP_1"},
        )
        assert logs_resp.status_code == 200
        assert logs_resp.json()["total"] == 1
        assert logs_resp.json()["corrupted_line_count"] == 0

        # 3) Outbox 尚未 drain（audit.jsonl 不存在），PG REPEATABLE READ 导出必须立即可见刚提交的单据
        assert not (tmp_path / "audit.jsonl").exists()

        csv_resp = client.get("/api/v1/audit-logs/export", params={"format": "csv"})
        assert csv_resp.status_code == 200
        assert csv_resp.headers["x-auditguard-export-rows"] == "2"
        assert csv_resp.headers["x-auditguard-corrupted-lines"] == "0"
        assert csv_resp.content.startswith(b"\xef\xbb\xbf")
        rows = list(csv.DictReader(io.StringIO(csv_resp.content.decode("utf-8-sig"))))
        assert len(rows) == 2
        row_by_claim = {row["claim_id"]: row for row in rows}
        assert row_by_claim["CLM_EXP_01"]["amount_cny"] == "2800.00"
        assert row_by_claim["CLM_EXP_01"]["claim_reason"].startswith("'=SUM")

        jsonl_resp = client.get("/api/v1/audit-logs/export", params={"format": "jsonl"})
        assert jsonl_resp.status_code == 200
        assert jsonl_resp.headers["x-auditguard-export-rows"] == "2"
        jsonl_lines = [
            json.loads(line)
            for line in jsonl_resp.text.splitlines()
            if line.strip()
        ]
        assert len(jsonl_lines) == 2

        # 4) batch_jobs 全生命周期：create -> RUNNING -> checkpoint -> ABORTED -> resume -> COMPLETED
        store: PostgresWorkbenchStore = client.app.state.store
        job = store.create_batch_job(
            job_id="job_pg_01",
            mode="mock",
            fault_injection="none",
            dataset_sha256="sha256_demo",
            planned_count=10,
        )
        assert job.status == "QUEUED"

        running = store.transition_batch_job_status(
            job_id="job_pg_01",
            expected_statuses=("QUEUED",),
            new_status="RUNNING",
        )
        assert running.status == "RUNNING"

        cp = store.update_batch_job_checkpoint(
            job_id="job_pg_01",
            completed_count=3,
            consecutive_llm_errors=0,
            checkpoint_json='{"cases":["C1","C2","C3"]}',
            latest_metrics_json='{"recall":1.0}',
        )
        assert cp.completed_count == 3

        # 默认多实例安全回收（300s 租约）绝不误杀刚更新的活跃任务
        assert store.recover_zombie_batch_jobs() == 0
        # 显式 0s 阈值或超时后可正常回收为 ABORTED
        recovered = store.recover_zombie_batch_jobs(stale_after_seconds=0.0)
        assert recovered == 1
        aborted = store.get_batch_job("job_pg_01")
        assert aborted is not None
        assert aborted.status == "ABORTED"
        assert aborted.abort_reason == "SERVER_RESTARTED"

        resumed = store.resume_batch_job_atomic(
            job_id="job_pg_01",
            new_mode="mock",
            new_fault_injection="none",
            completed_count=3,
        )
        assert resumed.status == "RUNNING"
        assert resumed.resume_count == 1

        completed = store.transition_batch_job_status(
            job_id="job_pg_01",
            expected_statuses=("RUNNING",),
            new_status="COMPLETED",
            completed_count=10,
            finished=True,
        )
        assert completed.status == "COMPLETED"
        assert completed.finished_at_utc is not None
        assert len(store.list_batch_jobs(limit=10)) == 1


@pytestmark_pg
def test_pg_stream_audit_and_idempotency_replay(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    with _create_pg_client(tmp_path, enable_outbox_relay=False) as client:
        idem_key = f"idem-pg-stream-{uuid.uuid4().hex[:8]}"
        body = {
            "raw_claim": _make_violation_claim("CLM_PG_STREAM_01"),
            "mode": "mock",
        }
        r1 = client.post(
            "/api/v1/claims/audit/stream",
            json=body,
            headers={"Idempotency-Key": idem_key},
        )
        assert r1.status_code == 200
        assert "event: complete" in r1.text
        assert client.get("/api/v1/claims/CLM_PG_STREAM_01").status_code == 200
        assert pg_store.get_outbox_stats()["pending_count"] == 1

        # 幂等重放流式端点
        r2 = client.post(
            "/api/v1/claims/audit/stream",
            json=body,
            headers={"Idempotency-Key": idem_key},
        )
        assert r2.status_code == 200
        assert '"idempotency_replayed":true' in r2.text
        assert pg_store.get_outbox_stats()["pending_count"] == 1


# ──────────────────────────────────────────────
# 9. 红队整改 5 项真实 PG 16 回归测试
# ──────────────────────────────────────────────


@pytestmark_pg
def test_pg_export_stream_repeatable_read_isolation_leak_free_and_semaphore(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    """
    验证：
    1. 导出连接真实处于 REPEATABLE READ + READ ONLY 事务隔离级别；
    2. 导出进行期间并发提交的新事件对当前导出流不可见（快照一致性）；
    3. 迭代中途关闭（GeneratorExit）与未启动直接 close() 均零连接泄露；
    4. 并发导出超过信号量上限时快速拒绝 503（ErrorResponse），释放后恢复正常。
    """
    first_entry = AuditDecisionLogEntry(
        claim_id="CLM_ISO_01",
        employee_id="EMP_ISO_01",
        status="AUTO_PASS",
        alerts=(),
        policy_version="policy_v1",
        llm_called=False,
        steps_executed=3,
        processed_at=datetime.now(UTC),
    )
    pg_store.commit_audit_decision(
        entry=first_entry,
        queued_for_review=True,
        raw_claim_snapshot=_make_auto_pass_claim("CLM_ISO_01", "EMP_ISO_01"),
    )

    # 1) 开启导出流并直接检查当前事务隔离级别与只读属性
    prepared, stream = pg_store.open_audit_export_stream(
        export_format="jsonl",
        flt=AuditLogFilter(),
    )
    assert prepared.matched_rows == 1
    with stream._conn.cursor() as cur:
        cur.execute("SHOW transaction_isolation")
        iso_row = cur.fetchone()
        assert iso_row is not None
        assert str(iso_row["transaction_isolation"]).lower() == "repeatable read"

        cur.execute("SHOW transaction_read_only")
        ro_row = cur.fetchone()
        assert ro_row is not None
        assert str(ro_row["transaction_read_only"]).lower() == "on"

    # 2) 在导出事务打开后并发提交一条新事件 -> 当前导出流快照不可见
    concurrent_entry = AuditDecisionLogEntry(
        claim_id="CLM_ISO_02_AFTER",
        employee_id="EMP_ISO_02",
        status="AUTO_PASS",
        alerts=(),
        policy_version="policy_v1",
        llm_called=False,
        steps_executed=3,
        processed_at=datetime.now(UTC),
    )
    pg_store.commit_audit_decision(
        entry=concurrent_entry,
        queued_for_review=True,
        raw_claim_snapshot=_make_auto_pass_claim("CLM_ISO_02_AFTER", "EMP_ISO_02"),
    )

    exported_lines = [json.loads(chunk.decode("utf-8")) for chunk in stream]
    assert [line["claim_id"] for line in exported_lines] == ["CLM_ISO_01"]
    assert stream.closed is True

    # 3) 验证未启动直接 close() 与中途关闭（GeneratorExit）均零连接泄露
    # 使用 max_size=2, max_export_concurrency=1 的紧约束连接池反复开关验证
    tight_store = PostgresWorkbenchStore(
        database_url=_TEST_PG_URL,
        log_path=tmp_path / "tight.jsonl",
        min_size=1,
        max_size=2,
        max_export_concurrency=1,
    )
    tight_store.open(run_migrations=False)
    try:
        # 3a) 未启动直接 close() 重复 6 次（远超 max_size=2 与 semaphore=1）
        for _ in range(6):
            _, unstarted = tight_store.open_audit_export_stream(
                export_format="csv",
                flt=AuditLogFilter(),
            )
            unstarted.close()
            unstarted.close()  # 幂等重复关闭

        # 3b) 启动读取第一块（CSV 表头）后立即中止（模拟客户端断开 / GeneratorExit）重复 6 次
        for _ in range(6):
            _, partial = tight_store.open_audit_export_stream(
                export_format="csv",
                flt=AuditLogFilter(),
            )
            header_chunk = next(partial)
            assert header_chunk.startswith(b"\xef\xbb\xbf")
            partial.close()

        # 3c) 并发信号量超限保护：占满 1 个槽位后再开流直接抛 ExportConcurrencyLimitError
        _, held = tight_store.open_audit_export_stream(
            export_format="jsonl",
            flt=AuditLogFilter(),
        )
        try:
            with pytest.raises(ExportConcurrencyLimitError):
                tight_store.open_audit_export_stream(
                    export_format="jsonl",
                    flt=AuditLogFilter(),
                )
        finally:
            held.close()
    finally:
        tight_store.close()

    # 4) HTTP 路由层验证并发信号量超限返回 503 ErrorResponse，释放后恢复 200
    with _create_pg_client(tmp_path, enable_outbox_relay=False) as client:
        app_store: PostgresWorkbenchStore = client.app.state.store
        held_streams = [
            app_store.open_audit_export_stream(
                export_format="jsonl", flt=AuditLogFilter()
            )[1]
            for _ in range(app_store.max_export_concurrency)
        ]
        try:
            resp_503 = client.get(
                "/api/v1/audit-logs/export", params={"format": "jsonl"}
            )
            assert resp_503.status_code == 503
            body_503 = resp_503.json()
            assert body_503["error"]["code"] == "EXPORT_CONCURRENCY_LIMIT"
            assert body_503["error"]["retryable"] is True
        finally:
            for s in held_streams:
                s.close()

        resp_ok = client.get(
            "/api/v1/audit-logs/export", params={"format": "jsonl"}
        )
        assert resp_ok.status_code == 200
        assert resp_ok.headers["x-auditguard-export-rows"] == "2"


@pytestmark_pg
def test_outbox_relay_per_item_isolation_and_nul_poison_sanitization(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    """
    验证 OutboxRelay 逐条独立短事务：
    批次含第 1 条正常事件 + 第 2 条含 \\x00 与明文凭据的毒丸事件 + 第 3 条正常事件：
    - 第 1、3 条一次 DELIVERED 且绝不重复写盘；
    - 第 2 条安全累加 attempts 并最终进入 DEAD_LETTER；
    - last_error 绝不含 \\x00 且连接串密码已脱敏。
    """
    log_path = tmp_path / "worm_per_item.jsonl"

    def _commit_good(claim_id: str) -> None:
        entry = AuditDecisionLogEntry(
            claim_id=claim_id,
            employee_id="EMP_PER_ITEM",
            status="AUTO_PASS",
            alerts=(),
            policy_version="policy_v1",
            llm_called=False,
            steps_executed=3,
            processed_at=datetime.now(UTC),
        )
        pg_store.commit_audit_decision(
            entry=entry,
            queued_for_review=True,
            raw_claim_snapshot=_make_auto_pass_claim(claim_id, "EMP_PER_ITEM"),
        )

    # 第 1 条正常事件
    _commit_good("CLM_ISO_OB_1")

    # 第 2 条毒丸事件（max_attempts=2）
    with pg_store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "INSERT INTO audit_outbox("
            "event_id, event_type, payload_json, status, attempts, max_attempts, next_retry_at"
            ") VALUES (%s, 'AUDIT_DECISION', %s, 'PENDING', 0, 2, NOW())",
            ("evt_poison_nul_02", '{"poison":true}'),
        )

    # 第 3 条正常事件
    _commit_good("CLM_ISO_OB_3")

    secret_pw = "p#ss_secret_outbox!"

    def _writer_with_nul_poison(payload_json: str) -> None:
        if '"poison":true' in payload_json:
            raise ValueError(
                f"bad payload \x00 \ud800 postgresql://auditguard:{secret_pw}@127.0.0.1:55432/db"
            )
        AuditLogger(log_path).append_record(
            _LOG_ADAPTER.validate_json(payload_json)
        )

    relay = OutboxRelay(
        store=pg_store,
        log_path=log_path,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
        writer=_writer_with_nul_poison,
    )

    # 第一轮：第 1 条 DELIVERED，第 2 条失败 retried=1，第 3 条 DELIVERED
    r1 = relay.drain_once(batch_size=10)
    assert r1.fetched == 3
    assert r1.delivered == 2
    assert r1.retried == 1
    assert r1.dead_lettered == 0

    # 第二轮：仅重拉第 2 条 -> 达到 max_attempts=2 转 DEAD_LETTER；第 1、3 条绝不重复写盘
    r2 = relay.drain_once(batch_size=10)
    assert r2.fetched == 1
    assert r2.delivered == 0
    assert r2.retried == 0
    assert r2.dead_lettered == 1

    assert pg_store.get_outbox_stats() == {
        "pending_count": 0,
        "delivered_count": 2,
        "dead_letter_count": 1,
    }

    worm_entries = AuditLogger(log_path).read_entries(ignore_corrupted=False)
    assert [e.claim_id for e in worm_entries] == ["CLM_ISO_OB_1", "CLM_ISO_OB_3"]

    with pg_store.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT status, attempts, last_error FROM audit_outbox WHERE event_id = %s",
            ("evt_poison_nul_02",),
        )
        poison_row = cur.fetchone()
        assert poison_row is not None
        assert poison_row["status"] == "DEAD_LETTER"
        assert int(poison_row["attempts"]) == 2
        last_error = str(poison_row["last_error"])
        assert "\x00" not in last_error
        assert secret_pw not in last_error
        assert "***" in last_error


@pytestmark_pg
def test_pg_multi_audit_override_lock_projection_parity_and_concurrent_etag(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    """
    验证：
    1. 同单多次审计（含 OVERRIDDEN_* 终态锁定后再审计）与 SQLite `_rebuild` 投影全字段语义等价；
    2. `commit_audit_decision` 与 `commit_human_override` 并发下（统一咨询锁保护），
       `claims_projection.etag` 始终等于 `audit_events` 中最高 `seq` 事件的 `event_id`。
    """
    claim_id = "CLM_PARITY_01"
    raw_claim = _make_violation_claim(claim_id, employee_id="EMP_PARITY_01")
    parsed_claim = ExpenseClaim.model_validate(raw_claim)

    t0 = datetime(2026, 3, 10, 10, 0, 0, tzinfo=UTC)
    e1 = AuditDecisionLogEntry(
        event_id="evt_parity_01",
        claim_id=claim_id,
        employee_id="EMP_PARITY_01",
        status="NEEDS_HUMAN_REVIEW",
        alerts=(
            Alert(
                rule_id="RULE_A",
                message="住宿超标",
                amount_diff=Decimal("300.00"),
                policy_ref="POL-1.1",
            ),
        ),
        policy_version="policy_v1",
        llm_called=False,
        steps_executed=3,
        processed_at=t0,
        logged_at=t0,
    )
    e2 = AuditDecisionLogEntry(
        event_id="evt_parity_02",
        claim_id=claim_id,
        employee_id="EMP_PARITY_01",
        status="NEEDS_HUMAN_REVIEW",
        alerts=(
            Alert(
                rule_id="RULE_B",
                message="拆单告警",
                amount_diff=Decimal("750.50"),
                policy_ref="POL-2.1",
            ),
            Alert(
                rule_id="RULE_C",
                message="LLM 降级",
                amount_diff=Decimal("0.00"),
                policy_ref="SYSTEM_FALLBACK:LLM_ERROR",
            ),
        ),
        policy_version="policy_v1",
        llm_called=True,
        steps_executed=4,
        processed_at=t0 + timedelta(seconds=10),
        logged_at=t0 + timedelta(seconds=10),
    )
    e4_post_override = AuditDecisionLogEntry(
        event_id="evt_parity_04_post",
        claim_id=claim_id,
        employee_id="EMP_PARITY_01",
        status="AUTO_PASS",
        alerts=(),
        policy_version="policy_v1",
        llm_called=False,
        steps_executed=3,
        processed_at=t0 + timedelta(seconds=30),
        logged_at=t0 + timedelta(seconds=30),
    )

    # 1) 在 PG 中依次执行 Audit1 -> Audit2 -> HumanOverride -> Audit3(终态锁定后再审计)
    pg_store.commit_audit_decision(
        entry=e1,
        queued_for_review=True,
        raw_claim_snapshot=raw_claim,
        claim=parsed_claim,
    )
    pg_store.commit_audit_decision(
        entry=e2,
        queued_for_review=True,
        raw_claim_snapshot=raw_claim,
        claim=parsed_claim,
    )
    override_resp = pg_store.commit_human_override(
        claim_id=claim_id,
        approver_id="MGR_PARITY_01",
        decision="APPROVE",
        override_reason="财务总监核准放行该单据",
        expected_etag=e2.event_id,
        decided_at=t0 + timedelta(seconds=20),
    )
    assert override_resp.effective_status == "OVERRIDDEN_APPROVED"
    eff_after, _ = pg_store.commit_audit_decision(
        entry=e4_post_override,
        queued_for_review=True,
        raw_claim_snapshot=raw_claim,
        claim=parsed_claim,
    )
    assert eff_after == "OVERRIDDEN_APPROVED"

    # 2) 将完全相同的事件序列写入 SQLite WorkbenchStore 并触发 _rebuild 投影
    sqlite_log = tmp_path / "sqlite_parity.jsonl"
    sqlite_db = tmp_path / "sqlite_parity.db"
    al = AuditLogger(sqlite_log)
    al.append_record(e1)
    al.append_record(e2)
    al.append_record(override_resp.override_record)
    al.append_record(e4_post_override)

    sq_store = WorkbenchStore(db_path=sqlite_db, log_path=sqlite_log)
    sq_store.record_claim_snapshot(
        claim_id=claim_id,
        raw_claim_snapshot=raw_claim,
        claim=parsed_claim,
    )
    sq_store.rebuild_index_only()

    pg_detail = pg_store.get_claim(claim_id)
    sq_detail = sq_store.get_claim(claim_id)
    assert pg_detail is not None and sq_detail is not None
    pg_p = pg_detail.projection
    sq_p = sq_detail.projection

    assert pg_p.claim_id == sq_p.claim_id
    assert pg_p.employee_id == sq_p.employee_id
    assert pg_p.effective_status == sq_p.effective_status == "OVERRIDDEN_APPROVED"
    assert pg_p.has_system_fallback == sq_p.has_system_fallback is True
    assert pg_p.has_infra_llm_error == sq_p.has_infra_llm_error is True
    assert pg_p.rule_ids == sq_p.rule_ids == ("RULE_A", "RULE_B", "RULE_C")
    assert pg_p.policy_refs == sq_p.policy_refs
    assert pg_p.max_amount_diff == sq_p.max_amount_diff == Decimal("750.50")
    assert pg_p.event_count == sq_p.event_count == 4
    assert pg_p.first_event_at == sq_p.first_event_at
    assert pg_p.last_event_at == sq_p.last_event_at
    assert pg_p.etag == sq_p.etag == e4_post_override.event_id
    assert pg_p.amount == sq_p.amount
    assert pg_p.merchant == sq_p.merchant
    assert pg_p.reason == sq_p.reason
    assert pg_p.category == sq_p.category
    assert pg_p.city == sq_p.city
    assert pg_p.claim_date == sq_p.claim_date
    assert pg_p.nights == sq_p.nights
    assert pg_p.employee_level == sq_p.employee_level

    # 3) 并发 commit_audit_decision 与 commit_human_override 下 etag 始终等于最高 seq 事件
    for round_idx in range(4):
        cid = f"CLM_CONC_ETAG_{round_idx}"
        raw_c = _make_violation_claim(cid, employee_id=f"EMP_CE_{round_idx}")
        base_t = datetime.now(UTC)
        init_entry = AuditDecisionLogEntry(
            claim_id=cid,
            employee_id=f"EMP_CE_{round_idx}",
            status="NEEDS_HUMAN_REVIEW",
            alerts=(
                Alert(
                    rule_id="RULE_A",
                    message="超标",
                    amount_diff=Decimal("200.00"),
                    policy_ref="POL-1.1",
                ),
            ),
            policy_version="policy_v1",
            llm_called=False,
            steps_executed=3,
            processed_at=base_t,
            logged_at=base_t,
        )
        pg_store.commit_audit_decision(
            entry=init_entry,
            queued_for_review=True,
            raw_claim_snapshot=raw_c,
        )

        barrier = threading.Barrier(2)

        def _do_audit(
            *,
            _barrier: threading.Barrier = barrier,
            _cid: str = cid,
            _round_idx: int = round_idx,
            _base_t: datetime = base_t,
            _raw_c: dict[str, Any] = raw_c,
        ) -> None:
            _barrier.wait()
            follow_entry = AuditDecisionLogEntry(
                claim_id=_cid,
                employee_id=f"EMP_CE_{_round_idx}",
                status="NEEDS_HUMAN_REVIEW",
                alerts=(
                    Alert(
                        rule_id="RULE_A",
                        message="再次审单",
                        amount_diff=Decimal("200.00"),
                        policy_ref="POL-1.1",
                    ),
                ),
                policy_version="policy_v1",
                llm_called=False,
                steps_executed=3,
                processed_at=_base_t + timedelta(seconds=1),
                logged_at=_base_t + timedelta(seconds=1),
            )
            pg_store.commit_audit_decision(
                entry=follow_entry,
                queued_for_review=True,
                raw_claim_snapshot=_raw_c,
            )

        def _do_override(
            *,
            _barrier: threading.Barrier = barrier,
            _cid: str = cid,
            _expected_etag: str = init_entry.event_id,
            _base_t: datetime = base_t,
        ) -> None:
            _barrier.wait()
            try:
                pg_store.commit_human_override(
                    claim_id=_cid,
                    approver_id="MGR_CE_01",
                    decision="APPROVE",
                    override_reason="并发咨询锁一致性验证核准",
                    expected_etag=_expected_etag,
                    decided_at=_base_t + timedelta(seconds=2),
                )
            except ValueError:
                # 若审计线程先抢占锁并推进 ETag，特批可能因 StaleEtagError 拒绝，属合法串行结果
                pass

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_do_audit)
            f2 = pool.submit(_do_override)
            f1.result()
            f2.result()

        with pg_store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT event_id FROM audit_events "
                "WHERE claim_id = %s ORDER BY seq DESC LIMIT 1",
                (cid,),
            )
            top_event = cur.fetchone()
            cur.execute(
                "SELECT etag FROM claims_projection WHERE claim_id = %s",
                (cid,),
            )
            proj_row = cur.fetchone()
            assert top_event is not None and proj_row is not None
            assert str(proj_row["etag"]) == str(top_event["event_id"])


@pytestmark_pg
def test_pg_override_error_paths_lifespan_relay_and_closed_pool_guard(
    pg_store: PostgresWorkbenchStore,
    tmp_path: Path,
) -> None:
    """
    验证：
    1. commit_human_override 404 / 409 非待审 / 422 倒签错误路径；
    2. Step 4 `latency_ms` 为真实记录值（非硬编码 0.0 且字段完整）；
    3. lifespan(enable_outbox_relay=True) 后台轮询启停正常投递至 audit.jsonl；
    4. store.close() 后拒绝隐式重建连接池，仅显式 open() 可重新打开。
    """
    relay_log = tmp_path / "lifespan_relay_audit.jsonl"
    app = create_app(
        log_path=relay_log,
        database_url=_TEST_PG_URL,
        enable_file_lock=False,
        enable_outbox_relay=True,
        outbox_poll_interval_seconds=0.05,
    )
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1) 404 不存在单据
        r_404 = client.post(
            "/api/v1/claims/CLM_NOT_EXIST_404/override",
            json={
                "approver_id": "MGR_ERR_01",
                "decision": "APPROVE",
                "override_reason": "测试不存在单据的特批报错",
            },
            headers={
                "Idempotency-Key": "idem-err-404",
                "If-Match": '"evt_dummy"',
            },
        )
        assert r_404.status_code == 404
        assert r_404.json()["error"]["code"] == "CLAIM_NOT_FOUND"

        # 2) 409 非待审状态（AUTO_PASS 单据禁止特批）
        auto_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_auto_pass_claim("CLM_ERR_409_AUTO"),
                "mode": "mock",
            },
        )
        assert auto_resp.status_code == 200
        # 校验 Step 4 timing 存在且记录真实非负耗时
        step_timings = auto_resp.json()["step_timings"]
        step4_items = [s for s in step_timings if s["step_index"] == 4]
        assert len(step4_items) == 1
        assert step4_items[0]["step_code"] == "AUDIT_LOG_FSYNC"
        assert isinstance(step4_items[0]["latency_ms"], (int, float))
        assert step4_items[0]["latency_ms"] >= 0.0

        auto_etag = client.get("/api/v1/claims/CLM_ERR_409_AUTO").json()["etag"]
        r_409 = client.post(
            "/api/v1/claims/CLM_ERR_409_AUTO/override",
            json={
                "approver_id": "MGR_ERR_02",
                "decision": "REJECT",
                "override_reason": "尝试对自动放行单执行人工特批",
            },
            headers={
                "Idempotency-Key": "idem-err-409",
                "If-Match": f'"{auto_etag}"',
            },
        )
        assert r_409.status_code == 409
        assert r_409.json()["error"]["code"] == "INVALID_CLAIM_STATE_FOR_OVERRIDE"

        # 3) 422 审批时间倒签（decided_at < processed_at）
        viol_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "raw_claim": _make_violation_claim("CLM_ERR_422_BACKDATE"),
                "mode": "mock",
            },
        )
        assert viol_resp.status_code == 200
        viol_etag = client.get("/api/v1/claims/CLM_ERR_422_BACKDATE").json()["etag"]
        app.state.override_clock = lambda: datetime(2020, 1, 1, 0, 0, 0, tzinfo=UTC)
        r_422 = client.post(
            "/api/v1/claims/CLM_ERR_422_BACKDATE/override",
            json={
                "approver_id": "MGR_ERR_03",
                "decision": "APPROVE",
                "override_reason": "测试历史倒签时间戳被拒绝",
            },
            headers={
                "Idempotency-Key": "idem-err-422",
                "If-Match": f'"{viol_etag}"',
            },
        )
        assert r_422.status_code == 422
        assert r_422.json()["error"]["code"] == "BACKDATED_OVERRIDE_TIMESTAMP"

        # 4) 验证 lifespan 启动的后台 OutboxRelay 自动将上述 2 条事件投递到 audit.jsonl
        deadline = time.monotonic() + 5.0
        delivered_ids: list[str] = []
        while time.monotonic() < deadline:
            if relay_log.exists():
                entries = AuditLogger(relay_log).read_entries(ignore_corrupted=False)
                delivered_ids = [e.claim_id for e in entries]
                if len(delivered_ids) >= 2:
                    break
            time.sleep(0.05)
        assert set(delivered_ids) >= {"CLM_ERR_409_AUTO", "CLM_ERR_422_BACKDATE"}

    # 5) close() 后任何隐式访问必须抛 RuntimeError（拒绝静默重建泄露连接池），仅 open() 可重开
    guard_store = PostgresWorkbenchStore(
        database_url=_TEST_PG_URL,
        log_path=tmp_path / "guard.jsonl",
    )
    guard_store.open(run_migrations=False)
    assert guard_store.ping() is True
    guard_store.close()
    with pytest.raises(RuntimeError, match="已关闭"):
        guard_store.list_claims(page=1, page_size=10, effective_status="ALL")
    assert guard_store.ping() is False
    # 显式 open() 后恢复可用
    guard_store.open(run_migrations=False)
    try:
        assert guard_store.ping() is True
    finally:
        guard_store.close()


@pytestmark_pg
def test_pg_idempotency_stale_takeover_and_multi_instance_safe_cleanup(
    pg_store: PostgresWorkbenchStore,
) -> None:
    """
    验证：
    1. `begin_idempotency` 对未过期 IN_PROGRESS 返回 IN_PROGRESS，对超过 stale_ttl_seconds 的过期键可安全接管；
    2. PG 多实例启动清理仅删除过期孤儿幂等键与超时僵尸评测任务，绝不误杀活实例的活跃键与运行中任务。
    """
    endpoint = "POST /api/v1/claims/audit"
    # 1) 活跃 IN_PROGRESS 键：未超时前拒绝并发重入
    res_acq = pg_store.begin_idempotency(
        key="idem-takeover-01",
        endpoint=endpoint,
        request_sha256="sha_v1",
        stale_ttl_seconds=60.0,
    )
    assert res_acq.state == "ACQUIRED"

    res_busy = pg_store.begin_idempotency(
        key="idem-takeover-01",
        endpoint=endpoint,
        request_sha256="sha_v1",
        stale_ttl_seconds=60.0,
    )
    assert res_busy.state == "IN_PROGRESS"

    # 将该键回拨至 120 秒前 -> 超过 stale_ttl_seconds=60.0 后应被新请求安全接管
    stale_ts = _utc_iso(datetime.now(UTC) - timedelta(seconds=120))
    with pg_store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE idempotency_keys SET created_at_utc = %s "
            "WHERE idempotency_key = %s AND endpoint = %s",
            (stale_ts, "idem-takeover-01", endpoint),
        )

    res_taken = pg_store.begin_idempotency(
        key="idem-takeover-01",
        endpoint=endpoint,
        request_sha256="sha_v2_new",
        stale_ttl_seconds=60.0,
    )
    assert res_taken.state == "ACQUIRED"

    # 2) 多实例启动清理：构造 1 条过期孤儿键 + 1 条活跃键
    pg_store.begin_idempotency(
        key="idem-orphan-expired",
        endpoint=endpoint,
        request_sha256="sha_orphan",
    )
    pg_store.begin_idempotency(
        key="idem-live-active",
        endpoint=endpoint,
        request_sha256="sha_live",
    )
    with pg_store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE idempotency_keys SET created_at_utc = %s "
            "WHERE idempotency_key = %s AND endpoint = %s",
            (stale_ts, "idem-orphan-expired", endpoint),
        )

    deleted_keys = pg_store.cleanup_orphaned_in_progress_keys(
        stale_ttl_seconds=60.0
    )
    assert deleted_keys == 1

    with pg_store.connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT idempotency_key FROM idempotency_keys")
        remaining_keys = {str(r["idempotency_key"]) for r in cur.fetchall()}
    assert "idem-orphan-expired" not in remaining_keys
    assert "idem-live-active" in remaining_keys
    assert "idem-takeover-01" in remaining_keys

    # 3) 多实例僵尸任务回收：构造 1 条超时僵尸 RUNNING 任务 + 1 条活跃 RUNNING 任务
    now_iso = _utc_iso(datetime.now(UTC))
    stale_job_ts = _utc_iso(datetime.now(UTC) - timedelta(seconds=600))
    with pg_store.connection() as conn, conn.transaction(), conn.cursor() as cur:
        for jid, updated_ts in (
            ("job_zombie_stale", stale_job_ts),
            ("job_live_running", now_iso),
        ):
            cur.execute(
                "INSERT INTO batch_jobs("
                "job_id, status, mode, fault_injection, dataset_sha256, "
                "checkpoint_schema_version, planned_count, completed_count, "
                "consecutive_llm_errors, resume_count, checkpoint_json, "
                "created_at_utc, updated_at_utc"
                ") VALUES ("
                "%s, 'RUNNING', 'mock', 'none', 'sha_test', 1, 10, 2, 0, 0, "
                "'{\"cases\":[]}', %s, %s)",
                (jid, updated_ts, updated_ts),
            )

    recovered_jobs = pg_store.recover_zombie_batch_jobs(stale_after_seconds=300.0)
    assert recovered_jobs == 1

    stale_job = pg_store.get_batch_job("job_zombie_stale")
    live_job = pg_store.get_batch_job("job_live_running")
    assert stale_job is not None and stale_job.status == "ABORTED"
    assert stale_job.abort_reason == "SERVER_RESTARTED"
    assert live_job is not None and live_job.status == "RUNNING"
