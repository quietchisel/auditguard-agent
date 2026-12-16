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
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import AuditLogger
from auditguard.schemas import Alert, AuditDecisionLogEntry, AuditResult
from auditguard.web.__main__ import main as web_cli_main
from auditguard.web.app import create_app
from auditguard.web.outbox_relay import OutboxRelay
from auditguard.web.pg_store import PostgresWorkbenchStore, redact_database_url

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

    # CLI `migrate` 子命令可执行且输出脱敏 URL（严禁包含明文密码）
    exit_code = web_cli_main(["migrate", "--database-url", _TEST_PG_URL])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "auditguard_test" in captured.out
    assert "auditguard_test@" not in captured.out
    payload = json.loads(captured.out)
    assert payload["applied_migrations"] == []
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

        recovered = store.recover_zombie_batch_jobs()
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
