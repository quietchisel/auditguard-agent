"""SQLite WAL 只读索引：指纹同步、确定性重建、归并与并发安全。"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from auditguard.web.store import WorkbenchStore


def _store(db_path, log_path) -> WorkbenchStore:
    return WorkbenchStore(db_path=db_path, log_path=log_path)


def _all_claims(store: WorkbenchStore, **kwargs):
    defaults = {"page": 1, "page_size": 100, "effective_status": "ALL"}
    defaults.update(kwargs)
    return store.list_claims(**defaults)


def test_missing_log_yields_empty_projection(db_path, log_path) -> None:
    store = _store(db_path, log_path)
    items, total, pending = _all_claims(store)
    assert items == ()
    assert total == 0
    assert pending == 0
    assert db_path.exists()


def test_decision_projection_fields(db_path, log_path, audit_log, build_alert) -> None:
    entry = audit_log.decision(
        "EXP-2026-001",
        status="NEEDS_HUMAN_REVIEW",
        employee_id="EMP-001",
        alerts=(
            build_alert(policy_ref="POL-3.1", amount_diff="100.50"),
            build_alert(
                rule_id="RULE_B",
                policy_ref="Rule B: 跨单拆单规避审批",
                amount_diff="250.00",
            ),
        ),
    )
    store = _store(db_path, log_path)
    items, total, pending = _all_claims(store)
    assert total == 1
    assert pending == 1
    projection = items[0]
    assert projection.claim_id == "EXP-2026-001"
    assert projection.employee_id == "EMP-001"
    assert projection.effective_status == "NEEDS_HUMAN_REVIEW"
    assert projection.event_count == 1
    assert projection.etag == entry.event_id
    assert projection.rule_ids == ("RULE_B", "RULE_C")
    assert projection.policy_refs == ("POL-3.1", "Rule B: 跨单拆单规避审批")
    assert projection.max_amount_diff == Decimal("250.00")
    assert projection.has_system_fallback is False
    assert projection.has_infra_llm_error is False
    # M1 旧日志不包含 raw_claim：快照字段必须全部为 None。
    assert projection.raw_claim_snapshot is None
    assert projection.amount is None
    assert projection.merchant is None
    assert projection.reason is None
    assert projection.category is None
    assert projection.city is None
    assert projection.claim_date is None
    assert projection.nights is None
    assert projection.employee_level is None


def test_fallback_flags_are_distinct(db_path, log_path, audit_log, build_alert) -> None:
    audit_log.decision(
        "EXP-LLM-ERROR",
        alerts=(build_alert(policy_ref="SYSTEM_FALLBACK:LLM_ERROR"),),
    )
    audit_log.decision(
        "EXP-POLICY-ERROR",
        alerts=(build_alert(policy_ref="SYSTEM_FALLBACK:POLICY_ERROR"),),
    )
    audit_log.decision(
        "EXP-NORMAL",
        alerts=(build_alert(policy_ref="POL-3.1"),),
    )
    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 3
    by_id = {item.claim_id: item for item in items}

    assert by_id["EXP-LLM-ERROR"].has_system_fallback is True
    assert by_id["EXP-LLM-ERROR"].has_infra_llm_error is True
    assert by_id["EXP-POLICY-ERROR"].has_system_fallback is True
    assert by_id["EXP-POLICY-ERROR"].has_infra_llm_error is False
    assert by_id["EXP-NORMAL"].has_system_fallback is False
    assert by_id["EXP-NORMAL"].has_infra_llm_error is False


def test_human_override_locks_terminal_state_and_etag(
    db_path, log_path, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-2026-HR03",
        alerts=(build_alert(policy_ref="Rule B: 跨单拆单规避审批", amount_diff="250.00"),),
    )
    override = audit_log.override(
        "EXP-2026-HR03",
        decision="REJECT",
        approver_id="FIN-AUDITOR-01",
        reason="经核实连续拆单规避审批，予以退单",
    )
    # 终态锁定后即便再有新决策事件，effective_status 也不得漂移。
    later = audit_log.decision(
        "EXP-2026-HR03",
        status="AUTO_PASS",
        employee_id="EMP-001",
        alerts=(),
    )

    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 1
    projection = items[0]
    assert projection.effective_status == "OVERRIDDEN_REJECTED"
    assert projection.event_count == 3
    assert projection.etag == later.event_id
    assert projection.etag != override.event_id

    detail = store.get_claim("EXP-2026-HR03")
    assert detail is not None
    assert len(detail.events) == 3
    assert detail.events[1].entry.event_id == override.event_id


def test_multiple_decisions_are_merged(db_path, log_path, audit_log, build_alert) -> None:
    first = audit_log.decision(
        "EXP-MERGE",
        alerts=(build_alert(policy_ref="POL-3.1", amount_diff="10.00"),),
    )
    second = audit_log.decision(
        "EXP-MERGE",
        alerts=(build_alert(policy_ref="POL-3.2", amount_diff="20.00"),),
        employee_id=None,
    )
    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 1
    projection = items[0]
    assert projection.event_count == 2
    assert projection.etag == second.event_id
    assert projection.etag != first.event_id
    assert projection.policy_refs == ("POL-3.1", "POL-3.2")
    assert projection.max_amount_diff == Decimal("20.00")
    # 后续事件的 employee_id 为 None 时保留首个非空值。
    assert projection.employee_id == "EMP-001"


def test_corrupted_lines_are_isolated(db_path, log_path, audit_log) -> None:
    audit_log.decision("EXP-GOOD-1")
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("{this is not json}\n")
    audit_log.decision("EXP-GOOD-2")

    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 2
    assert {item.claim_id for item in items} == {"EXP-GOOD-1", "EXP-GOOD-2"}


def test_fingerprint_skips_rebuild_when_unchanged(db_path, log_path, audit_log) -> None:
    audit_log.decision("EXP-FINGERPRINT")
    store = _store(db_path, log_path)
    store.sync()

    with sqlite3.connect(db_path) as conn:
        first_updated = conn.execute(
            "SELECT updated_at FROM claims_projection"
        ).fetchone()[0]

    time.sleep(0.02)
    store.sync()
    with sqlite3.connect(db_path) as conn:
        second_updated = conn.execute(
            "SELECT updated_at FROM claims_projection"
        ).fetchone()[0]

    assert first_updated == second_updated


def test_new_log_lines_trigger_resync(db_path, log_path, audit_log) -> None:
    store = _store(db_path, log_path)
    assert _all_claims(store)[1] == 0

    audit_log.decision("EXP-AFTER-SYNC")
    items, total, _ = _all_claims(store)
    assert total == 1
    assert items[0].claim_id == "EXP-AFTER-SYNC"


def test_rebuild_is_deterministic(db_path, log_path, audit_log, build_alert) -> None:
    audit_log.decision(
        "EXP-DET-1",
        alerts=(build_alert(policy_ref="POL-3.1", amount_diff="88.80"),),
    )
    audit_log.decision("EXP-DET-2", status="AUTO_PASS", alerts=())

    first_store = _store(db_path, log_path)
    first_items, first_total, first_pending = _all_claims(first_store)

    db_path.unlink()
    second_store = _store(db_path, log_path)
    second_items, second_total, second_pending = _all_claims(second_store)

    assert (first_items, first_total, first_pending) == (
        second_items,
        second_total,
        second_pending,
    )


def test_legacy_database_schema_is_rebuilt(
    db_path, log_path, audit_log
) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE claims_projection (claim_id TEXT PRIMARY KEY)")

    audit_log.decision("EXP-LEGACY-DB")
    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 1
    assert items[0].claim_id == "EXP-LEGACY-DB"


def test_like_wildcards_are_escaped(db_path, log_path, audit_log) -> None:
    audit_log.decision("EXP_100%")
    audit_log.decision("EXPX100Y")

    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store, q="EXP_100%")
    assert total == 1
    assert items[0].claim_id == "EXP_100%"

    _, underscore_total, _ = _all_claims(store, q="EXPX100_")
    assert underscore_total == 0

    _, percent_total, _ = _all_claims(store, q="%")
    assert percent_total == 1
    assert items[0].claim_id == "EXP_100%"


def test_filters_and_pagination(db_path, log_path, audit_log, build_alert) -> None:
    audit_log.decision(
        "EXP-PASS", status="AUTO_PASS", alerts=()
    )
    for index in range(4):
        audit_log.decision(
            f"EXP-REVIEW-{index}",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
    audit_log.decision(
        "EXP-FALLBACK",
        alerts=(build_alert(policy_ref="SYSTEM_FALLBACK:LLM_ERROR"),),
    )

    store = _store(db_path, log_path)

    _, review_total, pending = _all_claims(
        store, effective_status="NEEDS_HUMAN_REVIEW"
    )
    assert review_total == 5
    assert pending == 5

    _, pass_total, _ = _all_claims(store, effective_status="AUTO_PASS")
    assert pass_total == 1

    _, rule_c_total, _ = _all_claims(store, rule_id="RULE_C")
    assert rule_c_total == 5

    _, fallback_total, _ = _all_claims(store, has_fallback=True)
    assert fallback_total == 1

    page_one, total, _ = _all_claims(store, page=1, page_size=2)
    page_three, _, _ = _all_claims(store, page=3, page_size=2)
    assert total == 6
    assert len(page_one) == 2
    assert len(page_three) == 2
    assert {item.claim_id for item in page_one}.isdisjoint(
        {item.claim_id for item in page_three}
    )


def test_threaded_reads_are_safe(db_path, log_path, audit_log) -> None:
    for index in range(20):
        audit_log.decision(f"EXP-THREAD-{index}")

    store = _store(db_path, log_path)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(10):
                _, total, _ = _all_claims(store, page_size=10)
                assert total == 20
        except BaseException as exc:  # noqa: BLE001 - 测试线程收集所有异常
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors


def _write_raw_decision(
    log_path, *, event_id: str, claim_id: str, logged_at: str
) -> None:
    payload = {
        "event_id": event_id,
        "event_type": "AUDIT_DECISION",
        "claim_id": claim_id,
        "employee_id": "EMP-TIME",
        "status": "AUTO_PASS",
        "alerts": [],
        "policy_version": "policy_v1",
        "llm_called": False,
        "steps_executed": 2,
        "processed_at": logged_at,
        "logged_at": logged_at,
    }
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def test_duplicate_event_ids_are_isolated(db_path, log_path, audit_log) -> None:
    """日志被整体复制追加时，重复 event_id 只保留首次出现，不拖垮重建。"""
    entry = audit_log.decision("EXP-DUP")
    original = log_path.read_text(encoding="utf-8")
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(original)

    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 1
    assert items[0].claim_id == "EXP-DUP"
    assert items[0].event_count == 1
    assert items[0].etag == entry.event_id

    detail = store.get_claim("EXP-DUP")
    assert detail is not None
    assert len(detail.events) == 1


def test_corrupted_projection_database_is_rebuilt(
    db_path, log_path, audit_log
) -> None:
    """半截/损坏的投影库应被丢弃重建，而不是让读接口永久 500。"""
    audit_log.decision("EXP-CORRUPT")
    db_path.write_bytes(b"not a sqlite database" * 512)

    store = _store(db_path, log_path)
    items, total, _ = _all_claims(store)
    assert total == 1
    assert items[0].claim_id == "EXP-CORRUPT"


def test_missing_projection_table_triggers_schema_rebuild(
    db_path, log_path, audit_log
) -> None:
    audit_log.decision("EXP-MISSING-TABLE")
    store = _store(db_path, log_path)
    store.sync()

    with sqlite3.connect(db_path) as conn:
        conn.execute("DROP TABLE claims_projection")

    fresh = _store(db_path, log_path)
    items, total, _ = _all_claims(fresh)
    assert total == 1
    assert items[0].claim_id == "EXP-MISSING-TABLE"


def test_concurrent_first_open_survives_wal_race(tmp_path) -> None:
    """多个独立 store 并发首次建库：WAL 切换竞态不得抛 database is locked。"""
    db_file = tmp_path / "race.db"
    log_file = tmp_path / "audit.jsonl"
    log_file.write_text("", encoding="utf-8")
    workers = 8
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            store = _store(db_file, log_file)
            barrier.wait(timeout=10)
            for _ in range(5):
                _, total, _ = _all_claims(store)
                assert total == 0
        except BaseException as exc:  # noqa: BLE001 - 测试线程收集所有异常
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert not errors


def test_event_time_filters(db_path, log_path) -> None:
    _write_raw_decision(
        log_path,
        event_id="time-1",
        claim_id="EXP-TIME-1",
        logged_at="2026-03-10T12:00:00.000000Z",
    )
    _write_raw_decision(
        log_path,
        event_id="time-2",
        claim_id="EXP-TIME-2",
        logged_at="2026-03-12T12:00:00.000000Z",
    )

    store = _store(db_path, log_path)
    records, total = store.list_events(
        page=1,
        page_size=100,
        from_time=datetime(2026, 3, 11, 12, 0, tzinfo=UTC),
    )
    assert total == 1
    assert records[0].entry.claim_id == "EXP-TIME-2"

    with pytest.raises(ValueError, match="显式时区"):
        store.list_events(
            page=1,
            page_size=100,
            from_time=datetime(2026, 3, 10, 12, 0),
        )


def test_cleanup_orphaned_in_progress_keys_removes_only_in_progress(
    db_path, log_path
) -> None:
    store = _store(db_path, log_path)
    endpoint = "POST /api/v1/claims/audit"

    assert (
        store.begin_idempotency(
            key="orphan-key", endpoint=endpoint, request_sha256="hash-orphan"
        ).state
        == "ACQUIRED"
    )
    assert (
        store.begin_idempotency(
            key="done-key", endpoint=endpoint, request_sha256="hash-done"
        ).state
        == "ACQUIRED"
    )
    store.complete_idempotency(
        key="done-key",
        endpoint=endpoint,
        status_code=200,
        response_json='{"ok": true}',
    )

    store.cleanup_orphaned_in_progress_keys()

    # IN_PROGRESS 孤儿键已被清理，可重新占位
    assert (
        store.begin_idempotency(
            key="orphan-key", endpoint=endpoint, request_sha256="hash-orphan"
        ).state
        == "ACQUIRED"
    )
    # COMPLETED 键不受影响，继续返回 REPLAY
    replayed = store.begin_idempotency(
        key="done-key", endpoint=endpoint, request_sha256="hash-done"
    )
    assert replayed.state == "REPLAY"
    assert replayed.response_json == '{"ok": true}'


def test_begin_idempotency_takes_over_stale_in_progress_key_past_ttl(
    db_path, log_path
) -> None:
    store = _store(db_path, log_path)
    endpoint = "POST /api/v1/claims/audit"

    assert (
        store.begin_idempotency(
            key="stale-key", endpoint=endpoint, request_sha256="hash-old"
        ).state
        == "ACQUIRED"
    )
    # 未超 TTL 时仍返回 IN_PROGRESS
    assert (
        store.begin_idempotency(
            key="stale-key",
            endpoint=endpoint,
            request_sha256="hash-old",
            stale_ttl_seconds=60.0,
        ).state
        == "IN_PROGRESS"
    )

    # 回拨 created_at_utc 至 120 秒前，模拟陈旧挂起键
    stale_ts = (datetime.now(UTC) - timedelta(seconds=120)).isoformat(
        timespec="microseconds"
    )
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE idempotency_keys SET created_at_utc = ? "
            "WHERE idempotency_key = ? AND endpoint = ?",
            (stale_ts, "stale-key", endpoint),
        )
        conn.commit()

    taken_over = store.begin_idempotency(
        key="stale-key",
        endpoint=endpoint,
        request_sha256="hash-new",
        stale_ttl_seconds=60.0,
    )
    assert taken_over.state == "ACQUIRED"
