"""POST /api/v1/claims/{claim_id}/override 与详情 related_claims_detail / ETag 回归测试。"""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import AuditLogger, HumanOverrideRecord
from auditguard.web.api_schemas import ClaimOverrideRequest
from auditguard.web.audit_service import compute_override_request_sha256


def _override_headers(
    etag: str | None,
    *,
    idempotency_key: str | None = None,
    quote_etag: bool = True,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if etag is not None:
        headers["If-Match"] = f'"{etag}"' if quote_etag else etag
    return headers


def _valid_override_body(
    *,
    approver_id: str = "FIN-AUDITOR-01",
    decision: str = "APPROVE",
    override_reason: str = "经核实专项接待批件齐全，同意特批放行。",
) -> dict[str, Any]:
    return {
        "approver_id": approver_id,
        "decision": decision,
        "override_reason": override_reason,
    }


def _submit_claim(
    client: TestClient,
    raw_claim: dict[str, Any],
    *,
    auto_attach_db_history: bool = True,
) -> dict[str, Any]:
    resp = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": raw_claim,
            "historical_claims": [],
            "auto_attach_db_history": auto_attach_db_history,
        },
        headers={"Idempotency-Key": f"audit-{uuid.uuid4().hex}"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


class TestOverrideHappyPathAndHeaders:
    """强 ETag 兼容（带引号/不带引号）、状态翻转与审计落盘验证。"""

    @pytest.mark.parametrize(
        ("decision", "expected_status", "quote_etag"),
        [
            ("APPROVE", "OVERRIDDEN_APPROVED", True),
            ("REJECT", "OVERRIDDEN_REJECTED", False),
        ],
    )
    def test_override_accepts_quoted_and_unquoted_strong_etag(
        self,
        client: TestClient,
        audit_log,
        build_alert,
        decision: str,
        expected_status: str,
        quote_etag: bool,
    ) -> None:
        claim_id = f"EXP-OVR-{decision}"
        entry = audit_log.decision(
            claim_id,
            employee_id="EMP-100",
            alerts=(build_alert(policy_ref="POL-3.1", amount_diff="100.00"),),
        )

        detail_before = client.get(f"/api/v1/claims/{claim_id}")
        assert detail_before.status_code == 200
        assert detail_before.headers["ETag"] == f'"{entry.event_id}"'
        assert detail_before.json()["etag"] == entry.event_id

        resp = client.post(
            f"/api/v1/claims/{claim_id}/override",
            json=_valid_override_body(
                approver_id="  FIN-008  ",
                decision=decision,
                override_reason="  经核实符合特批审批要求  ",
            ),
            headers=_override_headers(
                entry.event_id,
                idempotency_key=f"ovr-{uuid.uuid4().hex}",
                quote_etag=quote_etag,
            ),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["claim_id"] == claim_id
        assert body["effective_status"] == expected_status
        assert body["idempotency_replayed"] is False
        assert body["etag"] == body["override_record"]["event_id"]
        assert body["etag"] != entry.event_id
        assert resp.headers["ETag"] == f'"{body["etag"]}"'
        assert body["override_record"]["approver_id"] == "FIN-008"
        assert body["override_record"]["decision"] == decision
        assert body["override_record"]["override_reason"] == "经核实符合特批审批要求"

        detail_after = client.get(f"/api/v1/claims/{claim_id}")
        assert detail_after.status_code == 200
        after_body = detail_after.json()
        assert after_body["effective_status"] == expected_status
        assert after_body["etag"] == body["etag"]
        assert detail_after.headers["ETag"] == f'"{body["etag"]}"'
        assert after_body["override_record"]["event_id"] == body["etag"]


class TestOverrideErrorMapping:
    """全量异常映射：403 / 404 / 409 / 412 / 422。"""

    def test_404_claim_not_found(self, client: TestClient) -> None:
        resp = client.post(
            "/api/v1/claims/EXP-NOT-EXIST/override",
            json=_valid_override_body(),
            headers=_override_headers(
                "evt_fake", idempotency_key=f"ovr-{uuid.uuid4().hex}"
            ),
        )
        assert resp.status_code == 404
        assert resp.json()["error"]["code"] == "CLAIM_NOT_FOUND"

    @pytest.mark.parametrize(
        "approver_variant",
        ["EMP-203", "emp-203", " EMP-203 ", "  eMp-203  "],
    )
    def test_403_self_approval_forbidden_including_case_and_whitespace(
        self,
        client: TestClient,
        audit_log,
        build_alert,
        approver_variant: str,
    ) -> None:
        entry = audit_log.decision(
            "EXP-SOD-01",
            employee_id="  EMP-203  ",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        resp = client.post(
            "/api/v1/claims/EXP-SOD-01/override",
            json=_valid_override_body(approver_id=approver_variant),
            headers=_override_headers(
                entry.event_id, idempotency_key=f"sod-{uuid.uuid4().hex}"
            ),
        )
        assert resp.status_code == 403
        assert resp.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"
        assert resp.json()["error"]["retryable"] is False

    def test_409_invalid_claim_state_for_auto_pass_and_empty_alerts(
        self, client: TestClient, audit_log
    ) -> None:
        pass_entry = audit_log.decision(
            "EXP-AUTO-PASS", status="AUTO_PASS", alerts=()
        )
        resp_pass = client.post(
            "/api/v1/claims/EXP-AUTO-PASS/override",
            json=_valid_override_body(),
            headers=_override_headers(
                pass_entry.event_id, idempotency_key=f"pass-{uuid.uuid4().hex}"
            ),
        )
        assert resp_pass.status_code == 409
        assert resp_pass.json()["error"]["code"] == "INVALID_CLAIM_STATE_FOR_OVERRIDE"

        empty_alerts_entry = audit_log.decision(
            "EXP-EMPTY-ALERTS", status="NEEDS_HUMAN_REVIEW", alerts=()
        )
        resp_empty = client.post(
            "/api/v1/claims/EXP-EMPTY-ALERTS/override",
            json=_valid_override_body(),
            headers=_override_headers(
                empty_alerts_entry.event_id,
                idempotency_key=f"empty-{uuid.uuid4().hex}",
            ),
        )
        assert resp_empty.status_code == 409
        assert (
            resp_empty.json()["error"]["code"] == "INVALID_CLAIM_STATE_FOR_OVERRIDE"
        )

    def test_409_override_already_exists_takes_precedence_over_stale_etag(
        self, client: TestClient, audit_log, build_alert
    ) -> None:
        entry = audit_log.decision(
            "EXP-DUP-01",
            employee_id="EMP-301",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        first = client.post(
            "/api/v1/claims/EXP-DUP-01/override",
            json=_valid_override_body(decision="REJECT"),
            headers=_override_headers(
                entry.event_id, idempotency_key=f"dup1-{uuid.uuid4().hex}"
            ),
        )
        assert first.status_code == 200

        # 携带陈旧 ETag + 新幂等键二次特批 -> 必须优先报 409 OVERRIDE_ALREADY_EXISTS 而非 412
        second = client.post(
            "/api/v1/claims/EXP-DUP-01/override",
            json=_valid_override_body(approver_id="FIN-002", decision="APPROVE"),
            headers=_override_headers(
                entry.event_id, idempotency_key=f"dup2-{uuid.uuid4().hex}"
            ),
        )
        assert second.status_code == 409
        assert second.json()["error"]["code"] == "OVERRIDE_ALREADY_EXISTS"

    def test_409_idempotency_conflict_in_progress(
        self, make_app, audit_log, build_alert
    ) -> None:
        entry = audit_log.decision(
            "EXP-INPROG-01",
            employee_id="EMP-401",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        app = make_app()
        key = f"inprog-{uuid.uuid4().hex}"
        payload = ClaimOverrideRequest.model_validate(_valid_override_body())
        sha = compute_override_request_sha256("EXP-INPROG-01", payload)

        with TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as client:
            app.state.store.begin_idempotency(
                key=key,
                endpoint="POST /api/v1/claims/{claim_id}/override",
                request_sha256=sha,
            )
            resp = client.post(
                "/api/v1/claims/EXP-INPROG-01/override",
                json=_valid_override_body(),
                headers=_override_headers(entry.event_id, idempotency_key=key),
            )
            assert resp.status_code == 409
            error = resp.json()["error"]
            assert error["code"] == "IDEMPOTENCY_CONFLICT_IN_PROGRESS"
            assert error["retryable"] is True

    @pytest.mark.parametrize(
        "bad_if_match",
        [
            None,
            "",
            "   ",
            "*",
            'W/"evt_123"',
            'w/"evt_123"',
            '""',
            '"*"',
            '"stale_etag_value"',
            "stale_etag_value",
        ],
    )
    def test_412_precondition_failed_for_invalid_or_stale_if_match(
        self,
        client: TestClient,
        audit_log,
        build_alert,
        bad_if_match: str | None,
    ) -> None:
        audit_log.decision(
            "EXP-ETAG-01",
            employee_id="EMP-501",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        headers: dict[str, str] = {"Idempotency-Key": f"etag-{uuid.uuid4().hex}"}
        if bad_if_match is not None:
            headers["If-Match"] = bad_if_match

        resp = client.post(
            "/api/v1/claims/EXP-ETAG-01/override",
            json=_valid_override_body(),
            headers=headers,
        )
        assert resp.status_code == 412, bad_if_match
        assert resp.json()["error"]["code"] == "PRECONDITION_FAILED"

    @pytest.mark.parametrize(
        "bad_reason",
        [
            "",
            "   ",
            "同意",
            "好的呀",
            "a b c",
            "12345678",
            "。。。。。。",
            "----!!!!",
            "1234-5678!",
            "经核实同意\n放行",
        ],
    )
    def test_422_invalid_override_reason(
        self,
        client: TestClient,
        audit_log,
        build_alert,
        bad_reason: str,
    ) -> None:
        entry = audit_log.decision(
            "EXP-REASON-01",
            employee_id="EMP-601",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        resp = client.post(
            "/api/v1/claims/EXP-REASON-01/override",
            json=_valid_override_body(override_reason=bad_reason),
            headers=_override_headers(
                entry.event_id, idempotency_key=f"rsn-{uuid.uuid4().hex}"
            ),
        )
        assert resp.status_code == 422, bad_reason
        assert resp.json()["error"]["code"] == "INVALID_OVERRIDE_REASON"

    def test_422_rejects_client_supplied_decided_at_and_logged_at(
        self, client: TestClient, audit_log, build_alert
    ) -> None:
        entry = audit_log.decision(
            "EXP-EXTRA-01",
            employee_id="EMP-602",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        for forbidden_field in ("decided_at", "logged_at"):
            body = _valid_override_body()
            body[forbidden_field] = "2026-12-07T10:00:00Z"
            resp = client.post(
                "/api/v1/claims/EXP-EXTRA-01/override",
                json=body,
                headers=_override_headers(
                    entry.event_id, idempotency_key=f"ext-{uuid.uuid4().hex}"
                ),
            )
            assert resp.status_code == 422
            assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    def test_422_backdated_override_timestamp(
        self, make_app, audit_log, build_alert
    ) -> None:
        future_processed = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)
        entry = audit_log.decision(
            "EXP-BACKDATE-HTTP",
            employee_id="EMP-603",
            alerts=(build_alert(policy_ref="POL-3.1"),),
            processed_at=future_processed,
        )
        app = make_app()
        app.state.override_clock = lambda: future_processed - timedelta(seconds=5)

        with TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as client:
            resp = client.post(
                "/api/v1/claims/EXP-BACKDATE-HTTP/override",
                json=_valid_override_body(),
                headers=_override_headers(
                    entry.event_id, idempotency_key=f"bd-{uuid.uuid4().hex}"
                ),
            )
            assert resp.status_code == 422
            assert resp.json()["error"]["code"] == "BACKDATED_OVERRIDE_TIMESTAMP"

    def test_422_idempotency_payload_mismatch_same_and_cross_claim(
        self, client: TestClient, audit_log, build_alert
    ) -> None:
        entry1 = audit_log.decision(
            "EXP-MISMATCH-1",
            employee_id="EMP-701",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        entry2 = audit_log.decision(
            "EXP-MISMATCH-2",
            employee_id="EMP-702",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        shared_key = f"mismatch-{uuid.uuid4().hex}"
        first = client.post(
            "/api/v1/claims/EXP-MISMATCH-1/override",
            json=_valid_override_body(decision="APPROVE"),
            headers=_override_headers(entry1.event_id, idempotency_key=shared_key),
        )
        assert first.status_code == 200

        # 同单号 + 不同载荷 -> 422 IDEMPOTENCY_PAYLOAD_MISMATCH
        diff_body = client.post(
            "/api/v1/claims/EXP-MISMATCH-1/override",
            json=_valid_override_body(decision="REJECT"),
            headers=_override_headers(entry1.event_id, idempotency_key=shared_key),
        )
        assert diff_body.status_code == 422
        assert diff_body.json()["error"]["code"] == "IDEMPOTENCY_PAYLOAD_MISMATCH"

        # 跨单号复用同一 Idempotency-Key -> 422 IDEMPOTENCY_PAYLOAD_MISMATCH
        cross_claim = client.post(
            "/api/v1/claims/EXP-MISMATCH-2/override",
            json=_valid_override_body(decision="APPROVE"),
            headers=_override_headers(entry2.event_id, idempotency_key=shared_key),
        )
        assert cross_claim.status_code == 422
        assert cross_claim.json()["error"]["code"] == "IDEMPOTENCY_PAYLOAD_MISMATCH"

    def test_422_missing_idempotency_key(
        self, client: TestClient, audit_log, build_alert
    ) -> None:
        entry = audit_log.decision(
            "EXP-NOKEY-01",
            employee_id="EMP-703",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        resp = client.post(
            "/api/v1/claims/EXP-NOKEY-01/override",
            json=_valid_override_body(),
            headers={"If-Match": f'"{entry.event_id}"'},
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "INVALID_IDEMPOTENCY_KEY"


class TestOverrideIdempotencyReplayAndConcurrency:
    """断网旧 If-Match 同 Key 幂等重放 + 8 线程并发竞写压测。"""

    def test_network_retry_with_stale_if_match_and_same_key_replays_200(
        self, client: TestClient, audit_log, build_alert, log_path: Path
    ) -> None:
        entry = audit_log.decision(
            "EXP-REPLAY-01",
            employee_id="EMP-801",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )
        idem_key = f"replay-{uuid.uuid4().hex}"
        payload = _valid_override_body(decision="APPROVE")

        first = client.post(
            "/api/v1/claims/EXP-REPLAY-01/override",
            json=payload,
            headers=_override_headers(entry.event_id, idempotency_key=idem_key),
        )
        assert first.status_code == 200
        first_body = first.json()
        assert first_body["idempotency_replayed"] is False
        new_etag = first_body["etag"]
        assert new_etag != entry.event_id
        assert first.headers["ETag"] == f'"{new_etag}"'

        # 模拟断网重试：携带旧 If-Match + 相同 Idempotency-Key + 相同载荷 -> 必须命中幂等重放 200
        retry = client.post(
            "/api/v1/claims/EXP-REPLAY-01/override",
            json=payload,
            headers=_override_headers(entry.event_id, idempotency_key=idem_key),
        )
        assert retry.status_code == 200
        retry_body = retry.json()
        assert retry_body["idempotency_replayed"] is True
        assert retry_body["etag"] == new_etag
        assert retry_body["override_record"] == first_body["override_record"]
        assert retry.headers["ETag"] == f'"{new_etag}"'

        # 账本中该单据严格只有 1 条 HUMAN_OVERRIDE
        entries = AuditLogger(log_path).read_entries(claim_id="EXP-REPLAY-01")
        overrides = [e for e in entries if isinstance(e, HumanOverrideRecord)]
        assert len(overrides) == 1

    def test_eight_threads_concurrent_override_race_strictly_one_wins(
        self, make_app, audit_log, build_alert, log_path: Path
    ) -> None:
        """门禁必查项：8 线程 Barrier 同时特批同一单据 -> 严格 1 条 200，7 条 409，0 条 500/412。"""
        entry = audit_log.decision(
            "EXP-RACE-01",
            employee_id="EMP-901",
            alerts=(build_alert(policy_ref="POL-3.1", amount_diff="500.00"),),
        )
        # 额外放一张无关待审单，验证 pending_review_count 准确从 2 降为 1
        audit_log.decision(
            "EXP-RACE-OTHER",
            employee_id="EMP-902",
            alerts=(build_alert(policy_ref="POL-3.1"),),
        )

        app = make_app()
        worker_count = 8
        barrier = threading.Barrier(worker_count)

        with TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as shared_client:
            before_queue = shared_client.get("/api/v1/claims").json()
            assert before_queue["pending_review_count"] == 2

            def _worker(idx: int) -> tuple[int, str | None]:
                barrier.wait(timeout=10.0)
                resp = shared_client.post(
                    "/api/v1/claims/EXP-RACE-01/override",
                    json=_valid_override_body(
                        approver_id=f"FIN-RACE-{idx}",
                        decision="APPROVE",
                        override_reason=f"并发审批员{idx}确认材料齐全同意特批",
                    ),
                    headers=_override_headers(
                        entry.event_id,
                        idempotency_key=f"race-{idx}-{uuid.uuid4().hex}",
                    ),
                )
                err_code = (
                    resp.json()["error"]["code"]
                    if resp.status_code != 200
                    else None
                )
                return resp.status_code, err_code

            with ThreadPoolExecutor(max_workers=worker_count) as pool:
                results = list(pool.map(_worker, range(worker_count)))

            status_codes = [status for status, _ in results]
            assert status_codes.count(200) == 1, results
            assert status_codes.count(409) == worker_count - 1, results
            assert status_codes.count(500) == 0, results
            assert status_codes.count(412) == 0, results
            for status, code in results:
                if status == 409:
                    assert code == "OVERRIDE_ALREADY_EXISTS"

            after_queue = shared_client.get("/api/v1/claims").json()
            assert after_queue["pending_review_count"] == 1

        entries = AuditLogger(log_path).read_entries(claim_id="EXP-RACE-01")
        overrides = [e for e in entries if isinstance(e, HumanOverrideRecord)]
        assert len(overrides) == 1


class TestDetailRelatedClaimsRegression:
    """GET /api/v1/claims/{claim_id} 的 related_claims_detail 与 POL-1.2 隔离回归。"""

    def test_detail_returns_related_claims_for_3_day_split_and_updates_after_override(
        self, client: TestClient
    ) -> None:
        base_claims = [
            {
                "claim_id": "EXP-SPLIT-D1",
                "employee_id": "EMP-SPLIT-1",
                "employee_level": "staff",
                "amount": "800.00",
                "claim_date": "2026-03-10",
                "reason": "大董烤鸭客户商务餐费第一笔",
                "merchant": "大董烤鸭店",
                "category": "meal",
                "city": "北京",
                "nights": None,
            },
            {
                "claim_id": "EXP-SPLIT-D2",
                "employee_id": "EMP-SPLIT-1",
                "employee_level": "staff",
                "amount": "750.00",
                "claim_date": "2026-03-11",
                "reason": "大董烤鸭客户商务餐费第二笔",
                "merchant": "大董烤鸭店",
                "category": "meal",
                "city": "北京",
                "nights": None,
            },
            {
                "claim_id": "EXP-SPLIT-D3",
                "employee_id": "EMP-SPLIT-1",
                "employee_level": "staff",
                "amount": "700.00",
                "claim_date": "2026-03-12",
                "reason": "大董烤鸭客户商务餐费第三笔",
                "merchant": "大董烤鸭店",
                "category": "meal",
                "city": "北京",
                "nights": None,
            },
        ]
        for claim in base_claims:
            _submit_claim(client, claim)

        detail_resp = client.get("/api/v1/claims/EXP-SPLIT-D3")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["effective_status"] == "NEEDS_HUMAN_REVIEW"
        assert detail_resp.headers["ETag"] == f'"{detail["etag"]}"'

        related = detail["related_claims_detail"]
        assert len(related) == 3
        assert [item["claim_id"] for item in related] == [
            "EXP-SPLIT-D1",
            "EXP-SPLIT-D2",
            "EXP-SPLIT-D3",
        ]
        assert [item["amount"] for item in related] == ["800.00", "750.00", "700.00"]
        assert all(isinstance(item["amount"], str) for item in related)
        assert [item["is_target"] for item in related] == [False, False, True]
        assert all(item["in_triggered_window"] is True for item in related)

        # 特批退单后立即呈现 override_record 与翻转后的 ETag
        ovr = client.post(
            "/api/v1/claims/EXP-SPLIT-D3/override",
            json=_valid_override_body(
                approver_id="FIN-SPLIT-01",
                decision="REJECT",
                override_reason="连续3日拆分餐费合计2250元规避审批线，确认退单。",
            ),
            headers=_override_headers(
                detail["etag"], idempotency_key=f"split-{uuid.uuid4().hex}"
            ),
        )
        assert ovr.status_code == 200
        new_etag = ovr.json()["etag"]

        after_resp = client.get("/api/v1/claims/EXP-SPLIT-D3")
        assert after_resp.status_code == 200
        after = after_resp.json()
        assert after["effective_status"] == "OVERRIDDEN_REJECTED"
        assert after["etag"] == new_etag
        assert after_resp.headers["ETag"] == f'"{new_etag}"'
        assert after["override_record"]["decision"] == "REJECT"
        assert len(after["related_claims_detail"]) == 3

    def test_detail_returns_empty_related_claims_for_pol_1_2_single_large_claim(
        self, client: TestClient
    ) -> None:
        # 同一员工在 ±2 天内已有另一笔普通单，但当前单仅触发 POL-1.2 单笔大额（非 3 日拆单）
        _submit_claim(
            client,
            {
                "claim_id": "EXP-POL12-HIST",
                "employee_id": "EMP-POL12-1",
                "employee_level": "staff",
                "amount": "120.00",
                "claim_date": "2026-03-14",
                "reason": "市内拜访客户交通费",
                "merchant": "滴滴出行",
                "category": "transport",
                "city": "上海",
                "nights": None,
            },
        )
        _submit_claim(
            client,
            {
                "claim_id": "EXP-POL12-LARGE",
                "employee_id": "EMP-POL12-1",
                "employee_level": "staff",
                "amount": "2500.00",
                "claim_date": "2026-03-15",
                "reason": "年度技术大会团队团建餐费",
                "merchant": "和平饭店餐饮部",
                "category": "meal",
                "city": "上海",
                "nights": None,
            },
        )

        detail_resp = client.get("/api/v1/claims/EXP-POL12-LARGE")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        alerts = detail["trace"]["result"]["alerts"]
        assert any(
            a["rule_id"] == "RULE_B" and a["policy_ref"] == "POL-1.2"
            for a in alerts
        )
        assert detail["related_claims_detail"] == []

    def test_concurrent_audit_and_override_endpoints_share_path_lock(
        self,
        client: TestClient,
        audit_log,
        build_alert,
        log_path: Path,
    ) -> None:
        """P1-1 回归：/audit 与 /override 并发写同一 audit.jsonl 零损坏行且记录总数精确匹配。"""
        override_claims: list[tuple[str, str]] = []
        for idx in range(4):
            claim_id = f"EXP-CROSS-OVR-{idx:02d}"
            entry = audit_log.decision(
                claim_id,
                employee_id=f"EMP-CROSS-O-{idx:02d}",
                alerts=(build_alert(policy_ref="POL-3.1", amount_diff="100.00"),),
            )
            override_claims.append((claim_id, entry.event_id))

        audit_count = 4
        total_workers = len(override_claims) + audit_count
        barrier = threading.Barrier(total_workers)

        def _call_audit(idx: int) -> int:
            barrier.wait(timeout=10)
            resp = client.post(
                "/api/v1/claims/audit",
                json={
                    "mode": "mock",
                    "raw_claim": {
                        "claim_id": f"EXP-CROSS-AUD-{idx:02d}",
                        "employee_id": f"EMP-CROSS-A-{idx:02d}",
                        "employee_level": "staff",
                        "amount": "150.00",
                        "claim_date": "2026-03-16",
                        "reason": "跨端点并发写盘回归测试差旅交通费",
                        "merchant": "滴滴出行",
                        "category": "transport",
                        "city": "北京",
                        "nights": None,
                    },
                    "historical_claims": [],
                    "auto_attach_db_history": False,
                },
                headers={"Idempotency-Key": f"cross-aud-{uuid.uuid4().hex}"},
            )
            return resp.status_code

        def _call_override(claim_id: str, etag: str, idx: int) -> int:
            barrier.wait(timeout=10)
            resp = client.post(
                f"/api/v1/claims/{claim_id}/override",
                json=_valid_override_body(
                    approver_id=f"FIN-CROSS-{idx:02d}",
                    decision="APPROVE",
                    override_reason="跨端点并发写盘回归验证特批放行",
                ),
                headers=_override_headers(
                    etag,
                    idempotency_key=f"cross-ovr-{uuid.uuid4().hex}",
                ),
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=total_workers) as pool:
            futures = [pool.submit(_call_audit, i) for i in range(audit_count)]
            futures.extend(
                pool.submit(_call_override, cid, etag, i)
                for i, (cid, etag) in enumerate(override_claims)
            )
            statuses = [fut.result() for fut in futures]

        assert all(code == 200 for code in statuses), statuses
        entries = AuditLogger(log_path).read_entries(ignore_corrupted=False)
        assert len(entries) == len(override_claims) * 2 + audit_count
