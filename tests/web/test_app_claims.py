"""单据只读端点：分页/过滤、金额字符串、M1 旧日志兼容与终态锁定。"""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_empty_claim_queue(client: TestClient) -> None:
    response = client.get("/api/v1/claims")
    assert response.status_code == 200
    assert response.json() == {
        "items": [],
        "total": 0,
        "page": 1,
        "page_size": 20,
        "pending_review_count": 0,
    }


def test_default_filter_only_pending_review(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision("EXP-PASS", status="AUTO_PASS", alerts=())
    audit_log.decision(
        "EXP-REVIEW",
        alerts=(build_alert(policy_ref="POL-3.1", amount_diff="100.50"),),
    )

    response = client.get("/api/v1/claims")
    body = response.json()
    assert body["total"] == 1
    assert body["pending_review_count"] == 1
    assert body["items"][0]["claim_id"] == "EXP-REVIEW"

    all_body = client.get("/api/v1/claims?effective_status=ALL").json()
    assert all_body["total"] == 2
    assert {item["claim_id"] for item in all_body["items"]} == {
        "EXP-PASS",
        "EXP-REVIEW",
    }


def test_claim_summary_money_is_string_and_snapshot_is_null(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-MONEY",
        alerts=(
            build_alert(
                policy_ref="Rule B: 跨单拆单规避审批",
                amount_diff="99990000.00",
            ),
        ),
    )
    body = client.get("/api/v1/claims").json()
    item = body["items"][0]
    assert item["max_amount_diff"] == "99990000.00"
    assert isinstance(item["max_amount_diff"], str)
    assert item["policy_refs"] == ["Rule B: 跨单拆单规避审批"]
    assert item["rule_ids"] == ["RULE_C"]
    assert item["raw_claim_snapshot"] is None
    assert item["amount"] is None
    assert item["merchant"] is None
    assert item["reason"] is None
    assert item["category"] is None
    assert item["city"] is None
    assert item["claim_date"] is None
    assert item["nights"] is None
    assert item["employee_level"] is None


def test_claim_detail_trace_and_canonical_clause(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-DETAIL",
        alerts=(
            build_alert(
                rule_id="RULE_B",
                policy_ref="Rule B: 跨单拆单规避审批",
                amount_diff="250.00",
            ),
            build_alert(
                rule_id="RULE_C",
                policy_ref="POL-3.1",
                amount_diff="0.00",
            ),
        ),
        latency_ms=12.5,
    )

    response = client.get("/api/v1/claims/EXP-DETAIL")
    assert response.status_code == 200
    body = response.json()
    assert body["claim_id"] == "EXP-DETAIL"
    assert body["effective_status"] == "NEEDS_HUMAN_REVIEW"
    assert body["trace"]["steps_executed"] == 4
    assert body["trace"]["llm_called"] is True
    assert body["trace"]["latency_ms"] == 12.5

    alerts = body["trace"]["result"]["alerts"]
    assert [alert["policy_ref"] for alert in alerts] == [
        "Rule B: 跨单拆单规避审批",
        "POL-3.1",
    ]
    assert alerts[0]["amount_diff"] == "250.00"
    assert alerts[0]["canonical_clause_id"] == "POL-1.2"
    assert alerts[1]["canonical_clause_id"] == "POL-3.1"
    assert len(body["audit_events"]) == 1
    assert body["audit_events"][0]["event_type"] == "AUDIT_DECISION"
    assert body["override_record"] is None


def test_system_fallback_has_no_canonical_clause(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-FALLBACK",
        alerts=(build_alert(policy_ref="SYSTEM_FALLBACK:LLM_ERROR"),),
    )
    body = client.get("/api/v1/claims/EXP-FALLBACK").json()
    assert body["has_system_fallback"] is True
    assert body["has_infra_llm_error"] is True
    alert = body["trace"]["result"]["alerts"][0]
    assert alert["canonical_clause_id"] is None


def test_human_override_is_exposed_in_detail(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-HR",
        alerts=(build_alert(policy_ref="Rule B: 跨单拆单规避审批"),),
    )
    override = audit_log.override(
        "EXP-HR",
        decision="REJECT",
        approver_id="FIN-AUDITOR-01",
        reason="经核实连续拆单规避审批，予以退单",
    )

    response = client.get("/api/v1/claims/EXP-HR")
    body = response.json()
    assert body["effective_status"] == "OVERRIDDEN_REJECTED"
    assert body["etag"] == override.event_id
    assert body["override_record"]["decision"] == "REJECT"
    assert body["override_record"]["approver_id"] == "FIN-AUDITOR-01"
    assert len(body["audit_events"]) == 2
    assert body["audit_events"][0]["event_type"] == "AUDIT_DECISION"
    assert body["audit_events"][1]["event_type"] == "HUMAN_OVERRIDE"


def test_unknown_claim_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/claims/EXP-NOT-EXIST")
    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "CLAIM_NOT_FOUND"
    assert error["retryable"] is False
    assert error["request_id"]


def test_claim_filters(client: TestClient, audit_log, build_alert) -> None:
    audit_log.decision(
        "EXP-RULE-C",
        alerts=(build_alert(policy_ref="POL-3.1"),),
    )
    audit_log.decision(
        "EXP-FALLBACK",
        alerts=(build_alert(policy_ref="SYSTEM_FALLBACK:LLM_ERROR"),),
    )

    rule_body = client.get("/api/v1/claims?rule_id=RULE_C").json()
    assert rule_body["total"] == 2

    fallback_body = client.get("/api/v1/claims?has_fallback=true").json()
    assert fallback_body["total"] == 1
    assert fallback_body["items"][0]["claim_id"] == "EXP-FALLBACK"

    search_body = client.get("/api/v1/claims?q=RULE-C").json()
    assert search_body["total"] == 1
    assert search_body["items"][0]["claim_id"] == "EXP-RULE-C"


def test_pagination_boundaries(client: TestClient, audit_log) -> None:
    for index in range(5):
        audit_log.decision(f"EXP-PAGE-{index}", status="AUTO_PASS", alerts=())

    page_body = client.get(
        "/api/v1/claims?effective_status=ALL&page=2&page_size=2"
    ).json()
    assert page_body["total"] == 5
    assert len(page_body["items"]) == 2
    assert page_body["page"] == 2
    assert page_body["page_size"] == 2

    out_of_range = client.get(
        "/api/v1/claims?effective_status=ALL&page=99&page_size=2"
    ).json()
    assert out_of_range["items"] == []
    assert out_of_range["total"] == 5


def test_invalid_pagination_returns_422(client: TestClient) -> None:
    for query in (
        "page=0",
        "page=-1",
        "page=1000001",
        "page=100000000000000000000",
        "page_size=0",
        "page_size=101",
        "effective_status=BOGUS",
        "rule_id=BOGUS",
        f"q={'x' * 201}",
    ):
        response = client.get(f"/api/v1/claims?{query}")
        assert response.status_code == 422, query
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_page_size_upper_bound_is_allowed(client: TestClient) -> None:
    response = client.get("/api/v1/claims?page_size=100")
    assert response.status_code == 200
    assert response.json()["page_size"] == 100


def test_legacy_multi_decimal_amount_is_preserved(
    client: TestClient, audit_log, build_alert
) -> None:
    """M1 历史 amount_diff 超过两位小数时不得让读端点 500，也不得舍入。"""
    audit_log.decision(
        "EXP-LEGACY-DECIMAL",
        alerts=(build_alert(policy_ref="POL-2.1", amount_diff="1.005"),),
    )

    summary = client.get("/api/v1/claims?effective_status=ALL")
    assert summary.status_code == 200
    assert summary.json()["items"][0]["max_amount_diff"] == "1.005"

    detail = client.get("/api/v1/claims/EXP-LEGACY-DECIMAL")
    assert detail.status_code == 200
    alert = detail.json()["trace"]["result"]["alerts"][0]
    assert alert["amount_diff"] == "1.005"

    logs = client.get("/api/v1/audit-logs")
    assert logs.status_code == 200
    assert logs.json()["items"][0]["alerts"][0]["amount_diff"] == "1.005"
