"""审计黑匣子：事件分页、过滤、时间边界与金额字符串化。"""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_empty_audit_log(client: TestClient) -> None:
    response = client.get("/api/v1/audit-logs")
    assert response.status_code == 200
    assert response.json() == {
        "items": [],
        "total": 0,
        "page": 1,
        "page_size": 20,
        "corrupted_line_count": 0,
    }


def test_events_are_returned_newest_first(
    client: TestClient, audit_log, build_alert
) -> None:
    audit_log.decision(
        "EXP-LOG",
        alerts=(build_alert(policy_ref="POL-3.1", amount_diff="12.30"),),
    )
    audit_log.override(
        "EXP-LOG",
        decision="APPROVE",
        approver_id="FIN-001",
        reason="经核实属于合规公务支出，予以放行",
    )

    body = client.get("/api/v1/audit-logs").json()
    assert body["total"] == 2
    assert [item["event_type"] for item in body["items"]] == [
        "HUMAN_OVERRIDE",
        "AUDIT_DECISION",
    ]

    override_item = body["items"][0]
    assert override_item["decision"] == "APPROVE"
    assert override_item["approver_id"] == "FIN-001"
    assert override_item["alerts"] == []

    decision_item = body["items"][1]
    assert decision_item["status"] == "NEEDS_HUMAN_REVIEW"
    assert decision_item["employee_id"] == "EMP-001"
    assert decision_item["alerts"][0]["amount_diff"] == "12.30"
    assert decision_item["alerts"][0]["canonical_clause_id"] == "POL-3.1"


def test_event_filters(client: TestClient, audit_log, build_alert) -> None:
    audit_log.decision("EXP-A", employee_id="EMP-001", alerts=(build_alert(),))
    audit_log.decision("EXP-B", employee_id="EMP-002", alerts=(build_alert(),))
    audit_log.override(
        "EXP-A",
        decision="REJECT",
        approver_id="FIN-001",
        reason="经核实属于违规消费，予以退单",
    )

    override_body = client.get(
        "/api/v1/audit-logs?event_type=HUMAN_OVERRIDE"
    ).json()
    assert override_body["total"] == 1
    assert override_body["items"][0]["claim_id"] == "EXP-A"

    claim_body = client.get("/api/v1/audit-logs?claim_id=EXP-A").json()
    assert claim_body["total"] == 2

    employee_body = client.get(
        "/api/v1/audit-logs?employee_id=EMP-001"
    ).json()
    assert employee_body["total"] == 1

    approver_body = client.get(
        "/api/v1/audit-logs?approver_id=FIN-001"
    ).json()
    assert approver_body["total"] == 1


def test_time_window_filters(client: TestClient, audit_log) -> None:
    audit_log.decision("EXP-TIME", status="AUTO_PASS", alerts=())

    wide = client.get(
        "/api/v1/audit-logs?from=2000-01-01T00:00:00Z"
        "&to=2100-01-01T00:00:00Z"
    ).json()
    assert wide["total"] == 1

    ancient = client.get(
        "/api/v1/audit-logs?to=2000-01-01T00:00:00Z"
    ).json()
    assert ancient["total"] == 0


def test_naive_time_is_rejected(client: TestClient) -> None:
    response = client.get("/api/v1/audit-logs?from=2026-01-01T00:00:00")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_invalid_event_type_returns_422(client: TestClient) -> None:
    response = client.get("/api/v1/audit-logs?event_type=BOGUS")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_log_page_upper_bound_is_rejected(client: TestClient) -> None:
    response = client.get(
        "/api/v1/audit-logs?page=100000000000000000000"
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_log_pagination(client: TestClient, audit_log) -> None:
    for index in range(5):
        audit_log.decision(f"EXP-LOG-{index}", status="AUTO_PASS", alerts=())

    body = client.get("/api/v1/audit-logs?page=2&page_size=2").json()
    assert body["total"] == 5
    assert len(body["items"]) == 2
    assert body["page"] == 2

    last_page = client.get("/api/v1/audit-logs?page=3&page_size=2").json()
    assert len(last_page["items"]) == 1
