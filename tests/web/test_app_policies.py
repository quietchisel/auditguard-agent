"""制度端点：12 条目录、别名归一化、缩进反例与路径穿越拦截。"""

from __future__ import annotations

from urllib.parse import quote

from fastapi.testclient import TestClient


def test_policy_document_lists_twelve_clauses(client: TestClient) -> None:
    response = client.get("/api/v1/policies/policy_v1")
    assert response.status_code == 200
    body = response.json()
    assert body["policy_version"] == "policy_v1"
    assert body["clause_count"] == 12
    assert len(body["clauses"]) == 12
    assert "POL-9.9" not in body["valid_clause_ids"]
    assert "POL-9.9" in body["raw_text"]
    first = body["clauses"][0]
    assert first["clause_id"] == "POL-1.1"
    assert first["line_number"] == 7


def test_policy_clause_by_canonical_id(client: TestClient) -> None:
    response = client.get("/api/v1/policies/policy_v1/clauses/POL-3.1")
    assert response.status_code == 200
    body = response.json()
    assert body["clause_id"] == "POL-3.1"
    assert body["chapter"] == "第 3 章 严禁报销负面清单（禁报项）"
    assert body["title"] == "烟草、酒水及含酒精饮品"
    assert body["body_text"].startswith("严禁报销任何卷烟")
    assert body["is_whitelisted"] is True


def test_policy_clause_alias_is_normalized(client: TestClient) -> None:
    alias = quote("Rule A: 住宿/交通硬超标", safe="")
    response = client.get(f"/api/v1/policies/policy_v1/clauses/{alias}")
    assert response.status_code == 200
    assert response.json()["clause_id"] == "POL-2.1"

    alias_b = quote("Rule B: 跨单拆单规避审批", safe="")
    response_b = client.get(f"/api/v1/policies/policy_v1/clauses/{alias_b}")
    assert response_b.status_code == 200
    assert response_b.json()["clause_id"] == "POL-1.2"


def test_indented_counterexample_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/policies/policy_v1/clauses/POL-9.9")
    assert response.status_code == 404
    body = response.json()["error"]
    assert body["code"] == "POLICY_CLAUSE_NOT_FOUND"
    assert body["request_id"].startswith("req_")
    assert body["retryable"] is False


def test_path_traversal_is_rejected(client: TestClient) -> None:
    traversal = quote("POL-1.1\\..\\secret", safe="")
    response = client.get(f"/api/v1/policies/policy_v1/clauses/{traversal}")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "POLICY_CLAUSE_NOT_FOUND"


def test_unknown_policy_version_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/policies/policy_v999")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "POLICY_NOT_FOUND"


def test_missing_policy_degrades_to_503(make_app, tmp_path) -> None:
    app = make_app(policy_path=tmp_path / "missing.md")
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        response = client.get("/api/v1/policies/policy_v1")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "POLICY_UNAVAILABLE"
