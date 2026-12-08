"""OpenAPI SSOT：磁盘契约与运行时 app.openapi() 零漂移。"""

from __future__ import annotations

import json
from pathlib import Path

from auditguard.web.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
OPENAPI_PATH = REPO_ROOT / "frontend" / "openapi.json"


def test_disk_openapi_exists() -> None:
    assert OPENAPI_PATH.is_file()


def test_disk_openapi_matches_runtime_schema() -> None:
    disk = json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))
    runtime = create_app(enable_file_lock=False).openapi()
    assert disk == runtime


def test_openapi_contains_all_readonly_endpoints() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    assert set(schema["paths"]) == {
        "/api/v1/system/status",
        "/api/v1/system/presets",
        "/api/v1/policies/{version}",
        "/api/v1/policies/{version}/clauses/{clause_ref}",
        "/api/v1/claims",
        "/api/v1/claims/{claim_id}",
        "/api/v1/audit-logs",
    }
    for path_item in schema["paths"].values():
        assert set(path_item) == {"get"}


def test_openapi_declares_money_as_string() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    components = schema["components"]["schemas"]
    amount_schema = components["ClaimSummaryItem"]["properties"]["amount"]
    branches = amount_schema.get("anyOf", [amount_schema])
    assert any(branch.get("type") == "string" for branch in branches)

    alert_schema = components["AlertView"]["properties"]["amount_diff"]
    assert alert_schema.get("type") == "string"


def test_openapi_declares_unified_error_envelope() -> None:
    """所有只读端点的错误响应都必须是 ErrorResponse，禁止 HTTPValidationError。"""
    schema = create_app(enable_file_lock=False).openapi()
    expected_ref = {"$ref": "#/components/schemas/ErrorResponse"}
    for path, path_item in schema["paths"].items():
        operation = path_item["get"]
        for status in (400, 413, 422, 500):
            assert str(status) in operation["responses"], (path, status)
            schema_ref = operation["responses"][str(status)]["content"][
                "application/json"
            ]["schema"]
            assert schema_ref == expected_ref, (path, status)

    components = schema["components"]["schemas"]
    assert "ErrorEnvelope" in components
    assert "ErrorResponse" in components
    assert "HTTPValidationError" not in components
    assert "ValidationError" not in components


def test_openapi_declares_not_found_for_path_param_routes() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    expected_ref = {"$ref": "#/components/schemas/ErrorResponse"}
    for path in (
        "/api/v1/policies/{version}",
        "/api/v1/policies/{version}/clauses/{clause_ref}",
        "/api/v1/claims/{claim_id}",
    ):
        operation = schema["paths"][path]["get"]
        assert operation["responses"]["404"]["content"]["application/json"][
            "schema"
        ] == expected_ref


def test_openapi_is_deterministic() -> None:
    first = create_app(enable_file_lock=False).openapi()
    second = create_app(enable_file_lock=False).openapi()
    assert first == second
