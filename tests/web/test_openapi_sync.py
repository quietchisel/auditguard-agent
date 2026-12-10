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


def test_openapi_contains_all_endpoints() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    assert set(schema["paths"]) == {
        "/api/v1/system/status",
        "/api/v1/system/presets",
        "/api/v1/policies/{version}",
        "/api/v1/policies/{version}/clauses/{clause_ref}",
        "/api/v1/claims",
        "/api/v1/claims/audit",
        "/api/v1/claims/audit/stream",
        "/api/v1/claims/{claim_id}",
        "/api/v1/claims/{claim_id}/override",
        "/api/v1/audit-logs",
        "/api/v1/audit-logs/export",
        "/api/v1/evals/reports",
        "/api/v1/evals/reports/{report_id}",
        "/api/v1/evals/runs",
        "/api/v1/evals/runs/{job_id}",
        "/api/v1/evals/runs/{job_id}/events",
        "/api/v1/evals/runs/{job_id}/cancel",
        "/api/v1/evals/runs/{job_id}/resume",
    }
    for path, path_item in schema["paths"].items():
        if path in {
            "/api/v1/claims/audit",
            "/api/v1/claims/audit/stream",
            "/api/v1/claims/{claim_id}/override",
            "/api/v1/evals/runs/{job_id}/cancel",
            "/api/v1/evals/runs/{job_id}/resume",
        }:
            assert set(path_item) == {"post"}
        elif path == "/api/v1/evals/runs":
            assert set(path_item) == {"get", "post"}
        else:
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
    """所有端点的错误响应都必须是 ErrorResponse，禁止 HTTPValidationError。"""
    schema = create_app(enable_file_lock=False).openapi()
    expected_ref = {"$ref": "#/components/schemas/ErrorResponse"}
    for path, path_item in schema["paths"].items():
        for method, operation in path_item.items():
            if path in {"/api/v1/claims/audit", "/api/v1/claims/audit/stream"}:
                expected_codes: tuple[int, ...] = (400, 409, 413, 422, 429, 500)
            elif path == "/api/v1/claims/{claim_id}/override":
                expected_codes = (400, 403, 404, 409, 412, 413, 422, 500)
            else:
                expected_codes = (400, 413, 422, 500)
            for status in expected_codes:
                assert str(status) in operation["responses"], (
                    path,
                    method,
                    status,
                )
                schema_ref = operation["responses"][str(status)]["content"][
                    "application/json"
                ]["schema"]
                assert schema_ref == expected_ref, (path, method, status)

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
        "/api/v1/evals/reports/{report_id}",
        "/api/v1/evals/runs/{job_id}",
        "/api/v1/evals/runs/{job_id}/events",
    ):
        operation = schema["paths"][path]["get"]
        assert operation["responses"]["404"]["content"]["application/json"][
            "schema"
        ] == expected_ref


def test_openapi_is_deterministic() -> None:
    first = create_app(enable_file_lock=False).openapi()
    second = create_app(enable_file_lock=False).openapi()
    assert first == second


def test_openapi_exposes_sse_stream_frames_and_related_claim_detail() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    components = schema["components"]["schemas"]
    for name in (
        "RelatedClaimDetail",
        "StepTimingItem",
        "SseStepUpdateEvent",
        "SseCompleteEvent",
        "SseErrorEvent",
    ):
        assert name in components

    assert (
        components["RelatedClaimDetail"]["properties"]["amount"]["type"]
        == "string"
    )
    stream_200 = schema["paths"]["/api/v1/claims/audit/stream"]["post"][
        "responses"
    ]["200"]
    assert "text/event-stream" in stream_200["content"]
    sse_schema = stream_200["content"]["text/event-stream"]["schema"]
    assert sse_schema["discriminator"]["propertyName"] == "event"
    assert len(sse_schema["oneOf"]) == 3


def test_openapi_exposes_override_contract_and_detail_related_claims() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    components = schema["components"]["schemas"]
    assert "ClaimOverrideRequest" in components
    assert "ClaimOverrideResponse" in components
    assert "related_claims_detail" in components["ClaimDetailResponse"]["properties"]

    override_req_props = components["ClaimOverrideRequest"]["properties"]
    assert set(override_req_props) == {"approver_id", "decision", "override_reason"}
    assert "decided_at" not in override_req_props
    assert "logged_at" not in override_req_props

    override_op = schema["paths"]["/api/v1/claims/{claim_id}/override"]["post"]
    for status_code in ("200", "403", "404", "409", "412", "422"):
        assert status_code in override_op["responses"]


def test_openapi_exposes_eval_sse_frames_and_report_document() -> None:
    schema = create_app(enable_file_lock=False).openapi()
    components = schema["components"]["schemas"]
    for name in (
        "EvalReportDocument",
        "EvalRunDetailResponse",
        "SseEvalSnapshotEvent",
        "SseEvalProgressEvent",
        "SseEvalCircuitBreakerEvent",
        "SseEvalDoneEvent",
    ):
        assert name in components

    events_200 = schema["paths"]["/api/v1/evals/runs/{job_id}/events"]["get"][
        "responses"
    ]["200"]
    assert "text/event-stream" in events_200["content"]
    sse_schema = events_200["content"]["text/event-stream"]["schema"]
    assert sse_schema["discriminator"]["propertyName"] == "event"
    assert len(sse_schema["oneOf"]) == 4
