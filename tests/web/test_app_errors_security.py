"""安全护栏：统一错误包、异常脱敏、请求体上限、安全响应头与无 CORS。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


def test_security_headers_on_success(client: TestClient) -> None:
    response = client.get("/api/v1/system/status")
    assert response.status_code == 200
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-request-id"].startswith("req_")


def test_security_headers_on_error(client: TestClient) -> None:
    response = client.get("/api/v1/claims/EXP-MISSING")
    assert response.status_code == 404
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-request-id"] == response.json()["error"]["request_id"]


def test_request_id_is_echoed_when_valid(client: TestClient) -> None:
    response = client.get(
        "/api/v1/system/status",
        headers={"X-Request-ID": "trace-123_abc"},
    )
    assert response.headers["x-request-id"] == "trace-123_abc"


def test_invalid_request_id_is_replaced(client: TestClient) -> None:
    response = client.get(
        "/api/v1/system/status",
        headers={"X-Request-ID": "bad id with spaces"},
    )
    generated = response.headers["x-request-id"]
    assert generated != "bad id with spaces"
    assert generated.startswith("req_")


def test_unknown_route_returns_unified_error(client: TestClient) -> None:
    response = client.get("/api/v1/not-a-route")
    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "NOT_FOUND"
    assert error["message"] == "请求的资源不存在"
    assert error["retryable"] is False


def test_wrong_method_returns_405(client: TestClient) -> None:
    response = client.post("/api/v1/claims", content=b"{}")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_oversized_body_returns_413(client: TestClient) -> None:
    response = client.post(
        "/api/v1/claims",
        content=b"x" * (256 * 1024 + 1),
    )
    assert response.status_code == 413
    error = response.json()["error"]
    assert error["code"] == "REQUEST_BODY_TOO_LARGE"
    assert "256 KB" in error["message"]


def test_body_at_limit_passes_middleware(client: TestClient) -> None:
    response = client.post(
        "/api/v1/claims",
        content=b"x" * (256 * 1024),
    )
    # 正好 256 KB 不触发 413，落到路由层 405。
    assert response.status_code == 405


def test_unhandled_exception_is_fully_redacted(make_app, monkeypatch) -> None:
    app = make_app()
    store = app.state.store
    secret_message = "secret /tmp/private/path sk-live-123456"

    def boom() -> None:
        raise RuntimeError(secret_message)

    monkeypatch.setattr(store, "_sync_unlocked", boom)
    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        response = client.get("/api/v1/claims")

    assert response.status_code == 500
    error = response.json()["error"]
    assert error["code"] == "INTERNAL_SERVER_ERROR"
    assert error["message"] == "服务内部错误，请稍后重试"
    for leaked in ("secret", "sk-live", "/tmp/private", "Traceback", "RuntimeError"):
        assert leaked not in response.text
    assert response.headers["x-request-id"].startswith("req_")


def test_validation_error_details_do_not_echo_input(client: TestClient) -> None:
    response = client.get("/api/v1/claims?page=secret-value")
    assert response.status_code == 422
    body = response.json()["error"]
    assert body["code"] == "VALIDATION_ERROR"
    assert "secret-value" not in response.text
    assert body["details"]["errors"]


def test_no_cors_headers_are_emitted(client: TestClient) -> None:
    response = client.options(
        "/api/v1/system/status",
        headers={
            "Origin": "http://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-credentials" not in response.headers


def test_docs_and_raw_openapi_are_disabled(client: TestClient) -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.0.0.1:8000",
        "localhost",
        "localhost:8123",
        "[::1]",
        "[::1]:8000",
    ],
)
def test_loopback_hosts_are_accepted(client: TestClient, host: str) -> None:
    response = client.get("/api/v1/system/status", headers={"Host": host})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8000",
        "192.168.1.10:8000",
        "0.0.0.0",
        "[::1",
        "localhost.evil.example",
    ],
)
def test_non_loopback_hosts_are_rejected(client: TestClient, host: str) -> None:
    response = client.get("/api/v1/system/status", headers={"Host": host})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "HOST_NOT_ALLOWED"
    assert response.headers["x-request-id"] == response.json()["error"]["request_id"]


def test_dns_rebinding_origin_is_rejected(make_app) -> None:
    """攻击者域名重绑定到 127.0.0.1 时，Host 头仍为攻击者域名。"""
    app = make_app()
    with TestClient(
        app,
        base_url="http://evil.example:8000",
        raise_server_exceptions=False,
    ) as evil_client:
        response = evil_client.get("/api/v1/claims?effective_status=ALL")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "HOST_NOT_ALLOWED"


def test_chunked_body_over_limit_is_rejected_without_buffering(
    client: TestClient,
) -> None:
    """无 Content-Length 的分块流在超过上限时立即 413，不整体缓冲。"""

    def chunks():
        for _ in range(16):
            yield b"x" * (64 * 1024)

    response = client.post("/api/v1/claims", content=chunks())
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "REQUEST_BODY_TOO_LARGE"
