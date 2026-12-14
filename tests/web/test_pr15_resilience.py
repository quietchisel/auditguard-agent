"""PR #15 Wave A Web 层回归测试：共享 httpx.AsyncClient 生命周期与跨请求在线熔断器。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from auditguard.agent import (
    OnlineCircuitBreaker,
    OpenAICompatibleClient,
    OpenAIConfig,
)
from auditguard.web.app import create_app


def _valid_claim(claim_id: str) -> dict[str, Any]:
    return {
        "claim_id": claim_id,
        "employee_id": "EMP-PR15",
        "employee_level": "staff",
        "amount": "180.00",
        "claim_date": "2026-06-01",
        "category": "meal",
        "city": "北京",
        "merchant": "测试餐厅",
        "reason": "客户项目沟通工作餐",
        "nights": None,
    }


def test_web_lifespan_initializes_and_closes_shared_httpx_async_client(
    tmp_path: Path,
) -> None:
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "workbench.db",
        enable_file_lock=False,
    )
    assert isinstance(app.state.llm_circuit_breaker, OnlineCircuitBreaker)
    assert app.state.llm_http_client is None

    captured_client: httpx.AsyncClient | None = None
    with TestClient(app, base_url="http://127.0.0.1") as client:
        captured_client = app.state.llm_http_client
        assert isinstance(captured_client, httpx.AsyncClient)
        assert captured_client.is_closed is False
        resp = client.get("/api/v1/system/status")
        assert resp.status_code == 200

    assert captured_client is not None
    assert captured_client.is_closed is True
    assert app.state.llm_http_client is None


def test_web_circuit_breaker_shared_across_live_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-web-cb-test")
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "workbench.db",
        enable_file_lock=False,
    )
    app.state.llm_circuit_breaker = OnlineCircuitBreaker(
        failure_threshold=2,
        recovery_timeout_seconds=60.0,
    )

    network_calls = 0

    async def _always_503(_req: httpx.Request) -> httpx.Response:
        nonlocal network_calls
        network_calls += 1
        return httpx.Response(503)

    app.state.live_llm_factory = lambda: OpenAICompatibleClient(
        OpenAIConfig(api_key="sk-web-cb-test", max_retries=0),
        async_transport=httpx.MockTransport(_always_503),
        circuit_breaker=app.state.llm_circuit_breaker,
    )

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 前两次 Live 请求命中 503，触发跨请求熔断器进入 OPEN
        for idx in (1, 2):
            r = client.post(
                "/api/v1/claims/audit",
                json={"raw_claim": _valid_claim(f"CLM-CB-{idx}"), "mode": "live"},
            )
            assert r.status_code == 200
            body = r.json()
            assert body["effective_status"] == "NEEDS_HUMAN_REVIEW"
            assert body["has_infra_llm_error"] is True
            assert "HTTPError 503" in body["trace"]["result"]["alerts"][0]["message"]

        assert network_calls == 2

        # 第 3 次请求直接命中熔断器快速失败（零网络调用），依然维持 SYSTEM_FALLBACK:LLM_ERROR 契约
        r3 = client.post(
            "/api/v1/claims/audit",
            json={"raw_claim": _valid_claim("CLM-CB-3"), "mode": "live"},
        )
        assert r3.status_code == 200
        body3 = r3.json()
        assert body3["effective_status"] == "NEEDS_HUMAN_REVIEW"
        assert body3["has_infra_llm_error"] is True
        assert (
            body3["trace"]["result"]["alerts"][0]["policy_ref"]
            == "SYSTEM_FALLBACK:LLM_ERROR"
        )
        assert (
            "LLMCircuitOpenError"
            in body3["trace"]["result"]["alerts"][0]["message"]
        )
        assert network_calls == 2
