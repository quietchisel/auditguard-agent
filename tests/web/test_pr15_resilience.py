"""PR #15 Wave A Web 层回归测试：共享 httpx.AsyncClient 生命周期与跨请求在线熔断器。"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from auditguard.agent import (
    AuditAgent,
    OnlineCircuitBreaker,
    OpenAICompatibleClient,
    OpenAIConfig,
)
from auditguard.audit_log import AuditLogger
from auditguard.web.app import create_app


def _ok_llm_body() -> bytes:
    return json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "is_compliant": True,
                                "confidence": 0.96,
                                "violations": [],
                            }
                        )
                    }
                }
            ]
        }
    ).encode("utf-8")


def _parse_sse_events(raw_body: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    current_event: str | None = None
    data_lines: list[str] = []
    for line in raw_body.splitlines():
        if not line:
            if current_event is not None and data_lines:
                events.append((current_event, json.loads("\n".join(data_lines))))
            current_event = None
            data_lines = []
        elif line.startswith("event:"):
            current_event = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())
    if current_event is not None and data_lines:
        events.append((current_event, json.loads("\n".join(data_lines))))
    return events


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


@pytest.mark.parametrize("endpoint", ["/api/v1/claims/audit", "/api/v1/claims/audit/stream"])
def test_p0_1_step4_commit_lock_timeout_race_finalizes_snapshot_and_idempotency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    endpoint: str,
) -> None:
    """
    P0-1 确定性门闩回归：
    log_decision 在 commit_lock 内阻塞期间触发 move_on_after 超时，随后放行 fsync；
    断言 claim_snapshots 完整写入、idempotency_keys 正确收口为 COMPLETED（绝不滞留 IN_PROGRESS），
    且重复请求返回幂等重放而非 409。
    """
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-p0-1-race-test")
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "workbench.db",
        enable_file_lock=False,
    )
    app.state.live_wall_clock_deadline_seconds = 0.05
    app.state.live_llm_factory = lambda: OpenAICompatibleClient(
        OpenAIConfig(api_key="sk-p0-1-race-test", max_retries=0),
        async_transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, content=_ok_llm_body())
        ),
    )

    entered_log_decision = threading.Event()
    release_fsync = threading.Event()
    orig_log_decision = AuditLogger.log_decision
    orig_finalize_step4 = AuditAgent._finalize_step4_with_event

    def _gated_log_decision(self: AuditLogger, *args: Any, **kwargs: Any) -> Any:
        entered_log_decision.set()
        assert release_fsync.wait(timeout=5.0)
        return orig_log_decision(self, *args, **kwargs)

    def _delayed_post_commit_step4(
        self: AuditAgent, *args: Any, **kwargs: Any
    ) -> Any:
        trace = orig_finalize_step4(self, *args, **kwargs)
        # 在 commit_lock 释放之后、on_trace_ready 之前留出确定性窗口，
        # 若事件循环提前置位 worker_done_event，此处必然暴露 worker_result_box 为空。
        time.sleep(0.08)
        return trace

    monkeypatch.setattr(AuditLogger, "log_decision", _gated_log_decision)
    monkeypatch.setattr(
        AuditAgent, "_finalize_step4_with_event", _delayed_post_commit_step4
    )

    def _releaser() -> None:
        if entered_log_decision.wait(timeout=5.0):
            # 确保 move_on_after(0.05) 在 fsync 释放前已触发取消并进入收尾等待
            time.sleep(0.20)
            release_fsync.set()

    releaser_thread = threading.Thread(target=_releaser, daemon=True)
    releaser_thread.start()

    claim_id = "CLM-P0-1-STREAM" if endpoint.endswith("/stream") else "CLM-P0-1-SYNC"
    idem_key = f"idem-{claim_id}"
    req_body = {"raw_claim": _valid_claim(claim_id), "mode": "live"}

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            endpoint,
            json=req_body,
            headers={"Idempotency-Key": idem_key},
        )
        assert resp.status_code == 200
        if endpoint.endswith("/stream"):
            events = _parse_sse_events(resp.text)
            complete_events = [data for name, data in events if name == "complete"]
            assert len(complete_events) == 1
            assert complete_events[0]["claim_record_id"] == claim_id
            assert complete_events[0]["idempotency_replayed"] is False
        else:
            body = resp.json()
            assert body["claim_record_id"] == claim_id
            assert body["idempotency_replayed"] is False

        # 断言 claim_snapshots 完整写入
        detail_resp = client.get(f"/api/v1/claims/{claim_id}")
        assert detail_resp.status_code == 200
        detail_body = detail_resp.json()
        assert detail_body["claim_id"] == claim_id
        assert detail_body["raw_claim_snapshot"] is not None

        # 断言 idempotency_keys 已收口为 COMPLETED：重复请求返回幂等重放而非 409
        replay_resp = client.post(
            endpoint,
            json=req_body,
            headers={"Idempotency-Key": idem_key},
        )
        assert replay_resp.status_code == 200
        if endpoint.endswith("/stream"):
            replay_events = _parse_sse_events(replay_resp.text)
            replay_completes = [
                data for name, data in replay_events if name == "complete"
            ]
            assert len(replay_completes) == 1
            assert replay_completes[0]["idempotency_replayed"] is True
        else:
            assert replay_resp.json()["idempotency_replayed"] is True

    releaser_thread.join(timeout=2.0)


def test_p2_1_stream_timeout_does_not_wait_5s_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-1 回归：_audit_claim_stream 落盘后若等待 5s 仍无结果，绝不二次串行等待 5s。"""
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-p2-1-stream-wait")
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "workbench.db",
        enable_file_lock=False,
    )
    app.state.live_wall_clock_deadline_seconds = 0.05
    app.state.live_llm_factory = lambda: OpenAICompatibleClient(
        OpenAIConfig(api_key="sk-p2-1-stream-wait", max_retries=0),
        async_transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, content=_ok_llm_body())
        ),
    )

    wait_5s_calls = 0
    orig_event_wait = threading.Event.wait

    def _spy_event_wait(
        self: threading.Event, timeout: float | None = None
    ) -> bool:
        nonlocal wait_5s_calls
        if timeout == 5.0:
            wait_5s_calls += 1
            return False
        return orig_event_wait(self, timeout)

    async def _fake_aaudit_committed_never_ready(
        self: AuditAgent,
        raw_claim: Any,
        historical_claims: Any = None,
        *,
        step_callback: Any = None,
        cancel_event: threading.Event | None = None,
        commit_lock: threading.Lock | None = None,
        on_ledger_committed: Any = None,
        on_trace_ready: Any = None,
        on_step4_dispatched: Any = None,
        on_step4_done: Any = None,
    ) -> Any:
        _ = (
            self,
            raw_claim,
            historical_claims,
            step_callback,
            cancel_event,
            on_trace_ready,
            on_step4_done,
        )
        if on_step4_dispatched is not None:
            on_step4_dispatched()
        if commit_lock is not None:
            with commit_lock:
                if on_ledger_committed is not None:
                    on_ledger_committed()
        elif on_ledger_committed is not None:
            on_ledger_committed()
        await asyncio.sleep(10.0)

    monkeypatch.setattr(threading.Event, "wait", _spy_event_wait)
    monkeypatch.setattr(
        AuditAgent, "aaudit_with_trace", _fake_aaudit_committed_never_ready
    )

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/api/v1/claims/audit/stream",
            json={"raw_claim": _valid_claim("CLM-P2-1-WAIT"), "mode": "live"},
        )
        assert resp.status_code == 200
        events = _parse_sse_events(resp.text)
        err_events = [data for name, data in events if name == "error"]
        assert len(err_events) == 1
        assert err_events[0]["error"]["code"] == "LIVE_AUDIT_TIMEOUT"

    assert wait_5s_calls == 1


def test_web_default_live_factory_wiring_and_no_lifespan_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Test 5 (part 1):
    - 验证默认 _app_default_live_llm_client() 真实接线（注入共享 async_client 与 circuit_breaker）；
    - 验证未进入 lifespan 时 app.state.llm_http_client is None 的安全回退（无崩溃、无泄露）。
    """
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-default-factory-test")
    app = create_app(
        log_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "workbench.db",
        enable_file_lock=False,
    )

    # 1. 未进入 lifespan：app.state.llm_http_client 为 None，默认工厂安全回退
    assert app.state.llm_http_client is None
    llm_no_lifespan = app.state.live_llm_factory()
    assert isinstance(llm_no_lifespan, OpenAICompatibleClient)
    assert llm_no_lifespan._async_client is None
    assert llm_no_lifespan._circuit_breaker is app.state.llm_circuit_breaker

    # 通过不进入 lifespan 的 TestClient 发起真实请求，验证回退路径无崩溃、无泄露
    orig_async_client_cls = httpx.AsyncClient
    created_ephemeral_clients: list[httpx.AsyncClient] = []

    def _mock_ephemeral_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(
            lambda _req: httpx.Response(200, content=_ok_llm_body())
        )
        c = orig_async_client_cls(*args, **kwargs)
        created_ephemeral_clients.append(c)
        return c

    monkeypatch.setattr(httpx, "AsyncClient", _mock_ephemeral_async_client)
    no_lifespan_client = TestClient(app, base_url="http://127.0.0.1")
    resp = no_lifespan_client.post(
        "/api/v1/claims/audit",
        json={"raw_claim": _valid_claim("CLM-NO-LIFESPAN"), "mode": "live"},
    )
    assert resp.status_code == 200
    assert resp.json()["effective_status"] == "AUTO_PASS"
    assert len(created_ephemeral_clients) == 1
    assert created_ephemeral_clients[0].is_closed is True
    monkeypatch.undo()

    # 2. 进入 lifespan：验证默认工厂注入共享 app.state.llm_http_client 与 llm_circuit_breaker
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-default-factory-test")
    with TestClient(app, base_url="http://127.0.0.1"):
        assert isinstance(app.state.llm_http_client, httpx.AsyncClient)
        llm_in_lifespan = app.state.live_llm_factory()
        assert isinstance(llm_in_lifespan, OpenAICompatibleClient)
        assert llm_in_lifespan._async_client is app.state.llm_http_client
        assert llm_in_lifespan._circuit_breaker is app.state.llm_circuit_breaker


def test_web_sse_stream_and_sync_audit_share_circuit_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 5 (part 2): /api/v1/claims/audit 与 /api/v1/claims/audit/stream 共享 app.state.llm_circuit_breaker。"""
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-web-sse-cb-test")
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
        OpenAIConfig(api_key="sk-web-sse-cb-test", max_retries=0),
        async_transport=httpx.MockTransport(_always_503),
        circuit_breaker=app.state.llm_circuit_breaker,
    )

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 第 1 次经非流式端点失败（503）
        r1 = client.post(
            "/api/v1/claims/audit",
            json={"raw_claim": _valid_claim("CLM-SSE-CB-1"), "mode": "live"},
        )
        assert r1.status_code == 200
        assert r1.json()["has_infra_llm_error"] is True
        assert network_calls == 1

        # 第 2 次经 SSE 流式端点失败（503），触发共享熔断器进入 OPEN
        r2 = client.post(
            "/api/v1/claims/audit/stream",
            json={"raw_claim": _valid_claim("CLM-SSE-CB-2"), "mode": "live"},
        )
        assert r2.status_code == 200
        events2 = _parse_sse_events(r2.text)
        completes2 = [data for name, data in events2 if name == "complete"]
        assert len(completes2) == 1
        assert completes2[0]["has_infra_llm_error"] is True
        assert "HTTPError 503" in completes2[0]["trace"]["result"]["alerts"][0]["message"]
        assert network_calls == 2

        # 第 3 次经 SSE 流式端点直接命中熔断快速失败（零网络调用）
        r3 = client.post(
            "/api/v1/claims/audit/stream",
            json={"raw_claim": _valid_claim("CLM-SSE-CB-3"), "mode": "live"},
        )
        assert r3.status_code == 200
        events3 = _parse_sse_events(r3.text)
        completes3 = [data for name, data in events3 if name == "complete"]
        assert len(completes3) == 1
        assert completes3[0]["has_infra_llm_error"] is True
        assert (
            completes3[0]["trace"]["result"]["alerts"][0]["policy_ref"]
            == "SYSTEM_FALLBACK:LLM_ERROR"
        )
        assert (
            "LLMCircuitOpenError"
            in completes3[0]["trace"]["result"]["alerts"][0]["message"]
        )
        assert network_calls == 2
