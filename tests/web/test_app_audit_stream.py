"""
PR #7 波次 A 确定性测试矩阵（严禁使用 time.sleep 赌时序）：
1. audit_with_trace 回调零侵入回归与 AuditCancelledError 异常语义；
2. 四步 SSE 事件顺序契约、Step 3 RUNNING -> 终态、Rule 0 零 Token 短路（Live 配额不扣减）；
3. 门闩法断连止损（CheckPoint 1：LLM call_count == 0、0 落盘、幂等锁释放）；
4. 墙钟超时防幽灵写盘（CheckPoint 2：LIVE_AUDIT_TIMEOUT、旧线程迟到返回 0 幽灵记录）；
5. 心跳注释帧（: ping）、流前 4xx 校验、幂等 SSE 重放、related_claims_detail 定点数精度与红线 8。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from auditguard.agent import (
    AuditAgent,
    AuditCancelledError,
    AuditStepEvent,
    PolicyDocument,
)
from auditguard.audit_log import AuditLogger
from auditguard.mock_llm import DeterministicMockEvalLLMClient
from auditguard.web.api_schemas import ClaimAuditRequest, RelatedClaimDetail
from auditguard.web.audit_service import (
    SandboxInMemoryAuditLogger,
    compute_request_sha256,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = REPO_ROOT / "data" / "policy_v1.md"
DATASET_PATH = REPO_ROOT / "evals" / "dataset_v1.jsonl"


def _load_dataset_case(case_id: str) -> dict[str, Any]:
    for line in DATASET_PATH.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if parsed.get("case_id") == case_id:
            return parsed
    raise KeyError(f"dataset case not found: {case_id}")


def _make_clean_claim(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "claim_id": "EXP-2026-SSE-001",
        "employee_id": "EMP-901",
        "employee_level": "staff",
        "amount": "320.00",
        "claim_date": "2026-03-15",
        "reason": "PRJ-2026-09 客户现场实施差旅工作餐（不含酒水）",
        "merchant": "老乡鸡餐饮深圳南山店",
        "category": "meal",
        "city": "深圳",
        "nights": None,
    }
    base.update(overrides)
    return base


def _parse_sse_frames(raw_text: str) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    """解析标准 SSE 文本流，返回 ([(event_name, json_data), ...], ping_count)。"""
    events: list[tuple[str, dict[str, Any]]] = []
    ping_count = 0
    normalized = raw_text.replace("\r\n", "\n")
    for block in normalized.split("\n\n"):
        stripped = block.strip()
        if not stripped:
            continue
        if stripped.startswith(":"):
            if "ping" in stripped:
                ping_count += 1
            continue
        event_name = "message"
        data_lines: list[str] = []
        for line in stripped.splitlines():
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].strip())
        if data_lines:
            events.append((event_name, json.loads("\n".join(data_lines))))
    return events, ping_count


class _CountingMockLLMClient:
    """可统计调用次数并支持外部同步门闩的确定性 Mock LLM 客户端。"""

    def __init__(
        self,
        *,
        entered_event: threading.Event | None = None,
        release_event: threading.Event | None = None,
        exited_event: threading.Event | None = None,
    ) -> None:
        self._delegate = DeterministicMockEvalLLMClient()
        self.call_count = 0
        self._entered_event = entered_event
        self._release_event = release_event
        self._exited_event = exited_event

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float | None = None,
    ) -> str:
        self.call_count += 1
        if self._entered_event is not None:
            self._entered_event.set()
        if self._release_event is not None:
            self._release_event.wait(timeout=5.0)
        try:
            return self._delegate.complete_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                timeout_seconds=timeout_seconds,
            )
        finally:
            if self._exited_event is not None:
                self._exited_event.set()


# ──────────────────────────────────────────────
# 1. audit_with_trace 回调零侵入回归 & 取消语义
# ──────────────────────────────────────────────


def test_audit_with_trace_zero_intrusion_without_callbacks(tmp_path: Path) -> None:
    policy = PolicyDocument.from_file(POLICY_PATH)
    log_a = tmp_path / "a.jsonl"
    log_b = tmp_path / "b.jsonl"
    claim = _make_clean_claim()

    agent_plain = AuditAgent(
        llm_client=DeterministicMockEvalLLMClient(),
        policy=policy,
        audit_logger=AuditLogger(log_a),
    )
    agent_with_cb = AuditAgent(
        llm_client=DeterministicMockEvalLLMClient(),
        policy=policy,
        audit_logger=AuditLogger(log_b),
    )

    trace_plain = agent_plain.audit_with_trace(claim)
    captured: list[AuditStepEvent] = []
    trace_cb = agent_with_cb.audit_with_trace(
        claim,
        step_callback=captured.append,
        cancel_event=threading.Event(),
    )

    assert trace_plain.result.status == trace_cb.result.status == "AUTO_PASS"
    assert trace_plain.steps_executed == trace_cb.steps_executed == 4
    assert trace_plain.llm_called is True
    assert trace_cb.llm_called is True
    assert trace_plain.result.alerts == trace_cb.result.alerts == ()
    assert [(ev.step_index, ev.step_code, ev.status) for ev in captured] == [
        (1, "RULE_0", "PASSED"),
        (2, "DETERMINISTIC_RULES", "PASSED"),
        (3, "RULE_C_LLM", "RUNNING"),
        (3, "RULE_C_LLM", "PASSED"),
        (4, "AUDIT_LOG_FSYNC", "PASSED"),
    ]
    assert captured[-1].summary == "审计结论已落盘主账本"
    assert not issubclass(AuditCancelledError, ValueError)


def test_audit_with_trace_skip_llm_on_deterministic_alert_emits_short_circuit(
    tmp_path: Path,
) -> None:
    policy = PolicyDocument.from_file(POLICY_PATH)
    counting_llm = _CountingMockLLMClient()
    agent = AuditAgent(
        llm_client=counting_llm,
        policy=policy,
        audit_logger=SandboxInMemoryAuditLogger(),
        skip_llm_on_deterministic_alert=True,
    )
    over_limit_claim = _make_clean_claim(
        claim_id="EXP-DET-SKIP",
        amount="9500.00",
    )
    events: list[AuditStepEvent] = []
    trace = agent.audit_with_trace(
        over_limit_claim,
        step_callback=events.append,
    )

    assert counting_llm.call_count == 0
    assert trace.llm_called is False
    assert trace.steps_executed == 3
    assert [(ev.step_index, ev.step_code, ev.status) for ev in events] == [
        (1, "RULE_0", "PASSED"),
        (2, "DETERMINISTIC_RULES", "ALERT"),
        (3, "RULE_C_LLM", "SHORT_CIRCUITED"),
        (4, "AUDIT_LOG_FSYNC", "PASSED"),
    ]
    assert events[2].llm_called is False
    assert events[2].latency_ms == 0.0
    assert events[3].summary == "沙盒内存记录（未落盘）"


def test_agent_latch_cancel_before_step3_stops_llm_and_disk_write(
    tmp_path: Path,
) -> None:
    policy = PolicyDocument.from_file(POLICY_PATH)
    log_path = tmp_path / "cancel_agent.jsonl"
    counting_llm = _CountingMockLLMClient()
    agent = AuditAgent(
        llm_client=counting_llm,
        policy=policy,
        audit_logger=AuditLogger(log_path),
    )

    cancel_event = threading.Event()
    reached_step2 = threading.Event()
    release_step2 = threading.Event()
    seen_steps: list[str] = []

    def _on_step(event: AuditStepEvent) -> None:
        seen_steps.append(event.step_code)
        if event.step_code == "DETERMINISTIC_RULES":
            reached_step2.set()
            release_step2.wait(timeout=5.0)

    caught: list[BaseException] = []

    def _worker() -> None:
        try:
            agent.audit_with_trace(
                _make_clean_claim(claim_id="EXP-CANCEL-AGENT"),
                step_callback=_on_step,
                cancel_event=cancel_event,
            )
        except BaseException as exc:  # noqa: BLE001
            caught.append(exc)

    thread = threading.Thread(target=_worker)
    thread.start()
    assert reached_step2.wait(timeout=5.0)
    cancel_event.set()
    release_step2.set()
    thread.join(timeout=5.0)

    assert len(caught) == 1
    assert isinstance(caught[0], AuditCancelledError)
    assert counting_llm.call_count == 0
    assert seen_steps == ["RULE_0", "DETERMINISTIC_RULES"]
    assert not log_path.exists()


# ──────────────────────────────────────────────
# 2. SSE 四步顺序契约 & Rule 0 零 Token 短路
# ──────────────────────────────────────────────


def test_sse_stream_normal_four_step_order_and_headers(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/claims/audit/stream",
        json={"mode": "mock", "raw_claim": _make_clean_claim()},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache, no-transform"
    assert response.headers["x-accel-buffering"] == "no"
    assert response.headers["connection"] == "keep-alive"

    frames, _ = _parse_sse_frames(response.text)
    step_frames = [data for name, data in frames if name == "step_update"]
    complete_frames = [data for name, data in frames if name == "complete"]

    assert len(complete_frames) == 1
    assert [
        (item["step_index"], item["step_code"], item["status"]) for item in step_frames
    ] == [
        (1, "RULE_0", "PASSED"),
        (2, "DETERMINISTIC_RULES", "PASSED"),
        (3, "RULE_C_LLM", "RUNNING"),
        (3, "RULE_C_LLM", "PASSED"),
        (4, "AUDIT_LOG_FSYNC", "PASSED"),
    ]
    assert step_frames[3]["llm_called"] is True
    assert step_frames[4]["summary"] == "审计结论已落盘主账本"

    complete = complete_frames[0]
    assert complete["claim_record_id"] == "EXP-2026-SSE-001"
    assert complete["effective_status"] == "AUTO_PASS"
    assert complete["idempotency_replayed"] is False
    assert [s["step_index"] for s in complete["step_timings"]] == [1, 2, 3, 4]


def test_sse_stream_rule0_short_circuit_zero_token_and_no_live_quota_deduction(
    make_app,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "0")
    app = make_app()
    counting_llm = _CountingMockLLMClient()
    app.state.live_llm_factory = lambda: counting_llm

    case = _load_dataset_case("FS-01")
    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/claims/audit/stream",
            json={"mode": "live", "raw_claim": case["raw_claim"]},
        )

    assert response.status_code == 200
    assert counting_llm.call_count == 0
    frames, _ = _parse_sse_frames(response.text)
    step_frames = [data for name, data in frames if name == "step_update"]
    complete_frames = [data for name, data in frames if name == "complete"]

    assert [
        (item["step_index"], item["step_code"], item["status"]) for item in step_frames
    ] == [
        (1, "RULE_0", "ALERT"),
        (2, "DETERMINISTIC_RULES", "SHORT_CIRCUITED"),
        (3, "RULE_C_LLM", "SHORT_CIRCUITED"),
        (4, "AUDIT_LOG_FSYNC", "PASSED"),
    ]
    assert step_frames[1]["llm_called"] is False
    assert step_frames[2]["llm_called"] is False
    assert len(complete_frames) == 1
    assert complete_frames[0]["trace"]["llm_called"] is False
    assert complete_frames[0]["effective_status"] == "NEEDS_HUMAN_REVIEW"


# ──────────────────────────────────────────────
# 3. 门闩法断连止损（端到端 HTTP SSE）
# ──────────────────────────────────────────────


def test_sse_stream_disconnect_latch_prevents_llm_and_releases_idempotency(
    make_app,
    log_path: Path,
) -> None:
    app = make_app()
    counting_llm = _CountingMockLLMClient()
    app.state.mock_llm_factory = lambda: counting_llm

    reached_step2 = threading.Event()
    release_step2 = threading.Event()

    def _observer(event: AuditStepEvent) -> None:
        if event.step_code == "DETERMINISTIC_RULES":
            reached_step2.set()
            release_step2.wait(timeout=5.0)

    app.state.stream_step_observer = _observer
    idem_key = "sse-disconnect-latch-001"
    payload = {
        "mode": "mock",
        "raw_claim": _make_clean_claim(claim_id="EXP-SSE-DISCONNECT"),
    }

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        with client.stream(
            "POST",
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        ) as resp:
            assert resp.status_code == 200
            # 读取前两个事件后门闩已在 Step 2 挂起，立即关闭连接触发断连清理
            line_iter = resp.iter_lines()
            collected_lines: list[str] = []
            for line in line_iter:
                collected_lines.append(line)
                if "DETERMINISTIC_RULES" in line:
                    break
            assert reached_step2.wait(timeout=5.0)

        # 连接已关闭，此时 finally 已置位 cancel_event 并释放幂等锁，放行后台线程
        release_step2.set()

        # 严格断言 Step 3 LLM 未被调用且 audit.jsonl 无新增记录
        assert counting_llm.call_count == 0
        assert not log_path.exists()

        # 幂等 IN_PROGRESS 锁已释放：同一 Key 立即重试可正常 200 完成
        app.state.stream_step_observer = None
        retry_resp = client.post(
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        )
        assert retry_resp.status_code == 200
        frames, _ = _parse_sse_frames(retry_resp.text)
        complete_frames = [data for name, data in frames if name == "complete"]
        assert len(complete_frames) == 1
        assert complete_frames[0]["idempotency_replayed"] is False
        assert counting_llm.call_count == 1


# ──────────────────────────────────────────────
# 4. 墙钟超时防幽灵写盘
# ──────────────────────────────────────────────


def test_sse_stream_live_timeout_emits_error_and_prevents_ghost_write(
    make_app,
    log_path: Path,
) -> None:
    app = make_app()
    entered_llm = threading.Event()
    release_llm = threading.Event()
    exited_llm = threading.Event()
    slow_llm = _CountingMockLLMClient(
        entered_event=entered_llm,
        release_event=release_llm,
        exited_event=exited_llm,
    )
    app.state.live_llm_factory = lambda: slow_llm
    app.state.live_wall_clock_deadline_seconds = 0.05
    app.state.sse_poll_interval_seconds = 0.01

    idem_key = "sse-live-timeout-001"
    payload = {
        "mode": "live",
        "raw_claim": _make_clean_claim(claim_id="EXP-SSE-TIMEOUT"),
    }

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        )
        assert response.status_code == 200
        frames, _ = _parse_sse_frames(response.text)
        error_frames = [data for name, data in frames if name == "error"]
        complete_frames = [data for name, data in frames if name == "complete"]
        assert len(error_frames) == 1
        assert len(complete_frames) == 0
        error_body = error_frames[0]["error"]
        assert error_body["code"] == "LIVE_AUDIT_TIMEOUT"
        assert error_body["retryable"] is True
        assert "Traceback" not in response.text

        # 放行被遗弃的慢速 LLM 线程，等待其返回并撞上检查点 2
        assert entered_llm.wait(timeout=5.0)
        release_llm.set()
        assert exited_llm.wait(timeout=5.0)

        # 确认迟到线程被检查点 2 拦截：audit.jsonl 严格 0 条幽灵记录
        assert not log_path.exists()

        # 幂等锁已释放：换快速 LLM 重试同一 Idempotency-Key 可成功
        app.state.live_llm_factory = DeterministicMockEvalLLMClient
        app.state.live_wall_clock_deadline_seconds = 5.0
        retry_resp = client.post(
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        )
        assert retry_resp.status_code == 200
        retry_frames, _ = _parse_sse_frames(retry_resp.text)
        assert any(name == "complete" for name, _ in retry_frames)


# ──────────────────────────────────────────────
# 5. 心跳帧 + 流前 4xx + 幂等重放 + 3 日窗口精度 + 红线 8
# ──────────────────────────────────────────────


def test_sse_stream_emits_heartbeat_ping_during_slow_step3(make_app) -> None:
    app = make_app()
    entered_llm = threading.Event()
    release_llm = threading.Event()
    slow_llm = _CountingMockLLMClient(
        entered_event=entered_llm,
        release_event=release_llm,
    )
    app.state.mock_llm_factory = lambda: slow_llm
    app.state.sse_heartbeat_interval_seconds = 0.03
    app.state.sse_poll_interval_seconds = 0.01

    with (
        TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as client,
        client.stream(
            "POST",
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(claim_id="EXP-SSE-PING"),
            },
        ) as resp,
    ):
        assert resp.status_code == 200
        raw_chunks: list[str] = []
        saw_ping = False
        for line in resp.iter_lines():
            raw_chunks.append(line)
            if line.strip() == ": ping" and not saw_ping:
                saw_ping = True
                release_llm.set()
        assert saw_ping is True
        frames, ping_count = _parse_sse_frames("\n".join(raw_chunks))
        assert ping_count >= 1
        assert any(name == "complete" for name, _ in frames)


def test_sse_stream_pre_stream_4xx_validation_returns_json_error(
    make_app,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AUDITGUARD_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    app = make_app()
    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        # 1. extra="forbid" -> 422 JSON
        r_forbid = client.post(
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(),
                "status": "AUTO_PASS",
            },
        )
        assert r_forbid.status_code == 422
        assert r_forbid.headers["content-type"].startswith("application/json")
        assert r_forbid.json()["error"]["code"] == "VALIDATION_ERROR"

        # 2. 非法 Idempotency-Key -> 422 JSON
        r_key = client.post(
            "/api/v1/claims/audit/stream",
            json={"mode": "mock", "raw_claim": _make_clean_claim()},
            headers={"Idempotency-Key": "   "},
        )
        assert r_key.status_code == 422
        assert r_key.json()["error"]["code"] == "INVALID_IDEMPOTENCY_KEY"

        # 3. 非法 historical_claims -> 422 JSON
        r_hist = client.post(
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(),
                "historical_claims": [{"claim_id": "BAD"}],
            },
        )
        assert r_hist.status_code == 422
        assert r_hist.json()["error"]["code"] == "INVALID_HISTORICAL_CLAIM"

        # 4. Live 无 Key -> 422 JSON
        r_nokey = client.post(
            "/api/v1/claims/audit/stream",
            json={"mode": "live", "raw_claim": _make_clean_claim()},
        )
        assert r_nokey.status_code == 422
        assert r_nokey.json()["error"]["code"] == "LIVE_API_KEY_NOT_CONFIGURED"

        # 5. Live 配额耗尽 -> 429 JSON
        monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "0")
        app.state.live_llm_factory = DeterministicMockEvalLLMClient
        r_quota = client.post(
            "/api/v1/claims/audit/stream",
            json={"mode": "live", "raw_claim": _make_clean_claim()},
        )
        assert r_quota.status_code == 429
        assert r_quota.json()["error"]["code"] == "RATE_LIMIT_LOCAL"

        # 6. 幂等异载荷 -> 422 JSON
        first = client.post(
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(claim_id="EXP-MISMATCH-1"),
            },
            headers={"Idempotency-Key": "idem-mismatch-key"},
        )
        assert first.status_code == 200
        mismatch = client.post(
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(claim_id="EXP-MISMATCH-2"),
            },
            headers={"Idempotency-Key": "idem-mismatch-key"},
        )
        assert mismatch.status_code == 422
        assert mismatch.json()["error"]["code"] == "IDEMPOTENCY_PAYLOAD_MISMATCH"

        # 7. 幂等进行中 -> 409 JSON
        in_progress_payload = {
            "mode": "mock",
            "raw_claim": _make_clean_claim(claim_id="EXP-INPROG-SSE"),
        }
        in_progress_key = "idem-inprogress-sse-key"
        app.state.store.begin_idempotency(
            key=in_progress_key,
            endpoint="POST /api/v1/claims/audit/stream",
            request_sha256=compute_request_sha256(
                ClaimAuditRequest.model_validate(in_progress_payload)
            ),
        )
        conflict = client.post(
            "/api/v1/claims/audit/stream",
            json=in_progress_payload,
            headers={"Idempotency-Key": in_progress_key},
        )
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT_IN_PROGRESS"
        app.state.store.abort_idempotency(
            key=in_progress_key,
            endpoint="POST /api/v1/claims/audit/stream",
        )


def test_sse_stream_idempotency_replay_skips_agent_and_quota(
    make_app,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "1")
    app = make_app()
    counting_llm = _CountingMockLLMClient()
    app.state.live_llm_factory = lambda: counting_llm

    idem_key = "sse-replay-live-001"
    payload = {
        "mode": "live",
        "raw_claim": _make_clean_claim(claim_id="EXP-SSE-REPLAY"),
    }

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        first = client.post(
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        )
        assert first.status_code == 200
        assert counting_llm.call_count == 1

        # 配额已为 1/1，但幂等重放不扣配额且不调 Agent
        second = client.post(
            "/api/v1/claims/audit/stream",
            json=payload,
            headers={"Idempotency-Key": idem_key},
        )
        assert second.status_code == 200
        assert second.headers["content-type"].startswith("text/event-stream")
        assert counting_llm.call_count == 1

        frames, _ = _parse_sse_frames(second.text)
        step_frames = [data for name, data in frames if name == "step_update"]
        complete_frames = [data for name, data in frames if name == "complete"]
        assert len(step_frames) == 4
        assert all(step["summary"] == "幂等缓存重放" for step in step_frames)
        assert len(complete_frames) == 1
        assert complete_frames[0]["idempotency_replayed"] is True
        assert complete_frames[0]["claim_record_id"] == "EXP-SSE-REPLAY"


def test_related_claims_detail_decimal_precision_and_sandbox_isolation(
    client: TestClient,
    log_path: Path,
) -> None:
    # 契约级别拒绝 float 金额
    with pytest.raises(ValidationError):
        RelatedClaimDetail.model_validate(
            {
                "claim_id": "EXP-FLOAT",
                "employee_id": "EMP-1",
                "claim_date": "2026-03-15",
                "amount": 750.5,
                "merchant": "大董烤鸭",
                "purpose": "客户餐费",
                "category": "meal",
                "is_target": True,
                "in_triggered_window": True,
            }
        )

    # Decimal 自动转定点字符串
    valid_detail = RelatedClaimDetail.model_validate(
        {
            "claim_id": "EXP-DEC",
            "employee_id": "EMP-1",
            "claim_date": "2026-03-15",
            "amount": Decimal("750.5"),
            "merchant": "大董烤鸭",
            "purpose": "客户餐费",
            "category": "meal",
            "is_target": True,
            "in_triggered_window": True,
        }
    )
    assert valid_detail.amount == "750.50"
    assert isinstance(valid_detail.amount, str)

    # 3 日拆单窗口客户端沙盒推演（连续 3 日累计 2250.00 > 2000.00）
    hist_day1 = _make_clean_claim(
        claim_id="EXP-SPLIT-01",
        employee_id="EMP-SPLIT",
        claim_date="2026-03-10",
        amount="750.00",
        merchant="大董烤鸭朝阳店",
    )
    hist_day2 = _make_clean_claim(
        claim_id="EXP-SPLIT-02",
        employee_id="EMP-SPLIT",
        claim_date="2026-03-11",
        amount="750.00",
        merchant="大董烤鸭朝阳店",
    )
    target_day3 = _make_clean_claim(
        claim_id="EXP-SPLIT-03",
        employee_id="EMP-SPLIT",
        claim_date="2026-03-12",
        amount="750.00",
        merchant="大董烤鸭朝阳店",
    )

    response = client.post(
        "/api/v1/claims/audit/stream",
        json={
            "mode": "mock",
            "raw_claim": target_day3,
            "historical_claims": [hist_day2, hist_day1],
        },
    )
    assert response.status_code == 200
    frames, _ = _parse_sse_frames(response.text)
    step_frames = [data for name, data in frames if name == "step_update"]
    complete = next(data for name, data in frames if name == "complete")

    assert step_frames[-1]["summary"] == "沙盒内存记录（未落盘）"
    assert complete["queued_for_review"] is False
    assert complete["history_source"] == "client_supplied"
    assert not log_path.exists()

    details = complete["related_claims_detail"]
    assert [item["claim_id"] for item in details] == [
        "EXP-SPLIT-01",
        "EXP-SPLIT-02",
        "EXP-SPLIT-03",
    ]
    assert [item["is_target"] for item in details] == [False, False, True]
    assert all(item["in_triggered_window"] is True for item in details)
    assert all(
        isinstance(item["amount"], str) and item["amount"] == "750.00"
        for item in details
    )


def test_sse_stream_audit_log_error_obeys_redline_8(
    make_app,
    db_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail_log_decision(self: AuditLogger, *args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated disk full")

    monkeypatch.setattr(AuditLogger, "log_decision", _fail_log_decision)
    app = make_app()
    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/claims/audit/stream",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(claim_id="EXP-SSE-LOGERR"),
            },
        )
    assert response.status_code == 200
    frames, _ = _parse_sse_frames(response.text)
    step_frames = [data for name, data in frames if name == "step_update"]
    complete = next(data for name, data in frames if name == "complete")

    assert step_frames[-1]["step_code"] == "AUDIT_LOG_FSYNC"
    assert step_frames[-1]["status"] == "ALERT"
    assert complete["queued_for_review"] is False
    assert complete["has_system_fallback"] is True
    assert complete["effective_status"] == "NEEDS_HUMAN_REVIEW"
    assert any(
        alert["policy_ref"] == "SYSTEM_FALLBACK:AUDIT_LOG_ERROR"
        for alert in complete["trace"]["result"]["alerts"]
    )

    # 严格验证 [红线 8]：claim_snapshots 未被写入孤儿快照
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM claim_snapshots WHERE claim_id = ?",
            ("EXP-SSE-LOGERR",),
        ).fetchone()
    assert row is not None and row[0] == 0
