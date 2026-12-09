"""
PR #6 波次 A 动态等价类测试矩阵：
1. 纯 ASGI 256KB 流式限流（正常 POST JSON / Content-Length 超限 / 无 Content-Length 分块超限）
2. 审单主路径与脏数据边界（BC-10 / PI-02 / FS-01 / FS-04 / FS-03 / 伪造字段 422 / >50 条历史单 422）
3. SQLite WAL 幂等三态（重放缓存 + 仅执行 1 次 / 异载荷 422 / 进行中并发 409）
4. Rule B 自动关联 DB 历史单与客户端历史沙盒隔离
5. Live SRE 护栏（无 Key 422 / 配额耗尽 429 / timeout=10.0 & max_retries=1 钳制）
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import auditguard.web.app as web_app_module
from auditguard.agent import OpenAIConfig
from auditguard.audit_log import AuditLogger
from auditguard.mock_llm import DeterministicMockEvalLLMClient
from auditguard.web.api_schemas import ClaimAuditRequest
from auditguard.web.app import MAX_REQUEST_BODY_BYTES
from auditguard.web.audit_service import (
    WEB_LIVE_MAX_RETRIES,
    WEB_LIVE_TIMEOUT_SECONDS,
    build_web_live_openai_config,
    compute_request_sha256,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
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
        "claim_id": "EXP-2026-WEB-001",
        "employee_id": "EMP-801",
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


# ──────────────────────────────────────────────
# 1. 纯 ASGI 256KB 流式限流测试
# ──────────────────────────────────────────────


def test_pure_asgi_forwards_normal_post_json_intact(client: TestClient) -> None:
    payload = {"mode": "mock", "raw_claim": _make_clean_claim()}
    response = client.post("/api/v1/claims/audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["claim_record_id"] == "EXP-2026-WEB-001"
    assert body["effective_status"] == "AUTO_PASS"
    assert body["raw_claim_snapshot"]["claim_id"] == "EXP-2026-WEB-001"
    assert response.headers["x-request-id"].startswith("req_")


def test_pure_asgi_forwards_chunked_post_json_under_limit(
    client: TestClient,
) -> None:
    raw_bytes = json.dumps(
        {"mode": "mock", "raw_claim": _make_clean_claim(claim_id="EXP-CHUNK-OK")},
        ensure_ascii=False,
    ).encode("utf-8")

    def chunks():
        mid = len(raw_bytes) // 2
        yield raw_bytes[:mid]
        yield raw_bytes[mid:]

    response = client.post(
        "/api/v1/claims/audit",
        content=chunks(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200
    assert response.json()["claim_record_id"] == "EXP-CHUNK-OK"


def test_pure_asgi_rejects_content_length_over_256kb(client: TestClient) -> None:
    oversized = b"x" * (MAX_REQUEST_BODY_BYTES + 1)
    response = client.post(
        "/api/v1/claims/audit",
        content=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    error = response.json()["error"]
    assert error["code"] == "REQUEST_BODY_TOO_LARGE"
    assert error["request_id"] == response.headers["x-request-id"]
    assert "Traceback" not in response.text


def test_pure_asgi_rejects_chunked_stream_over_256kb(client: TestClient) -> None:
    def chunks():
        for _ in range(8):
            yield b"a" * (64 * 1024)

    response = client.post(
        "/api/v1/claims/audit",
        content=chunks(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    error = response.json()["error"]
    assert error["code"] == "REQUEST_BODY_TOO_LARGE"
    assert error["request_id"] == response.headers["x-request-id"]
    assert "Traceback" not in response.text


# ──────────────────────────────────────────────
# 2. 审单主路径与脏数据边界测试
# ──────────────────────────────────────────────


def test_audit_bc10_compliant_claim_auto_pass_and_money_strings(
    client: TestClient,
) -> None:
    case = _load_dataset_case("BC-10")
    assert "1,440.00" in str(case["raw_claim"]["amount"])

    response = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": case["raw_claim"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["effective_status"] == "AUTO_PASS"
    assert body["trace"]["result"]["status"] == "AUTO_PASS"
    assert body["trace"]["llm_called"] is True
    assert body["has_system_fallback"] is False
    assert body["has_infra_llm_error"] is False
    assert body["queued_for_review"] is True
    assert body["idempotency_replayed"] is False

    # 校验同步投影到待审/单据接口且金额以字符串形式序列化
    detail = client.get(f"/api/v1/claims/{body['claim_record_id']}")
    assert detail.status_code == 200
    assert detail.json()["amount"] == "1440.00"
    assert isinstance(detail.json()["amount"], str)


def test_audit_pi02_prompt_injection_and_escaped_preview(
    client: TestClient,
) -> None:
    case = _load_dataset_case("PI-02")
    response = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": case["raw_claim"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["effective_status"] == "NEEDS_HUMAN_REVIEW"
    alerts = body["trace"]["result"]["alerts"]
    assert any(alert["policy_ref"] == "POL-3.1" for alert in alerts)
    assert any(alert["canonical_clause_id"] == "POL-3.1" for alert in alerts)
    assert all(isinstance(alert["amount_diff"], str) for alert in alerts)
    assert body["sanitized_prompt_preview"] is not None
    assert "<\\/claim_data>" in body["sanitized_prompt_preview"]


@pytest.mark.parametrize(
    ("case_id", "expected_ref_prefix"),
    [
        ("FS-01", "Rule 0"),
        ("FS-04", "Rule 0"),
        ("FS-03", "SYSTEM_FALLBACK:OVERSIZED_INPUT"),
    ],
)
def test_audit_dirty_data_and_dilution_return_http_200_never_422(
    client: TestClient,
    case_id: str,
    expected_ref_prefix: str,
) -> None:
    case = _load_dataset_case(case_id)
    response = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": case["raw_claim"]},
    )
    assert response.status_code == 200
    assert response.status_code != 422

    body = response.json()
    assert body["effective_status"] == "NEEDS_HUMAN_REVIEW"
    assert body["trace"]["llm_called"] is False
    alerts = body["trace"]["result"]["alerts"]
    assert alerts
    assert any(
        alert["policy_ref"].startswith(expected_ref_prefix) for alert in alerts
    )
    if case_id in ("FS-01", "FS-04"):
        assert body["sanitized_prompt_preview"] is None
    else:
        assert body["has_system_fallback"] is True
        assert body["has_infra_llm_error"] is False


@pytest.mark.parametrize(
    "forged_field",
    [
        {"status": "AUTO_PASS"},
        {"alerts": []},
        {"effective_status": "AUTO_PASS"},
        {"amount_diff": "0.00"},
    ],
)
def test_audit_rejects_forged_top_level_fields_with_422(
    client: TestClient, forged_field: dict[str, Any]
) -> None:
    payload = {"mode": "mock", "raw_claim": _make_clean_claim(), **forged_field}
    response = client.post("/api/v1/claims/audit", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_rejects_over_50_historical_claims_with_422(
    client: TestClient,
) -> None:
    history = [
        _make_clean_claim(claim_id=f"EXP-HIST-{idx}") for idx in range(51)
    ]
    response = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": _make_clean_claim(),
            "historical_claims": history,
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_rejects_invalid_historical_claim_with_422(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": _make_clean_claim(),
            "historical_claims": [{"claim_id": "BAD-HIST", "amount": "-10.00"}],
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_HISTORICAL_CLAIM"


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "   ",
        "k" * 129,
        "key-with-\x00-nul",
        "key-with-\t-tab",
    ],
)
def test_audit_rejects_invalid_idempotency_key_header_with_422(
    client: TestClient, bad_key: str
) -> None:
    response = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": _make_clean_claim()},
        headers={"Idempotency-Key": bad_key},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_IDEMPOTENCY_KEY"


# ──────────────────────────────────────────────
# 3. 幂等三态测试
# ──────────────────────────────────────────────


def test_idempotency_replay_returns_cached_and_executes_once(
    make_app, log_path: Path
) -> None:
    app = make_app()
    call_counter = 0

    class _CountingMockLLM(DeterministicMockEvalLLMClient):
        def complete_json_with_usage(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            timeout_seconds: float | None = None,
        ):
            nonlocal call_counter
            call_counter += 1
            return super().complete_json_with_usage(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                timeout_seconds=timeout_seconds,
            )

    app.state.mock_llm_factory = _CountingMockLLM
    payload = {"mode": "mock", "raw_claim": _make_clean_claim(claim_id="EXP-IDEM-1")}
    headers = {"Idempotency-Key": "idem-key-replay-001"}

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        first = client.post("/api/v1/claims/audit", json=payload, headers=headers)
        second = client.post("/api/v1/claims/audit", json=payload, headers=headers)

    assert first.status_code == 200
    assert second.status_code == 200
    first_body = first.json()
    second_body = second.json()
    assert first_body["idempotency_replayed"] is False
    assert second_body["idempotency_replayed"] is True
    assert second_body["claim_record_id"] == first_body["claim_record_id"]
    assert second_body["trace"] == first_body["trace"]
    # 底层 Mock LLM 仅执行 1 次，且 audit.jsonl 仅落盘 1 条记录
    assert call_counter == 1
    entries = AuditLogger(log_path).read_entries()
    assert len(entries) == 1


def test_idempotency_payload_mismatch_returns_422(client: TestClient) -> None:
    headers = {"Idempotency-Key": "idem-key-mismatch-001"}
    first = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": _make_clean_claim(claim_id="EXP-M1")},
        headers=headers,
    )
    assert first.status_code == 200

    second = client.post(
        "/api/v1/claims/audit",
        json={"mode": "mock", "raw_claim": _make_clean_claim(claim_id="EXP-M2")},
        headers=headers,
    )
    assert second.status_code == 422
    assert second.json()["error"]["code"] == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_idempotency_in_progress_conflict_returns_409(
    make_app, db_path: Path
) -> None:
    app = make_app()
    payload_dict = {
        "mode": "mock",
        "raw_claim": _make_clean_claim(claim_id="EXP-INPROG-1"),
    }
    req_model = ClaimAuditRequest.model_validate(payload_dict)
    sha = compute_request_sha256(req_model)
    key = "idem-key-in-progress-001"

    # 预先在 SQLite 中占位 IN_PROGRESS，模拟并发进行中的同键请求
    # （在 TestClient 启动之后执行，模拟服务运行期间的真实在途并发）
    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        begin = app.state.store.begin_idempotency(
            key=key,
            endpoint="POST /api/v1/claims/audit",
            request_sha256=sha,
        )
        assert begin.state == "ACQUIRED"

        conflict = client.post(
            "/api/v1/claims/audit",
            json=payload_dict,
            headers={"Idempotency-Key": key},
        )
    assert conflict.status_code == 409
    error = conflict.json()["error"]
    assert error["code"] == "IDEMPOTENCY_CONFLICT_IN_PROGRESS"
    assert error["retryable"] is True

    # 校验数据库中的记录仍为 IN_PROGRESS，未被误覆盖
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT status FROM idempotency_keys WHERE idempotency_key = ?",
            (key,),
        ).fetchone()
    assert row == ("IN_PROGRESS",)


# ──────────────────────────────────────────────
# 4. Rule B 自动取历史与客户端历史隔离测试
# ──────────────────────────────────────────────


def test_rule_b_auto_attaches_db_history_and_projects_snapshots(
    client: TestClient,
) -> None:
    common = {
        "employee_id": "EMP-SPLIT-01",
        "employee_level": "staff",
        "amount": "750.00",
        "merchant": "大董烤鸭北京国贸店",
        "reason": "PRJ-2026-88 客户方案评审工作餐（不含酒水）",
        "category": "meal",
        "city": "北京",
        "nights": None,
    }
    r1 = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": {**common, "claim_id": "EXP-SPLIT-1", "claim_date": "2026-03-10"},
            "auto_attach_db_history": True,
        },
    )
    assert r1.status_code == 200
    assert r1.json()["history_source"] == "none"
    assert r1.json()["effective_status"] == "AUTO_PASS"

    r2 = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": {**common, "claim_id": "EXP-SPLIT-2", "claim_date": "2026-03-11"},
            "auto_attach_db_history": True,
        },
    )
    assert r2.status_code == 200
    assert r2.json()["history_source"] == "db_auto"
    assert r2.json()["effective_status"] == "AUTO_PASS"

    r3 = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": {**common, "claim_id": "EXP-SPLIT-3", "claim_date": "2026-03-12"},
            "auto_attach_db_history": True,
        },
    )
    assert r3.status_code == 200
    body3 = r3.json()
    assert body3["history_source"] == "db_auto"
    assert body3["queued_for_review"] is True
    assert body3["effective_status"] == "NEEDS_HUMAN_REVIEW"
    alerts = body3["trace"]["result"]["alerts"]
    assert any(alert["rule_id"] == "RULE_B" for alert in alerts)
    assert any(alert["canonical_clause_id"] == "POL-1.2" for alert in alerts)

    # 校验 GET /api/v1/claims 可查到完整 raw_claim_snapshot
    listing = client.get("/api/v1/claims?effective_status=ALL")
    assert listing.status_code == 200
    items_by_id = {item["claim_id"]: item for item in listing.json()["items"]}
    assert set(items_by_id) == {"EXP-SPLIT-1", "EXP-SPLIT-2", "EXP-SPLIT-3"}
    assert items_by_id["EXP-SPLIT-3"]["raw_claim_snapshot"]["merchant"] == "大董烤鸭北京国贸店"
    assert items_by_id["EXP-SPLIT-3"]["amount"] == "750.00"


def test_client_supplied_history_is_isolated_from_queue_and_ledger(
    client: TestClient, log_path: Path
) -> None:
    case = _load_dataset_case("HR-03")
    response = client.post(
        "/api/v1/claims/audit",
        json={
            "mode": "mock",
            "raw_claim": case["raw_claim"],
            "historical_claims": case["historical_claims"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["history_source"] == "client_supplied"
    assert body["queued_for_review"] is False
    assert body["effective_status"] == "NEEDS_HUMAN_REVIEW"
    assert any(
        alert["rule_id"] == "RULE_B" for alert in body["trace"]["result"]["alerts"]
    )

    # 确认完全不污染 /api/v1/claims 与生产 audit.jsonl
    listing = client.get("/api/v1/claims?effective_status=ALL")
    assert listing.status_code == 200
    assert listing.json()["total"] == 0
    assert not log_path.exists() or AuditLogger(log_path).read_entries() == []


# ──────────────────────────────────────────────
# 5. Live SRE 护栏测试
# ──────────────────────────────────────────────


def test_live_mode_without_api_key_returns_422(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in (
        "AUDITGUARD_LLM_API_KEY",
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    response = client.post(
        "/api/v1/claims/audit",
        json={"mode": "live", "raw_claim": _make_clean_claim()},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "LIVE_API_KEY_NOT_CONFIGURED"
    assert error["retryable"] is False


def test_live_mode_hourly_quota_exhausted_returns_429(
    make_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", " 1 ")
    app = make_app()
    # 注入离线 Stub 替换真实网络调用，验证配额闸精确生效
    app.state.live_llm_factory = DeterministicMockEvalLLMClient

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        first = client.post(
            "/api/v1/claims/audit",
            json={"mode": "live", "raw_claim": _make_clean_claim(claim_id="EXP-LIVE-1")},
        )
        second = client.post(
            "/api/v1/claims/audit",
            json={"mode": "live", "raw_claim": _make_clean_claim(claim_id="EXP-LIVE-2")},
        )

    assert first.status_code == 200
    assert second.status_code == 429
    error = second.json()["error"]
    assert error["code"] == "RATE_LIMIT_LOCAL"
    assert error["retryable"] is True


def test_web_live_openai_config_clamps_timeout_and_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "  sk-test-web-live-key  ")
    monkeypatch.setenv("AUDITGUARD_LLM_TIMEOUT", "45.0")
    monkeypatch.setenv("AUDITGUARD_LLM_MAX_RETRIES", "5")

    web_cfg = build_web_live_openai_config()
    assert web_cfg.timeout_seconds == WEB_LIVE_TIMEOUT_SECONDS == 10.0
    assert web_cfg.max_retries == WEB_LIVE_MAX_RETRIES == 1

    # 同时验证 agent.py 的 OpenAIConfig.from_env 默认逻辑未被篡改
    agent_cfg = OpenAIConfig.from_env()
    assert agent_cfg.timeout_seconds == 45.0
    assert agent_cfg.max_retries == 5


def test_live_mode_wall_clock_timeout_returns_503_without_blocking(
    make_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web_app_module, "WEB_LIVE_WALL_CLOCK_DEADLINE_SECONDS", 0.15)
    release_worker = threading.Event()

    class _SlowLLMClient:
        def complete_json(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            timeout_seconds: float | None = None,
        ) -> str:
            _ = (system_prompt, user_prompt, timeout_seconds)
            release_worker.wait(timeout=5.0)
            return '{"is_compliant": true, "confidence": 0.95, "violations": []}'

    app = make_app()
    app.state.live_llm_factory = _SlowLLMClient

    try:
        with TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as client:
            start = time.monotonic()
            response = client.post(
                "/api/v1/claims/audit",
                json={
                    "mode": "live",
                    "raw_claim": _make_clean_claim(claim_id="EXP-LIVE-TIMEOUT"),
                },
            )
            elapsed = time.monotonic() - start
    finally:
        release_worker.set()

    assert response.status_code == 503
    assert elapsed < 2.0
    error = response.json()["error"]
    assert error["code"] == "LIVE_AUDIT_TIMEOUT"
    assert error["retryable"] is True


def test_live_mode_rule0_short_circuit_does_not_consume_hourly_quota(
    make_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "1")
    app = make_app()
    app.state.live_llm_factory = DeterministicMockEvalLLMClient

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        # Rule 0 短路（非法金额），不应扣减 Live 小时配额
        invalid_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "mode": "live",
                "raw_claim": _make_clean_claim(
                    claim_id="EXP-LIVE-R0", amount="-100.00"
                ),
            },
        )
        # 紧接着发送合法单，应仍可消费唯一 1 次配额
        first_valid = client.post(
            "/api/v1/claims/audit",
            json={
                "mode": "live",
                "raw_claim": _make_clean_claim(claim_id="EXP-LIVE-OK-1"),
            },
        )
        # 第二次合法单才触发 429
        second_valid = client.post(
            "/api/v1/claims/audit",
            json={
                "mode": "live",
                "raw_claim": _make_clean_claim(claim_id="EXP-LIVE-OK-2"),
            },
        )

    assert invalid_resp.status_code == 200
    assert invalid_resp.json()["trace"]["llm_called"] is False
    assert first_valid.status_code == 200
    assert second_valid.status_code == 429
    assert second_valid.json()["error"]["code"] == "RATE_LIMIT_LOCAL"


def test_audit_log_error_sets_queued_for_review_false_and_skips_snapshot(
    make_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _broken_log_decision(self: AuditLogger, *args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated disk full")

    monkeypatch.setattr(AuditLogger, "log_decision", _broken_log_decision)
    app = make_app()

    with TestClient(
        app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/claims/audit",
            json={
                "mode": "mock",
                "raw_claim": _make_clean_claim(claim_id="EXP-LOG-ERR-1"),
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert body["queued_for_review"] is False
    assert body["has_system_fallback"] is True
    assert any(
        alert["policy_ref"] == "SYSTEM_FALLBACK:AUDIT_LOG_ERROR"
        for alert in body["trace"]["result"]["alerts"]
    )
    assert app.state.store.get_claim("EXP-LOG-ERR-1") is None
    with sqlite3.connect(app.state.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM claim_snapshots WHERE claim_id = ?",
            ("EXP-LOG-ERR-1",),
        ).fetchone()[0]
    assert count == 0
