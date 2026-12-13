"""手术刀加固专项等价类单测：P0 #2（事件循环活性）、P0 #3（同步审单超时原子提交）、P1 #6（锁内 ETag 竞态）。"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
    StaleEtagError,
)
from auditguard.mock_llm import DeterministicMockEvalLLMClient
from auditguard.schemas import Alert, AuditResult


def _make_alert(*, policy_ref: str = "POL-3.1") -> Alert:
    return Alert(
        rule_id="RULE_C",
        message="test alert",
        amount_diff=Decimal("0.00"),
        related_claim_ids=(),
        policy_ref=policy_ref,
    )


def _make_review_claim_payload(claim_id: str) -> dict[str, Any]:
    """构造可稳定触发 NEEDS_HUMAN_REVIEW 的报销单请求体。"""
    return {
        "mode": "mock",
        "raw_claim": {
            "claim_id": claim_id,
            "employee_id": "EMP-HARDEN-1",
            "employee_level": "staff",
            "amount": "950.00",
            "claim_date": "2026-05-10",
            "category": "hotel",
            "city": "上海",
            "merchant": "上海某五星酒店",
            "reason": "差旅住宿",
            "nights": 1,
        },
        "historical_claims": [],
        "auto_attach_db_history": False,
    }


class TestP02EventLoopLiveness:
    """P0 #2：同步存储阻塞 0.3s 时，并发 GET /api/v1/system/status 必须在 <100ms 内响应。"""

    def test_health_not_blocked_by_slow_sync_store_in_audit_route(
        self, make_app, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 显式指向不存在的 dist 目录：确保本用例与 GitHub CI 环境一致，绝不挂载
        # SPA 兜底；否则本地存在 frontend/dist 时，错误路径会被 index.html 200 掩盖。
        app = make_app(dist_dir=tmp_path / "no_frontend_dist")

        async def _scenario() -> tuple[int, httpx.Response, float]:
            transport = httpx.ASGITransport(app=app)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:8000"
                ) as client,
            ):
                orig_begin = app.state.store.begin_idempotency
                entered = threading.Event()

                def _slow_begin(*args: Any, **kwargs: Any) -> Any:
                    entered.set()
                    time.sleep(0.30)
                    return orig_begin(*args, **kwargs)

                monkeypatch.setattr(
                    app.state.store, "begin_idempotency", _slow_begin
                )

                audit_task = asyncio.create_task(
                    client.post(
                        "/api/v1/claims/audit",
                        json=_make_review_claim_payload("CLM-LOOP-1"),
                        headers={"Idempotency-Key": "idem-loop-liveness-1"},
                    )
                )

                # 等待审单请求真正进入阻塞的 store.begin_idempotency（在线程池中）
                deadline = time.perf_counter() + 2.0
                while not entered.is_set() and time.perf_counter() < deadline:
                    await asyncio.sleep(0.005)
                assert entered.is_set(), "未进入 begin_idempotency 阻塞点"

                t0 = time.perf_counter()
                health_resp = await client.get("/api/v1/system/status")
                health_elapsed = time.perf_counter() - t0

                audit_resp = await audit_task
                return audit_resp.status_code, health_resp, health_elapsed

        audit_status, health_resp, health_elapsed = asyncio.run(_scenario())
        assert audit_status == 200
        assert health_resp.status_code == 200
        # 反假绿：SPA 兜底返回的 index.html 是 text/html，绝不能冒充健康检查。
        content_type = health_resp.headers.get("content-type", "")
        assert content_type.startswith("application/json"), (
            f"健康检查 Content-Type={content_type!r}，疑似被 SPA index.html 兜底"
        )
        try:
            health_body = json.loads(health_resp.text)
        except json.JSONDecodeError as exc:
            pytest.fail(f"健康检查返回体不是合法 JSON：{exc}")
        assert isinstance(health_body, dict), "健康检查返回体必须是 JSON 对象"
        assert health_body.get("service") == "auditguard-workbench-bff"
        for field in (
            "version",
            "auth_mode",
            "policy_version",
            "valid_clause_count",
        ):
            assert field in health_body, f"健康检查返回体缺少真实字段 {field!r}"
        assert health_elapsed < 0.10, (
            f"/api/v1/system/status 耗时 {health_elapsed * 1000:.1f}ms >= 100ms，"
            "事件循环被同步操作阻塞"
        )


class TestP03SyncAuditTimeoutAtomicCommit:
    """P0 #3：同步 /api/v1/claims/audit 在 Step 4 落盘临界区撞上墙钟超时，严禁回滚幂等且重试走重放。"""

    def test_timeout_during_step4_commit_never_aborts_idempotency_and_replays(
        self, make_app, log_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app = make_app()
        app.state.live_llm_factory = lambda: DeterministicMockEvalLLMClient()

        orig_log_decision = AuditLogger.log_decision
        delayed_once = threading.Event()

        def _slow_commit_log_decision(
            self: AuditLogger, *args: Any, **kwargs: Any
        ) -> AuditDecisionLogEntry:
            entry = orig_log_decision(self, *args, **kwargs)
            if not delayed_once.is_set():
                delayed_once.set()
                # 已完成账本落盘但仍处于 Step 4 commit_lock 内，令墙钟超时在此刻触发
                time.sleep(0.18)
            return entry

        monkeypatch.setattr(
            AuditLogger, "log_decision", _slow_commit_log_decision
        )

        payload = _make_review_claim_payload("CLM-SYNC-COMMIT-1")
        payload["mode"] = "live"

        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            app.state.live_wall_clock_deadline_seconds = 0.06
            abort_calls: list[tuple[str, str]] = []
            orig_abort = app.state.store.abort_idempotency

            def _spy_abort(*, key: str, endpoint: str) -> None:
                abort_calls.append((key, endpoint))
                orig_abort(key=key, endpoint=endpoint)

            monkeypatch.setattr(app.state.store, "abort_idempotency", _spy_abort)

            resp1 = client.post(
                "/api/v1/claims/audit",
                json=payload,
                headers={"Idempotency-Key": "idem-sync-atomic-1"},
            )
            assert resp1.status_code == 200
            body1 = resp1.json()
            assert body1["claim_record_id"] == "CLM-SYNC-COMMIT-1"
            assert body1["idempotency_replayed"] is False
            assert abort_calls == [], "账本已落盘时严禁调用 abort_idempotency"

            # 同 Idempotency-Key 重试必须走幂等重放，绝不产生重复账本事件
            resp2 = client.post(
                "/api/v1/claims/audit",
                json=payload,
                headers={"Idempotency-Key": "idem-sync-atomic-1"},
            )
            assert resp2.status_code == 200
            body2 = resp2.json()
            assert body2["idempotency_replayed"] is True
            assert body2["claim_record_id"] == "CLM-SYNC-COMMIT-1"

        entries = [
            e
            for e in AuditLogger(log_path).read_entries(
                claim_id="CLM-SYNC-COMMIT-1"
            )
            if isinstance(e, AuditDecisionLogEntry)
        ]
        assert len(entries) == 1


class TestP16OverrideLockInternalEtagRace:
    """P1 #6：并发审单与特批锁域分裂 TOCTOU 防护（AuditLogger 锁内 ETag 强校验 + 路由 412 映射与幂等清理）。"""

    def test_audit_logger_rejects_stale_etag_inside_lock(
        self, log_path: Path
    ) -> None:
        logger = AuditLogger(log_path)
        now = datetime.now(UTC)
        res1 = AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(_make_alert(policy_ref="POL-2.1"),),
            claim_id="CLM-ETAG-DOMAIN-1",
            processed_at=now,
        )
        dec1 = logger.log_decision(
            res1, steps_executed=4, llm_called=True, employee_id="EMP-1"
        )
        # 并发新审单写入同一单号
        res2 = AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(_make_alert(policy_ref="POL-3.1"),),
            claim_id="CLM-ETAG-DOMAIN-1",
            processed_at=now,
        )
        dec2 = logger.log_decision(
            res2, steps_executed=4, llm_called=True, employee_id="EMP-1"
        )
        assert dec2.event_id != dec1.event_id

        with pytest.raises(StaleEtagError):
            logger.log_human_override(
                res1,
                approver_id="FIN-APPROVER-1",
                decision="APPROVE",
                override_reason="核实后拟特批放行",
                expected_etag=dec1.event_id,
            )

        overrides = [
            e
            for e in logger.read_entries(claim_id="CLM-ETAG-DOMAIN-1")
            if isinstance(e, HumanOverrideRecord)
        ]
        assert overrides == []

    def test_override_route_maps_toctou_stale_etag_to_412_and_cleans_idempotency(
        self, make_app, log_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app = make_app()

        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            audit_resp = client.post(
                "/api/v1/claims/audit",
                json=_make_review_claim_payload("CLM-TOCTOU-1"),
            )
            assert audit_resp.status_code == 200

            detail_resp = client.get("/api/v1/claims/CLM-TOCTOU-1")
            assert detail_resp.status_code == 200
            stale_etag_header = detail_resp.headers["ETag"]

            orig_override = AuditLogger.log_human_override
            injected = threading.Event()

            def _inject_concurrent_decision_before_override(
                self: AuditLogger, *args: Any, **kwargs: Any
            ) -> HumanOverrideRecord:
                if not injected.is_set():
                    injected.set()
                    # 模拟 _override_claim 已通过 store.get_claim ETag 检查后、
                    # 进入 AuditLogger.log_human_override 锁前的并发新 AUDIT_DECISION 落盘
                    concurrent_res = AuditResult(
                        status="NEEDS_HUMAN_REVIEW",
                        alerts=(_make_alert(policy_ref="POL-3.1"),),
                        claim_id="CLM-TOCTOU-1",
                        processed_at=datetime.now(UTC),
                    )
                    self.log_decision(
                        concurrent_res,
                        steps_executed=4,
                        llm_called=True,
                        employee_id="EMP-HARDEN-1",
                    )
                return orig_override(self, *args, **kwargs)

            monkeypatch.setattr(
                AuditLogger,
                "log_human_override",
                _inject_concurrent_decision_before_override,
            )

            override_body = {
                "approver_id": "FIN-APPROVER-2",
                "decision": "APPROVE",
                "override_reason": "经财务总监复核同意特批放行",
            }
            resp_412 = client.post(
                "/api/v1/claims/CLM-TOCTOU-1/override",
                json=override_body,
                headers={
                    "Idempotency-Key": "idem-toctou-race-1",
                    "If-Match": stale_etag_header,
                },
            )
            assert resp_412.status_code == 412
            assert resp_412.json()["error"]["code"] == "PRECONDITION_FAILED"

            # 确认账本中未写入特批记录
            overrides = [
                e
                for e in AuditLogger(log_path).read_entries(
                    claim_id="CLM-TOCTOU-1"
                )
                if isinstance(e, HumanOverrideRecord)
            ]
            assert overrides == []

            # 刷新最新 ETag 后复用同一 Idempotency-Key 重试应成功 200（证明 412 时幂等键已被正确回滚清理）
            refreshed = client.get("/api/v1/claims/CLM-TOCTOU-1")
            assert refreshed.status_code == 200
            fresh_etag_header = refreshed.headers["ETag"]
            assert fresh_etag_header != stale_etag_header

            resp_200 = client.post(
                "/api/v1/claims/CLM-TOCTOU-1/override",
                json=override_body,
                headers={
                    "Idempotency-Key": "idem-toctou-race-1",
                    "If-Match": fresh_etag_header,
                },
            )
            assert resp_200.status_code == 200
            assert resp_200.json()["effective_status"] == "OVERRIDDEN_APPROVED"
