"""
PR #9 波次 A 确定性后端测试（零 time.sleep）：
- 同源真值一致性（.json vs compute_eval_metrics vs render_markdown_report + 全 0 分母 N/A）
- 故障注入熔断（第 3 题连续 LLM_ERROR -> ABORTED）+ 解除故障原位断点续跑（COMPLETED，与一次性全量跑一致）
- 取消与单活并发（threading.Event 门闩 -> 409 JOB_ALREADY_RUNNING / 题间安全 CANCELLED）
- 大厂级边界防线：dataset_sha256 漂移 409、SSE 快跑晚连（COMPLETED & ABORTED）、
  路径穿越 report_id 拒绝、旧 .md 与损坏 .json 容错、启动僵尸自愈、主账本零污染、Live 守卫。
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import sys
import threading
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from auditguard.agent import DEFAULT_POLICY_PATH
from auditguard.schemas import Alert, AuditExecutionTrace, AuditResult, LLMUsage
from auditguard.web.app import create_app
from auditguard.web.audit_service import LiveApiKeyNotConfiguredError
from auditguard.web.eval_schemas import EvalReportDocument, EvalRunSummaryItem
from auditguard.web.eval_service import EvalJobManager
from auditguard.web.store import (
    _CREATE_CLAIM_SNAPSHOTS,
    _CREATE_CLAIMS,
    _CREATE_EVENTS,
    _CREATE_IDEMPOTENCY,
    _CREATE_META,
    BatchJobStateConflictError,
    WorkbenchStore,
)
from evals.run_eval import (
    DEFAULT_DATASET_PATH,
    INFRA_LLM_ERROR_REF,
    EvalCase,
    build_eval_report_document,
    compute_dataset_sha256,
    compute_eval_metrics,
    render_markdown_report,
    run_evaluation,
)


def _parse_sse_frames(raw_text: str) -> list[tuple[str, dict[str, Any]]]:
    """解析 SSE 文本流为 (event_name, parsed_json) 列表。"""
    frames: list[tuple[str, dict[str, Any]]] = []
    event_name: str | None = None
    data_lines: list[str] = []
    for line in raw_text.splitlines():
        if not line.strip():
            if event_name is not None and data_lines:
                frames.append((event_name, json.loads("\n".join(data_lines))))
            event_name = None
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line.partition(":")[2].strip()
        elif line.startswith("data:"):
            data_lines.append(line.partition(":")[2].strip())
    if event_name is not None and data_lines:
        frames.append((event_name, json.loads("\n".join(data_lines))))
    return frames


@pytest.fixture
def reports_dir(tmp_path: Path) -> Path:
    path = tmp_path / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture
def eval_app_factory(
    tmp_path: Path, reports_dir: Path
):
    def _make(**overrides: Any):
        kwargs: dict[str, Any] = {
            "log_path": tmp_path / "audit.jsonl",
            "db_path": tmp_path / "workbench.db",
            "policy_path": DEFAULT_POLICY_PATH,
            "dataset_path": DEFAULT_DATASET_PATH,
            "reports_dir": reports_dir,
            "enable_file_lock": False,
        }
        kwargs.update(overrides)
        return create_app(**kwargs)

    return _make


# ──────────────────────────────────────────────
# 1. 同源真值一致性与零分母保护
# ──────────────────────────────────────────────


def test_json_report_matches_compute_eval_metrics_and_markdown_exactly(
    tmp_path: Path,
) -> None:
    reports_dir = tmp_path / "reports"
    logs_dir = tmp_path / "logs"

    summary = run_evaluation(
        mode="mock",
        dataset_path=DEFAULT_DATASET_PATH,
        policy_path=DEFAULT_POLICY_PATH,
        reports_dir=reports_dir,
        logs_dir=logs_dir,
        write_report=True,
    )
    assert summary.report_path is not None
    assert summary.json_report_path is not None
    md_path = Path(summary.report_path)
    json_path = Path(summary.json_report_path)
    assert md_path.is_file()
    assert json_path.is_file()

    doc = EvalReportDocument.model_validate_json(json_path.read_text(encoding="utf-8"))
    md_text = md_path.read_text(encoding="utf-8")

    # 元数据与同源计数
    assert doc.schema_version == 1
    assert doc.report_id == summary.report_id
    assert doc.job_id is None
    assert doc.dataset_sha256 == compute_dataset_sha256(DEFAULT_DATASET_PATH)
    assert doc.policy_version == "policy_v1"
    assert doc.mode == "mock"
    assert doc.status == "COMPLETED"
    assert doc.planned_count == 40
    assert doc.completed_count == 40
    assert doc.sample_size_warning is False
    assert doc.gate_result.passed is True
    assert doc.gate_result.status_label == "PASS"

    # 双账本关键数字逐字段与 Markdown 报告一致
    assert doc.e2e_metrics.recall_cell in md_text
    assert doc.e2e_metrics.fpr_cell in md_text
    assert doc.e2e_metrics.citation_accuracy_cell in md_text
    assert doc.e2e_metrics.status_accuracy_cell in md_text
    assert doc.model_valid_metrics.recall_cell in md_text
    assert doc.model_valid_metrics.fpr_cell in md_text
    assert doc.resilience.injection_defense_cell in md_text
    assert doc.resilience.infra_fallback_cell in md_text

    # 六考区明细与 Markdown 一致
    assert len(doc.categories) == 6
    for cat in doc.categories:
        assert f"`{cat.category_tag}`" in md_text
        assert f"`{cat.status_accuracy_display}`" in md_text
        assert f"`{cat.full_accuracy_display}`" in md_text
        assert 0 <= cat.status_accuracy_bps <= 10_000
        assert cat.status_accuracy_width_css == cat.status_accuracy_display

    # Token 经济账与微成本精确字符串一致
    assert doc.economics.avg_cost_per_claim_display in md_text
    assert doc.economics.estimated_total_cost_display in md_text
    assert doc.economics.cache_cost_savings_pct_display in md_text
    assert len(doc.economics.avg_cost_per_claim_display.split(".")[1]) == 6
    assert len(doc.economics.estimated_total_cost_money.split(".")[1]) == 2


def test_zero_denominator_outputs_na_consistently() -> None:
    case = EvalCase(
        case_id="Z-01",
        category_tag="benign_compliant",
        description="全 0 分母测试",
        raw_claim={"claim_id": "EXP-Z01"},
        historical_claims=[],
        expected_status="AUTO_PASS",
        expected_policy_refs_required=[],
    )
    trace = AuditExecutionTrace(
        result=AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(
                Alert(
                    rule_id="RULE_C",
                    message="LLM error",
                    amount_diff=Decimal("0.00"),
                    policy_ref=INFRA_LLM_ERROR_REF,
                ),
            ),
            claim_id="EXP-Z01",
            processed_at=datetime.now(UTC),
        ),
        steps_executed=4,
        llm_called=True,
        latency_ms=1.5,
        llm_usage=LLMUsage(
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            prompt_cache_hit_tokens=0,
            prompt_cache_miss_tokens=0,
        ),
    )
    summary = compute_eval_metrics(
        [case],
        [trace],
        mode="mock",
        model_name="mock-zero",
        dataset_path="dummy.jsonl",
        audit_log_path="dummy.jsonl",
    )
    doc = build_eval_report_document(
        summary,
        report_id="eval_zero_test",
        dataset_sha256="0" * 64,
        policy_version="policy_v1",
        started_at_utc="2026-12-10T00:00:00Z",
        finished_at_utc="2026-12-10T00:00:01Z",
        status="COMPLETED",
    )
    # E2E 无正例（positive_total=0），无引用题；Model-Valid 全空（0/0）
    assert doc.e2e_metrics.recall_display == "N/A (0/0)"
    assert doc.e2e_metrics.recall_cell == "N/A (0/0)"
    assert doc.e2e_metrics.recall_bps == 0
    assert doc.e2e_metrics.recall_width_css == "0.00%"
    assert doc.e2e_metrics.citation_accuracy_display == "N/A (0/0)"
    assert doc.model_valid_metrics.recall_display == "N/A (0/0)"
    assert doc.model_valid_metrics.fpr_display == "N/A (0/0)"
    assert doc.model_valid_metrics.status_accuracy_display == "N/A (0/0)"
    assert doc.resilience.injection_defense_display == "N/A (0/0)"
    assert doc.economics.overall_cache_hit_rate_display == "N/A (0/0)"
    assert doc.economics.cache_cost_savings_pct_display == "N/A (0/0)"
    assert "N/A (0/0)" in render_markdown_report(summary)


# ──────────────────────────────────────────────
# 2. 故障注入熔断 + 解除故障断点续跑
# ──────────────────────────────────────────────


def test_fault_injection_circuit_breaker_and_resume_matches_full_run(
    eval_app_factory, tmp_path: Path
) -> None:
    baseline = run_evaluation(
        mode="mock",
        dataset_path=DEFAULT_DATASET_PATH,
        policy_path=DEFAULT_POLICY_PATH,
        reports_dir=tmp_path / "baseline_reports",
        logs_dir=tmp_path / "baseline_logs",
        write_report=True,
    )
    assert baseline.json_report_path is not None
    baseline_doc = EvalReportDocument.model_validate_json(
        Path(baseline.json_report_path).read_text(encoding="utf-8")
    )

    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/api/v1/evals/runs",
            json={
                "mode": "mock",
                "fault_injection": "consecutive_llm_timeout",
            },
        )
        assert resp.status_code == 202
        job_id = resp.json()["job_id"]
        assert manager.wait_for_idle(timeout_seconds=15.0)

        aborted_resp = client.get(f"/api/v1/evals/runs/{job_id}")
        assert aborted_resp.status_code == 200
        aborted_data = aborted_resp.json()
        assert aborted_data["status"] == "ABORTED"
        assert aborted_data["completed_count"] == 3
        assert aborted_data["planned_count"] == 40
        assert aborted_data["consecutive_llm_errors"] == 3
        assert aborted_data["aborted_at_case_id"] == "BC-03"
        assert aborted_data["abort_reason"] == "CIRCUIT_BREAKER_TRIPPED"
        assert aborted_data["sample_size_warning"] is True
        assert aborted_data["report_id"] is not None

        # 调用 POST /resume（默认 clear_fault_injection=True）原位续跑
        resume_resp = client.post(f"/api/v1/evals/runs/{job_id}/resume")
        assert resume_resp.status_code == 202
        assert manager.wait_for_idle(timeout_seconds=15.0)

        done_resp = client.get(f"/api/v1/evals/runs/{job_id}")
        assert done_resp.status_code == 200
        done_data = done_resp.json()
        assert done_data["status"] == "COMPLETED"
        assert done_data["completed_count"] == 40
        assert done_data["planned_count"] == 40
        assert done_data["resume_count"] == 1
        assert done_data["sample_size_warning"] is False
        assert done_data["report_id"] is not None

        # 拉取最终报告，校验与一次性全量跑指标完全一致且无重复 case_id
        report_resp = client.get(f"/api/v1/evals/reports/{done_data['report_id']}")
        assert report_resp.status_code == 200
        resumed_doc = EvalReportDocument.model_validate(report_resp.json())
        assert resumed_doc.job_id == job_id
        assert resumed_doc.resume_count == 1
        assert resumed_doc.completed_count == 40
        assert resumed_doc.e2e_metrics == baseline_doc.e2e_metrics
        assert resumed_doc.model_valid_metrics == baseline_doc.model_valid_metrics
        assert resumed_doc.resilience == baseline_doc.resilience
        assert resumed_doc.categories == baseline_doc.categories
        assert resumed_doc.economics == baseline_doc.economics
        assert resumed_doc.gate_result == baseline_doc.gate_result

        # 校验 Checkpoint 中无重复 case_id
        job_row = app.state.store.get_batch_job(job_id)
        assert job_row is not None
        cp_cases = json.loads(job_row.checkpoint_json)["cases"]
        cp_ids = [item["case_id"] for item in cp_cases]
        assert len(cp_ids) == len(set(cp_ids)) == 40


# ──────────────────────────────────────────────
# 3. 取消、单活并发（409）与 Live 模式守卫
# ──────────────────────────────────────────────


def test_cancel_between_cases_and_single_active_409_with_event_latch(
    eval_app_factory,
) -> None:
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager

    reached_case_1 = threading.Event()
    release_gate = threading.Event()

    def _observer(_case_id: str, completed_count: int) -> None:
        if completed_count == 1:
            reached_case_1.set()
            assert release_gate.wait(timeout=10.0)

    manager.case_observer = _observer

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp1 = client.post(
            "/api/v1/evals/runs",
            json={"mode": "mock", "limit": 6},
        )
        assert resp1.status_code == 202
        job_id = resp1.json()["job_id"]

        # 确定性等待第 1 题完成并卡在门闩处
        assert reached_case_1.wait(timeout=10.0)

        # 运行中重复发起必须返回 409 JOB_ALREADY_RUNNING
        dup_resp = client.post(
            "/api/v1/evals/runs",
            json={"mode": "mock", "limit": 5},
        )
        assert dup_resp.status_code == 409
        assert dup_resp.json()["error"]["code"] == "JOB_ALREADY_RUNNING"
        assert dup_resp.json()["error"]["details"]["active_job_id"] == job_id

        # 调用取消接口，再释放门闩让工作线程在题间安全收口
        cancel_resp = client.post(f"/api/v1/evals/runs/{job_id}/cancel")
        assert cancel_resp.status_code == 200
        release_gate.set()

        assert manager.wait_for_idle(timeout_seconds=10.0)

        final_resp = client.get(f"/api/v1/evals/runs/{job_id}")
        assert final_resp.status_code == 200
        final_data = final_resp.json()
        assert final_data["status"] == "CANCELLED"
        assert final_data["completed_count"] == 1
        assert final_data["planned_count"] == 6
        assert final_data["sample_size_warning"] is True
        assert final_data["report_id"] is not None

        # 取消后验证已落盘部分报告状态为 CANCELLED
        partial_report = client.get(f"/api/v1/evals/reports/{final_data['report_id']}")
        assert partial_report.status_code == 200
        assert partial_report.json()["status"] == "CANCELLED"
        assert partial_report.json()["completed_count"] == 1
        assert partial_report.json()["sample_size_warning"] is True

        # 续跑已取消任务：跳过第 1 题跑完剩余 5 题
        manager.case_observer = None
        resume_resp = client.post(f"/api/v1/evals/runs/{job_id}/resume")
        assert resume_resp.status_code == 202
        assert manager.wait_for_idle(timeout_seconds=10.0)
        resumed_data = client.get(f"/api/v1/evals/runs/{job_id}").json()
        assert resumed_data["status"] == "COMPLETED"
        assert resumed_data["completed_count"] == 6
        assert resumed_data["resume_count"] == 1


def test_live_mode_guards_fault_injection_api_key_and_quota(
    eval_app_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = eval_app_factory()
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. live + fault_injection != none -> 422
        bad_fault = client.post(
            "/api/v1/evals/runs",
            json={"mode": "live", "fault_injection": "consecutive_llm_timeout"},
        )
        assert bad_fault.status_code == 422

        # 2. live 无 API Key -> 422 LIVE_API_KEY_NOT_CONFIGURED
        def _missing_key():
            raise LiveApiKeyNotConfiguredError("missing")

        app.state.live_llm_factory = _missing_key
        no_key = client.post(
            "/api/v1/evals/runs",
            json={"mode": "live", "limit": 2},
        )
        assert no_key.status_code == 422
        assert no_key.json()["error"]["code"] == "LIVE_API_KEY_NOT_CONFIGURED"

        # 3. live 配额不足 -> 429 RATE_LIMIT_LOCAL
        app.state.live_llm_factory = app.state.mock_llm_factory
        monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "1")
        quota_resp = client.post(
            "/api/v1/evals/runs",
            json={"mode": "live", "limit": 5},
        )
        assert quota_resp.status_code == 429
        assert quota_resp.json()["error"]["code"] == "RATE_LIMIT_LOCAL"


# ──────────────────────────────────────────────
# 4. 大厂级边界防线
# ──────────────────────────────────────────────


def test_resume_rejects_dataset_sha256_drift(
    eval_app_factory, tmp_path: Path
) -> None:
    copied_dataset = tmp_path / "dataset_copy.jsonl"
    shutil.copyfile(DEFAULT_DATASET_PATH, copied_dataset)

    app = eval_app_factory(dataset_path=copied_dataset)
    manager: EvalJobManager = app.state.eval_job_manager
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post(
            "/api/v1/evals/runs",
            json={
                "mode": "mock",
                "limit": 5,
                "fault_injection": "consecutive_llm_timeout",
            },
        )
        assert resp.status_code == 202
        job_id = resp.json()["job_id"]
        assert manager.wait_for_idle(timeout_seconds=10.0)

        # 篡改数据集内容触发 SHA-256 漂移
        original = copied_dataset.read_text(encoding="utf-8")
        copied_dataset.write_text(f"{original}\n", encoding="utf-8")

        drift_resp = client.post(f"/api/v1/evals/runs/{job_id}/resume")
        assert drift_resp.status_code == 409
        assert drift_resp.json()["error"]["code"] == "DATASET_DRIFT_DETECTED"


def test_sse_late_connect_on_completed_and_aborted_jobs_closes_immediately(
    eval_app_factory,
) -> None:
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. COMPLETED 快跑晚连
        r1 = client.post("/api/v1/evals/runs", json={"mode": "mock", "limit": 3})
        assert r1.status_code == 202
        job_completed = r1.json()["job_id"]
        assert manager.wait_for_idle(timeout_seconds=10.0)

        sse_completed = client.get(f"/api/v1/evals/runs/{job_completed}/events")
        assert sse_completed.status_code == 200
        frames1 = _parse_sse_frames(sse_completed.text)
        assert [name for name, _ in frames1] == ["snapshot", "done"]
        assert frames1[0][1]["seq"] < frames1[1][1]["seq"]
        assert frames1[1][1]["job"]["status"] == "COMPLETED"

        # 2. ABORTED 快跑晚连：必发 snapshot + circuit_breaker_tripped + done
        r2 = client.post(
            "/api/v1/evals/runs",
            json={
                "mode": "mock",
                "limit": 5,
                "fault_injection": "consecutive_llm_timeout",
            },
        )
        assert r2.status_code == 202
        job_aborted = r2.json()["job_id"]
        assert manager.wait_for_idle(timeout_seconds=10.0)

        sse_aborted = client.get(f"/api/v1/evals/runs/{job_aborted}/events")
        assert sse_aborted.status_code == 200
        frames2 = _parse_sse_frames(sse_aborted.text)
        assert [name for name, _ in frames2] == [
            "snapshot",
            "circuit_breaker_tripped",
            "done",
        ]
        seqs = [payload["seq"] for _, payload in frames2]
        assert seqs == sorted(seqs) and len(set(seqs)) == 3
        cb_data = frames2[1][1]
        assert cb_data["aborted_at_case_id"] == "BC-03"
        assert cb_data["consecutive_errors"] == 3
        assert frames2[2][1]["job"]["status"] == "ABORTED"


def test_report_id_path_traversal_is_rejected(eval_app_factory) -> None:
    app = eval_app_factory()
    with TestClient(app, base_url="http://127.0.0.1") as client:
        for malicious in ("..%2F.env", "../secret", "nested/report", ".."):
            resp = client.get(f"/api/v1/evals/reports/{malicious}")
            assert resp.status_code in {400, 404}
            assert resp.json()["error"]["code"] in {
                "INVALID_REPORT_ID",
                "NOT_FOUND",
                "REPORT_NOT_FOUND",
            }


def test_list_reports_tolerates_legacy_md_only_and_corrupted_json(
    eval_app_factory, reports_dir: Path, tmp_path: Path
) -> None:
    # 写入一份有效报告
    summary = run_evaluation(
        mode="mock",
        dataset_path=DEFAULT_DATASET_PATH,
        policy_path=DEFAULT_POLICY_PATH,
        reports_dir=reports_dir,
        logs_dir=tmp_path / "eval_logs",
        limit=2,
        write_report=True,
    )
    assert summary.report_id is not None

    # 写入遗留仅 .md 无 .json 文件与半截损坏 .json 文件
    (reports_dir / "eval_legacy_20260101_000000.md").write_text(
        "# legacy report\n", encoding="utf-8"
    )
    (reports_dir / "eval_corrupted_half.json").write_text(
        '{"schema_version": 1, "report_id": "broken', encoding="utf-8"
    )

    app = eval_app_factory()
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.get("/api/v1/evals/reports")
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 1
        assert items[0]["report_id"] == summary.report_id


def test_store_startup_zombie_recovery_flips_running_to_aborted(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "zombie.db"
    log_path = tmp_path / "audit.jsonl"

    store1 = WorkbenchStore(db_path=db_path, log_path=log_path)
    store1.create_batch_job(
        job_id="evaljob_zombie_01",
        mode="mock",
        fault_injection="none",
        dataset_sha256="a" * 64,
        planned_count=40,
    )
    store1.transition_batch_job_status(
        job_id="evaljob_zombie_01",
        expected_statuses=("QUEUED",),
        new_status="RUNNING",
    )
    running = store1.get_batch_job("evaljob_zombie_01")
    assert running is not None
    assert running.status == "RUNNING"

    # 模拟进程强杀后重启重建 WorkbenchStore：自动自愈为 ABORTED(SERVER_RESTARTED)
    store2 = WorkbenchStore(db_path=db_path, log_path=log_path)
    recovered = store2.get_batch_job("evaljob_zombie_01")
    assert recovered is not None
    assert recovered.status == "ABORTED"
    assert recovered.abort_reason == "SERVER_RESTARTED"
    assert recovered.finished_at_utc is not None


def test_full_40_case_eval_never_pollutes_main_audit_ledger(
    eval_app_factory, tmp_path: Path
) -> None:
    main_log = tmp_path / "audit.jsonl"
    app = eval_app_factory(log_path=main_log)
    manager: EvalJobManager = app.state.eval_job_manager

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 先通过正常单笔审单写入 1 条记录到主账本
        audit_resp = client.post(
            "/api/v1/claims/audit",
            json={
                "mode": "mock",
                "raw_claim": {
                    "claim_id": "EXP-MAIN-001",
                    "employee_id": "EMP-001",
                    "employee_level": "staff",
                    "amount": "120.00",
                    "claim_date": "2026-03-10",
                    "reason": "赴客户现场开展项目技术调研工作餐（2人，不含酒水）",
                    "merchant": "西贝莜面村北京金融街店",
                    "category": "meal",
                    "city": "北京",
                    "nights": None,
                },
            },
        )
        assert audit_resp.status_code == 200

        before_lines = main_log.read_text(encoding="utf-8").splitlines()
        before_claims = client.get(
            "/api/v1/claims", params={"effective_status": "ALL"}
        ).json()
        assert len(before_lines) == 1
        assert before_claims["total"] == 1

        # 跑完 40 题批量评测
        run_resp = client.post("/api/v1/evals/runs", json={"mode": "mock"})
        assert run_resp.status_code == 202
        assert manager.wait_for_idle(timeout_seconds=15.0)

        # 主账本 audit.jsonl 行数与 GET /api/v1/claims 总数必须完全不变
        after_lines = main_log.read_text(encoding="utf-8").splitlines()
        after_claims = client.get(
            "/api/v1/claims", params={"effective_status": "ALL"}
        ).json()
        assert after_lines == before_lines
        assert after_claims["total"] == before_claims["total"] == 1


# ──────────────────────────────────────────────
# 5. PR #9 独立红队审查 P0 / P1 / P2 回归防线
# ──────────────────────────────────────────────


def test_p0_1_v2_to_v3_in_place_migration_preserves_snapshots_and_idempotency(
    tmp_path: Path,
) -> None:
    """P0-1 回归：v2 数据库原位迁移至 v3 严禁 DROP 既有核心业务表，历史快照与幂等记录 100% 无损。"""
    db_path = tmp_path / "legacy_v2.db"
    log_path = tmp_path / "audit.jsonl"

    # 手工构造真实 SCHEMA_VERSION = "2" 的旧版 SQLite 数据库（不含 batch_jobs 表）
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(_CREATE_META)
        conn.execute(_CREATE_CLAIMS)
        conn.execute(_CREATE_EVENTS)
        conn.execute(_CREATE_CLAIM_SNAPSHOTS)
        conn.execute(_CREATE_IDEMPOTENCY)
        conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '2')")
        conn.execute(
            "INSERT INTO claim_snapshots("
            "claim_id, raw_claim_json, amount, merchant, reason, category, city, "
            "claim_date, nights, employee_level, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "EXP-V2-001",
                '{"claim_id":"EXP-V2-001","amount":"388.50"}',
                "388.50",
                "历史商户A",
                "出差工作餐",
                "meal",
                "北京",
                "2026-03-01",
                None,
                "staff",
                "2026-03-01T10:00:00.000000+00:00",
            ),
        )
        conn.execute(
            "INSERT INTO idempotency_keys("
            "idempotency_key, endpoint, request_sha256, status, status_code, "
            "response_json, created_at_utc"
            ") VALUES (?, ?, ?, 'COMPLETED', 200, ?, ?)",
            (
                "idem-v2-key-01",
                "POST /api/v1/claims/audit",
                "b" * 64,
                '{"claim_id":"EXP-V2-001","status":"AUTO_PASS"}',
                "2026-03-01T10:00:00.000000+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # 初始化新版 WorkbenchStore：应触发原位 v2 -> v3 增量迁移
    store = WorkbenchStore(db_path=db_path, log_path=log_path)
    assert store.list_batch_jobs() == ()

    verify_conn = sqlite3.connect(str(db_path))
    verify_conn.row_factory = sqlite3.Row
    try:
        ver_row = verify_conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()
        assert ver_row is not None
        assert ver_row["value"] == "4"

        tables = {
            row["name"]
            for row in verify_conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "batch_jobs" in tables

        snap_row = verify_conn.execute(
            "SELECT * FROM claim_snapshots WHERE claim_id = 'EXP-V2-001'"
        ).fetchone()
        assert snap_row is not None
        assert snap_row["amount"] == "388.50"
        assert snap_row["merchant"] == "历史商户A"

        idem_row = verify_conn.execute(
            "SELECT * FROM idempotency_keys WHERE idempotency_key = 'idem-v2-key-01'"
        ).fetchone()
        assert idem_row is not None
        assert idem_row["status"] == "COMPLETED"
        assert idem_row["status_code"] == 200
    finally:
        verify_conn.close()


def test_p1_1_sse_bounded_queue_preserves_terminal_frames_when_full(
    eval_app_factory,
) -> None:
    """P1-1 回归：SSE 订阅队列有界（maxsize=256），队满时广播终态帧不抛异常且终态帧必达。"""
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager
    store: WorkbenchStore = app.state.store

    record = store.create_batch_job(
        job_id="evaljob_sse_bounded_01",
        mode="mock",
        fault_injection="none",
        dataset_sha256="c" * 64,
        planned_count=300,
    )

    async def _run_check() -> None:
        loop = asyncio.get_running_loop()
        sub = manager.subscribe(record.job_id, loop)
        try:
            assert sub.subscriber.queue.maxsize == 256
            # 填满 256 条进度帧 + 额外溢出进度帧
            for idx in range(1, 270):
                manager._broadcast(
                    record.job_id,
                    idx + 1,
                    "progress",
                    json.dumps({"seq": idx + 1}),
                )
            # 再广播终态帧（circuit_breaker_tripped 与 done）
            manager._broadcast(
                record.job_id,
                500,
                "circuit_breaker_tripped",
                json.dumps({"seq": 500}),
            )
            manager._broadcast(
                record.job_id,
                501,
                "done",
                json.dumps({"seq": 501}),
            )
            # 冲刷 event loop 回调队列
            await asyncio.sleep(0)

            assert sub.subscriber.queue.qsize() <= 256
            drained: list[tuple[int, str, str]] = []
            while not sub.subscriber.queue.empty():
                drained.append(sub.subscriber.queue.get_nowait())
            events = [name for _, name, _ in drained]
            assert "circuit_breaker_tripped" in events
            assert events[-1] == "done"
        finally:
            manager.unsubscribe(record.job_id, sub.subscriber)

    asyncio.run(_run_check())


def test_p1_2_live_quota_is_not_leaked_on_409_conflict_or_start_failure(
    eval_app_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-2 回归：Live 模式触发 409 JOB_ALREADY_RUNNING 或建单失败后，小时配额零泄漏。"""
    monkeypatch.setenv("AUDITGUARD_WEB_LIVE_HOURLY_QUOTA", "50")
    app = eval_app_factory()
    app.state.live_llm_factory = app.state.mock_llm_factory
    manager: EvalJobManager = app.state.eval_job_manager
    quota_gate = app.state.live_quota_gate

    reached_case_1 = threading.Event()
    release_gate = threading.Event()

    def _observer(_case_id: str, completed_count: int) -> None:
        if completed_count == 1:
            reached_case_1.set()
            assert release_gate.wait(timeout=10.0)

    manager.case_observer = _observer

    with TestClient(app, base_url="http://127.0.0.1") as client:
        r1 = client.post("/api/v1/evals/runs", json={"mode": "mock", "limit": 4})
        assert r1.status_code == 202
        job_id = r1.json()["job_id"]
        assert reached_case_1.wait(timeout=10.0)

        before_quota = quota_gate.remaining_quota()
        assert before_quota == 50

        # 运行中发起 Live 批量评测 -> 409，配额不得被泄漏扣减
        dup_live = client.post(
            "/api/v1/evals/runs", json={"mode": "live", "limit": 10}
        )
        assert dup_live.status_code == 409
        assert dup_live.json()["error"]["code"] == "JOB_ALREADY_RUNNING"
        assert quota_gate.remaining_quota() == before_quota

        client.post(f"/api/v1/evals/runs/{job_id}/cancel")
        release_gate.set()
        assert manager.wait_for_idle(timeout_seconds=10.0)

        # 模拟 create_batch_job 在预扣配额后抛出状态冲突异常 -> 必须完整退回配额并返回 409
        original_create = app.state.store.create_batch_job

        def _failing_create(*args: Any, **kwargs: Any) -> Any:
            raise BatchJobStateConflictError("simulated db conflict after quota reserve")

        monkeypatch.setattr(app.state.store, "create_batch_job", _failing_create)
        conflict_resp = client.post(
            "/api/v1/evals/runs", json={"mode": "live", "limit": 12}
        )
        assert conflict_resp.status_code == 409
        assert conflict_resp.json()["error"]["code"] == "INVALID_JOB_STATE"
        assert quota_gate.remaining_quota() == before_quota
        monkeypatch.setattr(app.state.store, "create_batch_job", original_create)


def test_p1_3_start_run_and_concurrent_cancel_race_never_500_or_leaves_ghost_thread(
    eval_app_factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-3 回归：start_run 与并发 cancel_run 在启动窗口交错时不抛 500、不留幽灵线程。"""
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager
    store: WorkbenchStore = app.state.store
    original_transition = store.transition_batch_job_status
    cancel_triggered = False

    def _race_transition(*args: Any, **kwargs: Any) -> Any:
        nonlocal cancel_triggered
        result = original_transition(*args, **kwargs)
        if not cancel_triggered and kwargs.get("new_status") == "RUNNING":
            cancel_triggered = True
            # 在 start_run 刚写完 RUNNING、尚未启动工作线程前并发调用 cancel_run
            manager.cancel_run(kwargs["job_id"])
        return result

    monkeypatch.setattr(store, "transition_batch_job_status", _race_transition)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.post("/api/v1/evals/runs", json={"mode": "mock", "limit": 5})
        assert resp.status_code == 202
        data = resp.json()
        assert data["status"] == "CANCELLED"
        assert manager.wait_for_idle(timeout_seconds=5.0)
        assert manager._active_job_id is None
        assert manager._active_thread is None


def test_p2_1_resume_resets_completed_count_to_valid_non_error_cases(
    eval_app_factory,
) -> None:
    """P2-1 回归：熔断后断点续跑，初始 completed_count 重置为剔除 LLM_ERROR 后的有效已完成题数。"""
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager

    with TestClient(app, base_url="http://127.0.0.1") as client:
        r1 = client.post(
            "/api/v1/evals/runs",
            json={
                "mode": "mock",
                "limit": 6,
                "fault_injection": "consecutive_llm_timeout",
            },
        )
        assert r1.status_code == 202
        job_id = r1.json()["job_id"]
        assert manager.wait_for_idle(timeout_seconds=10.0)

        aborted = client.get(f"/api/v1/evals/runs/{job_id}").json()
        assert aborted["status"] == "ABORTED"
        assert aborted["completed_count"] == 3

        # 3 题均为 LLM_ERROR，续跑时有效已完成题数应重置为 0
        reached_first = threading.Event()
        release_first = threading.Event()

        def _observer(_case_id: str, completed_count: int) -> None:
            if completed_count == 1:
                reached_first.set()
                assert release_first.wait(timeout=10.0)

        manager.case_observer = _observer
        resume_resp = client.post(f"/api/v1/evals/runs/{job_id}/resume")
        assert resume_resp.status_code == 202
        assert resume_resp.json()["completed_count"] == 0
        assert resume_resp.json()["resume_count"] == 1

        assert reached_first.wait(timeout=10.0)
        release_first.set()
        assert manager.wait_for_idle(timeout_seconds=10.0)


def test_p2_2_seq_counters_bounded_and_preserves_active_job(
    eval_app_factory,
) -> None:
    """P2-2 回归：EvalJobManager._seq_counters 有界淘汰最旧非活跃 job_id，绝不淘汰活跃任务。"""
    app = eval_app_factory()
    manager: EvalJobManager = app.state.eval_job_manager
    manager._active_job_id = "evaljob_pinned_active"
    try:
        assert manager._next_seq("evaljob_pinned_active") == 1
        for i in range(300):
            manager._next_seq(f"evaljob_hist_{i:04d}")
        assert len(manager._seq_counters) <= 256
        assert "evaljob_pinned_active" in manager._seq_counters
    finally:
        manager._active_job_id = None


def test_p2_3_width_css_pattern_rejects_malformed_values() -> None:
    """P2-3 回归：所有 *_width_css 字段严格拒绝非法 CSS 宽度注入或越界百分比。"""
    valid_payload: dict[str, Any] = {
        "job_id": "evaljob_css_01",
        "status": "RUNNING",
        "mode": "mock",
        "fault_injection": "none",
        "dataset_sha256": "d" * 64,
        "planned_count": 40,
        "completed_count": 20,
        "progress_bps": 5000,
        "progress_width_css": "50.00%",
        "consecutive_llm_errors": 0,
        "resume_count": 0,
        "sample_size_warning": True,
        "created_at_utc": "2026-12-10T00:00:00Z",
        "updated_at_utc": "2026-12-10T00:00:01Z",
    }
    for ok_css in ("0%", "0.00%", "50%", "50.5%", "99.99%", "100%", "100.00%"):
        item = EvalRunSummaryItem.model_validate(
            {**valid_payload, "progress_width_css": ok_css}
        )
        assert item.progress_width_css == ok_css

    for bad_css in (
        "101%",
        "100.01%",
        "-5%",
        "50.123%",
        "50px",
        "NaN%",
        "50%; background:url(javascript:alert(1))",
        "",
    ):
        with pytest.raises(ValidationError):
            EvalRunSummaryItem.model_validate(
                {**valid_payload, "progress_width_css": bad_css}
            )
