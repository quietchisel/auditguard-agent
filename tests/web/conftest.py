"""tests/web 共享夹具：临时 JSONL/SQLite、应用工厂、审计日志构造器。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auditguard.audit_log import AuditDecisionLogEntry, AuditLogger, HumanOverrideRecord
from auditguard.schemas import Alert, AuditResult
from auditguard.web.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = REPO_ROOT / "data" / "policy_v1.md"
DATASET_PATH = REPO_ROOT / "evals" / "dataset_v1.jsonl"


def make_alert(
    *,
    rule_id: str = "RULE_C",
    policy_ref: str = "POL-3.1",
    amount_diff: str = "0.00",
    message: str = "test alert",
    related_claim_ids: tuple[str, ...] = (),
) -> Alert:
    return Alert(
        rule_id=rule_id,  # type: ignore[arg-type]
        message=message,
        amount_diff=Decimal(amount_diff),
        related_claim_ids=related_claim_ids,
        policy_ref=policy_ref,
    )


@dataclass
class AuditLogBuilder:
    """通过真实 AuditLogger 写入合法审计事件，避免测试手搓契约。"""

    logger: AuditLogger

    def decision(
        self,
        claim_id: str,
        *,
        status: str = "NEEDS_HUMAN_REVIEW",
        alerts: tuple[Alert, ...] = (),
        employee_id: str | None = "EMP-001",
        llm_called: bool = True,
        steps_executed: int = 4,
        latency_ms: float | None = 1.0,
        processed_at: datetime | None = None,
    ) -> AuditDecisionLogEntry:
        result = AuditResult(
            status=status,  # type: ignore[arg-type]
            alerts=alerts,
            claim_id=claim_id,
            processed_at=processed_at or datetime.now(UTC),
        )
        return self.logger.log_decision(
            result,
            steps_executed=steps_executed,
            llm_called=llm_called,
            employee_id=employee_id,
            latency_ms=latency_ms,
            policy_version="policy_v1",
        )

    def override(
        self,
        claim_id: str,
        *,
        decision: str = "APPROVE",
        approver_id: str = "FIN-001",
        reason: str = "经核实属合理公务支出，予以放行",
        employee_id: str = "EMP-001",
        alerts: tuple[Alert, ...] | None = None,
        processed_at: datetime | None = None,
    ) -> HumanOverrideRecord:
        processed = processed_at or (datetime.now(UTC) - timedelta(seconds=1))
        result = AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=alerts if alerts is not None else (make_alert(),),
            claim_id=claim_id,
            processed_at=processed,
        )
        return self.logger.log_human_override(
            result,
            approver_id=approver_id,
            decision=decision,  # type: ignore[arg-type]
            override_reason=reason,
            decided_at=datetime.now(UTC),
        )


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "workbench.db"


@pytest.fixture
def make_app(log_path: Path, db_path: Path):
    def _make(**overrides):
        kwargs = {
            "log_path": log_path,
            "db_path": db_path,
            "policy_path": POLICY_PATH,
            "dataset_path": DATASET_PATH,
            "enable_file_lock": False,
        }
        kwargs.update(overrides)
        return create_app(**kwargs)

    return _make


@pytest.fixture
def client(make_app) -> TestClient:
    app = make_app()
    # Host 必须落在回环白名单内（TestClient 默认 testserver 会被拒绝）。
    with TestClient(
        app,
        base_url="http://127.0.0.1",
        raise_server_exceptions=False,
    ) as test_client:
        yield test_client


@pytest.fixture
def build_alert():
    return make_alert


@pytest.fixture
def audit_log(log_path: Path) -> AuditLogBuilder:
    return AuditLogBuilder(AuditLogger(log_path))
