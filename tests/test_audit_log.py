"""
AuditGuard JSONL 审计留痕与人工特批模块单元测试

覆盖：
- Append-only 追加不覆盖、父目录自动创建与单行紧凑 JSON 格式
- Decimal 无损序列化与 UTC 时区归一化/无时区拒绝
- AuditDecisionLogEntry 的 policy_version、llm_called、steps_executed 严格校验
- HumanOverrideRecord 人工特批留痕（防篡改、快照原违规条款、禁对 AUTO_PASS 特批、禁空白理由）
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
)
from auditguard.schemas import Alert, AuditResult


def _make_review_result(claim_id: str = "EXP-2026-101") -> AuditResult:
    alert_a = Alert(
        rule_id="RULE_A",
        message="北京住宿超标 200 元",
        amount_diff=Decimal("200.50"),
        related_claim_ids=(claim_id,),
        policy_ref="Rule A: 住宿/交通硬超标",
    )
    alert_c = Alert(
        rule_id="RULE_C",
        message="招待费含飞天茅台酒水消费",
        amount_diff=Decimal(0),
        related_claim_ids=(claim_id,),
        policy_ref="POL-3.1",
    )
    return AuditResult(
        status="NEEDS_HUMAN_REVIEW",
        alerts=(alert_a, alert_c),
        claim_id=claim_id,
    )


class TestAppendOnlyAuditLogger:
    """验证 JSONL 追加写入、精度保持与溯源字段"""

    def test_append_only_never_overwrites_previous_lines(self, tmp_path: Path) -> None:
        log_file = tmp_path / "nested" / "logs" / "audit.jsonl"
        logger = AuditLogger(log_file)

        pass_res = AuditResult(status="AUTO_PASS", alerts=(), claim_id="EXP-001")
        entry1 = logger.log_decision(
            pass_res,
            steps_executed=4,
            llm_called=True,
            policy_version="policy_v1",
        )
        first_snapshot = log_file.read_text(encoding="utf-8")
        assert first_snapshot.endswith("\n")
        assert len(first_snapshot.splitlines()) == 1

        review_res = _make_review_result("EXP-002")
        entry2 = logger.log_decision(
            review_res,
            steps_executed=2,
            llm_called=False,
            policy_version="policy_v1",
        )
        override_rec = logger.log_human_override(
            review_res,
            approver_id="FIN-DIR-008",
            decision="APPROVE",
            override_reason="战略级大客户年度签约晚宴，经VP书面特批同意放行",
        )

        full_text = log_file.read_text(encoding="utf-8")
        lines = full_text.splitlines()
        assert len(lines) == 3
        # 第一行历史记录字节级完全未变
        assert f"{lines[0]}\n" == first_snapshot

        raw_second = json.loads(lines[1])
        assert raw_second["claim_id"] == "EXP-002"
        assert raw_second["policy_version"] == "policy_v1"
        assert raw_second["llm_called"] is False
        assert raw_second["steps_executed"] == 2
        assert raw_second["alerts"][0]["amount_diff"] == "200.50"

        all_entries = logger.read_entries()
        assert len(all_entries) == 3
        assert all_entries[0] == entry1
        assert all_entries[1] == entry2
        assert all_entries[2] == override_rec

    def test_read_entries_filters_by_claim_id_and_handles_missing_file(
        self, tmp_path: Path
    ) -> None:
        logger = AuditLogger(tmp_path / "nonexistent.jsonl")
        assert logger.read_entries() == []

        res_a = _make_review_result("CLAIM-A")
        res_b = AuditResult(status="AUTO_PASS", claim_id="CLAIM-B")

        logger.log_decision(res_a, steps_executed=4, llm_called=True)
        logger.log_decision(res_b, steps_executed=4, llm_called=True)
        logger.log_human_override(
            res_a,
            approver_id="MGR-01",
            decision="REJECT",
            override_reason="违反禁酒令 POL-3.1，不予报销退回个人承担",
        )

        chain_a = logger.read_entries(claim_id="CLAIM-A")
        assert len(chain_a) == 2
        assert isinstance(chain_a[0], AuditDecisionLogEntry)
        assert isinstance(chain_a[1], HumanOverrideRecord)
        assert chain_a[1].decision == "REJECT"
        assert chain_a[1].original_policy_refs == (
            "Rule A: 住宿/交通硬超标",
            "POL-3.1",
        )

    def test_decision_entry_strict_traceability_fields(self) -> None:
        """校验 policy_version、严格布尔 llm_called 与步数边界 [1, 4]"""
        entry = AuditDecisionLogEntry(
            claim_id="EXP-10",
            status="AUTO_PASS",
            llm_called=True,
            steps_executed=4,
        )
        assert entry.policy_version == "policy_v1"
        assert entry.llm_called is True

        # 拒绝将字符串/整数强转为 llm_called
        with pytest.raises(ValidationError):
            AuditDecisionLogEntry(
                claim_id="EXP-10",
                status="AUTO_PASS",
                llm_called="true",  # type: ignore[arg-type]
                steps_executed=4,
            )

        # 拒绝步数越界或布尔值冒充步数
        for invalid_steps in (0, 5, -1, True):
            with pytest.raises(ValidationError):
                AuditDecisionLogEntry(
                    claim_id="EXP-10",
                    status="AUTO_PASS",
                    llm_called=False,
                    steps_executed=invalid_steps,  # type: ignore[arg-type]
                )


class TestHumanOverrideContractAndGovernance:
    """验证人工特批防抵赖契约与边界保护"""

    def test_cannot_override_auto_pass_claim(self, tmp_path: Path) -> None:
        logger = AuditLogger(tmp_path / "audit.jsonl")
        auto_pass = AuditResult(status="AUTO_PASS", claim_id="EXP-PASS-1")

        with pytest.raises(ValueError, match="NEEDS_HUMAN_REVIEW"):
            logger.log_human_override(
                auto_pass,
                approver_id="FIN-001",
                decision="APPROVE",
                override_reason="误操作尝试特批已通过单据",
            )
        assert logger.read_entries() == []

    @pytest.mark.parametrize(
        ("approver_id", "override_reason"),
        [
            ("", "客户高层接待特批放行"),
            ("   ", "客户高层接待特批放行"),
            ("FIN-001", ""),
            ("FIN-001", "   "),
            ("FIN-001", "好"),  # 少于 2 个有效字符的敷衍理由
        ],
    )
    def test_rejects_blank_approver_or_insufficient_reason(
        self,
        tmp_path: Path,
        approver_id: str,
        override_reason: str,
    ) -> None:
        logger = AuditLogger(tmp_path / "audit.jsonl")
        review_res = _make_review_result("EXP-REV-2")

        with pytest.raises(ValidationError):
            logger.log_human_override(
                review_res,
                approver_id=approver_id,
                decision="APPROVE",
                override_reason=override_reason,
            )

    def test_utc_timestamp_normalization_and_naive_rejection(
        self, tmp_path: Path
    ) -> None:
        logger = AuditLogger(tmp_path / "audit.jsonl")
        review_res = _make_review_result("EXP-UTC-1")

        # 拒绝无时区 naive datetime
        naive_dt = datetime(2026, 12, 7, 9, 0, 0)
        with pytest.raises(ValidationError, match="时区"):
            logger.log_human_override(
                review_res,
                approver_id="FIN-002",
                decision="APPROVE",
                override_reason="附专项会议纪要特批通过",
                decided_at=naive_dt,
            )

        # 东八区时间自动归一化为 UTC
        tz_cn = timezone(timedelta(hours=8))
        cn_dt = datetime(2026, 12, 7, 10, 30, 0, tzinfo=tz_cn)
        rec = logger.log_human_override(
            review_res,
            approver_id="  FIN-002  ",
            decision="APPROVE",
            override_reason="  附专项会议纪要特批通过  ",
            decided_at=cn_dt,
        )
        assert rec.approver_id == "FIN-002"
        assert rec.override_reason == "附专项会议纪要特批通过"
        assert rec.decided_at.tzinfo == UTC
        assert rec.decided_at == datetime(2026, 12, 7, 2, 30, 0, tzinfo=UTC)

        # 不可变冻结验证
        with pytest.raises(ValidationError):
            rec.decision = "REJECT"  # type: ignore[misc]
