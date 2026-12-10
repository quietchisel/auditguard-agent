"""
AuditGuard JSONL 审计留痕与人工特批模块单元测试

覆盖：
- Append-only 追加不覆盖、半截坏行自动补 \\n 自愈隔离、UTF-8 BOM (utf-8-sig) 兼容
- ignore_corrupted=True 默认跳坏行与 ignore_corrupted=False 严格排错模式
- AuditDecisionLogEntry 的 employee_id、policy_version、llm_called、steps_executed 校验
- HumanOverrideRecord 服务端 logged_at 与严禁纯数字/纯标点/少于4字符敷衍理由
- 四道防抵赖硬守卫：禁空告警伪造、禁时间倒签、禁重复覆盖终态、禁自审自批并强制合并历史条款
"""

from __future__ import annotations

import gc
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from auditguard.audit_log import (
    _PATH_LOCKS,
    AuditDecisionLogEntry,
    AuditLogger,
    BackdatedOverrideTimestampError,
    ClaimNotFoundForOverrideError,
    InvalidClaimStateForOverrideError,
    InvalidOverrideReasonError,
    OverrideAlreadyExistsError,
    SelfApprovalForbiddenError,
)
from auditguard.schemas import Alert, AuditExecutionTrace, AuditResult, LLMUsage


def _make_review_result(
    claim_id: str = "EXP-2026-101",
    *,
    processed_at: datetime | None = None,
) -> AuditResult:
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
    if processed_at is not None:
        return AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(alert_a, alert_c),
            claim_id=claim_id,
            processed_at=processed_at,
        )
    return AuditResult(
        status="NEEDS_HUMAN_REVIEW",
        alerts=(alert_a, alert_c),
        claim_id=claim_id,
    )


class TestAppendOnlyAndFaultTolerantAuditLogger:
    """验证 JSONL 追加写入、BOM 兼容、半截坏行自愈与损坏行隔离"""

    def test_append_only_never_overwrites_previous_lines(self, tmp_path: Path) -> None:
        log_file = tmp_path / "nested" / "logs" / "audit.jsonl"
        logger = AuditLogger(log_file)

        pass_res = AuditResult(status="AUTO_PASS", alerts=(), claim_id="EXP-001")
        entry1 = logger.log_decision(
            pass_res,
            steps_executed=4,
            llm_called=True,
            policy_version="policy_v1",
            employee_id="EMP-001",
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
            employee_id="EMP-002",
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
        assert f"{lines[0]}\n" == first_snapshot

        raw_second = json.loads(lines[1])
        assert raw_second["claim_id"] == "EXP-002"
        assert raw_second["employee_id"] == "EMP-002"
        assert raw_second["policy_version"] == "policy_v1"
        assert raw_second["llm_called"] is False
        assert raw_second["steps_executed"] == 2
        assert raw_second["alerts"][0]["amount_diff"] == "200.50"

        all_entries = logger.read_entries()
        assert len(all_entries) == 3
        assert all_entries[0] == entry1
        assert all_entries[1] == entry2
        assert all_entries[2] == override_rec
        assert override_rec.logged_at.tzinfo == UTC

    def test_utf8_bom_and_torn_partial_line_healing_and_corrupted_isolation(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "bom_and_torn.jsonl"
        logger = AuditLogger(log_file)

        # 1. 先写入一条正常记录，再手动构造带 UTF-8 BOM 头 + 末尾无换行符的半截崩溃坏行
        first_res = AuditResult(status="AUTO_PASS", claim_id="CLAIM-FIRST")
        logger.log_decision(first_res, steps_executed=4, llm_called=True)
        valid_first_line = log_file.read_bytes()

        torn_bytes = (
            b"\xef\xbb\xbf"
            + valid_first_line
            + b'{"event_type":"AUDIT_DECISION","claim_id":"TORN-CRASH-NO-NEWLINE'
        )
        log_file.write_bytes(torn_bytes)

        # 2. 追加新记录：必须先补写 \n 隔离前序半截坏行，绝不被坏行连坐吞没
        after_crash_res = AuditResult(status="AUTO_PASS", claim_id="CLAIM-RECOVERED")
        logger.log_decision(after_crash_res, steps_executed=4, llm_called=True)

        raw_lines = log_file.read_bytes().splitlines()
        assert len(raw_lines) == 3

        # 3. 默认 ignore_corrupted=True 跳过中间坏行，完整读出前后两条好记录（且兼容首行 BOM）
        recovered = logger.read_entries()
        assert [e.claim_id for e in recovered] == ["CLAIM-FIRST", "CLAIM-RECOVERED"]

        # 4. 严格排错模式 ignore_corrupted=False 遇到坏行立即抛错
        with pytest.raises(ValueError):
            logger.read_entries(ignore_corrupted=False)

    def test_decision_entry_strict_traceability_fields(self) -> None:
        entry = AuditDecisionLogEntry(
            claim_id="EXP-10",
            employee_id="  EMP-10  ",
            status="AUTO_PASS",
            llm_called=True,
            steps_executed=4,
        )
        assert entry.employee_id == "EMP-10"
        assert entry.policy_version == "policy_v1"
        assert entry.llm_called is True

        blank_emp = AuditDecisionLogEntry(
            claim_id="EXP-11",
            employee_id="   ",
            status="AUTO_PASS",
            llm_called=False,
            steps_executed=2,
        )
        assert blank_emp.employee_id is None

        with pytest.raises(ValidationError):
            AuditDecisionLogEntry(
                claim_id="EXP-10",
                status="AUTO_PASS",
                llm_called="true",  # type: ignore[arg-type]
                steps_executed=4,
            )

        for invalid_steps in (0, 5, -1, True):
            with pytest.raises(ValidationError):
                AuditDecisionLogEntry(
                    claim_id="EXP-10",
                    status="AUTO_PASS",
                    llm_called=False,
                    steps_executed=invalid_steps,  # type: ignore[arg-type]
                )


class TestHumanOverrideNonRepudiationGuards:
    """验证人工特批契约收紧与四道防抵赖硬守卫"""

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

    def test_guard1_rejects_forged_empty_alerts_on_review_result(
        self, tmp_path: Path
    ) -> None:
        """守卫 ①：严禁伪造 alerts=() 的 NEEDS_HUMAN_REVIEW 结果洗白 original_policy_refs"""
        logger = AuditLogger(tmp_path / "audit.jsonl")
        forged_empty = AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(),
            claim_id="EXP-FORGED-EMPTY",
        )
        with pytest.raises(ValueError, match="空告警"):
            logger.log_human_override(
                forged_empty,
                approver_id="FIN-001",
                decision="APPROVE",
                override_reason="企图以空告警结果洗白违规记录",
            )

    def test_guard2_rejects_backdated_decided_at_before_processed_at(
        self, tmp_path: Path
    ) -> None:
        """守卫 ②：严禁审批时间 decided_at 早于系统初审时间 processed_at（禁倒签）"""
        logger = AuditLogger(tmp_path / "audit.jsonl")
        t0 = datetime(2026, 12, 7, 8, 0, 0, tzinfo=UTC)
        review_res = _make_review_result("EXP-BACKDATE-1", processed_at=t0)

        with pytest.raises(ValueError, match="倒签"):
            logger.log_human_override(
                review_res,
                approver_id="FIN-002",
                decision="APPROVE",
                override_reason="尝试将特批时间倒签至系统审单之前",
                decided_at=t0 - timedelta(seconds=1),
            )

    def test_guard3_rejects_duplicate_human_override_for_same_claim(
        self, tmp_path: Path
    ) -> None:
        """守卫 ③：同一单据一旦产生人工终审记录，严禁二次追加覆盖终态"""
        logger = AuditLogger(tmp_path / "audit.jsonl")
        review_res = _make_review_result("EXP-DUP-OVR")

        logger.log_human_override(
            review_res,
            approver_id="FIN-001",
            decision="REJECT",
            override_reason="确认属禁报烟酒，退回个人承担",
        )

        with pytest.raises(ValueError, match="重复"):
            logger.log_human_override(
                review_res,
                approver_id="FIN-002",
                decision="APPROVE",
                override_reason="企图二次追加特批推翻已生效退单结论",
            )

    def test_guard4_blocks_self_approval_and_merges_ledger_policy_refs(
        self, tmp_path: Path
    ) -> None:
        """守卫 ④：拦截提报人自审自批，并强制合并账本已记录真实违规条款防洗白"""
        logger = AuditLogger(tmp_path / "audit.jsonl")
        real_review = _make_review_result("EXP-SELF-01")
        logger.log_decision(
            real_review,
            steps_executed=4,
            llm_called=True,
            employee_id="EMP-SELF-99",
        )

        # 提报员工本人（含大小写变体）企图自批放行 -> 拒绝
        for same_person in ("EMP-SELF-99", "emp-self-99"):
            with pytest.raises(ValueError, match="自审自批"):
                logger.log_human_override(
                    real_review,
                    approver_id=same_person,
                    decision="APPROVE",
                    override_reason="本人直接给自己签字特批放行",
                )

        # 调用方在内存中构造仅含轻微告警的缩水 AuditResult 企图掩盖账本中的 POL-3.1
        watered_down_result = AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=(
                Alert(
                    rule_id="RULE_C",
                    message="市内打车未写起止点",
                    amount_diff=Decimal(0),
                    related_claim_ids=("EXP-SELF-01",),
                    policy_ref="POL-2.2",
                ),
            ),
            claim_id="EXP-SELF-01",
            processed_at=real_review.processed_at,
        )
        rec = logger.log_human_override(
            watered_down_result,
            approver_id="FIN-VP-001",
            decision="APPROVE",
            override_reason="经核实专项接待批件齐全，同意特批放行",
        )
        assert rec.original_policy_refs == (
            "Rule A: 住宿/交通硬超标",
            "POL-3.1",
            "POL-2.2",
        )

    @pytest.mark.parametrize(
        ("approver_id", "override_reason"),
        [
            ("", "客户高层接待特批放行"),
            ("   ", "客户高层接待特批放行"),
            ("FIN-001", ""),
            ("FIN-001", "   "),
            ("FIN-001", "同意"),  # 少于 4 个字符
            ("FIN-001", "好的呀"),  # 仅 3 个字符
            ("FIN-001", "12345678"),  # 纯数字敷衍
            ("FIN-001", "。。。。。。"),  # 纯中文标点敷衍
            ("FIN-001", "----!!!!"),  # 纯英文标点敷衍
            ("FIN-001", "1234-5678!"),  # 数字+标点无实质文字
        ],
    )
    def test_rejects_blank_short_numeric_or_punctuation_only_reasons(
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
        t0 = datetime(2026, 12, 7, 1, 0, 0, tzinfo=UTC)
        review_res = _make_review_result("EXP-UTC-1", processed_at=t0)

        naive_dt = datetime(2026, 12, 7, 9, 0, 0)
        with pytest.raises(ValidationError, match="时区"):
            logger.log_human_override(
                review_res,
                approver_id="FIN-002",
                decision="APPROVE",
                override_reason="附专项会议纪要特批通过",
                decided_at=naive_dt,
            )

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
        assert rec.decided_at == datetime(2026, 12, 7, 2, 30, 0, tzinfo=UTC)
        assert rec.logged_at.tzinfo == UTC

        with pytest.raises(ValidationError):
            rec.decision = "REJECT"  # type: ignore[misc]


class TestObservabilityFieldsAndLegacyLogCompatibility:
    """验证 LLMUsage / AuditExecutionTrace 严格校验、耗时与 Token 落盘、以及历史无此字段 JSONL 兼容性"""

    def test_llm_usage_frozen_and_strict_non_negative_int_validation(self) -> None:
        default_usage = LLMUsage()
        assert default_usage.prompt_tokens == 0
        assert default_usage.completion_tokens == 0
        assert default_usage.total_tokens == 0
        assert default_usage.prompt_cache_hit_tokens == 0
        assert default_usage.prompt_cache_miss_tokens == 0

        usage = LLMUsage(
            prompt_tokens=1800,
            completion_tokens=65,
            total_tokens=1865,
            prompt_cache_hit_tokens=1536,
            prompt_cache_miss_tokens=264,
        )
        with pytest.raises(ValidationError):
            usage.prompt_tokens = 999  # type: ignore[misc]

        for bad_val in (-1, True, False, 12.5, "100", None):
            with pytest.raises(ValidationError):
                LLMUsage(prompt_tokens=bad_val)  # type: ignore[arg-type]
            with pytest.raises(ValidationError):
                LLMUsage(prompt_cache_hit_tokens=bad_val)  # type: ignore[arg-type]

        with pytest.raises(ValidationError):
            LLMUsage(prompt_tokens=10, unknown_field=1)  # type: ignore[call-arg]

    def test_audit_execution_trace_strict_validation(self) -> None:
        res = AuditResult(status="AUTO_PASS", claim_id="EXP-TRACE-01")
        trace = AuditExecutionTrace(
            result=res,
            steps_executed=4,
            llm_called=True,
            latency_ms=18.75,
            llm_usage=LLMUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120),
        )
        assert trace.latency_ms == 18.75
        assert trace.llm_usage is not None
        assert trace.llm_usage.total_tokens == 120

        for bad_latency in (-0.01, True, False, float("nan"), float("inf"), "12.3"):
            with pytest.raises(ValidationError):
                AuditExecutionTrace(
                    result=res,
                    steps_executed=4,
                    llm_called=True,
                    latency_ms=bad_latency,  # type: ignore[arg-type]
                )

    def test_audit_logger_persists_observability_and_reads_legacy_jsonl_without_new_fields(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "mixed_history.jsonl"

        # 1. 手工写入一条不含 latency_ms 与 llm_usage 的 M1 历史格式 JSONL 记录
        legacy_line = json.dumps(
            {
                "event_id": "legacy0001",
                "event_type": "AUDIT_DECISION",
                "claim_id": "EXP-LEGACY-M1",
                "employee_id": "EMP-OLD-01",
                "status": "AUTO_PASS",
                "alerts": [],
                "policy_version": "policy_v1",
                "llm_called": True,
                "steps_executed": 4,
                "processed_at": "2026-03-01T08:00:00Z",
                "logged_at": "2026-03-01T08:00:01Z",
            },
            ensure_ascii=False,
        )
        log_file.write_text(f"{legacy_line}\n", encoding="utf-8")

        # 2. 使用新版 AuditLogger 追加带 latency_ms 与 llm_usage 的新记录
        logger = AuditLogger(log_file)
        new_res = AuditResult(status="AUTO_PASS", claim_id="EXP-NEW-OBS")
        usage = LLMUsage(
            prompt_tokens=1620,
            completion_tokens=42,
            total_tokens=1662,
            prompt_cache_hit_tokens=1536,
            prompt_cache_miss_tokens=84,
        )
        written_entry = logger.log_decision(
            new_res,
            steps_executed=4,
            llm_called=True,
            employee_id="EMP-NEW-02",
            latency_ms=342.125,
            llm_usage=usage,
        )
        assert written_entry.latency_ms == 342.125
        assert written_entry.llm_usage == usage

        # 3. 严格模式回放：历史记录与新记录必须 100% 兼容共存
        entries = logger.read_entries(ignore_corrupted=False)
        assert len(entries) == 2

        legacy_loaded = entries[0]
        assert isinstance(legacy_loaded, AuditDecisionLogEntry)
        assert legacy_loaded.claim_id == "EXP-LEGACY-M1"
        assert legacy_loaded.latency_ms is None
        assert legacy_loaded.llm_usage is None

        new_loaded = entries[1]
        assert isinstance(new_loaded, AuditDecisionLogEntry)
        assert new_loaded.claim_id == "EXP-NEW-OBS"
        assert new_loaded.latency_ms == pytest.approx(342.125)
        assert new_loaded.llm_usage == usage


class TestOverrideExceptionSubclasses:
    """验证裁决 D9 ②：六大特批细分异常均继承自 ValueError 且各守卫精准抛出。"""

    def test_all_six_override_exceptions_inherit_from_value_error(self) -> None:
        for exc_cls in (
            ClaimNotFoundForOverrideError,
            InvalidClaimStateForOverrideError,
            OverrideAlreadyExistsError,
            SelfApprovalForbiddenError,
            InvalidOverrideReasonError,
            BackdatedOverrideTimestampError,
        ):
            assert issubclass(exc_cls, ValueError)

    def test_guards_raise_specific_subclasses_and_sod_strips_casefolds(
        self, tmp_path: Path
    ) -> None:
        logger = AuditLogger(tmp_path / "audit.jsonl")

        # AUTO_PASS -> InvalidClaimStateForOverrideError
        with pytest.raises(InvalidClaimStateForOverrideError):
            logger.log_human_override(
                AuditResult(status="AUTO_PASS", claim_id="EXP-SUB-PASS"),
                approver_id="FIN-001",
                decision="APPROVE",
                override_reason="尝试对自动放行单据特批",
            )

        # 守卫 ① 空告警 -> InvalidClaimStateForOverrideError
        with pytest.raises(InvalidClaimStateForOverrideError):
            logger.log_human_override(
                AuditResult(status="NEEDS_HUMAN_REVIEW", alerts=(), claim_id="EXP-SUB-EMPTY"),
                approver_id="FIN-001",
                decision="APPROVE",
                override_reason="尝试对空告警单据特批",
            )

        t0 = datetime(2026, 12, 7, 8, 0, 0, tzinfo=UTC)
        review_res = _make_review_result("EXP-SUB-01", processed_at=t0)
        logger.log_decision(
            review_res,
            steps_executed=4,
            llm_called=True,
            employee_id="  EMP-001  ",
        )

        # 守卫 ④ 自审拦截：首尾空格 + 大小写变体 -> SelfApprovalForbiddenError
        for variant in ("EMP-001", "emp-001", " EMP-001 ", "  emp-001  "):
            with pytest.raises(SelfApprovalForbiddenError):
                logger.log_human_override(
                    review_res,
                    approver_id=variant,
                    decision="APPROVE",
                    override_reason="尝试大小写加空格绕过自审守卫",
                )

        # 守卫 ② 倒签 -> BackdatedOverrideTimestampError
        with pytest.raises(BackdatedOverrideTimestampError):
            logger.log_human_override(
                review_res,
                approver_id="FIN-002",
                decision="APPROVE",
                override_reason="尝试倒签审批时间",
                decided_at=t0 - timedelta(seconds=1),
            )

        # 合法特批成功后，守卫 ③ 二次覆盖 -> OverrideAlreadyExistsError
        logger.log_human_override(
            review_res,
            approver_id="FIN-002",
            decision="APPROVE",
            override_reason="经核实专项接待批件齐全同意放行",
            decided_at=t0 + timedelta(seconds=10),
        )
        with pytest.raises(OverrideAlreadyExistsError):
            logger.log_human_override(
                review_res,
                approver_id="FIN-003",
                decision="REJECT",
                override_reason="尝试重复特批覆盖已有终态",
                decided_at=t0 + timedelta(seconds=20),
            )


class TestProcessLevelPathLockConcurrency:
    """P1-1 回归：指向同一 audit.jsonl 的多个独立 AuditLogger 实例共享进程级路径锁。"""

    def test_concurrent_independent_loggers_write_without_corruption(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "audit.jsonl"
        alias_dir = tmp_path / "nested"
        alias_dir.mkdir(parents=True, exist_ok=True)
        alias_path = alias_dir / ".." / "audit.jsonl"

        # 1. 验证不同路径表示法的独立实例复用同一把进程级 RLock
        logger_primary = AuditLogger(log_file)
        logger_alias = AuditLogger(alias_path)
        assert logger_primary._lock is logger_alias._lock

        # 2. 预置 8 条 NEEDS_HUMAN_REVIEW 初审记录供并发 HUMAN_OVERRIDE 使用
        t0 = datetime(2026, 12, 8, 8, 0, 0, tzinfo=UTC)
        override_targets: list[AuditResult] = []
        for idx in range(8):
            review_res = _make_review_result(
                f"EXP-CONC-OVR-{idx:02d}",
                processed_at=t0,
            )
            logger_primary.log_decision(
                review_res,
                steps_executed=4,
                llm_called=True,
                employee_id=f"EMP-OVR-{idx:02d}",
            )
            override_targets.append(review_res)

        decision_workers = 12
        override_workers = len(override_targets)
        total_workers = decision_workers + override_workers
        barrier = threading.Barrier(total_workers)

        def _write_decision(idx: int) -> None:
            independent = AuditLogger(log_file if idx % 2 == 0 else alias_path)
            res = AuditResult(
                status="AUTO_PASS",
                claim_id=f"EXP-CONC-DEC-{idx:02d}",
                processed_at=t0 + timedelta(seconds=idx),
            )
            trace = AuditExecutionTrace(
                result=res,
                steps_executed=4,
                llm_called=False,
                latency_ms=12.5,
            )
            barrier.wait(timeout=10)
            independent.log_decision(
                trace.result,
                steps_executed=trace.steps_executed,
                llm_called=trace.llm_called,
                employee_id=f"EMP-DEC-{idx:02d}",
                latency_ms=trace.latency_ms,
                llm_usage=trace.llm_usage,
            )

        def _write_override(idx: int) -> None:
            independent = AuditLogger(alias_path if idx % 2 == 0 else log_file)
            barrier.wait(timeout=10)
            independent.log_human_override(
                override_targets[idx],
                approver_id=f"FIN-CONC-{idx:02d}",
                decision="APPROVE" if idx % 2 == 0 else "REJECT",
                override_reason=f"并发路径锁回归验证特批记录编号 {idx:02d}",
                decided_at=t0 + timedelta(seconds=30 + idx),
            )

        with ThreadPoolExecutor(max_workers=total_workers) as pool:
            futures = [pool.submit(_write_decision, i) for i in range(decision_workers)]
            futures.extend(
                pool.submit(_write_override, i) for i in range(override_workers)
            )
            for fut in futures:
                fut.result()

        # 3. 严格模式读取：零损坏行，总数 = 预置 8 + 新增 12 初审 + 8 特批 = 28
        entries = AuditLogger(log_file).read_entries(ignore_corrupted=False)
        assert len(entries) == 8 + decision_workers + override_workers
        decision_count = sum(1 for e in entries if e.event_type == "AUDIT_DECISION")
        override_count = sum(1 for e in entries if e.event_type == "HUMAN_OVERRIDE")
        assert decision_count == 8 + decision_workers
        assert override_count == override_workers

    def test_p2_2_temp_path_locks_reclaimed_after_gc(self, tmp_path: Path) -> None:
        """P2-2 回归：临时 eval_*.jsonl 日志器释放 + gc.collect() 后，_PATH_LOCKS 自动回收。"""
        temp_log = tmp_path / "eval_ephemeral_gc.jsonl"
        key = os.path.normcase(str(temp_log.resolve()))

        logger_a = AuditLogger(temp_log)
        logger_b = AuditLogger(temp_log)
        assert logger_a._lock is logger_b._lock
        assert key in _PATH_LOCKS

        del logger_a
        gc.collect()
        # 只要仍有存活实例，锁必须继续共享保留
        assert key in _PATH_LOCKS

        del logger_b
        gc.collect()
        # 全部实例释放后，WeakValueDictionary 自动回收
        assert key not in _PATH_LOCKS


class TestSnapshotOffsetAndCorruptedStats:
    """PR #10 波次 A：AuditLogger 快照偏移零写锁读与坏行统计。"""

    def test_read_entries_with_stats_isolates_corrupted_lines(
        self, tmp_path: Path
    ) -> None:
        from auditguard.audit_log import SnapshotReadStats

        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(log_file)
        assert logger.read_entries_with_stats() == ([], 0)
        assert logger.get_snapshot_size() == 0

        res1 = _make_review_result("EXP-STAT-01")
        res2 = _make_review_result("EXP-STAT-02")
        logger.log_decision(res1, steps_executed=4, llm_called=False)
        with log_file.open("ab") as fh:
            fh.write(b"\n")  # 空行不计入坏行
            fh.write(b"\xff\xfe\xfd invalid utf8\n")  # UTF-8 坏行 #1
            fh.write(b'{"broken_json": \n')  # JSON 坏行 #2
            fh.write(b'{"event_type":"AUDIT_DECISION","claim_id":""}\n')  # Pydantic 坏行 #3
        logger.log_decision(res2, steps_executed=4, llm_called=True)

        entries, corrupted = logger.read_entries_with_stats(ignore_corrupted=True)
        assert [e.claim_id for e in entries] == ["EXP-STAT-01", "EXP-STAT-02"]
        assert corrupted == 3

        # 快照流式读取与 read_entries_with_stats 坏行口径完全一致
        snap_size = logger.get_snapshot_size()
        assert snap_size == log_file.stat().st_size
        stats = SnapshotReadStats()
        streamed = list(logger.iter_snapshot_entries(snap_size, stats=stats))
        assert [e.claim_id for e in streamed] == ["EXP-STAT-01", "EXP-STAT-02"]
        assert stats.corrupted_line_count == 3

    def test_get_snapshot_size_raises_on_directory(self, tmp_path: Path) -> None:
        dir_path = tmp_path / "not_a_file"
        dir_path.mkdir()
        logger = AuditLogger(dir_path)
        with pytest.raises(IsADirectoryError):
            logger.get_snapshot_size()

    def test_iter_snapshot_entries_does_not_block_on_write_lock_and_bounds_offset(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(log_file)
        logger.log_decision(
            _make_review_result("EXP-SNAP-01"),
            steps_executed=4,
            llm_called=False,
        )
        snap_size = logger.get_snapshot_size()

        # 确定性验证：即便另一线程持有 logger._lock 并追加新记录，iter_snapshot_entries 也不阻塞、不越界
        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def _hold_lock_and_append() -> None:
            with logger._lock:
                lock_acquired.set()
                assert release_lock.wait(timeout=5.0)
                logger.log_decision(
                    _make_review_result("EXP-SNAP-02"),
                    steps_executed=4,
                    llm_called=False,
                )

        holder = threading.Thread(target=_hold_lock_and_append, daemon=True)
        holder.start()
        assert lock_acquired.wait(timeout=5.0)
        try:
            # 在写锁被占用期间完成快照迭代，绝不死锁
            snapshot_entries = list(logger.iter_snapshot_entries(snap_size))
            assert [e.claim_id for e in snapshot_entries] == ["EXP-SNAP-01"]
        finally:
            release_lock.set()
            holder.join(timeout=5.0)

        # 释放后账本已包含新记录，但旧 snapshot_size 仍严格停在第一条边界
        assert len(logger.read_entries()) == 2
        assert len(list(logger.iter_snapshot_entries(snap_size))) == 1
