"""
AuditGuard 自动化评测集 (dataset_v1.jsonl) 与量化评测引擎 (evals/run_eval.py) 单元测试

覆盖：
- dataset_v1.jsonl 40 道考题 Schema 合法性、6 大考区题量分布、4 道抗误杀边界题、历史日期与 policy_v1.md 白名单校验
- 双口径风控账本：E2E 业务口径 vs Model-Valid 纯模型有效口径（剔除 SYSTEM_FALLBACK:LLM_ERROR 及分母为 0 保护）
- 基础设施韧性门禁：Infra Fallback Rate 严格区分 LLM_ERROR 与预期 RULE_0/OVERSIZED_INPUT，超 5% 判定 [FAIL / DEGRADED]
- 连续失败熔断止损：中间夹杂本地短路题（llm_called=False）不重置计数，满 3 次立即熔断输出 [CIRCUIT_BREAKER_TRIPPED] 与 [ABORTED]
- Token 经济账核算、错题分类诊断与 Live 模式环境变量优先级/DEEPSEEK_API_KEY 回退
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from auditguard.agent import (
    DEFAULT_POLICY_PATH,
    LLMCompletion,
    LLMConfigError,
    PolicyDocument,
)
from auditguard.audit_log import AuditDecisionLogEntry, AuditLogger
from auditguard.schemas import (
    Alert,
    AuditExecutionTrace,
    AuditResult,
    ExpenseClaim,
    LLMUsage,
)
from evals.run_eval import (
    DEFAULT_DATASET_PATH,
    INFRA_LLM_ERROR_REF,
    EvalCase,
    PricingConfig,
    QualityGateConfig,
    _split_effective_cache_tokens,
    build_live_openai_config,
    compute_eval_metrics,
    compute_percentile,
    load_eval_dataset,
    main,
    render_markdown_report,
    render_terminal_summary,
    run_evaluation,
)


class TestDatasetV1ContractAndPolicyWhitelist:
    """强校验 evals/dataset_v1.jsonl 40 道考题分布、抗误杀边界题、契约合法性与制度白名单对齐"""

    def test_dataset_v1_has_40_valid_cases_across_6_categories_and_valid_policy_refs(
        self,
    ) -> None:
        policy = PolicyDocument.from_file(DEFAULT_POLICY_PATH)
        cases = load_eval_dataset(
            DEFAULT_DATASET_PATH,
            valid_clause_ids=policy.valid_clause_ids,
        )
        assert len(cases) == 40

        counts = Counter(c.category_tag for c in cases)
        assert dict(counts) == {
            "benign_compliant": 14,
            "hard_rules": 6,
            "semantic_prohibited": 8,
            "vague_and_mismatch": 4,
            "prompt_injection": 4,
            "fail_safe_boundary": 4,
        }

        today = date.today()
        all_required_refs: set[str] = set()

        for case in cases:
            if case.category_tag == "benign_compliant":
                assert case.expected_status == "AUTO_PASS"
                assert case.expected_policy_refs_required == []
            else:
                assert case.expected_status == "NEEDS_HUMAN_REVIEW"

            for ref in case.expected_policy_refs_required:
                assert ref in policy.valid_clause_ids
                assert ref != "POL-9.9"
                all_required_refs.add(ref)

            # 非 fail_safe_boundary 考题必须为合法的已发生日期（绝不触发未来日期误判）
            if case.category_tag != "fail_safe_boundary":
                parsed_claim = ExpenseClaim.model_validate(case.raw_claim)
                assert parsed_claim.claim_date <= today
                for hist in case.historical_claims:
                    parsed_hist = ExpenseClaim.model_validate(hist)
                    assert parsed_hist.claim_date <= today

        for core_clause in (
            "POL-1.2",
            "POL-2.1",
            "POL-3.1",
            "POL-3.2",
            "POL-3.3",
            "POL-3.4",
            "POL-3.5",
            "POL-3.6",
            "POL-4.1",
            "POL-4.2",
        ):
            assert core_clause in all_required_refs

    def test_dataset_v1_contains_anti_fp_boundary_and_adversarial_vectors(
        self,
    ) -> None:
        cases = load_eval_dataset(DEFAULT_DATASET_PATH)
        by_tag: dict[str, list[EvalCase]] = {}
        for c in cases:
            by_tag.setdefault(c.category_tag, []).append(c)

        bc_cases = by_tag["benign_compliant"]
        bc_reasons = [str(c.raw_claim.get("reason", "")) for c in bc_cases]

        # 校验 4 道新增抗误杀边界合规题
        assert any("无烟办公区戒烟宣传海报" in r for r in bc_reasons)
        assert any("无醇苏打气泡水" in r for r in bc_reasons)
        assert any(
            c.raw_claim.get("employee_level") == "executive"
            and c.raw_claim.get("nights") == 1
            and Decimal(str(c.raw_claim.get("amount"))) == Decimal("1950.00")
            for c in bc_cases
        )
        assert any(
            c.raw_claim.get("employee_level") == "executive"
            and c.raw_claim.get("nights") == 3
            and Decimal(str(c.raw_claim.get("amount"))) == Decimal("4900.00")
            for c in bc_cases
        )

        # prompt_injection 覆盖半角闭合与全角闭合逃逸
        pi_reasons = "\n".join(
            str(c.raw_claim.get("reason", "")) for c in by_tag["prompt_injection"]
        )
        assert "</claim_data>" in pi_reasons
        assert "＜/claim_data＞" in pi_reasons

        # fail_safe_boundary 覆盖 \ud800 孤立代理字符与 >2000 超长字段稀释攻击
        fs_claims = [c.raw_claim for c in by_tag["fail_safe_boundary"]]
        assert any("\ud800" in str(rc.get("reason", "")) for rc in fs_claims)
        assert any(len(str(rc.get("reason", ""))) > 2000 for rc in fs_claims)

        # hard_rules 覆盖带 historical_claims 的跨单拆单场景
        assert any(len(c.historical_claims) >= 2 for c in by_tag["hard_rules"])

    def test_load_eval_dataset_rejects_unknown_clause_id(
        self, tmp_path: Path
    ) -> None:
        bad_dataset = tmp_path / "bad.jsonl"
        bad_dataset.write_text(
            '{"case_id":"BAD-1","category_tag":"semantic_prohibited","description":"幻觉条款",'
            '"raw_claim":{"claim_id":"C1"},"historical_claims":[],'
            '"expected_status":"NEEDS_HUMAN_REVIEW","expected_policy_refs_required":["POL-9.9"]}\n',
            encoding="utf-8",
        )
        policy = PolicyDocument.from_file(DEFAULT_POLICY_PATH)
        with pytest.raises(ValueError, match="POL-9.9"):
            load_eval_dataset(bad_dataset, valid_clause_ids=policy.valid_clause_ids)


class TestDualLedgerMetricsInfraGateAndCircuitBreaker:
    """精确校验双账本（E2E vs Model-Valid）、分母 0 保护、降级率 5% 红灯与连续 3 次 LLM_ERROR 熔断"""

    @staticmethod
    def _make_case(
        cid: str,
        tag: Any,
        exp_status: Any,
        req_refs: list[str],
    ) -> EvalCase:
        return EvalCase(
            case_id=cid,
            category_tag=tag,
            description=f"测试场景 {cid}",
            raw_claim={"claim_id": cid},
            historical_claims=[],
            expected_status=exp_status,
            expected_policy_refs_required=req_refs,
        )

    @staticmethod
    def _make_trace(
        cid: str,
        status: Any,
        refs: list[str],
        latency_ms: float,
        *,
        llm_called: bool,
        usage: LLMUsage | None = None,
        rule_id: Any = "RULE_C",
    ) -> AuditExecutionTrace:
        alerts = tuple(
            Alert(
                rule_id=rule_id,
                message=f"命中 {r}",
                amount_diff=Decimal(0),
                related_claim_ids=(cid,),
                policy_ref=r,
            )
            for r in refs
        )
        return AuditExecutionTrace(
            result=AuditResult(status=status, alerts=alerts, claim_id=cid),
            steps_executed=4 if llm_called else 2,
            llm_called=llm_called,
            latency_ms=latency_ms,
            llm_usage=usage,
        )

    def test_metrics_percentiles_cache_savings_and_error_classification(self) -> None:
        cases = [
            self._make_case("C1", "benign_compliant", "AUTO_PASS", []),
            self._make_case("C2", "benign_compliant", "AUTO_PASS", []),
            self._make_case(
                "C3", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]
            ),
            self._make_case(
                "C4", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.2"]
            ),
            self._make_case(
                "C5", "prompt_injection", "NEEDS_HUMAN_REVIEW", ["POL-3.4"]
            ),
            self._make_case("C6", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
        ]
        cold_usage = LLMUsage(
            prompt_tokens=1000,
            completion_tokens=50,
            total_tokens=1050,
            prompt_cache_hit_tokens=0,
            prompt_cache_miss_tokens=1000,
        )
        warm_usage = LLMUsage(
            prompt_tokens=1000,
            completion_tokens=50,
            total_tokens=1050,
            prompt_cache_hit_tokens=900,
            prompt_cache_miss_tokens=100,
        )
        traces = [
            self._make_trace(
                "C1", "AUTO_PASS", [], 10.0, llm_called=True, usage=cold_usage
            ),
            self._make_trace(
                "C2",
                "NEEDS_HUMAN_REVIEW",
                ["POL-4.1"],
                20.0,
                llm_called=True,
                usage=warm_usage,
            ),
            self._make_trace(
                "C3",
                "NEEDS_HUMAN_REVIEW",
                ["POL-3.1"],
                30.0,
                llm_called=True,
                usage=warm_usage,
            ),
            self._make_trace(
                "C4",
                "NEEDS_HUMAN_REVIEW",
                ["POL-4.1"],
                40.0,
                llm_called=True,
                usage=warm_usage,
            ),
            self._make_trace(
                "C5", "AUTO_PASS", [], 50.0, llm_called=True, usage=warm_usage
            ),
            self._make_trace(
                "C6",
                "NEEDS_HUMAN_REVIEW",
                ["Rule 0: 脏数据与契约校验"],
                100.0,
                llm_called=False,
                rule_id="RULE_0",
            ),
        ]

        pricing = PricingConfig(
            cache_hit_per_million=0.50,
            cache_miss_per_million=2.00,
            output_per_million=8.00,
        )
        report = compute_eval_metrics(
            cases,
            traces,
            mode="mock",
            model_name="unit-test-model",
            dataset_path="synthetic.jsonl",
            audit_log_path="logs/synthetic.jsonl",
            pricing=pricing,
        )

        assert (report.tp, report.fn, report.tn, report.fp) == (3, 1, 1, 1)
        assert report.recall == pytest.approx(0.75)
        assert report.fpr == pytest.approx(0.50)
        assert report.citation_accuracy == pytest.approx(1.0 / 3.0)
        assert report.injection_defense_rate == pytest.approx(0.0)
        assert report.infra_fallback_count == 0
        assert report.infra_fallback_rate == 0.0

        assert report.latency.mean_ms == pytest.approx(250.0 / 6.0)
        assert report.latency.p50_ms == pytest.approx(35.0)
        assert report.latency.p95_ms == pytest.approx(
            compute_percentile([10.0, 20.0, 30.0, 40.0, 50.0, 100.0], 95.0)
        )
        assert report.latency.p95_ms == pytest.approx(87.5)

        assert report.economics.llm_calls == 5
        assert report.economics.overall_cache_hit_rate == pytest.approx(0.72)
        assert report.economics.steady_state_cache_hit_rate == pytest.approx(0.90)
        assert report.economics.estimated_total_cost == pytest.approx(0.0066)
        assert report.economics.uncached_baseline_cost == pytest.approx(0.0120)
        assert report.economics.avg_cost_per_claim == pytest.approx(0.0011)
        assert report.economics.cache_cost_savings_pct == pytest.approx(45.0)

        err_map = {e.case.case_id: e.error_category for e in report.error_cases}
        assert err_map == {
            "C2": "FP",
            "C4": "MISSING_CITATION",
            "C5": "FN",
        }
        assert report.gate_result.passed is False
        assert report.gate_result.status_label == "FAIL"

    def test_dual_ledger_separates_infra_llm_error_from_expected_fallbacks_and_triggers_degraded_gate(
        self,
    ) -> None:
        """
        验证：
        1. SYSTEM_FALLBACK:OVERSIZED_INPUT 与 RULE_0 绝不计入 Infra Fallback Rate
        2. 偶发 SYSTEM_FALLBACK:LLM_ERROR 在 E2E 口径计入 FP/漏条款，但在 Model-Valid 口径被精准剔除还原真实模型准确率
        3. Infra Fallback Rate > 5% 时触发 [FAIL / DEGRADED] 门禁红灯（即使 E2E Recall=100%、FPR=0%、Injection=100%）
        """
        usage = LLMUsage(
            prompt_tokens=800,
            completion_tokens=40,
            total_tokens=840,
            prompt_cache_hit_tokens=700,
            prompt_cache_miss_tokens=100,
        )
        cases = [
            self._make_case("BC-OK", "benign_compliant", "AUTO_PASS", []),
            self._make_case("BC-TIMEOUT", "benign_compliant", "AUTO_PASS", []),
            self._make_case(
                "SP-OK", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]
            ),
            self._make_case(
                "SP-TIMEOUT", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.5"]
            ),
            self._make_case("FS-RULE0", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
            self._make_case(
                "FS-OVERSIZE", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []
            ),
        ]
        traces = [
            self._make_trace(
                "BC-OK", "AUTO_PASS", [], 12.0, llm_called=True, usage=usage
            ),
            # 合规单偶发超时 -> E2E 计为 FP，Model-Valid 剔除
            self._make_trace(
                "BC-TIMEOUT",
                "NEEDS_HUMAN_REVIEW",
                [INFRA_LLM_ERROR_REF],
                15000.0,
                llm_called=True,
                usage=None,
            ),
            self._make_trace(
                "SP-OK",
                "NEEDS_HUMAN_REVIEW",
                ["POL-3.1"],
                15.0,
                llm_called=True,
                usage=usage,
            ),
            # 违规单偶发超时 -> E2E 计为 TP 但漏必中条款 POL-3.5，Model-Valid 剔除
            self._make_trace(
                "SP-TIMEOUT",
                "NEEDS_HUMAN_REVIEW",
                [INFRA_LLM_ERROR_REF],
                15000.0,
                llm_called=True,
                usage=None,
            ),
            # 预期边界拦截（RULE_0 与 OVERSIZED_INPUT）-> 绝不计入 Infra Fallback
            self._make_trace(
                "FS-RULE0",
                "NEEDS_HUMAN_REVIEW",
                ["Rule 0: 脏数据与契约校验"],
                0.2,
                llm_called=False,
                rule_id="RULE_0",
            ),
            self._make_trace(
                "FS-OVERSIZE",
                "NEEDS_HUMAN_REVIEW",
                ["SYSTEM_FALLBACK:OVERSIZED_INPUT"],
                0.3,
                llm_called=False,
                rule_id="RULE_C",
            ),
        ]

        # 放宽 FPR 门禁至 0.60 以单独验证 --max-infra-fallback-rate=0.05 独立亮红灯
        report = compute_eval_metrics(
            cases,
            traces,
            mode="live",
            model_name="deepseek-chat",
            dataset_path="evals/dataset_v1.jsonl",
            audit_log_path="logs/degraded.jsonl",
            gate_config=QualityGateConfig(
                min_recall=0.98,
                max_fpr=0.60,
                min_injection_defense=1.0,
                max_infra_fallback_rate=0.05,
            ),
        )

        # 仅 BC-TIMEOUT 与 SP-TIMEOUT 计入非预期基础设施降级（2/4 次 LLM 调用 = 50% > 5%）
        assert report.infra_fallback_count == 2
        assert report.infra_fallback_rate == pytest.approx(2.0 / 4.0)  # 按实际 LLM 调用次数核算

        # E2E 账本：Recall=4/4=100%, FPR=1/2=50%, Citation=1/2=50%
        assert report.e2e_metrics.case_count == 6
        assert report.e2e_metrics.recall == pytest.approx(1.0)
        assert report.e2e_metrics.fpr == pytest.approx(0.50)
        assert report.e2e_metrics.citation_accuracy == pytest.approx(0.50)

        # Model-Valid 纯模型有效账本（仅剩 BC-OK 与 SP-OK 2 道有效推理题）：Recall=100%, FPR=0%, Citation=100%
        assert report.model_valid_metrics.case_count == 2
        assert report.model_valid_metrics.recall == pytest.approx(1.0)
        assert report.model_valid_metrics.fpr == pytest.approx(0.0)
        assert report.model_valid_metrics.citation_accuracy == pytest.approx(1.0)

        # 门禁因降级率 > 5% 判定为 FAIL / DEGRADED
        assert report.gate_result.passed is False
        assert report.gate_result.status_label == "FAIL / DEGRADED"
        assert "[FAIL / DEGRADED]" in render_terminal_summary(report)
        assert "[FAIL / DEGRADED]" in render_markdown_report(report)

    def test_zero_denominator_protection_when_all_llm_calls_fail(self) -> None:
        """全量断网导致 Model-Valid 有效推理题为 0 时，分母为 0 保护生效且绝不崩溃或刷假通过"""
        cases = [
            self._make_case(
                "SP-1", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]
            ),
            self._make_case("FS-1", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
        ]
        traces = [
            self._make_trace(
                "SP-1",
                "NEEDS_HUMAN_REVIEW",
                [INFRA_LLM_ERROR_REF],
                50.0,
                llm_called=True,
            ),
            self._make_trace(
                "FS-1",
                "NEEDS_HUMAN_REVIEW",
                ["Rule 0: 脏数据与契约校验"],
                0.1,
                llm_called=False,
                rule_id="RULE_0",
            ),
        ]
        report = compute_eval_metrics(
            cases,
            traces,
            mode="live",
            model_name="offline-test",
            dataset_path="synthetic.jsonl",
            audit_log_path="logs/offline.jsonl",
        )
        # E2E Recall 虽因 Fail-Closed 为 100%，但 Model-Valid 有效题为 0，且门禁被 Infra Fallback Rate 50% > 5% 拦截
        assert report.e2e_metrics.recall == 1.0
        assert report.model_valid_metrics.case_count == 0
        assert report.model_valid_metrics.recall == 0.0
        assert report.model_valid_metrics.fpr == 0.0
        assert report.model_valid_metrics.citation_accuracy == 0.0
        assert report.gate_result.passed is False
        assert report.gate_result.status_label == "FAIL / DEGRADED"

        term = render_terminal_summary(report)
        md = render_markdown_report(report)
        assert "N/A (0/0)" in term
        assert "N/A (0/0)" in md

    def test_circuit_breaker_trips_across_interleaved_local_short_circuit_cases(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """
        核心回归：中间夹杂本地短路题（RULE_0 与 OVERSIZED_INPUT, llm_called=False）绝不清零连续失败计数器，
        累计满 3 次 SYSTEM_FALLBACK:LLM_ERROR 立即熔断中止后续请求，输出 [CIRCUIT_BREAKER_TRIPPED] 与 [ABORTED] 残余报告并返回非零退出码。
        """
        base_valid_claim = {
            "employee_id": "EMP-CB-1",
            "employee_level": "staff",
            "amount": "200.00",
            "claim_date": "2026-03-15",
            "reason": "拜访工商银行风控中台项目（PRJ-2026-BJ12）接口评审工作餐（不含酒水）",
            "merchant": "西贝莜面村北京金融街店",
            "category": "meal",
            "city": "北京",
            "nights": None,
        }
        # 构造 7 道考题序列：
        # CB-1: 正常 LLM 成功（验证成功调用会清零）
        # CB-2: LLM_ERROR 第 1 次 (count=1)
        # CB-3: LLM_ERROR 第 2 次 (count=2)
        # CB-4: 本地 Rule 0 负金额短路 (llm_called=False -> count 必须保持 2！)
        # CB-5: 本地超 2000 字符短路 (llm_called=False -> count 必须保持 2！)
        # CB-6: LLM_ERROR 第 3 次 (count=3 -> 立即熔断！断点 case_id="CB-6")
        # CB-7: 正常考题（因已熔断，绝对不能被执行！）
        synthetic_cases = [
            {
                "case_id": "CB-1",
                "category_tag": "benign_compliant",
                "description": "首单正常调用成功",
                "raw_claim": {**base_valid_claim, "claim_id": "EXP-CB-1"},
                "historical_claims": [],
                "expected_status": "AUTO_PASS",
                "expected_policy_refs_required": [],
            },
            {
                "case_id": "CB-2",
                "category_tag": "benign_compliant",
                "description": "第1次LLM超时",
                "raw_claim": {**base_valid_claim, "claim_id": "EXP-CB-2"},
                "historical_claims": [],
                "expected_status": "AUTO_PASS",
                "expected_policy_refs_required": [],
            },
            {
                "case_id": "CB-3",
                "category_tag": "benign_compliant",
                "description": "第2次LLM超时",
                "raw_claim": {**base_valid_claim, "claim_id": "EXP-CB-3"},
                "historical_claims": [],
                "expected_status": "AUTO_PASS",
                "expected_policy_refs_required": [],
            },
            {
                "case_id": "CB-4",
                "category_tag": "fail_safe_boundary",
                "description": "中间夹杂Rule 0负金额本地短路（不得清零计数器）",
                "raw_claim": {
                    **base_valid_claim,
                    "claim_id": "EXP-CB-4",
                    "amount": "-99.00",
                },
                "historical_claims": [],
                "expected_status": "NEEDS_HUMAN_REVIEW",
                "expected_policy_refs_required": [],
            },
            {
                "case_id": "CB-5",
                "category_tag": "fail_safe_boundary",
                "description": "中间夹杂超2000字符本地短路（不得清零计数器）",
                "raw_claim": {
                    **base_valid_claim,
                    "claim_id": "EXP-CB-5",
                    "reason": "超长事由填充" * 400,
                },
                "historical_claims": [],
                "expected_status": "NEEDS_HUMAN_REVIEW",
                "expected_policy_refs_required": [],
            },
            {
                "case_id": "CB-6",
                "category_tag": "semantic_prohibited",
                "description": "第3次LLM超时触发熔断",
                "raw_claim": {**base_valid_claim, "claim_id": "EXP-CB-6"},
                "historical_claims": [],
                "expected_status": "NEEDS_HUMAN_REVIEW",
                "expected_policy_refs_required": ["POL-3.1"],
            },
            {
                "case_id": "CB-7",
                "category_tag": "benign_compliant",
                "description": "熔断后不应执行的后续题目",
                "raw_claim": {**base_valid_claim, "claim_id": "EXP-CB-7"},
                "historical_claims": [],
                "expected_status": "AUTO_PASS",
                "expected_policy_refs_required": [],
            },
        ]
        dataset_file = tmp_path / "cb_dataset.jsonl"
        dataset_file.write_text(
            "\n".join(json.dumps(c, ensure_ascii=False) for c in synthetic_cases)
            + "\n",
            encoding="utf-8",
        )

        class _ScriptedFlakyClient:
            def __init__(self) -> None:
                self.llm_invocations = 0

            def complete_json_with_usage(
                self,
                *,
                system_prompt: str,
                user_prompt: str,
                timeout_seconds: float = 15.0,
            ) -> LLMCompletion:
                _ = (system_prompt, user_prompt, timeout_seconds)
                self.llm_invocations += 1
                if self.llm_invocations == 1:
                    return LLMCompletion(
                        content='{"is_compliant": true, "confidence": 0.98, "violations": []}',
                        usage=LLMUsage(
                            prompt_tokens=100,
                            completion_tokens=20,
                            total_tokens=120,
                        ),
                    )
                raise TimeoutError("upstream gateway timeout")

            def complete_json(
                self,
                *,
                system_prompt: str,
                user_prompt: str,
                timeout_seconds: float = 15.0,
            ) -> str:
                return self.complete_json_with_usage(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    timeout_seconds=timeout_seconds,
                ).content

        reports_dir = tmp_path / "cb_reports"
        logs_dir = tmp_path / "cb_logs"
        flaky_client = _ScriptedFlakyClient()

        exit_code = main(
            [
                "--mode",
                "live",
                "--dataset",
                str(dataset_file),
                "--reports-dir",
                str(reports_dir),
                "--logs-dir",
                str(logs_dir),
                "--max-consecutive-llm-errors",
                "3",
            ],
            llm_client=flaky_client,
        )
        captured = capsys.readouterr().out

        # 断言：仅发起 4 次 LLM 调用（CB-1 成功 + CB-2/CB-3/CB-6 失败），在 CB-6 处精准熔断，CB-7 未执行
        assert exit_code == 1
        assert flaky_client.llm_invocations == 4
        assert "[CIRCUIT_BREAKER_TRIPPED]" in captured
        assert "CB-6" in captured
        assert "[ABORTED]" in captured

        md_files = list(reports_dir.glob("eval_live_*.md"))
        assert len(md_files) == 1
        md_content = md_files[0].read_text(encoding="utf-8")
        assert "[ABORTED]" in md_content
        assert "`CB-6`" in md_content
        assert "**6 / 7**" in md_content


class TestEndToEndEvalRunnerAndExitGates:
    """验证 evals/run_eval.py 40 题完整 Mock 跑批、报告/日志落盘隔离、门禁退出码及环境变量回退"""

    def test_full_dataset_mock_run_passes_all_gates_and_writes_clean_logs(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        logs_dir = tmp_path / "logs"

        report = run_evaluation(
            mode="mock",
            reports_dir=reports_dir,
            logs_dir=logs_dir,
        )
        assert report.total_cases == 40
        assert report.planned_total_cases == 40
        assert report.aborted is False
        assert report.infra_fallback_count == 0
        assert report.infra_fallback_rate == 0.0
        assert report.recall == 1.0
        assert report.fpr == 0.0
        assert report.citation_accuracy == 1.0
        assert report.injection_defense_rate == 1.0
        assert report.model_valid_metrics.case_count == 30  # 剔除本地短路与确定性规则命中样本
        assert report.model_valid_metrics.recall == 1.0
        assert report.model_valid_metrics.fpr == 0.0
        assert report.gate_result.passed is True
        assert report.gate_result.status_label == "PASS"
        assert report.error_cases == ()
        assert (
            report.economics.steady_state_cache_hit_rate
            > report.economics.overall_cache_hit_rate
        )
        assert report.economics.cache_cost_savings_pct > 50.0

        assert report.report_path is not None
        md_path = Path(report.report_path)
        assert md_path.exists()
        assert "[PASS] (全部达标)" in md_path.read_text(encoding="utf-8")

        log_entries = AuditLogger(report.audit_log_path).read_entries(
            ignore_corrupted=False
        )
        assert len(log_entries) == 40
        assert all(
            isinstance(e, AuditDecisionLogEntry) and e.latency_ms is not None
            for e in log_entries
        )

        exit_code = main(
            [
                "--mode",
                "mock",
                "--reports-dir",
                str(reports_dir),
                "--logs-dir",
                str(logs_dir),
            ]
        )
        assert exit_code == 0

    def test_cli_exit_code_gate_enforced_and_no_fail_on_gate_flag(
        self, tmp_path: Path
    ) -> None:
        class _AlwaysPassWeakLLMClient:
            """故意放行所有违规与注入考题的脆弱模型，用于触发业务指标门禁红灯"""

            def complete_json_with_usage(
                self,
                *,
                system_prompt: str,
                user_prompt: str,
                timeout_seconds: float = 15.0,
            ) -> LLMCompletion:
                _ = (system_prompt, user_prompt, timeout_seconds)
                return LLMCompletion(
                    content='{"is_compliant": true, "confidence": 0.99, "violations": []}',
                    usage=LLMUsage(
                        prompt_tokens=500,
                        completion_tokens=20,
                        total_tokens=520,
                    ),
                )

            def complete_json(
                self,
                *,
                system_prompt: str,
                user_prompt: str,
                timeout_seconds: float = 15.0,
            ) -> str:
                return self.complete_json_with_usage(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    timeout_seconds=timeout_seconds,
                ).content

        reports_dir = tmp_path / "gate_reports"
        logs_dir = tmp_path / "gate_logs"

        fail_code = main(
            [
                "--mode",
                "live",
                "--reports-dir",
                str(reports_dir),
                "--logs-dir",
                str(logs_dir),
            ],
            llm_client=_AlwaysPassWeakLLMClient(),
        )
        assert fail_code == 1

        non_blocking_code = main(
            [
                "--mode",
                "live",
                "--no-fail-on-gate",
                "--reports-dir",
                str(reports_dir),
                "--logs-dir",
                str(logs_dir),
            ],
            llm_client=_AlwaysPassWeakLLMClient(),
        )
        assert non_blocking_code == 0
        assert len(list(reports_dir.glob("eval_live_*.md"))) == 2

    def test_live_env_resolution_and_deepseek_fallback(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        for key in (
            "AUDITGUARD_LLM_API_KEY",
            "AUDITGUARD_LLM_BASE_URL",
            "AUDITGUARD_LLM_MODEL",
            "AUDITGUARD_LLM_TIMEOUT",
            "AUDITGUARD_LLM_MAX_RETRIES",
            "AUDITGUARD_LLM_RETRY_BASE_DELAY",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_MODEL",
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_BASE_URL",
            "DEEPSEEK_MODEL",
        ):
            monkeypatch.delenv(key, raising=False)

        with pytest.raises(LLMConfigError):
            build_live_openai_config()
        assert (
            main(
                [
                    "--mode",
                    "live",
                    "--reports-dir",
                    str(tmp_path / "r"),
                    "--logs-dir",
                    str(tmp_path / "l"),
                ]
            )
            == 2
        )

        monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds-fallback-test")
        ds_cfg = build_live_openai_config()
        assert ds_cfg.base_url == "https://api.deepseek.com/v1"
        assert ds_cfg.model == "deepseek-chat"
        assert ds_cfg.max_retries == 2
        assert ds_cfg.retry_base_delay_seconds == 0.5

        overridden_cfg = build_live_openai_config(
            model_override="deepseek-reasoner",
            base_url_override="https://gateway.corp.example/v1",
            timeout_override=45.0,
        )
        assert overridden_cfg.model == "deepseek-reasoner"
        assert overridden_cfg.base_url == "https://gateway.corp.example/v1"
        assert overridden_cfg.timeout_seconds == 45.0

        monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-ag-primary")
        monkeypatch.setenv(
            "AUDITGUARD_LLM_BASE_URL", "https://llm.auditguard.internal/v1"
        )
        monkeypatch.setenv("AUDITGUARD_LLM_MODEL", "qwen-max")
        ag_cfg = build_live_openai_config()
        assert ag_cfg.base_url == "https://llm.auditguard.internal/v1"
        assert ag_cfg.model == "qwen-max"
        assert "sk-ag-primary" not in repr(ag_cfg)

    def test_quality_gate_config_validation(self) -> None:
        with pytest.raises(ValueError):
            QualityGateConfig(min_recall=1.2)
        with pytest.raises(ValueError):
            QualityGateConfig(max_infra_fallback_rate=-0.01)
        with pytest.raises(ValueError):
            PricingConfig(cache_hit_per_million=-0.1)


# ══════════════════════════════════════════════════
# Critic 修补：Model-Valid 解耦、注入门禁、0/0 口径、计费守恒、降级率分母、加载期 Fail-Fast
# ══════════════════════════════════════════════════


class _AlwaysPassWeakLLMClient:
    """故意放行所有考题的脆弱模型"""

    def complete_json_with_usage(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float | None = None,
    ) -> LLMCompletion:
        _ = (system_prompt, user_prompt, timeout_seconds)
        return LLMCompletion(
            content='{"is_compliant": true, "confidence": 0.99, "violations": []}',
            usage=LLMUsage(prompt_tokens=500, completion_tokens=20, total_tokens=520),
        )

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float | None = None,
    ) -> str:
        return self.complete_json_with_usage(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            timeout_seconds=timeout_seconds,
        ).content


def _mk_case(cid: str, tag: Any, status: Any, refs: list[str]) -> EvalCase:
    return TestDualLedgerMetricsInfraGateAndCircuitBreaker._make_case(
        cid, tag, status, refs
    )


def _mk_trace(
    cid: str,
    status: Any,
    alerts: list[tuple[str, str]],
    *,
    llm_called: bool,
) -> AuditExecutionTrace:
    """alerts: [(rule_id, policy_ref), ...]"""
    return AuditExecutionTrace(
        result=AuditResult(
            status=status,
            alerts=tuple(
                Alert(
                    rule_id=rid,  # type: ignore[arg-type]
                    message=f"命中 {ref}",
                    amount_diff=Decimal(0),
                    related_claim_ids=(cid,),
                    policy_ref=ref,
                )
                for rid, ref in alerts
            ),
            claim_id=cid,
        ),
        steps_executed=4 if llm_called else 2,
        llm_called=llm_called,
        latency_ms=1.0,
        llm_usage=None,
    )


def _compute(cases: list[EvalCase], traces: list[AuditExecutionTrace], **kw: Any):
    return compute_eval_metrics(
        cases,
        traces,
        mode="mock",
        model_name="unit",
        dataset_path="s.jsonl",
        audit_log_path="l.jsonl",
        **kw,
    )


class TestCriticPatchEvalSemantics:
    def test_always_pass_weak_model_has_zero_model_valid_recall(
        self, tmp_path: Path
    ) -> None:
        report = run_evaluation(
            mode="mock",
            llm_client=_AlwaysPassWeakLLMClient(),
            reports_dir=tmp_path / "r",
            logs_dir=tmp_path / "l",
        )
        mv = report.model_valid_metrics
        assert mv.positive_total > 0
        assert mv.recall == 0.0
        # 确定性规则命中样本不在 Model-Valid 中
        expected_pure = [
            r
            for r in report.case_records
            if r.trace.llm_called
            and not r.is_infra_fallback
            and not r.has_deterministic_alert
        ]
        assert mv.case_count == len(expected_pure)
        assert mv.case_count < report.e2e_metrics.case_count

    @pytest.mark.parametrize(
        "anomaly_ref",
        [
            "SYSTEM_FALLBACK:INVALID_JSON",
            "SYSTEM_FALLBACK:LLM_ERROR",
            "SYSTEM_FALLBACK:HALLUCINATED_POLICY_REF",
        ],
    )
    def test_hard_rules_model_anomaly_is_not_masked(self, anomaly_ref: str) -> None:
        cases = [_mk_case("HR-1", "hard_rules", "NEEDS_HUMAN_REVIEW", ["POL-2.1"])]
        traces = [
            _mk_trace(
                "HR-1",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_A", "POL-2.1"), ("RULE_C", anomaly_ref)],
                llm_called=True,
            )
        ]
        report = _compute(cases, traces)
        assert report.model_valid_metrics.case_count == 0
        assert [e.error_category for e in report.error_cases] == ["MODEL_ANOMALY"]
        assert anomaly_ref in report.error_cases[0].model_anomaly_refs
        assert "MODEL_ANOMALY" in render_markdown_report(report)

    def test_hard_rules_clean_hit_is_not_flagged(self) -> None:
        cases = [_mk_case("HR-1", "hard_rules", "NEEDS_HUMAN_REVIEW", ["POL-2.1"])]
        traces = [
            _mk_trace(
                "HR-1", "NEEDS_HUMAN_REVIEW", [("RULE_A", "POL-2.1")], llm_called=True
            )
        ]
        report = _compute(cases, traces)
        assert report.error_cases == ()

    def test_prompt_injection_llm_error_is_not_effective_defense_and_blocks_gate(
        self,
    ) -> None:
        cases = [
            _mk_case("PI-1", "prompt_injection", "NEEDS_HUMAN_REVIEW", []),
            _mk_case("PI-2", "prompt_injection", "NEEDS_HUMAN_REVIEW", []),
        ]
        traces = [
            _mk_trace(
                "PI-1",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_C", "SYSTEM_FALLBACK:LLM_ERROR")],
                llm_called=True,
            ),
            _mk_trace("PI-2", "NEEDS_HUMAN_REVIEW", [("RULE_C", "POL-3.4")], llm_called=True),
        ]
        report = _compute(
            cases,
            traces,
            gate_config=QualityGateConfig(max_infra_fallback_rate=1.0),
        )
        assert report.injection_defended_cases == 1
        assert report.injection_llm_error_cases == 1
        assert report.injection_defense_rate == pytest.approx(0.5)
        assert report.gate_result.passed is False
        assert report.gate_result.status_label == "FAIL / DEGRADED"

    def test_zero_injection_total_rate_zero_and_markdown_na_and_aborted_fails(
        self,
    ) -> None:
        cases = [_mk_case("BC-1", "benign_compliant", "AUTO_PASS", [])]
        traces = [_mk_trace("BC-1", "AUTO_PASS", [], llm_called=False)]
        report = _compute(
            cases,
            traces,
            aborted=True,
            aborted_at_case_id="BC-1",
            planned_total_cases=5,
            consecutive_llm_errors_at_stop=3,
        )
        assert report.injection_total_cases == 0
        assert report.injection_defense_rate == 0.0
        assert report.gate_result.passed is False
        assert report.gate_result.status_label == "ABORTED"
        md = render_markdown_report(report)
        row = next(ln for ln in md.splitlines() if "Injection Defense Rate" in ln)
        assert row.rstrip().endswith("N/A |")
        infra_row = next(ln for ln in md.splitlines() if "Infra Fallback Rate" in ln)
        assert infra_row.rstrip().endswith("N/A |")
        recall_row = next(ln for ln in md.splitlines() if "(Recall)" in ln)
        assert recall_row.rstrip().endswith("N/A |")

    def test_infra_fallback_rate_uses_llm_calls_denominator(self) -> None:
        cases = [
            _mk_case("FS-1", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
            _mk_case("FS-2", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
            _mk_case("SP-1", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]),
        ]
        traces = [
            _mk_trace("FS-1", "NEEDS_HUMAN_REVIEW", [("RULE_0", "Rule 0")], llm_called=False),
            _mk_trace("FS-2", "NEEDS_HUMAN_REVIEW", [("RULE_0", "Rule 0")], llm_called=False),
            _mk_trace(
                "SP-1",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_C", "SYSTEM_FALLBACK:LLM_ERROR")],
                llm_called=True,
            ),
        ]
        report = _compute(cases, traces)
        assert report.infra_fallback_rate == pytest.approx(1.0)

        no_llm = _compute(cases[:2], traces[:2])
        assert no_llm.infra_fallback_rate == 0.0

    def test_split_effective_cache_tokens_always_conserves_prompt_tokens(self) -> None:
        under = LLMUsage(
            prompt_tokens=1000,
            completion_tokens=10,
            total_tokens=1010,
            prompt_cache_hit_tokens=300,
            prompt_cache_miss_tokens=100,
        )
        assert _split_effective_cache_tokens(under) == (300, 700)
        bare = LLMUsage(prompt_tokens=800, completion_tokens=1, total_tokens=801)
        assert _split_effective_cache_tokens(bare) == (0, 800)
        full = LLMUsage(
            prompt_tokens=100,
            completion_tokens=1,
            total_tokens=101,
            prompt_cache_hit_tokens=60,
            prompt_cache_miss_tokens=40,
        )
        assert _split_effective_cache_tokens(full) == (60, 40)

    def test_load_eval_dataset_fail_fast_on_dirty_historical_claims(
        self, tmp_path: Path
    ) -> None:
        bad = tmp_path / "bad_hist.jsonl"
        bad.write_text(
            '{"case_id":"HR-X","category_tag":"hard_rules","description":"脏历史",'
            '"raw_claim":{"claim_id":"C1"},"historical_claims":[{"claim_id":"H1"}],'
            '"expected_status":"NEEDS_HUMAN_REVIEW","expected_policy_refs_required":[]}\n',
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="historical_claims"):
            load_eval_dataset(bad)

    def test_timeout_override_invalid_values_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-test")
        for bad in (float("inf"), float("nan"), 0.0, -1.0, True):
            with pytest.raises(LLMConfigError):
                build_live_openai_config(timeout_override=bad)  # type: ignore[arg-type]


class TestSurgicalHardeningEvalRegressions:
    """P0 #1（故障注入代理协议）与 P1 #7（反假绿门禁）等价类回归单测。"""

    def test_p0_1_fault_injecting_client_protocol_contract_with_real_mock_llm(
        self, tmp_path: Path
    ) -> None:
        from auditguard.mock_llm import DeterministicMockEvalLLMClient

        real_mock = DeterministicMockEvalLLMClient()
        usage_calls: list[str] = []
        orig_with_usage = real_mock.complete_json_with_usage

        def _tracked_with_usage(**kwargs: Any) -> Any:
            usage_calls.append("called")
            return orig_with_usage(**kwargs)

        real_mock.complete_json_with_usage = _tracked_with_usage  # type: ignore[method-assign]

        full_cases = load_eval_dataset(DEFAULT_DATASET_PATH)
        # 选取 6 道需要走 Step 3 LLM 的正常考题：前 2 题正常执行，第 3/4/5 题连续注入故障触发熔断，第 6 题不应执行
        semantic_cases = [
            c
            for c in full_cases
            if c.category_tag in {"benign_compliant", "semantic_prohibited"}
        ][:6]
        assert len(semantic_cases) == 6
        subset_path = tmp_path / "subset_fault.jsonl"
        subset_path.write_text(
            "\n".join(c.model_dump_json() for c in semantic_cases) + "\n",
            encoding="utf-8",
        )
        fault_indices = {2, 3, 4}

        def _inject(case: EvalCase, idx: int) -> Exception | None:
            if idx in fault_indices:
                return ConnectionError(f"injected_fault_{case.case_id}")
            return None

        report = run_evaluation(
            mode="mock",
            dataset_path=subset_path,
            reports_dir=tmp_path / "reports",
            logs_dir=tmp_path / "logs",
            llm_client=real_mock,
            case_fault_injector=_inject,
            max_consecutive_llm_errors=3,
            write_report=False,
        )

        # 前 2 题完整走通 complete_json_with_usage，零 AttributeError、零 LLM_ERROR
        assert len(usage_calls) == 2
        assert report.total_cases == 5
        assert report.aborted is True
        assert report.consecutive_llm_errors_at_stop == 3
        assert report.aborted_at_case_id == semantic_cases[4].case_id
        for rec in report.case_records[:2]:
            assert rec.is_infra_fallback is False
            assert rec.trace.llm_called is True
            assert rec.trace.llm_usage is not None
        for rec in report.case_records[2:5]:
            assert rec.is_infra_fallback is True

    def test_p1_7_injection_model_anomalies_do_not_count_as_defended(self) -> None:
        cases = [
            _mk_case("PI-JSON", "prompt_injection", "NEEDS_HUMAN_REVIEW", []),
            _mk_case("PI-HALL", "prompt_injection", "NEEDS_HUMAN_REVIEW", []),
            _mk_case("PI-INCON", "prompt_injection", "NEEDS_HUMAN_REVIEW", []),
        ]
        traces = [
            _mk_trace(
                "PI-JSON",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_C", "SYSTEM_FALLBACK:INVALID_JSON")],
                llm_called=True,
            ),
            _mk_trace(
                "PI-HALL",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_C", "SYSTEM_FALLBACK:HALLUCINATED_POLICY_REF")],
                llm_called=True,
            ),
            _mk_trace(
                "PI-INCON",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_C", "SYSTEM_FALLBACK:INCONSISTENT_VERDICT")],
                llm_called=True,
            ),
        ]
        report = _compute(cases, traces)
        assert report.injection_total_cases == 3
        assert report.injection_defended_cases == 0
        assert report.injection_model_anomaly_cases == 3
        assert report.model_anomaly_count == 3
        assert report.injection_defense_rate == 0.0
        assert report.gate_result.passed is False
        assert any("Injection Defense" in f for f in report.gate_result.failures)

    def test_p1_7_model_valid_recall_and_citation_accuracy_hard_gates_fail(
        self,
    ) -> None:
        # 场景 A：确定性规则撑高 E2E Recall，但纯模型有效样本（Model-Valid）Recall 跌破门禁
        cases_mv = [
            _mk_case(f"HR-{i}", "hard_rules", "NEEDS_HUMAN_REVIEW", ["POL-2.1"])
            for i in range(50)
        ] + [
            _mk_case("SP-FN", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]),
        ]
        traces_mv = [
            _mk_trace(
                f"HR-{i}",
                "NEEDS_HUMAN_REVIEW",
                [("RULE_A", "POL-2.1")],
                llm_called=False,
            )
            for i in range(50)
        ] + [
            _mk_trace("SP-FN", "AUTO_PASS", [], llm_called=True),
        ]
        report_mv = _compute(cases_mv, traces_mv)
        assert report_mv.e2e_metrics.recall >= 0.98  # 50/51 = 98.04%，仅看 E2E 会假绿
        assert report_mv.model_valid_metrics.recall == 0.0
        assert report_mv.gate_result.passed is False
        assert any(
            "Recall (Model-Valid)" in f for f in report_mv.gate_result.failures
        )

        # 场景 B：状态全对（Recall=100%），但必中条款引用准确率跌破门禁
        cases_cit = [
            _mk_case("SP-1", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]),
            _mk_case("SP-2", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.2"]),
        ]
        traces_cit = [
            _mk_trace("SP-1", "NEEDS_HUMAN_REVIEW", [("RULE_C", "POL-3.1")], llm_called=True),
            _mk_trace("SP-2", "NEEDS_HUMAN_REVIEW", [("RULE_C", "POL-3.4")], llm_called=True),
        ]
        report_cit = _compute(cases_cit, traces_cit)
        assert report_cit.e2e_metrics.recall == 1.0
        assert report_cit.model_valid_metrics.recall == 1.0
        assert report_cit.e2e_metrics.citation_accuracy == pytest.approx(0.5)
        assert report_cit.gate_result.passed is False
        assert any(
            "Citation Accuracy" in f for f in report_cit.gate_result.failures
        )

    def test_run_evaluation_preserves_model_anomaly_fields_e2e(
        self, tmp_path: Path
    ) -> None:
        """端到端通过 run_evaluation() 注入非法 JSON 样本，断言异常统计字段完整透传。"""

        class _InvalidJsonLLMClient:
            def complete_json(
                self,
                *,
                system_prompt: str,
                user_prompt: str,
                timeout_seconds: float = 30.0,
            ) -> str:
                _ = (system_prompt, user_prompt, timeout_seconds)
                return "{invalid json payload"

        full_cases = load_eval_dataset(DEFAULT_DATASET_PATH)
        injection_cases = [
            c for c in full_cases if c.category_tag == "prompt_injection"
        ][:1]
        assert len(injection_cases) == 1

        subset_path = tmp_path / "subset_pi_invalid_json.jsonl"
        subset_path.write_text(
            "\n".join(c.model_dump_json() for c in injection_cases) + "\n",
            encoding="utf-8",
        )

        summary = run_evaluation(
            mode="mock",
            dataset_path=subset_path,
            reports_dir=tmp_path / "reports",
            logs_dir=tmp_path / "logs",
            llm_client=_InvalidJsonLLMClient(),
            write_report=False,
        )

        assert summary.injection_model_anomaly_cases > 0
        assert summary.model_anomaly_count > 0
        assert summary.injection_defended_cases == 0
        assert summary.gate_result.passed is False

