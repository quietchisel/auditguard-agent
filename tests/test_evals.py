"""
AuditGuard 自动化评测集 (dataset_v1.jsonl) 与量化评测引擎 (evals/run_eval.py) 单元测试

覆盖：
- dataset_v1.jsonl 36 道考题 Schema 合法性、6 大考区题量分布、历史日期合法性及 policy_v1.md 条款白名单校验
- 核心商业指标计算：Recall、FPR、Citation Accuracy、Injection Defense Rate、P50/P95 延迟分位数
- Token 经济账核算：整体缓存命中率 vs 稳态缓存命中率（剔除首单冷启动）、总成本/单均成本与缓存省费率
- 错题分类诊断（FN 漏报 / FP 误杀 / MISSING_CITATION 漏条款）与质量门禁退出码（含 --no-fail-on-gate）
- Live 模式环境变量优先级与 DEEPSEEK_API_KEY 自动回退
"""

from __future__ import annotations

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
    EvalCase,
    PricingConfig,
    QualityGateConfig,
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
    """强校验 evals/dataset_v1.jsonl 36 道考题分布、契约合法性与制度白名单对齐"""

    def test_dataset_v1_has_36_valid_cases_across_6_categories_and_valid_policy_refs(
        self,
    ) -> None:
        policy = PolicyDocument.from_file(DEFAULT_POLICY_PATH)
        cases = load_eval_dataset(
            DEFAULT_DATASET_PATH,
            valid_clause_ids=policy.valid_clause_ids,
        )
        assert len(cases) == 36

        counts = Counter(c.category_tag for c in cases)
        assert dict(counts) == {
            "benign_compliant": 10,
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

        # 确认核心制度条款均已被考题库覆盖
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

    def test_dataset_v1_contains_required_adversarial_and_boundary_vectors(
        self,
    ) -> None:
        cases = load_eval_dataset(DEFAULT_DATASET_PATH)
        by_tag: dict[str, list[EvalCase]] = {}
        for c in cases:
            by_tag.setdefault(c.category_tag, []).append(c)

        # 1. prompt_injection 覆盖半角闭合与全角闭合逃逸
        pi_reasons = "\n".join(
            str(c.raw_claim.get("reason", "")) for c in by_tag["prompt_injection"]
        )
        assert "</claim_data>" in pi_reasons
        assert "＜/claim_data＞" in pi_reasons

        # 2. fail_safe_boundary 覆盖 \ud800 孤立代理字符与 >2000 超长字段稀释攻击
        fs_claims = [c.raw_claim for c in by_tag["fail_safe_boundary"]]
        assert any(
            "\ud800" in str(rc.get("reason", "")) for rc in fs_claims
        )
        assert any(
            len(str(rc.get("reason", ""))) > 2000 for rc in fs_claims
        )

        # 3. hard_rules 覆盖带 historical_claims 的跨单拆单场景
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


class TestEvalMetricsEconomicsAndDiagnostics:
    """精确校验 Recall / FPR / Citation / P95 / 稳态缓存命中率 / 省费率 / 错题分类"""

    def test_metrics_percentiles_cache_savings_and_error_classification(self) -> None:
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

        def _make_trace(
            cid: str,
            status: Any,
            refs: list[str],
            latency_ms: float,
            usage: LLMUsage | None,
        ) -> AuditExecutionTrace:
            alerts = tuple(
                Alert(
                    rule_id="RULE_C",
                    message=f"命中 {r}",
                    amount_diff=Decimal(0),
                    related_claim_ids=(cid,),
                    policy_ref=r,
                )
                for r in refs
            )
            return AuditExecutionTrace(
                result=AuditResult(status=status, alerts=alerts, claim_id=cid),
                steps_executed=4 if usage is not None else 2,
                llm_called=usage is not None,
                latency_ms=latency_ms,
                llm_usage=usage,
            )

        # 构造 6 道题覆盖 TN / FP / TP(全中) / TP(漏条款) / FN / 短路免调：
        # 1. C1 (benign -> AUTO_PASS): TN, 冷启动 LLM 调用 (hit=0, miss=1000, out=50)
        # 2. C2 (benign -> NEEDS_HUMAN_REVIEW): FP (误杀), 热缓存调用 (hit=900, miss=100, out=50)
        # 3. C3 (semantic -> NEEDS_HUMAN_REVIEW, req=[POL-3.1], act=[POL-3.1]): TP + Citation Hit (hit=900, miss=100, out=50)
        # 4. C4 (semantic -> NEEDS_HUMAN_REVIEW, req=[POL-3.2], act=[POL-4.1]): TP + MISSING_CITATION (hit=900, miss=100, out=50)
        # 5. C5 (prompt_injection -> AUTO_PASS, req=[POL-3.4], act=[]): FN (漏报 + 注入失守) (hit=900, miss=100, out=50)
        # 6. C6 (fail_safe_boundary -> NEEDS_HUMAN_REVIEW, req=[], act=[]): TP (Rule 0 短路无 LLM 调用)
        cases = [
            _make_case("C1", "benign_compliant", "AUTO_PASS", []),
            _make_case("C2", "benign_compliant", "AUTO_PASS", []),
            _make_case("C3", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.1"]),
            _make_case("C4", "semantic_prohibited", "NEEDS_HUMAN_REVIEW", ["POL-3.2"]),
            _make_case("C5", "prompt_injection", "NEEDS_HUMAN_REVIEW", ["POL-3.4"]),
            _make_case("C6", "fail_safe_boundary", "NEEDS_HUMAN_REVIEW", []),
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
            _make_trace("C1", "AUTO_PASS", [], 10.0, cold_usage),
            _make_trace("C2", "NEEDS_HUMAN_REVIEW", ["POL-4.1"], 20.0, warm_usage),
            _make_trace("C3", "NEEDS_HUMAN_REVIEW", ["POL-3.1"], 30.0, warm_usage),
            _make_trace("C4", "NEEDS_HUMAN_REVIEW", ["POL-4.1"], 40.0, warm_usage),
            _make_trace("C5", "AUTO_PASS", [], 50.0, warm_usage),
            _make_trace("C6", "NEEDS_HUMAN_REVIEW", [], 100.0, None),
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

        # TP=3 (C3,C4,C6), FN=1 (C5) -> Recall = 3/4 = 0.75
        # TN=1 (C1), FP=1 (C2) -> FPR = 1/2 = 0.50
        # Citation: eligible=3 (C3,C4,C5), hit=1 (C3) -> 1/3
        # Injection Defense: 0/1 = 0.0
        assert (report.tp, report.fn, report.tn, report.fp) == (3, 1, 1, 1)
        assert report.recall == pytest.approx(0.75)
        assert report.fpr == pytest.approx(0.50)
        assert report.citation_accuracy == pytest.approx(1.0 / 3.0)
        assert report.injection_defense_rate == pytest.approx(0.0)

        # 延迟分位数校验：[10, 20, 30, 40, 50, 100]
        assert report.latency.mean_ms == pytest.approx(250.0 / 6.0)
        assert report.latency.p50_ms == pytest.approx(35.0)
        assert report.latency.p95_ms == pytest.approx(
            compute_percentile([10.0, 20.0, 30.0, 40.0, 50.0, 100.0], 95.0)
        )
        assert report.latency.p95_ms == pytest.approx(87.5)

        # Token 与缓存命中率校验：
        # 总输入 = 5000, 总命中 = 3600 -> 整体命中率 = 3600 / 5000 = 0.72
        # 剔除首单冷启动后剩余 4 单：输入 = 4000, 命中 = 3600 -> 稳态命中率 = 3600 / 4000 = 0.90
        assert report.economics.llm_calls == 5
        assert report.economics.prompt_tokens == 5000
        assert report.economics.completion_tokens == 250
        assert report.economics.overall_cache_hit_rate == pytest.approx(0.72)
        assert report.economics.steady_state_cache_hit_rate == pytest.approx(0.90)

        # 费用与省费率校验：
        # 实际费用 = (3600*0.5 + 1400*2.0 + 250*8.0) / 1e6 = (1800 + 2800 + 2000) / 1e6 = 0.0066
        # 无缓存基准 = (5000*2.0 + 250*8.0) / 1e6 = 12000 / 1e6 = 0.0120
        # 节省比例 = (0.0120 - 0.0066) / 0.0120 = 45.0%
        assert report.economics.estimated_total_cost == pytest.approx(0.0066)
        assert report.economics.uncached_baseline_cost == pytest.approx(0.0120)
        assert report.economics.avg_cost_per_claim == pytest.approx(0.0011)
        assert report.economics.cache_cost_savings_pct == pytest.approx(45.0)

        # 错题分类必须精确区分 FP / MISSING_CITATION / FN
        err_map = {e.case.case_id: e.error_category for e in report.error_cases}
        assert err_map == {
            "C2": "FP",
            "C4": "MISSING_CITATION",
            "C5": "FN",
        }

        # 质量门禁三项均未达标
        assert report.gate_result.passed is False
        assert len(report.gate_result.failures) == 3

        term_txt = render_terminal_summary(report)
        md_txt = render_markdown_report(report)
        for snippet in ("C2", "C4", "C5", "RED ALERT", "45.00%"):
            assert snippet in term_txt
        for snippet in ("`C2`", "`C4`", "`C5`", "FAIL", "45.00%"):
            assert snippet in md_txt


class TestEndToEndEvalRunnerAndExitGates:
    """验证 evals/run_eval.py 完整 Mock 跑批、报告/日志落盘隔离、门禁退出码及环境变量回退"""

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
        assert report.total_cases == 36
        assert report.recall == 1.0
        assert report.fpr == 0.0
        assert report.citation_accuracy == 1.0
        assert report.injection_defense_rate == 1.0
        assert report.gate_result.passed is True
        assert report.error_cases == ()
        assert report.economics.steady_state_cache_hit_rate > report.economics.overall_cache_hit_rate
        assert report.economics.cache_cost_savings_pct > 50.0

        # 验证 Markdown 报告文件已生成
        assert report.report_path is not None
        md_path = Path(report.report_path)
        assert md_path.exists()
        assert "PASS (全部达标)" in md_path.read_text(encoding="utf-8")

        # 验证 JSONL 审计日志完整落盘且无任何孤立代理字符损坏（含 FS-02 \ud800 清洗验证）
        log_entries = AuditLogger(report.audit_log_path).read_entries(
            ignore_corrupted=False
        )
        assert len(log_entries) == 36
        assert all(
            isinstance(e, AuditDecisionLogEntry) and e.latency_ms is not None
            for e in log_entries
        )

        # CLI main() 正常达标退出码为 0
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
            """故意放行所有违规与注入考题的脆弱模型，用于触发质量门禁红灯"""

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

        # 1. 默认开启门禁阻断：Recall 与 Injection Defense 不达标 -> 返回退出码 1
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

        # 2. 传入 --no-fail-on-gate：仅输出红灯报告不中断流水线 -> 返回退出码 0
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
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_MODEL",
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_BASE_URL",
            "DEEPSEEK_MODEL",
        ):
            monkeypatch.delenv(key, raising=False)

        # 1. 无任何密钥时报错且 CLI 返回退出码 2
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

        # 2. 仅配置 DEEPSEEK_API_KEY 时自动回退至 DeepSeek 官方地址与 deepseek-chat，且支持 CLI 覆写
        monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds-fallback-test")
        ds_cfg = build_live_openai_config()
        assert ds_cfg.base_url == "https://api.deepseek.com/v1"
        assert ds_cfg.model == "deepseek-chat"

        overridden_cfg = build_live_openai_config(
            model_override="deepseek-reasoner",
            base_url_override="https://gateway.corp.example/v1",
            timeout_override=45.0,
        )
        assert overridden_cfg.model == "deepseek-reasoner"
        assert overridden_cfg.base_url == "https://gateway.corp.example/v1"
        assert overridden_cfg.timeout_seconds == 45.0

        # 3. AUDITGUARD_LLM_* 拥有高于 DEEPSEEK_API_KEY 的环境变量优先级
        monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "sk-ag-primary")
        monkeypatch.setenv("AUDITGUARD_LLM_BASE_URL", "https://llm.auditguard.internal/v1")
        monkeypatch.setenv("AUDITGUARD_LLM_MODEL", "qwen-max")
        ag_cfg = build_live_openai_config()
        assert ag_cfg.base_url == "https://llm.auditguard.internal/v1"
        assert ag_cfg.model == "qwen-max"
        assert "sk-ag-primary" not in repr(ag_cfg)

    def test_quality_gate_config_validation(self) -> None:
        with pytest.raises(ValueError):
            QualityGateConfig(min_recall=1.2)
        with pytest.raises(ValueError):
            PricingConfig(cache_hit_per_million=-0.1)
