"""
AuditGuard 确定性规则单元测试 (pytest)

覆盖：
- 模块解耦与不可变契约（frozen / tuple / UTC / RULE_C 预留槽位）
- Rule 0 脏数据清洗、严格正则、边界拦截与 4 条崩溃路径防回归
- Rule A 住宿上限、城市规范化（北京市/上海市）、职级预留与临界值
- Rule B 去重、独立分桶（同商户 vs 同事由）、3 天滑动窗口（杜绝 5 天误杀与跨桶误杀）
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

import pytest
from pydantic import ValidationError

import auditguard.schemas as schemas_module
from auditguard.rules import (
    UNKNOWN_CLAIM_ID,
    AutoPassLimits,
    audit_claim,
    audit_raw_claim,
    check_auto_pass_limit,
    check_rule_a,
    check_rule_b,
)
from auditguard.schemas import (
    Alert,
    AuditResult,
    ExpenseClaim,
)

# ══════════════════════════════════════════════════
# Fixtures & Helpers
# ══════════════════════════════════════════════════

_UNSET: Any = object()


def make_claim(
    claim_id: str,
    employee_id: str = "EMP001",
    employee_level: Literal["staff", "executive"] = "staff",
    amount: Any = "500",
    claim_date: Any = "2026-12-01",
    reason: str = "出差住宿",
    merchant: str = "如家酒店",
    category: Literal["lodging", "transport", "meal", "other"] = "lodging",
    city: str = "北京",
    nights: Any = _UNSET,
) -> ExpenseClaim:
    """快速构造 ExpenseClaim（住宿类默认 nights=1，非住宿类默认 None）"""
    resolved_nights = (
        (1 if category == "lodging" else None) if nights is _UNSET else nights
    )
    return ExpenseClaim(
        claim_id=claim_id,
        employee_id=employee_id,
        employee_level=employee_level,
        amount=amount,
        claim_date=claim_date,
        reason=reason,
        merchant=merchant,
        category=category,
        city=city,
        nights=resolved_nights,
    )


def make_raw_claim(**overrides: Any) -> dict[str, Any]:
    """构造完整合法的原始报销字典"""
    data: dict[str, Any] = {
        "claim_id": "RAW-001",
        "employee_id": "EMP001",
        "amount": "500",
        "claim_date": "2026-12-01",
        "reason": "出差住宿",
        "merchant": "如家酒店",
        "category": "lodging",
        "city": "北京",
        "nights": 1,
    }
    data.update(overrides)
    return data


# ══════════════════════════════════════════════════
# 架构解耦、防篡改与时间规范
# ══════════════════════════════════════════════════


class TestArchitectureAndImmutability:
    """验证模块单一职责、不可变契约与 UTC 时间规范"""

    def test_schemas_module_has_no_rule_logic(self):
        """schemas.py 只保留纯数据契约，不含规则函数和 audit_raw_claim"""
        assert not hasattr(schemas_module, "audit_raw_claim")
        assert not hasattr(schemas_module, "_check_rule_a")
        assert not hasattr(schemas_module, "_check_rule_b")
        assert not hasattr(schemas_module, "_audit_validated_claim")

    def test_alert_supports_rule_c_slot(self):
        """Alert.rule_id 预留 RULE_C 槽位"""
        alert = Alert(
            rule_id="RULE_C",
            message="疑似禁报烟酒消费",
            amount_diff=Decimal(0),
            related_claim_ids=("C-900",),
            policy_ref="policy_v1#3.2",
        )
        assert alert.rule_id == "RULE_C"
        assert alert.related_claim_ids == ("C-900",)

    def test_alert_and_audit_result_are_immutable(self):
        """Alert 和 AuditResult 冻结不可篡改，alerts 与 related_claim_ids 为不可变 tuple"""
        res = audit_raw_claim(make_raw_claim(claim_id="IMM-1", amount="601"))
        assert res.status == "NEEDS_HUMAN_REVIEW"
        assert isinstance(res.alerts, tuple)
        assert isinstance(res.alerts[0].related_claim_ids, tuple)
        assert not hasattr(res.alerts, "clear")
        assert not hasattr(res.alerts[0].related_claim_ids, "clear")

        with pytest.raises(ValidationError):
            res.status = "AUTO_PASS"  # type: ignore[misc]

        with pytest.raises(ValidationError):
            res.alerts = ()  # type: ignore[misc]

        with pytest.raises(ValidationError):
            res.alerts[0].message = "tampered"  # type: ignore[misc]

    def test_processed_at_is_utc_aware(self):
        """AuditResult.processed_at 必须为带时区的 UTC 时间"""
        res = AuditResult(status="AUTO_PASS", claim_id="UTC-1")
        assert res.processed_at.tzinfo is not None
        assert res.processed_at.tzinfo == UTC


# ══════════════════════════════════════════════════
# Rule 0: 脏数据清洗与契约校验
# ══════════════════════════════════════════════════


class TestRule0DirtyDataCleaning:
    """Rule 0: 金额/日期格式清洗与扩展兼容"""

    def test_amount_with_currency_symbol_and_comma(self):
        """¥1,200.50元 -> 1200.50"""
        claim = make_claim("C001", amount="¥1,200.50元")
        assert claim.amount == Decimal("1200.50")

    def test_amount_with_yen_symbol_only(self):
        """￥2000 -> 2000"""
        claim = make_claim("C002", amount="￥2000")
        assert claim.amount == Decimal(2000)

    def test_amount_with_spaces_and_comma(self):
        """2,000.00  -> 2000.00"""
        claim = make_claim("C003", amount="  2,000.00  ")
        assert claim.amount == Decimal("2000.00")

    def test_amount_plain_decimal(self):
        """1200.50 -> 1200.50"""
        claim = make_claim("C004", amount=Decimal("1200.50"))
        assert claim.amount == Decimal("1200.50")

    def test_amount_integer(self):
        """2000 -> 2000"""
        claim = make_claim("C005", amount=2000)
        assert claim.amount == Decimal(2000)

    def test_amount_max_boundary_accepted(self):
        """恰好等于 100000000.00 允许通过"""
        claim = make_claim("C005B", category="meal", amount="100,000,000.00")
        assert claim.amount == Decimal("100000000.00")

    def test_date_iso_format(self):
        """2026-12-03 -> date(2026,12,3)"""
        claim = make_claim("C006", claim_date="2026-12-03")
        assert claim.claim_date == date(2026, 12, 3)

    def test_date_slash_format(self):
        """2026/12/03 -> date(2026,12,3)"""
        claim = make_claim("C007", claim_date="2026/12/03")
        assert claim.claim_date == date(2026, 12, 3)

    def test_date_chinese_format(self):
        """2026年12月03日 -> date(2026,12,3)"""
        claim = make_claim("C008", claim_date="2026年12月03日")
        assert claim.claim_date == date(2026, 12, 3)

    def test_date_single_digit_month_and_day(self):
        """兼容单位数月日：2026-1-5 / 2026/1/5 / 2026年1月5日"""
        assert make_claim("C008A", claim_date="2026-1-5").claim_date == date(2026, 1, 5)
        assert make_claim("C008B", claim_date="2026/1/5").claim_date == date(2026, 1, 5)
        assert make_claim("C008C", claim_date="2026年1月5日").claim_date == date(
            2026, 1, 5
        )

    def test_date_datetime_with_non_zero_time_extracted(self):
        """带具体时刻的 datetime 正常提取日期，不再误报 RULE_0"""
        dt = datetime(2026, 12, 1, 15, 30, 45)
        claim = make_claim("C008D", claim_date=dt)
        assert claim.claim_date == date(2026, 12, 1)

    def test_extra_erp_fields_ignored(self):
        """兼容 ERP/OA 附加字段（如 department、invoice_no）"""
        raw = make_raw_claim(department="研发部", invoice_no="INV-2026-888")
        claim = ExpenseClaim.model_validate(raw)
        assert claim.claim_id == "RAW-001"
        assert not hasattr(claim, "department")

    def test_non_lodging_allows_none_or_zero_nights(self):
        """非住宿类允许 nights=None 或 nights=0"""
        c_none = make_claim("C008E", category="meal", nights=None)
        c_zero = make_claim("C008F", category="transport", nights=0)
        assert c_none.nights is None
        assert c_zero.nights == 0

    def test_reject_mm_dd_yyyy(self):
        """12/03/2026 应拒绝"""
        with pytest.raises(ValidationError) as exc:
            make_claim("C009", claim_date="12/03/2026")
        assert "不支持的日期格式" in str(exc.value)

    def test_reject_dd_mm_yyyy(self):
        """03-12-2026 应拒绝"""
        with pytest.raises(ValidationError) as exc:
            make_claim("C010", claim_date="03-12-2026")
        assert "不支持的日期格式" in str(exc.value)

    def test_reject_mixed_date_separators(self):
        """混用分隔符 2026-12/01 必须拒绝"""
        with pytest.raises(ValidationError):
            make_claim("C010A", claim_date="2026-12/01")

    def test_reject_future_date_and_ancient_date(self):
        """晚于今天（2099-12-31）或早于 2000-01-01（1999-12-31）必须拒绝"""
        with pytest.raises(ValidationError):
            make_claim("C010B", claim_date="2099-12-31")
        with pytest.raises(ValidationError):
            make_claim("C010C", claim_date="1999-12-31")
        with pytest.raises(ValidationError):
            make_claim("C010D", claim_date=datetime(2099, 12, 31, 12, 0))


class TestRule0ValidationErrors:
    """Rule 0: 缺失字段、非法值与畸形输入校验"""

    def test_missing_employee_id(self):
        """缺失 employee_id -> ValidationError"""
        raw = make_raw_claim()
        del raw["employee_id"]
        with pytest.raises(ValidationError) as exc:
            ExpenseClaim.model_validate(raw)
        assert "employee_id" in str(exc.value)

    def test_missing_amount(self):
        """缺失 amount -> ValidationError"""
        raw = make_raw_claim()
        del raw["amount"]
        with pytest.raises(ValidationError) as exc:
            ExpenseClaim.model_validate(raw)
        assert "amount" in str(exc.value)

    def test_missing_claim_date(self):
        """缺失 claim_date -> ValidationError"""
        raw = make_raw_claim()
        del raw["claim_date"]
        with pytest.raises(ValidationError) as exc:
            ExpenseClaim.model_validate(raw)
        assert "claim_date" in str(exc.value)

    def test_missing_reason(self):
        """缺失 reason -> ValidationError"""
        raw = make_raw_claim()
        del raw["reason"]
        with pytest.raises(ValidationError) as exc:
            ExpenseClaim.model_validate(raw)
        assert "reason" in str(exc.value)

    @pytest.mark.parametrize("bad_id", ["", "   ", "\t\n"])
    def test_empty_or_whitespace_claim_id_rejected(self, bad_id: str):
        """空或纯空白 claim_id 必须被拒绝（防止击穿去重）"""
        with pytest.raises(ValidationError):
            make_claim(bad_id)

    def test_amount_zero_raises(self):
        """amount <= 0 -> ValidationError"""
        with pytest.raises(ValidationError) as exc:
            make_claim("C015", amount="0")
        assert "金额必须大于 0" in str(exc.value)

    def test_amount_negative_raises(self):
        """amount < 0 -> ValidationError"""
        with pytest.raises(ValidationError) as exc:
            make_claim("C016", amount="-100")
        assert "金额必须大于 0" in str(exc.value)

    @pytest.mark.parametrize(
        "dirty_amount",
        [
            "10元 20元",
            "1,2,3",
            "12,34",
            "¥¥100",
            "100.123",
            "0.001",
            "100000000.01",
            "1e999999999",
            "1e5",
            "NaN",
            "Infinity",
            True,
            False,
            float("nan"),
            float("inf"),
            Decimal("NaN"),
            Decimal("Infinity"),
            Decimal("100.005"),
        ],
    )
    def test_dirty_or_malformed_amounts_rejected(self, dirty_amount: Any):
        """畸形字符串、超精度、越界、bool、NaN、Inf、科学计数法全部拒绝"""
        with pytest.raises(ValidationError):
            make_claim("C016B", category="meal", amount=dirty_amount)

    @pytest.mark.parametrize("bad_nights", [None, 0, -1, 366, True, False])
    def test_lodging_invalid_nights_rejected(self, bad_nights: Any):
        """住宿类漏传 nights、越界（<1 或 >365）或传入 bool 均拒绝"""
        with pytest.raises(ValidationError):
            make_claim("C017", category="lodging", nights=bad_nights)

    def test_invalid_category_raises(self):
        """非法 category -> ValidationError"""
        with pytest.raises(ValidationError) as exc:
            make_claim("C018", category="invalid")  # type: ignore[arg-type]
        assert "category" in str(exc.value).lower()


class TestRule0AuditRawClaimErrorHandling:
    """audit_raw_claim: 堵死全部崩溃路径，平稳包装为 NEEDS_HUMAN_REVIEW + RULE_0"""

    def test_invalid_amount_returns_rule0_alert(self):
        """非法金额被包装为 RULE_0 告警"""
        result = audit_raw_claim(make_raw_claim(claim_id="C019", amount="invalid"))
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 1
        assert result.alerts[0].rule_id == "RULE_0"
        assert result.claim_id == "C019"

    def test_missing_field_returns_rule0_alert(self):
        """缺字段被包装为 RULE_0 告警"""
        raw = make_raw_claim(claim_id="C020")
        del raw["claim_date"]
        result = audit_raw_claim(raw)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_0"

    def test_lodging_missing_nights_model_error_handled_safely(self):
        """住宿类漏传 nights 触发模型级错误（空 loc），不会抛出 IndexError"""
        raw = make_raw_claim(claim_id="C021")
        del raw["nights"]
        result = audit_raw_claim(raw)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_0"
        assert result.claim_id == "C021"

    @pytest.mark.parametrize("bad_input", [None, [], "bad-json", 12345])
    def test_non_dict_input_never_crashes(self, bad_input: Any):
        """非字典输入（如 None/[]）不崩溃，回退 UNKNOWN-INVALID-CLAIM"""
        result = audit_raw_claim(bad_input)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.claim_id == UNKNOWN_CLAIM_ID
        assert result.alerts[0].rule_id == "RULE_0"

    @pytest.mark.parametrize("bad_claim_id", [None, 123, ["C1"], "", "   "])
    def test_invalid_claim_id_with_validation_error_falls_back(self, bad_claim_id: Any):
        """claim_id 为 None/非字符串/空白且同时报错时，安全回退不二次崩溃"""
        result = audit_raw_claim(make_raw_claim(claim_id=bad_claim_id, amount="bad"))
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.claim_id == UNKNOWN_CLAIM_ID
        assert result.alerts[0].rule_id == "RULE_0"

    @pytest.mark.parametrize(
        "crash_amount",
        [
            True,
            False,
            "NaN",
            float("nan"),
            Decimal("NaN"),
            "1e999999999",
            "10元 20元",
            "1,2,3",
        ],
    )
    def test_crash_amounts_gracefully_return_rule0(self, crash_amount: Any):
        """bool / NaN / 超大指数 / 畸形拼接金额在入口全部平稳转 RULE_0"""
        result = audit_raw_claim(
            make_raw_claim(claim_id="C-CRASH", amount=crash_amount)
        )
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.claim_id == "C-CRASH"
        assert result.alerts[0].rule_id == "RULE_0"

    def test_crash_dates_gracefully_return_rule0(self):
        """混用分隔符与未来日期在入口平稳转 RULE_0"""
        res_mixed = audit_raw_claim(
            make_raw_claim(claim_id="D-MIX", claim_date="2026-12/01")
        )
        assert res_mixed.status == "NEEDS_HUMAN_REVIEW"
        assert res_mixed.alerts[0].rule_id == "RULE_0"

        res_future = audit_raw_claim(
            make_raw_claim(claim_id="D-FUT", claim_date="2099-12-31")
        )
        assert res_future.status == "NEEDS_HUMAN_REVIEW"
        assert res_future.alerts[0].rule_id == "RULE_0"


# ══════════════════════════════════════════════════
# Rule A: 住宿硬超标
# ══════════════════════════════════════════════════


class TestRuleALodgingLimit:
    """Rule A: 住宿上限检查"""

    def test_tier1_exact_600_pass(self):
        """北京 600.00 元/晚 * 1 晚 = 600，恰好不超标 -> PASS"""
        claim = make_claim("A001", city="北京", amount="600")
        assert check_rule_a(claim) is None

    def test_tier1_city_with_shi_suffix_normalized(self):
        """北京市 / 上海市 规范化为一线城市（600/晚），550 元不误杀，600.01 超标"""
        assert check_rule_a(make_claim("A001B", city="北京市", amount="550")) is None
        assert check_rule_a(make_claim("A001C", city="上海市", amount="600")) is None
        alert = check_rule_a(make_claim("A001D", city="北京市", amount="600.01"))
        assert alert is not None
        assert alert.rule_id == "RULE_A"
        assert alert.amount_diff == Decimal("0.01")

    def test_tier1_600_01_alert(self):
        """北京 600.01 元/晚 * 1 晚 = 600.01，超标 0.01 -> ALERT"""
        claim = make_claim("A002", city="北京", amount="600.01")
        alert = check_rule_a(claim)
        assert alert is not None
        assert alert.rule_id == "RULE_A"
        assert alert.amount_diff == Decimal("0.01")

    def test_tier1_multi_night_limit(self):
        """北京 3 晚上限 1800，报 1800.01 -> 超标 0.01"""
        claim = make_claim("A003", city="北京", amount="1800.01", nights=3)
        alert = check_rule_a(claim)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    def test_other_city_exact_400_pass(self):
        """杭州/杭州市 400.00 元/晚 * 1 晚 = 400，恰好不超标 -> PASS"""
        assert check_rule_a(make_claim("A004", city="杭州", amount="400")) is None
        assert check_rule_a(make_claim("A004B", city="杭州市", amount="400")) is None

    def test_other_city_400_01_alert(self):
        """杭州 400.01 元/晚 * 1 晚 = 400.01，超标 0.01 -> ALERT"""
        claim = make_claim("A005", city="杭州", amount="400.01")
        alert = check_rule_a(claim)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    def test_other_city_multi_night_limit(self):
        """成都 2 晚上限 800，报 800 -> PASS；800.01 -> ALERT"""
        assert (
            check_rule_a(make_claim("A006", city="成都", amount="800", nights=2))
            is None
        )
        alert = check_rule_a(make_claim("A007", city="成都", amount="800.01", nights=2))
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    def test_executive_level_exempt_from_staff_lodging_cap(self):
        """预留职级字段：M1 Rule A 仅校验 staff，executive 不触发普通员工上限"""
        claim = make_claim(
            "A007B", employee_level="executive", city="北京", amount="1500"
        )
        assert check_rule_a(claim) is None

    def test_non_lodging_category_no_alert(self):
        """餐饮/交通/其他类不触发 Rule A"""
        for cat in ("transport", "meal", "other"):
            claim = make_claim(f"A00{cat}", category=cat, amount="10000")
            assert check_rule_a(claim) is None, f"{cat} 应不触发 Rule A"

    def test_alert_contains_correct_fields(self):
        """告警包含 rule_id、message、amount_diff、related_claim_ids(tuple)、policy_ref"""
        claim = make_claim("A008", city="上海", amount="601", nights=1)
        alert = check_rule_a(claim)
        assert alert is not None
        assert alert.rule_id == "RULE_A"
        assert "住宿超标" in alert.message
        assert alert.amount_diff == Decimal(1)
        assert alert.related_claim_ids == ("A008",)
        assert "Rule A" in alert.policy_ref


# ══════════════════════════════════════════════════
# Rule B: 跨单拆单规避
# ══════════════════════════════════════════════════


class TestRuleBSplitDetection:
    """Rule B: 拆单规避检查"""

    def _hist(
        self,
        cid: str,
        day_offset: int,
        amount: str,
        merchant: str = "如家酒店",
        reason: str = "出差住宿",
        employee_id: str = "EMP001",
    ) -> ExpenseClaim:
        """构造历史单据：相对基准日 2026-12-01 的偏移"""
        base = date(2026, 12, 1)
        return make_claim(
            claim_id=cid,
            employee_id=employee_id,
            claim_date=base + timedelta(days=day_offset),
            amount=amount,
            merchant=merchant,
            reason=reason,
        )

    def test_same_merchant_3days_total_2000_01_alert(self):
        """同商户，连续 3 天内，合计 2000.01 > 2000 -> ALERT"""
        target = make_claim(
            "B001", claim_date="2026-12-01", amount="1000", merchant="如家"
        )
        hist = [
            self._hist("B002", 1, "500", merchant="如家"),
            self._hist("B003", 2, "500.01", merchant="如家"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.rule_id == "RULE_B"
        assert alert.amount_diff == Decimal("0.01")
        assert set(alert.related_claim_ids) == {"B001", "B002", "B003"}

    def test_same_merchant_normalized_whitespace_and_case(self):
        """商户名去除空白并忽略大小写后归一：'Starbucks ' 与 'star bucks' 识别为同商户"""
        target = make_claim(
            "B004",
            claim_date="2026-12-01",
            amount="1100",
            merchant="Starbucks ",
            reason="事由A",
        )
        hist = [
            self._hist("B005", 1, "1000", merchant="star bucks", reason="事由B"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(100)

    def test_same_reason_3days_total_2000_01_alert(self):
        """同事由（即使不同商户），连续 3 天内合计 2000.01 -> ALERT"""
        target = make_claim(
            "B010",
            claim_date="2026-12-01",
            amount="1000",
            merchant="商户A",
            reason="项目调研",
        )
        hist = [
            self._hist("B011", 1, "500", merchant="商户B", reason="项目调研"),
            self._hist("B012", 2, "500.01", merchant="商户C", reason="项目调研"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    def test_exact_2000_no_alert(self):
        """合计恰好 2000.00 -> 不触发（需严格 > 2000）"""
        target = make_claim("B020", claim_date="2026-12-01", amount="1000")
        hist = [
            self._hist("B021", 1, "500"),
            self._hist("B022", 2, "500"),
        ]
        assert check_rule_b(target, hist) is None

    def test_day_4_out_of_window(self):
        """历史单据在第 4 天（相隔 3 天），不在连续 3 天窗口 -> 不触发"""
        target = make_claim("B030", claim_date="2026-12-01", amount="1000")
        hist = [self._hist("B031", 3, "1100")]
        assert check_rule_b(target, hist) is None

    def test_day_3_in_window(self):
        """历史单据在第 3 天（12-01 ~ 12-03），在 3 天窗口内 -> 触发"""
        target = make_claim("B040", claim_date="2026-12-01", amount="1000")
        hist = [
            self._hist("B041", 2, "500"),
            self._hist("B042", 1, "501"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(1)

    def test_five_day_span_must_not_false_positive(self):
        """回归：12-01(700) + 12-03(700) + 12-05(700) 跨 5 天，任一 3 天窗口仅 1400 -> 绝不误杀"""
        target = make_claim(
            "B045", claim_date="2026-12-03", amount="700", merchant="如家"
        )
        hist = [
            self._hist("B046", 0, "700", merchant="如家"),  # 12-01
            self._hist("B047", 4, "700", merchant="如家"),  # 12-05
        ]
        assert check_rule_b(target, hist) is None

    def test_cross_bucket_merchant_and_reason_must_not_mix(self):
        """回归：同商户(700+700=1400) 与 同事由(700+700=1400) 严禁跨桶混加 -> 绝不误杀"""
        target = make_claim(
            "B048",
            claim_date="2026-12-01",
            amount="700",
            merchant="美团",
            reason="北京出差",
        )
        hist = [
            self._hist("B049A", 0, "700", merchant="美团", reason="上海出差"),
            self._hist("B049B", 0, "700", merchant="滴滴", reason="北京出差"),
        ]
        assert check_rule_b(target, hist) is None

    def test_duplicate_historical_claims_deduplicated(self):
        """回归：重复传入同一历史单 claim_id 必须去重，不能双倍累加误杀"""
        target = make_claim(
            "B049C", claim_date="2026-12-01", amount="800", merchant="美团"
        )
        dup_hist = self._hist("B049D", 1, "700", merchant="美团")
        assert check_rule_b(target, [dup_hist, dup_hist]) is None

    def test_single_claim_over_2000_no_split_alert(self):
        """目标单据金额 2001 > 2000，不属于拆单规避 -> 不触发 Rule B"""
        target = make_claim("B050", claim_date="2026-12-01", amount="2001")
        hist = [self._hist("B051", 1, "100")]
        assert check_rule_b(target, hist) is None

    def test_large_claim_plus_small_not_split(self):
        """2500（单笔大额）+ 100 不会误判为拆单，但在非住宿 audit_claim 层命中分级大额复核"""
        target = make_claim(
            "B055",
            claim_date="2026-12-01",
            amount="2500",
            merchant="某餐饮商户",
            category="meal",
        )
        hist = [
            make_claim(
                "B056",
                claim_date="2026-12-02",
                amount="100",
                merchant="某餐饮商户",
                category="meal",
            )
        ]
        assert check_rule_b(target, hist) is None
        res = audit_claim(target, hist)
        assert res.status == "NEEDS_HUMAN_REVIEW"
        assert len(res.alerts) == 1
        assert res.alerts[0].rule_id == "RULE_B"
        assert res.alerts[0].policy_ref == "POL-1.2"
        assert res.alerts[0].amount_diff == Decimal(500)

    def test_one_history_plus_target_triggers(self):
        """1 笔历史 + 目标单 = 共 2 笔，合计 2100 > 2000 -> 触发"""
        target = make_claim("B060", claim_date="2026-12-01", amount="1500")
        hist = [self._hist("B061", 1, "600")]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(100)
        assert len(alert.related_claim_ids) == 2

    def test_split_two_claims_1200_each_triggers(self):
        """典型一拆二：1200 + 1200 = 2400 > 2000，每笔 <= 2000 -> 必须触发"""
        target = make_claim(
            "B100", claim_date="2026-12-01", amount="1200", merchant="如家酒店"
        )
        hist = [self._hist("B101", 1, "1200", merchant="如家酒店")]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(400)
        assert set(alert.related_claim_ids) == {"B100", "B101"}

    def test_two_related_claims_triggers(self):
        """2 笔历史单据（共 3 笔），合计 > 2000 -> 触发"""
        target = make_claim("B070", claim_date="2026-12-01", amount="800")
        hist = [
            self._hist("B071", 1, "700"),
            self._hist("B072", 2, "600"),
        ]
        assert check_rule_b(target, hist) is not None

    def test_excludes_self_claim_id(self):
        """历史列表包含目标单据自身，应被排除不重复计算"""
        target = make_claim("B080", claim_date="2026-12-01", amount="1000")
        hist = [
            target,
            self._hist("B081", 1, "600"),
            self._hist("B082", 2, "500"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(100)
        assert set(alert.related_claim_ids) == {"B080", "B081", "B082"}

    def test_different_employee_no_alert(self):
        """不同 employee_id 不触发"""
        target = make_claim(
            "B090", employee_id="EMP001", claim_date="2026-12-01", amount="1000"
        )
        hist = [self._hist("B091", 1, "1100", employee_id="EMP002")]
        assert check_rule_b(target, hist) is None


# ══════════════════════════════════════════════════
# 端到端审计流程
# ══════════════════════════════════════════════════


class TestFullAuditFlow:
    """audit_claim / audit_raw_claim 端到端测试"""

    def test_clean_claim_auto_pass(self):
        """合规单据 -> AUTO_PASS"""
        claim = make_claim("F001", city="杭州", amount="300")
        result = audit_claim(claim, [])
        assert result.status == "AUTO_PASS"
        assert result.alerts == ()

    def test_rule_a_only_needs_review(self):
        """仅触发 Rule A -> NEEDS_HUMAN_REVIEW"""
        claim = make_claim("F002", city="北京", amount="601")
        result = audit_claim(claim, [])
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 1
        assert result.alerts[0].rule_id == "RULE_A"

    def test_rule_b_only_needs_review(self):
        """仅触发 Rule B -> NEEDS_HUMAN_REVIEW"""
        target = make_claim(
            "F003", claim_date="2026-12-01", amount="1500", category="meal"
        )
        hist = [
            make_claim("F004", claim_date="2026-12-02", amount="600", category="meal"),
        ]
        result = audit_claim(target, hist)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_B"

    def test_both_rules_triggered(self):
        """同时触发 Rule A + B -> 两条告警"""
        target = make_claim("F005", city="北京", claim_date="2026-12-01", amount="601")
        hist = [
            make_claim(
                "F006",
                city="北京",
                claim_date="2026-12-02",
                amount="800",
                merchant="如家",
            ),
            make_claim(
                "F007",
                city="北京",
                claim_date="2026-12-03",
                amount="700",
                merchant="如家",
            ),
        ]
        result = audit_claim(target, hist)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 2
        assert {a.rule_id for a in result.alerts} == {"RULE_A", "RULE_B"}

    def test_audit_raw_claim_dirty_data_wrapped(self):
        """audit_raw_claim 脏数据被包装为 RULE_0"""
        result = audit_raw_claim(make_raw_claim(claim_id="F007", amount="not-a-number"))
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_0"

    def test_audit_raw_claim_valid_passes_through(self):
        """audit_raw_claim 合法数据正常走 Rule A/B"""
        result = audit_raw_claim(
            make_raw_claim(claim_id="F008", amount="601", city="北京市", nights=1)
        )
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_A"


# ══════════════════════════════════════════════════
# 风险分级自动放行上限测试 (SSOT)
# ══════════════════════════════════════════════════


class TestRiskTieredAutoPassLimits:
    """验证非住宿 2000、普通员工住宿 10000、高管住宿 5000 / 单晚 2000 分级授权红线"""

    def test_staff_lodging_5_nights_3000_smoothly_auto_passes(self):
        """回归：普通员工北京出差 5 晚 × 600 = 3000 元合规长途住宿丝滑 AUTO_PASS"""
        claim = make_claim(
            "LIM-STAFF-1",
            employee_level="staff",
            category="lodging",
            city="北京",
            nights=5,
            amount="3000.00",
        )
        res = audit_claim(claim, [])
        assert res.status == "AUTO_PASS"
        assert res.alerts == ()

    def test_staff_lodging_over_10000_cap_triggers_human_review(self):
        """普通员工住宿未超单晚 600 定额（20 晚 × 550 = 11000），但超 10000 总额天花板 -> 拦截"""
        exact_10k = make_claim(
            "LIM-STAFF-10K",
            employee_level="staff",
            category="lodging",
            city="上海",
            nights=20,
            amount="10000.00",
        )
        assert audit_claim(exact_10k).status == "AUTO_PASS"

        over_10k = make_claim(
            "LIM-STAFF-11K",
            employee_level="staff",
            category="lodging",
            city="上海",
            nights=20,
            amount="11000.00",
        )
        res = audit_claim(over_10k)
        assert res.status == "NEEDS_HUMAN_REVIEW"
        assert len(res.alerts) == 1
        assert res.alerts[0].rule_id == "RULE_A"
        assert res.alerts[0].policy_ref == "POL-2.1"
        assert res.alerts[0].amount_diff == Decimal("1000.00")

    @pytest.mark.parametrize("cat", ["meal", "transport", "other"])
    def test_non_lodging_over_2000_single_claim_intercepted(
        self, cat: Literal["meal", "transport", "other"]
    ):
        """非住宿类恰好 2000 放行，2500 强制命中 POL-1.2 人工复核"""
        ok_claim = make_claim(f"LIM-{cat}-OK", category=cat, amount="2000.00")
        assert audit_claim(ok_claim).status == "AUTO_PASS"

        high_claim = make_claim(f"LIM-{cat}-HIGH", category=cat, amount="2500.00")
        res = audit_claim(high_claim)
        assert res.status == "NEEDS_HUMAN_REVIEW"
        assert res.alerts[0].rule_id == "RULE_B"
        assert res.alerts[0].policy_ref == "POL-1.2"
        assert res.alerts[0].amount_diff == Decimal("500.00")

    def test_executive_lodging_9999_million_and_per_night_over_2000_blocked(self):
        """封死 9999 万高管住宿直通漏洞，同时校验单笔 5000 与单晚 2000 双红线"""
        # 合规高管住宿：2 晚 3600（单晚 1800 <= 2000，总额 <= 5000）
        exec_ok = make_claim(
            "LIM-EXEC-OK",
            employee_level="executive",
            category="lodging",
            city="深圳",
            nights=2,
            amount="3600.00",
        )
        assert audit_claim(exec_ok).status == "AUTO_PASS"

        # 漏洞回归：9999 万高管住宿单必须被拦截
        exec_9999m = make_claim(
            "LIM-EXEC-9999M",
            employee_level="executive",
            category="lodging",
            city="北京",
            nights=1,
            amount="99990000.00",
        )
        res_huge = audit_claim(exec_9999m)
        assert res_huge.status == "NEEDS_HUMAN_REVIEW"
        assert res_huge.alerts[0].rule_id == "RULE_A"
        assert res_huge.alerts[0].policy_ref == "POL-2.1"
        assert res_huge.alerts[0].amount_diff == Decimal("99988000.00")

        # 总额未超 5000，但 1 晚 2500 > 2000/晚 -> 拦截
        exec_per_night = make_claim(
            "LIM-EXEC-NIGHT",
            employee_level="executive",
            category="lodging",
            city="上海",
            nights=1,
            amount="2500.00",
        )
        alert_night = check_auto_pass_limit(exec_per_night)
        assert alert_night is not None
        assert alert_night.policy_ref == "POL-2.1"
        assert alert_night.amount_diff == Decimal("500.00")

        # 单晚未超 2000（3 晚共 5000.01，约 1666.67/晚），但总额超 5000 -> 精确拦截无除不尽误差
        exec_total = make_claim(
            "LIM-EXEC-TOTAL",
            employee_level="executive",
            category="lodging",
            city="广州",
            nights=3,
            amount="5000.01",
        )
        alert_total = check_auto_pass_limit(exec_total)
        assert alert_total is not None
        assert alert_total.amount_diff == Decimal("0.01")

    @pytest.mark.parametrize(
        "bad_val",
        [Decimal(0), Decimal(-10), Decimal("NaN"), Decimal("Infinity"), True, 2000.0],
    )
    def test_auto_pass_limits_rejects_invalid_thresholds(self, bad_val: Any):
        with pytest.raises((TypeError, ValueError)):
            AutoPassLimits(non_lodging_max=bad_val)


# ══════════════════════════════════════════════════
# Decimal 精度回归测试
# ══════════════════════════════════════════════════


class TestDecimalPrecision:
    """防止浮点精度误差的回归测试"""

    def test_decimal_subtraction_no_float_error(self):
        """600.01 - 600.00 = 0.01 精确"""
        assert Decimal("600.01") - Decimal("600.00") == Decimal("0.01")

    def test_2000_01_minus_2000(self):
        """2000.01 - 2000 = 0.01 精确"""
        assert Decimal("2000.01") - Decimal(2000) == Decimal("0.01")

    def test_multi_night_calculation(self):
        """600 * 3 = 1800 精确"""
        assert Decimal(600) * 3 == Decimal(1800)


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
