"""
AuditGuard 确定性规则单元测试 (pytest)

覆盖：
- 正常单通过
- 脏格式金额/日期清洗
- 字段缺失/非法值校验
- Rule A 临界值（600.00 vs 600.01、一线/非一线、多晚数）
- Rule B 临界值（恰好 3 天 vs 第 4 天、恰好 2000 vs 2000.01、单笔超线不触发、关联笔数不足不触发）
"""

from __future__ import annotations

from datetime import date, timedelta
from decimal import Decimal

import pytest

from auditguard.rules import (
    audit_claim,
    check_rule_a,
    check_rule_b,
)
from auditguard.schemas import (
    ExpenseClaim,
    audit_raw_claim,
)

# ══════════════════════════════════════════════════
# Fixtures & Helpers
# ══════════════════════════════════════════════════

def make_claim(
    claim_id: str,
    employee_id: str = "EMP001",
    amount: str | Decimal = "500",
    claim_date: str | date = "2026-12-01",
    reason: str = "出差住宿",
    merchant: str = "如家酒店",
    category: str = "lodging",
    city: str = "北京",
    nights: int = 1,
) -> ExpenseClaim:
    """快速构造合法 ExpenseClaim"""
    return ExpenseClaim(
        claim_id=claim_id,
        employee_id=employee_id,
        amount=amount,
        claim_date=claim_date,
        reason=reason,
        merchant=merchant,
        category=category,
        city=city,
        nights=nights,
    )


# ══════════════════════════════════════════════════
# Rule 0: 脏数据清洗与契约校验
# ══════════════════════════════════════════════════

class TestRule0DirtyDataCleaning:
    """Rule 0: 金额/日期脏格式清洗"""

    def test_amount_with_currency_symbol_and_comma(self):
        """¥1,200.50元 -> 1200.50"""
        claim = make_claim("C001", amount="¥1,200.50元")
        assert claim.amount == Decimal("1200.50")

    def test_amount_with_yen_symbol_only(self):
        """￥2000 -> 2000"""
        claim = make_claim("C002", amount="￥2000")
        assert claim.amount == Decimal(2000)

    def test_amount_with_spaces_and_comma(self):
        """  2,000.00  -> 2000.00"""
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

    def test_reject_mm_dd_yyyy(self):
        """12/03/2026 应拒绝"""
        with pytest.raises(Exception) as exc:
            make_claim("C009", claim_date="12/03/2026")
        assert "不支持的日期格式" in str(exc.value)

    def test_reject_dd_mm_yyyy(self):
        """03-12-2026 应拒绝"""
        with pytest.raises(Exception) as exc:
            make_claim("C010", claim_date="03-12-2026")
        assert "不支持的日期格式" in str(exc.value)


class TestRule0ValidationErrors:
    """Rule 0: 缺失字段、非法值校验"""

    def test_missing_employee_id(self):
        """缺失 employee_id -> ValidationError"""
        with pytest.raises(Exception) as exc:
            ExpenseClaim.model_validate({
                "claim_id": "C011",
                "amount": "500",
                "claim_date": "2026-12-01",
                "reason": "出差",
                "merchant": "酒店",
                "category": "lodging",
                "city": "北京",
            })
        assert "employee_id" in str(exc.value)

    def test_missing_amount(self):
        """缺失 amount -> ValidationError"""
        with pytest.raises(Exception) as exc:
            ExpenseClaim.model_validate({
                "claim_id": "C012",
                "employee_id": "EMP001",
                "claim_date": "2026-12-01",
                "reason": "出差",
                "merchant": "酒店",
                "category": "lodging",
                "city": "北京",
            })
        assert "amount" in str(exc.value)

    def test_missing_claim_date(self):
        """缺失 claim_date -> ValidationError"""
        with pytest.raises(Exception) as exc:
            ExpenseClaim.model_validate({
                "claim_id": "C013",
                "employee_id": "EMP001",
                "amount": "500",
                "reason": "出差",
                "merchant": "酒店",
                "category": "lodging",
                "city": "北京",
            })
        assert "claim_date" in str(exc.value)

    def test_missing_reason(self):
        """缺失 reason -> ValidationError"""
        with pytest.raises(Exception) as exc:
            ExpenseClaim.model_validate({
                "claim_id": "C014",
                "employee_id": "EMP001",
                "amount": "500",
                "claim_date": "2026-12-01",
                "merchant": "酒店",
                "category": "lodging",
                "city": "北京",
            })
        assert "reason" in str(exc.value)

    def test_amount_zero_raises(self):
        """amount <= 0 -> ValidationError"""
        with pytest.raises(Exception) as exc:
            make_claim("C015", amount="0")
        assert "金额必须大于 0" in str(exc.value)

    def test_amount_negative_raises(self):
        """amount < 0 -> ValidationError"""
        with pytest.raises(Exception) as exc:
            make_claim("C016", amount="-100")
        assert "金额必须大于 0" in str(exc.value)

    def test_lodging_nights_zero_raises(self):
        """住宿类 nights < 1 -> ValidationError"""
        with pytest.raises(Exception) as exc:
            make_claim("C017", category="lodging", nights=0)
        # Pydantic v2 的标准错误消息
        assert "greater than or equal to 1" in str(exc.value) or "nights 必须 >= 1" in str(exc.value)

    def test_invalid_category_raises(self):
        """非法 category -> ValidationError"""
        with pytest.raises(Exception) as exc:
            make_claim("C018", category="invalid")
        assert "category" in str(exc.value).lower()


class TestRule0AuditRawClaimErrorHandling:
    """audit_raw_claim: ValidationError 时返回 NEEDS_HUMAN_REVIEW + RULE_0"""

    def test_invalid_amount_returns_rule0_alert(self):
        """非法金额被包装为 RULE_0 告警"""
        result = audit_raw_claim({
            "claim_id": "C019",
            "employee_id": "EMP001",
            "amount": "invalid",
            "claim_date": "2026-12-01",
            "reason": "出差",
            "merchant": "酒店",
            "category": "lodging",
            "city": "北京",
        })
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 1
        assert result.alerts[0].rule_id == "RULE_0"
        assert result.claim_id == "C019"

    def test_missing_field_returns_rule0_alert(self):
        """缺字段被包装为 RULE_0 告警"""
        result = audit_raw_claim({
            "claim_id": "C020",
            "employee_id": "EMP001",
            "amount": "500",
            # 缺 claim_date
            "reason": "出差",
            "merchant": "酒店",
            "category": "lodging",
            "city": "北京",
        })
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_0"


# ══════════════════════════════════════════════════
# Rule A: 住宿硬超标
# ══════════════════════════════════════════════════

class TestRuleALodgingLimit:
    """Rule A: 住宿上限检查"""

    # ---- 一线城市 600/晚 ----

    def test_tier1_exact_600_pass(self):
        """北京 600.00 元/晚 * 1 晚 = 600，恰好不超标 -> PASS"""
        claim = make_claim("A001", city="北京", amount="600")
        alert = check_rule_a(claim)
        assert alert is None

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

    # ---- 非一线城市 400/晚 ----

    def test_other_city_exact_400_pass(self):
        """杭州 400.00 元/晚 * 1 晚 = 400，恰好不超标 -> PASS"""
        claim = make_claim("A004", city="杭州", amount="400")
        alert = check_rule_a(claim)
        assert alert is None

    def test_other_city_400_01_alert(self):
        """杭州 400.01 元/晚 * 1 晚 = 400.01，超标 0.01 -> ALERT"""
        claim = make_claim("A005", city="杭州", amount="400.01")
        alert = check_rule_a(claim)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    def test_other_city_multi_night_limit(self):
        """成都 2 晚上限 800，报 800 -> PASS；800.01 -> ALERT"""
        claim = make_claim("A006", city="成都", amount="800", nights=2)
        assert check_rule_a(claim) is None
        claim2 = make_claim("A007", city="成都", amount="800.01", nights=2)
        alert = check_rule_a(claim2)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    # ---- 非住宿类别不触发 ----

    def test_non_lodging_category_no_alert(self):
        """餐饮/交通类不触发 Rule A"""
        for cat in ["transport", "meal", "other"]:
            claim = make_claim(f"A00{cat}", category=cat, amount="10000")
            assert check_rule_a(claim) is None, f"{cat} 应不触发 Rule A"

    # ---- 结构化告警字段 ----

    def test_alert_contains_correct_fields(self):
        """告警包含 rule_id、message、amount_diff、related_claim_ids、policy_ref"""
        claim = make_claim("A008", city="上海", amount="601", nights=1)
        alert = check_rule_a(claim)
        assert alert.rule_id == "RULE_A"
        assert "住宿超标" in alert.message
        assert alert.amount_diff == Decimal(1)
        assert alert.related_claim_ids == ["A008"]
        assert "Rule A" in alert.policy_ref


# ══════════════════════════════════════════════════
# Rule B: 跨单拆单规避
# ══════════════════════════════════════════════════

class TestRuleBSplitDetection:
    """Rule B: 拆单规避检查"""

    def _hist(self, cid: str, day_offset: int, amount: str, merchant: str = "如家酒店", reason: str = "出差住宿") -> ExpenseClaim:
        """构造历史单据：相对基准日 2026-12-01 的偏移"""
        base = date(2026, 12, 1)
        return make_claim(
            claim_id=cid,
            claim_date=base + timedelta(days=day_offset),
            amount=amount,
            merchant=merchant,
            reason=reason,
        )

    # ---- 核心触发条件 ----

    def test_same_merchant_3days_total_2000_01_alert(self):
        """同商户，3 天内（第1、2、3天），合计 2000.01 > 2000 -> ALERT"""
        target = make_claim("B001", claim_date="2026-12-01", amount="1000", merchant="如家")
        hist = [
            self._hist("B002", 1, "500", merchant="如家"),   # 12-02
            self._hist("B003", 2, "500.01", merchant="如家"), # 12-03
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.rule_id == "RULE_B"
        assert alert.amount_diff == Decimal("0.01")
        assert set(alert.related_claim_ids) == {"B001", "B002", "B003"}

    def test_same_reason_3days_total_2000_01_alert(self):
        """同事由，3 天内，合计 2000.01 -> ALERT"""
        target = make_claim("B010", claim_date="2026-12-01", amount="1000", reason="项目调研")
        hist = [
            self._hist("B011", 1, "500", reason="项目调研"),
            self._hist("B012", 2, "500.01", reason="项目调研"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal("0.01")

    # ---- 临界值：恰好 2000 不触发 ----

    def test_exact_2000_no_alert(self):
        """合计恰好 2000.00 -> 不触发（需严格 > 2000）"""
        target = make_claim("B020", claim_date="2026-12-01", amount="1000")
        hist = [
            self._hist("B021", 1, "500"),
            self._hist("B022", 2, "500"),
        ]
        alert = check_rule_b(target, hist)
        assert alert is None

    # ---- 临界值：第 4 天不在窗口内 ----

    def test_day_4_out_of_window(self):
        """历史单据在第 4 天（day_diff=3），不在 3 天窗口 -> 不触发"""
        target = make_claim("B030", claim_date="2026-12-01", amount="1000")
        hist = [
            self._hist("B031", 3, "1100"),  # 12-04，day_diff=3 > 2
        ]
        alert = check_rule_b(target, hist)
        assert alert is None

    def test_day_3_in_window(self):
        """历史单据在第 3 天（day_diff=2），在窗口内 -> 触发（需 2 笔历史单据）"""
        target = make_claim("B040", claim_date="2026-12-01", amount="1000")
        hist = [
            self._hist("B041", 2, "500"),   # 12-03
            self._hist("B042", 1, "501"),   # 12-02
        ]  # 共 3 笔，合计 2001
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(1)

    # ---- 单笔已超 2000 不触发拆单规则 ----

    def test_single_claim_over_2000_no_split_alert(self):
        """目标单据金额 2001 > 2000，不属于拆单规避 -> 不触发 Rule B"""
        target = make_claim("B050", claim_date="2026-12-01", amount="2001")
        hist = [self._hist("B051", 1, "100")]
        alert = check_rule_b(target, hist)
        assert alert is None

    def test_large_claim_plus_small_not_split(self):
        """2500（单笔大额）+ 100 不会误判为拆单，因为大额单 > 2000"""
        target = make_claim("B055", claim_date="2026-12-01", amount="2500", merchant="某商户")
        hist = [self._hist("B056", 1, "100", merchant="某商户")]
        alert = check_rule_b(target, hist)
        assert alert is None, "单笔超 2000 的不应触发拆单告警"

    # ---- 关联单据总数 ≥ 2 笔（含目标）触发 ----

    def test_one_history_plus_target_triggers(self):
        """1 笔历史 + 目标单 = 共 2 笔，合计 2100 > 2000 -> 触发（一拆二典型场景）"""
        target = make_claim("B060", claim_date="2026-12-01", amount="1500")
        hist = [self._hist("B061", 1, "600")]  # 共 2 笔，合计 2100
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(100)
        assert len(alert.related_claim_ids) == 2

    def test_split_two_claims_1200_each_triggers(self):
        """典型一拆二：1200 + 1200 = 2400 > 2000，每笔 ≤ 2000 -> 必须触发"""
        target = make_claim("B100", claim_date="2026-12-01", amount="1200", merchant="如家酒店")
        hist = [self._hist("B101", 1, "1200", merchant="如家酒店")]  # 12-02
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
        ]  # 共 3 笔，合计 2100
        alert = check_rule_b(target, hist)
        assert alert is not None

    # ---- 排除自身 claim_id ----

    def test_excludes_self_claim_id(self):
        """历史列表包含目标单据自身，应被排除不重复计算"""
        target = make_claim("B080", claim_date="2026-12-01", amount="1000")
        hist = [
            target,  # 自身，应被排除
            self._hist("B081", 1, "600"),
            self._hist("B082", 2, "500"),
        ]  # 有效历史 2 笔 + target = 3 笔，合计 2100
        alert = check_rule_b(target, hist)
        assert alert is not None
        assert alert.amount_diff == Decimal(100)
        assert "B080" in alert.related_claim_ids
        assert "B081" in alert.related_claim_ids
        assert "B082" in alert.related_claim_ids

    # ---- 不同员工不触发 ----

    def test_different_employee_no_alert(self):
        """不同 employee_id 不触发"""
        target = make_claim("B090", employee_id="EMP001", claim_date="2026-12-01", amount="1000")
        hist = [self._hist("B091", 1, "1100")]
        hist[0].employee_id = "EMP002"
        alert = check_rule_b(target, hist)
        assert alert is None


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
        assert result.alerts == []

    def test_rule_a_only_needs_review(self):
        """仅触发 Rule A -> NEEDS_HUMAN_REVIEW"""
        claim = make_claim("F002", city="北京", amount="601")
        result = audit_claim(claim, [])
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 1
        assert result.alerts[0].rule_id == "RULE_A"

    def test_rule_b_only_needs_review(self):
        """仅触发 Rule B -> NEEDS_HUMAN_REVIEW"""
        # 使用非住宿类别避免触发 Rule A，1 笔历史单据 + 目标 = 2 笔
        target = make_claim("F003", claim_date="2026-12-01", amount="1500", category="meal")
        hist = [
            make_claim("F004", claim_date="2026-12-02", amount="600", category="meal"),
        ]  # 共 2 笔，合计 2100
        result = audit_claim(target, hist)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_B"

    def test_both_rules_triggered(self):
        """同时触发 Rule A + B -> 两条告警"""
        target = make_claim("F005", city="北京", claim_date="2026-12-01", amount="601")
        hist = [
            make_claim("F006", city="北京", claim_date="2026-12-02", amount="800", merchant="如家"),
            make_claim("F007", city="北京", claim_date="2026-12-03", amount="700", merchant="如家"),
        ]  # 共 3 笔，合计 2101
        result = audit_claim(target, hist)
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert len(result.alerts) == 2
        rule_ids = {a.rule_id for a in result.alerts}
        assert rule_ids == {"RULE_A", "RULE_B"}

    def test_audit_raw_claim_dirty_data_wrapped(self):
        """audit_raw_claim 脏数据被包装为 RULE_0"""
        result = audit_raw_claim({
            "claim_id": "F007",
            "employee_id": "EMP001",
            "amount": "not-a-number",
            "claim_date": "2026-12-01",
            "reason": "出差",
            "merchant": "酒店",
            "category": "lodging",
            "city": "北京",
        })
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_0"

    def test_audit_raw_claim_valid_passes_through(self):
        """audit_raw_claim 合法数据正常走 Rule A/B"""
        result = audit_raw_claim({
            "claim_id": "F008",
            "employee_id": "EMP001",
            "amount": "601",
            "claim_date": "2026-12-01",
            "reason": "出差住宿",
            "merchant": "如家",
            "category": "lodging",
            "city": "北京",
        })
        assert result.status == "NEEDS_HUMAN_REVIEW"
        assert result.alerts[0].rule_id == "RULE_A"


# ══════════════════════════════════════════════════
# Decimal 精度回归测试
# ══════════════════════════════════════════════════

class TestDecimalPrecision:
    """防止浮点精度误差的回归测试"""

    def test_decimal_subtraction_no_float_error(self):
        """600.01 - 600.00 = 0.01 精确"""
        diff = Decimal("600.01") - Decimal("600.00")
        assert diff == Decimal("0.01")

    def test_2000_01_minus_2000(self):
        """2000.01 - 2000 = 0.01 精确"""
        diff = Decimal("2000.01") - Decimal(2000)
        assert diff == Decimal("0.01")

    def test_multi_night_calculation(self):
        """600 * 3 = 1800 精确"""
        total = Decimal(600) * 3
        assert total == Decimal(1800)


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])