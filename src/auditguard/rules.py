"""
AuditGuard 确定性规则引擎（对外公开 API，金额规则唯一事实来源 SSOT）

单向依赖 auditguard.schemas，提供：
- AutoPassLimits: 风险分级单笔自动放行上限配置（冻结不可变）
- check_rule_a: Rule A 普通员工住宿单晚定额检查
- check_rule_b: Rule B 连续 3 日跨单拆单规避检查
- check_auto_pass_limit: 风险分级自动放行单笔/高管单晚阈值检查
- audit_claim: 对已校验 ExpenseClaim 执行完整确定性审计
- audit_raw_claim: 统一容错入口，含 Rule 0 脏数据清洗与防崩溃保护
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from typing import Any

from pydantic import ValidationError

from auditguard.schemas import (
    Alert,
    AuditResult,
    ExpenseClaim,
)

__all__ = [
    "DEFAULT_AUTO_PASS_LIMITS",
    "Alert",
    "AuditResult",
    "AutoPassLimits",
    "ExpenseClaim",
    "audit_claim",
    "audit_raw_claim",
    "check_auto_pass_limit",
    "check_rule_a",
    "check_rule_b",
]

# ──────────────────────────────────────────────
# 确定性风控规则常量与风险分级授权阈值（SSOT）
# ──────────────────────────────────────────────

TIER1_CITIES = frozenset({"北京", "上海", "广州", "深圳"})
LODGING_LIMIT_TIER1 = Decimal("600.00")
LODGING_LIMIT_OTHER = Decimal("400.00")
SPLIT_THRESHOLD = Decimal("2000.00")
UNKNOWN_CLAIM_ID = "UNKNOWN-INVALID-CLAIM"


@dataclass(frozen=True)
class AutoPassLimits:
    """
    风险分级单笔自动放行上限配置（SSOT）：
    - non_lodging_max: 非住宿类单笔免审上限（默认 2000.00 元，超额触发 POL-1.2 人工复核）
    - staff_lodging_max: 普通员工住宿单笔免审总额上限（默认 10000.00 元，兼顾多晚正常出差）
    - executive_lodging_max: 高管住宿单笔免审总额上限（默认 5000.00 元）
    - executive_lodging_per_night_max: 高管住宿折合单晚免审上限（默认 2000.00 元/晚）
    """

    non_lodging_max: Decimal = Decimal("2000.00")
    staff_lodging_max: Decimal = Decimal("10000.00")
    executive_lodging_max: Decimal = Decimal("5000.00")
    executive_lodging_per_night_max: Decimal = Decimal("2000.00")

    def __post_init__(self) -> None:
        for field_name in (
            "non_lodging_max",
            "staff_lodging_max",
            "executive_lodging_max",
            "executive_lodging_per_night_max",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, Decimal):
                raise TypeError(f"{field_name} 必须为 Decimal 类型")
            if not val.is_finite() or val <= 0:
                raise ValueError(
                    f"{field_name} 必须为大于 0 的有限 Decimal，当前: {val!r}"
                )


DEFAULT_AUTO_PASS_LIMITS = AutoPassLimits()


# ──────────────────────────────────────────────
# 内部辅助函数
# ──────────────────────────────────────────────


def _normalize_city(city: str) -> str:
    """规范化城市名：去除首尾空白并去掉末尾“市”（兼容“北京市”/“上海市”）"""
    normalized = city.strip()
    if normalized.endswith("市") and len(normalized) > 1:
        normalized = normalized[:-1]
    return normalized


def _normalize_merchant(merchant: str) -> str:
    """规范化商户名：去除全部空白字符并转小写"""
    return re.sub(r"\s+", "", merchant).lower()


def _extract_safe_claim_id(raw_data: Any) -> str:
    """安全提取 claim_id：非字典、None、非字符串或空白串时统一回退"""
    if not isinstance(raw_data, dict):
        return UNKNOWN_CLAIM_ID
    raw_id = raw_data.get("claim_id")
    if isinstance(raw_id, str) and raw_id.strip():
        return raw_id.strip()
    return UNKNOWN_CLAIM_ID


def _format_validation_errors(exc: ValidationError) -> str:
    """安全格式化 Pydantic ValidationError，兼容模型级错误（空 loc）"""
    parts: list[str] = []
    for err in exc.errors():
        loc = err.get("loc", ())
        field_name = ".".join(str(part) for part in loc) if loc else "__root__"
        parts.append(f"{field_name}: {err.get('msg', '校验失败')}")
    return "; ".join(parts) if parts else str(exc)


def _make_rule0_result(message: str, claim_id: str) -> AuditResult:
    """构造 Rule 0 脏数据拦截结论"""
    alert = Alert(
        rule_id="RULE_0",
        message=message,
        amount_diff=Decimal(0),
        related_claim_ids=(),
        policy_ref="Rule 0: 脏数据与契约校验",
    )
    return AuditResult(
        status="NEEDS_HUMAN_REVIEW",
        alerts=(alert,),
        claim_id=claim_id,
    )


# ──────────────────────────────────────────────
# 确定性规则实现
# ──────────────────────────────────────────────


def check_rule_a(claim: ExpenseClaim) -> Alert | None:
    """
    Rule A: 住宿硬超标检查
    - M1 仅校验普通员工（employee_level == "staff"）住宿类报销单晚定额
    - 规范化城市名（去除末尾“市”）：一线城市（北上广深）600 元/晚，其他城市 400 元/晚
    - 超额返回含精确 amount_diff 的 Alert
    """
    if claim.category != "lodging":
        return None
    if claim.employee_level != "staff":
        return None
    if claim.nights is None:
        return None

    normalized_city = _normalize_city(claim.city)
    limit_per_night = (
        LODGING_LIMIT_TIER1 if normalized_city in TIER1_CITIES else LODGING_LIMIT_OTHER
    )
    total_limit = limit_per_night * claim.nights

    if claim.amount > total_limit:
        return Alert(
            rule_id="RULE_A",
            message=(
                f"住宿超标：{claim.city} 住宿上限 {limit_per_night} 元/晚 "
                f"× {claim.nights} 晚 = {total_limit} 元，实报 {claim.amount} 元"
            ),
            amount_diff=claim.amount - total_limit,
            related_claim_ids=(claim.claim_id,),
            policy_ref="Rule A: 住宿/交通硬超标",
        )
    return None


def check_rule_b(
    target_claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim],
) -> Alert | None:
    """
    Rule B: 跨单拆单规避审批检查
    1. 按 claim_id 对 historical_claims 去重并排除 target_claim 自身
    2. 将“同商户”（去空格小写规范化）与“同事由”拆为两个独立桶，严禁跨桶混加
    3. 在每个桶内分别检查包含 target_claim.claim_date (T) 的 3 个连续 3 天滑动窗口：
       [T-2, T]、[T-1, T+1]、[T, T+2]
    4. 仅当单个 3 天窗口内单笔均 <= 2000、总笔数 >= 2 且合计 > 2000 时触发告警
    """
    if target_claim.amount > SPLIT_THRESHOLD:
        return None

    seen_ids: set[str] = {target_claim.claim_id}
    unique_history: list[ExpenseClaim] = []
    for hist in historical_claims:
        if hist.claim_id in seen_ids:
            continue
        seen_ids.add(hist.claim_id)
        if hist.employee_id != target_claim.employee_id:
            continue
        if hist.amount > SPLIT_THRESHOLD:
            continue
        unique_history.append(hist)

    if not unique_history:
        return None

    target_merchant = _normalize_merchant(target_claim.merchant)
    merchant_bucket = [
        h for h in unique_history if _normalize_merchant(h.merchant) == target_merchant
    ]
    reason_bucket = [h for h in unique_history if h.reason == target_claim.reason]

    t_date = target_claim.claim_date
    windows = (
        (t_date - timedelta(days=2), t_date),
        (t_date - timedelta(days=1), t_date + timedelta(days=1)),
        (t_date, t_date + timedelta(days=2)),
    )

    best_match: tuple[Decimal, int, str, list[ExpenseClaim]] | None = None

    for bucket_label, bucket in (
        ("同商户", merchant_bucket),
        ("同事由", reason_bucket),
    ):
        if not bucket:
            continue
        for win_start, win_end in windows:
            window_claims = [
                target_claim,
                *(h for h in bucket if win_start <= h.claim_date <= win_end),
            ]
            if len(window_claims) < 2:
                continue
            total_amount = sum((c.amount for c in window_claims), Decimal(0))
            if total_amount <= SPLIT_THRESHOLD:
                continue
            candidate = (total_amount, len(window_claims), bucket_label, window_claims)
            if best_match is None or (candidate[0], candidate[1]) > (
                best_match[0],
                best_match[1],
            ):
                best_match = candidate

    if best_match is None:
        return None

    total_amount, _, bucket_label, matched_claims = best_match
    return Alert(
        rule_id="RULE_B",
        message=(
            f"疑似拆单规避：{target_claim.employee_id} 在连续 3 日内{bucket_label} "
            f"合并总额 {total_amount} 元 > 2000 元（关联 {len(matched_claims)} 笔："
            f"{', '.join(f'{c.claim_id}={c.amount}元' for c in matched_claims)}）"
        ),
        amount_diff=total_amount - SPLIT_THRESHOLD,
        related_claim_ids=tuple(c.claim_id for c in matched_claims),
        policy_ref="Rule B: 跨单拆单规避审批",
    )


def check_auto_pass_limit(
    claim: ExpenseClaim,
    limits: AutoPassLimits = DEFAULT_AUTO_PASS_LIMITS,
) -> Alert | None:
    """
    风险分级单笔自动放行上限检查（SSOT）：
    1. 非住宿类（category != "lodging"）：单笔 > non_lodging_max (2000) -> RULE_B / POL-1.2
    2. 普通员工住宿（lodging + staff）：单笔 > staff_lodging_max (10000) -> RULE_A / POL-2.1
    3. 高管住宿（lodging + executive）：单笔 > executive_lodging_max (5000)
       或 折合单晚 amount / nights > executive_lodging_per_night_max (2000) -> RULE_A / POL-2.1
    """
    if not isinstance(limits, AutoPassLimits):
        raise TypeError("limits 必须为 AutoPassLimits 实例")

    if claim.category != "lodging":
        if claim.amount > limits.non_lodging_max:
            return Alert(
                rule_id="RULE_B",
                message=(
                    f"非住宿单笔大额复核：{claim.category} 类实报 {claim.amount} 元 "
                    f"> 自动放行上限 {limits.non_lodging_max} 元，须转人工复核"
                ),
                amount_diff=claim.amount - limits.non_lodging_max,
                related_claim_ids=(claim.claim_id,),
                policy_ref="POL-1.2",
            )
        return None

    if claim.employee_level == "staff":
        if claim.amount > limits.staff_lodging_max:
            return Alert(
                rule_id="RULE_A",
                message=(
                    f"普通员工住宿单笔总额超自动放行上限：实报 {claim.amount} 元 "
                    f"> 免审天花板 {limits.staff_lodging_max} 元，须转人工复核"
                ),
                amount_diff=claim.amount - limits.staff_lodging_max,
                related_claim_ids=(claim.claim_id,),
                policy_ref="POL-2.1",
            )
        return None

    # executive lodging：同时校验单笔总额上限与单晚均价上限（乘法等价比较避免除不尽精度损失）
    nights = claim.nights or 1
    per_night_total_cap = limits.executive_lodging_per_night_max * nights
    exceeds_total = claim.amount > limits.executive_lodging_max
    exceeds_per_night = claim.amount > per_night_total_cap

    if exceeds_total or exceeds_per_night:
        effective_cap = min(limits.executive_lodging_max, per_night_total_cap)
        reasons: list[str] = []
        if exceeds_total:
            reasons.append(
                f"单笔总额 {claim.amount} 元 > 高管单笔上限 {limits.executive_lodging_max} 元"
            )
        if exceeds_per_night:
            reasons.append(
                f"{nights} 晚合计 {claim.amount} 元折合单晚超过 {limits.executive_lodging_per_night_max} 元/晚"
            )
        return Alert(
            rule_id="RULE_A",
            message=f"高管住宿大额复核：{'；'.join(reasons)}，须转人工复核",
            amount_diff=claim.amount - effective_cap,
            related_claim_ids=(claim.claim_id,),
            policy_ref="POL-2.1",
        )

    return None


# ──────────────────────────────────────────────
# 审计编排入口
# ──────────────────────────────────────────────


def audit_claim(
    claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim] | None = None,
    limits: AutoPassLimits = DEFAULT_AUTO_PASS_LIMITS,
) -> AuditResult:
    """
    对已校验通过的 ExpenseClaim 执行确定性规则审计（Rule A + Rule B + 风险分级上限）
    不包含 Rule 0 脏数据清洗，适用于已知合法数据的批量复核
    """
    if not isinstance(limits, AutoPassLimits):
        raise TypeError("limits 必须为 AutoPassLimits 实例")

    history = historical_claims or []
    alerts: list[Alert] = []

    alert_a = check_rule_a(claim)
    if alert_a:
        alerts.append(alert_a)

    alert_b = check_rule_b(claim, history)
    if alert_b:
        alerts.append(alert_b)

    alert_limit = check_auto_pass_limit(claim, limits=limits)
    if alert_limit:
        alerts.append(alert_limit)

    status = "AUTO_PASS" if not alerts else "NEEDS_HUMAN_REVIEW"
    return AuditResult(
        status=status,
        alerts=tuple(alerts),
        claim_id=claim.claim_id,
    )


def audit_raw_claim(
    raw_data: Any,
    historical_claims: list[ExpenseClaim] | None = None,
    limits: AutoPassLimits = DEFAULT_AUTO_PASS_LIMITS,
) -> AuditResult:
    """
    统一审计入口：先做入口防御与 Rule 0 校验，任何异常脏数据均平稳转为
    NEEDS_HUMAN_REVIEW + RULE_0，绝不向外抛出未捕获异常。
    """
    if not isinstance(limits, AutoPassLimits):
        raise TypeError("limits 必须为 AutoPassLimits 实例")

    if not isinstance(raw_data, dict):
        return _make_rule0_result(
            message=f"原始报销单必须为字典类型，当前: {type(raw_data).__name__}",
            claim_id=UNKNOWN_CLAIM_ID,
        )

    try:
        claim = ExpenseClaim.model_validate(raw_data)
    except ValidationError as exc:
        return _make_rule0_result(
            message=_format_validation_errors(exc),
            claim_id=_extract_safe_claim_id(raw_data),
        )
    except (ValueError, TypeError, ArithmeticError) as exc:
        return _make_rule0_result(
            message=f"数据清洗异常: {exc}",
            claim_id=_extract_safe_claim_id(raw_data),
        )

    return audit_claim(claim, historical_claims, limits=limits)
