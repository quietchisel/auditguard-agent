"""
AuditGuard 核心数据契约模块 (Pydantic v2)

定义报销单输入契约 ExpenseClaim 与审计结论契约 AuditResult，
包含 Rule 0 脏数据清洗逻辑。
"""

from __future__ import annotations

import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import (
    BaseModel,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

# ──────────────────────────────────────────────
# 常量与辅助函数
# ──────────────────────────────────────────────

TIER1_CITIES = {"北京", "上海", "广州", "深圳"}
LODGING_LIMIT_TIER1 = Decimal("600.00")
LODGING_LIMIT_OTHER = Decimal("400.00")
SPLIT_THRESHOLD = Decimal("2000.00")


def _clean_amount(value: Any) -> Decimal:
    """
    清洗金额字符串，兼容：
    - "¥1,200.50元"、"￥1,200.50"、"1,200.50"
    - "2000"、"  2000.00  "
    返回 Decimal，金额必须 > 0
    """
    if isinstance(value, (int, float, Decimal)):
        dec = Decimal(str(value))
    elif isinstance(value, str):
        # 移除货币符号、逗号、空格、中文"元"
        cleaned = re.sub(r"[¥￥\s,元]", "", value.strip())
        try:
            dec = Decimal(cleaned)
        except InvalidOperation as e:
            raise ValueError(f"无法解析金额: {value!r}") from e
    else:
        raise ValueError(f"不支持的金额类型: {type(value)}")

    if dec <= 0:
        raise ValueError(f"金额必须大于 0，当前: {dec}")
    return dec


def _parse_date(value: Any) -> date:
    """
    严格解析日期，仅接受无歧义格式：
    - YYYY-MM-DD (2026-12-03)
    - YYYY/MM/DD (2026/12/03)
    - YYYY年MM月DD日 (2026年12月03日)
    拒绝 MM/DD/YYYY、DD-MM-YYYY 等易混淆格式
    """
    if isinstance(value, date):
        return value
    if isinstance(value, datetime):
        return value.date()

    if not isinstance(value, str):
        raise ValueError(f"不支持的日期类型: {type(value)}")

    s = value.strip()

    # YYYY-MM-DD 或 YYYY/MM/DD
    m = re.match(r"^(\d{4})[-/](\d{2})[-/](\d{2})$", s)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError as e:
            raise ValueError(f"无效日期: {value!r}") from e

    # YYYY年MM月DD日
    m = re.match(r"^(\d{4})年(\d{2})月(\d{2})日$", s)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError as e:
            raise ValueError(f"无效日期: {value!r}") from e

    raise ValueError(
        f"不支持的日期格式: {value!r}。"
        "仅接受 YYYY-MM-DD、YYYY/MM/DD、YYYY年MM月DD日"
    )


# ──────────────────────────────────────────────
# 领域模型
# ──────────────────────────────────────────────

class ExpenseClaim(BaseModel):
    """
    报销单输入契约
    """
    model_config = {
        "str_strip_whitespace": True,
        "validate_assignment": True,
        "extra": "forbid",
    }

    claim_id: str = Field(..., description="报销单号，如 EXP-2026-001")
    employee_id: str = Field(..., min_length=1, description="员工工号")
    amount: Annotated[Decimal, Field(..., gt=0, description="报销金额（元）")]
    claim_date: Annotated[date, Field(..., description="报销发生日期")]
    reason: str = Field(..., min_length=1, description="报销事由")
    merchant: str = Field(..., min_length=1, description="商户名称")
    category: Literal["lodging", "transport", "meal", "other"] = Field(
        ..., description="报销类别"
    )
    city: str = Field(..., min_length=1, description="发生城市")
    nights: int = Field(default=1, ge=1, description="住宿晚数（住宿类必填，默认 1）")

    # ──────────────────
    # 字段级清洗
    # ──────────────────

    @field_validator("amount", mode="before")
    @classmethod
    def _clean_amount_field(cls, v: Any) -> Decimal:
        return _clean_amount(v)

    @field_validator("claim_date", mode="before")
    @classmethod
    def _clean_date_field(cls, v: Any) -> date:
        return _parse_date(v)

    # ──────────────────
    # 模型级校验
    # ──────────────────

    @model_validator(mode="after")
    def _validate_lodging_nights(self) -> ExpenseClaim:
        if self.category == "lodging" and self.nights < 1:
            raise ValueError("住宿类报销的 nights 必须 >= 1")
        return self


class Alert(BaseModel):
    """结构化告警"""
    model_config = {"extra": "forbid"}

    rule_id: Literal["RULE_0", "RULE_A", "RULE_B"]
    message: str
    amount_diff: Decimal = Field(..., description="超标/超额金额差值")
    related_claim_ids: list[str] = Field(default_factory=list, description="关联单号")
    policy_ref: str = Field(..., description="制度条款引用")


class AuditResult(BaseModel):
    """审计结论契约"""
    model_config = {"extra": "forbid"}

    status: Literal["AUTO_PASS", "NEEDS_HUMAN_REVIEW"]
    alerts: list[Alert] = Field(default_factory=list)
    claim_id: str
    processed_at: datetime = Field(default_factory=datetime.now)


# ──────────────────────────────────────────────
# 统一入口函数
# ──────────────────────────────────────────────

def audit_raw_claim(
    raw_data: dict[str, Any],
    historical_claims: list[ExpenseClaim] | None = None,
) -> AuditResult:
    """
    统一审计入口：尝试校验原始字典，失败时自动包装为 NEEDS_HUMAN_REVIEW + RULE_0 告警
    """
    historical_claims = historical_claims or []

    try:
        claim = ExpenseClaim.model_validate(raw_data)
    except ValidationError as e:
        # 提取首个错误信息
        err_msgs = [f"{err['loc'][-1]}: {err['msg']}" for err in e.errors()]
        alert = Alert(
            rule_id="RULE_0",
            message="; ".join(err_msgs),
            amount_diff=Decimal(0),
            related_claim_ids=[],
            policy_ref="Rule 0: 脏数据与契约校验",
        )
        return AuditResult(
            status="NEEDS_HUMAN_REVIEW",
            alerts=[alert],
            claim_id=raw_data.get("claim_id", f"UNKNOWN-{uuid4().hex[:8]}"),
        )

    # 校验通过，执行确定性规则
    return _audit_validated_claim(claim, historical_claims)


def _audit_validated_claim(
    claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim],
) -> AuditResult:
    """对已校验通过的 ExpenseClaim 执行 Rule A / B"""
    alerts: list[Alert] = []

    # Rule A: 住宿硬超标
    alert_a = _check_rule_a(claim)
    if alert_a:
        alerts.append(alert_a)

    # Rule B: 跨单拆单规避审批
    alert_b = _check_rule_b(claim, historical_claims)
    if alert_b:
        alerts.append(alert_b)

    status = "AUTO_PASS" if not alerts else "NEEDS_HUMAN_REVIEW"
    return AuditResult(
        status=status,
        alerts=alerts,
        claim_id=claim.claim_id,
    )


# ──────────────────────────────────────────────
# 规则实现（内部函数，供测试直接调用）
# ──────────────────────────────────────────────

def _check_rule_a(claim: ExpenseClaim) -> Alert | None:
    """Rule A: 住宿硬超标"""
    if claim.category != "lodging":
        return None

    limit_per_night = (
        LODGING_LIMIT_TIER1 if claim.city in TIER1_CITIES else LODGING_LIMIT_OTHER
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
            related_claim_ids=[claim.claim_id],
            policy_ref="Rule A: 住宿/交通硬超标",
        )
    return None


def _check_rule_b(
    target_claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim],
) -> Alert | None:
    """
    Rule B: 跨单拆单规避审批
    条件：同一员工、连续 3 自然日内（abs(days) <= 2）、同一商户或同一事由
    触发：关联单据总数（含目标单据）≥ 2 笔、每笔金额均 ≤ 2000、合并总额 > 2000
    """
    # 目标单据金额必须 ≤ 2000，否则不属于拆单规避
    if target_claim.amount > SPLIT_THRESHOLD:
        return None

    related: list[ExpenseClaim] = []
    for hist in historical_claims:
        if hist.claim_id == target_claim.claim_id:
            continue  # 排除自身
        if hist.employee_id != target_claim.employee_id:
            continue
        # 连续 3 自然日：abs((hist.claim_date - target_claim.claim_date).days) <= 2
        day_diff = abs((hist.claim_date - target_claim.claim_date).days)
        if day_diff > 2:
            continue
        # 同一商户 或 同一事由
        if hist.merchant != target_claim.merchant and hist.reason != target_claim.reason:
            continue
        # 历史单据金额也必须 ≤ 2000
        if hist.amount > SPLIT_THRESHOLD:
            continue
        related.append(hist)

    # 包含目标单据在内，关联单据总数 ≥ 2 笔（即历史匹配 ≥ 1 笔）
    if len(related) < 1:
        return None

    # 再次确认所有关联单据（含目标）金额均 ≤ 2000
    all_claims = [target_claim] + related
    if any(c.amount > SPLIT_THRESHOLD for c in all_claims):
        return None

    total_amount = sum(c.amount for c in all_claims)
    if total_amount <= SPLIT_THRESHOLD:
        return None

    related_ids = [c.claim_id for c in related]
    return Alert(
        rule_id="RULE_B",
        message=(
            f"疑似拆单规避：{target_claim.employee_id} 在 3 日内同商户/事由 "
            f"合并总额 {total_amount} 元 > 2000 元（关联 {len(all_claims)} 笔："
            f"{', '.join(f'{c.claim_id}={c.amount}元' for c in all_claims)}）"
        ),
        amount_diff=total_amount - SPLIT_THRESHOLD,
        related_claim_ids=[target_claim.claim_id] + related_ids,
        policy_ref="Rule B: 跨单拆单规避审批",
    )