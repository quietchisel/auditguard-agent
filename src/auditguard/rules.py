"""
AuditGuard 确定性规则引擎（对外公开 API）

提供：
- check_rule_a: Rule A 住宿硬超标检查
- check_rule_b: Rule B 跨单拆单规避检查
- audit_claim: 对已校验 ExpenseClaim 执行全量审计
- audit_raw_claim: 统一入口，含 Rule 0 脏数据清洗与容错
"""

from __future__ import annotations

from auditguard.schemas import (
    Alert,
    AuditResult,
    ExpenseClaim,
    _check_rule_a,
    _check_rule_b,
    audit_raw_claim,
)

__all__ = [
    "Alert",
    "AuditResult",
    "ExpenseClaim",
    "audit_claim",
    "audit_raw_claim",
    "check_rule_a",
    "check_rule_b",
]


def check_rule_a(claim: ExpenseClaim) -> Alert | None:
    """
    Rule A: 住宿硬超标检查
    一线城市（北上广深）600 元/晚，其他城市 400 元/晚
    超额返回含 amount_diff 的 Alert
    """
    return _check_rule_a(claim)


def check_rule_b(
    target_claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim],
) -> Alert | None:
    """
    Rule B: 跨单拆单规避审批检查
    同一员工、连续 3 自然日内（abs(days) <= 2）、同一商户或同一事由
    单笔 <= 2000、关联单据 >= 2 笔、合并总额 > 2000 时触发
    """
    return _check_rule_b(target_claim, historical_claims)


def audit_claim(
    claim: ExpenseClaim,
    historical_claims: list[ExpenseClaim] | None = None,
) -> AuditResult:
    """
    对已校验通过的 ExpenseClaim 执行确定性规则审计 (Rule A + B)
    不包含 Rule 0 脏数据清洗，适用于已知合法数据的批量复核
    """
    historical_claims = historical_claims or []
    alerts: list[Alert] = []

    alert_a = check_rule_a(claim)
    if alert_a:
        alerts.append(alert_a)

    alert_b = check_rule_b(claim, historical_claims)
    if alert_b:
        alerts.append(alert_b)

    status = "AUTO_PASS" if not alerts else "NEEDS_HUMAN_REVIEW"
    return AuditResult(
        status=status,
        alerts=alerts,
        claim_id=claim.claim_id,
    )


# 统一入口函数已在 schemas.py 中定义并导出
# from auditguard.schemas import audit_raw_claim
