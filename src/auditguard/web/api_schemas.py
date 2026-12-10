"""
AuditGuard M2 只读 BFF 强类型契约（Pydantic v2）

设计红线：
- 全部模型统一 ``extra="forbid"`` + ``frozen=True``，杜绝前端伪造字段。
- 所有金额字段全链路保持 ``Decimal`` 定点数，仅在 JSON 序列化边界转为
  定点字符串（``MoneyStr``，常规两位小数、历史多位小数原值保留），
  严禁浮点误差与静默舍入。
- ``ClaimSummaryItem`` / ``ClaimDetailResponse`` 中源自报销单快照的字段
  全部为 Optional：M1 历史 JSONL 的 ``AuditDecisionLogEntry`` 不包含
  ``raw_claim``，重建索引时必须允许 ``None`` 而零报错（D3 补充）。
"""

from __future__ import annotations

import unicodedata
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    WithJsonSchema,
    field_validator,
)

from auditguard.audit_log import HumanOverrideRecord, InvalidOverrideReasonError
from auditguard.schemas import LLMUsage

__all__ = [
    "AlertView",
    "AuditEventItem",
    "AuditLogListResponse",
    "AuditResultView",
    "AuditTraceView",
    "AutoPassLimitsView",
    "ClaimAuditRequest",
    "ClaimAuditResponse",
    "ClaimDetailResponse",
    "ClaimListResponse",
    "ClaimOverrideRequest",
    "ClaimOverrideResponse",
    "ClaimSummaryItem",
    "EffectiveStatus",
    "ErrorEnvelope",
    "ErrorResponse",
    "MoneyStr",
    "OverrideDecision",
    "OverrideEffectiveStatus",
    "PolicyClauseResponse",
    "PolicyClauseSummary",
    "PolicyResponse",
    "RelatedClaimDetail",
    "SseAuditStreamEvent",
    "SseCompleteEvent",
    "SseErrorEvent",
    "SseStepUpdateEvent",
    "StepCode",
    "StepStatus",
    "StepTimingItem",
    "SystemPresetItem",
    "SystemPresetsResponse",
    "SystemStatusResponse",
]

_FROZEN_CONFIG = ConfigDict(extra="forbid", frozen=True)


def _serialize_money(value: Decimal) -> str:
    """
    将有限 Decimal 序列化为定点字符串。

    领域金额通常精确到分，常规输出两位小数；但 M1 历史 JSONL 可能包含
    超过两位小数的 ``amount_diff``（``Alert`` 只约束 Decimal，不限位数）。
    此时按原值完整输出（``format(value, "f")``），既不静默四舍五入，
    也不因单条历史数据让整个读接口 500——精度在契约边界守恒。
    """
    if not isinstance(value, Decimal) or not value.is_finite():
        raise ValueError("金额必须为有限 Decimal")
    exponent = value.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -2:
        return format(value, "f")
    return format(value, ".2f")


MoneyStr = Annotated[
    Decimal,
    PlainSerializer(_serialize_money, return_type=str, when_used="json"),
    WithJsonSchema(
        {
            "type": "string",
            "description": (
                "定点金额字符串，常规保留两位小数（如 \"1560.00\"）；"
                "历史数据超过两位小数时按原值输出，绝不四舍五入"
            ),
        },
        mode="serialization",
    ),
]
"""金融金额契约：Python 侧为 Decimal，JSON 侧为两位小数字符串。"""

EffectiveStatus = Literal[
    "AUTO_PASS",
    "NEEDS_HUMAN_REVIEW",
    "OVERRIDDEN_APPROVED",
    "OVERRIDDEN_REJECTED",
]

RuleId = Literal["RULE_0", "RULE_A", "RULE_B", "RULE_C"]


# ──────────────────────────────────────────────
# 统一脱敏错误包
# ──────────────────────────────────────────────


class ErrorEnvelope(BaseModel):
    """统一机器可读错误包（严禁堆栈、绝对路径、SQL 或凭据）。"""

    model_config = _FROZEN_CONFIG

    code: str = Field(..., min_length=1, description="标准机器可读错误码")
    message: str = Field(..., min_length=1, description="面向用户的脱敏说明")
    request_id: str = Field(..., min_length=1, description="请求关联 ID")
    details: dict[str, Any] = Field(
        default_factory=dict, description="结构化安全补充信息（不含敏感原文）"
    )
    retryable: bool = Field(default=False, description="客户端是否可安全重试")


class ErrorResponse(BaseModel):
    """错误响应外层包裹：``{"error": ErrorEnvelope}``。"""

    model_config = _FROZEN_CONFIG

    error: ErrorEnvelope


# ──────────────────────────────────────────────
# 系统状态与演示预设
# ──────────────────────────────────────────────


class AutoPassLimitsView(BaseModel):
    """只读风险分级自动放行阈值（金额字符串化）。"""

    model_config = _FROZEN_CONFIG

    non_lodging_max: MoneyStr
    staff_lodging_max: MoneyStr
    executive_lodging_max: MoneyStr
    executive_lodging_per_night_max: MoneyStr


class SystemStatusResponse(BaseModel):
    """系统健康、模式能力与制度元信息（绝不回传任何 Key 片段）。"""

    model_config = _FROZEN_CONFIG

    service: str
    version: str
    auth_mode: Literal["demo_unauthenticated"]
    default_mode: str
    live_mode_available: bool
    configured_live_model: str
    policy_version: str
    valid_clause_count: int = Field(..., ge=0)
    max_audit_steps: int = Field(..., ge=1)
    confidence_threshold: float = Field(..., ge=0.0, le=1.0)
    auto_pass_limits: AutoPassLimitsView


class SystemPresetItem(BaseModel):
    """评测集同源的一键装填预设用例。"""

    model_config = _FROZEN_CONFIG

    case_id: str
    category_tag: str | None = None
    description: str | None = None
    raw_claim: dict[str, Any] | None = None
    historical_claims: tuple[dict[str, Any], ...] = ()
    expected_status: str | None = None
    expected_policy_refs_required: tuple[str, ...] = ()


class SystemPresetsResponse(BaseModel):
    """预设列表（数据集不可读时安全降级为空列表）。"""

    model_config = _FROZEN_CONFIG

    items: tuple[SystemPresetItem, ...] = ()


# ──────────────────────────────────────────────
# 制度条款
# ──────────────────────────────────────────────


class PolicyClauseSummary(BaseModel):
    """制度条款目录项。"""

    model_config = _FROZEN_CONFIG

    clause_id: str
    chapter: str
    title: str
    line_number: int = Field(..., ge=1)


class PolicyResponse(BaseModel):
    """制度元信息、全文与合法条款目录。"""

    model_config = _FROZEN_CONFIG

    policy_version: str
    clause_count: int = Field(..., ge=0)
    valid_clause_ids: tuple[str, ...] = ()
    clauses: tuple[PolicyClauseSummary, ...] = ()
    raw_text: str


class PolicyClauseResponse(BaseModel):
    """单条制度条款原文切片。"""

    model_config = _FROZEN_CONFIG

    policy_version: str
    clause_id: str
    chapter: str
    title: str
    body_text: str
    line_number: int = Field(..., ge=1)
    is_whitelisted: bool


# ──────────────────────────────────────────────
# 审计结论视图（金额全字符串化）
# ──────────────────────────────────────────────


class AlertView(BaseModel):
    """结构化告警视图（金额字符串化，附可点击条款归一化 ID）。"""

    model_config = _FROZEN_CONFIG

    rule_id: RuleId
    message: str
    amount_diff: MoneyStr
    related_claim_ids: tuple[str, ...] = ()
    policy_ref: str
    canonical_clause_id: str | None = None


class AuditResultView(BaseModel):
    """审计结论视图。"""

    model_config = _FROZEN_CONFIG

    status: Literal["AUTO_PASS", "NEEDS_HUMAN_REVIEW"]
    alerts: tuple[AlertView, ...] = ()
    claim_id: str
    processed_at: datetime


class AuditTraceView(BaseModel):
    """单笔审核可观测性轨迹视图（对齐 AuditExecutionTrace）。"""

    model_config = _FROZEN_CONFIG

    result: AuditResultView
    steps_executed: int = Field(..., ge=1, le=4)
    llm_called: bool
    latency_ms: float = Field(..., ge=0.0)
    llm_usage: LLMUsage | None = None


# ──────────────────────────────────────────────
# 单据读模型（D3：快照字段全部 Optional）
# ──────────────────────────────────────────────


class ClaimSnapshotView(BaseModel):
    """
    源自报销单快照的只读字段。

    M1 的 ``AuditDecisionLogEntry`` 不存储 ``raw_claim``，因此重建索引后
    这些字段可能全部为 ``None``；前端必须按“快照缺失”降级展示。
    """

    model_config = _FROZEN_CONFIG

    raw_claim_snapshot: dict[str, Any] | None = None
    amount: MoneyStr | None = None
    merchant: str | None = None
    reason: str | None = None
    category: str | None = None
    city: str | None = None
    claim_date: date | None = None
    nights: int | None = None
    employee_level: str | None = None


class ClaimSummaryItem(ClaimSnapshotView):
    """待审队列单据摘要。"""

    claim_id: str
    employee_id: str | None = None
    effective_status: EffectiveStatus
    has_system_fallback: bool
    has_infra_llm_error: bool
    rule_ids: tuple[str, ...] = ()
    policy_refs: tuple[str, ...] = ()
    max_amount_diff: MoneyStr | None = None
    event_count: int = Field(..., ge=1)
    first_event_at: datetime | None = None
    last_event_at: datetime | None = None
    etag: str


class ClaimListResponse(BaseModel):
    """分页单据列表。"""

    model_config = _FROZEN_CONFIG

    items: tuple[ClaimSummaryItem, ...] = ()
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1, le=100)
    pending_review_count: int = Field(..., ge=0)


class AuditEventItem(BaseModel):
    """审计黑匣子事件视图（金额字符串化）。"""

    model_config = _FROZEN_CONFIG

    seq: int = Field(..., ge=0)
    event_id: str
    event_type: Literal["AUDIT_DECISION", "HUMAN_OVERRIDE"]
    claim_id: str
    employee_id: str | None = None
    approver_id: str | None = None
    status: str | None = None
    decision: str | None = None
    policy_version: str | None = None
    alerts: tuple[AlertView, ...] = ()
    override_reason: str | None = None
    original_policy_refs: list[str] = Field(default_factory=list)
    claim_reason: str | None = None
    llm_called: bool | None = None
    steps_executed: int | None = None
    latency_ms: float | None = None
    processed_at: datetime | None = None
    decided_at: datetime | None = None
    logged_at: datetime


class AuditLogListResponse(BaseModel):
    """审计事件分页列表。"""

    model_config = _FROZEN_CONFIG

    items: tuple[AuditEventItem, ...] = ()
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1, le=100)
    corrupted_line_count: int = Field(default=0, ge=0)


class RelatedClaimDetail(BaseModel):
    """3 日拆单滑动窗口关联单据明细（金额严格为 Decimal 定点字符串，严禁 float）。"""

    model_config = _FROZEN_CONFIG

    claim_id: str
    employee_id: str
    claim_date: str
    amount: str
    merchant: str
    purpose: str
    category: str
    is_target: bool
    in_triggered_window: bool

    @field_validator("amount", mode="before")
    @classmethod
    def _validate_decimal_money_str(cls, value: Any) -> str:
        if isinstance(value, (bool, float)):
            raise ValueError(  # noqa: TRY004 (Pydantic v2 仅将 ValueError 转为 ValidationError)
                "amount 必须为 Decimal 或定点金额字符串，严禁 float"
            )
        if isinstance(value, Decimal):
            return _serialize_money(value)
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("amount 不能为空白字符串")
            try:
                parsed = Decimal(stripped)
            except InvalidOperation:
                raise ValueError("amount 必须为合法定点金额字符串") from None
            return _serialize_money(parsed)
        raise ValueError("amount 必须为 Decimal 或定点金额字符串")


class ClaimDetailResponse(ClaimSnapshotView):
    """单据全貌：聚合状态 + 初审轨迹 + 特批记录 + 关联拆单明细 + 事件时间线。"""

    claim_id: str
    effective_status: EffectiveStatus
    has_system_fallback: bool
    has_infra_llm_error: bool
    etag: str
    trace: AuditTraceView | None = None
    override_record: HumanOverrideRecord | None = None
    related_claims_detail: list[RelatedClaimDetail] = Field(default_factory=list)
    audit_events: tuple[AuditEventItem, ...] = ()


# ──────────────────────────────────────────────
# 人工特批 / 确认退单（POST /api/v1/claims/{claim_id}/override）
# ──────────────────────────────────────────────

OverrideDecision = Literal["APPROVE", "REJECT"]
OverrideEffectiveStatus = Literal["OVERRIDDEN_APPROVED", "OVERRIDDEN_REJECTED"]


class ClaimOverrideRequest(BaseModel):
    """人工特批 / 确认退单请求体（严格 extra='forbid'，禁止前端传入 decided_at / logged_at）。"""

    model_config = _FROZEN_CONFIG

    approver_id: str = Field(..., min_length=1, description="人工审批人唯一标识")
    decision: OverrideDecision = Field(
        ..., description="人工终审决策：APPROVE(特批放行) / REJECT(确认退单)"
    )
    override_reason: str = Field(
        ...,
        min_length=4,
        description="特批放行或确认退单的实质理由（至少 4 个非空白有效字符，禁控制字符、纯数字或纯标点）",
    )

    @field_validator("approver_id", mode="before")
    @classmethod
    def _validate_approver_id(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("approver_id 必须为字符串")  # noqa: TRY004
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("approver_id 不得包含控制字符")
        stripped = value.strip()
        if not stripped:
            raise ValueError("approver_id 不能为空白字符串")
        return stripped

    @field_validator("override_reason", mode="before")
    @classmethod
    def _validate_override_reason(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise InvalidOverrideReasonError("override_reason 必须为字符串")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise InvalidOverrideReasonError("override_reason 不得包含控制字符")
        stripped = value.strip()
        if sum(1 for ch in stripped if not ch.isspace()) < 4:
            raise InvalidOverrideReasonError(
                "override_reason 至少需要 4 个非空白有效字符"
            )
        if not any(unicodedata.category(ch).startswith("L") for ch in stripped):
            raise InvalidOverrideReasonError(
                "override_reason 必须包含实质文字说明，拒绝纯数字或纯标点符号"
            )
        return stripped


class ClaimOverrideResponse(BaseModel):
    """人工特批 / 确认退单响应体。"""

    model_config = _FROZEN_CONFIG

    claim_id: str
    effective_status: OverrideEffectiveStatus
    etag: str
    idempotency_replayed: bool = False
    override_record: HumanOverrideRecord


# ──────────────────────────────────────────────
# 同步单笔审单（POST /api/v1/claims/audit）
# ──────────────────────────────────────────────

AuditMode = Literal["mock", "live"]
HistorySource = Literal["db_auto", "client_supplied", "none"]
StepCode = Literal[
    "RULE_0",
    "DETERMINISTIC_RULES",
    "RULE_C_LLM",
    "AUDIT_LOG_FSYNC",
]
StepStatus = Literal["RUNNING", "PASSED", "ALERT", "SHORT_CIRCUITED"]


class StepTimingItem(BaseModel):
    """四步流水线单步状态与耗时（与 AuditStepEvent 字段语义完全一致）。"""

    model_config = _FROZEN_CONFIG

    step_index: int = Field(..., ge=1, le=4)
    step_code: StepCode
    status: StepStatus
    latency_ms: float | None = Field(default=None, ge=0.0)
    alerts_count: int | None = Field(default=None, ge=0)
    llm_called: bool | None = None
    summary: str = ""


class ClaimAuditRequest(BaseModel):
    """同步/流式单笔审单请求体（严格 extra='forbid'，拒绝伪造状态或告警字段）。"""

    model_config = _FROZEN_CONFIG

    mode: AuditMode = Field(default="mock", description="审查模式：mock 或 live")
    raw_claim: dict[str, Any] = Field(..., description="原始待审报销单字典")
    historical_claims: list[dict[str, Any]] = Field(
        default_factory=list,
        max_length=50,
        description="客户端手工构造的沙盒历史单列表（最多 50 条）",
    )
    auto_attach_db_history: bool = Field(
        default=True,
        description="当 historical_claims 为空时，是否自动关联同员工 ±2 日已落盘历史单",
    )


class ClaimAuditResponse(BaseModel):
    """同步/流式单笔审单响应体（含攻防转义预览、四步耗时、3 日窗口明细与幂等重放标记）。"""

    model_config = _FROZEN_CONFIG

    claim_record_id: str
    mode: AuditMode
    effective_status: EffectiveStatus
    has_system_fallback: bool
    has_infra_llm_error: bool
    history_source: HistorySource
    queued_for_review: bool
    raw_claim_snapshot: dict[str, Any]
    sanitized_prompt_preview: str | None = None
    trace: AuditTraceView
    step_timings: list[StepTimingItem] = Field(default_factory=list)
    related_claims_detail: list[RelatedClaimDetail] = Field(default_factory=list)
    idempotency_replayed: bool = False


class SseStepUpdateEvent(BaseModel):
    """SSE 帧：step_update（实时推送单步状态与耗时）。"""

    model_config = _FROZEN_CONFIG

    event: Literal["step_update"] = "step_update"
    data: StepTimingItem


class SseCompleteEvent(BaseModel):
    """SSE 帧：complete（审单完成，携带完整 ClaimAuditResponse）。"""

    model_config = _FROZEN_CONFIG

    event: Literal["complete"] = "complete"
    data: ClaimAuditResponse


class SseErrorEvent(BaseModel):
    """SSE 帧：error（流内超时或系统故障，携带脱敏 ErrorResponse）。"""

    model_config = _FROZEN_CONFIG

    event: Literal["error"] = "error"
    data: ErrorResponse


SseAuditStreamEvent = Annotated[
    SseStepUpdateEvent | SseCompleteEvent | SseErrorEvent,
    Field(discriminator="event"),
]
