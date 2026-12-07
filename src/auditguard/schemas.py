"""
AuditGuard 核心数据契约模块 (Pydantic v2)

仅定义纯数据契约模型（ExpenseClaim、Alert、AuditResult）与 Rule 0 入口清洗/校验器，
不包含任何业务规则判定或审计编排逻辑。
"""

from __future__ import annotations

import math
import re
import unicodedata
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
    model_validator,
)

# ──────────────────────────────────────────────
# 契约校验常量
# ──────────────────────────────────────────────

MAX_CLAIM_AMOUNT = Decimal(100000000)
MAX_LODGING_NIGHTS = 365
MIN_CLAIM_DATE = date(2000, 1, 1)

# 严格金额格式：首部可选 ¥/￥，尾部可选 元，中间为标准数字或标准千分位格式
_AMOUNT_PATTERN = re.compile(
    r"^(?:(?P<sign1>-)\s*[¥￥]?|[¥￥]\s*(?P<sign2>-)?)?"
    r"\s*(?P<num>(?:[1-9]\d{0,2}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*元?$"
)
# 严格日期格式：使用反向引用 \2 强制前后分隔符一致，兼容单位数月/日
_DATE_SEP_PATTERN = re.compile(r"^(\d{4})([-/])(\d{1,2})\2(\d{1,2})$")
_DATE_CN_PATTERN = re.compile(r"^(\d{4})年(\d{1,2})月(\d{1,2})日$")


# ──────────────────────────────────────────────
# Rule 0 入口清洗与校验辅助函数
# ──────────────────────────────────────────────

def _clean_amount(value: Any) -> Decimal:
    """
    严格清洗并校验金额：
    - 拒绝 bool、NaN、Infinity 及科学计数法
    - 仅允许首部可选 ¥/￥、尾部可选 元、中间为标准数字或标准千分位格式
    - 要求 0 < amount <= 100,000,000 且最多 2 位小数（精确到分）
    """
    if isinstance(value, bool):
        raise ValueError("金额不能为布尔值")  # noqa: TRY004 (Pydantic v2 仅将 ValueError 转为 ValidationError)

    if isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"金额必须为有限数值，当前: {value!r}")
        try:
            dec = Decimal(str(value))
        except InvalidOperation as exc:
            raise ValueError(f"无法解析金额: {value!r}") from exc
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"金额必须为有限数值，当前: {value!r}")
        dec = value
    elif isinstance(value, str):
        s = value.strip()
        match = _AMOUNT_PATTERN.match(s)
        if not match:
            raise ValueError(f"无法解析金额: {value!r}")
        sign = "-" if (match.group("sign1") or match.group("sign2")) else ""
        num_str = match.group("num").replace(",", "")
        try:
            dec = Decimal(f"{sign}{num_str}")
        except InvalidOperation as exc:
            raise ValueError(f"无法解析金额: {value!r}") from exc
    else:
        raise ValueError(f"不支持的金额类型: {type(value).__name__}")  # noqa: TRY004

    if not dec.is_finite():
        raise ValueError(f"金额必须为有限数值，当前: {value!r}")
    if dec <= 0:
        raise ValueError(f"金额必须大于 0，当前: {dec}")
    if dec > MAX_CLAIM_AMOUNT:
        raise ValueError(f"金额超过上限 {MAX_CLAIM_AMOUNT}，当前: {dec}")

    exponent = dec.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -2:
        raise ValueError(f"金额最多保留 2 位小数（精确到分），当前: {value!r}")

    return dec


def _parse_date(value: Any) -> date:
    """
    严格解析日期：
    - 优先识别 datetime（提取 .date()）再识别 date
    - 接受 YYYY-M-D / YYYY-MM-DD、YYYY/M/D / YYYY/MM/DD（分隔符必须一致）、YYYY年M月D日
    - 拒绝 MM/DD/YYYY、DD-MM-YYYY、混用分隔符等非法格式
    - 拦截早于 2000-01-01 或晚于今天的异常日期
    """
    parsed: date
    if isinstance(value, datetime):
        parsed = value.date()
    elif isinstance(value, date):
        parsed = value
    elif isinstance(value, str):
        s = value.strip()
        sep_match = _DATE_SEP_PATTERN.match(s)
        if sep_match:
            try:
                parsed = date(
                    int(sep_match.group(1)),
                    int(sep_match.group(3)),
                    int(sep_match.group(4)),
                )
            except ValueError as exc:
                raise ValueError(f"无效日期: {value!r}") from exc
        else:
            cn_match = _DATE_CN_PATTERN.match(s)
            if cn_match:
                try:
                    parsed = date(
                        int(cn_match.group(1)),
                        int(cn_match.group(2)),
                        int(cn_match.group(3)),
                    )
                except ValueError as exc:
                    raise ValueError(f"无效日期: {value!r}") from exc
            else:
                raise ValueError(
                    f"不支持的日期格式: {value!r}。"
                    "仅接受 YYYY-MM-DD、YYYY/MM/DD、YYYY年MM月DD日"
                )
    else:
        raise ValueError(f"不支持的日期类型: {type(value).__name__}")  # noqa: TRY004

    today = date.today()
    if parsed < MIN_CLAIM_DATE:
        raise ValueError(
            f"日期不能早于 {MIN_CLAIM_DATE.isoformat()}，当前: {parsed.isoformat()}"
        )
    if parsed > today:
        raise ValueError(
            f"日期不能晚于今天 ({today.isoformat()})，当前: {parsed.isoformat()}"
        )
    return parsed


# ──────────────────────────────────────────────
# 领域契约模型
# ──────────────────────────────────────────────

class ExpenseClaim(BaseModel):
    """报销单输入契约"""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        extra="ignore",
    )

    claim_id: str = Field(..., min_length=1, description="报销单号，如 EXP-2026-001")
    employee_id: str = Field(..., min_length=1, description="员工工号")
    employee_level: Literal["staff", "executive"] = Field(
        default="staff",
        description="员工职级（M1 Rule A 仅校验 staff 住宿标准）",
    )
    amount: Annotated[Decimal, Field(..., gt=0, description="报销金额（元）")]
    claim_date: Annotated[date, Field(..., description="报销发生日期")]
    reason: str = Field(..., min_length=1, description="报销事由")
    merchant: str = Field(..., min_length=1, description="商户名称")
    category: Literal["lodging", "transport", "meal", "other"] = Field(
        ..., description="报销类别"
    )
    city: str = Field(..., min_length=1, description="发生城市")
    nights: int | None = Field(
        default=None,
        ge=0,
        description="住宿晚数（住宿类必填 1-365；非住宿类允许 None 或 0）",
    )

    @field_validator("amount", mode="before")
    @classmethod
    def _clean_amount_field(cls, v: Any) -> Decimal:
        return _clean_amount(v)

    @field_validator("claim_date", mode="before")
    @classmethod
    def _clean_date_field(cls, v: Any) -> date:
        return _parse_date(v)

    @field_validator("nights", mode="before")
    @classmethod
    def _reject_bool_nights(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("nights 不能为布尔值")  # noqa: TRY004
        return v

    @model_validator(mode="after")
    def _validate_lodging_nights(self) -> ExpenseClaim:
        if self.category == "lodging" and (
            self.nights is None or not (1 <= self.nights <= MAX_LODGING_NIGHTS)
        ):
            raise ValueError(
                f"住宿类报销必须显式传入 nights，且范围在 1-{MAX_LODGING_NIGHTS} 之间"
            )
        return self


class Alert(BaseModel):
    """不可变结构化告警"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: Literal["RULE_0", "RULE_A", "RULE_B", "RULE_C"]
    message: str
    amount_diff: Decimal = Field(..., description="超标/超额金额差值")
    related_claim_ids: tuple[str, ...] = Field(
        default=(), description="关联单号（不可变元组）"
    )
    policy_ref: str = Field(..., description="制度条款引用")


class AuditResult(BaseModel):
    """不可变审计结论契约"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["AUTO_PASS", "NEEDS_HUMAN_REVIEW"]
    alerts: tuple[Alert, ...] = Field(default=())
    claim_id: str
    processed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _ensure_utc_datetime(value: Any) -> datetime:
    """强校验时间戳必须携带时区，并统一归一化为 UTC 时区"""
    if isinstance(value, str):
        s = value.strip()
        try:
            parsed = datetime.fromisoformat(s)
        except ValueError as exc:
            raise ValueError(f"无效的 ISO 时间戳格式: {value!r}") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError(f"不支持的时间戳类型: {type(value).__name__}")  # noqa: TRY004

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("时间戳必须包含显式时区信息（拒绝 naive datetime）")
    return parsed.astimezone(UTC)


def _validate_strict_non_neg_int(value: Any, field_name: str) -> int:
    """强校验非负整数（拒绝 bool、浮点数与字符串强转）"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} 必须为非负整数")  # noqa: TRY004
    if value < 0:
        raise ValueError(f"{field_name} 不能为负数，当前: {value}")
    return value


def _validate_strict_non_neg_float(value: Any, field_name: str) -> float:
    """强校验非负有限浮点数（拒绝 bool、NaN、Inf 与字符串强转）"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} 必须为非负有限数值")  # noqa: TRY004
    val = float(value)
    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"{field_name} 不能为 NaN 或 Inf，当前: {value!r}")
    if val < 0.0:
        raise ValueError(f"{field_name} 不能为负数，当前: {val}")
    return val


class LLMUsage(BaseModel):
    """不可变大模型单次调用 Token 与前缀缓存用量契约"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt_tokens: int = Field(default=0, ge=0, description="输入 Prompt 总 Token 数")
    completion_tokens: int = Field(
        default=0, ge=0, description="输出 Completion Token 数"
    )
    total_tokens: int = Field(default=0, ge=0, description="总消耗 Token 数")
    prompt_cache_hit_tokens: int = Field(
        default=0, ge=0, description="Prompt 前缀缓存命中 Token 数"
    )
    prompt_cache_miss_tokens: int = Field(
        default=0, ge=0, description="Prompt 前缀缓存未命中 Token 数"
    )

    @field_validator(
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "prompt_cache_hit_tokens",
        "prompt_cache_miss_tokens",
        mode="before",
    )
    @classmethod
    def _validate_token_counts(cls, v: Any, info: Any) -> int:
        return _validate_strict_non_neg_int(v, str(info.field_name))


class AuditExecutionTrace(BaseModel):
    """单次报销单审核端到端可观测性追踪契约（不可变）"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    result: AuditResult
    steps_executed: int = Field(
        ..., ge=1, le=4, description="单张报销单实际执行步数（硬上限 ≤ 4）"
    )
    llm_called: StrictBool = Field(
        ..., description="本单审查是否实际发起了大模型调用"
    )
    latency_ms: float = Field(..., ge=0.0, description="端到端审核耗时（毫秒）")
    llm_usage: LLMUsage | None = Field(
        default=None, description="大模型调用 Token 与缓存用量（未调用或无返回时为 None）"
    )

    @field_validator("steps_executed", mode="before")
    @classmethod
    def _reject_bool_trace_steps(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("steps_executed 不能为布尔值")  # noqa: TRY004
        return v

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _validate_trace_latency(cls, v: Any) -> float:
        return _validate_strict_non_neg_float(v, "latency_ms")


class RuleCViolation(BaseModel):
    """Rule C 大模型识别的单条违规命中项"""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    policy_ref: str = Field(..., min_length=1, description="精确命中的制度条款编号，如 POL-3.1")
    reason: str = Field(..., min_length=1, description="具体违规事实与判定依据（非空白）")


class RuleCReviewOutput(BaseModel):
    """Rule C 大模型 JSON 结构化审查输出契约"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    is_compliant: StrictBool = Field(
        ..., description="语义审查是否完全合规（严格 bool，拒绝字符串/整数强转）"
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="模型判定置信度 [0.0, 1.0]")
    violations: tuple[RuleCViolation, ...] = Field(
        default=(), description="命中的违规明细元组"
    )

    @field_validator("confidence", mode="before")
    @classmethod
    def _validate_strict_confidence(cls, v: Any) -> float:
        if isinstance(v, bool):
            raise ValueError("confidence 不能为布尔值")  # noqa: TRY004
        if not isinstance(v, (int, float)):
            raise ValueError(  # noqa: TRY004
                f"confidence 必须为有限数值，当前类型: {type(v).__name__}"
            )
        val = float(v)
        if math.isnan(val) or math.isinf(val):
            raise ValueError(f"confidence 不能为 NaN 或 Inf，当前: {v!r}")
        return val


class AuditDecisionLogEntry(BaseModel):
    """系统自动初审审计日志条目（Append-only JSONL 事件）"""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    event_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    event_type: Literal["AUDIT_DECISION"] = "AUDIT_DECISION"
    claim_id: str = Field(..., min_length=1, description="报销单号")
    employee_id: str | None = Field(
        default=None, description="提报员工工号（可安全提取时记录，用于防自审自批）"
    )
    status: Literal["AUTO_PASS", "NEEDS_HUMAN_REVIEW"]
    alerts: tuple[Alert, ...] = Field(default=())
    policy_version: str = Field(
        default="policy_v1", min_length=1, description="生效制度版本号"
    )
    llm_called: StrictBool = Field(..., description="本单审查是否实际发起了大模型调用")
    steps_executed: int = Field(
        ..., ge=1, le=4, description="单张报销单实际执行步数（硬上限 ≤ 4）"
    )
    latency_ms: float | None = Field(
        default=None,
        ge=0.0,
        description="单次审核端到端耗时（毫秒，历史日志缺省为 None）",
    )
    llm_usage: LLMUsage | None = Field(
        default=None,
        description="大模型调用 Token 用量统计（未调用或历史日志缺省为 None）",
    )
    processed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    logged_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("employee_id", mode="before")
    @classmethod
    def _normalize_optional_employee_id(cls, v: Any) -> str | None:
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, str):
            raise ValueError("employee_id 必须为字符串或 None")  # noqa: TRY004
        stripped = v.strip()
        return stripped if stripped else None

    @field_validator("steps_executed", mode="before")
    @classmethod
    def _reject_bool_steps(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("steps_executed 不能为布尔值")  # noqa: TRY004
        return v

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _validate_optional_latency(cls, v: Any) -> float | None:
        if v is None:
            return None
        return _validate_strict_non_neg_float(v, "latency_ms")

    @field_validator("processed_at", "logged_at", mode="before")
    @classmethod
    def _validate_utc_timestamps(cls, v: Any) -> datetime:
        return _ensure_utc_datetime(v)


class HumanOverrideRecord(BaseModel):
    """NEEDS_HUMAN_REVIEW 人工复核/特批留痕契约（不可抵赖审计记录）"""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    event_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    event_type: Literal["HUMAN_OVERRIDE"] = "HUMAN_OVERRIDE"
    claim_id: str = Field(..., min_length=1, description="关联报销单号")
    approver_id: str = Field(..., min_length=1, description="人工审批人唯一标识")
    decision: Literal["APPROVE", "REJECT"] = Field(
        ..., description="人工终审决策：APPROVE(特批放行) / REJECT(确认退单)"
    )
    override_reason: str = Field(
        ...,
        min_length=4,
        description="特批放行或确认退单的实质理由（至少 4 字符，禁纯数字或纯标点）",
    )
    original_status: Literal["NEEDS_HUMAN_REVIEW"] = "NEEDS_HUMAN_REVIEW"
    original_policy_refs: tuple[str, ...] = Field(
        default=(), description="被人工复核覆盖的原告警条款引用快照"
    )
    decided_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC 人工审批业务时间戳",
    )
    logged_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="服务端写入日志的不可控 UTC 时间戳",
    )

    @field_validator("override_reason", mode="after")
    @classmethod
    def _reject_numeric_or_punct_only_reason(cls, v: str) -> str:
        if not any(unicodedata.category(ch).startswith("L") for ch in v):
            raise ValueError("override_reason 必须包含实质文字说明，拒绝纯数字或纯标点符号")
        return v

    @field_validator("decided_at", "logged_at", mode="before")
    @classmethod
    def _validate_override_timestamps_utc(cls, v: Any) -> datetime:
        return _ensure_utc_datetime(v)
