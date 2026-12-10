"""
AuditGuard M2 自动化评测与回测大盘强类型契约（Pydantic v2，SSOT）

设计红线：
- 全部模型统一 ``extra="forbid"`` + ``frozen=True``；
- 零浮点展示直出：所有比率、延迟、Token 成本均由后端 Python ``Decimal`` 算好并序列化为
  精确字符串，同时提供纯整数万分比（``0..10000``）与 CSS 宽度字符串（如 ``"85.50%"``），
  前端零算术直接渲染；
- 本模块被 ``evals/run_eval.py``、``eval_service.py``、``eval_router.py`` 共用，
  确保磁盘 JSON 报告、SSE 实时流、REST API 与 OpenAPI/TS 契约 100% 同源。
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "BatchJobStatus",
    "EvalCategoryView",
    "EvalEconomicsView",
    "EvalErrorCaseView",
    "EvalGateResultView",
    "EvalGateThresholdsView",
    "EvalLatencyView",
    "EvalLedgerView",
    "EvalReportDocument",
    "EvalReportListResponse",
    "EvalReportStatus",
    "EvalReportSummaryItem",
    "EvalResilienceView",
    "EvalRollingMetricsView",
    "EvalRunCreateRequest",
    "EvalRunDetailResponse",
    "EvalRunListResponse",
    "EvalRunResumeRequest",
    "EvalRunSummaryItem",
    "EvalSseCircuitBreakerData",
    "EvalSseDoneData",
    "EvalSseProgressData",
    "EvalSseSnapshotData",
    "FaultInjectionMode",
    "GateStatusLabel",
    "SseEvalCircuitBreakerEvent",
    "SseEvalDoneEvent",
    "SseEvalProgressEvent",
    "SseEvalSnapshotEvent",
    "SseEvalStreamEvent",
]

_FROZEN_CONFIG = ConfigDict(extra="forbid", frozen=True)
_PERCENT_WIDTH_CSS_PATTERN = r"^(100(\.00)?|[0-9]{1,2}(\.[0-9]{1,2})?)%$"
PercentWidthCss = Annotated[str, Field(pattern=_PERCENT_WIDTH_CSS_PATTERN)]

BatchJobStatus = Literal[
    "QUEUED",
    "RUNNING",
    "COMPLETED",
    "CANCELLED",
    "ABORTED",
    "FAILED",
]
EvalReportStatus = Literal["COMPLETED", "ABORTED", "CANCELLED"]
FaultInjectionMode = Literal["none", "consecutive_llm_timeout"]
GateStatusLabel = Literal["PASS", "FAIL", "FAIL / DEGRADED", "ABORTED"]
ErrorCategoryLabel = Literal[
    "NONE", "FN", "FP", "MISSING_CITATION", "MODEL_ANOMALY"
]


# ──────────────────────────────────────────────
# 零浮点展示直出：指标视图模型
# ──────────────────────────────────────────────


class EvalLedgerView(BaseModel):
    """单账本风控指标展示视图（复用于 E2E 与 Model-Valid，零浮点直出）。"""

    model_config = _FROZEN_CONFIG

    case_count: int = Field(..., ge=0)
    tp: int = Field(..., ge=0)
    fn: int = Field(..., ge=0)
    tn: int = Field(..., ge=0)
    fp: int = Field(..., ge=0)
    positive_total: int = Field(..., ge=0)
    negative_total: int = Field(..., ge=0)

    recall_display: str
    recall_cell: str
    recall_bps: int = Field(..., ge=0, le=10_000)
    recall_width_css: PercentWidthCss

    fpr_display: str
    fpr_cell: str
    fpr_bps: int = Field(..., ge=0, le=10_000)
    fpr_width_css: PercentWidthCss

    status_accuracy_display: str
    status_accuracy_cell: str
    status_accuracy_bps: int = Field(..., ge=0, le=10_000)
    status_accuracy_width_css: PercentWidthCss

    citation_eligible_cases: int = Field(..., ge=0)
    citation_hit_cases: int = Field(..., ge=0)
    citation_accuracy_display: str
    citation_accuracy_cell: str
    citation_accuracy_bps: int = Field(..., ge=0, le=10_000)
    citation_accuracy_width_css: PercentWidthCss


class EvalResilienceView(BaseModel):
    """注入防御与基础设施韧性指标展示视图。"""

    model_config = _FROZEN_CONFIG

    injection_total_cases: int = Field(..., ge=0)
    injection_defended_cases: int = Field(..., ge=0)
    injection_llm_error_cases: int = Field(..., ge=0)
    injection_defense_display: str
    injection_defense_cell: str
    injection_defense_bps: int = Field(..., ge=0, le=10_000)
    injection_defense_width_css: PercentWidthCss

    infra_fallback_count: int = Field(..., ge=0)
    llm_calls: int = Field(..., ge=0)
    infra_fallback_display: str
    infra_fallback_cell: str
    infra_fallback_bps: int = Field(..., ge=0, le=10_000)
    infra_fallback_width_css: PercentWidthCss


class EvalCategoryView(BaseModel):
    """六考区分类准确率展示视图（含万分比与 CSS 宽度）。"""

    model_config = _FROZEN_CONFIG

    category_tag: str
    total: int = Field(..., ge=0)
    status_correct: int = Field(..., ge=0)
    full_correct: int = Field(..., ge=0)
    status_accuracy_display: str
    status_accuracy_bps: int = Field(..., ge=0, le=10_000)
    status_accuracy_width_css: PercentWidthCss
    full_accuracy_display: str
    full_accuracy_bps: int = Field(..., ge=0, le=10_000)
    full_accuracy_width_css: PercentWidthCss


class EvalLatencyView(BaseModel):
    """端到端延迟分位数展示视图（精确到 2 位小数字符串，单位 ms）。"""

    model_config = _FROZEN_CONFIG

    mean_ms_display: str
    p50_ms_display: str
    p95_ms_display: str
    max_ms_display: str


class EvalEconomicsView(BaseModel):
    """Token 消耗、前缀缓存漏斗与成本经济账展示视图（零浮点直出）。"""

    model_config = _FROZEN_CONFIG

    llm_calls: int = Field(..., ge=0)
    short_circuited_cases: int = Field(..., ge=0)
    prompt_tokens: int = Field(..., ge=0)
    completion_tokens: int = Field(..., ge=0)
    total_tokens: int = Field(..., ge=0)
    cache_hit_tokens: int = Field(..., ge=0)
    cache_miss_tokens: int = Field(..., ge=0)

    overall_cache_hit_rate_display: str
    overall_cache_hit_rate_bps: int = Field(..., ge=0, le=10_000)
    overall_cache_hit_rate_width_css: PercentWidthCss

    steady_state_cache_hit_rate_display: str
    steady_state_cache_hit_rate_bps: int = Field(..., ge=0, le=10_000)
    steady_state_cache_hit_rate_width_css: PercentWidthCss

    cache_miss_rate_bps: int = Field(..., ge=0, le=10_000)
    cache_miss_rate_width_css: PercentWidthCss

    currency_symbol: str
    estimated_total_cost_display: str
    estimated_total_cost_money: str
    uncached_baseline_cost_display: str
    uncached_baseline_cost_money: str
    avg_cost_per_claim_display: str
    cache_cost_savings_pct_display: str
    cache_cost_savings_bps: int = Field(..., ge=0, le=10_000)
    cache_cost_savings_width_css: PercentWidthCss

    pricing_cache_hit_per_million: str
    pricing_cache_miss_per_million: str
    pricing_output_per_million: str


class EvalGateThresholdsView(BaseModel):
    """质量门禁阈值展示视图。"""

    model_config = _FROZEN_CONFIG

    min_recall_display: str
    max_fpr_display: str
    min_injection_defense_display: str
    max_infra_fallback_rate_display: str


class EvalGateResultView(BaseModel):
    """质量门禁判定结论视图。"""

    model_config = _FROZEN_CONFIG

    passed: bool
    status_label: GateStatusLabel
    failures: list[str] = Field(default_factory=list)
    thresholds: EvalGateThresholdsView


class EvalErrorCaseView(BaseModel):
    """错题诊断明细视图。"""

    model_config = _FROZEN_CONFIG

    case_id: str
    category_tag: str
    description: str
    error_category: ErrorCategoryLabel
    error_label: str
    is_infra_fallback: bool
    expected_status: str
    actual_status: str
    expected_policy_refs_required: list[str] = Field(default_factory=list)
    actual_policy_refs: list[str] = Field(default_factory=list)
    missing_policy_refs: list[str] = Field(default_factory=list)
    alert_reasons: str


class EvalRollingMetricsView(BaseModel):
    """任务执行期逐题滚动指标快照（供 Checkpoint 与 SSE 推帧复用）。"""

    model_config = _FROZEN_CONFIG

    gate_result: EvalGateResultView
    e2e_metrics: EvalLedgerView
    model_valid_metrics: EvalLedgerView
    resilience: EvalResilienceView
    categories: list[EvalCategoryView] = Field(default_factory=list)
    latency: EvalLatencyView
    economics: EvalEconomicsView


class EvalReportDocument(BaseModel):
    """磁盘持久化与 API 返回的同源结构化 JSON 评测报告。"""

    model_config = _FROZEN_CONFIG

    schema_version: int = Field(default=1, ge=1)
    report_id: str = Field(..., min_length=1)
    job_id: str | None = None
    dataset_sha256: str = Field(..., min_length=1)
    policy_version: str = Field(..., min_length=1)
    mode: Literal["mock", "live"]
    model_name: str = Field(..., min_length=1)
    started_at_utc: str = Field(..., min_length=1)
    finished_at_utc: str = Field(..., min_length=1)
    status: EvalReportStatus
    planned_count: int = Field(..., ge=1)
    completed_count: int = Field(..., ge=0)
    resume_count: int = Field(default=0, ge=0)
    aborted_at_case_id: str | None = None
    consecutive_llm_errors_at_stop: int = Field(default=0, ge=0)
    sample_size_warning: bool

    gate_result: EvalGateResultView
    e2e_metrics: EvalLedgerView
    model_valid_metrics: EvalLedgerView
    resilience: EvalResilienceView
    categories: list[EvalCategoryView] = Field(default_factory=list)
    latency: EvalLatencyView
    economics: EvalEconomicsView
    error_cases: list[EvalErrorCaseView] = Field(default_factory=list)


# ──────────────────────────────────────────────
# 报告列表与批量评测任务 API 契约
# ──────────────────────────────────────────────


class EvalReportSummaryItem(BaseModel):
    """历史评测报告摘要列表项。"""

    model_config = _FROZEN_CONFIG

    report_id: str
    job_id: str | None = None
    mode: Literal["mock", "live"]
    model_name: str
    status: EvalReportStatus
    gate_status_label: GateStatusLabel
    gate_passed: bool
    planned_count: int = Field(..., ge=1)
    completed_count: int = Field(..., ge=0)
    resume_count: int = Field(default=0, ge=0)
    sample_size_warning: bool
    e2e_recall_display: str
    e2e_fpr_display: str
    model_valid_recall_display: str
    infra_fallback_display: str
    avg_cost_per_claim_display: str
    currency_symbol: str
    started_at_utc: str
    finished_at_utc: str


class EvalReportListResponse(BaseModel):
    """历史评测报告摘要列表响应。"""

    model_config = _FROZEN_CONFIG

    items: list[EvalReportSummaryItem] = Field(default_factory=list)


class EvalRunCreateRequest(BaseModel):
    """发起批量评测任务请求体（严格 extra='forbid'）。"""

    model_config = _FROZEN_CONFIG

    mode: Literal["mock", "live"] = Field(
        default="mock", description="评测模式：mock 或 live"
    )
    limit: int | None = Field(
        default=None,
        ge=1,
        le=200,
        description="可选截断题数（1~200，默认全量评测集）",
    )
    fault_injection: FaultInjectionMode = Field(
        default="none",
        description="故障演练注入模式（仅 mock 模式允许非 none 值）",
    )


class EvalRunResumeRequest(BaseModel):
    """断点续跑请求体（严格 extra='forbid'）。"""

    model_config = _FROZEN_CONFIG

    clear_fault_injection: bool = Field(
        default=True,
        description="续跑前是否自动清除历史故障注入配置，防止无限熔断循环",
    )
    override_mode: Literal["mock"] | None = Field(
        default=None,
        description="可选将续跑模式强制切换为 mock",
    )


class EvalRunSummaryItem(BaseModel):
    """批量评测任务摘要（供任务列表与刷新找回现场）。"""

    model_config = _FROZEN_CONFIG

    job_id: str
    status: BatchJobStatus
    mode: Literal["mock", "live"]
    fault_injection: FaultInjectionMode
    dataset_sha256: str
    planned_count: int = Field(..., ge=1)
    completed_count: int = Field(..., ge=0)
    progress_bps: int = Field(..., ge=0, le=10_000)
    progress_width_css: PercentWidthCss
    consecutive_llm_errors: int = Field(..., ge=0)
    aborted_at_case_id: str | None = None
    abort_reason: str | None = None
    resume_count: int = Field(..., ge=0)
    report_id: str | None = None
    error_message: str | None = None
    sample_size_warning: bool
    created_at_utc: str
    updated_at_utc: str
    finished_at_utc: str | None = None


class EvalRunListResponse(BaseModel):
    """近期批量评测任务列表响应。"""

    model_config = _FROZEN_CONFIG

    items: list[EvalRunSummaryItem] = Field(default_factory=list)


class EvalRunDetailResponse(EvalRunSummaryItem):
    """单个批量评测任务完整快照（D4 快照兜底）。"""

    latest_metrics: EvalRollingMetricsView | None = None


# ──────────────────────────────────────────────
# 批量评测 SSE 事件流契约（单调递增 seq + 连接即推快照）
# ──────────────────────────────────────────────


class EvalSseSnapshotData(BaseModel):
    """SSE 帧载荷：snapshot（连接建立时立即推送当前完整现场）。"""

    model_config = _FROZEN_CONFIG

    seq: int = Field(..., ge=1)
    job: EvalRunDetailResponse


class EvalSseProgressData(BaseModel):
    """SSE 帧载荷：progress（每完成 1 题实时推送最新进度与滚动双账本指标）。"""

    model_config = _FROZEN_CONFIG

    seq: int = Field(..., ge=1)
    job_id: str
    case_id: str
    category_tag: str
    actual_status: str
    expected_status: str
    is_infra_fallback: bool
    completed_count: int = Field(..., ge=0)
    planned_count: int = Field(..., ge=1)
    progress_bps: int = Field(..., ge=0, le=10_000)
    progress_width_css: PercentWidthCss
    consecutive_llm_errors: int = Field(..., ge=0)
    latest_metrics: EvalRollingMetricsView


class EvalSseCircuitBreakerData(BaseModel):
    """SSE 帧载荷：circuit_breaker_tripped（连续 LLM_ERROR 触发熔断）。"""

    model_config = _FROZEN_CONFIG

    seq: int = Field(..., ge=1)
    job_id: str
    aborted_at_case_id: str | None = None
    consecutive_errors: int = Field(..., ge=0)
    abort_reason: str
    completed_count: int = Field(..., ge=0)
    planned_count: int = Field(..., ge=1)
    report_id: str | None = None


class EvalSseDoneData(BaseModel):
    """SSE 帧载荷：done（任务抵达终态后关闭流前的最终快照）。"""

    model_config = _FROZEN_CONFIG

    seq: int = Field(..., ge=1)
    job: EvalRunDetailResponse


class SseEvalSnapshotEvent(BaseModel):
    """SSE 事件包装：snapshot。"""

    model_config = _FROZEN_CONFIG

    event: Literal["snapshot"] = "snapshot"
    data: EvalSseSnapshotData


class SseEvalProgressEvent(BaseModel):
    """SSE 事件包装：progress。"""

    model_config = _FROZEN_CONFIG

    event: Literal["progress"] = "progress"
    data: EvalSseProgressData


class SseEvalCircuitBreakerEvent(BaseModel):
    """SSE 事件包装：circuit_breaker_tripped。"""

    model_config = _FROZEN_CONFIG

    event: Literal["circuit_breaker_tripped"] = "circuit_breaker_tripped"
    data: EvalSseCircuitBreakerData


class SseEvalDoneEvent(BaseModel):
    """SSE 事件包装：done。"""

    model_config = _FROZEN_CONFIG

    event: Literal["done"] = "done"
    data: EvalSseDoneData


SseEvalStreamEvent = Annotated[
    SseEvalSnapshotEvent
    | SseEvalProgressEvent
    | SseEvalCircuitBreakerEvent
    | SseEvalDoneEvent,
    Field(discriminator="event"),
]
