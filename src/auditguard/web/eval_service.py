"""
AuditGuard M2 批量评测后台任务协调器与报告仓库服务

架构红线：
- 单向无环锁序：内存协调锁 ``_coord_lock`` 仅保护活跃任务引用、取消信号与 SSE 订阅列表，
  严禁在持有 ``_coord_lock`` 期间执行 SQLite 事务、磁盘扫描或慢速审单/网络 I/O；
- 主账本零污染：每次评测执行均使用独立 ``TemporaryDirectory`` 存放临时 ``eval_*.jsonl``，
  任务结束后自动清理，绝不写入主工作台 ``logs/audit.jsonl``；
- 消除 Fast-Finish Race：SSE 订阅者连入即推当前完整 ``snapshot``；若任务已达终态，
  立即补发终态帧（``ABORTED`` 必发 ``circuit_breaker_tripped``）及 ``done`` 并优雅关闭流；
- 路径穿越纵深防御：``report_id`` 严格白名单正则 + ``resolve().is_relative_to(reports_dir)``。
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import re
import sys
import tempfile
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from pydantic import ValidationError

from auditguard.agent import LLMClient, OpenAICompatibleClient
from auditguard.schemas import AuditExecutionTrace
from auditguard.web.audit_service import (
    LiveQuotaGate,
    build_web_live_openai_config,
)
from auditguard.web.eval_schemas import (
    BatchJobStatus,
    EvalReportDocument,
    EvalReportSummaryItem,
    EvalRollingMetricsView,
    EvalRunDetailResponse,
    EvalRunSummaryItem,
    EvalSseCircuitBreakerData,
    EvalSseDoneData,
    EvalSseProgressData,
    EvalSseSnapshotData,
    FaultInjectionMode,
)
from auditguard.web.pg_store import PostgresWorkbenchStore
from auditguard.web.store import (
    BatchJobRecord,
    BatchJobStateConflictError,
    JobAlreadyRunningError,
    WorkbenchStore,
)

__all__ = [
    "REPORT_ID_PATTERN",
    "DatasetDriftError",
    "EvalJobManager",
    "EvalJobNotFoundError",
    "EvalServiceValidationError",
    "InvalidReportIdError",
    "LiveQuotaExceededError",
    "ReportNotFoundError",
    "SseSubscription",
]

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[3]
REPORT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
_TERMINAL_STATUSES: frozenset[BatchJobStatus] = frozenset(
    {"COMPLETED", "CANCELLED", "ABORTED", "FAILED"}
)
_MAX_CONSECUTIVE_LLM_ERRORS = 3
_SSE_SUBSCRIBER_QUEUE_MAXSIZE = 256
_SSE_TERMINAL_EVENTS: frozenset[str] = frozenset(
    {"circuit_breaker_tripped", "done", "error"}
)
_MAX_SEQ_COUNTERS = 256


class InvalidReportIdError(ValueError):
    """非法的 report_id（疑似路径穿越或非法字符）。"""


class ReportNotFoundError(FileNotFoundError):
    """请求的评测报告不存在。"""


class EvalJobNotFoundError(LookupError):
    """请求的批量评测任务不存在。"""


class DatasetDriftError(RuntimeError):
    """断点续跑时检测到数据集 SHA-256 指纹已变更。"""


class EvalServiceValidationError(ValueError):
    """业务参数组合不合法（如 live 模式启用故障注入）。"""


class LiveQuotaExceededError(RuntimeError):
    """Live 模式剩余小时配额不足以发起批量评测。"""


class _EvalModuleProtocol(Protocol):
    """evals/run_eval.py 延迟加载接口契约（保持 pyright 零错误与零 type: ignore）。"""

    EvalCancelledEmptyError: type[Exception]

    def compute_dataset_sha256(self, dataset_path: Path | str) -> str: ...

    def load_eval_dataset(
        self,
        dataset_path: Path | str,
        *,
        valid_clause_ids: frozenset[str] | None = None,
    ) -> list[Any]: ...

    def is_infra_llm_error_trace(self, trace: AuditExecutionTrace) -> bool: ...

    def build_rolling_metrics_view(
        self, summary: Any
    ) -> EvalRollingMetricsView: ...

    def run_evaluation(
        self,
        *,
        mode: Literal["mock", "live"] = "mock",
        dataset_path: Path | str = ...,
        policy_path: Path | str = ...,
        reports_dir: Path | str = ...,
        logs_dir: Path | str = ...,
        llm_client: LLMClient | None = None,
        max_consecutive_llm_errors: int = 3,
        write_report: bool = True,
        limit: int | None = None,
        job_id: str | None = None,
        resume_count: int = 0,
        cancel_event: threading.Event | None = None,
        on_case_complete: Callable[[Any], None] | None = None,
        completed_results: Sequence[tuple[str, AuditExecutionTrace]] | None = None,
        case_fault_injector: Callable[[Any, int], Exception | None] | None = None,
    ) -> Any: ...


def _load_eval_module() -> _EvalModuleProtocol:
    repo_root_str = str(_REPO_ROOT)
    if repo_root_str not in sys.path:
        sys.path.insert(0, repo_root_str)
    module = importlib.import_module("evals.run_eval")
    return cast(_EvalModuleProtocol, module)


def _compute_progress(completed: int, planned: int) -> tuple[int, str]:
    if planned <= 0:
        return (0, "0.00%")
    clamped = max(0, min(completed, planned))
    pct = (Decimal(clamped) * Decimal(100) / Decimal(planned)).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    bps = int(
        (Decimal(clamped) * Decimal(10_000) / Decimal(planned)).quantize(
            Decimal(1), rounding=ROUND_HALF_UP
        )
    )
    bps = max(0, min(10_000, bps))
    return (bps, f"{pct:.2f}%")


def _record_to_summary(record: BatchJobRecord) -> EvalRunSummaryItem:
    progress_bps, progress_css = _compute_progress(
        record.completed_count, record.planned_count
    )
    return EvalRunSummaryItem(
        job_id=record.job_id,
        status=record.status,
        mode=record.mode,
        fault_injection=record.fault_injection,
        dataset_sha256=record.dataset_sha256,
        planned_count=record.planned_count,
        completed_count=record.completed_count,
        progress_bps=progress_bps,
        progress_width_css=progress_css,
        consecutive_llm_errors=record.consecutive_llm_errors,
        aborted_at_case_id=record.aborted_at_case_id,
        abort_reason=record.abort_reason,
        resume_count=record.resume_count,
        report_id=record.report_id,
        error_message=record.error_message,
        sample_size_warning=record.completed_count < record.planned_count,
        created_at_utc=record.created_at_utc,
        updated_at_utc=record.updated_at_utc,
        finished_at_utc=record.finished_at_utc,
    )


def _record_to_detail(record: BatchJobRecord) -> EvalRunDetailResponse:
    summary = _record_to_summary(record)
    latest_metrics: EvalRollingMetricsView | None = None
    if record.latest_metrics_json:
        try:
            latest_metrics = EvalRollingMetricsView.model_validate_json(
                record.latest_metrics_json
            )
        except ValidationError:
            latest_metrics = None
    return EvalRunDetailResponse(
        **summary.model_dump(),
        latest_metrics=latest_metrics,
    )


def _doc_to_report_summary(doc: EvalReportDocument) -> EvalReportSummaryItem:
    return EvalReportSummaryItem(
        report_id=doc.report_id,
        job_id=doc.job_id,
        mode=doc.mode,
        model_name=doc.model_name,
        status=doc.status,
        gate_status_label=doc.gate_result.status_label,
        gate_passed=doc.gate_result.passed,
        planned_count=doc.planned_count,
        completed_count=doc.completed_count,
        resume_count=doc.resume_count,
        sample_size_warning=doc.sample_size_warning,
        e2e_recall_display=doc.e2e_metrics.recall_display,
        e2e_fpr_display=doc.e2e_metrics.fpr_display,
        model_valid_recall_display=doc.model_valid_metrics.recall_display,
        infra_fallback_display=doc.resilience.infra_fallback_display,
        avg_cost_per_claim_display=doc.economics.avg_cost_per_claim_display,
        currency_symbol=doc.economics.currency_symbol,
        started_at_utc=doc.started_at_utc,
        finished_at_utc=doc.finished_at_utc,
    )


def _serialize_checkpoint(
    traces_by_case_id: dict[str, AuditExecutionTrace],
) -> str:
    payload = {
        "cases": [
            {
                "case_id": case_id,
                "trace": trace.model_dump(mode="json"),
            }
            for case_id, trace in traces_by_case_id.items()
        ]
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _deserialize_checkpoint(
    checkpoint_json: str,
) -> list[tuple[str, AuditExecutionTrace]]:
    try:
        parsed = json.loads(checkpoint_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, dict):
        return []
    raw_cases = parsed.get("cases")
    if not isinstance(raw_cases, list):
        return []
    results: list[tuple[str, AuditExecutionTrace]] = []
    for item in raw_cases:
        if not isinstance(item, dict):
            continue
        case_id = item.get("case_id")
        raw_trace = item.get("trace")
        if not isinstance(case_id, str) or not isinstance(raw_trace, dict):
            continue
        try:
            trace = AuditExecutionTrace.model_validate(raw_trace)
        except ValidationError:
            continue
        results.append((case_id, trace))
    return results


def _enqueue_sse_frame(
    queue: asyncio.Queue[tuple[int, str, str]],
    frame: tuple[int, str, str],
) -> None:
    """
    在订阅者事件循环线程安全入队 SSE 帧（处理有界队列 QueueFull）：
    - 普通 progress 帧：队满时优先淘汰最旧的非终态帧再入队，若仍满则安全丢弃该条过时进度帧；
    - 终态帧（circuit_breaker_tripped / done / error）：队满时淘汰最旧的非终态帧腾出槽位，
      确保终态帧必达，杜绝慢消费者 OOM 或丢终态挂死。
    """
    _, event_name, _ = frame
    try:
        queue.put_nowait(frame)
        return
    except asyncio.QueueFull:
        pass

    preserved: list[tuple[int, str, str]] = []
    evicted_non_terminal = False
    while not queue.empty():
        try:
            old = queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        if not evicted_non_terminal and old[1] not in _SSE_TERMINAL_EVENTS:
            evicted_non_terminal = True
            continue
        preserved.append(old)

    for item in preserved:
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            break

    if event_name not in _SSE_TERMINAL_EVENTS:
        if evicted_non_terminal:
            try:
                queue.put_nowait(frame)
            except asyncio.QueueFull:
                pass
        return

    try:
        queue.put_nowait(frame)
    except asyncio.QueueFull:
        # 极端情况：队列全部被历史终态帧占满时，淘汰最旧一帧确保最新终态帧必达
        try:
            queue.get_nowait()
            queue.put_nowait(frame)
        except (asyncio.QueueEmpty, asyncio.QueueFull):
            pass


@dataclass
class _SseSubscriber:
    """单个 SSE 客户端订阅句柄。"""

    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[tuple[int, str, str]]


@dataclass
class SseSubscription:
    """返回给路由层的 SSE 订阅上下文。"""

    job_id: str
    snapshot_seq: int
    initial_job: EvalRunDetailResponse
    subscriber: _SseSubscriber


class EvalJobManager:
    """
    批量评测后台任务协调器与报告仓库（单活执行、断点续跑、SSE 快照广播）。
    """

    def __init__(
        self,
        *,
        store: WorkbenchStore | PostgresWorkbenchStore,
        dataset_path: Path,
        policy_path: Path,
        reports_dir: Path,
        live_quota_gate: LiveQuotaGate,
        mock_llm_factory: Callable[[], LLMClient],
        live_llm_factory: Callable[[], LLMClient] | None = None,
        case_observer: Callable[[str, int], None] | None = None,
    ) -> None:
        self._store = store
        self._dataset_path = dataset_path
        self._policy_path = policy_path
        self._reports_dir = reports_dir
        self._live_quota_gate = live_quota_gate
        self._mock_llm_factory = mock_llm_factory
        self._live_llm_factory = live_llm_factory
        self.case_observer = case_observer

        # 内存协调锁：严禁在持有此锁期间执行 SQLite 事务、文件 I/O 或审单调用。
        self._coord_lock = threading.Lock()
        self._active_job_id: str | None = None
        self._active_thread: threading.Thread | None = None
        self._active_cancel_event: threading.Event | None = None
        self._subscribers: dict[str, list[_SseSubscriber]] = {}
        self._seq_counters: OrderedDict[str, int] = OrderedDict()

    # ──────────────────────────────────────────
    # 报告只读查询（含路径穿越防线与损坏容错）
    # ──────────────────────────────────────────

    def list_reports(self) -> list[EvalReportSummaryItem]:
        """扫描 ``reports_dir/*.json``，跳过仅 .md 遗留文件与单份损坏 JSON，按完成时间倒序返回。"""
        if not self._reports_dir.is_dir():
            return []
        docs: list[EvalReportDocument] = []
        for path in self._reports_dir.glob("*.json"):
            if not path.is_file():
                continue
            try:
                raw = path.read_text(encoding="utf-8")
                doc = EvalReportDocument.model_validate_json(raw)
            except (OSError, UnicodeError, ValidationError, ValueError) as exc:
                logger.warning(
                    "skipping corrupted eval report %s: %s",
                    path.name,
                    type(exc).__name__,
                )
                continue
            docs.append(doc)
        docs.sort(key=lambda d: (d.finished_at_utc, d.report_id), reverse=True)
        return [_doc_to_report_summary(doc) for doc in docs]

    def get_report(self, report_id: str) -> EvalReportDocument:
        """白名单正则 + ``is_relative_to`` 校验后读取完整同源 JSON 报告。"""
        if (
            not report_id
            or report_id in {".", ".."}
            or ".." in report_id
            or not REPORT_ID_PATTERN.fullmatch(report_id)
        ):
            raise InvalidReportIdError("report_id 包含非法字符或路径穿越序列")

        base_dir = self._reports_dir.resolve()
        candidate = (base_dir / f"{report_id}.json").resolve()
        if not candidate.is_relative_to(base_dir):
            raise InvalidReportIdError("report_id 超出报告目录安全边界")
        if not candidate.is_file():
            raise ReportNotFoundError(f"评测报告不存在: {report_id}")

        try:
            return EvalReportDocument.model_validate_json(
                candidate.read_text(encoding="utf-8")
            )
        except (OSError, UnicodeError, ValidationError, ValueError) as exc:
            raise ReportNotFoundError(
                f"评测报告不可读或已损坏: {report_id}"
            ) from exc

    # ──────────────────────────────────────────
    # 任务列表与快照查询
    # ──────────────────────────────────────────

    def list_runs(self, *, limit: int = 50) -> list[EvalRunSummaryItem]:
        records = self._store.list_batch_jobs(limit=limit)
        return [_record_to_summary(rec) for rec in records]

    def get_run(self, job_id: str) -> EvalRunDetailResponse:
        record = self._store.get_batch_job(job_id)
        if record is None:
            raise EvalJobNotFoundError(f"批量评测任务不存在: {job_id}")
        return _record_to_detail(record)

    # ──────────────────────────────────────────
    # 发起、取消、续跑批量评测任务
    # ──────────────────────────────────────────

    def _clear_active_slot(self, job_id: str) -> None:
        with self._coord_lock:
            if self._active_job_id == job_id:
                self._active_job_id = None
                self._active_thread = None
                self._active_cancel_event = None

    def _build_live_client_and_check_quota(
        self, required_cases: int
    ) -> tuple[LLMClient, list[float]]:
        if self._live_llm_factory is not None:
            client = self._live_llm_factory()
        else:
            client = OpenAICompatibleClient(build_web_live_openai_config())
        reserved = self._live_quota_gate.try_consume_batch(required_cases)
        if reserved is None:
            raise LiveQuotaExceededError(
                "Live 模式剩余小时配额不足以执行本次批量评测"
            )
        return client, reserved

    def start_run(
        self,
        *,
        mode: Literal["mock", "live"],
        limit: int | None,
        fault_injection: FaultInjectionMode,
    ) -> EvalRunDetailResponse:
        if mode == "live" and fault_injection != "none":
            raise EvalServiceValidationError(
                "Live 模式严禁启用故障注入（fault_injection 必须为 none）"
            )

        eval_mod = _load_eval_module()
        dataset_sha256 = eval_mod.compute_dataset_sha256(self._dataset_path)
        all_cases = eval_mod.load_eval_dataset(self._dataset_path)
        planned_count = (
            min(limit, len(all_cases)) if limit is not None else len(all_cases)
        )

        job_id = f"evaljob_{uuid.uuid4().hex[:16]}"
        cancel_event = threading.Event()
        # 在落库前先行在 _coord_lock 下登记活跃槽位与 cancel_event，关闭与并发 cancel_run 的竞态窗口
        with self._coord_lock:
            if self._active_job_id is not None:
                raise JobAlreadyRunningError(self._active_job_id)
            self._active_job_id = job_id
            self._active_thread = None
            self._active_cancel_event = cancel_event

        reserved_quota: list[float] = []
        try:
            llm_client: LLMClient
            if mode == "live":
                llm_client, reserved_quota = (
                    self._build_live_client_and_check_quota(planned_count)
                )
            else:
                llm_client = self._mock_llm_factory()

            self._store.create_batch_job(
                job_id=job_id,
                mode=mode,
                fault_injection=fault_injection,
                dataset_sha256=dataset_sha256,
                planned_count=planned_count,
            )

            # 立即原子翻转为 RUNNING 并启动后台工作线程
            running_record = self._store.transition_batch_job_status(
                job_id=job_id,
                expected_statuses=("QUEUED",),
                new_status="RUNNING",
            )
            final_record = self._launch_worker(
                record=running_record,
                llm_client=llm_client,
                completed_results=(),
                initial_traces={},
                cancel_event=cancel_event,
            )
            return _record_to_detail(final_record)
        except BaseException:
            self._clear_active_slot(job_id)
            if reserved_quota:
                self._live_quota_gate.refund_batch(reserved_quota)
            raise

    def cancel_run(self, job_id: str) -> EvalRunDetailResponse:
        record = self._store.get_batch_job(job_id)
        if record is None:
            raise EvalJobNotFoundError(f"批量评测任务不存在: {job_id}")
        if record.status not in {"QUEUED", "RUNNING"}:
            raise BatchJobStateConflictError(
                f"任务 {job_id} 当前状态 {record.status} 不可取消"
            )

        with self._coord_lock:
            is_active = self._active_job_id == job_id
            cancel_event = self._active_cancel_event if is_active else None

        if cancel_event is not None:
            cancel_event.set()
            return _record_to_detail(record)

        # 若已无活跃线程（例如 QUEUED 尚未启动），直接原子翻转为 CANCELLED
        cancelled = self._store.transition_batch_job_status(
            job_id=job_id,
            expected_statuses=("QUEUED", "RUNNING"),
            new_status="CANCELLED",
            abort_reason="USER_CANCELLED",
            finished=True,
        )
        detail = _record_to_detail(cancelled)
        self._broadcast_done(job_id, detail)
        return detail

    def resume_run(
        self,
        job_id: str,
        *,
        clear_fault_injection: bool = True,
        override_mode: Literal["mock"] | None = None,
    ) -> EvalRunDetailResponse:
        record = self._store.get_batch_job(job_id)
        if record is None:
            raise EvalJobNotFoundError(f"批量评测任务不存在: {job_id}")
        if record.status not in {"ABORTED", "CANCELLED"}:
            raise BatchJobStateConflictError(
                f"任务 {job_id} 当前状态 {record.status} 不允许断点续跑"
            )

        eval_mod = _load_eval_module()
        current_sha256 = eval_mod.compute_dataset_sha256(self._dataset_path)
        if current_sha256 != record.dataset_sha256:
            raise DatasetDriftError(
                "当前考题集 SHA-256 与任务创建时不一致，禁止在漂移数据集上续跑"
            )

        new_mode: Literal["mock", "live"] = (
            override_mode if override_mode is not None else record.mode
        )
        new_fault: FaultInjectionMode = (
            "none" if clear_fault_injection else record.fault_injection
        )
        if new_mode == "live" and new_fault != "none":
            raise EvalServiceValidationError(
                "Live 模式严禁启用故障注入（fault_injection 必须为 none）"
            )

        # 反序列化历史 Checkpoint：保留有效已完成题，剔除 LLM_ERROR 故障题以便原位重跑
        raw_completed = _deserialize_checkpoint(record.checkpoint_json)
        valid_completed: list[tuple[str, AuditExecutionTrace]] = [
            (cid, tr)
            for cid, tr in raw_completed
            if not eval_mod.is_infra_llm_error_trace(tr)
        ]
        remaining_count = max(0, record.planned_count - len(valid_completed))

        cancel_event = threading.Event()
        with self._coord_lock:
            if self._active_job_id is not None:
                raise JobAlreadyRunningError(self._active_job_id)
            self._active_job_id = job_id
            self._active_thread = None
            self._active_cancel_event = cancel_event

        reserved_quota: list[float] = []
        try:
            llm_client: LLMClient
            if new_mode == "live":
                llm_client, reserved_quota = (
                    self._build_live_client_and_check_quota(remaining_count)
                )
            else:
                llm_client = self._mock_llm_factory()

            resumed_record = self._store.resume_batch_job_atomic(
                job_id=job_id,
                new_mode=new_mode,
                new_fault_injection=new_fault,
                completed_count=len(valid_completed),
            )
            initial_traces = dict(valid_completed)
            final_record = self._launch_worker(
                record=resumed_record,
                llm_client=llm_client,
                completed_results=valid_completed,
                initial_traces=initial_traces,
                cancel_event=cancel_event,
            )
            return _record_to_detail(final_record)
        except BaseException:
            self._clear_active_slot(job_id)
            if reserved_quota:
                self._live_quota_gate.refund_batch(reserved_quota)
            raise

    # ──────────────────────────────────────────
    # 后台工作线程与优雅退出
    # ──────────────────────────────────────────

    def _cancel_before_worker_start(self, record: BatchJobRecord) -> BatchJobRecord:
        try:
            cancelled = self._store.transition_batch_job_status(
                job_id=record.job_id,
                expected_statuses=("QUEUED", "RUNNING"),
                new_status="CANCELLED",
                abort_reason="USER_CANCELLED",
                finished=True,
            )
        except BatchJobStateConflictError:
            latest = self._store.get_batch_job(record.job_id)
            cancelled = latest if latest is not None else record
        finally:
            self._clear_active_slot(record.job_id)
        self._broadcast_done(record.job_id, _record_to_detail(cancelled))
        return cancelled

    def _launch_worker(
        self,
        *,
        record: BatchJobRecord,
        llm_client: LLMClient,
        completed_results: Sequence[tuple[str, AuditExecutionTrace]],
        initial_traces: dict[str, AuditExecutionTrace],
        cancel_event: threading.Event,
    ) -> BatchJobRecord:
        if cancel_event.is_set():
            return self._cancel_before_worker_start(record)

        worker = threading.Thread(
            target=self._run_worker,
            name=f"eval-worker-{record.job_id}",
            kwargs={
                "record": record,
                "llm_client": llm_client,
                "completed_results": tuple(completed_results),
                "initial_traces": dict(initial_traces),
                "cancel_event": cancel_event,
            },
            daemon=True,
        )
        with self._coord_lock:
            if cancel_event.is_set():
                should_cancel = True
            else:
                should_cancel = False
                self._active_job_id = record.job_id
                self._active_thread = worker
                self._active_cancel_event = cancel_event

        if should_cancel:
            return self._cancel_before_worker_start(record)

        worker.start()
        return record

    def _run_worker(
        self,
        *,
        record: BatchJobRecord,
        llm_client: LLMClient,
        completed_results: tuple[tuple[str, AuditExecutionTrace], ...],
        initial_traces: dict[str, AuditExecutionTrace],
        cancel_event: threading.Event,
    ) -> None:
        eval_mod = _load_eval_module()
        job_id = record.job_id
        traces_by_case_id: dict[str, AuditExecutionTrace] = dict(initial_traces)

        fault_injector: Callable[[Any, int], Exception | None] | None = None
        if (
            record.mode == "mock"
            and record.fault_injection == "consecutive_llm_timeout"
        ):
            def _inject_timeout(_case: Any, _idx: int) -> Exception:
                return TimeoutError("injected consecutive_llm_timeout")

            fault_injector = _inject_timeout

        def _on_case_complete(snapshot: Any) -> None:
            case_id: str = snapshot.case.case_id
            traces_by_case_id[case_id] = snapshot.trace
            rolling_view = eval_mod.build_rolling_metrics_view(
                snapshot.rolling_report
            )
            checkpoint_json = _serialize_checkpoint(traces_by_case_id)
            latest_metrics_json = rolling_view.model_dump_json()
            self._store.update_batch_job_checkpoint(
                job_id=job_id,
                completed_count=snapshot.completed_count,
                consecutive_llm_errors=snapshot.consecutive_llm_errors,
                checkpoint_json=checkpoint_json,
                latest_metrics_json=latest_metrics_json,
            )
            progress_bps, progress_css = _compute_progress(
                snapshot.completed_count, snapshot.planned_count
            )
            seq = self._next_seq(job_id)
            progress_payload = EvalSseProgressData(
                seq=seq,
                job_id=job_id,
                case_id=case_id,
                category_tag=snapshot.case.category_tag,
                actual_status=snapshot.trace.result.status,
                expected_status=snapshot.case.expected_status,
                is_infra_fallback=snapshot.is_infra_fallback,
                completed_count=snapshot.completed_count,
                planned_count=snapshot.planned_count,
                progress_bps=progress_bps,
                progress_width_css=progress_css,
                consecutive_llm_errors=snapshot.consecutive_llm_errors,
                latest_metrics=rolling_view,
            )
            self._broadcast(
                job_id, seq, "progress", progress_payload.model_dump_json()
            )
            if self.case_observer is not None:
                self.case_observer(case_id, snapshot.completed_count)

        try:
            if cancel_event.is_set():
                final_record = self._store.transition_batch_job_status(
                    job_id=job_id,
                    expected_statuses=("QUEUED", "RUNNING"),
                    new_status="CANCELLED",
                    abort_reason="USER_CANCELLED",
                    finished=True,
                )
                self._broadcast_done(job_id, _record_to_detail(final_record))
                return

            with tempfile.TemporaryDirectory(
                prefix=f"auditguard_eval_{job_id}_"
            ) as isolated_logs_dir:
                summary = eval_mod.run_evaluation(
                    mode=record.mode,
                    dataset_path=self._dataset_path,
                    policy_path=self._policy_path,
                    reports_dir=self._reports_dir,
                    logs_dir=Path(isolated_logs_dir),
                    llm_client=llm_client,
                    max_consecutive_llm_errors=_MAX_CONSECUTIVE_LLM_ERRORS,
                    write_report=True,
                    limit=record.planned_count,
                    job_id=job_id,
                    resume_count=record.resume_count,
                    cancel_event=cancel_event,
                    on_case_complete=_on_case_complete,
                    completed_results=completed_results or None,
                    case_fault_injector=fault_injector,
                )

            final_metrics_json = eval_mod.build_rolling_metrics_view(
                summary
            ).model_dump_json()

            if summary.aborted:
                final_record = self._store.transition_batch_job_status(
                    job_id=job_id,
                    expected_statuses=("RUNNING",),
                    new_status="ABORTED",
                    aborted_at_case_id=summary.aborted_at_case_id,
                    abort_reason="CIRCUIT_BREAKER_TRIPPED",
                    report_id=summary.report_id,
                    latest_metrics_json=final_metrics_json,
                    completed_count=summary.total_cases,
                    consecutive_llm_errors=summary.consecutive_llm_errors_at_stop,
                    finished=True,
                )
                detail = _record_to_detail(final_record)
                self._broadcast_circuit_breaker(job_id, final_record)
                self._broadcast_done(job_id, detail)
            elif summary.cancelled:
                final_record = self._store.transition_batch_job_status(
                    job_id=job_id,
                    expected_statuses=("RUNNING",),
                    new_status="CANCELLED",
                    abort_reason="USER_CANCELLED",
                    report_id=summary.report_id,
                    latest_metrics_json=final_metrics_json,
                    completed_count=summary.total_cases,
                    consecutive_llm_errors=summary.consecutive_llm_errors_at_stop,
                    finished=True,
                )
                self._broadcast_done(job_id, _record_to_detail(final_record))
            else:
                final_record = self._store.transition_batch_job_status(
                    job_id=job_id,
                    expected_statuses=("RUNNING",),
                    new_status="COMPLETED",
                    report_id=summary.report_id,
                    latest_metrics_json=final_metrics_json,
                    completed_count=summary.total_cases,
                    consecutive_llm_errors=summary.consecutive_llm_errors_at_stop,
                    finished=True,
                )
                self._broadcast_done(job_id, _record_to_detail(final_record))
        except eval_mod.EvalCancelledEmptyError:
            final_record = self._store.transition_batch_job_status(
                job_id=job_id,
                expected_statuses=("RUNNING",),
                new_status="CANCELLED",
                abort_reason="USER_CANCELLED",
                finished=True,
            )
            self._broadcast_done(job_id, _record_to_detail(final_record))
        except Exception as exc:  # noqa: BLE001 (后台线程兜底，绝不静默卡死 RUNNING)
            logger.error(
                "eval worker failed for %s: %s", job_id, type(exc).__name__
            )
            try:
                final_record = self._store.transition_batch_job_status(
                    job_id=job_id,
                    expected_statuses=("QUEUED", "RUNNING"),
                    new_status="FAILED",
                    error_message=f"评测任务异常终止: {type(exc).__name__}",
                    finished=True,
                )
                self._broadcast_done(job_id, _record_to_detail(final_record))
            except BatchJobStateConflictError:
                pass
        finally:
            with self._coord_lock:
                if self._active_job_id == job_id:
                    self._active_job_id = None
                    self._active_thread = None
                    self._active_cancel_event = None

    def shutdown(self, *, timeout_seconds: float = 2.0) -> None:
        """优雅退出：置位活跃任务取消信号并限时 join，保住已完成 Checkpoint 不泄漏线程。"""
        with self._coord_lock:
            cancel_event = self._active_cancel_event
            worker = self._active_thread
        if cancel_event is not None:
            cancel_event.set()
        if worker is not None and worker.is_alive():
            worker.join(timeout=timeout_seconds)

    def wait_for_idle(self, *, timeout_seconds: float = 15.0) -> bool:
        """等待当前活跃后台评测线程结束（确定性测试同步辅助，零轮询）。"""
        with self._coord_lock:
            worker = self._active_thread
        if worker is None:
            return True
        worker.join(timeout=timeout_seconds)
        return not worker.is_alive()

    # ──────────────────────────────────────────
    # SSE 订阅与广播（单调递增 seq + 快照防快跑竞态）
    # ──────────────────────────────────────────

    def _bump_seq_unlocked(self, job_id: str) -> int:
        seq = self._seq_counters.get(job_id, 0) + 1
        self._seq_counters[job_id] = seq
        self._seq_counters.move_to_end(job_id)
        while len(self._seq_counters) > _MAX_SEQ_COUNTERS:
            evicted = False
            for candidate_id in list(self._seq_counters.keys()):
                if (
                    candidate_id != self._active_job_id
                    and candidate_id != job_id
                    and candidate_id not in self._subscribers
                ):
                    self._seq_counters.pop(candidate_id, None)
                    evicted = True
                    break
            if not evicted:
                break
        return seq

    def _next_seq(self, job_id: str) -> int:
        with self._coord_lock:
            return self._bump_seq_unlocked(job_id)

    def _broadcast(
        self, job_id: str, seq: int, event_name: str, data_json: str
    ) -> None:
        with self._coord_lock:
            subs = list(self._subscribers.get(job_id, ()))
        frame = (seq, event_name, data_json)
        for sub in subs:
            try:
                sub.loop.call_soon_threadsafe(
                    _enqueue_sse_frame, sub.queue, frame
                )
            except RuntimeError:
                continue

    def _broadcast_circuit_breaker(
        self, job_id: str, record: BatchJobRecord
    ) -> None:
        seq = self._next_seq(job_id)
        payload = EvalSseCircuitBreakerData(
            seq=seq,
            job_id=job_id,
            aborted_at_case_id=record.aborted_at_case_id,
            consecutive_errors=record.consecutive_llm_errors,
            abort_reason=record.abort_reason or "CIRCUIT_BREAKER_TRIPPED",
            completed_count=record.completed_count,
            planned_count=record.planned_count,
            report_id=record.report_id,
        )
        self._broadcast(
            job_id, seq, "circuit_breaker_tripped", payload.model_dump_json()
        )

    def _broadcast_done(
        self, job_id: str, detail: EvalRunDetailResponse
    ) -> None:
        seq = self._next_seq(job_id)
        payload = EvalSseDoneData(seq=seq, job=detail)
        self._broadcast(job_id, seq, "done", payload.model_dump_json())

    def subscribe(
        self, job_id: str, loop: asyncio.AbstractEventLoop
    ) -> SseSubscription:
        """
        注册 SSE 订阅并捕获初始快照：
        先挂订阅队列再读 DB 快照，确保连接瞬间不会遗漏快照与首帧之间的任何事件。
        """
        sub = _SseSubscriber(
            loop=loop, queue=asyncio.Queue(maxsize=_SSE_SUBSCRIBER_QUEUE_MAXSIZE)
        )
        with self._coord_lock:
            self._subscribers.setdefault(job_id, []).append(sub)
            snapshot_seq = self._bump_seq_unlocked(job_id)

        record = self._store.get_batch_job(job_id)
        if record is None:
            self.unsubscribe(job_id, sub)
            raise EvalJobNotFoundError(f"批量评测任务不存在: {job_id}")

        return SseSubscription(
            job_id=job_id,
            snapshot_seq=snapshot_seq,
            initial_job=_record_to_detail(record),
            subscriber=sub,
        )

    def unsubscribe(self, job_id: str, subscriber: _SseSubscriber) -> None:
        with self._coord_lock:
            subs = self._subscribers.get(job_id)
            if subs is not None:
                try:
                    subs.remove(subscriber)
                except ValueError:
                    pass
                if not subs:
                    self._subscribers.pop(job_id, None)

    def build_terminal_frames(
        self, job: EvalRunDetailResponse, start_seq: int
    ) -> list[tuple[str, str]]:
        """为已处于终态的任务生成终态 SSE 帧序列（消除 Fast-Finish Race）。"""
        frames: list[tuple[str, str]] = []
        seq = start_seq
        if job.status == "ABORTED":
            seq += 1
            cb_payload = EvalSseCircuitBreakerData(
                seq=seq,
                job_id=job.job_id,
                aborted_at_case_id=job.aborted_at_case_id,
                consecutive_errors=job.consecutive_llm_errors,
                abort_reason=job.abort_reason or "CIRCUIT_BREAKER_TRIPPED",
                completed_count=job.completed_count,
                planned_count=job.planned_count,
                report_id=job.report_id,
            )
            frames.append(
                ("circuit_breaker_tripped", cb_payload.model_dump_json())
            )
        seq += 1
        done_payload = EvalSseDoneData(seq=seq, job=job)
        frames.append(("done", done_payload.model_dump_json()))
        return frames

    @staticmethod
    def is_terminal_status(status: BatchJobStatus) -> bool:
        return status in _TERMINAL_STATUSES

    @staticmethod
    def build_snapshot_frame(
        seq: int, job: EvalRunDetailResponse
    ) -> tuple[str, str]:
        payload = EvalSseSnapshotData(seq=seq, job=job)
        return ("snapshot", payload.model_dump_json())
