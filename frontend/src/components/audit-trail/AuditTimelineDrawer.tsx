import { Clock, Cpu, Lock, ShieldCheck, UserCheck, X } from "lucide-react";
import { useEffect, useMemo } from "react";
import type { AuditEventItem, AuditGuardApiClient } from "../../api/client.ts";
import { useClaimAuditTimeline } from "../../api/queries.ts";
import { formatLatencyMs } from "../../lib/formatLatency.ts";
import { formatCurrency } from "../../lib/money.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import { PolicyChip } from "../PolicyChip.tsx";
import { formatUtcTimestamp } from "../reviews/reviewsUtils.ts";
import { type AuditStatusKind, StatusBadge } from "../StatusBadge.tsx";
import { sortTimelineEvents } from "./auditTrailUtils.ts";

export interface AuditTimelineDrawerProps {
  claimId: string | null;
  onClose: () => void;
  validClauseIds: ReadonlySet<string> | readonly string[];
  onSelectClause?: (clauseRef: string) => void;
  client?: AuditGuardApiClient;
}

function renderDecisionBadge(status: string | null | undefined) {
  if (
    status === "AUTO_PASS" ||
    status === "NEEDS_HUMAN_REVIEW" ||
    status === "SYSTEM_FALLBACK"
  ) {
    return <StatusBadge status={status} />;
  }
  return (
    <span className="font-mono-ag text-xs text-slate-700">
      {status ? sanitizeDisplay(status) : "—"}
    </span>
  );
}

function renderOverrideActionBadge(decision: string | null | undefined) {
  const statusKind: AuditStatusKind | null =
    decision === "APPROVE"
      ? "OVERRIDDEN_APPROVED"
      : decision === "REJECT"
        ? "OVERRIDDEN_REJECTED"
        : null;
  if (statusKind) {
    return <StatusBadge status={statusKind} />;
  }
  return (
    <span className="font-mono-ag text-xs text-slate-700">
      {decision ? sanitizeDisplay(decision) : "—"}
    </span>
  );
}

function TimelineDecisionCard({
  event,
  stepLabel,
  validClauseIds,
  onSelectClause,
}: {
  event: AuditEventItem;
  stepLabel: string;
  validClauseIds: ReadonlySet<string> | readonly string[];
  onSelectClause?: (clauseRef: string) => void;
}) {
  return (
    <article
      data-testid="timeline-event-AUDIT_DECISION"
      className="min-w-0 max-w-full rounded-lg border border-slate-200 bg-white p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="font-mono-ag inline-flex items-center gap-1 rounded bg-slate-900 px-2 py-0.5 text-[11px] font-semibold text-white">
            <Cpu className="h-3 w-3" strokeWidth={1.75} />
            {stepLabel} · AUDIT_DECISION
          </span>
          {renderDecisionBadge(event.status)}
        </div>
        <span className="font-mono-ag tabular-nums text-[11px] text-slate-500">
          {formatUtcTimestamp(event.logged_at)}
        </span>
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">事件 ID (event_id)</dt>
          <dd className="font-mono-ag break-all text-slate-800">
            {sanitizeDisplay(event.event_id)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">制度版本</dt>
          <dd className="font-mono-ag break-all text-slate-800">
            {event.policy_version ? sanitizeDisplay(event.policy_version) : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">
            处理时间 (processed_at)
          </dt>
          <dd className="font-mono-ag tabular-nums text-slate-800">
            {formatUtcTimestamp(event.processed_at)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">员工编号</dt>
          <dd className="font-mono-ag break-all text-slate-800">
            {event.employee_id ? sanitizeDisplay(event.employee_id) : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">执行步骤 / LLM 调用</dt>
          <dd className="font-mono-ag tabular-nums text-slate-800">
            {event.steps_executed ?? "—"} 步 ·{" "}
            {event.llm_called === true
              ? "已调用 LLM"
              : event.llm_called === false
                ? "纯规则引擎（零 LLM）"
                : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">审核耗时 (latency_ms)</dt>
          <dd
            data-testid="timeline-latency"
            className="font-mono-ag tabular-nums text-slate-800"
          >
            {formatLatencyMs(event.latency_ms)}
          </dd>
        </div>
      </dl>

      <div className="min-w-0 max-w-full space-y-1">
        <div className="text-[11px] font-medium text-slate-500">
          原始报销事由 (claim_reason)
        </div>
        <div
          data-testid="timeline-claim-reason"
          className="min-w-0 max-w-full whitespace-pre-wrap break-all [overflow-wrap:anywhere] rounded-md border border-slate-200 bg-[#F8FAFC] p-2.5 text-xs leading-5 text-slate-800"
        >
          {event.claim_reason ? sanitizeDisplay(event.claim_reason) : "—"}
        </div>
      </div>

      <div className="min-w-0 max-w-full space-y-1.5">
        <div className="text-[11px] font-medium text-slate-500">
          初审告警明细 ({event.alerts.length})
        </div>
        {event.alerts.length === 0 ? (
          <div className="rounded-md border border-emerald-100 bg-emerald-50/50 px-3 py-2 text-xs text-emerald-800">
            无违规告警，符合自动放行标准。
          </div>
        ) : (
          <ul className="space-y-2">
            {event.alerts.map((alert) => (
              <li
                key={`${alert.rule_id}-${alert.policy_ref}-${alert.amount_diff}-${alert.message}`}
                className="min-w-0 max-w-full rounded-md border border-amber-200 bg-amber-50/50 p-2.5 space-y-1.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono-ag rounded bg-amber-100 px-1.5 py-0.5 text-[11px] font-semibold text-amber-900">
                      {sanitizeDisplay(alert.rule_id)}
                    </span>
                    <PolicyChip
                      clauseRef={alert.canonical_clause_id || alert.policy_ref}
                      validClauseIds={validClauseIds}
                      onSelect={onSelectClause}
                    />
                  </div>
                  <span
                    data-testid="timeline-alert-amount-diff"
                    className="font-mono-ag tabular-nums text-[11px] font-semibold text-amber-900"
                  >
                    超标差额: {formatCurrency(alert.amount_diff)}
                  </span>
                </div>
                <p className="min-w-0 max-w-full break-all [overflow-wrap:anywhere] text-slate-800">
                  {sanitizeDisplay(alert.message)}
                </p>
                {alert.related_claim_ids.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1 text-[11px] text-slate-600">
                    <span>关联单号:</span>
                    {alert.related_claim_ids.map((rid) => (
                      <span
                        key={rid}
                        className="font-mono-ag rounded border border-slate-200 bg-white px-1.5 py-0.5 break-all"
                      >
                        {sanitizeDisplay(rid)}
                      </span>
                    ))}
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </article>
  );
}

function TimelineOverrideCard({
  event,
  stepLabel,
  validClauseIds,
  onSelectClause,
}: {
  event: AuditEventItem;
  stepLabel: string;
  validClauseIds: ReadonlySet<string> | readonly string[];
  onSelectClause?: (clauseRef: string) => void;
}) {
  const originalRefs = event.original_policy_refs ?? [];

  return (
    <article
      data-testid="timeline-event-HUMAN_OVERRIDE"
      className="min-w-0 max-w-full rounded-lg border border-indigo-200 bg-indigo-50/30 p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-100 pb-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="font-mono-ag inline-flex items-center gap-1 rounded bg-indigo-800 px-2 py-0.5 text-[11px] font-semibold text-white">
            <UserCheck className="h-3 w-3" strokeWidth={1.75} />
            {stepLabel} · HUMAN_OVERRIDE
          </span>
          {renderOverrideActionBadge(event.decision)}
        </div>
        <span className="font-mono-ag tabular-nums text-[11px] text-slate-500">
          {formatUtcTimestamp(event.logged_at)}
        </span>
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">事件 ID (event_id)</dt>
          <dd className="font-mono-ag break-all text-slate-800">
            {sanitizeDisplay(event.event_id)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">审批人 (approver_id)</dt>
          <dd
            data-testid="timeline-approver-id"
            className="font-mono-ag break-all font-semibold text-indigo-950"
          >
            {event.approver_id ? sanitizeDisplay(event.approver_id) : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">
            特批动作 (override_action)
          </dt>
          <dd className="font-mono-ag text-slate-800">
            {event.decision ? sanitizeDisplay(event.decision) : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[11px] text-slate-500">终审时间 (decided_at)</dt>
          <dd className="font-mono-ag tabular-nums text-slate-800">
            {formatUtcTimestamp(event.decided_at)}
          </dd>
        </div>
      </dl>

      <div className="min-w-0 max-w-full space-y-1">
        <div className="text-[11px] font-medium text-indigo-900">
          人工特批 / 退单理由全文 (override_reason)
        </div>
        <div
          data-testid="timeline-override-reason"
          className="min-w-0 max-w-full whitespace-pre-wrap break-all [overflow-wrap:anywhere] rounded-md border border-indigo-200 bg-white p-2.5 text-xs leading-5 text-slate-900"
        >
          {event.override_reason ? sanitizeDisplay(event.override_reason) : "—"}
        </div>
      </div>

      <div className="min-w-0 max-w-full space-y-1.5">
        <div className="text-[11px] font-medium text-indigo-900">
          原始命中条款快照 (original_policy_refs)
        </div>
        <div
          data-testid="timeline-original-policy-refs"
          className="flex min-w-0 max-w-full flex-wrap gap-1.5"
        >
          {originalRefs.length === 0 ? (
            <span className="text-xs text-slate-500">无原始条款快照</span>
          ) : (
            originalRefs.map((ref) => (
              <PolicyChip
                key={ref}
                clauseRef={ref}
                validClauseIds={validClauseIds}
                onSelect={onSelectClause}
              />
            ))
          )}
        </div>
      </div>
    </article>
  );
}

/**
 * Strictly read-only T0 -> T1 lifecycle timeline drawer for a single claim_id.
 * Contains zero edit, override, or delete controls.
 */
export function AuditTimelineDrawer({
  claimId,
  onClose,
  validClauseIds,
  onSelectClause,
  client,
}: AuditTimelineDrawerProps) {
  const isOpen = Boolean(claimId);
  const query = useClaimAuditTimeline(claimId ?? undefined, client);

  useEffect(() => {
    if (!isOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  const sortedEvents = useMemo(
    () => sortTimelineEvents(query.data?.items ?? []),
    [query.data?.items],
  );

  if (!isOpen || !claimId) {
    return null;
  }

  return (
    <div
      data-testid="audit-timeline-drawer"
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/30"
      role="dialog"
      aria-modal="true"
      aria-label={`单据全生命周期时间轴 ${sanitizeDisplay(claimId)}`}
    >
      <div className="fixed inset-0" onClick={onClose} aria-hidden="true" />
      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-slate-200 bg-[#F8FAFC] shadow-lg">
        <header className="flex items-center justify-between gap-3 border-b border-slate-200 bg-white px-5 py-3.5">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <Clock
                className="h-4 w-4 shrink-0 text-[#1E3A8A]"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <h2 className="text-sm font-semibold text-slate-900">
                单据全生命周期时间轴 (T0 → T1)
              </h2>
              <span className="inline-flex items-center gap-1 rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[11px] font-medium text-[#1E3A8A]">
                <Lock className="h-3 w-3" strokeWidth={1.75} />
                严格只读
              </span>
            </div>
            <p className="font-mono-ag break-all text-xs text-slate-600">
              claim_id: {sanitizeDisplay(claimId)}
            </p>
          </div>
          <button
            type="button"
            data-testid="close-timeline-drawer-btn"
            onClick={onClose}
            aria-label="关闭生命周期时间轴抽屉"
            className="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md border border-slate-200 bg-white text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </header>

        <div className="min-w-0 flex-1 overflow-y-auto p-5 space-y-4">
          {query.isPending ? (
            <div
              data-testid="timeline-drawer-loading"
              aria-busy="true"
              className="space-y-3"
            >
              <div className="h-28 rounded-lg border border-slate-200 bg-white animate-pulse" />
              <div className="h-28 rounded-lg border border-slate-200 bg-white animate-pulse" />
            </div>
          ) : null}

          {query.isError ? (
            <ErrorBanner
              error={query.error}
              onRetry={() => {
                void query.refetch();
              }}
            />
          ) : null}

          {query.isSuccess && sortedEvents.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-white p-6 text-center text-xs text-slate-500">
              未查询到该单号的审计事件记录。
            </div>
          ) : null}

          {query.isSuccess && sortedEvents.length > 0 ? (
            <div
              data-testid="timeline-events-list"
              className="min-w-0 max-w-full space-y-4"
            >
              <div className="flex items-center gap-2 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs text-slate-600">
                <ShieldCheck
                  className="h-4 w-4 shrink-0 text-[#1E3A8A]"
                  strokeWidth={1.75}
                />
                <span className="font-mono-ag tabular-nums">
                  共串联 {sortedEvents.length} 条不可篡改账本事件（按时间顺序 T0
                  → T{Math.max(0, sortedEvents.length - 1)} 排列）
                </span>
              </div>

              {sortedEvents.map((event, index) => {
                const stepLabel = `T${index}`;
                return event.event_type === "HUMAN_OVERRIDE" ? (
                  <TimelineOverrideCard
                    key={`${event.event_id}-${event.seq}`}
                    event={event}
                    stepLabel={stepLabel}
                    validClauseIds={validClauseIds}
                    onSelectClause={onSelectClause}
                  />
                ) : (
                  <TimelineDecisionCard
                    key={`${event.event_id}-${event.seq}`}
                    event={event}
                    stepLabel={stepLabel}
                    validClauseIds={validClauseIds}
                    onSelectClause={onSelectClause}
                  />
                );
              })}
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
