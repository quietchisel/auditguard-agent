import {
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  RefreshCw,
  Search,
} from "lucide-react";
import type { ClaimListResponse, ClaimSummaryItem } from "../../api/client.ts";
import { useViewMode } from "../../context/WorkbenchContext.tsx";
import { cn } from "../../lib/cn.ts";
import { formatCurrency } from "../../lib/money.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import { PolicyChip } from "../PolicyChip.tsx";
import { type AuditStatusKind, StatusBadge } from "../StatusBadge.tsx";
import type {
  EffectiveStatusFilterValue,
  ReviewsUrlState,
  RuleIdFilterValue,
} from "./reviewsUtils.ts";

export interface ReviewQueuePanelProps {
  urlState: ReviewsUrlState;
  data: ClaimListResponse | undefined;
  isPending: boolean;
  isFetching: boolean;
  error: unknown;
  validClauseIds: ReadonlySet<string>;
  onSelectClause: (clauseRef: string) => void;
  onSelectClaim: (claimId: string) => void;
  onUpdateFilters: (patch: Partial<Omit<ReviewsUrlState, "claimId">>) => void;
  onRefresh: () => void;
}

function resolveQueueBadgeStatus(item: ClaimSummaryItem): AuditStatusKind {
  if (
    item.effective_status === "NEEDS_HUMAN_REVIEW" &&
    item.has_system_fallback
  ) {
    return "SYSTEM_FALLBACK";
  }
  return item.effective_status;
}

const RULE_BUSINESS_LABELS: Record<string, string> = {
  RULE_0: "格式校验",
  RULE_A: "住宿超标",
  RULE_B: "拆单/超额",
  RULE_C: "语义风控",
};

function hasNonZeroDiff(diff: string | null | undefined): boolean {
  if (!diff) {
    return false;
  }
  const trimmed = diff.trim();
  return (
    trimmed.length > 0 &&
    trimmed !== "0" &&
    trimmed !== "0.0" &&
    trimmed !== "0.00"
  );
}

export function ReviewQueuePanel({
  urlState,
  data,
  isPending,
  isFetching,
  error,
  validClauseIds,
  onSelectClause,
  onSelectClaim,
  onUpdateFilters,
  onRefresh,
}: ReviewQueuePanelProps) {
  const { isEngineering } = useViewMode();
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const pageSize = data?.page_size ?? 20;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <section
      aria-label="待复核队列与筛选栏"
      data-testid="review-queue-panel"
      className="flex min-w-0 flex-col rounded-lg border border-slate-200 bg-white"
    >
      {/* Header */}
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 px-3.5 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <ClipboardList
            className="h-4 w-4 shrink-0 text-[#1E3A8A]"
            strokeWidth={1.75}
          />
          <h2 className="truncate text-sm font-semibold text-slate-900">
            复核队列
          </h2>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {data ? (
            <span
              data-testid="queue-pending-summary"
              className="font-mono-ag text-[11px] text-slate-600 tabular-nums"
            >
              待审 {data.pending_review_count} · 命中 {data.total}
            </span>
          ) : null}
          <button
            type="button"
            onClick={onRefresh}
            disabled={isFetching}
            title="刷新队列"
            aria-label="刷新队列"
            className="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded border border-slate-200 text-slate-600 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", isFetching && "animate-spin")}
              strokeWidth={1.75}
            />
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="space-y-2 border-b border-slate-200 bg-[#F8FAFC] p-3">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <input
            type="search"
            data-testid="filter-search"
            aria-label="搜索单号、员工或商户"
            placeholder="搜索单号 / 员工 / 商户…"
            value={urlState.q}
            onChange={(e) => onUpdateFilters({ q: e.target.value, page: 1 })}
            className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 md:grid-cols-1">
          <label className="min-w-0 space-y-1">
            <span className="block text-[10px] font-medium text-slate-500">
              单据状态
            </span>
            <select
              data-testid="filter-status"
              aria-label="单据状态筛选"
              value={urlState.effectiveStatus}
              onChange={(e) =>
                onUpdateFilters({
                  effectiveStatus: e.target.value as EffectiveStatusFilterValue,
                  page: 1,
                })
              }
              className="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 focus:border-[#1E3A8A] focus:outline-none"
            >
              <option value="NEEDS_HUMAN_REVIEW">待人工复核</option>
              <option value="OVERRIDDEN_APPROVED">已特批放行</option>
              <option value="OVERRIDDEN_REJECTED">已确认退单</option>
              <option value="AUTO_PASS">自动放行</option>
              <option value="ALL">全部状态</option>
            </select>
          </label>

          <label className="min-w-0 space-y-1">
            <span className="block text-[10px] font-medium text-slate-500">
              触发规则
            </span>
            <select
              data-testid="filter-rule"
              aria-label="触发规则筛选"
              value={urlState.ruleId}
              onChange={(e) =>
                onUpdateFilters({
                  ruleId: e.target.value as RuleIdFilterValue | "",
                  page: 1,
                })
              }
              className="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 focus:border-[#1E3A8A] focus:outline-none"
            >
              <option value="">全部规则</option>
              <option value="RULE_0">
                {isEngineering ? "RULE_0 (格式短路)" : "格式校验拦截"}
              </option>
              <option value="RULE_A">
                {isEngineering ? "RULE_A (住宿超标)" : "住宿标准超标"}
              </option>
              <option value="RULE_B">
                {isEngineering ? "RULE_B (拆单/超额)" : "拆单/超额风险"}
              </option>
              <option value="RULE_C">
                {isEngineering ? "RULE_C (语义审查)" : "语义合规审查"}
              </option>
            </select>
          </label>

          <label className="min-w-0 space-y-1">
            <span className="block text-[10px] font-medium text-slate-500">
              系统兜底降级
            </span>
            <select
              data-testid="filter-fallback"
              aria-label="兜底降级筛选"
              value={urlState.hasFallback}
              onChange={(e) =>
                onUpdateFilters({
                  hasFallback: e.target.value as "" | "true" | "false",
                  page: 1,
                })
              }
              className="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 focus:border-[#1E3A8A] focus:outline-none"
            >
              <option value="">全部单据</option>
              <option value="true">仅含兜底降级 (Fallback)</option>
              <option value="false">不含兜底降级</option>
            </select>
          </label>
        </div>
      </div>

      {/* Queue List */}
      <div className="flex-1 p-2.5 space-y-2">
        {error ? (
          <ErrorBanner error={error} onRetry={onRefresh} />
        ) : isPending ? (
          <div
            data-testid="queue-loading"
            className="rounded-md border border-slate-200 bg-slate-50 p-4 text-center text-xs text-slate-500"
          >
            正在加载复核队列…
          </div>
        ) : items.length === 0 ? (
          <div
            data-testid="queue-empty"
            className="rounded-md border border-dashed border-slate-200 bg-[#F8FAFC] p-5 text-center space-y-1"
          >
            <div className="text-xs font-medium text-slate-700">
              当前筛选条件下暂无单据
            </div>
            <p className="text-[11px] text-slate-500">
              可切换状态筛选为「全部状态」或在沙盒提交新的待审报销单。
            </p>
          </div>
        ) : (
          <ul
            data-testid="review-queue-list"
            className="space-y-2"
            aria-label="报销单待复核列表"
          >
            {items.map((item) => {
              const isSelected = urlState.claimId === item.claim_id;
              return (
                <li
                  key={item.claim_id}
                  data-testid={`queue-item-${item.claim_id}`}
                  data-selected={isSelected ? "true" : "false"}
                  className={cn(
                    "rounded-md border transition-colors",
                    isSelected
                      ? "border-[#1E3A8A] bg-blue-50/50 ring-1 ring-[#1E3A8A]/20"
                      : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/60",
                  )}
                >
                  <button
                    type="button"
                    data-testid={`queue-select-${item.claim_id}`}
                    aria-pressed={isSelected}
                    onClick={() => onSelectClaim(item.claim_id)}
                    className="w-full cursor-pointer p-2.5 text-left space-y-1.5 focus:outline-none"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span className="font-mono-ag text-xs font-semibold text-slate-900">
                        {sanitizeDisplay(item.claim_id)}
                      </span>
                      <StatusBadge
                        status={resolveQueueBadgeStatus(item)}
                        compact
                      />
                    </div>

                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono-ag truncate text-slate-600">
                        {sanitizeDisplay(item.employee_id ?? "—")}
                      </span>
                      <span className="font-mono-ag shrink-0 font-semibold text-slate-900 tabular-nums">
                        {formatCurrency(item.amount)}
                      </span>
                    </div>

                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="truncate text-slate-600">
                        {sanitizeDisplay(item.merchant ?? "未填写商户")}
                      </span>
                      {hasNonZeroDiff(item.max_amount_diff) ? (
                        <span className="font-mono-ag shrink-0 rounded bg-red-50 px-1 py-0.5 text-[10px] font-medium text-red-700 tabular-nums">
                          差额 {formatCurrency(item.max_amount_diff)}
                        </span>
                      ) : null}
                    </div>
                  </button>

                  {(item.policy_refs ?? []).length > 0 ||
                  (item.rule_ids ?? []).length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1 border-t border-slate-100 px-2.5 py-1.5">
                      {(item.rule_ids ?? []).map((ruleId) =>
                        isEngineering ? (
                          <span
                            key={ruleId}
                            data-testid="queue-item-rule-id"
                            className="font-mono-ag rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[10px] font-semibold text-slate-700"
                          >
                            {sanitizeDisplay(ruleId)}
                          </span>
                        ) : (
                          <span
                            key={ruleId}
                            className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-medium text-slate-600"
                          >
                            {RULE_BUSINESS_LABELS[ruleId] ?? "合规风险"}
                          </span>
                        ),
                      )}
                      {(item.policy_refs ?? []).map((ref) => (
                        <PolicyChip
                          key={ref}
                          clauseRef={ref}
                          validClauseIds={validClauseIds}
                          onSelect={onSelectClause}
                        />
                      ))}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* Pagination & Shortcut Hint */}
      <div
        data-testid="queue-pagination"
        className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 bg-[#F8FAFC] px-3 py-2 text-[11px] text-slate-600"
      >
        <span className="text-[10px] text-slate-500">
          快捷键{" "}
          <kbd className="font-mono-ag rounded border border-slate-300 bg-white px-1 py-0.5 text-[10px] text-slate-700">
            J
          </kbd>{" "}
          /{" "}
          <kbd className="font-mono-ag rounded border border-slate-300 bg-white px-1 py-0.5 text-[10px] text-slate-700">
            K
          </kbd>{" "}
          切换单据
        </span>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            data-testid="pagination-prev"
            disabled={urlState.page <= 1}
            onClick={() =>
              onUpdateFilters({ page: Math.max(1, urlState.page - 1) })
            }
            className="inline-flex cursor-pointer items-center rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
            aria-label="上一页"
          >
            <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          </button>
          <span
            data-testid="pagination-info"
            className="font-mono-ag tabular-nums"
          >
            {urlState.page} / {totalPages}
          </span>
          <button
            type="button"
            data-testid="pagination-next"
            disabled={urlState.page >= totalPages}
            onClick={() =>
              onUpdateFilters({ page: Math.min(totalPages, urlState.page + 1) })
            }
            className="inline-flex cursor-pointer items-center rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
            aria-label="下一页"
          >
            <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
          </button>
        </div>
      </div>
    </section>
  );
}
