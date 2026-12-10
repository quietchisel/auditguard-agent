import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ChevronLeft, ChevronRight, Eye, Inbox } from "lucide-react";
import { useMemo } from "react";
import type { AuditEventItem } from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { PolicyChip } from "../PolicyChip.tsx";
import { formatUtcTimestamp } from "../reviews/reviewsUtils.ts";
import { type AuditStatusKind, StatusBadge } from "../StatusBadge.tsx";
import { extractEventPolicyRefs } from "./auditTrailUtils.ts";

export interface AuditEventsTableProps {
  items: readonly AuditEventItem[];
  page: number;
  pageSize: number;
  total: number;
  hasActiveFilters: boolean;
  isPending: boolean;
  validClauseIds: ReadonlySet<string> | readonly string[];
  onSelectClause?: (clauseRef: string) => void;
  onInspectTimeline: (claimId: string) => void;
  onPageChange: (nextPage: number) => void;
}

function resolveEventOutcomeBadge(
  event: AuditEventItem,
): AuditStatusKind | null {
  if (event.event_type === "HUMAN_OVERRIDE") {
    if (event.decision === "APPROVE") {
      return "OVERRIDDEN_APPROVED";
    }
    if (event.decision === "REJECT") {
      return "OVERRIDDEN_REJECTED";
    }
    return null;
  }
  if (
    event.status === "AUTO_PASS" ||
    event.status === "NEEDS_HUMAN_REVIEW" ||
    event.status === "SYSTEM_FALLBACK"
  ) {
    return event.status;
  }
  return null;
}

export function AuditEventsTable({
  items,
  page,
  pageSize,
  total,
  hasActiveFilters,
  isPending,
  validClauseIds,
  onSelectClause,
  onInspectTimeline,
  onPageChange,
}: AuditEventsTableProps) {
  const columns = useMemo<ColumnDef<AuditEventItem, unknown>[]>(
    () => [
      {
        id: "logged_at",
        header: "UTC 时间",
        cell: ({ row }) => (
          <span className="font-mono-ag tabular-nums whitespace-nowrap text-xs text-slate-700">
            {formatUtcTimestamp(row.original.logged_at)}
          </span>
        ),
      },
      {
        id: "event_type",
        header: "事件类型",
        cell: ({ row }) => {
          const isOverride = row.original.event_type === "HUMAN_OVERRIDE";
          return (
            <span
              data-event-type={row.original.event_type}
              className={
                isOverride
                  ? "font-mono-ag inline-flex items-center rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-800 whitespace-nowrap"
                  : "font-mono-ag inline-flex items-center rounded border border-slate-200 bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-700 whitespace-nowrap"
              }
            >
              {sanitizeDisplay(row.original.event_type)}
            </span>
          );
        },
      },
      {
        id: "claim_id",
        header: "单号 (claim_id)",
        cell: ({ row }) => (
          <div className="min-w-0 max-w-[180px] break-all font-mono-ag text-xs font-medium text-slate-900">
            {sanitizeDisplay(row.original.claim_id)}
          </div>
        ),
      },
      {
        id: "employee_id",
        header: "员工",
        cell: ({ row }) => (
          <div className="min-w-0 max-w-[140px] break-all font-mono-ag text-xs text-slate-700">
            {row.original.employee_id
              ? sanitizeDisplay(row.original.employee_id)
              : "—"}
          </div>
        ),
      },
      {
        id: "approver_id",
        header: "审批人",
        cell: ({ row }) => (
          <div className="min-w-0 max-w-[150px] break-all font-mono-ag text-xs text-slate-700">
            {row.original.approver_id
              ? sanitizeDisplay(row.original.approver_id)
              : "—"}
          </div>
        ),
      },
      {
        id: "outcome",
        header: "结论 / 特批动作",
        cell: ({ row }) => {
          const statusKind = resolveEventOutcomeBadge(row.original);
          if (statusKind) {
            return <StatusBadge status={statusKind} compact />;
          }
          const fallbackLabel =
            row.original.decision || row.original.status || "—";
          return (
            <span className="font-mono-ag text-xs text-slate-600 break-all">
              {sanitizeDisplay(fallbackLabel)}
            </span>
          );
        },
      },
      {
        id: "policy_refs",
        header: "命中 / 快照条款",
        cell: ({ row }) => {
          const refs = extractEventPolicyRefs(row.original);
          if (refs.length === 0) {
            return <span className="text-xs text-slate-400">—</span>;
          }
          return (
            <div className="flex min-w-0 max-w-[220px] flex-wrap gap-1">
              {refs.map((ref) => (
                <PolicyChip
                  key={ref}
                  clauseRef={ref}
                  validClauseIds={validClauseIds}
                  onSelect={onSelectClause}
                />
              ))}
            </div>
          );
        },
      },
      {
        id: "reason_preview",
        header: "事由 / 特批理由预览",
        cell: ({ row }) => {
          const rawReason =
            row.original.event_type === "HUMAN_OVERRIDE"
              ? row.original.override_reason
              : row.original.claim_reason;
          if (!rawReason) {
            return <span className="text-xs text-slate-400">—</span>;
          }
          const safeText = sanitizeDisplay(rawReason);
          const preview =
            safeText.length > 240 ? `${safeText.slice(0, 240)}…` : safeText;
          return (
            <div
              data-testid={`event-reason-${row.original.event_id}`}
              className="min-w-0 max-w-[260px] break-all [overflow-wrap:anywhere] text-xs text-slate-700 line-clamp-2"
            >
              {preview}
            </div>
          );
        },
      },
      {
        id: "actions",
        header: "操作",
        cell: ({ row }) => (
          <button
            type="button"
            data-testid={`inspect-timeline-btn-${row.original.event_id}`}
            onClick={(e) => {
              e.stopPropagation();
              onInspectTimeline(row.original.claim_id);
            }}
            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-[#1E3A8A] whitespace-nowrap transition-colors hover:border-blue-300 hover:bg-blue-50"
          >
            <Eye className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
            <span>查看时间轴</span>
          </button>
        ),
      },
    ],
    [validClauseIds, onSelectClause, onInspectTimeline],
  );

  const table = useReactTable({
    data: items as AuditEventItem[],
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (row) => `${row.event_id}-${row.seq}`,
  });

  const rows = table.getRowModel().rows;
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));

  return (
    <section
      data-testid="audit-events-table-section"
      className="min-w-0 max-w-full rounded-lg border border-slate-200 bg-white overflow-hidden"
    >
      <div className="min-w-0 max-w-full overflow-x-auto">
        <table
          data-testid="audit-events-table"
          className="w-full border-collapse text-left text-[13px] leading-[18px]"
        >
          <thead className="bg-[#F1F5F9] text-xs font-medium text-slate-600">
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id} className="border-b border-slate-200">
                {headerGroup.headers.map((header) => (
                  <th
                    key={header.id}
                    scope="col"
                    className="px-3 py-2.5 font-semibold whitespace-nowrap select-none"
                  >
                    {header.isPlaceholder
                      ? null
                      : flexRender(
                          header.column.columnDef.header,
                          header.getContext(),
                        )}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-slate-200">
            {isPending ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-10 text-center text-xs text-slate-500"
                >
                  正在加载不可篡改审计事件流…
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="px-4 py-12 text-center">
                  <div
                    data-testid="audit-events-empty-state"
                    className="mx-auto flex max-w-md flex-col items-center gap-2 text-slate-500"
                  >
                    <Inbox
                      className="h-6 w-6 text-slate-400"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                    <p className="text-xs font-medium text-slate-700">
                      {hasActiveFilters
                        ? "当前筛选条件下未命中任何审计事件"
                        : "审计账本暂无已落盘事件"}
                    </p>
                    <p className="text-[11px] text-slate-500">
                      {hasActiveFilters
                        ? "请放宽或重置筛选条件后重新检索。"
                        : "在单笔审单沙盒或分屏复核工作台执行操作后，不可篡改事件将自动写入黑匣子。"}
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              rows.map((row) => (
                <tr
                  key={row.id}
                  data-testid={`audit-event-row-${row.original.event_id}`}
                  onClick={() => onInspectTimeline(row.original.claim_id)}
                  className="cursor-pointer bg-white transition-colors hover:bg-slate-50"
                >
                  {row.getVisibleCells().map((cell) => (
                    <td
                      key={cell.id}
                      className="min-w-0 px-3 py-2.5 align-top text-slate-800"
                    >
                      {flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext(),
                      )}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Bar */}
      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-600">
        <div
          data-testid="audit-pagination-summary"
          className="font-mono-ag tabular-nums"
        >
          第 {page} / {totalPages} 页 · 共 {total} 条事件
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            data-testid="audit-prev-page-btn"
            disabled={page <= 1}
            onClick={() => onPageChange(Math.max(1, page - 1))}
            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            <span>上一页</span>
          </button>

          <button
            type="button"
            data-testid="audit-next-page-btn"
            disabled={page >= totalPages}
            onClick={() => onPageChange(Math.min(totalPages, page + 1))}
            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <span>下一页</span>
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </footer>
    </section>
  );
}
