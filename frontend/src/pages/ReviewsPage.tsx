import type { ColumnDef } from "@tanstack/react-table";
import { ClipboardCheck } from "lucide-react";
import { useMemo } from "react";
import type { ClaimSummaryItem } from "../api/client.ts";
import { useClaims } from "../api/queries.ts";
import { DataTable } from "../components/DataTable.tsx";
import { ErrorBanner } from "../components/ErrorBanner.tsx";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { PolicyChip } from "../components/PolicyChip.tsx";
import {
  type AuditStatusKind,
  StatusBadge,
} from "../components/StatusBadge.tsx";
import { useWorkbench } from "../context/WorkbenchContext.tsx";
import { formatCurrency } from "../lib/money.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

function resolveClaimBadgeStatus(item: ClaimSummaryItem): AuditStatusKind {
  if (
    item.effective_status === "NEEDS_HUMAN_REVIEW" &&
    item.has_system_fallback
  ) {
    return "SYSTEM_FALLBACK";
  }
  return item.effective_status;
}

function ReviewsQueuePreviewPanel() {
  const { client, validClauseIds, openClause } = useWorkbench();
  const claimsQuery = useClaims({ page: 1, page_size: 20 }, client);

  const columns = useMemo<ColumnDef<ClaimSummaryItem, unknown>[]>(
    () => [
      {
        accessorKey: "claim_id",
        header: "报销单号",
        cell: ({ row }) => (
          <span className="font-mono-ag font-medium text-slate-900">
            {sanitizeDisplay(row.original.claim_id)}
          </span>
        ),
      },
      {
        accessorKey: "employee_id",
        header: "提报员工",
        cell: ({ row }) => (
          <span className="font-mono-ag text-slate-600">
            {sanitizeDisplay(row.original.employee_id ?? "—")}
          </span>
        ),
      },
      {
        accessorKey: "merchant",
        header: "商户",
        cell: ({ row }) => (
          <span className="text-slate-700">
            {sanitizeDisplay(row.original.merchant ?? "—")}
          </span>
        ),
      },
      {
        accessorKey: "amount",
        header: "报销金额",
        meta: { align: "right", isNumeric: true },
        cell: ({ row }) => (
          <span className="font-mono-ag font-medium text-slate-900 tabular-nums">
            {formatCurrency(row.original.amount)}
          </span>
        ),
      },
      {
        accessorKey: "effective_status",
        header: "当前状态",
        cell: ({ row }) => (
          <StatusBadge status={resolveClaimBadgeStatus(row.original)} compact />
        ),
      },
      {
        accessorKey: "policy_refs",
        header: "引用条款",
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {(row.original.policy_refs ?? []).length === 0 ? (
              <span className="text-xs text-slate-400">—</span>
            ) : (
              (row.original.policy_refs ?? []).map((ref) => (
                <PolicyChip
                  key={ref}
                  clauseRef={ref}
                  validClauseIds={validClauseIds}
                  onSelect={openClause}
                />
              ))
            )}
          </div>
        ),
      },
    ],
    [validClauseIds, openClause],
  );

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ClipboardCheck
            className="h-4 w-4 text-[#1E3A8A]"
            strokeWidth={1.75}
          />
          <h2 className="text-sm font-semibold text-slate-900">
            待审单据只读快照 (/api/v1/claims)
          </h2>
        </div>
        {claimsQuery.isSuccess ? (
          <span className="font-mono-ag text-xs text-slate-600 tabular-nums">
            待复核 {claimsQuery.data.pending_review_count} / 总计{" "}
            {claimsQuery.data.total}
          </span>
        ) : null}
      </div>

      {claimsQuery.isError ? (
        <ErrorBanner
          error={claimsQuery.error}
          onRetry={() => {
            void claimsQuery.refetch();
          }}
        />
      ) : claimsQuery.isPending ? (
        <div className="h-32 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-500">
          正在拉取待审队列…
        </div>
      ) : (
        <DataTable
          data={claimsQuery.data.items}
          columns={columns}
          getRowId={(row) => row.claim_id}
          emptyMessage="当前无待复核单据。下一阶段 PR 将接入三栏分屏复核与 SoD 防抵赖特批面板。"
        />
      )}
    </section>
  );
}

export function ReviewsPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          分屏复核工作台 (HITL Review Workbench)
        </h1>
        <p className="text-xs text-slate-500">
          当前为 PR #5 路由骨架与只读队列联通视图；三栏证据链对照与 SoD
          特批写接口将于后续 PR 交付。
        </p>
      </div>

      <ErrorBoundary panelTitle="待审单据只读快照">
        <ReviewsQueuePreviewPanel />
      </ErrorBoundary>
    </div>
  );
}
