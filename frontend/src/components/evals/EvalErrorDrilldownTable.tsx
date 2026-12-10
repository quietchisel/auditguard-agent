import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ChevronDown, ChevronRight, FileWarning } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import type { EvalErrorCaseView } from "../../api/client.ts";
import { cn } from "../../lib/cn.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import {
  buildDrilldownRows,
  type EvalDrilldownFilter,
  type EvalDrilldownRow,
  filterDrilldownRows,
  formatCategoryLabel,
} from "./evalsUtils.ts";

export interface EvalErrorDrilldownTableProps {
  errorCases: readonly EvalErrorCaseView[];
  completedCount: number;
  plannedCount: number;
  status: string | null | undefined;
}

const FILTER_TABS: readonly {
  key: EvalDrilldownFilter;
  label: string;
}[] = [
  { key: "ALL", label: "全部" },
  { key: "FN", label: "漏报 (FN)" },
  { key: "FP", label: "误报 (FP)" },
  { key: "MISSING_CITATION", label: "缺引 (MISSING_CITATION)" },
  { key: "UNEXECUTED", label: "未执行 (UNEXECUTED)" },
  { key: "ANOMALY", label: "异常/降级" },
];

function getRowBadgeStyle(row: EvalDrilldownRow): string {
  if (row.kind === "UNEXECUTED") {
    return "border-slate-300 bg-slate-100 text-slate-600";
  }
  if (row.is_infra_fallback || row.error_category === "MODEL_ANOMALY") {
    return "border-fuchsia-200 bg-fuchsia-50 text-fuchsia-800";
  }
  if (row.error_category === "FN") {
    return "border-red-200 bg-red-50 text-red-800";
  }
  if (row.error_category === "FP") {
    return "border-amber-200 bg-amber-50 text-amber-800";
  }
  return "border-indigo-200 bg-indigo-50 text-indigo-800";
}

export function EvalErrorDrilldownTable({
  errorCases,
  completedCount,
  plannedCount,
  status,
}: EvalErrorDrilldownTableProps) {
  const [activeFilter, setActiveFilter] = useState<EvalDrilldownFilter>("ALL");
  const [expandedRowIds, setExpandedRowIds] = useState<ReadonlySet<string>>(
    () => new Set(),
  );

  const allRows = useMemo(
    () => buildDrilldownRows(errorCases, completedCount, plannedCount, status),
    [errorCases, completedCount, plannedCount, status],
  );

  const counts = useMemo(
    () => ({
      ALL: allRows.length,
      FN: filterDrilldownRows(allRows, "FN").length,
      FP: filterDrilldownRows(allRows, "FP").length,
      MISSING_CITATION: filterDrilldownRows(allRows, "MISSING_CITATION").length,
      UNEXECUTED: filterDrilldownRows(allRows, "UNEXECUTED").length,
      ANOMALY: filterDrilldownRows(allRows, "ANOMALY").length,
    }),
    [allRows],
  );

  const filteredRows = useMemo(
    () => filterDrilldownRows(allRows, activeFilter),
    [allRows, activeFilter],
  );

  const toggleExpanded = (rowId: string): void => {
    setExpandedRowIds((prev) => {
      const next = new Set(prev);
      if (next.has(rowId)) {
        next.delete(rowId);
      } else {
        next.add(rowId);
      }
      return next;
    });
  };

  const columns = useMemo<ColumnDef<EvalDrilldownRow, unknown>[]>(
    () => [
      {
        id: "expand",
        header: "",
        cell: ({ row }) => {
          const isExpanded = expandedRowIds.has(row.original.row_id);
          return (
            <span className="inline-flex items-center text-slate-400">
              {isExpanded ? (
                <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.75} />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              )}
            </span>
          );
        },
      },
      {
        accessorKey: "case_id",
        header: "考题 ID",
        cell: ({ row }) => (
          <span
            className={cn(
              "font-mono-ag text-xs font-medium",
              row.original.kind === "UNEXECUTED"
                ? "text-slate-500"
                : "text-slate-900",
            )}
          >
            {sanitizeDisplay(row.original.case_id)}
          </span>
        ),
      },
      {
        accessorKey: "error_category",
        header: "诊断标签",
        cell: ({ row }) => {
          const item = row.original;
          const isUnexecuted = item.kind === "UNEXECUTED";
          return (
            <span
              data-testid={
                isUnexecuted
                  ? "unexecuted-badge"
                  : `error-badge-${item.error_category}`
              }
              className={cn(
                "inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold whitespace-nowrap",
                getRowBadgeStyle(item),
              )}
            >
              {isUnexecuted ? "未执行" : sanitizeDisplay(item.error_label)}
            </span>
          );
        },
      },
      {
        accessorKey: "category_tag",
        header: "考区",
        cell: ({ row }) => (
          <span className="text-xs text-slate-600">
            {row.original.kind === "UNEXECUTED"
              ? "未执行"
              : formatCategoryLabel(row.original.category_tag)}
          </span>
        ),
      },
      {
        accessorKey: "expected_status",
        header: "预期状态",
        cell: ({ row }) => (
          <span className="font-mono-ag text-[11px] text-slate-600">
            {sanitizeDisplay(row.original.expected_status)}
          </span>
        ),
      },
      {
        accessorKey: "actual_status",
        header: "实际状态",
        cell: ({ row }) => (
          <span
            className={cn(
              "font-mono-ag text-[11px]",
              row.original.kind === "UNEXECUTED"
                ? "text-slate-400"
                : "text-slate-800 font-medium",
            )}
          >
            {row.original.kind === "UNEXECUTED"
              ? "未执行 (UNEXECUTED)"
              : sanitizeDisplay(row.original.actual_status)}
          </span>
        ),
      },
      {
        accessorKey: "description",
        header: "摘要说明",
        cell: ({ row }) => (
          <span className="block min-w-[180px] max-w-xs whitespace-normal break-words [overflow-wrap:anywhere] text-xs text-slate-600">
            {sanitizeDisplay(row.original.description)}
          </span>
        ),
      },
    ],
    [expandedRowIds],
  );

  const table = useReactTable({
    data: filteredRows,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (row) => row.row_id,
  });

  return (
    <section
      data-testid="eval-drilldown-section"
      className="rounded-lg border border-slate-200 bg-white p-4 space-y-3"
      aria-label="错题与未执行题钻取表"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileWarning
            className="h-4 w-4 text-[#1E3A8A]"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <h2 className="text-sm font-semibold text-slate-900">
            错题与未执行题钻取表
          </h2>
          <span className="font-mono-ag tabular-nums text-xs text-slate-500">
            ({filteredRows.length} 条)
          </span>
        </div>

        {/* Filter Tabs */}
        <div
          role="tablist"
          aria-label="错题类型筛选"
          className="flex flex-wrap items-center gap-1.5"
        >
          {FILTER_TABS.map((tab) => {
            const isSelected = activeFilter === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={isSelected}
                data-testid={`drilldown-filter-${tab.key}`}
                onClick={() => setActiveFilter(tab.key)}
                className={cn(
                  "inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors",
                  isSelected
                    ? "border-[#1E3A8A] bg-[#1E3A8A] text-white"
                    : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50",
                )}
              >
                <span>{tab.label}</span>
                <span
                  className={cn(
                    "font-mono-ag tabular-nums rounded px-1 text-[10px]",
                    isSelected
                      ? "bg-white/20 text-white"
                      : "bg-slate-100 text-slate-600",
                  )}
                >
                  {counts[tab.key]}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* TanStack Table */}
      <div className="min-w-0 max-w-full overflow-x-auto overflow-y-auto rounded-md border border-slate-200 max-h-[460px]">
        <table
          data-testid="eval-drilldown-table"
          className="w-full border-collapse text-left text-[13px] leading-[18px]"
        >
          <thead className="sticky top-0 z-10 bg-[#F1F5F9] text-xs font-medium text-slate-600">
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id} className="border-b border-slate-200">
                {headerGroup.headers.map((header) => (
                  <th
                    key={header.id}
                    scope="col"
                    className="px-3 py-2 font-semibold whitespace-nowrap select-none"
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
            {table.getRowModel().rows.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-8 text-center text-xs text-slate-500"
                >
                  当前筛选条件下无错题或未执行考题
                </td>
              </tr>
            ) : (
              table.getRowModel().rows.map((row) => {
                const item = row.original;
                const isExpanded = expandedRowIds.has(item.row_id);
                const isUnexecuted = item.kind === "UNEXECUTED";

                return (
                  <Fragment key={row.id}>
                    <tr
                      data-testid={`drilldown-row-${item.case_id}`}
                      data-row-kind={item.kind}
                      onClick={() => toggleExpanded(item.row_id)}
                      className={cn(
                        "h-10 cursor-pointer transition-colors",
                        isUnexecuted
                          ? "bg-slate-50/90 text-slate-500 hover:bg-slate-100/80"
                          : "bg-white hover:bg-slate-50",
                      )}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td
                          key={cell.id}
                          className={cn(
                            "px-3 py-2 align-middle",
                            cell.column.id === "description"
                              ? "whitespace-normal"
                              : "whitespace-nowrap",
                          )}
                        >
                          {flexRender(
                            cell.column.columnDef.cell,
                            cell.getContext(),
                          )}
                        </td>
                      ))}
                    </tr>
                    {isExpanded ? (
                      <tr
                        data-testid={`drilldown-detail-${item.case_id}`}
                        className="bg-[#F8FAFC]"
                      >
                        <td
                          colSpan={columns.length}
                          className="px-4 py-3 text-xs text-slate-700"
                        >
                          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                            <div>
                              <span className="font-semibold text-slate-600">
                                预期状态：
                              </span>
                              <span className="font-mono-ag">
                                {sanitizeDisplay(item.expected_status)}
                              </span>
                            </div>
                            <div>
                              <span className="font-semibold text-slate-600">
                                实际状态：
                              </span>
                              <span className="font-mono-ag">
                                {isUnexecuted
                                  ? "未执行 (UNEXECUTED)"
                                  : sanitizeDisplay(item.actual_status)}
                              </span>
                            </div>
                            <div>
                              <span className="font-semibold text-slate-600">
                                缺失必引条款：
                              </span>
                              <span className="font-mono-ag">
                                {item.missing_policy_refs.length > 0
                                  ? item.missing_policy_refs
                                      .map((ref) => sanitizeDisplay(ref))
                                      .join(", ")
                                  : "无"}
                              </span>
                            </div>
                            <div>
                              <span className="font-semibold text-slate-600">
                                实际引用条款：
                              </span>
                              <span className="font-mono-ag">
                                {item.actual_policy_refs.length > 0
                                  ? item.actual_policy_refs
                                      .map((ref) => sanitizeDisplay(ref))
                                      .join(", ")
                                  : "无"}
                              </span>
                            </div>
                            <div className="md:col-span-2">
                              <span className="font-semibold text-slate-600">
                                考题描述：
                              </span>
                              <span className="break-words">
                                {sanitizeDisplay(item.description)}
                              </span>
                            </div>
                            <div className="md:col-span-2">
                              <span className="font-semibold text-slate-600">
                                告警 / 错误详情：
                              </span>
                              <span className="break-words">
                                {sanitizeDisplay(item.alert_reasons)}
                              </span>
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
