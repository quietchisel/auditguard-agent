import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { cn } from "../lib/cn.ts";

export interface DataTableColumnMeta {
  align?: "left" | "right";
  isNumeric?: boolean;
  headerClassName?: string;
  cellClassName?: string;
}

export interface DataTableProps<TData> {
  data: readonly TData[];
  columns: ColumnDef<TData, unknown>[];
  emptyMessage?: string;
  maxHeightClassName?: string;
  getRowId?: (originalRow: TData, index: number) => string;
  className?: string;
}

function getColumnMeta(meta: unknown): DataTableColumnMeta {
  if (typeof meta === "object" && meta !== null) {
    return meta as DataTableColumnMeta;
  }
  return {};
}

/**
 * High-density institutional data table built on @tanstack/react-table v8.
 * - Compact 36px-40px row height
 * - Sticky header
 * - Right-aligned tabular-nums for numeric/amount columns
 */
export function DataTable<TData>({
  data,
  columns,
  emptyMessage = "暂无数据",
  maxHeightClassName = "max-h-[420px]",
  getRowId,
  className,
}: DataTableProps<TData>) {
  const table = useReactTable({
    data: data as TData[],
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId,
  });

  const rows = table.getRowModel().rows;

  return (
    <div
      className={cn(
        "overflow-auto rounded-md border border-slate-200 bg-white",
        maxHeightClassName,
        className,
      )}
    >
      <table className="w-full border-collapse text-left text-[13px] leading-[18px]">
        <thead className="sticky top-0 z-10 bg-[#F1F5F9] text-xs font-medium text-slate-600">
          {table.getHeaderGroups().map((headerGroup) => (
            <tr key={headerGroup.id} className="border-b border-slate-200">
              {headerGroup.headers.map((header) => {
                const meta = getColumnMeta(header.column.columnDef.meta);
                const isRight = meta.align === "right" || meta.isNumeric;
                return (
                  <th
                    key={header.id}
                    scope="col"
                    className={cn(
                      "px-3 py-2 font-semibold whitespace-nowrap select-none",
                      isRight && "text-right tabular-nums",
                      meta.headerClassName,
                    )}
                  >
                    {header.isPlaceholder
                      ? null
                      : flexRender(
                          header.column.columnDef.header,
                          header.getContext(),
                        )}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody className="divide-y divide-slate-200">
          {rows.length === 0 ? (
            <tr>
              <td
                colSpan={columns.length}
                className="px-4 py-8 text-center text-xs text-slate-500"
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row) => (
              <tr
                key={row.id}
                className="h-10 bg-white transition-colors hover:bg-slate-50"
              >
                {row.getVisibleCells().map((cell) => {
                  const meta = getColumnMeta(cell.column.columnDef.meta);
                  const isRight = meta.align === "right" || meta.isNumeric;
                  return (
                    <td
                      key={cell.id}
                      className={cn(
                        "px-3 py-2 align-middle text-slate-800",
                        isRight && "text-right tabular-nums",
                        meta.cellClassName,
                      )}
                    >
                      {flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext(),
                      )}
                    </td>
                  );
                })}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
