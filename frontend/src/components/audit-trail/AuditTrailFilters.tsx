import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  FileSpreadsheet,
  Lock,
  RotateCcw,
  Search,
} from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import type { AuditExportFormat } from "../../api/client.ts";
import { sanitizeDisplay } from "../../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "../ErrorBanner.tsx";
import {
  type AuditEventTypeFilter,
  type AuditTrailUrlState,
  cleanAuditFilterText,
  hasActiveAuditFilters,
  normalizeUtcIsoInput,
  toUtcDatetimeLocalValue,
} from "./auditTrailUtils.ts";

export interface ExportSuccessFeedback {
  filename: string;
  format: AuditExportFormat;
  exportedRows: number | null;
  corruptedLines: number | null;
}

export interface AuditTrailFiltersProps {
  urlState: AuditTrailUrlState;
  totalCount: number;
  corruptedLineCount: number;
  isFetching: boolean;
  exportingFormat: AuditExportFormat | null;
  exportSuccess: ExportSuccessFeedback | null;
  exportError: unknown;
  onApplyFilters: (patch: Partial<AuditTrailUrlState>) => void;
  onResetFilters: () => void;
  onExport: (format: AuditExportFormat) => void;
}

export function AuditTrailFilters({
  urlState,
  totalCount,
  corruptedLineCount,
  isFetching,
  exportingFormat,
  exportSuccess,
  exportError,
  onApplyFilters,
  onResetFilters,
  onExport,
}: AuditTrailFiltersProps) {
  const [claimIdInput, setClaimIdInput] = useState(urlState.claimId);
  const [employeeIdInput, setEmployeeIdInput] = useState(urlState.employeeId);
  const [approverIdInput, setApproverIdInput] = useState(urlState.approverId);
  const [policyRefInput, setPolicyRefInput] = useState(urlState.policyRef);
  const [fromLocalInput, setFromLocalInput] = useState(() =>
    toUtcDatetimeLocalValue(urlState.from),
  );
  const [toLocalInput, setToLocalInput] = useState(() =>
    toUtcDatetimeLocalValue(urlState.to),
  );

  useEffect(() => {
    setClaimIdInput(urlState.claimId);
    setEmployeeIdInput(urlState.employeeId);
    setApproverIdInput(urlState.approverId);
    setPolicyRefInput(urlState.policyRef);
    setFromLocalInput(toUtcDatetimeLocalValue(urlState.from));
    setToLocalInput(toUtcDatetimeLocalValue(urlState.to));
  }, [
    urlState.claimId,
    urlState.employeeId,
    urlState.approverId,
    urlState.policyRef,
    urlState.from,
    urlState.to,
  ]);

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    onApplyFilters({
      claimId: cleanAuditFilterText(claimIdInput),
      employeeId: cleanAuditFilterText(employeeIdInput),
      approverId: cleanAuditFilterText(approverIdInput),
      policyRef: cleanAuditFilterText(policyRefInput),
      from: normalizeUtcIsoInput(fromLocalInput),
      to: normalizeUtcIsoInput(toLocalInput),
      page: 1,
    });
  };

  const isExporting = exportingFormat !== null;
  const activeFilters = hasActiveAuditFilters(urlState);

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
      {/* Top Read-Only Identity Declaration & Compliance Export Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="audit-readonly-badge"
            className="inline-flex items-center gap-1.5 rounded-md border border-blue-200 bg-blue-50 px-2.5 py-1 text-xs font-semibold text-[#1E3A8A]"
          >
            <Lock className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
            <span>内审只读视图 · 不可篡改事件流</span>
          </span>
          <span
            data-testid="audit-total-count"
            className="font-mono-ag tabular-nums rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs text-slate-700"
          >
            当前筛选命中 <strong className="font-semibold">{totalCount}</strong>{" "}
            条
          </span>
          {isFetching ? (
            <span className="text-xs text-slate-400">同步中…</span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="export-csv-btn"
            disabled={isExporting}
            onClick={() => onExport("csv")}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#1E3A8A] bg-[#1E3A8A] px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-900 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {exportingFormat === "csv" ? (
              <Download className="h-3.5 w-3.5 animate-pulse" />
            ) : (
              <FileSpreadsheet className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
            <span>
              {exportingFormat === "csv"
                ? "正在导出 CSV…"
                : "导出 CSV（Excel 安全格式）"}
            </span>
          </button>

          <button
            type="button"
            data-testid="export-jsonl-btn"
            disabled={isExporting}
            onClick={() => onExport("jsonl")}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {exportingFormat === "jsonl" ? (
              <Download className="h-3.5 w-3.5 animate-pulse" />
            ) : (
              <FileJson
                className="h-3.5 w-3.5 text-slate-600"
                strokeWidth={1.75}
              />
            )}
            <span>
              {exportingFormat === "jsonl"
                ? "正在导出 JSONL…"
                : "导出 JSONL（原始证据包）"}
            </span>
          </button>
        </div>
      </div>

      {/* Corrupted Ledger Line Isolation Warning */}
      {corruptedLineCount > 0 ? (
        <div
          role="alert"
          data-testid="corrupted-lines-banner"
          className="flex items-start gap-2.5 rounded-md border border-amber-300 bg-amber-50 px-3 py-2.5 text-xs text-amber-900"
        >
          <AlertTriangle
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 space-y-0.5">
            <p className="font-semibold">
              账本完整性告警：检测到{" "}
              <span className="font-mono-ag tabular-nums">
                {corruptedLineCount}
              </span>{" "}
              行损坏记录已自动隔离
            </p>
            <p className="text-amber-800">
              系统已严格跳过并隔离不可解析的损坏行，未修改原始账本文件。请联系平台运维或安全审计团队核查磁盘与写入完整性。
            </p>
          </div>
        </div>
      ) : null}

      {/* Export Success Feedback */}
      {exportSuccess ? (
        <div
          role="status"
          data-testid="export-success-banner"
          className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
        >
          <CheckCircle2
            className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 break-all">
            导出完成：
            <span className="font-mono-ag font-semibold">
              {sanitizeDisplay(exportSuccess.filename)}
            </span>
            {exportSuccess.exportedRows !== null ? (
              <span className="ml-2 font-mono-ag tabular-nums">
                共 {exportSuccess.exportedRows} 条事件
              </span>
            ) : null}
            {exportSuccess.corruptedLines !== null &&
            exportSuccess.corruptedLines > 0 ? (
              <span className="ml-2 font-mono-ag tabular-nums text-amber-800">
                （已隔离 {exportSuccess.corruptedLines} 行损坏记录）
              </span>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Export Error Feedback (Strictly Separated from Binary Download) */}
      {exportError ? (
        <div data-testid="export-error-banner">
          <ErrorBanner error={exportError} />
        </div>
      ) : null}

      {/* 7-Dimension Filter Form */}
      <form
        onSubmit={handleSubmit}
        data-testid="audit-filter-form"
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="space-y-1">
          <label
            htmlFor="audit-filter-event-type"
            className="block text-[11px] font-medium text-slate-600"
          >
            事件类型
          </label>
          <select
            id="audit-filter-event-type"
            data-testid="filter-event-type"
            value={urlState.eventType}
            onChange={(e) =>
              onApplyFilters({
                eventType: e.target.value as AuditEventTypeFilter,
                page: 1,
              })
            }
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-[#1E3A8A] focus:outline-none"
          >
            <option value="ALL">全部事件 (ALL)</option>
            <option value="AUDIT_DECISION">AI 初审决策 (AUDIT_DECISION)</option>
            <option value="HUMAN_OVERRIDE">
              人工特批留痕 (HUMAN_OVERRIDE)
            </option>
          </select>
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-claim-id"
            className="block text-[11px] font-medium text-slate-600"
          >
            报销单号 (claim_id)
          </label>
          <input
            id="audit-filter-claim-id"
            data-testid="filter-claim-id"
            type="text"
            value={claimIdInput}
            onChange={(e) => setClaimIdInput(e.target.value)}
            placeholder="如 CLM-2026-001"
            className="font-mono-ag w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-employee-id"
            className="block text-[11px] font-medium text-slate-600"
          >
            员工编号 (employee_id)
          </label>
          <input
            id="audit-filter-employee-id"
            data-testid="filter-employee-id"
            type="text"
            value={employeeIdInput}
            onChange={(e) => setEmployeeIdInput(e.target.value)}
            placeholder="如 EMP-101"
            className="font-mono-ag w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-approver-id"
            className="block text-[11px] font-medium text-slate-600"
          >
            审批人 (approver_id)
          </label>
          <input
            id="audit-filter-approver-id"
            data-testid="filter-approver-id"
            type="text"
            value={approverIdInput}
            onChange={(e) => setApproverIdInput(e.target.value)}
            placeholder="如 FIN-AUDITOR-01"
            className="font-mono-ag w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-policy-ref"
            className="block text-[11px] font-medium text-slate-600"
          >
            制度条款 (policy_ref)
          </label>
          <input
            id="audit-filter-policy-ref"
            data-testid="filter-policy-ref"
            type="text"
            value={policyRefInput}
            onChange={(e) => setPolicyRefInput(e.target.value)}
            placeholder="如 POL-3.1"
            className="font-mono-ag w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-from"
            className="block text-[11px] font-medium text-slate-600"
          >
            起始时间 (UTC)
          </label>
          <input
            id="audit-filter-from"
            data-testid="filter-from-utc"
            type="datetime-local"
            value={fromLocalInput}
            onChange={(e) => setFromLocalInput(e.target.value)}
            className="font-mono-ag tabular-nums w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor="audit-filter-to"
            className="block text-[11px] font-medium text-slate-600"
          >
            截止时间 (UTC)
          </label>
          <input
            id="audit-filter-to"
            data-testid="filter-to-utc"
            type="datetime-local"
            value={toLocalInput}
            onChange={(e) => setToLocalInput(e.target.value)}
            className="font-mono-ag tabular-nums w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-[#1E3A8A] focus:outline-none"
          />
        </div>

        <div className="flex items-end gap-2">
          <button
            type="submit"
            data-testid="apply-filters-btn"
            className="inline-flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-slate-800"
          >
            <Search className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>检索</span>
          </button>

          <button
            type="button"
            data-testid="reset-filters-btn"
            disabled={!activeFilters && urlState.page === 1}
            onClick={onResetFilters}
            className="inline-flex cursor-pointer items-center justify-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>重置</span>
          </button>
        </div>
      </form>
    </section>
  );
}
