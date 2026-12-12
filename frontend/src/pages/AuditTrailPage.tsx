import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import type { AuditExportFormat } from "../api/client.ts";
import { useAuditLogs } from "../api/queries.ts";
import { AuditEventsTable } from "../components/audit-trail/AuditEventsTable.tsx";
import { AuditTimelineDrawer } from "../components/audit-trail/AuditTimelineDrawer.tsx";
import {
  AuditTrailFilters,
  type ExportSuccessFeedback,
} from "../components/audit-trail/AuditTrailFilters.tsx";
import {
  type AuditTrailUrlState,
  buildAuditLogsExportParams,
  buildAuditLogsQueryParams,
  DEFAULT_AUDIT_PAGE_SIZE,
  hasActiveAuditFilters,
  parseAuditTrailSearchParams,
  serializeAuditTrailSearchParams,
  triggerBlobDownload,
} from "../components/audit-trail/auditTrailUtils.ts";
import { ErrorBanner } from "../components/ErrorBanner.tsx";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { useViewMode, useWorkbench } from "../context/WorkbenchContext.tsx";

function AuditTrailWorkbenchContent() {
  const { client, validClauseIds, openClause } = useWorkbench();
  const [searchParams, setSearchParams] = useSearchParams();

  const [selectedTimelineClaimId, setSelectedTimelineClaimId] = useState<
    string | null
  >(null);
  const [exportingFormat, setExportingFormat] =
    useState<AuditExportFormat | null>(null);
  const [exportSuccess, setExportSuccess] =
    useState<ExportSuccessFeedback | null>(null);
  const [exportError, setExportError] = useState<unknown>(null);
  const exportAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      exportAbortRef.current?.abort();
      exportAbortRef.current = null;
    };
  }, []);

  const urlState = useMemo(
    () => parseAuditTrailSearchParams(searchParams),
    [searchParams],
  );

  const updateUrlState = useCallback(
    (patch: Partial<AuditTrailUrlState>, replace: boolean = false) => {
      setSearchParams(
        (prev) => {
          const current = parseAuditTrailSearchParams(prev);
          const merged: AuditTrailUrlState = { ...current, ...patch };
          return serializeAuditTrailSearchParams(merged);
        },
        { replace },
      );
    },
    [setSearchParams],
  );

  const handleResetFilters = useCallback(() => {
    setSearchParams(new URLSearchParams());
    setExportSuccess(null);
    setExportError(null);
  }, [setSearchParams]);

  const queryParams = useMemo(
    () => buildAuditLogsQueryParams(urlState, DEFAULT_AUDIT_PAGE_SIZE),
    [urlState],
  );
  const auditLogsQuery = useAuditLogs(queryParams, client);

  const handleExport = useCallback(
    async (format: AuditExportFormat) => {
      if (exportingFormat !== null) {
        return;
      }
      exportAbortRef.current?.abort();
      const controller = new AbortController();
      exportAbortRef.current = controller;

      setExportingFormat(format);
      setExportSuccess(null);
      setExportError(null);

      try {
        const exportParams = buildAuditLogsExportParams(urlState, format);
        const result = await client.exportAuditLogs(exportParams, {
          signal: controller.signal,
        });
        if (controller.signal.aborted) {
          return;
        }
        triggerBlobDownload(result.blob, result.filename);
        setExportSuccess({
          filename: result.filename,
          format: result.format,
          exportedRows: result.exportedRows,
          corruptedLines: result.corruptedLines,
        });
      } catch (err) {
        const isAbortError =
          controller.signal.aborted ||
          (err instanceof Error && err.name === "AbortError");
        if (isAbortError) {
          return;
        }
        setExportError(err);
      } finally {
        if (exportAbortRef.current === controller) {
          exportAbortRef.current = null;
        }
        if (!controller.signal.aborted) {
          setExportingFormat(null);
        }
      }
    },
    [client, exportingFormat, urlState],
  );

  const items = auditLogsQuery.data?.items ?? [];
  const total = auditLogsQuery.data?.total ?? 0;
  const corruptedLineCount = auditLogsQuery.data?.corrupted_line_count ?? 0;

  return (
    <div className="min-w-0 max-w-full space-y-4">
      <ErrorBoundary panelTitle="审计检索与合规导出">
        <AuditTrailFilters
          urlState={urlState}
          totalCount={total}
          corruptedLineCount={corruptedLineCount}
          isFetching={auditLogsQuery.isFetching}
          exportingFormat={exportingFormat}
          exportSuccess={exportSuccess}
          exportError={exportError}
          onApplyFilters={(patch) => updateUrlState(patch)}
          onResetFilters={handleResetFilters}
          onExport={(format) => {
            void handleExport(format);
          }}
        />
      </ErrorBoundary>

      {auditLogsQuery.isError ? (
        <ErrorBanner
          error={auditLogsQuery.error}
          onRetry={() => {
            void auditLogsQuery.refetch();
          }}
        />
      ) : null}

      <ErrorBoundary panelTitle="不可篡改审计事件流">
        <AuditEventsTable
          items={items}
          page={urlState.page}
          pageSize={DEFAULT_AUDIT_PAGE_SIZE}
          total={total}
          hasActiveFilters={hasActiveAuditFilters(urlState)}
          isPending={auditLogsQuery.isPending}
          validClauseIds={validClauseIds}
          onSelectClause={openClause}
          onInspectTimeline={(claimId) => setSelectedTimelineClaimId(claimId)}
          onPageChange={(nextPage) => updateUrlState({ page: nextPage })}
        />
      </ErrorBoundary>

      <ErrorBoundary panelTitle="T0→T1 生命周期时间轴抽屉">
        <AuditTimelineDrawer
          claimId={selectedTimelineClaimId}
          onClose={() => setSelectedTimelineClaimId(null)}
          validClauseIds={validClauseIds}
          onSelectClause={openClause}
          client={client}
        />
      </ErrorBoundary>
    </div>
  );
}

export function AuditTrailPage() {
  const { isEngineering } = useViewMode();

  return (
    <div className="mx-auto max-w-[1600px] min-w-0 space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          {isEngineering ? "审计黑匣子 (Audit Trail Explorer)" : "审计黑匣子"}
        </h1>
        <p className="text-xs text-slate-500">
          {isEngineering
            ? "面向企业内审部的严格只读 Append-only 事件流检索、单据 T0 → T1 全生命周期串联追溯与防公式注入 CSV / JSONL 合规导出。"
            : "全量不可篡改审批留痕检索与合规台账导出。"}
        </p>
      </div>

      <AuditTrailWorkbenchContent />
    </div>
  );
}
