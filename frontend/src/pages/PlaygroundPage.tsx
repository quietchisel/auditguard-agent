import type { ColumnDef } from "@tanstack/react-table";
import { Activity, BookOpenCheck, Database, ShieldCheck } from "lucide-react";
import { useMemo } from "react";
import type { PolicyClauseSummary } from "../api/client.ts";
import { useClaims, useSystemPresets } from "../api/queries.ts";
import { DataTable } from "../components/DataTable.tsx";
import { ErrorBanner } from "../components/ErrorBanner.tsx";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { PolicyChip } from "../components/PolicyChip.tsx";
import {
  type AuditStatusKind,
  StatusBadge,
} from "../components/StatusBadge.tsx";
import { AuditSandboxSection } from "../components/sandbox/AuditSandboxSection.tsx";
import { useViewMode, useWorkbench } from "../context/WorkbenchContext.tsx";
import { formatCurrency } from "../lib/money.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

const ALL_STATUS_KINDS: readonly AuditStatusKind[] = [
  "AUTO_PASS",
  "NEEDS_HUMAN_REVIEW",
  "SYSTEM_FALLBACK",
  "OVERRIDDEN_APPROVED",
  "OVERRIDDEN_REJECTED",
];

function SystemStatusThresholdsPanel() {
  const { isEngineering } = useViewMode();
  const {
    systemStatus,
    systemStatusLoading,
    systemStatusError,
    refetchSystemStatus,
  } = useWorkbench();

  if (systemStatusLoading) {
    return (
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="h-4 w-48 rounded bg-slate-100" />
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="h-16 rounded-md bg-slate-50 border border-slate-200" />
          <div className="h-16 rounded-md bg-slate-50 border border-slate-200" />
          <div className="h-16 rounded-md bg-slate-50 border border-slate-200" />
          <div className="h-16 rounded-md bg-slate-50 border border-slate-200" />
        </div>
      </section>
    );
  }

  if (systemStatusError) {
    return (
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <Activity className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
          <span>BFF 运行状态与风险分级自动放行阈值</span>
        </div>
        <ErrorBanner error={systemStatusError} onRetry={refetchSystemStatus} />
      </section>
    );
  }

  if (!systemStatus) {
    return null;
  }

  const limits = systemStatus.auto_pass_limits;
  const limitCards = [
    {
      label: "非住宿单笔自动放行上限",
      keyName: "non_lodging_max",
      value: formatCurrency(limits.non_lodging_max),
    },
    {
      label: "普通员工住宿总额上限",
      keyName: "staff_lodging_max",
      value: formatCurrency(limits.staff_lodging_max),
    },
    {
      label: "高管住宿总额上限",
      keyName: "executive_lodging_max",
      value: formatCurrency(limits.executive_lodging_max),
    },
    {
      label: "高管住宿单晚折算上限",
      keyName: "executive_lodging_per_night_max",
      value: formatCurrency(limits.executive_lodging_per_night_max),
    },
  ];

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
          <h2 className="text-sm font-semibold text-slate-900">
            BFF 运行状态与风险分级自动放行阈值
          </h2>
        </div>
        {isEngineering ? (
          <div
            data-testid="playground-engineering-config"
            className="flex flex-wrap items-center gap-2 text-xs text-slate-600"
          >
            <span className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-2 py-0.5 tabular-nums">
              有界步数 ≤ {systemStatus.max_audit_steps}
            </span>
            <span className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-2 py-0.5 tabular-nums">
              置信度阈值 {systemStatus.confidence_threshold.toFixed(2)}
            </span>
            <span className="font-mono-ag rounded border border-slate-200 bg-slate-50 px-2 py-0.5">
              模型 {sanitizeDisplay(systemStatus.configured_live_model)}
            </span>
            <span className="font-mono-ag rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-amber-800">
              auth_mode: {sanitizeDisplay(systemStatus.auth_mode)}
            </span>
          </div>
        ) : null}
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {limitCards.map((card) => (
          <div
            key={card.keyName}
            className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3"
          >
            <div className="text-xs text-slate-500">{card.label}</div>
            <div className="font-mono-ag mt-1 text-lg font-semibold text-slate-900 tabular-nums">
              {card.value}
            </div>
            {isEngineering ? (
              <div
                data-testid={`threshold-key-${card.keyName}`}
                className="font-mono-ag mt-0.5 text-[11px] text-slate-400"
              >
                {card.keyName}
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </section>
  );
}

function PolicyCatalogPanel() {
  const {
    systemStatus,
    policy,
    policyLoading,
    policyError,
    refetchPolicy,
    validClauseIds,
    openClause,
  } = useWorkbench();

  const policyVersion = systemStatus?.policy_version;

  const columns = useMemo<ColumnDef<PolicyClauseSummary, unknown>[]>(
    () => [
      {
        accessorKey: "clause_id",
        header: "条款编号",
        cell: ({ row }) => (
          <PolicyChip
            clauseRef={row.original.clause_id}
            validClauseIds={validClauseIds}
            onSelect={openClause}
          />
        ),
      },
      {
        accessorKey: "chapter",
        header: "所属章节",
        cell: ({ row }) => (
          <span className="text-slate-600">
            {sanitizeDisplay(row.original.chapter)}
          </span>
        ),
      },
      {
        accessorKey: "title",
        header: "条款标题",
        cell: ({ row }) => (
          <span className="font-medium text-slate-900">
            {sanitizeDisplay(row.original.title)}
          </span>
        ),
      },
      {
        accessorKey: "line_number",
        header: "原文行号",
        meta: { align: "right", isNumeric: true },
        cell: ({ row }) => (
          <span className="font-mono-ag tabular-nums text-slate-600">
            L{row.original.line_number}
          </span>
        ),
      },
    ],
    [validClauseIds, openClause],
  );

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <BookOpenCheck
            className="h-4 w-4 text-[#1E3A8A]"
            strokeWidth={1.75}
          />
          <h2 className="text-sm font-semibold text-slate-900">
            制度合法条款目录（点击胶囊对照纯文本原文）
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
          <span>非白名单防误点示例:</span>
          <PolicyChip
            clauseRef="POL-9.9"
            validClauseIds={validClauseIds}
            onSelect={openClause}
          />
          <PolicyChip
            clauseRef="SYSTEM_FALLBACK:LLM_ERROR"
            validClauseIds={validClauseIds}
            onSelect={openClause}
          />
        </div>
      </div>

      {!policyVersion ? (
        <div
          role="status"
          data-testid="policy-catalog-no-version"
          className="rounded-md border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900"
        >
          待同步制度版本（BFF 离线或尚未就绪），连接恢复后自动加载条款目录
        </div>
      ) : policyError ? (
        <ErrorBanner error={policyError} onRetry={refetchPolicy} />
      ) : policyLoading ? (
        <div
          data-testid="policy-catalog-loading"
          className="h-40 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-500"
        >
          正在从 BFF 加载制度条款目录…
        </div>
      ) : (
        <DataTable
          data={policy?.clauses ?? []}
          columns={columns}
          getRowId={(row) => row.clause_id}
          emptyMessage="暂未拉取到制度条款目录，请确认 BFF 已运行"
        />
      )}
    </section>
  );
}

function ReadonlyConnectivitySummaryPanel() {
  const { isEngineering } = useViewMode();
  const { client } = useWorkbench();
  const presetsQuery = useSystemPresets(client);
  const claimsQuery = useClaims({ page: 1, page_size: 5 }, client);

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
      <div className="flex items-center gap-2">
        <Database className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
        <h2 className="text-sm font-semibold text-slate-900">
          只读 BFF 联通摘要与五态语义徽章体系
        </h2>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-1">
          <div className="text-xs text-slate-500">
            同源演示预设
            {isEngineering ? " (/api/v1/system/presets)" : ""}
          </div>
          {presetsQuery.isError ? (
            <ErrorBanner
              error={presetsQuery.error}
              onRetry={() => {
                void presetsQuery.refetch();
              }}
            />
          ) : (
            <div className="font-mono-ag text-base font-semibold text-slate-900 tabular-nums">
              {presetsQuery.isPending
                ? "加载中…"
                : `${presetsQuery.data.items.length} 条预置场景`}
            </div>
          )}
        </div>

        <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-1">
          <div className="text-xs text-slate-500">
            待审单据队列
            {isEngineering ? " (/api/v1/claims)" : ""}
          </div>
          {claimsQuery.isError ? (
            <ErrorBanner
              error={claimsQuery.error}
              onRetry={() => {
                void claimsQuery.refetch();
              }}
            />
          ) : (
            <div className="flex items-baseline gap-3">
              <span className="font-mono-ag text-base font-semibold text-slate-900 tabular-nums">
                {claimsQuery.isPending
                  ? "加载中…"
                  : `${claimsQuery.data.pending_review_count} 笔待人工复核`}
              </span>
              {claimsQuery.isSuccess ? (
                <span className="font-mono-ag text-xs text-slate-500 tabular-nums">
                  当前条件总计 {claimsQuery.data.total} 笔
                </span>
              ) : null}
            </div>
          )}
        </div>
      </div>

      <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-3 space-y-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-600">
          <ShieldCheck
            className="h-3.5 w-3.5 text-[#1E3A8A]"
            strokeWidth={1.75}
          />
          <span>FinTech 语义状态徽章规范（单源 statusTheme 收口）</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {ALL_STATUS_KINDS.map((status) => (
            <StatusBadge key={status} status={status} />
          ))}
        </div>
      </div>
    </section>
  );
}

export function PlaygroundPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">
            实时审单沙盒 · AuditGuard Workbench
          </h1>
          <p className="text-xs text-slate-500">
            支持评测同源预设一键装填、表单/原始 JSON 双模式录入、零 Token
            确定性短路验证、提示词注入攻防透视与条款原文对照。
          </p>
        </div>
      </div>

      <ErrorBoundary panelTitle="实时审单沙盒">
        <AuditSandboxSection />
      </ErrorBoundary>

      <ErrorBoundary panelTitle="BFF 运行状态与风险分级阈值">
        <SystemStatusThresholdsPanel />
      </ErrorBoundary>

      <ErrorBoundary panelTitle="制度合法条款目录">
        <PolicyCatalogPanel />
      </ErrorBoundary>

      <ErrorBoundary panelTitle="只读 BFF 联通摘要">
        <ReadonlyConnectivitySummaryPanel />
      </ErrorBoundary>
    </div>
  );
}
