import { BarChart3 } from "lucide-react";
import { useSystemPresets } from "../api/queries.ts";
import { ErrorBanner } from "../components/ErrorBanner.tsx";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { useWorkbench } from "../context/WorkbenchContext.tsx";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

function EvalsScaffoldPanel() {
  const { client, systemStatus } = useWorkbench();
  const presetsQuery = useSystemPresets(client);

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
      <div className="flex items-center gap-2">
        <BarChart3 className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
        <h2 className="text-sm font-semibold text-slate-900">
          双口径回测大盘占位视图
        </h2>
      </div>
      <p className="text-xs text-slate-600">
        本视图将在后续 PR 接入 E2E vs. Model-Valid
        双账本、质量门禁红绿灯、熔断器监控与 Prompt Caching 经济账面板。
      </p>
      {presetsQuery.isError ? (
        <ErrorBanner
          error={presetsQuery.error}
          onRetry={() => {
            void presetsQuery.refetch();
          }}
        />
      ) : (
        <div className="flex flex-wrap items-center gap-3 rounded-md border border-slate-200 bg-[#F8FAFC] p-3 text-xs text-slate-700">
          <span className="font-mono-ag tabular-nums">
            同源评测预设:{" "}
            {presetsQuery.isPending
              ? "加载中…"
              : `${presetsQuery.data.items.length} 项`}
          </span>
          <span className="text-slate-300">|</span>
          <span className="font-mono-ag">
            制度版本:{" "}
            {systemStatus
              ? sanitizeDisplay(systemStatus.policy_version)
              : "待同步"}
          </span>
        </div>
      )}
    </section>
  );
}

export function EvalsPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          批量与回测大盘 (Batch &amp; Evals Dashboard)
        </h1>
        <p className="text-xs text-slate-500">
          PR #5 路由骨架，已联通只读 BFF 系统元信息与预设用例接口。
        </p>
      </div>

      <ErrorBoundary panelTitle="双口径回测大盘占位视图">
        <EvalsScaffoldPanel />
      </ErrorBoundary>
    </div>
  );
}
