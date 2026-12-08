import { ScrollText } from "lucide-react";
import { ErrorBoundary } from "../components/ErrorBoundary.tsx";
import { useWorkbench } from "../context/WorkbenchContext.tsx";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

function AuditTrailScaffoldPanel() {
  const { connectionState, systemStatus } = useWorkbench();

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
      <div className="flex items-center gap-2">
        <ScrollText className="h-4 w-4 text-[#1E3A8A]" strokeWidth={1.75} />
        <h2 className="text-sm font-semibold text-slate-900">
          不可抵赖审计黑匣子占位视图（严格只读）
        </h2>
      </div>
      <p className="text-xs text-slate-600">
        本视图将在后续 PR 接入 Append-only
        审计事件检索、单据全生命周期时间轴与防公式注入 CSV/JSONL 合规导出。
      </p>
      <div className="flex flex-wrap items-center gap-3 rounded-md border border-slate-200 bg-[#F8FAFC] p-3 text-xs text-slate-700">
        <span className="font-mono-ag">BFF 连接态: {connectionState}</span>
        <span className="text-slate-300">|</span>
        <span className="font-mono-ag">
          当前服务:{" "}
          {systemStatus ? sanitizeDisplay(systemStatus.service) : "待同步"}
        </span>
      </div>
    </section>
  );
}

export function AuditTrailPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          审计黑匣子 (Audit Trail Explorer)
        </h1>
        <p className="text-xs text-slate-500">
          PR #5 严格只读路由骨架，绝不提供任何修改或删除入口。
        </p>
      </div>

      <ErrorBoundary panelTitle="审计黑匣子占位视图">
        <AuditTrailScaffoldPanel />
      </ErrorBoundary>
    </div>
  );
}
