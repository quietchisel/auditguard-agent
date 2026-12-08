import { BookOpen, X } from "lucide-react";
import { useEffect } from "react";
import type { AuditGuardApiClient } from "../api/client.ts";
import { usePolicyClause } from "../api/queries.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";
import { ErrorBanner } from "./ErrorBanner.tsx";

export interface PolicyDrawerProps {
  policyVersion: string | undefined;
  clauseRef: string | null;
  onClose: () => void;
  client?: AuditGuardApiClient;
}

/**
 * Side drawer that loads and displays a policy clause as strict plain text
 * (`white-space: pre-wrap`). Never parses HTML or Markdown.
 */
export function PolicyDrawer({
  policyVersion,
  clauseRef,
  onClose,
  client,
}: PolicyDrawerProps) {
  const isOpen = Boolean(clauseRef);
  const query = usePolicyClause(policyVersion, clauseRef ?? undefined, client);

  useEffect(() => {
    if (!isOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !clauseRef) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/25"
      role="dialog"
      aria-modal="true"
      aria-label={`制度条款原文 ${sanitizeDisplay(clauseRef)}`}
    >
      <div className="fixed inset-0" onClick={onClose} aria-hidden="true" />
      <aside className="relative z-10 flex h-full w-full max-w-lg flex-col border-l border-slate-200 bg-white shadow-sm">
        <header className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div className="flex items-center gap-2 min-w-0">
            <BookOpen
              className="h-4 w-4 shrink-0 text-[#1E3A8A]"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-mono-ag text-sm font-semibold text-slate-900">
                  {sanitizeDisplay(clauseRef)}
                </span>
                {policyVersion ? (
                  <span className="font-mono-ag rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px] text-slate-600">
                    {sanitizeDisplay(policyVersion)}
                  </span>
                ) : null}
              </div>
              <p className="text-xs text-slate-500">
                制度原文纯文本锚定视图（零 HTML 解析）
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭制度条款抽屉"
            className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md border border-slate-200 bg-white text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {!policyVersion ? (
            <div
              role="status"
              data-testid="policy-drawer-no-version"
              className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900"
            >
              尚未同步制度版本，暂无法加载条款原文。请确认 BFF
              服务已连接后重试。
            </div>
          ) : null}

          {policyVersion &&
          query.isPending &&
          query.fetchStatus === "fetching" ? (
            <div
              className="space-y-3"
              aria-busy="true"
              data-testid="policy-drawer-loading"
            >
              <div className="h-4 w-1/3 rounded bg-slate-100" />
              <div className="h-5 w-2/3 rounded bg-slate-100" />
              <div className="h-32 w-full rounded border border-slate-200 bg-slate-50" />
            </div>
          ) : null}

          {query.isError ? (
            <ErrorBanner
              error={query.error}
              onRetry={() => {
                void query.refetch();
              }}
            />
          ) : null}

          {query.isSuccess ? (
            <div className="space-y-3">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1">
                <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
                  <span className="truncate">
                    {sanitizeDisplay(query.data.chapter)}
                  </span>
                  <span className="font-mono-ag tabular-nums shrink-0">
                    第 {query.data.line_number} 行
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-slate-900 break-words">
                  {sanitizeDisplay(query.data.title)}
                </h3>
              </div>

              <div className="rounded-md border border-slate-200 bg-[#F8FAFC] p-4">
                <div className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-500">
                  条款原文 (Plain Text)
                </div>
                <div
                  data-testid="policy-drawer-body"
                  style={{ whiteSpace: "pre-wrap" }}
                  className="whitespace-pre-wrap break-words text-[13px] leading-6 text-slate-800 [overflow-wrap:anywhere]"
                >
                  {sanitizeDisplay(query.data.body_text)}
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
