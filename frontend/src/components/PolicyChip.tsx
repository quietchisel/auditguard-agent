import { FileText, ShieldOff } from "lucide-react";
import { cn } from "../lib/cn.ts";
import { sanitizeDisplay } from "../lib/sanitizeDisplay.ts";

export interface PolicyChipProps {
  clauseRef: string;
  validClauseIds: ReadonlySet<string> | readonly string[];
  onSelect?: (clauseRef: string) => void;
  className?: string;
}

function isClauseWhitelisted(
  clauseRef: string,
  validClauseIds: ReadonlySet<string> | readonly string[],
): boolean {
  if (Array.isArray(validClauseIds)) {
    return validClauseIds.includes(clauseRef);
  }
  return (validClauseIds as ReadonlySet<string>).has(clauseRef);
}

/**
 * Policy citation chip with strict whitelist enforcement.
 * - Whitelisted clause: clickable pill that opens PolicyDrawer.
 * - Non-whitelisted clause (e.g. POL-9.9, SYSTEM_FALLBACK:*): inert gray plain-text badge.
 */
export function PolicyChip({
  clauseRef,
  validClauseIds,
  onSelect,
  className,
}: PolicyChipProps) {
  const safeText = sanitizeDisplay(clauseRef);
  const whitelisted = isClauseWhitelisted(clauseRef, validClauseIds);

  if (!whitelisted) {
    return (
      <span
        data-whitelisted="false"
        title="非白名单条款或系统兜底标记，不可查阅制度原文"
        className={cn(
          "font-mono-ag inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-500 select-text",
          className,
        )}
      >
        <ShieldOff
          className="h-3 w-3 shrink-0 text-slate-400"
          strokeWidth={1.75}
          aria-hidden="true"
        />
        <span className="break-all">{safeText}</span>
      </span>
    );
  }

  return (
    <button
      type="button"
      data-whitelisted="true"
      onClick={() => onSelect?.(clauseRef)}
      title={`点击查阅制度原文：${safeText}`}
      className={cn(
        "font-mono-ag inline-flex cursor-pointer items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 text-xs font-medium text-blue-800 transition-colors hover:border-blue-300 hover:bg-blue-100 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-blue-700",
        className,
      )}
    >
      <FileText
        className="h-3 w-3 shrink-0 text-blue-700"
        strokeWidth={1.75}
        aria-hidden="true"
      />
      <span>{safeText}</span>
    </button>
  );
}
